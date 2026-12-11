"""Device logcat capture (D2): parse, redact, rate-limit, and emit EventEnvelope-compatible dicts."""
import logging
import re
import subprocess
import threading
import time
from typing import Any, Callable

log = logging.getLogger("malimite_runner")

MAX_LOG_MESSAGE = 1000
DEFAULT_MAX_PER_SEC = 50

# Matches `adb logcat -v threadtime`: MM-DD HH:MM:SS.mmm  PID  TID LEVEL TAG: message
_THREADTIME_RE = re.compile(
    r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3,6}\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+(.+?)\s*:\s?(.*)$"
)
_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key|access_token|refresh_token|session[_-]?id)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;}{&\"]+)",
    re.IGNORECASE,
)


def redact_log_message(message: str) -> str:
    """Scrub obvious credential/token patterns from a logcat line and bound its length."""
    msg = _BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", message or "")
    msg = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", msg)
    if len(msg) > MAX_LOG_MESSAGE:
        return msg[: MAX_LOG_MESSAGE - 3] + "..."
    return msg


def parse_threadtime_line(line: str) -> dict[str, Any] | None:
    """Parse one `logcat -v threadtime` line; returns None for headers like `--------- beginning of`."""
    m = _THREADTIME_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    pid_s, tid_s, level, tag, message = m.groups()
    return {
        "pid": int(pid_s),
        "tid": int(tid_s),
        "level": level,
        "tag": tag.strip()[:120],
        "message": message,
    }


class LogcatProcess:
    """Streams `adb logcat -v threadtime` in a daemon thread with rate-limiting and redaction."""

    def __init__(self, cmd: list[str], emit: Callable[[dict[str, Any]], None],
                 max_per_sec: int = DEFAULT_MAX_PER_SEC):
        self._emit = emit
        self._max_per_sec = max(1, int(max_per_sec))
        self._stopped = threading.Event()
        self._proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self) -> None:
        win_start = time.monotonic()
        sent_in_win = 0
        dropped = 0
        try:
            assert self._proc.stdout is not None
            for line in self._proc.stdout:
                if self._stopped.is_set():
                    break
                parsed = parse_threadtime_line(line)
                if parsed is None:
                    continue
                now = time.monotonic()
                if now - win_start >= 1.0:
                    win_start = now
                    sent_in_win = 0
                if sent_in_win >= self._max_per_sec:
                    dropped += 1
                    continue
                sent_in_win += 1
                raw: dict[str, Any] = {
                    "source": "logcat",
                    "kind": "log.line",
                    "probe_id": None,
                    "thread": f"{parsed['pid']}/{parsed['tid']}",
                    "stack": [],
                    "severity_hint": "LOW" if parsed["level"] in ("E", "F", "A") else None,
                    "data": {
                        "level": parsed["level"],
                        "tag": parsed["tag"],
                        "pid": parsed["pid"],
                        "tid": parsed["tid"],
                        "message": redact_log_message(parsed["message"]),
                    },
                }
                if dropped:
                    raw["dropped_before"] = dropped
                    dropped = 0
                self._emit(raw)
        except Exception as exc:
            if not self._stopped.is_set():
                log.warning("logcat reader stopped: %s", exc)

    def stop(self) -> None:
        self._stopped.set()
        if self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            except OSError:
                pass
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
