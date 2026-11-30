"""Runner-side sessions: state machine, sequence numbers, pause, and the unacknowledged-event buffer.

The web service owns the session's truth. This side reports what it did (session_state messages) and
numbers every event. An event stays in `pending` until the web acks its seq. After a reconnect the
client resends everything still pending and the current state of each session; the web de-duplicates
by (session_id, seq), so resending is always safe.
"""
import asyncio
import hashlib
import logging
import time
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .backends.base import Backend, ProbeSpec, RunHandle
from .config import Config
from .events import InvalidEvent, validate_event

log = logging.getLogger("malimite_runner")
MAX_PENDING = 10_000


@dataclass
class _Session:
    session_id: str
    state: str = "created"
    error: str | None = None
    seq: int = 0
    paused: bool = False
    paused_dropped: int = 0
    handle: RunHandle | None = None
    stopping: bool = False
    workdir: Path | None = None


class SessionManager:
    def __init__(self, backend: Backend, cfg: Config, outbox: Callable[[dict[str, Any]], None],
                 loop: asyncio.AbstractEventLoop):
        self._backend = backend
        self._cfg = cfg
        self._outbox = outbox   # thread-safe enqueue of an outgoing message
        self._loop = loop
        self._sessions: dict[str, _Session] = {}
        self._pending: OrderedDict[tuple[str, int], dict[str, Any]] = OrderedDict()
        self._dropped_overflow = 0

    # ── what the client needs ──────────────────────────────────────────────────

    def devices(self) -> list[dict[str, Any]]:
        return self._backend.list_devices()

    def active_session_ids(self) -> list[str]:
        return [s.session_id for s in self._sessions.values() if s.state not in ("done", "error", "aborted")]

    def replay_messages(self) -> list[dict[str, Any]]:
        """Everything the web may not have seen: the current state of each session, then unacked events."""
        out: list[dict[str, Any]] = [self._state_msg(s) for s in self._sessions.values()]
        out.extend({"type": "event", "event": ev} for ev in self._pending.values())
        return out

    def ack(self, session_id: str, seq: int) -> None:
        self._pending.pop((session_id, seq), None)

    def stop_all_unknown(self, stop_sessions: list[str]) -> None:
        for sid in stop_sessions:
            self.stop(sid)

    # ── commands from the web ─────────────────────────────────────────────────

    async def handle_command(self, cmd: dict[str, Any]) -> None:
        op = cmd.get("op")
        sid = str(cmd.get("session_id") or "")
        if op == "start":
            await self._start(sid, cmd)
        elif op == "stop":
            self.stop(sid)
        elif op == "pause":
            self._set_paused(sid, True)
        elif op == "resume":
            self._set_paused(sid, False)
        else:
            log.warning("unknown command %r", op)

    async def _start(self, sid: str, cmd: dict[str, Any]) -> None:
        if sid in self._sessions and self._sessions[sid].state not in ("done", "error", "aborted"):
            return  # a duplicate start for a live session is ignored
        sess = _Session(session_id=sid)
        self._sessions[sid] = sess
        self._state(sess, "preparing")
        try:
            probes = [ProbeSpec(id=p["id"], version=p["version"], sha256=p["sha256"], lib=p["lib"], body=p["body"],
                                params=dict(p.get("params") or {})) for p in cmd.get("probes") or []]
            if not probes:
                raise RuntimeError("the start command carried no probes")
            for spec in probes:
                if not spec.verified():
                    raise RuntimeError(f"probe {spec.pinned_id} does not match its pinned hash; refusing to load it")
            apk = await asyncio.to_thread(self._fetch_apk, sess, cmd)
            serial, package = str(cmd["serial"]), str(cmd["package"])
            await asyncio.to_thread(self._backend.prepare, serial, str(apk), package)
            sess.handle = await asyncio.to_thread(
                self._backend.open_run, serial, package, probes,
                lambda raw: self._loop.call_soon_threadsafe(self._on_raw_event, sid, raw),
                lambda reason: self._loop.call_soon_threadsafe(self._on_run_end, sid, reason))
        except Exception as exc:  # any failure, including a refused probe, ends the session as error
            log.warning("session %s failed to start: %s", sid, exc)
            self._end(sess, "error", str(exc) or exc.__class__.__name__)
            return
        # The run can finish (or be stopped) before this coroutine resumes; never overwrite that state.
        if sess.state == "preparing":
            self._state(sess, "running")

    def _fetch_apk(self, sess: _Session, cmd: dict[str, Any]) -> Path:
        url = self._cfg.web_url.rstrip("/") + str(cmd["apk_path"])
        root = self._cfg.workdir / sess.session_id
        root.mkdir(parents=True, exist_ok=True)
        sess.workdir = root
        dest = root / "app.apk"
        req = urllib.request.Request(url)
        if self._cfg.api_key:
            req.add_header("X-Api-Key", self._cfg.api_key)
        h = hashlib.sha256()
        with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as fh:
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                h.update(chunk)
                fh.write(chunk)
        if h.hexdigest() != cmd.get("apk_sha256"):
            dest.unlink(missing_ok=True)
            raise RuntimeError("the downloaded APK does not match the scan's hash")
        return dest

    def stop(self, sid: str) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in ("done", "error", "aborted"):
            return  # idempotent
        sess.stopping = True
        self._state(sess, "stopping")
        if sess.handle is not None:
            try:
                sess.handle.stop()
            except Exception as exc:
                log.warning("stop of %s raised: %s", sid, exc)
        self._end(sess, "done")

    def _set_paused(self, sid: str, paused: bool) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state not in ("running", "paused"):
            return
        sess.paused = paused
        if not paused and sess.paused_dropped:
            self._emit_raw(sess, {"kind": "runner.dropped", "source": "runner", "probe_id": None,
                                  "data": {"count": sess.paused_dropped, "reason": "paused"},
                                  "stack": [], "thread": None})
            sess.paused_dropped = 0
        self._state(sess, "paused" if paused else "running")

    # ── events ────────────────────────────────────────────────────────────────

    def _on_raw_event(self, sid: str, raw: dict[str, Any]) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in ("done", "error", "aborted", "stopping"):
            return
        if sess.paused:
            sess.paused_dropped += 1
            return
        dropped = int(raw.pop("dropped_before", 0) or 0)
        if dropped:
            self._emit_raw(sess, {"kind": "runner.dropped", "source": "runner", "probe_id": None,
                                  "data": {"count": dropped, "reason": "rate_limit"},
                                  "stack": [], "thread": None})
        self._emit_raw(sess, raw)

    def _emit_raw(self, sess: _Session, raw: dict[str, Any]) -> None:
        sess.seq += 1
        env = {
            "schema_version": 1, "session_id": sess.session_id, "seq": sess.seq,
            "ts_ms": int(time.time() * 1000), "source": raw.get("source", "frida"),
            "kind": raw.get("kind"), "probe_id": raw.get("probe_id"), "thread": raw.get("thread"),
            "stack": raw.get("stack") or [], "data": raw.get("data") or {},
            "severity_hint": raw.get("severity_hint"), "redacted": True,
        }
        try:
            validate_event(env)
        except InvalidEvent as exc:
            log.warning("dropping an invalid event from session %s: %s", sess.session_id, exc)
            return
        if len(self._pending) >= MAX_PENDING:
            self._pending.popitem(last=False)
            self._dropped_overflow += 1
        self._pending[(sess.session_id, env["seq"])] = env
        self._outbox({"type": "event", "event": env})

    # ── run end and state ─────────────────────────────────────────────────────

    def _on_run_end(self, sid: str, reason: str | None) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in ("done", "error", "aborted"):
            return
        if reason is None:
            self._end(sess, "done")
        else:
            self._end(sess, "error", reason)

    def _end(self, sess: _Session, state: str, error: str | None = None) -> None:
        sess.handle = None
        sess.error = error
        if sess.workdir is not None:
            (sess.workdir / "app.apk").unlink(missing_ok=True)
        self._state(sess, state)

    def _state(self, sess: _Session, state: str) -> None:
        sess.state = state
        self._outbox(self._state_msg(sess))

    @staticmethod
    def _state_msg(sess: _Session) -> dict[str, Any]:
        return {"type": "session_state", "session_id": sess.session_id, "state": sess.state,
                "error": sess.error}
