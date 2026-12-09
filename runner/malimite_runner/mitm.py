"""Runs mitmdump as a child process and turns its output into runner events.

The proxy listens on 127.0.0.1 only. The device reaches it through `adb reverse`, so nothing is
exposed on the host's network (PLAN.md 9). mitmdump is not bundled; it must be on PATH or named by
MALIMITE_MITMDUMP.
"""
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import traffic

log = logging.getLogger("malimite_runner")
ADDON = Path(__file__).with_name("mitm_addon.py")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MitmProxy:
    def __init__(self, confdir: Path, mitmdump: str = "mitmdump", popen: Callable[..., Any] = subprocess.Popen,
                 port: int | None = None, socks: bool = False, raw_secrets: bool = False):
        self._confdir = Path(confdir)
        self._mitmdump = mitmdump
        self._popen = popen
        self.port = port or free_port()
        # A second listener for Malimite Agent's packet tunnel; same proxy, same addon, same CA.
        self.socks_port: int | None = free_port() if socks else None
        self._raw_secrets = raw_secrets
        self._proc: Any = None
        self._thread: threading.Thread | None = None

    @property
    def ca_pem(self) -> Path:
        return self._confdir / "mitmproxy-ca-cert.pem"

    def start(self, emit: Callable[[dict[str, Any]], None], wait_s: float = 15.0) -> None:
        self._confdir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent) + os.pathsep + env.get("PYTHONPATH", "")
        if self._raw_secrets:
            env["MALIMITE_RAW_SECRETS"] = "1"
        else:
            env.pop("MALIMITE_RAW_SECRETS", None)
        modes = ["--mode", f"regular@{self.port}"]
        if self.socks_port:
            modes += ["--mode", f"socks5@{self.socks_port}"]
        cmd = [self._mitmdump, "-q", "--listen-host", "127.0.0.1", *modes, "--set", f"confdir={self._confdir}", "--set", "block_global=true", "-s", str(ADDON)]
        try:
            self._proc = self._popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env)
        except FileNotFoundError as exc:
            raise RuntimeError(f"mitmdump was not found ({self._mitmdump}); install mitmproxy "
                               "or set MALIMITE_MITMDUMP") from exc
        self._thread = threading.Thread(target=self._pump, args=(emit,), daemon=True)
        self._thread.start()
        deadline = time.time() + wait_s
        while time.time() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError("mitmdump exited during startup")
            if all(self._listening(p) for p in (self.port, self.socks_port) if p) and self.ca_pem.exists():
                return
            time.sleep(0.1)
        self.stop()
        raise RuntimeError("mitmdump did not start listening in time")

    @staticmethod
    def _listening(port: int) -> bool:
        with socket.socket() as s:
            s.settimeout(0.2)
            return s.connect_ex(("127.0.0.1", port)) == 0

    def _pump(self, emit: Callable[[dict[str, Any]], None]) -> None:
        for line in self._proc.stdout:
            event = traffic.decode_line(line.rstrip("\n"))
            if event is not None:
                emit(event)

    def stop(self) -> None:
        """Idempotent."""
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
