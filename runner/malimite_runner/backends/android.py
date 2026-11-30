"""Android backend: adb for device control, Frida for instrumentation.

Requirements on the device: adbd running as root (adb root works on emulators and userdebug builds),
and a frida-server binary whose version matches the Frida Python client. The binary is pushed once
per device and replaced when its SHA-256 changes. Probes run as separate Frida scripts; each one
receives the probe's own source, and the source is hashed and compared before it is loaded.
"""
import json
import logging
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .base import Backend, ProbeSpec, RunHandle

log = logging.getLogger("malimite_runner")

REMOTE_FRIDA = "/data/local/tmp/malimite-frida-server"
REMOTE_FRIDA_PROCESS = REMOTE_FRIDA.rsplit("/", 1)[-1]  # pidof matches the process name, which is the file name
REMOTE_FRIDA_PORT = 27042


class AndroidBackend(Backend):
    def __init__(self, adb: str = "adb", frida_server: str | None = None, adb_connect: list[str] | None = None,
                 external_port: int | None = None, java_bridge: str | None = None):
        self._adb = adb
        self._frida_server = Path(frida_server) if frida_server else None
        self._connect = list(adb_connect or [])
        self._ports: dict[str, int] = {}
        # External mode: frida-server is started by the operator and reached through a port the
        # operator forwarded with `adb forward tcp:<port> tcp:<port>`. The runner then does not
        # push, start, or forward anything, and does not remove the forward on stop.
        self._external_port = external_port
        # Frida 17 no longer provides the Java bridge as a global; it has to be part of the script.
        # Path to a bundle built by runner/tools/build-java-bridge.sh (see RUNNER.md).
        self._java_bridge = Path(java_bridge) if java_bridge else None

    # ── adb helpers ─────────────────────────────────────────────────────────────

    def _run(self, *args: str, timeout: float = 60.0) -> tuple[int, str]:
        proc = subprocess.run([self._adb, *args], capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")

    def _dev(self, serial: str, *args: str, timeout: float = 60.0) -> tuple[int, str]:
        return self._run("-s", serial, *args, timeout=timeout)

    # ── Backend ────────────────────────────────────────────────────────────────

    def list_devices(self) -> list[dict[str, Any]]:
        for target in self._connect:
            self._run("connect", target, timeout=10)
        _, out = self._run("devices", "-l")
        devices = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                model = next((p.split(":", 1)[1] for p in parts[2:] if p.startswith("model:")), parts[0])
                devices.append({"serial": parts[0], "label": model.replace("_", " "), "platform": "android"})
        return devices

    def prepare(self, serial: str, apk_path: str, package: str) -> None:
        if self._external_port is None:
            self._dev(serial, "root")  # fails on production builds; frida-server then fails below with a clear error
            self._ensure_frida_server(serial)
            self._forward(serial)
        _, out = self._dev(serial, "install", "-r", "-t", apk_path, timeout=300)
        if "Success" not in out:
            raise RuntimeError(f"adb install failed: {out.strip()[-300:]}")
        _, out = self._dev(serial, "shell", "pm", "path", package)
        if "package:" not in out:
            raise RuntimeError(f"{package} is not installed on the device after install")

    def _ensure_frida_server(self, serial: str) -> None:
        if self._frida_server is None or not self._frida_server.exists():
            raise RuntimeError("MALIMITE_FRIDA_SERVER does not point to a frida-server binary")
        import hashlib
        local_sha = hashlib.sha256(self._frida_server.read_bytes()).hexdigest()
        _, remote = self._dev(serial, "shell", f"sha256sum {REMOTE_FRIDA} 2>/dev/null")
        running = self._dev(serial, "shell", f"pidof {REMOTE_FRIDA_PROCESS}")[1].strip()
        if remote.split()[:1] == [local_sha] and running:
            return
        if running:
            self._dev(serial, "shell", "kill " + running.split()[0])
        self._dev(serial, "push", str(self._frida_server), REMOTE_FRIDA, timeout=300)
        self._dev(serial, "shell", f"chmod 755 {REMOTE_FRIDA}")
        self._dev(serial, "shell", f"sh -c '({REMOTE_FRIDA} -l 127.0.0.1:{REMOTE_FRIDA_PORT} >/dev/null 2>&1 &)'")
        for _ in range(20):
            time.sleep(0.25)
            if self._dev(serial, "shell", f"pidof {REMOTE_FRIDA_PROCESS}")[1].strip():
                return
        raise RuntimeError("frida-server did not start on the device (is adbd running as root?)")

    def _forward(self, serial: str) -> int:
        if serial not in self._ports:
            self._ports[serial] = 27200 + len(self._ports)
        port = self._ports[serial]
        self._dev(serial, "forward", f"tcp:{port}", f"tcp:{REMOTE_FRIDA_PORT}")
        return port

    def _unforward(self, serial: str) -> None:
        if self._external_port is not None:
            return  # the operator owns that forward
        port = self._ports.get(serial)
        if port is not None:
            self._dev(serial, "forward", "--remove", f"tcp:{port}")

    def open_run(self, serial: str, package: str, probes: list[ProbeSpec],
                 emit: Callable[[dict[str, Any]], None],
                 on_end: Callable[[str | None], None]) -> RunHandle:
        import frida  # imported here so the rest of the runner (and its tests) do not need Frida
        bridge = bridge_source(frida.__version__, self._java_bridge)
        for spec in probes:
            if not spec.verified():
                raise RuntimeError(f"probe {spec.pinned_id} does not match its pinned hash; refusing to load it")
        port = self._external_port if self._external_port is not None else self._ports[serial]
        device = frida.get_device_manager().add_remote_device(f"127.0.0.1:{port}")
        pid = device.spawn([package])
        session = device.attach(pid)
        # One script for the whole session. Loading several scripts into one Android process crashed the
        # app in testing, while one script with several probe bodies (each wrapped) ran cleanly.
        script = session.create_script(combined_script(probes, bridge))
        script.on("message", _message_handler(emit))
        script.load()
        run = _AndroidRun(self, serial, device, session, [script], on_end)
        session.on("detached", run._on_detached)
        device.resume(pid)
        return run


def bridge_source(frida_version: str, path: Path | None) -> str:
    """The Java bridge bundle to prepend. Frida 16 provides `Java` itself, so none is needed there.
    Frida 17 does not, so a bundle is required."""
    if int(frida_version.split(".")[0]) < 17:
        return ""
    if path is None or not path.exists():
        raise RuntimeError("Frida 17 has no built-in Java bridge: set MALIMITE_JAVA_BRIDGE to the bundle built by "
                           "runner/tools/build-java-bridge.sh (see docs/dynamic-analysis/RUNNER.md)")
    return path.read_text(encoding="utf-8")


def combined_script(probes: list[ProbeSpec], bridge: str = "") -> str:
    libs = {p.lib for p in probes}
    if len(libs) != 1:
        raise RuntimeError("all probes in a session must share the same helper library")
    parts = ([bridge] if bridge else []) + [libs.pop()]
    for spec in probes:
        opts = {"maxPerSec": int(spec.params.get("max_events_per_sec", 50))}
        parts.append("(function () {\nvar Malimite = makeMalimite(" + json.dumps(spec.pinned_id) + ", "
                     + json.dumps(opts) + ");\n" + spec.body + "\n})();")
    return "\n".join(parts)


def _message_handler(emit: Callable[[dict[str, Any]], None]):
    def handle(message: dict[str, Any], _data: Any) -> None:
        if message.get("type") == "send":
            payload = message.get("payload") or {}
            if payload.get("type") == "event" and isinstance(payload.get("event"), dict):
                ev = dict(payload["event"])  # probe_id was set by the helper inside the script
                ev["source"] = "frida"
                emit(ev)
        elif message.get("type") == "error":
            emit({"kind": "runtime.error", "source": "frida", "probe_id": None,
                  "data": {"description": str(message.get("description", ""))[:300]},
                  "stack": [], "thread": None})
    return handle


class _AndroidRun(RunHandle):
    def __init__(self, backend: AndroidBackend, serial: str, device, session, scripts, on_end):
        self._backend = backend
        self._serial = serial
        self._device = device
        self._session = session
        self._scripts = scripts
        self._on_end = on_end
        self._lock = threading.Lock()
        self._stopped = False
        self._ended = False

    def _on_detached(self, reason: str, *_: Any) -> None:
        self._finish(None if reason == "application-requested" else f"detached: {reason}")

    def _finish(self, reason: str | None) -> None:
        with self._lock:
            if self._ended:
                return
            self._ended = True
        self._on_end(reason)

    def pause(self) -> None:
        return  # the manager drops events while paused; nothing to do on the device

    def resume(self) -> None:
        return

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        for script in self._scripts:
            try:
                script.unload()
            except Exception:  # the process may already be gone
                pass
        try:
            self._session.detach()
        except Exception:
            pass
        self._backend._unforward(self._serial)
        self._finish(None)
