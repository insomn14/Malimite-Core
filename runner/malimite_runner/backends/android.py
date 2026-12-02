"""Android backend: adb for device control, Frida for instrumentation.

Requirements on the device: adbd running as root (adb root works on emulators and userdebug builds),
and a frida-server binary whose version matches the Frida Python client. The binary is pushed once
per device and replaced when its SHA-256 changes. Probes run as separate Frida scripts; each one
receives the probe's own source, and the source is hashed and compared before it is loaded.
"""
import json
import logging
import shlex
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .. import traffic
from .base import Backend, ProbeSpec, RunHandle

log = logging.getLogger("malimite_runner")

REMOTE_FRIDA = "/data/local/tmp/malimite-frida-server"
REMOTE_FRIDA_PROCESS = REMOTE_FRIDA.rsplit("/", 1)[-1]  # pidof matches the process name, which is the file name
REMOTE_FRIDA_PORT = 27042
TRAFFIC_DIR = "/data/local/tmp/malimite-ca"      # holds the CA store copy used for the system-CA overlay
USER_CA_FILE = "/sdcard/Download/malimite-mitm-ca.crt"
PROXY_PREFIX = "127.0.0.1:"
CA_MOUNT_POINTS = ("/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts")


class AndroidBackend(Backend):
    def __init__(self, adb: str = "adb", frida_server: str | None = None, adb_connect: list[str] | None = None,
                 external_port: int | None = None, java_bridge: str | None = None):
        self._adb = adb
        self._frida_server = Path(frida_server) if frida_server else None
        self._connect = list(adb_connect or [])
        self._ports: dict[str, int] = {}
        self._traffic_ports: dict[str, int] = {}
        self._root: dict[str, str | None] = {}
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
        if self._frida_server is None:
            return  # external mode: a frida-server the user started already listens on the device; attach fails clearly if not
        if not self._frida_server.exists():
            raise RuntimeError("MALIMITE_FRIDA_SERVER does not point to a frida-server binary")
        import hashlib
        local_sha = hashlib.sha256(self._frida_server.read_bytes()).hexdigest()
        _, remote = self._dev(serial, "shell", f"sha256sum {REMOTE_FRIDA} 2>/dev/null")
        running = self._dev(serial, "shell", f"pidof {REMOTE_FRIDA_PROCESS}")[1].strip()
        if remote.split()[:1] == [local_sha] and running:
            return
        if running:
            # Every copy, and with SIGKILL: a copy left from another version keeps running (it ignored SIGTERM on
            # an emulator) next to the new one.
            self._dev(serial, "shell", "kill -9 " + " ".join(running.split()))
            for _ in range(20):
                if not self._dev(serial, "shell", f"pidof {REMOTE_FRIDA_PROCESS}")[1].strip():
                    break
                time.sleep(0.1)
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

    # ── traffic capture (D2) ───────────────────────────────────────────────────

    def setup_traffic(self, serial: str, port: int, ca_pem: Path, system_ca: bool) -> list[str]:
        notes: list[str] = []
        try:
            rc, out = self._dev(serial, "reverse", f"tcp:{port}", f"tcp:{port}")
            if rc != 0:
                raise RuntimeError(f"adb reverse failed: {out.strip()[-200:]}")
            self._traffic_ports[serial] = port
            rc, out = self._dev(serial, "shell", "settings", "put", "global", "http_proxy", f"{PROXY_PREFIX}{port}")
            if rc != 0:
                raise RuntimeError(f"could not set the device proxy: {out.strip()[-200:]}")
            if system_ca:
                self._install_system_ca(serial, ca_pem)
                notes.append("proxy CA installed as a system CA until the session ends")
            else:
                self._dev(serial, "push", str(ca_pem), USER_CA_FILE)
                notes.append("proxy CA copied to Downloads/malimite-mitm-ca.crt; install it under "
                             "Settings > Security > Encryption & credentials. Apps that only trust "
                             "system CAs will still reject it. Use system CA mode on a rootable emulator.")
        except Exception:
            self.teardown_traffic(serial)  # never leave a half-configured device behind
            raise
        return notes

    def _root_mode(self, serial: str) -> str | None:
        """'adb' when adbd runs as root, 'su' when a su binary grants uid 0, None when neither does."""
        if serial not in self._root:
            self._dev(serial, "root")  # fails on production builds
            mode = None
            if "uid=0" in self._dev(serial, "shell", "id")[1]:
                mode = "adb"
            elif "uid=0" in self._dev(serial, "shell", "su", "-c", "id")[1]:
                mode = "su"
            self._root[serial] = mode
        return self._root[serial]

    def _root_shell(self, serial: str, script: str, timeout: float = 60.0) -> tuple[int, str]:
        if self._root_mode(serial) == "su":
            return self._dev(serial, "shell", "su", "-c", shlex.quote(script), timeout=timeout)
        return self._dev(serial, "shell", script, timeout=timeout)

    def _install_system_ca(self, serial: str, ca_pem: Path) -> None:
        name = ca_file_name(ca_pem)
        if self._root_mode(serial) is None:
            raise RuntimeError("system CA mode needs root on the device (adb root, or a working su). "
                               "Turn off 'Install the proxy CA as a system CA' and install the CA by hand instead.")
        self._dev(serial, "shell", f"mkdir -p {TRAFFIC_DIR}")
        rc, out = self._dev(serial, "push", str(ca_pem), f"{TRAFFIC_DIR}/{name}")
        if rc != 0:
            raise RuntimeError(f"could not push the CA: {out.strip()[-200:]}")
        rc, out = self._root_shell(serial, system_ca_script(name))
        if rc != 0:
            raise RuntimeError("system CA install failed: " + out.strip()[-200:])

    def app_uid(self, serial: str, package: str) -> int | None:
        _, out = self._dev(serial, "shell", "pm", "list", "packages", "-U", package, timeout=15)
        for line in out.splitlines():
            if line.strip().startswith(f"package:{package} "):
                tail = line.rsplit("uid:", 1)[-1].strip().split(",")[0]
                return int(tail) if tail.isdigit() else None
        return None

    def proxy_connections(self, serial: str, port: int) -> dict[int, int]:
        rc, out = self._root_shell(serial, "cat /proc/net/tcp /proc/net/tcp6", timeout=5)
        return traffic.parse_proxy_connections(out, port) if rc == 0 else {}

    def teardown_traffic(self, serial: str) -> list[str]:
        failed: list[str] = []
        steps = [("clear the device proxy", ("shell", "settings", "put", "global", "http_proxy", ":0"))]
        port = self._traffic_ports.pop(serial, None)
        steps.append(("remove the adb reverse", ("reverse", "--remove", f"tcp:{port}") if port
                      else ("reverse", "--remove-all")))
        steps.append(("remove the system CA overlay", None))
        steps.append(("remove the user CA file", ("shell", f"rm -f {USER_CA_FILE}")))
        for label, args in steps:
            try:
                if args is None:
                    rc, out = self._root_shell(serial, system_ca_teardown_script(), timeout=30)
                else:
                    rc, out = self._dev(serial, *args, timeout=30)
            except Exception as exc:  # the device may be gone; keep going
                failed.append(f"{label}: {exc}")
                continue
            if rc != 0:
                failed.append(f"{label}: {out.strip()[-120:]}")
        self._dev(serial, "shell", "settings", "delete", "global", "http_proxy")
        return failed

    def reconcile_traffic(self, serial: str) -> bool:
        _, proxy = self._dev(serial, "shell", "settings", "get", "global", "http_proxy")
        _, leftover = self._dev(serial, "shell", f"[ -d {TRAFFIC_DIR} ] && echo yes")
        if proxy.strip().startswith(PROXY_PREFIX) or "yes" in leftover:
            self.teardown_traffic(serial)
            return True
        return False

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


def ca_file_name(ca_pem: Path) -> str:
    """Android looks a CA up by the old-style subject hash: <hash>.0"""
    proc = subprocess.run(["openssl", "x509", "-subject_hash_old", "-in", str(ca_pem), "-noout"],
                          capture_output=True, text=True, timeout=15)
    first = (proc.stdout or "").split()
    if proc.returncode != 0 or not first:
        raise RuntimeError("openssl could not compute the CA hash: " + (proc.stderr or "").strip()[:200])
    return first[0] + ".0"


# Every mount namespace that may run the app: zygote, and its children (system_server, app processes and the
# pre-forked USAP pool, which keep the namespace they had before the CA was mounted).
_ZYGOTE_NS_PIDS = "for z in $(pidof zygote64 zygote 2>/dev/null); do for pid in $z $(pgrep -P $z 2>/dev/null); do "


def system_ca_script(ca_name: str) -> str:
    """Root shell script: copy the current CA store, add ours, and bind-mount the copy over the system
    store, and over the conscrypt APEX store in the init namespace and in every zygote-derived namespace
    (Android 14+ reads the APEX one). Nothing on the system partition is modified; a reboot or
    teardown_traffic removes it."""
    q = TRAFFIC_DIR
    apex = "/apex/com.android.conscrypt/cacerts"
    return (
        "set -e; "
        f"SRC=/system/etc/security/cacerts; [ -d {apex} ] && SRC={apex}; "
        f"mkdir -p {q}/store; cp $SRC/* {q}/store/; cp {q}/{ca_name} {q}/store/{ca_name}; "
        f"chmod 644 {q}/store/*; chown root:root {q}/store/*; chcon u:object_r:system_file:s0 {q}/store/* 2>/dev/null || true; "
        f"mount --bind {q}/store /system/etc/security/cacerts; "
        f"if [ -d {apex} ]; then "
        f"[ -e {apex}/{ca_name} ] || mount --bind {q}/store {apex}; "
        + _ZYGOTE_NS_PIDS +
        f"nsenter --mount=/proc/$pid/ns/mnt -- /bin/sh -c '[ -e {apex}/{ca_name} ] || /bin/mount --bind {q}/store {apex}' 2>/dev/null || true; "
        "done; done; fi"
    )


def system_ca_teardown_script() -> str:
    apex = "/apex/com.android.conscrypt/cacerts"
    return (
        f"if [ -d {TRAFFIC_DIR} ]; then "
        + _ZYGOTE_NS_PIDS +
        f"nsenter --mount=/proc/$pid/ns/mnt -- /bin/sh -c '/bin/umount -l {apex}; /bin/umount -l {apex}' 2>/dev/null || true; "
        "done; done; "
        f"umount -l {apex} 2>/dev/null || true; umount -l {apex} 2>/dev/null || true; "
        "umount -l /system/etc/security/cacerts 2>/dev/null || true; "
        f"rm -rf {TRAFFIC_DIR}; fi"
    )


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
