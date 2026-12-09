"""Android backend: adb for device control, Frida for instrumentation.

Requirements on the device: adbd running as root (adb root works on emulators and userdebug builds) or a working su,
and a frida-server: pushed from MALIMITE_FRIDA_SERVER, copied from the Malimite Agent app, or started by the operator.
The binary is copied once per device and replaced when its SHA-256 changes. Frida runs in a worker process with the
pool client of the frida-server's version (frida_pool.py, frida_worker.py); the probe sources are hashed and compared
before they are loaded.
"""
import base64
import json
import logging
import os
import re
import secrets
import shlex
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from .. import frida_pool, frida_worker, logcat, traffic
from .base import Backend, ProbeSpec, RunHandle

log = logging.getLogger("malimite_runner")

REMOTE_FRIDA = "/data/local/tmp/malimite-frida-server"
REMOTE_FRIDA_PORT = 27042
TRAFFIC_DIR = "/data/local/tmp/malimite-ca"      # holds the CA store copy used for the system-CA overlay
USER_CA_FILE = "/sdcard/Download/malimite-mitm-ca.crt"
PROXY_PREFIX = "127.0.0.1:"
# Malimite Agent (github.com/insomn14/malimite-android): when installed, only the app under test is routed to the
# proxy, through the agent's per-app VPN, instead of the device-wide http_proxy setting.
AGENT_PACKAGE = "io.malimite.agent"
AGENT_CONTROL = f"{AGENT_PACKAGE}/.ControlActivity"
# The agent's status, read from its ContentProvider (0.3.0+): readable only with android.permission.DUMP (the adb
# shell), and answered only by the app that owns the authority, unlike a logcat line any app can write.
AGENT_STATUS_AUTHORITY = f"{AGENT_PACKAGE}.status"
AGENT_STATUS_URI = f"content://{AGENT_STATUS_AUTHORITY}/status"
# `dumpsys package io.malimite.agent` lists the authorities that package owns, and the provider class behind each.
AGENT_PROVIDER_OWNED = re.compile(rf"\[{re.escape(AGENT_STATUS_AUTHORITY)}\]:\s*\n\s*Provider\{{\S+ "
                                  rf"{re.escape(AGENT_PACKAGE)}/\.StatusProvider\}}")
AGENT_WAIT = 6.0
# A frida-server the user downloaded in the agent (official, or a third-party build). A fixed path in the app's private
# storage, read as root: never a path from the agent's status line, which any app can forge in logcat.
AGENT_FRIDA_DOWNLOADED = f"/data/data/{AGENT_PACKAGE}/files/frida/frida-server"
CA_MOUNT_POINTS = ("/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts")
UNKNOWN = "unknown"
NO_FRIDA_SERVER = "This device has no frida-server. Install one in Malimite Agent › Frida server"
# pm/adb install refusing an update signed with another key than the copy already on the device.
SIGNATURE_MISMATCH = re.compile(r"INSTALL_FAILED_UPDATE_INCOMPATIBLE|signatures do not match", re.I)


def signature_mismatch_text(package: str) -> str:
    """What happened and what to do, for an install refused with INSTALL_FAILED_UPDATE_INCOMPATIBLE."""
    return (f"INSTALL_FAILED_UPDATE_INCOMPATIBLE: the device already has {package} signed with a different key, so "
            "this build cannot be installed over it. Start the session again with \"Replace an install signed with "
            f"another key\" (it uninstalls {package} first and deletes its data on the device), or uninstall "
            f"{package} from the device yourself.")
PROBE_TIMEOUT = 5.0     # per adb call while gathering device info; a device that does not answer is reported unknown
PROBE_DEADLINE = 20.0   # for all the calls on one device together
INFO_TTL = 30.0         # seconds a device's info is reused (hello and reconcile list devices back to back)
ROOT_WAIT = 10.0        # wait for adbd to come back after `adb root` restarted it
FRIDA_NAMES = ("frida-server", "re.frida.server", "malimite-frida-")  # ps NAME prefixes of a frida-server
# Device ABI -> the arch suffix of frida-server release files (frida-server-<version>-android-<arch>).
FRIDA_ARCH = {"arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm", "x86_64": "x86_64", "x86": "x86"}


class AndroidBackend(Backend):
    def __init__(self, adb: str = "adb", frida_server: str | None = None, adb_connect: list[str] | None = None,
                 external_port: int | None = None, java_bridge: str | None = None,
                 server_port: int | None = None, serials: list[str] | None = None):
        self._adb = adb
        # MALIMITE_SERIALS: the only devices this runner lists, probes, or runs sessions on (empty: all of them).
        self._serials = frozenset(serials or ())
        self._skipped: set[str] = set()  # serials already logged as skipped
        # Device port of the managed frida-server (MALIMITE_FRIDA_SERVER_PORT): another port than 27042 leaves a
        # frida-server someone else runs there alone. Malimite Agent's own port, when its server is used, wins.
        self._server_port = server_port or REMOTE_FRIDA_PORT
        self._frida_server = Path(frida_server) if frida_server else None
        self._connect = list(adb_connect or [])
        self._ports: dict[str, int] = {}
        self._traffic_ports: dict[str, list[int]] = {}
        # http_proxy before setup_traffic changed it, restored by teardown_traffic (None: it was not set).
        self._orig_proxy: dict[str, str | None] = {}
        self._frida_port: dict[str, int] = {}  # the port Malimite Agent's frida-server is set to, per serial
        self._server_version: dict[str, str] = {}  # version of the frida-server prepare() started, when it knows it
        self._agent_frida_version: dict[str, str] = {}  # the version Malimite Agent's status gives its frida-server
        self._agent_vpn: set[str] = set()  # serials whose traffic goes through the Malimite Agent VPN
        self._agent_verified: dict[str, bool] = {}  # False: the last status came from logcat (an agent before 0.3.0)
        # The frida-server this runner started, per serial: (its pids, its token or None, started for attach).
        self._started: dict[str, tuple[str, str | None, bool]] = {}
        self._guarded: set[str] = set()  # serials with this process's iptables guard (GUARD_CHAIN) on
        self._guard: dict[str, tuple[str, str]] = {}  # the last session's (frida_guard, frida_guard_reason)
        self._root: dict[str, str | None] = {}
        self._info: dict[str, tuple[float, dict[str, Any]]] = {}  # device_info() cache: (monotonic time, info)
        self._props: dict[str, dict[str, str]] = {}  # getprop output, per serial
        self._info_locks: dict[str, threading.Lock] = {}  # hello and prepare run in different worker threads
        # Last `su -c id` answer per device (True: uid 0). Kept until prepare(): on Magisk or KernelSU without a
        # shell grant, every su call can show a prompt and block, so the listing does not repeat it.
        self._su_ok: dict[str, bool] = {}
        # External mode: frida-server is started by the operator and reached through a port the
        # operator forwarded with `adb forward tcp:<port> tcp:<port>`. The runner then does not
        # push, start, or forward anything, and does not remove the forward on stop.
        self._external_port = external_port
        # Frida 17 no longer provides the Java bridge as a global; it has to be part of the script.
        # Path to a bundle built by runner/tools/build-java-bridge.sh (see RUNNER.md).
        self._java_bridge = Path(java_bridge) if java_bridge else None

    # ── adb helpers ─────────────────────────────────────────────────────────────

    def _run(self, *args: str, timeout: float = 60.0, input: str | None = None) -> tuple[int, str]:
        # stdin is the token's way in (input) or nothing: never the runner's own stdin.
        proc = subprocess.run([self._adb, *args], capture_output=True, text=True, timeout=timeout,
                              input=input if input is not None else "")
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")

    def _dev(self, serial: str, *args: str, timeout: float = 60.0, input: str | None = None) -> tuple[int, str]:
        return self._run("-s", serial, *args, timeout=timeout, input=input)

    # ── Backend ────────────────────────────────────────────────────────────────

    def list_devices(self) -> list[dict[str, Any]]:
        for target in self._connect:
            self._run("connect", target, timeout=10)
        _, out = self._run("devices", "-l")
        devices = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device" and not self._allowed(parts[0]):
                if parts[0] not in self._skipped:
                    self._skipped.add(parts[0])
                    log.info("skipping device %s: not in MALIMITE_SERIALS", parts[0])
                continue
            if len(parts) >= 2 and parts[1] == "device":
                model = next((p.split(":", 1)[1] for p in parts[2:] if p.startswith("model:")), parts[0])
                devices.append({"serial": parts[0], "label": model.replace("_", " "), "platform": "android"})
        if devices:
            with ThreadPoolExecutor(max_workers=min(4, len(devices))) as pool:  # one slow device must not delay the rest
                for dev, info in zip(devices, pool.map(self.device_info, [d["serial"] for d in devices])):
                    dev.update(info)
        return devices

    # ── device info for the hello payload (PROTOCOL.md section 4) ──────────────

    def device_info(self, serial: str, fresh: bool = False) -> dict[str, Any]:
        """Android version, ABI, root, and frida-server state; every failure is 'unknown'. Reused for INFO_TTL
        seconds, so a device that was still booting or has rebooted is seen again on a later listing.
        Passive: it never runs `adb root` and never touches the root cache the session path uses."""
        with self._info_locks.setdefault(serial, threading.Lock()):
            cached = self._info.get(serial)
            if fresh or cached is None or time.monotonic() - cached[0] > INFO_TTL:
                cached = (time.monotonic(), self._probe_device(serial))
                self._info[serial] = cached
            cached[1].update(self._guard_fields(serial, cached[1]))  # a session may have changed it since
            return cached[1]

    def _probe_device(self, serial: str) -> dict[str, Any]:
        info: dict[str, Any] = {"adb_ok": False, "android_version": UNKNOWN, "sdk": UNKNOWN, "abi": UNKNOWN,
                                "root": UNKNOWN, "frida_server": UNKNOWN, "frida_server_binary": None,
                                "frida_server_binary_error": None, "agent_version": None, "agent_modes": None,
                                "agent_status_verified": None}
        deadline = time.monotonic() + PROBE_DEADLINE
        # The frida-server a session would use: the managed binary or Malimite Agent's, else the one running now.
        target: str | None = None

        def adb(*args: str) -> tuple[int, str]:
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired("adb", PROBE_DEADLINE)
            return self._dev(serial, *args, timeout=min(PROBE_TIMEOUT, left))

        props: dict[str, str] = {}
        try:  # every step after the first failure to answer is skipped: the device would only time out again
            rc, out = adb("shell", "getprop")
            props = parse_getprop(out) if rc == 0 else {}
            if not props:
                info.update(frida_pool.client_info(UNKNOWN))
                return info
            self._props[serial] = props
            info.update(adb_ok=True, android_version=props.get("ro.build.version.release") or UNKNOWN,
                        sdk=props.get("ro.build.version.sdk") or UNKNOWN, abi=props.get("ro.product.cpu.abi") or UNKNOWN)
            if "uid=0" in adb("shell", "id")[1]:
                info["root"] = "adb"
            elif self._su_answer(serial, adb):
                info["root"] = "su"
            elif props.get("ro.debuggable") == "1" and props.get("ro.build.type") != "user":
                info["root"] = "adb-available"  # adbd is not root now, but `adb root` would work (emulator, userdebug)
            else:
                info["root"] = "none"
            # Malimite Agent: what it can do for a session. One status read serves the frida-server check too.
            probe = self._agent_probe(serial, adb)
            if probe is not None:
                status = probe[1]
                info["agent_version"] = str(status.get("agent_version") or UNKNOWN)[:20]
                info["agent_status_verified"] = self._agent_verified.get(serial, False)
                modes = status.get("modes")
                info["agent_modes"] = [m for m in ("proxy", "tunnel") if m in modes] if isinstance(modes, list) \
                    else ["proxy"]  # 0.1.0 reports no modes and only knows the proxy mode
            if self._frida_server is None and self._external_port is None:
                path, note = self._agent_frida(serial, adb, probe)
                info["frida_server_binary" if path else "frida_server_binary_error"] = note
                if path:
                    target = self._agent_frida_version[serial]
            info["frida_server"] = self._running_frida_version(adb, info["root"])
        except (subprocess.SubprocessError, OSError):
            pass
        running = info["frida_server"] if re.fullmatch(r"\d+\.\d+\.\d+", info["frida_server"]) else None
        if self._frida_server is not None and self._external_port is None:
            try:
                binary = pick_frida_server(self._frida_server, props.get("ro.product.cpu.abi"), running,
                                           frida_pool.available())
                info["frida_server_binary"] = binary.name
                target = binary_version(binary)
            except RuntimeError as exc:
                info["frida_server_binary_error"] = str(exc)
        info.update(frida_pool.client_info(target or info["frida_server"]))
        return info

    def _su_answer(self, serial: str, adb: Callable[..., tuple[int, str]]) -> bool:
        if serial not in self._su_ok:
            self._su_ok[serial] = "uid=0" in adb("shell", "su", "-c", "id")[1]
        return self._su_ok[serial]

    def _forget_info(self, serial: str) -> None:
        with self._info_locks.setdefault(serial, threading.Lock()):
            self._info.pop(serial, None)

    @staticmethod
    def _running_frida_version(adb: Callable[..., tuple[int, str]], root: str) -> str:
        """'none' when no frida-server runs, the version a running one reports, or 'unknown'. Reading another
        root process's binary needs uid 0, so without adb or su root a running server is 'unknown'."""
        rc, out = adb("shell", "ps", "-A", "-o", "PID,NAME")
        if rc != 0:
            return UNKNOWN
        pids = frida_pids(out)
        if not pids:
            return "none"
        if root not in ("adb", "su"):
            return UNKNOWN
        for pid in pids:
            cmd = f"/proc/{pid}/exe --version"
            rc, out = adb("shell", "su", "-c", shlex.quote(cmd)) if root == "su" else adb("shell", cmd)
            version = out.strip().splitlines()[0].strip() if rc == 0 and out.strip() else ""
            if re.fullmatch(r"\d+\.\d+\.\d+", version):
                return version
        return UNKNOWN

    def _allowed(self, serial: str) -> bool:
        return not self._serials or serial in self._serials

    def prepare(self, serial: str, apk_path: str, package: str, start: dict[str, Any] | None = None,
                cancel: threading.Event | None = None) -> None:
        if not self._allowed(serial):
            raise RuntimeError(f"device {serial} is not in this runner's MALIMITE_SERIALS")
        self._root.pop(serial, None)  # the device may have rebooted since the last session; check root again
        self._su_ok.pop(serial, None)
        self._server_version.pop(serial, None)
        if self._external_port is None:
            # adb root, and wait while adbd restarts. Fails on production builds; frida-server then fails below
            # with a clear error.
            self._root_mode(serial)
            self._ensure_frida_server(serial)
            self._forward(serial)
        reinstall = (start or {}).get("reinstall") is True
        skip_if_installed = bool((start or {}).get("skip_if_installed")) and not reinstall
        if skip_if_installed:
            _, existing = self._dev(serial, "shell", "pm", "path", package)
            if "package:" in existing:
                return
        if reinstall:
            # The tester agreed to lose the app's data (consent). Only the package under test; when it is not
            # installed adb answers a Failure line, which is fine: the install below says whether it worked.
            self._dev(serial, "uninstall", package, timeout=120)
        _, out = self._dev(serial, "install", "-r", "-t", apk_path, timeout=300)
        if "Success" not in out:
            if SIGNATURE_MISMATCH.search(out):
                raise RuntimeError(signature_mismatch_text(package))
            raise RuntimeError(f"adb install failed: {out.strip()[-300:]}")
        _, out = self._dev(serial, "shell", "pm", "path", package)
        if "package:" not in out:
            raise RuntimeError(f"{package} is not installed on the device after install")

    def _ensure_frida_server(self, serial: str) -> None:
        if self._frida_server is None:
            agent_path, note = self._agent_frida(serial)
            if agent_path is None:
                # Neither MALIMITE_FRIDA_SERVER nor a matching agent: a frida-server the user started must listen on
                # the device already; attach fails clearly if not.
                log.info("frida-server is not managed on %s: %s", serial, note or "MALIMITE_FRIDA_SERVER is not set "
                         "and Malimite Agent is not installed")
                self._started.pop(serial, None)  # not ours: no token
                return
            log.info("frida-server on %s: %s", serial, note)
            claimed = self._agent_frida_version[serial]
            if agent_path == AGENT_FRIDA_DOWNLOADED:
                # The status line that named this version can be forged: ask the binary itself, as root. The pool
                # client is chosen by this version, so it must be the real one.
                _, real = self._root_shell(serial, f"{agent_path} --version", timeout=30)
                real = (real.strip().splitlines()[-1:] or [""])[0]
                if real != claimed:
                    raise RuntimeError(f"the frida-server downloaded in Malimite Agent reports version "
                                       f"{real[:40] or 'nothing'}, but Malimite Agent said {claimed[:20]}")
            self._server_version[serial] = claimed
            # As root: a downloaded file is in the app's private storage.
            _, out = self._root_shell(serial, f"sha256sum {shlex.quote(agent_path)}")
            local_sha = out.split()[0] if re.match(r"[0-9a-f]{64}\s", out) else "?"
        else:
            abi = running = None
            if not self._frida_server.is_file():  # a directory: the device ABI and the running version pick the file
                if serial not in self._props:  # the listing could not read it; try once more
                    self.device_info(serial, fresh=True)
                abi = self._props.get(serial, {}).get("ro.product.cpu.abi")
                running = self._running_frida_version(lambda *a: self._dev(serial, *a, timeout=15),
                                                      self._root_mode(serial) or "none")
            binary = pick_frida_server(self._frida_server, abi, running, frida_pool.available())
            if binary_version(binary):
                self._server_version[serial] = binary_version(binary)
            import hashlib
            local_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        # On another port the file (and so the process name) is its own: Malimite Agent starts its frida-server as
        # REMOTE_FRIDA on 27042, and that copy must be neither replaced nor killed here.
        path = REMOTE_FRIDA if self._server_port == REMOTE_FRIDA_PORT else f"{REMOTE_FRIDA}-{self._server_port}"
        name = path.rsplit("/", 1)[-1]
        _, remote = self._dev(serial, "shell", f"sha256sum {path} 2>/dev/null")
        running = self._dev(serial, "shell", f"pidof {name}")[1].strip()
        port = self._frida_port.get(serial, self._server_port)
        attach = not spawn_wanted(self._props.get(serial, {}).get("ro.build.version.sdk"))
        # Kept only when this runner started that very process (same pids, flags): only then is its token known.
        started = self._started.pop(serial, None)
        if remote.split()[:1] == [local_sha] and running and started and started[0] == running \
                and started[2] == attach and self._listening(serial, port):
            self._started[serial] = started
            return
        if running:
            # Every copy, and with SIGKILL: a copy left from another version keeps running (it ignored SIGTERM on
            # an emulator) next to the new one.
            self._root_shell(serial, "kill -9 " + " ".join(running.split()))
            for _ in range(20):
                if not self._dev(serial, "shell", f"pidof {name}")[1].strip():
                    break
                time.sleep(0.1)
        self._forget_info(serial)  # the running frida-server changes; gather it again on the next listing
        if self._frida_server is None:
            # Copied rather than run in place, so the process keeps the name the runner looks for and kills, and its
            # path does not change when the agent is updated. As root: a copy the app started with su is root's.
            rc, out = self._root_shell(serial, f"cp {shlex.quote(agent_path)} {path}", timeout=120)
            what = "copy the Malimite Agent frida-server"
        else:
            rc, out = self._dev(serial, "push", str(binary), path, timeout=300)
            what = f"push {binary.name}"
        if rc != 0:
            raise RuntimeError(f"could not {what} to the device: {out.strip()[-200:]}")
        self._dev(serial, "shell", f"chmod 755 {path}")
        _, help_text = self._root_shell(serial, f"{path} --help 2>&1", timeout=30)
        # A per-start token: any app on the device can reach 127.0.0.1:<port>. It goes in on stdin, so it is on no
        # command line of the runner host, adb or su; frida-server's own argv is root's, hidden from apps
        # (/proc is hidepid=2 since Android 7). A fork without --token gets the iptables guard only.
        token = secrets.token_urlsafe(24) if "--token=" in help_text else None
        cmd = f"{path} -l 127.0.0.1:{port}{server_flags(help_text, attach)}"
        if token:
            self._root_shell(serial, f'read -r t; ({cmd} --token="$t" </dev/null >/dev/null 2>&1 &)',
                             input=token + "\n")
        else:
            self._root_shell(serial, f"({cmd} </dev/null >/dev/null 2>&1 &)")
        for _ in range(20):
            time.sleep(0.25)
            pids = self._dev(serial, "shell", f"pidof {name}")[1].strip()
            if pids:
                self._started[serial] = (pids, token, attach)
                return
        raise RuntimeError("frida-server did not start on the device (is adbd running as root?)")

    def _forward(self, serial: str) -> int:
        if serial not in self._ports:
            self._ports[serial] = 27200 + len(self._ports)
        port = self._ports[serial]
        self._dev(serial, "forward", f"tcp:{port}", f"tcp:{self._frida_port.get(serial, self._server_port)}")
        return port

    def _listening(self, serial: str, port: int) -> bool:
        """Something listens on 127.0.0.1:port (or any address) on the device: state 0A in /proc/net/tcp*."""
        rc, out = self._root_shell(serial, "cat /proc/net/tcp /proc/net/tcp6", timeout=10)
        return rc == 0 and any(len(f) > 3 and f[1].endswith(f":{port:04X}") and f[3] == "0A"
                               for f in (line.split() for line in out.splitlines()))

    def _unforward(self, serial: str) -> None:
        if self._external_port is not None:
            return  # the operator owns that forward
        port = self._ports.get(serial)
        if port is not None:
            self._dev(serial, "forward", "--remove", f"tcp:{port}")

    # ── traffic capture (D2) ───────────────────────────────────────────────────

    def setup_traffic(self, serial: str, port: int, ca_pem: Path, system_ca: bool,
                      package: str | None = None, socks_port: int | None = None) -> list[str]:
        notes: list[str] = []
        try:
            self._traffic_ports[serial] = []
            for p in (port, socks_port):
                if p:
                    rc, out = self._dev(serial, "reverse", f"tcp:{p}", f"tcp:{p}")
                    if rc != 0:
                        raise RuntimeError(f"adb reverse failed: {out.strip()[-200:]}")
                    self._traffic_ports[serial].append(p)
            if package and self._agent_installed(serial):
                if socks_port and "tunnel" not in ((self._agent_status(serial) or {}).get("modes") or []):
                    notes.append("this Malimite Agent cannot tunnel all traffic; update it. Only apps that use "
                                 "the system proxy are captured")
                    socks_port = None
                self._agent_start(serial, port, package, ca_pem, socks_port)
                notes.append(f"all of {package}'s TCP traffic is tunnelled to the proxy by the Malimite Agent VPN"
                             if socks_port else
                             f"only {package} is routed to the proxy, through the Malimite Agent VPN; "
                             "the device-wide proxy setting is not touched")
            else:
                rc, out = self._dev(serial, "shell", "settings", "get", "global", "http_proxy")
                out = out.strip()
                self._orig_proxy[serial] = out if rc == 0 and out and out != "null" else None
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

    # ── Malimite Agent ─────────────────────────────────────────────────────────

    def _agent_installed(self, serial: str) -> bool:
        rc, out = self._dev(serial, "shell", "pm", "path", AGENT_PACKAGE, timeout=15)
        return rc == 0 and "package:" in out

    def _agent_status(self, serial: str) -> dict[str, Any] | None:
        """The agent's current status (see read_agent_status)."""
        return self._read_agent_status(serial, lambda *a: self._dev(serial, *a, timeout=15))

    def _read_agent_status(self, serial: str, adb: Callable[..., tuple[int, str]]) -> dict[str, Any] | None:
        status, self._agent_verified[serial] = read_agent_status(adb)
        return status

    def _agent_probe(self, serial: str, adb: Callable[..., tuple[int, str]] | None = None
                     ) -> tuple[str, dict[str, Any]] | None:
        """(the agent's install dir, its status) when Malimite Agent is installed, else None."""
        adb = adb or (lambda *a: self._dev(serial, *a, timeout=15))
        rc, out = adb("shell", "pm", "path", AGENT_PACKAGE)
        apk = next((line[len("package:"):].strip() for line in out.splitlines() if line.startswith("package:")), "")
        if rc != 0 or not apk.endswith("/base.apk"):
            return None
        return apk[:-len("/base.apk")], self._read_agent_status(serial, adb) or {}

    def _agent_frida(self, serial: str, adb: Callable[..., tuple[int, str]] | None = None,
                     probe: tuple[str, dict[str, Any]] | None | bool = False) -> tuple[str | None, str | None]:
        """The device path of Malimite Agent's frida-server, and a note for preflight: the source, or why it cannot be
        used (None: the agent is not installed). The session's Frida client is picked by its version. A frida-server
        the user downloaded in the agent wins over one bundled in the APK. The path is fixed or built from `pm path`,
        never taken from the status line, which any app could write to logcat; _ensure_frida_server checks the
        downloaded file's real version as root before running it."""
        if probe is False:
            probe = self._agent_probe(serial, adb)
        if probe is None:
            return None, None
        apk_dir, status = probe
        frida = status.get("frida")
        if not isinstance(frida, dict) or not frida.get("version"):
            return None, "Malimite Agent has no frida-server yet; get one in the app (Frida server › Get)"
        version = str(frida["version"])[:20]
        if not frida_pool.VERSION_RE.fullmatch(version):
            return None, f"Malimite Agent reports frida-server version {version!r}, which is not a release version"
        self._agent_frida_version[serial] = version
        # The user picks the port in the app. Only a number in range is taken from the (forgeable) status line: a
        # wrong one makes attach fail, nothing worse.
        port = frida.get("port")
        self._frida_port[serial] = port if isinstance(port, int) and not isinstance(port, bool) and \
            1024 <= port <= 65535 else REMOTE_FRIDA_PORT
        on = "" if self._frida_port[serial] == REMOTE_FRIDA_PORT else f" on port {self._frida_port[serial]}"
        if frida.get("downloaded") is True:
            source = re.sub(r"[^\w .()/-]", "", str(frida.get("source") or "a release"))[:40]
            return AGENT_FRIDA_DOWNLOADED, f"frida-server {version} from Malimite Agent ({source}){on}"
        arch = FRIDA_ARCH.get(str(frida.get("abi")))  # the ABI the package manager installed; also names the lib dir
        if arch is None:
            return None, "Malimite Agent reported no known ABI for its frida-server"
        return f"{apk_dir}/lib/{arch}/libfrida-server.so", f"frida-server {version} from Malimite Agent{on}"

    def _agent_start(self, serial: str, port: int, package: str, ca_pem: Path, socks_port: int | None = None) -> None:
        self._agent_vpn.add(serial)  # before starting, so a half-started VPN is still stopped by teardown
        # A test device must not wait for a human to accept the VPN dialog; the session's consent covers this.
        self._dev(serial, "shell", "appops", "set", AGENT_PACKAGE, "ACTIVATE_VPN", "allow")
        ca_b64 = base64.b64encode(ca_der(ca_pem)).decode()
        mode = ["--es", "mode", "tunnel", "--es", "socks", f"{PROXY_PREFIX}{socks_port}"] if socks_port else []
        rc, out = self._dev(serial, "shell", "am", "start", "-W", "-n", AGENT_CONTROL, "--es", "cmd", "start",
                            "--es", "proxy", f"{PROXY_PREFIX}{port}", "--es", "package", package, *mode,
                            "--es", "ca", ca_b64, timeout=20)
        if rc != 0 or "Error" in out:
            raise RuntimeError(f"Malimite Agent did not accept the start command: {out.strip()[-200:]}")
        deadline = time.monotonic() + AGENT_WAIT
        status = None
        while time.monotonic() < deadline:
            status = self._agent_status(serial)
            vpn = (status or {}).get("vpn") or {}
            if vpn.get("active") and vpn.get("package") == package and vpn.get("proxy") == f"{PROXY_PREFIX}{port}" \
                    and vpn.get("mode", "proxy") == ("tunnel" if socks_port else "proxy"):
                return
            if vpn.get("error"):
                break
            time.sleep(0.5)
        err = ((status or {}).get("vpn") or {}).get("error") or "no confirmation from the app"
        raise RuntimeError(f"Malimite Agent VPN did not start: {err}")

    def _agent_stop(self, serial: str) -> tuple[int, str]:
        return self._dev(serial, "shell", "am", "start", "-W", "-n", AGENT_CONTROL, "--es", "cmd", "stop", timeout=20)

    def _root_mode(self, serial: str) -> str | None:
        """'adb' when adbd runs as root, 'su' when a su binary grants uid 0, None when neither does.
        Managed mode runs `adb root` first. External mode never does: restarting adbd drops the operator's forward."""
        if serial not in self._root:
            out = self._dev(serial, "root")[1] if self._external_port is None else ""  # root fails on production builds
            if "restarting" in out:  # adbd restarts as root; wait for it, but not for an unplugged device
                try:
                    self._dev(serial, "wait-for-device", timeout=ROOT_WAIT)
                except subprocess.TimeoutExpired:
                    pass
            mode = None
            if "uid=0" in self._dev(serial, "shell", "id")[1]:
                mode = "adb"
            elif "uid=0" in self._dev(serial, "shell", "su", "-c", "id")[1]:
                mode = "su"
            self._root[serial] = mode
        return self._root[serial]

    def _root_shell(self, serial: str, script: str, timeout: float = 60.0,
                    input: str | None = None) -> tuple[int, str]:
        if self._root_mode(serial) == "su":
            return self._dev(serial, "shell", "su", "-c", shlex.quote(script), timeout=timeout, input=input)
        return self._dev(serial, "shell", script, timeout=timeout, input=input)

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
        ports = self._traffic_ports.pop(serial, None)
        # A session that went through the agent never touched http_proxy. Without a session (reconcile) the runner
        # cannot know the original value, so it clears the setting.
        touched = serial in self._orig_proxy or ports is None
        orig = self._orig_proxy.pop(serial, None)
        steps = [("clear the device proxy", ("shell", "settings", "put", "global", "http_proxy", orig or ":0"))
                 ] if touched else []
        if ports is None:
            steps.append(("remove the adb reverse", ("reverse", "--remove-all")))
        steps += [("remove the adb reverse", ("reverse", "--remove", f"tcp:{p}")) for p in ports or ()]
        if serial in self._agent_vpn:
            self._agent_vpn.discard(serial)
            steps.append(("stop the Malimite Agent VPN", ("shell", "am", "start", "-W", "-n", AGENT_CONTROL,
                                                          "--es", "cmd", "stop")))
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
        if touched and orig is None:
            self._dev(serial, "shell", "settings", "delete", "global", "http_proxy")
        return failed

    def reconcile_traffic(self, serial: str) -> bool:
        if serial not in self._guarded and self.device_info(serial).get("root") in ("adb", "su"):
            # A frida-server guard an earlier runner process left behind (it stopped mid-session).
            self._guarded.add(serial)
            self._guard_off(serial)
        _, proxy = self._dev(serial, "shell", "settings", "get", "global", "http_proxy")
        _, leftover = self._dev(serial, "shell", f"[ -d {TRAFFIC_DIR} ] && echo yes")
        agent_left = False
        if self._agent_installed(serial):
            vpn = (self._agent_status(serial) or {}).get("vpn") or {}
            if vpn.get("active") and str(vpn.get("proxy") or "").startswith(PROXY_PREFIX):
                self._agent_vpn.add(serial)
                agent_left = True
        if proxy.strip().startswith(PROXY_PREFIX) or "yes" in leftover or agent_left:
            self.teardown_traffic(serial)
            return True
        return False

    def open_run(self, serial: str, package: str, probes: list[ProbeSpec],
                 emit: Callable[[dict[str, Any]], None],
                 on_end: Callable[[str | None], None], cancel: threading.Event | None = None) -> RunHandle:
        port = self._external_port if self._external_port is not None else self._ports[serial]
        server = self._server_version.get(serial) or self._running_frida_version(
            lambda *a: self._dev(serial, *a, timeout=15), self._root_mode(serial) or "none")
        if server == "none":
            raise RuntimeError(NO_FRIDA_SERVER + ", or set MALIMITE_FRIDA_SERVER (see RUNNER.md)")
        python = frida_pool.ensure(server, emit)
        token = None if self._external_port is not None else (self._started.get(serial) or ("", None))[1]
        device_port = self._external_port or self._frida_port.get(serial, self._server_port)
        guard = self._guard_on(serial, device_port, token)

        def cleanup() -> None:
            self._unforward(serial)
            self._guard_off(serial)

        def ended(reason: str | None) -> None:
            self._guard_off(serial)
            on_end(reason)

        try:
            return frida_run(f"127.0.0.1:{port}", package, probes, emit, ended, self._java_bridge, cleanup=cleanup,
                             python=python, token=token, guard=guard,
                             spawn=spawn_wanted(self._props.get(serial, {}).get("ro.build.version.sdk")),
                             find_pid=lambda: parse_pidof(self._dev(serial, "shell", "pidof", package, timeout=15)[1]),
                             cancel=cancel)
        except Exception:
            self._guard_off(serial)
            raise

    def open_logcat(self, serial: str, package: str,
                    emit: Callable[[dict[str, Any]], None]) -> logcat.LogcatProcess:
        """Stream `adb logcat -v threadtime`, scoped to the app UID on Android 10+ (API 29+)."""
        cmd = [self._adb, "-s", serial, "logcat", "-T", "1", "-v", "threadtime"]
        try:
            sdk = int((self._props.get(serial) or {}).get("ro.build.version.sdk") or 0)
        except ValueError:
            sdk = 0
        if sdk >= 29:
            uid = self.app_uid(serial, package)
            if uid is not None:
                cmd.append(f"--uid={uid}")
        return logcat.LogcatProcess(cmd, emit)

    # ── frida-server port guard (iptables) ─────────────────────────────────────

    def _guard_on(self, serial: str, port: int, token: str | None) -> tuple[str, str]:
        """While a session runs, only root, adb (shell) and Malimite Agent may connect to frida-server's port: this
        also covers a frida-server the user started, which has no token. Returns (frida_guard, frida_guard_reason)."""
        err = None
        try:
            if self._root_mode(serial) is None:
                err = "no root on the device for iptables"
            else:
                agent = self.app_uid(serial, AGENT_PACKAGE)
                self._guarded.add(serial)  # before the first rule, so a half-done guard is removed too
                rc, out = self._root_shell(serial, frida_guard_script(port, [0, 2000] + ([agent] if agent else [])),
                                           timeout=30)
                if rc != 0:
                    err = f"iptables failed: {out.strip()[-150:]}"
        except (subprocess.SubprocessError, OSError) as exc:
            err = f"iptables failed: {exc}"
        if err:
            self._guard_off(serial)
        no_token = "" if token else (NOT_OURS if serial not in self._started or self._external_port is not None
                                     else NO_TOKEN_OPTION)
        self._guard[serial] = guard_state(no_token, err)
        return self._guard[serial]

    def _guard_off(self, serial: str) -> None:
        if serial not in self._guarded:
            return
        self._guarded.discard(serial)
        try:
            rc, out = self._root_shell(serial, frida_guard_cleanup_script(), timeout=30)
            if rc != 0:
                log.warning("removing the frida-server guard on %s failed: %s", serial, out.strip()[-200:])
        except (subprocess.SubprocessError, OSError) as exc:  # the device may be gone; reconcile removes it later
            log.warning("removing the frida-server guard on %s failed: %s", serial, exc)

    def _guard_fields(self, serial: str, info: dict[str, Any]) -> dict[str, Any]:
        """frida_guard for preflight: the last session's, else what a session would get."""
        if serial in self._guard:
            mode, reason = self._guard[serial]
        elif info.get("root") == UNKNOWN:
            return {}
        else:
            rooted = info.get("root") in ("adb", "su") or (info.get("root") == "adb-available"
                                                           and self._external_port is None)
            managed = self._external_port is None and bool(info.get("frida_server_binary"))
            mode, reason = guard_state("" if managed else NOT_OURS, None if rooted else "no root on the device")
        return {"frida_guard": mode, "frida_guard_reason": reason}

    def _foreground_app(self, serial: str) -> tuple[str | None, str | None]:
        rc, out = self._dev(serial, "shell", "dumpsys", "window", "displays", timeout=10)
        if rc != 0 or not out.strip():
            _, out = self._dev(serial, "shell", "dumpsys", "window", timeout=10)
        return parse_foreground_app(out)

    def ui_dump(self, serial: str, package: str | None = None) -> dict[str, Any]:
        tmp = "/data/local/tmp/malimite_ui.xml"
        rc, out = self._dev(serial, "shell", "uiautomator", "dump", tmp, timeout=20)
        if rc != 0:
            raise RuntimeError(f"uiautomator dump failed: {out.strip()[-200:]}")
        rc_cat, xml_text = self._dev(serial, "shell", "cat", tmp, timeout=15)
        self._dev(serial, "shell", "rm", "-f", tmp, timeout=10)
        if rc_cat != 0 or "<hierarchy" not in xml_text:
            raise RuntimeError(f"could not read UI hierarchy: {xml_text.strip()[-200:]}")
        fg_pkg, fg_act = self._foreground_app(serial)
        parsed = parse_ui_hierarchy(xml_text)
        return {
            "foreground_package": fg_pkg,
            "foreground_activity": fg_act,
            "in_scope": (not package or fg_pkg == package),
            **parsed,
        }

    def ui_act(self, serial: str, action: str, args: dict[str, Any], package: str | None = None) -> dict[str, Any]:
        op = str(action or "").strip().lower()
        if op not in ("tap", "swipe", "text", "key", "back", "launch"):
            raise ValueError(f"unsupported UI action {action!r}")
        if package and op not in ("launch", "back"):
            fg_pkg, _ = self._foreground_app(serial)
            if fg_pkg != package:
                raise RuntimeError(
                    f"out_of_scope: foreground app is {fg_pkg or 'unknown'!r}, expected {package!r}; "
                    "use action='launch' or 'back' first")
        if op == "launch":
            if not package:
                raise ValueError("launch requires the session's package")
            rc, out = self._dev(serial, "shell", "monkey", "-p", package,
                                "-c", "android.intent.category.LAUNCHER", "1", timeout=15)
            if rc != 0:
                raise RuntimeError(f"failed to launch {package}: {out.strip()[-200:]}")
            time.sleep(0.5)
            return {"ok": True, "action": "launch", "package": package}
        if op == "back":
            rc, out = self._dev(serial, "shell", "input", "keyevent", "KEYCODE_BACK", timeout=10)
        elif op == "tap":
            x, y = int(args["x"]), int(args["y"])
            if x < 0 or y < 0:
                raise ValueError("tap coordinates must be non-negative")
            rc, out = self._dev(serial, "shell", "input", "tap", str(x), str(y), timeout=10)
        elif op == "swipe":
            x1, y1, x2, y2 = int(args["x1"]), int(args["y1"]), int(args["x2"]), int(args["y2"])
            dur = max(50, min(int(args.get("duration_ms") or 300), 3000))
            rc, out = self._dev(serial, "shell", "input", "swipe", str(x1), str(y1), str(x2), str(y2), str(dur), timeout=15)
        elif op == "text":
            txt = str(args.get("text") or "")
            if not txt or len(txt) > 200 or any(ord(c) < 32 or ord(c) > 126 for c in txt):
                raise ValueError("text must be 1..200 printable ASCII characters")
            encoded = shlex.quote(txt.replace(" ", "%s"))
            rc, out = self._dev(serial, "shell", "input", "text", encoded, timeout=15)
        else:  # op == "key"
            kc = str(args.get("keycode") or "").upper()
            if kc not in UI_SAFE_KEYCODES:
                raise ValueError(f"keycode must be one of {sorted(UI_SAFE_KEYCODES)}")
            rc, out = self._dev(serial, "shell", "input", "keyevent", kc, timeout=10)
        if rc != 0:
            raise RuntimeError(f"adb input {op} failed: {out.strip()[-200:]}")
        time.sleep(0.35)
        return {"ok": True, "action": op}

    def fs_snapshot(self, serial: str, package: str) -> dict[str, tuple[int, int]]:
        if not package or not re.match(r"^[A-Za-z0-9_.]+$", package):
            return {}
        data_dir = f"/data/data/{package}"
        cmd = f"cd {shlex.quote(data_dir)} 2>/dev/null && find . -type f -exec stat -c '%n\\t%s\\t%Y' {{}} + 2>/dev/null || true"
        if self._root_mode(serial) in ("adb", "su"):
            rc, out = self._root_shell(serial, cmd, timeout=20)
        else:
            rc, out = self._dev(serial, "shell", f"run-as {shlex.quote(package)} sh -c {shlex.quote(cmd)}", timeout=20)
        return parse_fs_snapshot(out) if rc == 0 else {}

    def capture_screenshot(self, serial: str, package: str | None = None) -> bytes | None:
        if package:
            fg_pkg, _ = self._foreground_app(serial)
            if fg_pkg != package:
                return None  # privacy guard: only capture while the target app is in the foreground
        try:
            proc = subprocess.run([self._adb, "-s", serial, "exec-out", "screencap", "-p"],
                                  capture_output=True, timeout=10)
        except (subprocess.SubprocessError, OSError):
            return None
        if proc.returncode != 0 or not proc.stdout.startswith(b"\x89PNG\r\n\x1a\n"):
            return None
        return proc.stdout


def parse_fs_snapshot(out: str, limit: int = 2000) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for line in (out or "").splitlines():
        if len(snap) >= limit:
            break
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        path, size_s, mtime_s = parts
        try:
            snap[path.lstrip("./") or path] = (int(size_s), int(mtime_s))
        except ValueError:
            continue
    return snap


def diff_fs_snapshots(before: dict[str, tuple[int, int]], after: dict[str, tuple[int, int]],
                      limit: int = 200) -> dict[str, Any]:
    created = [{"path": p, "size": after[p][0]} for p in sorted(set(after) - set(before))[:limit]]
    deleted = [{"path": p} for p in sorted(set(before) - set(after))[:limit]]
    modified = [{"path": p, "size_before": before[p][0], "size_after": after[p][0]}
                for p in sorted(set(before) & set(after)) if before[p] != after[p]][:limit]
    return {
        "created": created,
        "modified": modified,
        "deleted": deleted,
        "total_changes": len(created) + len(modified) + len(deleted),
    }


UI_SAFE_KEYCODES = frozenset({
    "KEYCODE_BACK", "KEYCODE_ENTER", "KEYCODE_TAB", "KEYCODE_DEL",
    "KEYCODE_DPAD_UP", "KEYCODE_DPAD_DOWN", "KEYCODE_DPAD_LEFT", "KEYCODE_DPAD_RIGHT",
})
_UI_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
_UI_FOCUS_RE = re.compile(r"(?:mCurrentFocus|mFocusedApp).*?([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)")


def parse_foreground_app(dumpsys_out: str) -> tuple[str | None, str | None]:
    m = _UI_FOCUS_RE.search(dumpsys_out or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def parse_ui_hierarchy(xml_text: str, limit: int = 80) -> dict[str, Any]:
    """Extracts interactive or text-bearing UI nodes from uiautomator XML; redacts password field text."""
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        raise RuntimeError("unsafe XML hierarchy header")
    root = ET.fromstring(xml_text)
    elements: list[dict[str, Any]] = []
    for node in root.iter("node"):
        if len(elements) >= limit:
            break
        a = node.attrib
        clickable = a.get("clickable") == "true"
        scrollable = a.get("scrollable") == "true"
        editable = "EditText" in (a.get("class") or "")
        password = a.get("password") == "true"
        text = "[redacted]" if password else (a.get("text") or "").strip()
        desc = (a.get("content-desc") or "").strip()
        rid = (a.get("resource-id") or "").strip()
        if not (clickable or scrollable or editable or text or desc):
            continue
        m = _UI_BOUNDS_RE.match(a.get("bounds") or "")
        bounds = [int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))] if m else None
        center = ([(bounds[0] + bounds[2]) // 2, (bounds[1] + bounds[3]) // 2] if bounds else None)
        elements.append({
            "index": len(elements),
            "text": text[:120],
            "content_desc": desc[:120],
            "resource_id": rid.split(":id/")[-1][:80] if ":id/" in rid else rid[:80],
            "class": (a.get("class") or "").rsplit(".", 1)[-1],
            "clickable": clickable,
            "scrollable": scrollable,
            "editable": editable,
            "password": password,
            "bounds": bounds,
            "center": center,
        })
    return {"element_count": len(elements), "elements": elements}


GUARD_CHAIN = "MALIMITE_FRIDA_ADB"  # Malimite Agent's own guard is MALIMITE_FRIDA: neither removes the other's
NOT_OURS = "frida-server was not started by Malimite, so it has no token"
NO_TOKEN_OPTION = "this frida-server has no --token option (a fork?), so it runs without a token"
SPAWN_SDK = 35  # Android 15+: attach by default (MALIMITE_FRIDA_SPAWN)


def frida_guard_cleanup_script(chain: str = GUARD_CHAIN) -> str:
    """Removes the guard chain and its jumps, IPv4 and IPv6. Safe to run any number of times."""
    return ("for t in iptables ip6tables; do "
            f"while $t -w -D OUTPUT -j {chain} 2>/dev/null; do :; done; "
            f"$t -w -F {chain} 2>/dev/null; $t -w -X {chain} 2>/dev/null; done; true")


def frida_guard_script(port: int, uids: list[int], chain: str = GUARD_CHAIN) -> str:
    """filter OUTPUT: TCP to `port` on this device (out through lo: 127.0.0.1, ::1 and the device's own addresses) is
    reset unless the socket's owner is one of `uids`. Connections to other hosts are untouched. IPv6 is best effort."""
    if not 1 <= int(port) <= 65535:
        raise ValueError(f"bad port {port}")

    def rules(t: str) -> list[str]:
        match = f"-o lo -p tcp --dport {int(port)}"
        return ([f"{t} -w -N {chain}"]
                + [f"{t} -w -A {chain} {match} -m owner --uid-owner {int(u)} -j RETURN" for u in uids]
                + [f"{t} -w -A {chain} {match} -j REJECT --reject-with tcp-reset", f"{t} -w -I OUTPUT -j {chain}"])
    return (frida_guard_cleanup_script(chain) + "; set -e; " + "; ".join(rules("iptables")) + "; set +e; "
            + " && ".join(rules("ip6tables")) + "; true")


def guard_state(no_token: str, iptables_error: str | None) -> tuple[str, str]:
    """(frida_guard, frida_guard_reason). `no_token` is why there is no token ("" when there is one)."""
    who = "only root, adb and Malimite Agent may connect to frida-server's port"
    if not no_token and not iptables_error:
        return "token+iptables", f"frida-server needs this session's token, and {who}"
    if not no_token:
        return "token", f"frida-server needs this session's token; the port guard is off ({iptables_error})"
    if not iptables_error:
        return "iptables", f"{who}; {no_token}"
    return "none", f"any app on the device can use frida-server as root: {no_token}, and {iptables_error}"


def spawn_wanted(sdk: Any) -> bool:
    """MALIMITE_FRIDA_SPAWN: always | never | auto (default: attach on Android 15+, SDK 35, else spawn). Spawning
    injects Frida into zygote and system_server, which took system_server down on an Android 16 phone (HyperOS)."""
    mode = os.environ.get("MALIMITE_FRIDA_SPAWN", "auto").strip().lower()
    if mode in ("always", "never"):
        return mode == "always"
    return not (str(sdk).isdigit() and int(str(sdk)) >= SPAWN_SDK)


def server_flags(help_text: str, attach: bool) -> str:
    """When attaching: -C (no crash reporter inside system_server) and -P (no preload into zygote), if offered."""
    if not attach:
        return ""
    return "".join(f" {flag}" for flag, opt in (("-C", "--ignore-crashes"), ("-P", "--disable-preload"))
                   if opt in help_text)


def parse_getprop(out: str) -> dict[str, str]:
    """`adb shell getprop` prints one `[key]: [value]` per line."""
    return dict(re.findall(r"^\[([^\]]+)\]: \[([^\]]*)\]", out, re.M))


def frida_pids(ps_out: str) -> list[int]:
    """PIDs of frida-server processes in `ps -A -o PID,NAME` output, by name prefix only (FRIDA_NAMES), since
    the binary of each match is run as root. A name may be cut at 15 characters (malimite-frida-)."""
    pids = []
    for line in ps_out.splitlines()[1:]:
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit() and parts[1].strip().rsplit("/", 1)[-1].startswith(FRIDA_NAMES):
            pids.append(int(parts[0]))
    return pids


def binary_version(path: Path) -> str | None:
    """The version in a release file name (frida-server-<version>-android-<arch>), or None."""
    m = re.match(r"frida-server-(\d{1,3}\.\d{1,3}\.\d{1,3})(?:-|$)", path.name)
    return m.group(1) if m else None


def pick_frida_server(path: Path, abi: str | None, running: str | None = None,
                      clients: Any = ()) -> Path:
    """MALIMITE_FRIDA_SERVER may be one binary (used as is) or a directory of release files named
    frida-server-<version>-android-<arch>. From a directory, for the device ABI: the version the device already runs,
    else the newest version with a Frida client in the pool (`clients`), else the newest (its client is installed)."""
    if path.is_file():
        return path
    if not path.is_dir():
        raise RuntimeError(f"MALIMITE_FRIDA_SERVER ({path}) is neither a frida-server binary nor a directory")
    arch = FRIDA_ARCH.get(abi or "")
    if arch is None:
        raise RuntimeError(f"no frida-server can be chosen for device ABI {abi or UNKNOWN} from {path}")
    files = {v: p for p in path.glob(f"frida-server-*-android-{arch}")
             if p.is_file() and (v := binary_version(p)) and p.name == f"frida-server-{v}-android-{arch}"}
    if not files:
        have = sorted(p.name for p in path.glob("frida-server-*"))
        raise RuntimeError(f"no frida-server-<version>-android-{arch} in {path} (MALIMITE_FRIDA_SERVER); it has: "
                           + (", ".join(have) or "no frida-server-* files"))
    newest = sorted(files, key=lambda v: tuple(map(int, v.split("."))))
    pooled = [v for v in newest if v in clients]
    return files[running if running in files else (pooled or newest)[-1]]


def ca_der(ca_pem: Path) -> bytes:
    """The DER bytes of the first certificate in a PEM file."""
    text = ca_pem.read_text(encoding="ascii")
    body = text.split("-----BEGIN CERTIFICATE-----", 1)[1].split("-----END CERTIFICATE-----", 1)[0]
    return base64.b64decode("".join(body.split()))


def agent_status_from_log(logcat: str, nonce: str | None = None) -> dict[str, Any] | None:
    """The JSON of the last "MALIMITE_AGENT {...}" line (with that nonce, when given), or None."""
    for line in reversed(logcat.splitlines()):
        if "MALIMITE_AGENT " in line:
            try:
                status = json.loads(line.split("MALIMITE_AGENT ", 1)[1])
            except json.JSONDecodeError:
                if nonce:
                    continue
                return None
            if nonce is None or (isinstance(status, dict) and status.get("nonce") == nonce):
                return status
    return None


def agent_status_from_provider(out: str) -> dict[str, Any] | None:
    """The JSON of `content query --uri AGENT_STATUS_URI`: one line, "Row: 0 json={...}"."""
    for line in out.splitlines():
        if line.startswith("Row: 0 json="):
            try:
                status = json.loads(line[len("Row: 0 json="):])
            except json.JSONDecodeError:
                return None
            return status if isinstance(status, dict) else None
    return None


def read_agent_status(adb: Callable[..., tuple[int, str]]) -> tuple[dict[str, Any] | None, bool]:
    """(status, verified). An agent that owns the status provider is read only through it: a failed read is None,
    never a logcat line. Only an agent too old to have the provider falls back to logcat, which any app can write,
    so that status is unverified."""
    if AGENT_PROVIDER_OWNED.search(adb("shell", "dumpsys", "package", AGENT_PACKAGE)[1]):
        rc, out = adb("shell", "content", "query", "--uri", AGENT_STATUS_URI)
        return (agent_status_from_provider(out) if rc == 0 else None), True
    return fresh_agent_status(adb), False


AGENT_STATUS_WAIT = float(os.environ.get("MALIMITE_AGENT_STATUS_WAIT", "3"))


def fresh_agent_status(adb: Callable[..., tuple[int, str]]) -> dict[str, Any] | None:
    """Ask the agent for a status line and read that one. The agent writes it off the main thread, after `am start -W`
    returns, so the line is matched by a nonce; an agent too old to echo it gives its last line after a short wait."""
    nonce = secrets.token_hex(8)
    adb("shell", "am", "start", "-W", "-n", AGENT_CONTROL, "--es", "cmd", "status", "--es", "nonce", nonce)
    deadline, out = time.monotonic() + AGENT_STATUS_WAIT, ""
    while True:
        # No -t: it counts lines before the tag filter, so on a busy device the agent's lines fall outside it.
        out = adb("logcat", "-d", "-s", "MalimiteAgent:I")[1]
        status = agent_status_from_log(out, nonce)
        if status is not None or time.monotonic() >= deadline:
            break
        time.sleep(0.2)
    if status is None:
        status = agent_status_from_log(out)
    if isinstance(status, dict):
        status.pop("nonce", None)
    return status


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


def probe_payload(spec: ProbeSpec) -> dict[str, Any]:
    """A probe as the Frida worker's start message carries it."""
    return {"id": spec.id, "version": spec.version, "sha256": spec.sha256, "lib": spec.lib, "body": spec.body,
            "params": dict(spec.params)}


def combined_script(probes: list[ProbeSpec], bridge: str = "") -> str:
    return frida_worker.combined_script([probe_payload(p) for p in probes], bridge)


WORKER = Path(frida_worker.__file__).resolve()
START_TIMEOUT = frida_worker.SPAWN_FALLBACK_WAIT + 90.0  # spawn, or the wait for the app to be opened by hand
STOP_WAIT = 3.0   # the worker gives up on unload/detach after DETACH_WAIT; the session manager allows 8 s in all
KILL_WAIT = 1.0   # after SIGTERM, before SIGKILL


class Cancelled(RuntimeError):
    """The session was stopped while it was still starting."""


def _cancelled(cancel: threading.Event | None, package: str) -> None:
    if cancel is not None and cancel.is_set():
        raise Cancelled(f"stopped before the probes were loaded into {package}")


def frida_run(address: str, package: str, probes: list[ProbeSpec], emit: Callable[[dict[str, Any]], None],
              on_end: Callable[[str | None], None], java_bridge: Path | None,
              cleanup: Callable[[], None], python: str, token: str | None = None, spawn: bool = True,
              guard: tuple[str, str] | None = None, find_pid: Callable[[], int | None] | None = None,
              cancel: threading.Event | None = None, capture_logcat: bool = False) -> RunHandle:
    """Spawn the app (or, with spawn=False, wait for it to be opened and attach) through the frida-server at
    `address`, load the probes, and resume it, in a Frida worker (frida_worker.py) run by `python`, the pool client
    that matches the frida-server. Shared by the adb backend and the Malimite Agent bridge backend. `token` is the
    frida-server's, `guard` its (frida_guard, frida_guard_reason) for the launch event. `cleanup` runs once when
    the run is stopped. Setting `cancel` (a stop while starting) ends the wait for the app or the worker: it raises
    Cancelled, and the caller cleans up as for any failed start."""
    for spec in probes:
        if not spec.verified():
            raise RuntimeError(f"probe {spec.pinned_id} does not match its pinned hash; refusing to load it")
    data: dict[str, Any] = {"state": "spawning" if spawn else "attaching", "package": package, "spawn": spawn,
                            "notes": [] if spawn else [
                                f"Open {package} on the phone when asked: Malimite attaches to it instead of "
                                "spawning it (Android 15+, or MALIMITE_FRIDA_SPAWN=never), because spawning injects "
                                "Frida into zygote and system_server, which crashed some Android 16 phones."]}
    if guard:
        data["frida_guard"], data["frida_guard_reason"] = guard
        if guard[0] != "token+iptables":
            data["notes"].append(f"frida-server port guard: {guard[0]} ({guard[1]})")
    if data["notes"]:  # attach mode, or a weaker guard: worth telling; otherwise the run just starts
        emit({"kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
              "data": data})
    pid = None if spawn or find_pid is None else wait_for_pid(package, find_pid, emit, cancel=cancel)
    _cancelled(cancel, package)
    proc = subprocess.Popen([python, "-I", str(WORKER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1)
    run = _WorkerRun(proc, emit, on_end, cleanup)
    run.send({"op": "start", "address": address, "package": package, "java_bridge": str(java_bridge or "") or None,
              "token": token, "spawn": spawn, "pid": pid, "capture_logcat": bool(capture_logcat),
              "probes": [probe_payload(p) for p in probes]})
    end = time.monotonic() + START_TIMEOUT
    while not run.started.wait(0.2):
        if cancel is not None and cancel.is_set():
            run.kill()
            _cancelled(cancel, package)
        if time.monotonic() > end:
            run.kill()
            raise RuntimeError(f"Frida did not start {package} within {int(START_TIMEOUT)} s")
    if run.start_error is not None:
        run.kill()
        raise RuntimeError(run.start_error)
    if not spawn:  # in attach mode the user already has the app open: say when using it is observed
        emit({"kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
              "data": {"state": "attached", "package": package, "pid": pid,
                       "notes": [ATTACHED_NOTE]}})
    return run


ATTACHED_NOTE = "Probes are active: exercise the app now."


def wait_for_pid(package: str, find_pid: Callable[[], int | None], emit: Callable[[dict[str, Any]], None],
                 wait: float | None = None, cancel: threading.Event | None = None) -> int:
    """Attach mode: the pid of `package` once the user opens it, found without Frida (see frida_worker.start)."""
    pause = cancel.wait if cancel is not None else time.sleep
    wait = frida_worker.SPAWN_FALLBACK_WAIT if wait is None else wait
    emit({"kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
          "data": {"state": "waiting", "package": package, "timeout_s": int(wait), "reason": "attach mode",
                   "notes": [f"Open {package} on the phone now, then wait for 'Probes active' before using it. The "
                             "probes attach once it runs, so its start-up is not observed."]}})
    end = time.monotonic() + wait
    while True:
        _cancelled(cancel, package)
        pid = find_pid()
        if pid:
            # pidof sees the process the moment zygote forks it; attaching before the app has initialised timed
            # out ("timed out trying to sync up with agent") on an Android 16 phone. Let it settle, then re-check.
            pause(ATTACH_SETTLE)
            _cancelled(cancel, package)
            if find_pid() == pid:
                return pid
            continue
        if time.monotonic() > end:
            raise RuntimeError(f"{package} was not opened within {int(wait)} s to attach to it")
        pause(1.0)


ATTACH_SETTLE = 2.0


def parse_pidof(out: str) -> int | None:
    """The first pid `pidof` printed (the app's main process name matches only itself), or None."""
    first = (out or "").split()
    return int(first[0]) if first and first[0].isdigit() and int(first[0]) > 0 else None


class _WorkerRun(RunHandle):
    """The runner's side of one Frida worker process."""

    def __init__(self, proc: subprocess.Popen, emit, on_end, cleanup: Callable[[], None]):
        self._proc = proc
        self._emit = emit
        self._on_end = on_end
        self._cleanup = cleanup
        self._lock = threading.Lock()
        self._stopped = False
        self._ended = False
        self.started = threading.Event()
        self.start_error: str | None = None
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._log_stderr, daemon=True).start()

    def send(self, msg: dict[str, Any]) -> None:
        try:
            self._proc.stdin.write(json.dumps(msg) + "\n")
            self._proc.stdin.flush()
        except (OSError, ValueError):  # the worker is gone; its exit is reported by _read
            pass

    def _read(self) -> None:
        for line in self._proc.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                log.warning("frida worker %d wrote a line that is not JSON: %.200s", self._proc.pid, line)
                continue
            if not isinstance(msg, dict):
                log.warning("frida worker %d wrote JSON that is not an object: %.200s", self._proc.pid, line)
                continue
            kind = msg.get("type")
            if kind == "event" and isinstance(msg.get("event"), dict):
                try:  # a failing consumer must not stop this thread: the worker would block on a full pipe
                    self._emit(msg["event"])
                except Exception:
                    log.exception("dropping an event from frida worker %d", self._proc.pid)
            elif kind == "ready":
                self.started.set()
            elif kind in ("error", "ended"):
                reason = str(msg.get("message") or "the Frida worker failed") if kind == "error" else msg.get("reason")
                if not self.started.is_set():
                    self._start_failed(reason or "the app ended before the probes were loaded")
                else:
                    self._finish(reason)
        code = self._proc.wait()
        if not self.started.is_set():
            self._start_failed(f"the Frida worker exited with code {code} before it started")
        elif not self._stopped:
            self._finish(f"the Frida worker exited unexpectedly (code {code})")

    def _start_failed(self, error: str) -> None:
        """frida_run raises it; the run never started, so on_end is never called."""
        with self._lock:
            self._ended = True
        self.start_error = error
        self.started.set()

    def _log_stderr(self) -> None:
        for line in self._proc.stderr:
            log.info("frida worker %d: %s", self._proc.pid, line.rstrip())

    def _finish(self, reason: str | None) -> None:
        with self._lock:
            if self._ended:
                return
            self._ended = True
        self._on_end(reason)

    def kill(self) -> None:
        """Terminate the worker by its own pid, then kill it if it does not exit."""
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(KILL_WAIT)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()

    def pause(self) -> None:
        return  # the manager drops events while paused; nothing to do on the device

    def resume(self) -> None:
        return

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        self.send({"op": "stop"})
        try:
            self._proc.wait(STOP_WAIT)
        except subprocess.TimeoutExpired:
            log.warning("frida worker %d did not stop in %.0f s; terminating it", self._proc.pid, STOP_WAIT)
        self.kill()
        self._cleanup()
        self._finish(None)
