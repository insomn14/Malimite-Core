"""Agent bridge backend (MALIMITE_BACKEND=agent): phones running Malimite Agent that hold a WebSocket to the web
service. The runner never sees the phone directly: it asks the web's bridge API (runner token) to send commands to
an agent and to open a 127.0.0.1 tunnel to the agent's frida-server. See docs/dynamic-analysis/AGENT_BRIDGE.md.
"""
import base64
import json
import re
import logging
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .. import frida_pool
from .android import (NO_FRIDA_SERVER, SIGNATURE_MISMATCH, UNKNOWN, Cancelled, ca_der, frida_run,
                      signature_mismatch_text, spawn_wanted)
from .base import Backend, ProbeSpec, RunHandle

log = logging.getLogger("malimite_runner")

SERIAL_PREFIX = "agent:"
BRIDGE = "/api/v1/dynamic/bridge/agents"
CONSENT_TIMEOUT = 120   # seconds the phone shows the Allow / Deny prompt (the protocol's maximum)
CMD_TIMEOUT = 60
INSTALL_TIMEOUT = 600   # the agent downloads the APK and installs it as root
NO_ROOT = "Traffic capture over the bridge needs root on the phone"
SOCKS_TARGET = "socks"
FRIDA_GUARDS = ("token+iptables", "token", "iptables", "none")


def agent_of(path: str) -> str | None:
    """The agent id in a bridge path like /…/bridge/agents/<id>/cmd, or None when the path names no agent."""
    rest = path[len(BRIDGE):].strip("/") if path.startswith(BRIDGE) else ""
    first = rest.split("/")[0]
    return urllib.parse.unquote(first) or None
OLD_AGENT_GUARD = ("none", "this Malimite Agent starts frida-server without a token or port guard, so any app on the "
                           "phone can use it as root while it runs; update Malimite Agent")
# What failed, for the user: "<phrase>: <the agent's error>".
_FAILED = {"consent": "The session was not allowed on the phone",
           "install": "Malimite Agent could not install the app",
           "frida_start": "Malimite Agent could not start frida-server",
           "force_stop": "Malimite Agent could not stop the app",
           "app_uid": "Malimite Agent could not read the app's uid",
           "app_pid": "Malimite Agent could not read the app's pid (update Malimite Agent to 0.3.0 or later)",
           "redirect_start": "Malimite Agent could not redirect the app's traffic",
           "system_ca_install": "Malimite Agent could not install the proxy CA as a system CA"}


class AgentBridgeBackend(Backend):
    device_poll_s = 3.0  # phones connect and drop off the bridge at any time
    traffic_needs_socks = True  # the agent's root redirect hands every TCP connection of the app to SOCKS5
    supports_frida_logcat = True  # capture app logs in-process over Frida when adb logcat is unavailable
    def __init__(self, web_url: str, token: str, api_key: str = "", java_bridge: Path | None = None):
        self._web = web_url.rstrip("/")
        self._token = token
        self._api_key = api_key
        self._java_bridge = java_bridge
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[str, str]] = {}   # serial -> (session_id, package) of the last prepare
        # serial -> frida_start answer {port, version, token, guard, guard_reason}; the token never leaves the runner
        self._frida: dict[str, dict[str, Any]] = {}
        self._tunnels: dict[str, int] = {}                # serial -> local port of its open tunnel
        self._traffic: dict[str, str] = {}                # serial -> session_id whose capture setup_traffic began

    # ── bridge API ─────────────────────────────────────────────────────────────

    def _http(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 30.0) -> Any:
        req = urllib.request.Request(self._web + path, method=method,
                                     data=None if body is None else json.dumps(body).encode())
        req.add_header("Authorization", f"Bearer {self._token}")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if self._api_key:
            req.add_header("X-Api-Key", self._api_key)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise RuntimeError("Malimite Agent is not connected to the server: " +
                                   self._why_gone(agent_of(path))) from None
            if exc.code == 504:
                raise TimeoutError("Malimite Agent did not answer in time") from None
            detail = exc.read()[:200].decode(errors="replace")
            raise RuntimeError(f"the agent bridge answered HTTP {exc.code}: {detail}") from None
        except OSError as exc:  # URLError, a refused connection, or a socket timeout
            if isinstance(getattr(exc, "reason", exc), TimeoutError) or isinstance(exc, TimeoutError):
                raise TimeoutError("the agent bridge did not answer in time") from None
            raise RuntimeError(f"the agent bridge is unreachable: {exc}") from None
        return json.loads(raw) if raw else None

    def _agent_path(self, serial: str) -> str:
        if not serial.startswith(SERIAL_PREFIX) or len(serial) == len(SERIAL_PREFIX):
            raise RuntimeError(f"{serial} is not a Malimite Agent device")
        return f"{BRIDGE}/{urllib.parse.quote(serial[len(SERIAL_PREFIX):], safe='')}"

    def _result(self, op: str, result: Any) -> dict[str, Any]:
        if not isinstance(result, dict) or not result.get("ok"):
            err = str((result or {}).get("error") if isinstance(result, dict) else "") or "no reason given"
            raise RuntimeError(f"{_FAILED.get(op, f'Malimite Agent refused {op}')}: {err[:300]}")
        data = result.get("data")
        return data if isinstance(data, dict) else {}

    def _cmd(self, serial: str, op: str, args: dict[str, Any], timeout_s: int = CMD_TIMEOUT) -> dict[str, Any]:
        try:
            result = self._http("POST", self._agent_path(serial) + "/cmd",
                                {"op": op, "args": args, "timeout_s": timeout_s}, timeout=timeout_s + 15)
        except TimeoutError:
            if op == "consent":
                raise RuntimeError(f"No answer on the phone to the session prompt within {timeout_s}s") from None
            raise RuntimeError(f"Malimite Agent did not answer {op} within {timeout_s}s") from None
        return self._result(op, result)

    # ── devices ────────────────────────────────────────────────────────────────

    def list_devices(self) -> list[dict[str, Any]]:
        try:
            agents = self._http("GET", BRIDGE)
        except (RuntimeError, TimeoutError) as exc:
            log.warning("could not list Malimite Agent devices: %s", exc)
            return []
        devices = [device_info(a) for a in agents or [] if isinstance(a, dict) and a.get("agent_id")]
        with self._lock:
            for d in devices:  # the guard of the last frida_start; nothing is reported before one
                if d["serial"] in self._frida:
                    d["frida_guard"], d["frida_guard_reason"] = frida_guard(self._frida[d["serial"]])
        return devices

    # ── session ────────────────────────────────────────────────────────────────

    def prepare(self, serial: str, apk_path: str, package: str, start: dict[str, Any] | None = None,
                cancel: threading.Event | None = None) -> None:
        start = start or {}

        def check() -> None:  # a stop while the phone asked, or while it installed: go no further
            if cancel is not None and cancel.is_set():
                raise Cancelled(f"stopped while preparing {package}")
        session_id = str(start.get("session_id") or "")
        web_apk = str(start.get("apk_path") or "")
        if not session_id or not web_apk:
            raise RuntimeError("the start command has no session id or APK path for Malimite Agent")
        traffic = start.get("traffic") or {}
        capture = ""
        if traffic.get("enabled"):
            if not self._agent_root(serial):  # before the phone asks its owner, not after the install
                raise RuntimeError(NO_ROOT)
            capture = (" The app's network traffic will be captured"
                       + (" and the proxy CA installed as a system CA." if traffic.get("system_ca") else "."))
        specs = [p for p in start.get("probes") or [] if isinstance(p, dict)]
        probes = ", ".join(str(p.get("id")) for p in specs)
        bypass = [str(p.get("id")) for p in specs if p.get("intrusiveness") == "bypass"]
        # A bypass probe switches off a security control of the app: the phone owner must see that, not just its id.
        # The text says it for agents that do not know `bypass`; agents that do also show a warning block.
        warning = (f"WARNING: this session switches off certificate pinning in {package}, so its HTTPS traffic can "
                   "be read. " if bypass else "")
        reinstall = start.get("reinstall") is True
        skip_if_installed = bool(start.get("skip_if_installed")) and not reinstall
        wipe = f" {package} is uninstalled first, which deletes its data on this phone." if reinstall else ""
        summary = f"{warning}Dynamic analysis of {package}.{wipe} Probes: {probes or 'none'}.{capture}"[:500]
        self._cmd(serial, "consent", {"session_id": session_id, "package": package, "summary": summary,
                                      "bypass": bypass, "timeout_s": CONSENT_TIMEOUT}, timeout_s=CONSENT_TIMEOUT)
        with self._lock:
            self._sessions[serial] = (session_id, package)
        check()
        self._cmd(serial, "force_stop", {"package": package, "session_id": session_id})
        check()
        try:
            result = self._http("POST", self._agent_path(serial) + "/install",
                                {"apk_path": web_apk, "package": package, "session_id": session_id,
                                 **({"reinstall": True} if reinstall else {}),
                                 **({"skip_if_installed": True} if skip_if_installed else {})},
                                timeout=INSTALL_TIMEOUT)
        except TimeoutError:
            raise RuntimeError(f"Malimite Agent did not finish installing {package} in time") from None
        err = str(result.get("error") or "") if isinstance(result, dict) and not result.get("ok") else ""
        if SIGNATURE_MISMATCH.search(err):
            raise RuntimeError(signature_mismatch_text(package))
        if "Unknown op: uninstall" in err:  # the web asked the agent to uninstall first; older agents cannot
            raise RuntimeError(f"This Malimite Agent cannot uninstall apps yet, so the copy of {package} signed with "
                               f"another key was not replaced. Uninstall {package} on the phone yourself, then start "
                               "again (or update Malimite Agent).")
        self._result("install", result)
        check()
        frida = self._cmd(serial, "frida_start", {"session_id": session_id}, timeout_s=120)
        with self._lock:
            self._frida[serial] = frida

    def open_run(self, serial: str, package: str, probes: list[ProbeSpec],
                 emit: Callable[[dict[str, Any]], None],
                 on_end: Callable[[str | None], None], cancel: threading.Event | None = None,
                 capture_logcat: bool = False) -> RunHandle:
        with self._lock:
            frida = self._frida.get(serial) or {}
            session_id = self._sessions.get(serial, ("", ""))[0]
        server = str(frida.get("version") or "")[:20]
        if not server:
            raise RuntimeError(NO_FRIDA_SERVER + ".")
        python = frida_pool.ensure(server, emit)  # the client for this frida-server, installed when allowed
        port = frida.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise RuntimeError(f"Malimite Agent reported no usable frida-server port ({port!r})")
        token = frida.get("token") if isinstance(frida.get("token"), str) and frida.get("token") else None
        spawn = spawn_wanted((self._agent_entry(serial).get("device") or {}).get("sdk"))
        tunnel = self._http("POST", self._agent_path(serial) + "/tunnels", {"port": port, "session_id": session_id})
        local = (tunnel or {}).get("local_port") if isinstance(tunnel, dict) else None
        if not isinstance(local, int):
            raise RuntimeError("the agent bridge opened no tunnel to frida-server")
        with self._lock:
            self._tunnels[serial] = local

        def ended(reason: str | None) -> None:  # the app died or detached: its tunnel is of no use any more
            self._close_tunnel(serial, expected_port=local)
            on_end(reason)

        try:
            return frida_run(f"127.0.0.1:{local}", package, probes, emit, ended, self._java_bridge,
                             cleanup=lambda: self._teardown(serial), python=python, token=token, spawn=spawn,
                             guard=frida_guard(frida), find_pid=lambda: self._app_pid(serial, session_id, package),
                             cancel=cancel, capture_logcat=capture_logcat)
        except Exception:
            self._teardown(serial)
            raise

    def _app_pid(self, serial: str, session_id: str, package: str) -> int | None:
        """The app's pid from the agent (su pidof), or None while it is not running. An agent without app_pid
        (before 0.3.0) refuses it: the session then fails with that error rather than injecting into system_server."""
        pid = self._cmd(serial, "app_pid", {"session_id": session_id, "package": package}).get("pid")
        return pid if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 else None

    def _close_tunnel(self, serial: str, expected_port: int | None = None) -> None:
        with self._lock:
            if expected_port is not None and self._tunnels.get(serial) != expected_port:
                local = expected_port
            else:
                local = self._tunnels.pop(serial, None)
        if local is None:
            return
        try:
            self._http("DELETE", f"{self._agent_path(serial)}/tunnels/{local}")
        except Exception as exc:  # the agent or the web may be gone; the web closes tunnels with the agent
            log.warning("closing the tunnel of %s failed: %s", serial, exc)

    def _teardown(self, serial: str) -> None:
        self._close_tunnel(serial)
        with self._lock:
            session_id, package = self._sessions.get(serial, ("", ""))
        if package:
            try:
                self._cmd(serial, "force_stop", {"package": package, "session_id": session_id})
            except Exception as exc:
                log.warning("stopping %s on %s failed: %s", package, serial, exc)

    def _agent_root(self, serial: str) -> bool:
        """Whether the agent's last status says su works for it (the bridge listing carries that status)."""
        a = self._agent_entry(serial)
        return isinstance(a.get("status"), dict) and a["status"].get("root") is True

    def _agent_entry(self, serial: str) -> dict[str, Any]:
        """The agent's bridge listing entry."""
        agent_id = serial[len(SERIAL_PREFIX):]
        for a in self._http("GET", BRIDGE) or []:
            if isinstance(a, dict) and a.get("agent_id") == agent_id:
                return a
        raise RuntimeError("Malimite Agent is not connected to the server: " + self._why_gone(agent_id))

    def _why_gone(self, agent_id: str | None) -> str:
        """How the agent's last connection ended, in words. The server knows; asked only on this error path."""
        fallback = "check that Malimite Agent is running and that \"Sessions from this server\" is on in the app."
        if agent_id is None:
            return fallback
        try:
            hint = (self._http("GET", f"{BRIDGE}/{agent_id}/drop") or {}).get("hint")
        except Exception as exc:  # the web is the one thing we were already failing to reach
            log.warning("asking why agent %s is gone failed: %s", agent_id, exc)
            return fallback
        return hint if isinstance(hint, str) and hint else fallback

    # ── traffic: root redirect into the proxy's SOCKS5 listener (AGENT_BRIDGE.md section 7) ──

    def setup_traffic(self, serial: str, port: int, ca_pem: Path, system_ca: bool,
                      package: str | None = None, socks_port: int | None = None) -> list[str]:
        with self._lock:
            session_id, prepared = self._sessions.get(serial, ("", ""))
        package = package or prepared
        if socks_port is None or not package or not session_id:
            raise RuntimeError("traffic capture over the bridge needs the proxy's SOCKS5 port and a prepared session")
        with self._lock:
            self._traffic[serial] = session_id  # before the first step, so a half-done setup is still torn down
        self._http("POST", self._agent_path(serial) + "/targets",
                   {"name": SOCKS_TARGET, "port": socks_port, "session_id": session_id})
        self._cmd(serial, "redirect_start", {"session_id": session_id, "package": package, "target": SOCKS_TARGET,
                                             "block_quic": True})
        notes = [f"all of {package}'s TCP is redirected to the proxy by Malimite Agent (root); other apps and VPNs "
                 "are untouched"]
        if system_ca:
            name = self._cmd(serial, "system_ca_install", {
                "session_id": session_id, "cert": base64.b64encode(ca_der(ca_pem)).decode()}).get("name")
            notes.append(f"proxy CA installed as a system CA{f' ({name})' if name else ''} by Malimite Agent")
        return notes

    def teardown_traffic(self, serial: str) -> list[str]:
        with self._lock:
            session_id = self._traffic.pop(serial, None)
        if session_id is None:
            return []
        steps: list[tuple[str, Callable[[], Any]]] = [
            ("stop the traffic redirect", lambda: self._cmd(serial, "redirect_stop", {"session_id": session_id})),
            ("remove the system CA", lambda: self._cmd(serial, "system_ca_remove", {"session_id": session_id})),
            ("remove the SOCKS5 target", lambda: self._http("DELETE", f"{self._agent_path(serial)}/targets/"
                                                                      f"{SOCKS_TARGET}"))]
        failed = []
        for label, step in steps:
            try:
                step()
            except Exception as exc:  # the agent or the web may be gone; the agent cleans up when it drops anyway
                failed.append(f"{label}: {exc}")
        return failed

    def app_uid(self, serial: str, package: str) -> int | None:
        try:
            uid = self._cmd(serial, "app_uid", {"package": package}).get("uid")
        except RuntimeError:
            return None
        return uid if isinstance(uid, int) and not isinstance(uid, bool) else None


def frida_guard(answer: dict[str, Any]) -> tuple[str, str]:
    """(frida_guard, frida_guard_reason) from a frida_start answer; an agent that reports none has none."""
    guard = answer.get("guard")
    if guard not in FRIDA_GUARDS:
        return OLD_AGENT_GUARD
    return guard, re.sub(r"[^\w .,:;()/+'-]", "", str(answer.get("guard_reason") or ""))[:200]


def device_info(agent: dict[str, Any]) -> dict[str, Any]:
    """One bridge listing entry as a device with the preflight fields AndroidBackend reports (PROTOCOL.md)."""
    dev = agent.get("device") if isinstance(agent.get("device"), dict) else {}
    status = agent.get("status") if isinstance(agent.get("status"), dict) else {}
    frida = status.get("frida") if isinstance(status.get("frida"), dict) else {}
    version = str(frida.get("version") or "")[:20]
    modes = status.get("modes")
    server = version if version and frida.get("running") else "none"
    info: dict[str, Any] = {
        "serial": SERIAL_PREFIX + str(agent["agent_id"]), "label": str(dev.get("model") or "Malimite Agent"),
        "platform": "android", "adb_ok": True,
        "android_version": str(dev.get("android") or UNKNOWN), "sdk": str(dev.get("sdk") or UNKNOWN),
        "abi": str(dev.get("abi") or UNKNOWN), "root": "su" if status.get("root") is True else "none",
        "frida_server": server, **frida_pool.client_info(version or None),
        "frida_server_binary": None, "frida_server_binary_error": None,
        "agent_version": str(dev.get("agent_version") or status.get("agent_version") or UNKNOWN)[:20],
        "agent_modes": [m for m in ("proxy", "tunnel") if m in modes] if isinstance(modes, list) else ["proxy"],
        "agent_status_verified": True,  # sent by the paired agent over its own token, not read from logcat
    }
    if not version:
        info["frida_server_binary_error"] = ("Malimite Agent has no frida-server yet; get one in the app "
                                             "(Frida server › Get)")
    else:
        if info["frida_client_status"] == "missing":
            info["frida_server_binary_error"] = frida_pool.missing_reason(version)
        source = re.sub(r"[^\w .()/-]", "", str(frida.get("source") or ""))[:40] if frida.get("downloaded") else ""
        source = f" ({source})" if source else ""
        port = frida.get("port")
        on = f" on port {port}" if isinstance(port, int) and not isinstance(port, bool) else ""
        info["frida_server_binary"] = f"frida-server {version} on Malimite Agent{source}{on}"
    return info
