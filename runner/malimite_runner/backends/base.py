"""What a device backend must provide. The session manager talks only to this interface, so the
WebSocket client, the session state machine and the tests do not depend on adb or Frida."""
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class ProbeSpec:
    id: str
    version: str
    sha256: str       # pins lib + "\n" + body
    lib: str          # shared helpers (probes/lib/common.js)
    body: str         # the probe's own script
    params: dict[str, Any] = field(default_factory=dict)
    intrusiveness: str = "passive"  # passive | active | bypass; a bypass probe loads only when a human confirmed it

    @property
    def source(self) -> str:
        return self.lib + "\n" + self.body

    def verified(self) -> bool:
        import hashlib
        return hashlib.sha256(self.source.encode("utf-8")).hexdigest() == self.sha256

    @property
    def pinned_id(self) -> str:
        return f"{self.id}@{self.version}"


class RunHandle(ABC):
    """One running probe set on one app. Calls may come from any thread."""

    @abstractmethod
    def pause(self) -> None: ...

    @abstractmethod
    def resume(self) -> None: ...

    @abstractmethod
    def stop(self) -> None:
        """Detach and clean up. Must be idempotent."""


class Backend(ABC):
    # Seconds between device re-listings sent to the web while connected, or None to list only on connect. A backend
    # whose devices come and go on their own (the agent bridge) sets it; adb listing is too slow to repeat often.
    device_poll_s: float | None = None
    # True when the backend can only capture through the proxy's SOCKS5 listener (the agent bridge's root redirect),
    # so the session manager starts it whatever the session's traffic mode says.
    traffic_needs_socks: bool = False
    @abstractmethod
    def list_devices(self) -> list[dict[str, Any]]:
        """Devices this backend can drive: {serial, label, platform}."""

    @abstractmethod
    def prepare(self, serial: str, apk_path: str, package: str, start: dict[str, Any] | None = None,
                cancel: threading.Event | None = None) -> None:
        """Install the APK and make the device ready for instrumentation. Raises RuntimeError.
        `start` is the web's start command (session_id, apk_path on the web, probes, traffic), for a backend
        that installs through the web rather than from the downloaded file. `cancel` is set when the session is
        stopped meanwhile: a backend with several slow steps checks it between them."""

    @abstractmethod
    def open_run(self, serial: str, package: str, probes: list[ProbeSpec],
                 emit: Callable[[dict[str, Any]], None],
                 on_end: Callable[[str | None], None], cancel: threading.Event | None = None) -> RunHandle:
        """Start the app under the probes. emit receives raw envelope dicts (no seq, no session_id).
        on_end(None) means the run ended normally; on_end(reason) means it failed or was lost. When `cancel` is set
        before the run started (a stop while waiting for the app), raise, after undoing what was set up."""

    # ── traffic capture (D2). Defaults do nothing, so a backend without a proxy path still works. ──

    def setup_traffic(self, serial: str, port: int, ca_pem: Path, system_ca: bool,
                      package: str | None = None, socks_port: int | None = None) -> list[str]:
        """Route the device's HTTP(S) traffic to 127.0.0.1:port on the runner host and trust the proxy CA.
        `package` is the app under test, for a backend that can route that app alone.
        `socks_port` is the proxy's SOCKS5 listener, for a backend that can tunnel all of that app's TCP.
        Returns notes for the user (e.g. that the CA still needs a manual install). Raises RuntimeError."""
        return []

    def teardown_traffic(self, serial: str) -> list[str]:
        """Undo setup_traffic. Must be safe to call when nothing was set up, and must try every step even
        when one fails. Returns the steps that failed (empty when the device is clean)."""
        return []

    def reconcile_traffic(self, serial: str) -> bool:
        """Remove a proxy or CA that an earlier runner left on the device. True when something was removed."""
        return False

    # ── traffic attribution. Defaults say "unknown", so the owner is simply not reported. ──

    def app_uid(self, serial: str, package: str) -> int | None:
        return None

    def proxy_connections(self, serial: str, port: int) -> dict[int, int]:
        """{client port on the device: uid} for the device's connections to the proxy port."""
        return {}

    def open_logcat(self, serial: str, package: str,
                    emit: Callable[[dict[str, Any]], None]) -> Any:
        """Start streaming device logcat for `package`. Returns a handle with `.stop()`, or None if unsupported."""
        return None

    # ── UI navigation (D6 / Phase 3). Optional per backend; agent bridge raises until APK supports it. ──

    def ui_dump(self, serial: str, package: str | None = None) -> dict[str, Any]:
        """Inspect interactive UI nodes on screen (passwords redacted) plus foreground package/activity."""
        raise RuntimeError("UI inspection requires a direct ADB device connection (not supported on this backend)")

    def ui_act(self, serial: str, action: str, args: dict[str, Any], package: str | None = None) -> dict[str, Any]:
        """Drive one UI action (tap/swipe/text/key/back/launch) inside `package` scope."""
        raise RuntimeError("UI navigation requires a direct ADB device connection (not supported on this backend)")

    # ── capture helpers (D2/D6: fsdiff + screenshots). Optional per backend; defaults no-op. ──

    def fs_snapshot(self, serial: str, package: str) -> dict[str, tuple[int, int]]:
        """Snapshot {relative_path: (size, mtime)} inside the app data dir for diffing."""
        return {}

    def capture_screenshot(self, serial: str, package: str | None = None) -> bytes | None:
        """Capture one PNG screenshot while `package` is in the foreground (or None if skipped/unsupported)."""
        return None
