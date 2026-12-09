"""FakeBackend: replays recorded envelopes. Used by the contract tests and by the runner's
end-to-end tests when no device is attached."""
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator

from ..events import InvalidEvent, validate_event
from .android import ATTACHED_NOTE, Cancelled, signature_mismatch_text
from .base import Backend, ProbeSpec, RunHandle


def _load_fixture(path: Path, session_id: str) -> Iterator[dict[str, Any]]:
    last_seq = -1
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            ev = validate_event(json.loads(line))
        except (json.JSONDecodeError, InvalidEvent) as exc:
            raise InvalidEvent(f"{path.name} line {lineno}: {exc}") from exc
        if ev["seq"] <= last_seq:
            raise InvalidEvent(f"{path.name} line {lineno}: seq {ev['seq']} is not increasing")
        last_seq = ev["seq"]
        yield {**ev, "session_id": session_id}


class FakeBackend(Backend):
    """Replays a fixture file. delay_s spaces the events out so tests can observe state changes."""

    def __init__(self, fixture: Path, delay_s: float = 0.0):
        self._fixture = Path(fixture)
        self._delay = delay_s
        self.prepared: list[tuple[str, str, str, bytes]] = []  # serial, apk path, package, APK bytes
        self.traffic_calls: list[tuple] = []  # ("setup", serial, system_ca) / ("teardown", serial) / ("reconcile", serial)
        self.fail_traffic_setup = False
        self.fail_traffic_teardown: list[str] = []
        self.uid: int | None = None            # what app_uid() reports
        self.connections: dict[int, int] = {}  # what proxy_connections() reports
        self.ui_foreground: str | None = None
        self.ui_actions: list[tuple[str, str, dict[str, Any]]] = []
        self.fake_fs: dict[str, tuple[int, int]] = {"shared_prefs/app.xml": (120, 1)}
        # Seconds open_run "waits for the app to be opened", as in attach mode (None: spawn, no wait). Set from
        # MALIMITE_FAKE_ATTACH_S, so the web UI's attach-mode messages and a stop while preparing can be checked by hand.
        attach = os.environ.get("MALIMITE_FAKE_ATTACH_S")
        self.attach_s: float | None = float(attach) if attach else None
        # MALIMITE_FAKE_FAIL=install: the device has the app signed with another key (a session with reinstall gets
        # past it); =attach: the app is never opened. Sessions that never run, for checking the web UI by hand.
        self.fail = os.environ.get("MALIMITE_FAKE_FAIL", "")

    def list_devices(self) -> list[dict[str, Any]]:
        # Same fields as AndroidBackend.device_info(), with the values of the emulator profile in RUNNER.md.
        base = {"serial": "fake-0", "label": "Fake device", "platform": "android", "adb_ok": True,
                "android_version": "13", "sdk": "33", "abi": "x86_64", "root": "adb",
                "frida_server": "16.5.1", "frida_client": "16.5.1", "frida_match": True,
                "frida_client_status": "available",
                "frida_server_binary": None, "frida_server_binary_error": None,
                "agent_version": None, "agent_modes": None, "agent_status_verified": None}
        if os.environ.get("MALIMITE_FAKE_FRIDA_MATRIX") != "1":
            return [base]
        # One more device per Frida client status, so the web UI can be checked by hand without a device.
        return [base,
                dict(base, serial="fake-installable", label="Fake device (client installable)", frida_server="17.28.0",
                     frida_client="17.28.0", frida_client_status="installable"),
                dict(base, serial="fake-missing", label="Fake device (client missing)", frida_server="17.2.1",
                     frida_client="none", frida_match=False, frida_client_status="missing"),
                dict(base, serial="fake-no-server", label="Fake device (no frida-server)", frida_server="none",
                     frida_client="none", frida_match=False, frida_client_status="no_server")]

    def prepare(self, serial: str, apk_path: str, package: str, start: dict[str, Any] | None = None,
                cancel: threading.Event | None = None) -> None:
        self.prepared.append((serial, apk_path, package, Path(apk_path).read_bytes()))
        if self.fail == "install" and (start or {}).get("reinstall") is not True:
            raise RuntimeError(signature_mismatch_text(package))

    def setup_traffic(self, serial, port, ca_pem, system_ca, package=None, socks_port=None):
        self.traffic_calls.append(("setup", serial, system_ca))
        if self.fail_traffic_setup:
            raise RuntimeError("fake proxy setup failed")
        return ["fake note"]

    def teardown_traffic(self, serial):
        self.traffic_calls.append(("teardown", serial))
        return list(self.fail_traffic_teardown)

    def app_uid(self, serial, package):
        return self.uid

    def proxy_connections(self, serial, port):
        return dict(self.connections)

    def ui_dump(self, serial: str, package: str | None = None) -> dict[str, Any]:
        fg = self.ui_foreground or package or "com.android.launcher"
        return {
            "foreground_package": fg,
            "foreground_activity": ".MainActivity",
            "in_scope": (not package or fg == package),
            "element_count": 1,
            "elements": [{"index": 0, "text": "Continue", "content_desc": "", "resource_id": "btn_continue",
                          "class": "Button", "clickable": True, "scrollable": False, "editable": False,
                          "password": False, "bounds": [100, 800, 500, 900], "center": [300, 850]}],
        }

    def ui_act(self, serial: str, action: str, args: dict[str, Any], package: str | None = None) -> dict[str, Any]:
        op = str(action or "").lower()
        if package and op not in ("launch", "back") and self.ui_foreground and self.ui_foreground != package:
            raise RuntimeError(f"out_of_scope: foreground app is {self.ui_foreground!r}, expected {package!r}")
        if op == "launch" and package:
            self.ui_foreground = package
        self.ui_actions.append((serial, op, dict(args)))
        return {"ok": True, "action": op}

    def fs_snapshot(self, serial: str, package: str) -> dict[str, tuple[int, int]]:
        return dict(self.fake_fs)

    def capture_screenshot(self, serial: str, package: str | None = None) -> bytes | None:
        return b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"

    def reconcile_traffic(self, serial):
        self.traffic_calls.append(("reconcile", serial))
        return True

    def events(self, session_id: str) -> Iterator[dict[str, Any]]:
        """Synchronous replay, used by the contract tests."""
        return _load_fixture(self._fixture, session_id)

    def open_run(self, serial: str, package: str, probes: list[ProbeSpec],
                 emit: Callable[[dict[str, Any]], None],
                 on_end: Callable[[str | None], None], cancel: threading.Event | None = None) -> RunHandle:
        if self.fail == "attach":
            emit({"kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
                  "data": {"state": "waiting", "package": package, "timeout_s": 1, "reason": "attach mode"}})
            raise RuntimeError(f"{package} was not opened within 90 s to attach to it")
        if self.attach_s is not None:
            def launch(state: str, **data: Any) -> None:
                emit({"kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
                      "data": {"state": state, "package": package, **data}})
            launch("attaching", spawn=False, notes=[f"Open {package} on the phone when asked (fake attach mode)."])
            launch("waiting", timeout_s=int(self.attach_s), reason="attach mode",
                   notes=[f"Open {package} on the phone now, then wait for 'Probes active' before using it."])
            if (cancel or threading.Event()).wait(self.attach_s):
                raise Cancelled(f"stopped before the probes were loaded into {package}")
            launch("attached", pid=4242, notes=[ATTACHED_NOTE])
        return _FakeRun(self, emit, on_end)


class _FakeRun(RunHandle):
    def __init__(self, backend: FakeBackend, emit, on_end):
        self._backend = backend
        self._emit = emit
        self._on_end = on_end
        self._stopped = threading.Event()
        self._paused = threading.Event()
        self._thread = threading.Thread(target=self._play, daemon=True)
        self._thread.start()

    def _play(self) -> None:
        for raw in _load_fixture(self._backend._fixture, "run"):
            if self._stopped.is_set():
                return
            while self._paused.is_set() and not self._stopped.is_set():
                time.sleep(0.01)
            if self._backend._delay:
                time.sleep(self._backend._delay)
            raw = {k: v for k, v in raw.items() if k != "session_id"}
            self._emit(raw)
        self._on_end(None)

    def pause(self) -> None:
        self._paused.set()

    def resume(self) -> None:
        self._paused.clear()

    def stop(self) -> None:
        self._stopped.set()
