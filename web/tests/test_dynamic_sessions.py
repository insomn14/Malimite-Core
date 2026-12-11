"""Sessions end to end over the real WebSocket and REST routes, with a runner that replays
recorded events through runner/malimite_runner's FakeBackend. Covers the consent gate, scope lock,
runner-offline handling, ownership of events, state transitions, SSE resume, and startup recovery."""
import json
import time
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.app import main
from web.app.config import settings
from web.app.dynamic import runners, sessions

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "runner"))
from malimite_runner.backends.fake import FakeBackend  # noqa: E402

FIXTURE = REPO / "runner" / "tests" / "fixtures" / "sample-events.jsonl"
BUNDLE = "owasp.mstg.uncrackable1"
SCAN = "scan-1"
DEVICE = {"serial": "emu-5554", "label": "Pixel_7 (emulator)", "platform": "android"}


def _body(device_id, **over):
    body = {"device_id": device_id, "probes": [{"id": "android.crypto.cipher-trace"}],
            "consent": {"accepted": True, "statement_version": "2026-11", "scope_note": "lab build"}}
    body.update(over)
    return body


class DynamicSessionTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.scans = root / "scans"
        self.patches = [
            patch.object(settings, "dynamic_enabled", True),
            patch.object(settings, "scan_dir", self.scans),
            patch.object(settings, "dynamic_runners_path", str(root / "runners.json")),
            patch.object(settings, "api_key", ""),
        ]
        for p in self.patches:
            p.start()
        runners.reset_live()
        sessions._active_device.clear()
        sessions._scan_of.clear()
        sessions._apk.clear()
        self._make_scan(SCAN, bundle=BUNDLE)
        self.client = TestClient(main.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def _make_scan(self, scan_id, bundle=BUNDLE, filename="app.apk"):
        d = self.scans / scan_id
        d.mkdir(parents=True)
        (d / "meta.json").write_text(json.dumps({"scan_id": scan_id, "filename": filename, "state": "done",
                                                 "decompiler": "jadx"}))
        (d / "scan.json").write_text(json.dumps({"bundleIdentifier": bundle}))
        (d / "upload.apk").write_bytes(b"APKBYTES")

    def _runner(self, label="lab"):
        tok = self.client.post("/api/v1/dynamic/runners/token", json={"label": label}).json()
        return tok["runner_id"], tok["token"]

    def _wait_state(self, session_id, state, timeout=3.0):
        """Runner messages are handled on the socket's task, so a state change sent just before an HTTP
        call may land a moment later. Poll instead of assuming ordering across the two channels."""
        import time
        deadline = time.time() + timeout
        while True:
            row = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}").json()
            if row.get("state") == state or time.time() > deadline:
                return row
            time.sleep(0.02)

    def _connect(self, token, devices=(DEVICE,), active_sessions=(), allow=True):
        if allow:
            from web.app.dynamic import runners
            for d in devices:
                key = str(d.get("serial") or d.get("device_id") or "")
                if key:
                    runners.set_device_allowed(key, True, actor="test", label=str(d.get("label") or ""), reason="test")
        ws_cm = self.client.websocket_connect("/api/v1/dynamic/runners/connect",
                                              headers={"Authorization": f"Bearer {token}"})
        ws = ws_cm.__enter__()
        ws.send_json({"type": "hello", "runner_id": "x", "version": "0.0.0",
                      "devices": list(devices), "active_sessions": list(active_sessions)})
        self.assertEqual(ws.receive_json()["type"], "hello_ack")
        return ws_cm, ws


class DeviceAllowlistTests(DynamicSessionTestCase):
    def test_adb_device_requires_allowlist_and_logs_audit_on_toggle(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token, allow=False)
        try:
            dev_id = f"{runner_id}:emu-5554"
            devices = self.client.get("/api/v1/dynamic/devices").json()
            self.assertFalse(devices[0]["allowlist"])

            denied = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(dev_id))
            self.assertEqual(denied.status_code, 403)
            self.assertIn("allowlist", denied.json()["detail"].lower())

            enabled = self.client.put(f"/api/v1/dynamic/devices/{dev_id}/allowlist", json={"allowed": True})
            self.assertEqual(enabled.status_code, 200, enabled.text)
            self.assertTrue(enabled.json()["allowed"])
            self.assertEqual(enabled.json()["serial"], "emu-5554")
            self.assertTrue(self.client.get("/api/v1/dynamic/devices").json()[0]["allowlist"])

            disabled = self.client.put(f"/api/v1/dynamic/devices/{dev_id}/allowlist", json={"allowed": False})
            self.assertEqual(disabled.status_code, 200)
            self.assertFalse(disabled.json()["allowed"])
            self.assertEqual(self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(dev_id)).status_code, 403)

            audit = self.client.get("/api/v1/dynamic/devices/allowlist/audit").json()["entries"]
            self.assertEqual([e["allowed"] for e in audit[:2]], [False, True])
            self.assertEqual(audit[0]["device_key"], "emu-5554")

            missing = self.client.put("/api/v1/dynamic/devices/r-none:missing/allowlist", json={"allowed": True})
            self.assertEqual(missing.status_code, 404)
        finally:
            cm.__exit__(None, None, None)

    def test_paired_agent_defaults_to_allowed_until_toggled_off(self):
        from web.app.dynamic import agents
        runner_id, token = self._runner()
        agent_id, _ = agents.redeem(agents.create_pairing(["http://x"])["code"], {"model": "Pixel 7"})
        serial = f"agent:{agent_id}"
        cm, ws = self._connect(token, devices=({"serial": serial, "label": "Pixel 7", "platform": "android"},), allow=False)
        try:
            devs = self.client.get("/api/v1/dynamic/devices").json()
            self.assertTrue(devs[0]["allowlist"])
            dev_id = f"{runner_id}:{serial}"
            self.client.put(f"/api/v1/dynamic/devices/{dev_id}/allowlist", json={"allowed": False})
            self.assertEqual(self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(dev_id)).status_code, 403)
        finally:
            cm.__exit__(None, None, None)
            agents.reset()


class RunnerTokenAndSocketTests(DynamicSessionTestCase):
    def test_bad_token_is_refused(self):
        from starlette.websockets import WebSocketDisconnect
        with self.assertRaises(WebSocketDisconnect):
            with self.client.websocket_connect("/api/v1/dynamic/runners/connect",
                                               headers={"Authorization": "Bearer nope"}) as ws:
                ws.receive_json()

    def test_token_is_stored_hashed_and_listed_without_secret(self):
        runner_id, token = self._runner("bench")
        raw = Path(settings.dynamic_runners_path).read_text()
        self.assertNotIn(token, raw)
        listed = self.client.get("/api/v1/dynamic/runners").json()
        self.assertEqual([r["runner_id"] for r in listed], [runner_id])
        self.assertNotIn("token_sha256", listed[0])

    def test_devices_appear_after_hello_and_status_reports_them(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            devices = self.client.get("/api/v1/dynamic/devices").json()
            self.assertEqual(devices[0]["device_id"], f"{runner_id}:emu-5554")
            status = self.client.get("/api/v1/dynamic/status").json()
            self.assertTrue(status["enabled"])
            self.assertEqual(len(status["devices"]), 1)
            # An older runner sends no preflight info: the fields are present and None.
            self.assertIsNone(devices[0]["frida_server"])
            self.assertIsNone(devices[0]["frida_match"])
        finally:
            cm.__exit__(None, None, None)

    def test_a_devices_message_replaces_the_runners_device_list(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            ws.send_json({"type": "devices", "devices": [{"serial": "agent:a-1", "label": "Xiaomi", "platform": "android"},
                                                         "junk"]})
            ws.send_json({"type": "heartbeat", "ts_ms": 1})  # the handler runs in order; this waits for the first
            for _ in range(50):
                ids = [d["device_id"] for d in self.client.get("/api/v1/dynamic/devices").json()]
                if ids == [f"{runner_id}:agent:a-1"]:
                    break
                time.sleep(0.02)
            self.assertEqual(ids, [f"{runner_id}:agent:a-1"])
            ws.send_json({"type": "devices", "devices": []})
            for _ in range(50):
                if not self.client.get("/api/v1/dynamic/devices").json():
                    break
                time.sleep(0.02)
            self.assertEqual(self.client.get("/api/v1/dynamic/devices").json(), [])
        finally:
            cm.__exit__(None, None, None)

    def test_preflight_info_from_hello_is_kept_and_wrong_types_are_dropped(self):
        runner_id, token = self._runner()
        info = {"adb_ok": True, "android_version": "13", "sdk": "33", "abi": "x86_64", "root": "su",
                "frida_server": "16.5.1", "frida_client": "17.5.2", "frida_match": False,
                "frida_server_binary": None, "frida_server_binary_error": "x" * 1000,
                "agent_version": "0.2.0", "agent_modes": ["tunnel", "evil", "proxy"], "agent_status_verified": False}
        bad = {"serial": "emu-2", "label": "Bad", "platform": "android", "root": {"x": 1}, "frida_match": "yes",
               "abi": ["x86"], "sdk": True, "agent_modes": "tunnel", "agent_status_verified": "yes"}
        cm, ws = self._connect(token, devices=(dict(DEVICE, **info), bad))
        try:
            devices = {d["serial"]: d for d in self.client.get("/api/v1/dynamic/devices").json()}
            got = devices[DEVICE["serial"]]
            for key in ("adb_ok", "android_version", "sdk", "abi", "root", "frida_server", "frida_client", "frida_match"):
                self.assertEqual(got[key], info[key], key)
            self.assertEqual(len(got["frida_server_binary_error"]), 400)
            self.assertEqual((got["agent_version"], got["agent_modes"]), ("0.2.0", ["proxy", "tunnel"]))
            self.assertIsNone(devices["emu-2"]["agent_modes"])
            self.assertIs(got["agent_status_verified"], False)
            self.assertIsNone(devices["emu-2"]["agent_status_verified"])
            self.assertIsNone(devices["emu-2"]["sdk"])   # True is not turned into "True"
            self.assertEqual((devices["emu-2"]["root"], devices["emu-2"]["frida_match"], devices["emu-2"]["abi"]),
                             (None, None, None))
        finally:
            cm.__exit__(None, None, None)


class SessionCreationTests(DynamicSessionTestCase):
    def test_consent_is_required(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(f"{runner_id}:emu-5554", consent={"accepted": False,
                                                                              "statement_version": "1"}))
            self.assertEqual(r.status_code, 400)
        finally:
            cm.__exit__(None, None, None)

    def test_offline_runner_is_a_conflict(self):
        r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body("r-missing:emu-5554"))
        self.assertEqual(r.status_code, 409)

    def test_scope_lock_rejects_another_package(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(f"{runner_id}:emu-5554", package="com.other.app"))
            self.assertEqual(r.status_code, 400)
            self.assertIn("Scope lock", r.json()["detail"])
        finally:
            cm.__exit__(None, None, None)

    def test_ios_and_unmerged_xapk_scans_are_refused(self):
        self._make_scan("scan-x", filename="app.xapk")
        self._make_scan("scan-ipa", filename="app.ipa")
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            for sid in ("scan-x", "scan-ipa"):
                r = self.client.post(f"/api/v1/scans/{sid}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
                self.assertEqual(r.status_code, 400)
        finally:
            cm.__exit__(None, None, None)

    def test_xapk_with_merged_apk_starts_and_serves_merged_apk(self):
        import zipfile
        self._make_scan("scan-xmerged", filename="app.xapk")
        merged = self.scans / "scan-xmerged" / "upload.merged.apk"
        with zipfile.ZipFile(merged, "w") as zf:
            zf.writestr("META-INF/CERT.RSA", b"CERT")
            zf.writestr("classes.dex", b"DEX")
        (self.scans / "scan-xmerged" / "upload.apk").unlink(missing_ok=True)
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            r = self.client.post("/api/v1/scans/scan-xmerged/dynamic/sessions",
                                 json=_body(f"{runner_id}:emu-5554"))
            self.assertEqual(r.status_code, 201, r.text)
            cmd = ws.receive_json()
            self.assertTrue(cmd["skip_if_installed"])
            apk = self.client.get(cmd["apk_path"])
            self.assertEqual(apk.content, merged.read_bytes())
        finally:
            cm.__exit__(None, None, None)

    def test_unsigned_merged_apk_is_auto_signed_on_session_start(self):
        import zipfile
        self._make_scan("scan-xunsign", filename="app.xapk")
        merged = self.scans / "scan-xunsign" / "upload.merged.apk"
        with zipfile.ZipFile(merged, "w") as zf:
            zf.writestr("classes.dex", b"DEX")
        (self.scans / "scan-xunsign" / "upload.apk").unlink(missing_ok=True)

        def fake_sign(src, dst):
            with zipfile.ZipFile(dst, "w") as zf:
                zf.writestr("META-INF/MALIMITE.RSA", b"SIG")
                zf.writestr("classes.dex", b"DEX")
            return dst

        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            with patch.object(sessions, "_sign_apk_sync", side_effect=fake_sign) as m:
                r = self.client.post("/api/v1/scans/scan-xunsign/dynamic/sessions",
                                     json=_body(f"{runner_id}:emu-5554"))
                self.assertEqual(r.status_code, 201, r.text)
                m.assert_called_once()
                cmd = ws.receive_json()
                apk = self.client.get(cmd["apk_path"])
                self.assertTrue(sessions._has_apk_signature(self.scans / "scan-xunsign" / "upload.merged.signed.apk"))
                self.assertEqual(apk.content, (self.scans / "scan-xunsign" / "upload.merged.signed.apk").read_bytes())
        finally:
            cm.__exit__(None, None, None)

    def test_bypass_probe_needs_confirmation_and_the_command_carries_it(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            dev = f"{runner_id}:emu-5554"
            # Without confirm_bypass the session is refused and nothing is sent to the runner.
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(dev, probes=[{"id": "android.net.pinning-bypass"}]))
            self.assertEqual(r.status_code, 400)
            self.assertIn("confirm_bypass", r.json()["detail"])
            # With it, the start command carries bypass_confirmed and the probe's intrusiveness, and the consent
            # records the confirmation.
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(dev, probes=[{"id": "android.net.pinning-bypass"}], confirm_bypass=True))
            self.assertEqual(r.status_code, 201, r.text)
            self.assertTrue(r.json()["consent"]["bypass_confirmed"])
            cmd = ws.receive_json()
            self.assertTrue(cmd["bypass_confirmed"])
            self.assertEqual(cmd["probes"][0]["intrusiveness"], "bypass")
        finally:
            cm.__exit__(None, None, None)

    def test_reinstall_is_off_by_default_and_when_asked_reaches_the_command_the_consent_and_the_row(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            dev = f"{runner_id}:emu-5554"
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(dev, options={"reinstall": "yes"}))
            self.assertEqual(r.status_code, 422)   # strict bool: no truthy strings
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(dev))
            self.assertEqual(r.status_code, 201, r.text)
            self.assertNotIn("reinstall_confirmed", r.json()["consent"])
            self.assertFalse(r.json()["options"]["reinstall"])
            self.assertFalse(ws.receive_json()["reinstall"])
            self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{r.json()['session_id']}/stop")
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": r.json()["session_id"], "state": "done"})
            ws.send_json({"type": "heartbeat", "ts_ms": 1})
            self._wait_state(r.json()["session_id"], "done")
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(dev, options={"reinstall": True}))
            self.assertEqual(r.status_code, 201, r.text)
            self.assertTrue(r.json()["consent"]["reinstall_confirmed"])
            self.assertTrue(r.json()["options"]["reinstall"])
            self.assertTrue(ws.receive_json()["reinstall"])
        finally:
            cm.__exit__(None, None, None)

    def test_unknown_probe_and_bad_param_are_refused(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(f"{runner_id}:emu-5554", probes=[{"id": "android.nope"}]))
            self.assertEqual(r.status_code, 400)
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                 json=_body(f"{runner_id}:emu-5554",
                                            probes=[{"id": "android.crypto.cipher-trace",
                                                     "params": {"max_events_per_sec": "lots"}}]))
            self.assertEqual(r.status_code, 400)
        finally:
            cm.__exit__(None, None, None)


class GuidedModeTests(DynamicSessionTestCase):
    RULE = "MASTG-TEST-0232"  # covered by android.crypto.cipher-trace

    def _create(self, ws, runner_id, **over):
        r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554", **over))
        if r.status_code == 201:
            ws.receive_json()  # the start command
        return r

    def _tick(self, sid, rule, done=True):
        return self.client.put(f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/checklist/{rule}", json={"done": done})

    def test_mode_is_validated_and_stored(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            for bad in ("robot", "GUIDED", "", 1, None):
                with self.subTest(mode=bad):
                    self.assertEqual(self._create(ws, runner_id, mode=bad).status_code, 422)
            r = self._create(ws, runner_id)
            self.assertEqual((r.json()["mode"], r.json()["checklist"]), ("manual", {}))
            first = r.json()["session_id"]
            self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{first}/stop")
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": first, "state": "done"})
            self._wait_state(first, "done")
            r = self._create(ws, runner_id, mode="guided")
            self.assertEqual(r.status_code, 201, r.text)
            listed = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions").json()
            self.assertEqual(sorted(s["mode"] for s in listed), ["guided", "manual"])
        finally:
            cm.__exit__(None, None, None)

    def test_checklist_ticks_are_stored_and_validated(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            sid = self._create(ws, runner_id, mode="guided").json()["session_id"]
            # preparing: the app is not instrumented yet, so a tick cannot claim the feature ran under the probes
            early = self._tick(sid, self.RULE)
            self.assertEqual(early.status_code, 409)
            self.assertIn("running", early.json()["detail"])
            ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
            self._wait_state(sid, "running")
            r = self._tick(sid, self.RULE)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(list(r.json()["checklist"]), [self.RULE])
            self.assertEqual(list(self._tick(sid, "MASTG-TEST-0221").json()["checklist"]), [self.RULE, "MASTG-TEST-0221"])
            self.assertEqual(list(self._tick(sid, self.RULE, done=False).json()["checklist"]), ["MASTG-TEST-0221"])
            self.assertEqual(self._tick(sid, "MASTG-TEST-0287").status_code, 404)  # not covered by this probe
            self.assertEqual(self._tick("nope", self.RULE).status_code, 404)
            bad = self.client.put(f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/checklist/{self.RULE}",
                                  json={"done": "yes"})
            self.assertEqual(bad.status_code, 422)
            # Ended: the checklist is frozen, so a tick cannot be added after the fact.
            self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/stop")
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": sid, "state": "done"})
            self._wait_state(sid, "done")
            ended = self._tick(sid, self.RULE)
            self.assertEqual(ended.status_code, 409)
            self.assertIn("ended", ended.json()["detail"])
        finally:
            cm.__exit__(None, None, None)

    def test_ticks_are_accepted_while_paused_and_stopping(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            sid = self._create(ws, runner_id, mode="guided").json()["session_id"]
            ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
            self._wait_state(sid, "running")
            self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/pause")
            ws.receive_json()
            self.assertEqual(self._tick(sid, self.RULE).status_code, 200)
            self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/stop")
            ws.receive_json()
            self.assertEqual(self._wait_state(sid, "stopping")["state"], "stopping")
            self.assertEqual(self._tick(sid, "MASTG-TEST-0221").status_code, 200)
        finally:
            cm.__exit__(None, None, None)

    def test_a_manual_session_has_no_checklist(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            sid = self._create(ws, runner_id).json()["session_id"]
            self.assertEqual(self._tick(sid, self.RULE).status_code, 409)
        finally:
            cm.__exit__(None, None, None)


class SessionLifecycleTests(DynamicSessionTestCase):
    def _start(self, ws, runner_id):
        r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
        self.assertEqual(r.status_code, 201, r.text)
        session_id = r.json()["session_id"]
        command = ws.receive_json()
        self.assertEqual(command["op"], "start")
        self.assertEqual(command["session_id"], session_id)
        self.assertEqual(command["package"], BUNDLE)
        return session_id, command

    def test_full_flow_events_stored_acked_and_done(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            session_id, command = self._start(ws, runner_id)
            self.assertEqual(len(command["probes"]), 1)
            self.assertEqual(command["probes"][0]["id"], "android.crypto.cipher-trace")
            apk = self.client.get(command["apk_path"])
            self.assertEqual(apk.content, b"APKBYTES")

            ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
            for ev in FakeBackend(FIXTURE).events(session_id):
                ws.send_json({"type": "event", "event": ev})
                ack = ws.receive_json()
                self.assertEqual(ack, {"type": "ack", "session_id": session_id, "seq": ev["seq"]})

            session = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}").json()
            self.assertEqual(session["state"], "running")
            self.assertEqual(session["event_count"], 4)
            events = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/events").json()
            self.assertEqual([e["kind"] for e in events],
                             ["runner.progress", "crypto.cipher.init", "net.http", "runner.dropped"])
            self.assertEqual(events[1]["data"]["algorithm"], "AES/ECB/PKCS5Padding")
            filtered = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/events",
                                       params={"kind": "net."}).json()
            self.assertEqual([e["kind"] for e in filtered], ["net.http"])

            stop = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/stop").json()
            self.assertEqual(stop["state"], "stopping")
            self.assertEqual(ws.receive_json()["op"], "stop")
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "done"})
            ws.send_json({"type": "heartbeat", "ts_ms": 1})  # keeps the loop turning
            final = self._wait_state(session_id, "done")
            self.assertEqual(final["state"], "done")
            self.assertIsNotNone(final["finished_at"])
            again = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/stop")
            self.assertEqual(again.json()["state"], "done")  # stop is idempotent
        finally:
            cm.__exit__(None, None, None)

    def test_session_list_carries_event_counts(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            session_id, _ = self._start(ws, runner_id)
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
            for ev in FakeBackend(FIXTURE).events(session_id):
                ws.send_json({"type": "event", "event": ev})
                ws.receive_json()
            rows = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions").json()
            self.assertEqual(rows[0]["event_count"], 4)
            # The runner's own notes (progress, dropped) are not something the session recorded about the app.
            self.assertEqual(rows[0]["recorded_count"], 2)
            one = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}").json()
            self.assertEqual((one["event_count"], one["recorded_count"]), (4, 2))
        finally:
            cm.__exit__(None, None, None)

    def test_pause_and_resume(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            session_id, _ = self._start(ws, runner_id)
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
            self._wait_state(session_id, "running")
            paused = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/pause").json()
            self.assertEqual(paused["state"], "paused")
            self.assertEqual(ws.receive_json()["op"], "pause")
            resumed = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/resume").json()
            self.assertEqual(resumed["state"], "running")
            self.assertEqual(ws.receive_json()["op"], "resume")
            again = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/resume")
            self.assertEqual(again.status_code, 200)  # resuming a running session is a no-op
            self.assertEqual(again.json()["state"], "running")
        finally:
            cm.__exit__(None, None, None)

    def test_reattach_forwards_command_while_active_and_refuses_terminal(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            session_id, _ = self._start(ws, runner_id)
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
            self._wait_state(session_id, "running")
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "paused"})
            self._wait_state(session_id, "paused")
            re = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/reattach")
            self.assertEqual(re.status_code, 200)
            self.assertEqual(ws.receive_json(), {"type": "command", "op": "reattach", "session_id": session_id})
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "stopping"})
            self._wait_state(session_id, "stopping")
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "done"})
            self._wait_state(session_id, "done")
            dead = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/reattach")
            self.assertEqual(dead.status_code, 409)
        finally:
            cm.__exit__(None, None, None)

    def test_stop_while_preparing_is_sent_and_the_runner_ends_it_aborted(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            session_id, _ = self._start(ws, runner_id)  # still preparing: the app was never opened (attach mode)
            stopped = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/stop").json()
            self.assertEqual(stopped["state"], "stopping")
            self.assertEqual(ws.receive_json()["op"], "stop")
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "aborted",
                          "error": "stopped before the probes were loaded"})
            row = self._wait_state(session_id, "aborted")
            self.assertEqual(row["error"], "stopped before the probes were loaded")
            # The device is free again: a new session on it is accepted.
            again = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
            self.assertEqual(again.status_code, 201, again.text)
        finally:
            cm.__exit__(None, None, None)

    def test_a_second_stop_ends_a_session_the_runner_never_confirmed(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            session_id, _ = self._start(ws, runner_id)
            url = f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/stop"
            self.assertEqual(self.client.post(url).json()["state"], "stopping")
            self.assertEqual(ws.receive_json()["op"], "stop")
            # Within the grace period a repeated Stop only asks the runner again.
            self.assertEqual(self.client.post(url).json()["state"], "stopping")
            self.assertEqual(ws.receive_json()["op"], "stop")
            with patch.object(sessions, "STOP_CONFIRM_S", 0):
                row = self.client.post(url).json()
            self.assertEqual(row["state"], "aborted")
            self.assertEqual(row["error"], "the runner did not confirm the stop")
        finally:
            cm.__exit__(None, None, None)

    def test_one_active_session_per_device(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            self._start(ws, runner_id)
            second = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
            self.assertEqual(second.status_code, 409)
        finally:
            cm.__exit__(None, None, None)

    def test_disconnect_aborts_active_session_and_keeps_its_events(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        session_id, _ = self._start(ws, runner_id)
        ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
        ws.send_json({"type": "event", "event": next(FakeBackend(FIXTURE).events(session_id))})
        ws.receive_json()
        cm.__exit__(None, None, None)
        session = self._wait_state(session_id, "aborted")
        self.assertEqual(session["state"], "aborted")
        self.assertEqual(session["error"], "runner disconnected")
        self.assertEqual(session["event_count"], 1)

    def test_invalid_and_foreign_events_are_not_stored(self):
        runner_id, token = self._runner()
        other_id, other_token = self._runner("other")
        cm, ws = self._connect(token)
        cm2, ws2 = self._connect(other_token, devices=(dict(DEVICE, serial="emu-2"),))
        try:
            session_id, _ = self._start(ws, runner_id)
            leak = {"schema_version": 1, "session_id": session_id, "seq": 1, "ts_ms": 1, "source": "frida",
                    "kind": "storage.prefs.write", "data": {"pref_name": "t", "key": "SECRET-VALUE"}}
            ws.send_json({"type": "event", "event": leak})
            foreign = {"schema_version": 1, "session_id": session_id, "seq": 2, "ts_ms": 2, "source": "runner",
                       "kind": "runner.progress", "data": {}}
            ws2.send_json({"type": "event", "event": foreign})
            ws2.send_json({"type": "heartbeat", "ts_ms": 1})
            ws.send_json({"type": "heartbeat", "ts_ms": 1})
            events = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/events").json()
            self.assertEqual(events, [])
        finally:
            cm2.__exit__(None, None, None)
            cm.__exit__(None, None, None)


class ReplacedConnectionTests(DynamicSessionTestCase):
    def _start(self, ws, runner_id):
        r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
        self.assertEqual(r.status_code, 201, r.text)
        session_id = r.json()["session_id"]
        self.assertEqual(ws.receive_json()["op"], "start")
        return session_id, None

    def test_replaced_socket_closing_does_not_abort_the_new_socket_sessions(self):
        """The same runner reconnects (network blip) and reports its session. Closing the old socket
        after the new one attached must leave the session alone."""
        import time
        runner_id, token = self._runner()
        old_cm, old_ws = self._connect(token)
        session_id, _ = self._start(old_ws, runner_id)
        old_ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
        self._wait_state(session_id, "running")

        new_cm, new_ws = self._connect(token, active_sessions=[session_id])
        try:
            old_cm.__exit__(None, None, None)
            time.sleep(0.5)
            session = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}").json()
            self.assertEqual(session["state"], "running")
            self.assertIsNone(session["error"])
            new_ws.send_json({"type": "session_state", "session_id": session_id, "state": "done"})
            self.assertEqual(self._wait_state(session_id, "done")["state"], "done")
        finally:
            new_cm.__exit__(None, None, None)

    def test_restarted_runner_without_the_session_aborts_it(self):
        """A new runner process has no memory of the session: it reports no active sessions, so the
        web service aborts the session, keeping what was already stored."""
        runner_id, token = self._runner()
        old_cm, old_ws = self._connect(token)
        session_id, _ = self._start(old_ws, runner_id)
        old_ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
        self._wait_state(session_id, "running")

        new_cm, new_ws = self._connect(token, active_sessions=[])
        try:
            session = self._wait_state(session_id, "aborted")
            self.assertEqual(session["state"], "aborted")
            self.assertEqual(session["error"], "runner reconnected without this session")
        finally:
            new_cm.__exit__(None, None, None)
            old_cm.__exit__(None, None, None)


class SseTests(DynamicSessionTestCase):
    def test_stream_resumes_after_last_event_id_and_ends_when_terminal(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
            session_id = r.json()["session_id"]
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
            for ev in FakeBackend(FIXTURE).events(session_id):
                ws.send_json({"type": "event", "event": ev})
                ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "error",
                          "error": "frida lost the process"})
            ws.send_json({"type": "heartbeat", "ts_ms": 1})

            body = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}/stream",
                                   headers={"Last-Event-ID": "2"}).text
            ids = [line[4:] for line in body.splitlines() if line.startswith("id: ")]
            self.assertEqual(ids, ["3", "4"])
            self.assertIn("event: status", body)
            self.assertIn("frida lost the process", body)
            self.assertTrue(body.rstrip().endswith("event: end\ndata: {}"))
        finally:
            cm.__exit__(None, None, None)


class RecoveryAndGatingTests(DynamicSessionTestCase):
    def test_startup_marks_active_sessions_aborted(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
        session_id = r.json()["session_id"]
        import asyncio
        n = asyncio.run(sessions.reconcile_on_startup())
        self.assertEqual(n, 1)
        cm.__exit__(None, None, None)
        session = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}").json()
        self.assertEqual(session["state"], "aborted")
        self.assertEqual(session["error"], "web service restarted")

    def test_everything_but_status_is_404_when_disabled(self):
        with patch.object(settings, "dynamic_enabled", False):
            self.assertEqual(self.client.get("/api/v1/dynamic/probes").status_code, 404)
            self.assertEqual(self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions").status_code, 404)
            self.assertEqual(self.client.post("/api/v1/dynamic/runners/token", json={"label": "x"}).status_code, 404)
            self.assertEqual(self.client.get("/api/v1/dynamic/status").json(), {"enabled": False, "runners": [],
                                                                                 "devices": []})

    def test_transition_table(self):
        self.assertTrue(sessions.transition_allowed("running", "paused"))
        self.assertFalse(sessions.transition_allowed("done", "running"))
        self.assertFalse(sessions.transition_allowed("created", "running"))

    def test_probe_listing_filters_by_intrusiveness(self):
        rows = self.client.get("/api/v1/dynamic/probes", params={"intrusiveness": "active", "origin": "builtin"}).json()
        self.assertEqual(
            sorted(r["id"] for r in rows),
            ["android.biometric.auth-test", "android.ui.flag-secure-bypass",
             "android.ui.touch-filter-probe", "android.webview.debug-enable"],
        )
        bypass = self.client.get("/api/v1/dynamic/probes", params={"intrusiveness": "bypass", "origin": "builtin"}).json()
        self.assertEqual(
            sorted(r["id"] for r in bypass),
            ["android.detect.emulator-debug-bypass", "android.detect.root-frida-bypass", "android.net.pinning-bypass"],
        )
        rows = self.client.get("/api/v1/dynamic/probes", params={"origin": "builtin"}).json()
        self.assertEqual(len(rows), 17)
        self.assertTrue(all(len(r["sha256"]) == 64 for r in rows))


class StateWriteRaceTests(DynamicSessionTestCase):
    def test_a_write_based_on_a_stale_read_cannot_overwrite_a_finished_session(self):
        # The start path read 'created' and was slow to write 'preparing' while the runner's replies
        # (running, done) were applied. The late write must not put the session back to preparing.
        import asyncio
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
            session_id = r.json()["session_id"]
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "running"})
            self._wait_state(session_id, "running")
            ws.send_json({"type": "session_state", "session_id": session_id, "state": "done"})
            self.assertEqual(self._wait_state(session_id, "done")["state"], "done")
        finally:
            cm.__exit__(None, None, None)

        async def stale_then_fresh():
            scan_dir = await sessions._locate(session_id)
            real_fetch = sessions._fetch_row
            calls = {"n": 0}

            async def fetch(sd, sid):
                row = await real_fetch(sd, sid)
                if calls["n"] == 0 and row is not None:
                    calls["n"] += 1
                    return dict(row, state="created")  # the stale read
                return row

            with patch.object(sessions, "_fetch_row", fetch):
                try:
                    await sessions._set_state(scan_dir, session_id, "preparing")
                    return "accepted"
                except sessions.InvalidTransition:
                    return "rejected"

        self.assertEqual(asyncio.run(stale_then_fresh()), "rejected")
        self.assertEqual(self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{session_id}").json()["state"], "done")


class D6CompareAndArtifactsTests(DynamicSessionTestCase):
    def test_auto_mode_artifacts_ingest_and_session_compare(self):
        import base64
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            body_a = _body(f"{runner_id}:emu-5554", mode="automated")
            body_a["options"] = {"capture_fsdiff": True, "capture_screenshots": True}
            ra = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=body_a)
            self.assertEqual(ra.status_code, 201, ra.text)
            sid_a = ra.json()["session_id"]
            cmd_a = ws.receive_json()
            self.assertTrue(cmd_a["fsdiff"]["enabled"])
            self.assertTrue(cmd_a["screenshots"]["enabled"])
            ws.send_json({"type": "session_state", "session_id": sid_a, "state": "running"})
            self._wait_state(sid_a, "running")
            png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
            ws.send_json({"type": "artifact", "session_id": sid_a, "artifact_id": "shot-1",
                          "kind": "screenshot", "ts_ms": 1234, "data_b64": base64.b64encode(png).decode()})
            ws.send_json({"type": "session_state", "session_id": sid_a, "state": "done"})
            self._wait_state(sid_a, "done")

            rb = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions",
                                  json=_body(f"{runner_id}:emu-5554", mode="manual"))
            sid_b = rb.json()["session_id"]
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": sid_b, "state": "done"})
            self._wait_state(sid_b, "done")

            arts = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid_a}/artifacts").json()
            self.assertEqual([(x["artifact_id"], x["kind"]) for x in arts], [("shot-1", "screenshot")])
            dl = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid_a}/artifacts/shot-1")
            self.assertEqual((dl.status_code, dl.content), (200, png))

            cmp_res = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/compare",
                                      params={"a": sid_a, "b": sid_b})
            self.assertEqual(cmp_res.status_code, 200, cmp_res.text)
            self.assertEqual(cmp_res.json()["session_a"]["mode"], "automated")
            self.assertEqual(cmp_res.json()["session_b"]["mode"], "manual")
        finally:
            cm.__exit__(None, None, None)

    def test_update_session_probes_mid_session_reloads_runner_and_gates_bypass(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            r = self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
            self.assertEqual(r.status_code, 201, r.text)
            sid = r.json()["session_id"]
            ws.receive_json()  # start
            ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
            self._wait_state(sid, "running")

            # Add a second passive probe while session is running.
            upd = self.client.put(
                f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/probes",
                json={"probes": [
                    {"id": "android.crypto.cipher-trace", "params": {}},
                    {"id": "android.storage.prefs-write", "params": {}},
                ]},
            )
            self.assertEqual(upd.status_code, 200, upd.text)
            self.assertEqual(
                [p["id"] for p in upd.json()["probes"]],
                ["android.crypto.cipher-trace", "android.storage.prefs-write"],
            )
            cmd = ws.receive_json()
            self.assertEqual(cmd["op"], "reload_probes")
            self.assertEqual(
                [p["id"] for p in cmd["probes"]],
                ["android.crypto.cipher-trace", "android.storage.prefs-write"],
            )

            # Adding a bypass probe mid-session requires confirm_bypass=true.
            denied = self.client.put(
                f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/probes",
                json={"probes": [
                    {"id": "android.crypto.cipher-trace", "params": {}},
                    {"id": "android.net.pinning-bypass", "params": {}},
                ]},
            )
            self.assertEqual(denied.status_code, 400)
            ok_bp = self.client.put(
                f"/api/v1/scans/{SCAN}/dynamic/sessions/{sid}/probes",
                json={"probes": [
                    {"id": "android.crypto.cipher-trace", "params": {}},
                    {"id": "android.net.pinning-bypass", "params": {}},
                ], "confirm_bypass": True},
            )
            self.assertEqual(ok_bp.status_code, 200, ok_bp.text)
            cmd2 = ws.receive_json()
            self.assertTrue(cmd2["bypass_confirmed"])
        finally:
            cm.__exit__(None, None, None)


if __name__ == "__main__":
    unittest.main()
