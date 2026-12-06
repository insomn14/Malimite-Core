"""Multi-version Frida, web side: the pool fields a runner reports, the session block for missing/no_server, the
frida_prompt bridge op and route, and the bridge runner's MALIMITE_FRIDA_* environment."""
import typing
import unittest
from unittest.mock import patch

from web.app.config import settings
from web.app.dynamic import agent_hub
from web.app.dynamic.models import FridaPromptIn
from web.tests.test_agent_bridge import BridgeTestCase, FakeAgent, _ok
from web.tests.test_dynamic_sessions import DEVICE, SCAN, DynamicSessionTestCase, _body

KEY = {"X-Api-Key": "s3cret"}


class PoolFieldsTests(DynamicSessionTestCase):
    def _hello(self, ws, token, devices, **extra):
        ws.send_json({"type": "hello", "runner_id": "x", "version": "0.0.0", "devices": list(devices),
                      "active_sessions": [], **extra})
        self.assertEqual(ws.receive_json()["type"], "hello_ack")

    def test_pool_and_client_status_are_reported_and_sanitized(self):
        runner_id, token = self._runner()
        cm = self.client.websocket_connect("/api/v1/dynamic/runners/connect", headers={"Authorization": f"Bearer {token}"})
        ws = cm.__enter__()
        try:
            self._hello(ws, token, [dict(DEVICE, frida_client_status="installable"),
                                    dict(DEVICE, serial="odd", frida_client_status="constructor")],
                        frida_clients=["16.5.1", "17.2.1", 17, "x" * 99], frida_auto_install=True)
            devices = {d["serial"]: d for d in self.client.get("/api/v1/dynamic/devices").json()}
            self.assertEqual(devices["emu-5554"]["frida_client_status"], "installable")
            self.assertIsNone(devices["odd"]["frida_client_status"])
            [r] = self.client.get("/api/v1/dynamic/status").json()["runners"]
            self.assertEqual(r["frida_clients"], ["16.5.1", "17.2.1", "x" * 32])
            self.assertIs(r["frida_auto_install"], True)
            self.assertIsNone(r["frida_pool"])   # only known for the web's own bridge runner
            [rec] = self.client.get("/api/v1/dynamic/runners").json()
            self.assertEqual((rec["frida_clients"], rec["frida_auto_install"]), (r["frida_clients"], True))
        finally:
            cm.__exit__(None, None, None)

    def test_runner_version_and_last_seen_are_reported_and_kept_after_it_disconnects(self):
        runner_id, token = self._runner()
        cm = self.client.websocket_connect("/api/v1/dynamic/runners/connect", headers={"Authorization": f"Bearer {token}"})
        ws = cm.__enter__()
        try:
            ws.send_json({"type": "hello", "runner_id": "x", "version": "0.3.1" + "x" * 99, "devices": [],
                          "active_sessions": []})
            self.assertEqual(ws.receive_json()["type"], "hello_ack")
            [r] = self.client.get("/api/v1/dynamic/status").json()["runners"]
            self.assertEqual(r["version"], "0.3.1" + "x" * 27)
            self.assertIsInstance(r["last_seen"], float)
        finally:
            cm.__exit__(None, None, None)
        [rec] = self.client.get("/api/v1/dynamic/runners").json()
        self.assertIs(rec["connected"], False)
        self.assertIsNone(rec["version"])
        self.assertAlmostEqual(rec["last_seen"], r["last_seen"], delta=5)   # when its socket last spoke

    def test_frida_guard_is_passed_through_and_an_unknown_value_dropped(self):
        runner_id, token = self._runner()
        cm = self.client.websocket_connect("/api/v1/dynamic/runners/connect", headers={"Authorization": f"Bearer {token}"})
        ws = cm.__enter__()
        try:
            self._hello(ws, token, [dict(DEVICE, frida_guard="iptables", frida_guard_reason="r" * 999),
                                    dict(DEVICE, serial="odd", frida_guard="<b>", frida_guard_reason="x")])
            devices = {d["serial"]: d for d in self.client.get("/api/v1/dynamic/devices").json()}
            self.assertEqual(devices["emu-5554"]["frida_guard"], "iptables")
            self.assertEqual(devices["emu-5554"]["frida_guard_reason"], "r" * 300)
            self.assertIsNone(devices["odd"]["frida_guard"])
            self.assertIsNone(devices["odd"]["frida_guard_reason"])
        finally:
            cm.__exit__(None, None, None)

    def test_an_older_runner_reports_no_pool(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            [r] = self.client.get("/api/v1/dynamic/status").json()["runners"]
            self.assertEqual((r["frida_clients"], r["frida_auto_install"]), (None, None))
            self.assertIsNone(self.client.get("/api/v1/dynamic/devices").json()[0]["frida_client_status"])
        finally:
            cm.__exit__(None, None, None)


class SessionBlockTests(DynamicSessionTestCase):
    def _try(self, status, **dev):
        runner_id, token = self._runner()
        cm, ws = self._connect(token, devices=(dict(DEVICE, frida_client_status=status, **dev),))
        try:
            return self.client.post(f"/api/v1/scans/{SCAN}/dynamic/sessions", json=_body(f"{runner_id}:emu-5554"))
        finally:
            cm.__exit__(None, None, None)

    def test_missing_client_and_no_server_block_with_the_fix(self):
        r = self._try("missing")
        self.assertEqual(r.status_code, 409)
        self.assertIn("automatic install", r.json()["detail"])
        r = self._try("no_server")
        self.assertEqual(r.status_code, 409)
        self.assertIn("no frida-server", r.json()["detail"])

    def test_a_version_mismatch_no_longer_blocks(self):
        # The runner resolves the client itself: installable (and an old-style frida_match false) start normally.
        for status in ("installable", "available", None):
            with self.subTest(status=status):
                sessions_before = len(self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions").json())
                r = self._try(status, frida_match=False, frida_server="17.2.1", frida_client="16.5.1")
                self.assertEqual(r.status_code, 201, r.text)
                self.assertEqual(len(self.client.get(f"/api/v1/scans/{SCAN}/dynamic/sessions").json()),
                                 sessions_before + 1)


class FridaPromptTests(BridgeTestCase):
    def test_route_sends_frida_prompt_to_a_connected_agent(self):
        agent = FakeAgent(self._connect(), _ok)
        r = self.client.post(f"/api/v1/dynamic/agents/{self.agent_id}/frida-prompt", headers=KEY,
                             json={"reason": "Session on Pixel 7 needs frida-server 17"})
        self.assertEqual((r.status_code, r.json()), (200, {"sent": True, "throttled": False}))
        self.assertEqual((agent.cmds[0]["op"], agent.cmds[0]["args"]),
                         ("frida_prompt", {"reason": "Session on Pixel 7 needs frida-server 17"}))
        r = self.client.post(f"/api/v1/dynamic/agents/{self.agent_id}/frida-prompt", headers=KEY)  # no body
        self.assertEqual(r.status_code, 200)
        self.assertEqual(agent.cmds[1]["args"]["reason"], FridaPromptIn().reason)

    def test_route_reports_a_throttled_prompt(self):
        # The agent shows at most one prompt per 60 s and answers a later one with {throttled: true}.
        FakeAgent(self._connect(), lambda c: {"ok": True, "data": {"throttled": True}})
        r = self.client.post(f"/api/v1/dynamic/agents/{self.agent_id}/frida-prompt", headers=KEY)
        self.assertEqual((r.status_code, r.json()), (200, {"sent": False, "throttled": True}))

    def test_route_needs_the_api_key_a_connected_agent_and_a_short_reason(self):
        path = f"/api/v1/dynamic/agents/{self.agent_id}/frida-prompt"
        self.assertEqual(self.client.post(path).status_code, 401)
        self.assertEqual(self.client.post(path, headers=KEY).status_code, 409)   # paired, not connected
        self.assertEqual(self.client.post("/api/v1/dynamic/agents/a-nope/frida-prompt", headers=KEY).status_code, 409)
        FakeAgent(self._connect(), lambda c: {"ok": False, "error": "notifications are blocked"})
        self.assertEqual(self.client.post(path, headers=KEY, json={"reason": "x" * 201}).status_code, 422)
        r = self.client.post(path, headers=KEY)
        self.assertEqual((r.status_code, r.json()["detail"]), (502, "notifications are blocked"))

    def test_bridge_cmd_accepts_frida_prompt_within_the_reason_limit(self):
        FakeAgent(self._connect(), _ok)
        ok = self._bridge("POST", f"/agents/{self.agent_id}/cmd", json={"op": "frida_prompt", "args": {"reason": "r"}})
        self.assertEqual(ok.json(), {"ok": True, "data": {"echo": "frida_prompt"}})
        for args in ({}, {"reason": 5}, {"reason": "x" * 201}):
            r = self._bridge("POST", f"/agents/{self.agent_id}/cmd", json={"op": "frida_prompt", "args": args})
            self.assertEqual(r.status_code, 422, args)

    def test_frida_link_is_the_deep_link_with_a_qr_code(self):
        r = self.client.get("/api/v1/dynamic/agents/frida-link", headers=KEY).json()
        self.assertEqual(r["link"], "malimite://frida")
        self.assertTrue(r["qr_svg"].startswith("<svg"))


class ContractTests(unittest.TestCase):
    def test_frida_prompt_is_an_allowed_op_and_its_reason_limit_matches_the_route(self):
        allowed = set(typing.get_args(agent_hub.CmdIn.model_fields["op"].annotation))
        self.assertIn("frida_prompt", allowed)
        limit = next(m.max_length for m in FridaPromptIn.model_fields["reason"].metadata if hasattr(m, "max_length"))
        self.assertEqual(limit, 200)   # AGENT_BRIDGE.md: reason <= 200, also enforced on the bridge cmd route

    def test_bridge_runner_gets_the_pool_settings(self):
        with patch.object(settings, "dynamic_frida_clients", "/pool"), \
                patch.object(settings, "dynamic_frida_auto_install", False), \
                patch.object(settings, "dynamic_frida_match", "major"):
            env = agent_hub._bridge_env("tok")
        self.assertEqual((env["MALIMITE_FRIDA_CLIENTS"], env["MALIMITE_FRIDA_AUTO_INSTALL"], env["MALIMITE_FRIDA_MATCH"]),
                         ("/pool", "0", "major"))
        defaults = type(settings).model_fields
        self.assertIs(defaults["dynamic_frida_auto_install"].default, True)
        self.assertEqual(defaults["dynamic_frida_match"].default, "exact")
        self.assertTrue(defaults["dynamic_frida_clients"].default.endswith(".cache/malimite/frida-clients"))


if __name__ == "__main__":
    unittest.main()

