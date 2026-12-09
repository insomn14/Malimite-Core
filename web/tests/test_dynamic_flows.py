"""D2 traffic on the web side: the traffic option reaches the runner command, net.http events are mirrored
into dyn_flows, flows can be listed and filtered, secrets never appear, and the network checks produce the
right candidates."""
import json
import unittest

from web.app.dynamic import flows
from web.app.dynamic.store import ensure_dynamic_store
from web.tests import test_dynamic_sessions as base

BUNDLE_SESSIONS = f"/api/v1/scans/{base.SCAN}/dynamic/sessions"


def _flow_event(session_id, seq, flow_id, **over):
    data = {"flow_id": flow_id, "method": "GET", "scheme": "http", "host": "api.example.com", "port": 80,
            "path": "/v1/me", "query": "", "status": 200, "req_headers": {"user-agent": "okhttp"},
            "resp_headers": {}, "cleartext": True, "token_in_url": [], "sensitive_req_headers": [],
            "req_body": None, "resp_body": {"size": 12}}
    data.update(over)
    return {"schema_version": 1, "session_id": session_id, "seq": seq, "ts_ms": 1000 + seq, "source": "mitm",
            "kind": "net.http", "probe_id": None, "thread": None, "stack": [], "data": data,
            "severity_hint": "MEDIUM", "redacted": True}


class TrafficOptionTests(base.DynamicSessionTestCase):
    def _create(self, runner_id, **options):
        body = base._body(f"{runner_id}:emu-5554")
        if options:
            body["options"] = options
        r = self.client.post(BUNDLE_SESSIONS, json=body)
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["session_id"]

    def test_default_session_has_traffic_disabled_in_the_command(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            self._create(runner_id)
            self.assertEqual(ws.receive_json()["traffic"], {"enabled": False, "system_ca": False})
        finally:
            cm.__exit__(None, None, None)

    def test_capture_option_and_system_ca_reach_the_runner_and_are_stored(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            sid = self._create(runner_id, capture_traffic=True, system_ca=True)
            self.assertEqual(ws.receive_json()["traffic"], {"enabled": True, "system_ca": True})
            row = self.client.get(f"{BUNDLE_SESSIONS}/{sid}").json()
            self.assertEqual(row["state"], "preparing")
        finally:
            cm.__exit__(None, None, None)

    def test_traffic_mode_reaches_the_runner_only_with_capture(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            self._create(runner_id, capture_traffic=True, traffic_mode="tunnel")
            self.assertEqual(ws.receive_json()["traffic"], {"enabled": True, "system_ca": False, "mode": "tunnel"})
        finally:
            cm.__exit__(None, None, None)
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            self._create(runner_id, capture_traffic=False, traffic_mode="tunnel")
            self.assertEqual(ws.receive_json()["traffic"], {"enabled": False, "system_ca": False})
        finally:
            cm.__exit__(None, None, None)

    def test_system_ca_without_capture_is_not_sent(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            self._create(runner_id, capture_traffic=False, system_ca=True)
            self.assertEqual(ws.receive_json()["traffic"], {"enabled": False, "system_ca": False})
        finally:
            cm.__exit__(None, None, None)

    def test_unknown_option_is_refused(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            body = base._body(f"{runner_id}:emu-5554")
            body["options"] = {"capture_everything": True}
            self.assertEqual(self.client.post(BUNDLE_SESSIONS, json=body).status_code, 422)
        finally:
            cm.__exit__(None, None, None)


class FlowStorageTests(base.DynamicSessionTestCase):
    def _session_with_flows(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        r = self.client.post(BUNDLE_SESSIONS, json=base._body(f"{runner_id}:emu-5554"))
        sid = r.json()["session_id"]
        ws.receive_json()
        ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
        events = [
            _flow_event(sid, 1, "f1"),
            _flow_event(sid, 2, "f2", host="secure.example.com", scheme="https", port=443, cleartext=False,
                        path="/pay", method="POST"),
            _flow_event(sid, 3, "f3", path="/login", sensitive_req_headers=["authorization"],
                        req_headers={"authorization": {"len": 18, "sha256_8": "abcd1234", "preview_masked": "********"}}),
            _flow_event(sid, 4, "f4", host="cdn.example.com", path="/dl", query="token=<redacted>&v=2",
                        token_in_url=["token"]),
        ]
        for ev in events:
            ws.send_json({"type": "event", "event": ev})
            ws.receive_json()
        return cm, ws, sid

    def test_flows_are_mirrored_and_listed_in_order(self):
        cm, ws, sid = self._session_with_flows()
        try:
            rows = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows").json()
            self.assertEqual([r["flow_id"] for r in rows], ["f1", "f2", "f3", "f4"])
            self.assertEqual(rows[1]["scheme"], "https")
            self.assertFalse(rows[1]["cleartext"])
            self.assertEqual(rows[3]["token_in_url"], ["token"])
            self.assertNotIn("req_headers", rows[0])  # the list is light; detail has headers
        finally:
            cm.__exit__(None, None, None)

    def test_app_owned_is_stored_and_listed(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            sid = self.client.post(BUNDLE_SESSIONS, json=base._body(f"{runner_id}:emu-5554")).json()["session_id"]
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
            for i, owned in enumerate((True, False, None), 1):
                ws.send_json({"type": "event", "event": _flow_event(sid, i, f"f{i}", app_owned=owned)})
                ws.receive_json()
            rows = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows").json()
            self.assertEqual([r["app_owned"] for r in rows], [True, False, None])
        finally:
            cm.__exit__(None, None, None)

    def test_filters_and_keyset_paging(self):
        cm, ws, sid = self._session_with_flows()
        try:
            url = f"{BUNDLE_SESSIONS}/{sid}/flows"
            self.assertEqual([r["flow_id"] for r in self.client.get(url, params={"host": "cdn.example.com"}).json()], ["f4"])
            self.assertEqual([r["flow_id"] for r in self.client.get(url, params={"cleartext": "false"}).json()], ["f2"])
            self.assertEqual([r["flow_id"] for r in self.client.get(url, params={"q": "login"}).json()], ["f3"])
            self.assertEqual([r["flow_id"] for r in self.client.get(url, params={"q": "post"}).json()], ["f2"])
            self.assertEqual([r["flow_id"] for r in self.client.get(url, params={"after_seq": 2, "limit": 1}).json()], ["f3"])
            self.assertEqual(self.client.get(url, params={"q": "100%"}).json(), [])  # LIKE wildcards are escaped
        finally:
            cm.__exit__(None, None, None)

    def test_flow_detail_has_headers_and_no_secret(self):
        cm, ws, sid = self._session_with_flows()
        try:
            detail = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows/f3")
            self.assertEqual(detail.status_code, 200)
            self.assertEqual(detail.json()["req_headers"]["authorization"]["len"], 18)
            self.assertEqual(self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows/nope").status_code, 404)
        finally:
            cm.__exit__(None, None, None)

    def test_raw_secrets_are_hidden_by_default_and_revealed_only_on_request(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            body = base._body(f"{runner_id}:emu-5554")
            body["options"] = {"capture_traffic": True, "capture_raw_secrets": True}
            r = self.client.post(BUNDLE_SESSIONS, json=body)
            self.assertEqual(r.status_code, 201, r.text)
            sid = r.json()["session_id"]
            start = ws.receive_json()
            self.assertEqual(start["traffic"], {"enabled": True, "system_ca": False, "raw_secrets": True})
            ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
            ev = _flow_event(
                sid, 1, "f_secret", path="/auth",
                req_headers={"authorization": {"len": 16, "sha256_8": "12345678", "preview_masked": "********",
                                               "raw": "Bearer topsecret"}},
                req_body={"size": 12, "sha256_8": "aaaa1111", "preview": "password=<redacted>",
                          "redacted": True, "raw_preview": "password=abc"},
            )
            ws.send_json({"type": "event", "event": ev})
            ws.receive_json()

            masked = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows/f_secret").json()
            self.assertTrue(masked["can_reveal"])
            self.assertNotIn("raw", masked["req_headers"]["authorization"])
            self.assertNotIn("raw_preview", masked["req_body"])
            self.assertNotIn("topsecret", json.dumps(masked))

            ev_rows = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/events").json()
            self.assertNotIn("topsecret", json.dumps(ev_rows))

            revealed = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows/f_secret", params={"reveal": "true"}).json()
            self.assertEqual(revealed["req_headers"]["authorization"]["raw"], "Bearer topsecret")
            self.assertEqual(revealed["req_body"]["raw_preview"], "password=abc")
        finally:
            cm.__exit__(None, None, None)

    def test_replayed_event_does_not_duplicate_a_flow(self):
        cm, ws, sid = self._session_with_flows()
        try:
            ws.send_json({"type": "event", "event": _flow_event(sid, 1, "f1")})
            ws.receive_json()
            self.assertEqual(len(self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows").json()), 4)
        finally:
            cm.__exit__(None, None, None)

    def test_candidates_endpoint_and_unknown_session(self):
        cm, ws, sid = self._session_with_flows()
        try:
            body = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/net-candidates").json()
            kinds = sorted(c["kind"] for c in body["candidates"])
            self.assertEqual(kinds, ["cleartext_http", "cleartext_http", "credentials_cleartext", "secret_in_url"])
            self.assertEqual(body["flow_count"], 4)
            self.assertEqual(self.client.get(f"{BUNDLE_SESSIONS}/nope/flows").status_code, 404)
        finally:
            cm.__exit__(None, None, None)

    def test_disabled_flag_hides_the_routes(self):
        from unittest.mock import patch
        from web.app.config import settings
        with patch.object(settings, "dynamic_enabled", False):
            self.assertEqual(self.client.get(f"{BUNDLE_SESSIONS}/x/flows").status_code, 404)


class AnalyzeTests(unittest.TestCase):
    def _f(self, fid, **kw):
        d = {"flow_id": fid, "host": "a.example.com", "path": "/", "cleartext": False, "token_in_url": [],
             "sensitive_req_headers": []}
        d.update(kw)
        return d

    def test_https_only_yields_nothing(self):
        self.assertEqual(flows.analyze([self._f("1"), self._f("2")]), [])

    def test_cleartext_is_grouped_per_host_and_credentials_raise_severity(self):
        out = flows.analyze([self._f("1", cleartext=True), self._f("2", cleartext=True,
                             sensitive_req_headers=["cookie"]), self._f("3", host="b.example.com", cleartext=True)])
        by_key = {c["key"]: c for c in out}
        self.assertEqual(set(by_key), {"cleartext:a.example.com", "cleartext-credentials:a.example.com",
                                       "cleartext:b.example.com"})
        self.assertEqual(by_key["cleartext:a.example.com"]["evidence_flow_ids"], ["1", "2"])
        self.assertEqual(by_key["cleartext-credentials:a.example.com"]["severity"], "HIGH")
        self.assertEqual(by_key["cleartext-credentials:a.example.com"]["params"], ["cookie"])

    def test_secret_in_url_groups_by_host_and_path(self):
        out = flows.analyze([self._f("1", path="/x", token_in_url=["token"]),
                             self._f("2", path="/x", token_in_url=["api_key"]), self._f("3", path="/y")])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["params"], ["api_key", "token"])
        self.assertEqual(out[0]["cwe"], "CWE-598")

    def test_pinning_is_informational_and_warns_about_blind_spots(self):
        out = flows.analyze([], [{"seq": 1, "data": {"host": "p.example.com", "likely_pinning": True}},
                                 {"seq": 2, "data": {"host": "q.example.com", "likely_pinning": False}}])
        self.assertEqual([(c["severity"], c["hosts"]) for c in out], [("INFO", ["p.example.com"])])
        self.assertIn("not evidence of safety", out[0]["summary"])

    def test_flows_and_pins_owned_by_another_uid_are_never_judged(self):
        data = [self._f("1", cleartext=True, app_owned=False), self._f("2", path="/s", token_in_url=["key"], app_owned=False),
                self._f("3", host="mine.example.com", cleartext=True, app_owned=True),
                self._f("4", host="who.example.com", cleartext=True, app_owned=None)]
        pins = [{"seq": 1, "data": {"host": "sys.example.com", "likely_pinning": True, "app_owned": False}},
                {"seq": 2, "data": {"host": "app.example.com", "likely_pinning": True, "app_owned": True}}]
        out = flows.analyze(data, pins)
        self.assertEqual(sorted(c["key"] for c in out),
                         ["cleartext:mine.example.com", "cleartext:who.example.com", "pinning-observed"])
        self.assertEqual([c for c in out if c["kind"] == "pinning_observed"][0]["hosts"], ["app.example.com"])

    def test_analyze_is_deterministic(self):
        data = [self._f("1", cleartext=True), self._f("2", path="/z", token_in_url=["token"])]
        self.assertEqual(flows.analyze(data), flows.analyze(list(data)))


class StoreMigrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_version_1_dyn_flows_gets_the_new_columns(self):
        import tempfile
        from pathlib import Path
        import aiosqlite
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dynamic.sqlite"
            async with aiosqlite.connect(path) as db:
                await db.execute("CREATE TABLE dyn_flows (flow_id TEXT PRIMARY KEY, session_id TEXT, seq INTEGER)")
                await db.commit()
            await ensure_dynamic_store(Path(tmp))
            async with aiosqlite.connect(path) as db:
                async with db.execute("PRAGMA table_info(dyn_flows)") as cur:
                    cols = {r[1] for r in await cur.fetchall()}
            self.assertIn("query", cols)
            self.assertIn("flags_json", cols)


class RepeaterTests(base.DynamicSessionTestCase):
    def _seed(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        sid = self.client.post(BUNDLE_SESSIONS, json=base._body(f"{runner_id}:emu-5554")).json()["session_id"]
        ws.receive_json()
        ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
        ws.send_json({"type": "event", "event": _flow_event(sid, 1, "f1", host="api.example.com", scheme="https", port=443, cleartext=False)})
        ws.receive_json()
        return cm, sid

    def test_repeater_blocks_ssrf_schemes_and_unobserved_hosts(self):
        import ipaddress
        from unittest.mock import patch
        cm, sid = self._seed()
        try:
            url = f"{BUNDLE_SESSIONS}/{sid}/repeater"
            self.assertEqual(self.client.post(url, json={"method": "GET", "url": "file:///etc/passwd"}).status_code, 422)
            self.assertEqual(self.client.post(url, json={"method": "GET", "url": "http://127.0.0.1:7070/api/v1/scans"}).status_code, 403)
            self.assertEqual(self.client.post(url, json={"method": "GET", "url": "http://localhost/admin"}).status_code, 403)
            self.assertEqual(self.client.post(url, json={"method": "GET", "url": "https://unobserved.example/a"}).status_code, 403)
            with patch.object(flows, "_resolve_ips", return_value=[ipaddress.ip_address("169.254.169.254")]):
                r = self.client.post(url, json={"method": "GET", "url": "https://api.example.com/latest/meta-data/"})
                self.assertEqual(r.status_code, 403)
                self.assertIn("restricted", r.json()["detail"].lower())
        finally:
            cm.__exit__(None, None, None)

    def test_repeater_replays_observed_host_and_keeps_captured_flows_untouched(self):
        import ipaddress
        from unittest.mock import patch
        import httpx

        sent = []

        class _MockResp:
            status_code = 200
            reason_phrase = "OK"
            headers = httpx.Headers({"content-type": "application/json", "x-replayed": "yes"})
            content = b'{"ok":true,"role":"tester"}'
            url = httpx.URL("https://api.example.com/v1/me?role=tester")

        class _MockClient:
            def __init__(self, *a, **kw): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def request(self, method, url, headers=None, content=None):
                sent.append((method, url, headers, content))
                return _MockResp()

        cm, sid = self._seed()
        try:
            with patch.object(flows, "_resolve_ips", return_value=[ipaddress.ip_address("93.184.216.34")]), \
                 patch.object(flows.httpx, "AsyncClient", _MockClient):
                r = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/repeater", json={
                    "method": "POST",
                    "url": "https://api.example.com/v1/me?role=tester",
                    "headers": {"Authorization": "Bearer abc", "Host": "evil.override", "Content-Length": "999"},
                    "body": '{"ping":1}',
                })
            self.assertEqual(r.status_code, 200, r.text)
            data = r.json()
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], 200)
            self.assertIn('"role":"tester"', data["body"])
            self.assertEqual(sent[0][0], "POST")
            self.assertNotIn("Host", sent[0][2])
            self.assertNotIn("Content-Length", sent[0][2])
            self.assertEqual(sent[0][2]["Authorization"], "Bearer abc")
            # Captured flows table stays unmodified.
            self.assertEqual([x["flow_id"] for x in self.client.get(f"{BUNDLE_SESSIONS}/{sid}/flows").json()], ["f1"])
        finally:
            cm.__exit__(None, None, None)


if __name__ == "__main__":
    unittest.main()
