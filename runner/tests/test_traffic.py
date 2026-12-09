"""Flow to event conversion: redaction, cleartext and token-in-URL detection, line encoding, and the
mitmproxy addon driven with stand-in flow objects."""
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from malimite_runner import mitm_addon, traffic
from malimite_runner.events import validate_event


def _flow(**kw):
    base = {"method": "post", "scheme": "http", "host": "api.example.com", "port": 80, "path": "/login",
            "query": "user=bob&token=abc123secret&page=2", "status": 200,
            "req_headers": [("Authorization", "Bearer very-secret"), ("User-Agent", "okhttp"),
                            ("Cookie", "sid=1")],
            "resp_headers": [("Set-Cookie", "s=2"), ("Content-Type", "application/json")],
            "req_content": b"password=hunter2", "resp_content": b"{}"}
    base.update(kw)
    return base


class FlowToEventTests(unittest.TestCase):
    def test_sensitive_values_never_appear_in_the_event(self):
        text = json.dumps(traffic.flow_to_event(_flow()))
        for secret in ("very-secret", "abc123secret", "hunter2", "sid=1", "s=2"):
            self.assertNotIn(secret, text)

    def test_redaction_keeps_shape_not_content(self):
        data = traffic.flow_to_data(_flow())
        self.assertEqual(data["req_headers"]["authorization"]["len"], len("Bearer very-secret"))
        self.assertEqual(len(data["req_headers"]["authorization"]["sha256_8"]), 8)
        self.assertEqual(data["req_headers"]["user-agent"], "okhttp")
        self.assertEqual(data["query"], "user=bob&token=<redacted>&page=2")
        self.assertEqual(data["req_body"]["size"], len(b"password=hunter2"))
        self.assertEqual(data["req_body"]["preview"], "password=<redacted>")
        self.assertTrue(data["req_body"]["redacted"])

    def test_body_preview_redacts_json_secrets_and_skips_binary(self):
        data = traffic.flow_to_data(_flow(
            req_headers=[("Content-Type", "application/json")],
            req_content=b'{"username":"alice","password":"pw1","nested":{"jwt":"aaa.bbb.ccc"}}',
            resp_content=b'{"ok":true,"token":"tok99","role":"user"}',
        ))
        self.assertIn('"username": "alice"', data["req_body"]["preview"])
        self.assertIn('"password": "<redacted>"', data["req_body"]["preview"])
        self.assertIn('"jwt": "<redacted>"', data["req_body"]["preview"])
        self.assertNotIn("pw1", data["req_body"]["preview"])
        self.assertIn('"ok": true', data["resp_body"]["preview"])
        self.assertIn('"token": "<redacted>"', data["resp_body"]["preview"])
        self.assertNotIn("tok99", data["resp_body"]["preview"])

        bin_data = traffic.flow_to_data(_flow(
            resp_headers=[("Content-Type", "image/png")],
            resp_content=b"\x89PNG\r\n\x1a\n\x00\x00\x00",
        ))
        self.assertTrue(bin_data["resp_body"]["binary"])
        self.assertNotIn("preview", bin_data["resp_body"])

    def test_raw_secrets_opt_in_keeps_masked_fields_and_adds_raw_values(self):
        data = traffic.flow_to_data(_flow(), raw_secrets=True)
        auth = data["req_headers"]["authorization"]
        self.assertEqual(auth["preview_masked"], "********")
        self.assertEqual(auth["raw"], "Bearer very-secret")
        self.assertEqual(data["req_body"]["preview"], "password=<redacted>")
        self.assertEqual(data["req_body"]["raw_preview"], "password=hunter2")
        self.assertEqual(data["query_raw"], "user=bob&token=abc123secret&page=2")

    def test_cleartext_and_token_in_url_flags(self):
        data = traffic.flow_to_data(_flow())
        self.assertTrue(data["cleartext"])
        self.assertEqual(data["token_in_url"], ["token"])
        self.assertEqual(data["sensitive_req_headers"], ["authorization", "cookie"])
        self.assertEqual(traffic.flow_to_event(_flow())["severity_hint"], "MEDIUM")

    def test_https_and_loopback_are_not_cleartext(self):
        self.assertFalse(traffic.flow_to_data(_flow(scheme="https", port=443))["cleartext"])
        self.assertFalse(traffic.flow_to_data(_flow(host="127.0.0.1"))["cleartext"])
        self.assertFalse(traffic.flow_to_data(_flow(host="localhost"))["cleartext"])
        self.assertFalse(traffic.flow_to_data(_flow(host="::1"))["cleartext"])
        self.assertEqual(traffic.flow_to_event(_flow(scheme="https", query=""))["severity_hint"], "INFO")

    def test_event_is_a_valid_envelope_once_numbered(self):
        raw = traffic.flow_to_event(_flow())
        env = {"schema_version": 1, "session_id": "s", "seq": 1, "ts_ms": 1, "source": raw["source"],
               "kind": raw["kind"], "probe_id": None, "thread": None, "stack": [], "data": raw["data"],
               "severity_hint": raw["severity_hint"], "redacted": True}
        validate_event(env)

    def test_tls_failure_event(self):
        raw = traffic.tls_failure_event("pinned.example.com", 443, "certificate unknown", "client")
        self.assertEqual(raw["kind"], "net.tls.pin")
        self.assertTrue(raw["data"]["likely_pinning"])
        self.assertFalse(traffic.tls_failure_event("h", 443, "x", "server")["data"]["likely_pinning"])

    def test_line_round_trip_and_garbage(self):
        ev = traffic.flow_to_event(_flow())
        self.assertEqual(traffic.decode_line(traffic.encode_line(ev)), ev)
        self.assertIsNone(traffic.decode_line("some mitmproxy log line"))
        self.assertIsNone(traffic.decode_line("MALIMITE_EVENT {not json"))
        self.assertIsNone(traffic.decode_line("MALIMITE_EVENT [1]"))

    def test_header_flood_is_capped(self):
        many = [(f"X-H{i}", "v") for i in range(500)]
        self.assertLessEqual(len(traffic.flow_to_data(_flow(req_headers=many))["req_headers"]), traffic.MAX_HEADERS)


class AddonTests(unittest.TestCase):
    def test_response_hook_prints_one_event_line(self):
        req = SimpleNamespace(method="GET", scheme="https", pretty_host="a.example.com", port=443,
                              path="/v1/items?api_key=zzz", headers=SimpleNamespace(items=lambda: [("Accept", "*/*")]),
                              raw_content=b"")
        resp = SimpleNamespace(status_code=200, headers=SimpleNamespace(items=lambda: []), raw_content=b"abc")
        buf = io.StringIO()
        with redirect_stdout(buf):
            mitm_addon.MalimiteAddon().response(SimpleNamespace(id="f" * 32, request=req, response=resp))
        ev = traffic.decode_line(buf.getvalue().strip())
        self.assertEqual(ev["kind"], "net.http")
        self.assertEqual(ev["data"]["path"], "/v1/items")
        self.assertEqual(ev["data"]["token_in_url"], ["api_key"])
        self.assertNotIn("zzz", buf.getvalue())

    def test_only_flows_from_the_socks5_listener_are_claimed_for_the_app(self):
        req = SimpleNamespace(method="GET", scheme="http", pretty_host="example.com", port=80, path="/",
                              headers=SimpleNamespace(items=lambda: []), raw_content=b"")
        resp = SimpleNamespace(status_code=200, headers=SimpleNamespace(items=lambda: []), raw_content=b"")
        owned = {}
        for mode in ("socks5", "regular"):
            client = SimpleNamespace(proxy_mode=SimpleNamespace(type_name=mode))
            buf = io.StringIO()
            with redirect_stdout(buf):
                mitm_addon.MalimiteAddon().response(SimpleNamespace(id="f" * 32, request=req, response=resp,
                                                                    client_conn=client))
            owned[mode] = traffic.decode_line(buf.getvalue().strip())["data"].get("app_owned")
        self.assertEqual(owned, {"socks5": True, "regular": None})

    def test_mitmdump_gets_a_socks5_listener_only_in_tunnel_mode(self):
        from malimite_runner.mitm import MitmProxy
        for socks in (False, True):
            cmds = []

            def popen(cmd, **_):
                cmds.append(cmd)
                return SimpleNamespace(poll=lambda: 1, stdout=[])
            proxy = MitmProxy(Path("/nonexistent"), popen=popen, port=18080, socks=socks)
            with self.assertRaises(RuntimeError), patch.object(Path, "mkdir"):
                proxy.start(lambda e: None)
            modes = [cmds[0][i + 1] for i, a in enumerate(cmds[0]) if a == "--mode"]
            self.assertEqual(modes, ["regular@18080"] + ([f"socks5@{proxy.socks_port}"] if socks else []))

    def test_tls_failed_client_hook(self):
        data = SimpleNamespace(context=SimpleNamespace(server=SimpleNamespace(address=("p.example.com", 443))),
                               conn=SimpleNamespace(error="unknown ca"))
        buf = io.StringIO()
        with redirect_stdout(buf):
            mitm_addon.MalimiteAddon().tls_failed_client(data)
        ev = traffic.decode_line(buf.getvalue().strip())
        self.assertEqual((ev["kind"], ev["data"]["host"], ev["data"]["side"]), ("net.tls.pin", "p.example.com", "client"))

    def test_tls_failed_client_names_the_sni_host_behind_socks5(self):
        data = SimpleNamespace(context=SimpleNamespace(server=SimpleNamespace(address=("54.172.45.38", 443))),
                               conn=SimpleNamespace(error="unknown ca", sni="httpbin.org"))
        buf = io.StringIO()
        with redirect_stdout(buf):
            mitm_addon.MalimiteAddon().tls_failed_client(data)
        ev = traffic.decode_line(buf.getvalue().strip())
        self.assertEqual((ev["data"]["host"], ev["data"]["port"]), ("httpbin.org", 443))


if __name__ == "__main__":
    unittest.main()


class OwnerTests(unittest.TestCase):
    def test_classify(self):
        c = traffic.classify_owner
        self.assertIsNone(c({10200}, None))
        self.assertIsNone(c(set(), 10200))
        self.assertIs(c({10200}, 10200), True)
        self.assertIs(c({1000}, 10200), False)
        self.assertIsNone(c({1000, 10200}, 10200))  # overlap: unknown, never a guess

    def test_parse_keeps_only_connections_to_the_proxy_port(self):
        text = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:A1B2 0100007F:87FB 01 00000000:00000000 00:00000000 00000000 10200 0 1 1 0 0\n"
            "   1: 0100007F:87FB 0100007F:A1B2 01 00000000:00000000 00:00000000 00000000 2000 0 1 1 0 0\n"
            "   2: 0100007F:C3D4 0100007F:1F90 01 00000000:00000000 00:00000000 00000000 10300 0 1 1 0 0\n"
            "   3: 0000000000000000FFFF00000100007F:E5F6 0000000000000000FFFF00000100007F:87FB 01 00000000:00000000 "
            "00:00000000 00000000 1000 0 1 1 0 0\n")
        self.assertEqual(traffic.parse_proxy_connections(text, 0x87FB), {0xA1B2: 10200, 0xE5F6: 1000})

    def test_tracker_prefers_the_connection_that_just_opened(self):
        now = [100.0]
        t = traffic.OwnerTracker(10200, clock=lambda: now[0])
        t.observe({1: 1000})              # a system connection, old by the time the app connects
        now[0] = 110.0
        t.observe({1: 1000, 2: 10200})
        self.assertIs(t.owner(), True)    # only the app's connection is new
        now[0] = 120.0
        t.observe({1: 1000})
        self.assertIs(t.owner(), False)   # only the system's is live

    def test_tracker_is_unknown_when_uids_overlap_or_nothing_is_seen(self):
        now = [0.0]
        t = traffic.OwnerTracker(10200, clock=lambda: now[0])
        self.assertIsNone(t.owner())
        t.observe({1: 1000, 2: 10200})
        self.assertIsNone(t.owner())
