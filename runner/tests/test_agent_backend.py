"""AgentBridgeBackend against a fake web bridge API (http.server in a thread) and a fake frida module."""
import base64
import hashlib
import json
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from malimite_runner import frida_worker
from malimite_runner.backends import agent, android
from malimite_runner.backends.agent import NO_ROOT, AgentBridgeBackend
from malimite_runner.backends.base import ProbeSpec
from malimite_runner.config import from_env

AGENT = {"agent_id": "a1", "connected_at": 1,
         "device": {"model": "Pixel 7", "android": "14", "sdk": "34", "abi": "arm64-v8a", "agent_version": "0.3.0"},
         "status": {"root": True, "sessions_enabled": True, "modes": ["proxy", "tunnel"],
                    "frida": {"version": "17.5.2", "running": True, "port": 4321, "downloaded": True,
                              "source": "Florida"}}}
PY17 = "/pool/17.5.2/bin/python"
START = {"session_id": "s1", "apk_path": "/api/v1/dynamic/apk/tok", "traffic": {"enabled": False},
         "probes": [{"id": "crypto.cipher"}, {"id": "net.okhttp"}]}


class _Bridge:
    """Records every call; `answers[op]` overrides the agent's result for a command."""

    def __init__(self):
        self.calls: list[tuple[str, str, dict | None, str | None]] = []
        self.answers: dict[str, tuple[int, object]] = {}
        self.drop_hint: str | None = "`adb usb` brings the link back."
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def _reply(self, code, body):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                bridge.calls.append((self.command, self.path, body, self.headers.get("Authorization")))
                key = (body or {}).get("op") or self.path.rsplit("/", 1)[-1]
                if key in bridge.answers:
                    return self._reply(*bridge.answers[key])
                if self.path == "/api/v1/dynamic/bridge/agents":
                    return self._reply(200, [AGENT])
                if self.path.endswith("/drop"):
                    return self._reply(200, {"reason": "unanswered", "hint": bridge.drop_hint})
                if self.path.endswith("/tunnels") and self.command == "POST":
                    return self._reply(200, {"local_port": 40001})
                if self.path.endswith("/targets") or "/targets/" in self.path:
                    return self._reply(200, {})
                data = {"frida_start": {"port": 4321, "version": "17.5.2"}, "install": {"version_name": "1.0"},
                        "redirect_start": {"port": 37000, "uid": 10200}, "system_ca_install": {"name": "c8750f0d.0"},
                        "app_uid": {"uid": 10200}}
                return self._reply(200, {"ok": True, "data": data.get(key, {})})

            do_GET = do_POST = do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def ops(self):
        return [(b or {}).get("op") or f"{m} {p.split('/a1', 1)[-1]}" for m, p, b, _ in self.calls]


def _fake_frida():
    mod = types.ModuleType("frida")
    mod.__version__ = "17.5.2"
    mod.manager = MagicMock()
    mod.get_device_manager = lambda: mod.manager
    return mod


@patch("malimite_runner.frida_pool.available", lambda: {"17.5.2": PY17})
class AgentBackendTests(unittest.TestCase):
    def setUp(self):
        self.bridge = _Bridge()
        self.addCleanup(self.bridge.server.shutdown)
        self.b = AgentBridgeBackend(self.bridge.url, "tok-1")

    def test_devices_map_the_agent_status_to_preflight_fields(self):
        [dev] = self.b.list_devices()
        self.assertEqual(dev["serial"], "agent:a1")
        self.assertEqual((dev["label"], dev["android_version"], dev["sdk"], dev["abi"], dev["root"]),
                         ("Pixel 7", "14", "34", "arm64-v8a", "su"))
        self.assertEqual((dev["frida_server"], dev["frida_client"], dev["frida_match"], dev["frida_client_status"]),
                         ("17.5.2", "17.5.2", True, "available"))
        self.assertEqual(dev["frida_server_binary"], "frida-server 17.5.2 on Malimite Agent (Florida) on port 4321")
        self.assertEqual((dev["agent_version"], dev["agent_modes"], dev["adb_ok"]),
                         ("0.3.0", ["proxy", "tunnel"], True))
        self.assertEqual(self.bridge.calls[0][3], "Bearer tok-1")

    def test_device_without_root_or_frida(self):
        dev = agent.device_info({"agent_id": "x", "device": {}, "status": {"root": False, "frida": None}})
        self.assertEqual((dev["root"], dev["frida_server"], dev["frida_match"]), ("none", "none", None))
        self.assertEqual((dev["frida_client"], dev["frida_client_status"]), ("none", "no_server"))
        self.assertIn("no frida-server yet", dev["frida_server_binary_error"])

    def test_prepare_runs_consent_force_stop_install_frida_start_in_order(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        self.assertEqual(self.bridge.ops(), ["consent", "force_stop", "POST /install", "frida_start"])
        consent = self.bridge.calls[0][2]["args"]
        self.assertEqual((consent["session_id"], consent["package"], consent["timeout_s"]), ("s1", "com.example", 120))
        self.assertIn("crypto.cipher, net.okhttp", consent["summary"])
        self.assertEqual(consent["bypass"], [])
        self.assertNotIn("WARNING", consent["summary"])
        self.assertEqual(self.bridge.calls[2][2], {"apk_path": "/api/v1/dynamic/apk/tok", "package": "com.example",
                                                   "session_id": "s1"})

    def test_a_bypass_probe_is_named_as_a_warning_on_the_phone(self):
        probes = [{"id": "android.net.pinning-bypass", "intrusiveness": "bypass"},
                  {"id": "android.crypto.cipher-trace", "intrusiveness": "passive"}]
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start={**START, "probes": probes})
        consent = self.bridge.calls[0][2]["args"]
        self.assertEqual(consent["bypass"], ["android.net.pinning-bypass"])
        self.assertTrue(consent["summary"].startswith("WARNING: this session switches off certificate pinning in "
                                                      "com.example"))

    def test_prepare_error_messages(self):
        cases = [("consent", (200, {"ok": False, "error": "denied"}), "not allowed on the phone: denied"),
                 ("consent", (504, {}), "No answer on the phone"),
                 ("install", (200, {"ok": False, "error": "Root is not granted to Malimite Agent"}),
                  "could not install the app: Root is not granted to Malimite Agent"),
                 ("consent", (404, {}), "not connected")]
        for op, answer, text in cases:
            self.bridge.answers = {op: answer}
            with self.assertRaises(RuntimeError) as ctx:
                self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
            self.assertIn(text, str(ctx.exception))

    def test_a_missing_agent_carries_the_servers_reason(self):
        self.bridge.answers = {"consent": (404, {})}
        with self.assertRaises(RuntimeError) as ctx:
            self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        self.assertIn("adb usb", str(ctx.exception))
        self.assertIn("GET /drop", self.bridge.ops())

    def test_a_missing_agent_falls_back_when_the_server_has_no_reason(self):
        self.bridge.answers = {"consent": (404, {})}
        self.bridge.drop_hint = None  # the web restarted, or the agent never connected
        with self.assertRaises(RuntimeError) as ctx:
            self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        self.assertIn("Sessions from this server", str(ctx.exception))

    def test_a_signature_mismatch_says_what_happened_and_what_to_do(self):
        self.bridge.answers = {"install": (200, {"ok": False, "error": "pm install failed: Failure "
                                                 "[INSTALL_FAILED_UPDATE_INCOMPATIBLE: Package com.example signatures "
                                                 "do not match previously installed version; ignoring!]"})}
        with self.assertRaises(RuntimeError) as ctx:
            self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        msg = str(ctx.exception)
        self.assertIn("already has com.example signed with a different key", msg)
        self.assertIn("Replace an install signed with another key", msg)

    def test_reinstall_asks_the_web_to_uninstall_first_and_tells_the_phone_owner(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start={**START, "reinstall": True})
        self.assertEqual(self.bridge.ops(), ["consent", "force_stop", "POST /install", "frida_start"])
        self.assertIn("com.example is uninstalled first, which deletes its data on this phone",
                      self.bridge.calls[0][2]["args"]["summary"])
        self.assertEqual(self.bridge.calls[2][2], {"apk_path": "/api/v1/dynamic/apk/tok", "package": "com.example",
                                                   "session_id": "s1", "reinstall": True})
        self.bridge.answers = {"install": (200, {"ok": False, "error": "uninstall before install: Unknown op: uninstall"})}
        with self.assertRaisesRegex(RuntimeError, "This Malimite Agent cannot uninstall apps yet"):
            self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start={**START, "reinstall": True})

    def test_traffic_without_root_fails_before_the_phone_is_asked(self):
        self.bridge.answers = {"agents": (200, [{**AGENT, "status": {**AGENT["status"], "root": False}}])}
        with self.assertRaisesRegex(RuntimeError, NO_ROOT):
            self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start={**START, "traffic": {"enabled": True}})
        self.assertEqual(self.bridge.ops(), ["GET /api/v1/dynamic/bridge/agents"])

    def test_traffic_consent_says_what_is_captured(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example",
                       start={**START, "traffic": {"enabled": True, "system_ca": True}})
        self.assertEqual(self.bridge.ops()[1:], ["consent", "force_stop", "POST /install", "frida_start"])
        self.assertIn("network traffic will be captured and the proxy CA installed as a system CA",
                      self.bridge.calls[1][2]["args"]["summary"])

    def _ca(self) -> Path:
        der = b"\x30\x03\x02\x01\x01"
        tmp = Path(tempfile.mkdtemp()) / "ca.pem"
        tmp.write_text("-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode()
                       + "\n-----END CERTIFICATE-----\n")
        return tmp

    def test_setup_and_teardown_traffic(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        self.bridge.calls.clear()
        notes = self.b.setup_traffic("agent:a1", 18080, self._ca(), True, "com.example", socks_port=18081)
        self.assertEqual(self.bridge.ops(), ["POST /targets", "redirect_start", "system_ca_install"])
        self.assertEqual(self.bridge.calls[0][2], {"name": "socks", "port": 18081, "session_id": "s1"})
        self.assertEqual(self.bridge.calls[1][2]["args"], {"session_id": "s1", "package": "com.example",
                                                           "target": "socks", "block_quic": True})
        self.assertEqual(self.bridge.calls[2][2]["args"], {"session_id": "s1", "cert": "MAMCAQE="})
        self.assertIn("all of com.example's TCP is redirected", notes[0])
        self.assertIn("c8750f0d.0", notes[1])
        self.assertEqual(self.b.app_uid("agent:a1", "com.example"), 10200)
        self.assertEqual(self.b.proxy_connections("agent:a1", 18080), {})
        self.bridge.calls.clear()
        self.assertEqual(self.b.teardown_traffic("agent:a1"), [])
        self.assertEqual(self.bridge.ops(), ["redirect_stop", "system_ca_remove", "DELETE /targets/socks"])
        self.assertEqual(self.b.teardown_traffic("agent:a1"), [])  # nothing set up any more: no calls
        self.assertEqual(len(self.bridge.calls), 3)

    def test_setup_without_system_ca_skips_the_install(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        self.bridge.calls.clear()
        self.b.setup_traffic("agent:a1", 18080, None, False, "com.example", socks_port=18081)
        self.assertEqual(self.bridge.ops(), ["POST /targets", "redirect_start"])

    def test_teardown_tries_every_step_when_one_fails(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        self.bridge.answers = {"redirect_start": (200, {"ok": False, "error": NO_ROOT}),
                               "redirect_stop": (200, {"ok": False, "error": "iptables failed"})}
        with self.assertRaisesRegex(RuntimeError, NO_ROOT):
            self.b.setup_traffic("agent:a1", 18080, None, False, "com.example", socks_port=18081)
        self.bridge.calls.clear()
        failed = self.b.teardown_traffic("agent:a1")  # a half-done setup is still torn down
        self.assertEqual(self.bridge.ops(), ["redirect_stop", "system_ca_remove", "DELETE /targets/socks"])
        self.assertEqual(len(failed), 1)
        self.assertIn("stop the traffic redirect", failed[0])
        self.assertIn("iptables failed", failed[0])

    def test_the_bridge_backend_needs_socks(self):
        self.assertTrue(AgentBridgeBackend.traffic_needs_socks)
        self.assertFalse(android.AndroidBackend.traffic_needs_socks)

    def test_open_run_goes_through_the_tunnel_with_the_pool_client_and_stop_cleans_up(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        events = []
        with patch.object(agent, "frida_run") as run:
            self.b.open_run("agent:a1", "com.example", [], events.append, lambda r: None)
            self.assertEqual(run.call_args.args[0], "127.0.0.1:40001")
            self.assertEqual(run.call_args.kwargs["python"], PY17)
            self.assertIn(("POST", "/api/v1/dynamic/bridge/agents/a1/tunnels", {"port": 4321, "session_id": "s1"},
                           "Bearer tok-1"), self.bridge.calls)
            self.bridge.calls.clear()
            run.call_args.kwargs["cleanup"]()  # what the run handle calls on stop
        self.assertEqual(self.bridge.ops(), ["DELETE /tunnels/40001", "force_stop"])
        self.assertEqual([(e["kind"], e["data"]) for e in events],
                         [("runner.frida_client", {"state": "ready", "version": "17.5.2", "match": "exact"})])

    def test_the_frida_start_token_and_guard_reach_the_worker_and_the_listing(self):
        self.bridge.answers = {"frida_start": (200, {"ok": True, "data": {
            "port": 4321, "version": "17.5.2", "token": "t0k", "guard": "token+iptables", "guard_reason": "ok"}})}
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        with patch.object(agent, "frida_run") as run:
            self.b.open_run("agent:a1", "com.example", [], lambda e: None, lambda r: None)
        self.assertEqual(run.call_args.kwargs["token"], "t0k")
        self.assertTrue(run.call_args.kwargs["spawn"])  # SDK 34
        self.assertEqual(self.b.list_devices()[0]["frida_guard"], "token+iptables")
        self.assertNotIn("t0k", str(self.b.list_devices()))

    def test_open_run_failure_closes_the_tunnel(self):
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        with patch.object(agent, "frida_run", side_effect=RuntimeError("spawn failed")):
            with self.assertRaisesRegex(RuntimeError, "spawn failed"):
                self.b.open_run("agent:a1", "com.example", [], lambda e: None, lambda r: None)
        self.assertIn("DELETE /tunnels/40001", self.bridge.ops())

    def test_a_server_version_without_a_client_fails_before_the_tunnel(self):
        """The runner's own frida version no longer matters; the pool has no 16.5.1 and installing is off."""
        self.bridge.answers = {"frida_start": (200, {"ok": True, "data": {"port": 4321, "version": "16.5.1"}})}
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        events = []
        with self.assertRaisesRegex(RuntimeError, "No Frida client 16.5.1 and automatic install is off; set "
                                                  "MALIMITE_FRIDA_AUTO_INSTALL=1 or add a venv under .*16.5.1"):
            self.b.open_run("agent:a1", "com.example", [], events.append, lambda r: None)
        self.assertNotIn("POST /tunnels", self.bridge.ops())
        self.assertEqual(events[0]["data"]["state"], "failed")

    def test_no_frida_server_is_refused_with_where_to_get_one(self):
        self.bridge.answers = {"frida_start": (200, {"ok": True, "data": {"port": 4321, "version": ""}})}
        self.b.prepare("agent:a1", "/tmp/app.apk", "com.example", start=START)
        with self.assertRaisesRegex(RuntimeError, "This device has no frida-server. Install one in Malimite Agent "
                                                  "› Frida server"):
            self.b.open_run("agent:a1", "com.example", [], lambda e: None, lambda r: None)


def _probe():
    lib, body = "function makeMalimite() {}", "send(1);"
    return ProbeSpec(id="p", version="1", sha256=hashlib.sha256((lib + "\n" + body).encode()).hexdigest(),
                     lib=lib, body=body)


class WorkerStartTests(unittest.TestCase):
    """The spawn/attach/script path inside the Frida worker, against a fake frida module."""

    def _req(self, probes=None):
        return {"op": "start", "address": "127.0.0.1:40001", "package": "com.example", "java_bridge": None,
                "probes": probes or [android.probe_payload(_probe())]}

    def test_spawn_load_then_resume(self):
        fake = _fake_frida()
        fake.__version__ = "16.5.1"  # no Java bridge bundle needed
        device = fake.manager.add_remote_device.return_value
        device.spawn.return_value = 99
        session, script, resume = frida_worker.start(fake, self._req(), lambda e: None)
        fake.manager.add_remote_device.assert_called_once_with("127.0.0.1:40001")
        device.attach.assert_called_once_with(99)
        script.load.assert_called_once()
        device.resume.assert_not_called()  # the worker resumes after it has hooked "detached"
        resume()
        device.resume.assert_called_once_with(99)

    def test_a_probe_that_does_not_match_its_hash_is_refused_in_the_worker_too(self):
        bad = dict(android.probe_payload(_probe()), body="send(2);")
        with self.assertRaisesRegex(RuntimeError, "does not match its pinned hash"):
            frida_worker.start(_fake_frida(), self._req([bad]), lambda e: None)

    def test_spawn_not_supported_attaches_once_the_app_runs(self):
        fake = _fake_frida()
        fake.__version__ = "16.5.1"
        fake.NotSupportedError = type("NotSupportedError", (Exception,), {})
        device = fake.manager.add_remote_device.return_value
        device.spawn.side_effect = fake.NotSupportedError("unable to locate android.os.Process.setArgV0() slot")
        apps = [types.SimpleNamespace(identifier="com.example", pid=0), types.SimpleNamespace(identifier="com.example", pid=77)]
        device.enumerate_applications.side_effect = lambda: [apps.pop(0)]
        events = []
        with patch.object(frida_worker.time, "sleep"):
            _, _, resume = frida_worker.start(fake, self._req(), events.append)
        device.attach.assert_called_once_with(77)
        self.assertIsNone(resume)  # attached to a running app: nothing to resume
        self.assertEqual([(e["kind"], e["data"]["state"]) for e in events], [("runner.launch", "waiting")])

    def test_spawn_not_supported_and_app_never_opened_fails_clearly(self):
        fake = _fake_frida()
        fake.__version__ = "16.5.1"
        fake.NotSupportedError = type("NotSupportedError", (Exception,), {})
        device = fake.manager.add_remote_device.return_value
        device.spawn.side_effect = fake.NotSupportedError("setArgV0")
        device.enumerate_applications.return_value = []
        with patch.object(frida_worker, "SPAWN_FALLBACK_WAIT", 0.0):
            with self.assertRaisesRegex(RuntimeError, "cannot spawn.*com.example was not opened"):
                frida_worker.start(fake, self._req(), lambda e: None)
        device.attach.assert_not_called()


class ConfigTests(unittest.TestCase):
    def test_backend_defaults_to_android_and_is_validated(self):
        self.assertEqual(from_env({"MALIMITE_RUNNER_TOKEN": "t"}).backend, "android")
        self.assertEqual(from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_BACKEND": "Agent"}).backend, "agent")
        with self.assertRaises(SystemExit):
            from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_BACKEND": "adb"})


if __name__ == "__main__":
    unittest.main()
