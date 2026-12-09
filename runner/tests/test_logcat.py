"""Tests for runner logcat parsing, redaction, rate-limiting, and SessionManager integration."""
import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from malimite_runner import logcat
from malimite_runner.backends.android import AndroidBackend
from malimite_runner.backends.fake import FakeBackend
from malimite_runner.config import Config
from malimite_runner.events import validate_event
from malimite_runner.session_manager import SessionManager

FIXTURE = Path(__file__).parent / "fixtures" / "sample-events.jsonl"


class LogcatParseAndRedactTests(unittest.TestCase):
    def test_parses_threadtime_and_skips_headers(self):
        self.assertIsNone(logcat.parse_threadtime_line("--------- beginning of main"))
        parsed = logcat.parse_threadtime_line("12-09 10:15:01.234  1234  5678 W OkHttp  : cleartext http://a.example")
        self.assertEqual(parsed, {
            "pid": 1234, "tid": 5678, "level": "W", "tag": "OkHttp",
            "message": "cleartext http://a.example",
        })

    def test_redacts_bearer_tokens_and_kv_secrets_and_truncates(self):
        msg = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc password=hunter2 token='xyz123'"
        red = logcat.redact_log_message(msg)
        self.assertNotIn("eyJhbGci", red)
        self.assertNotIn("hunter2", red)
        self.assertNotIn("xyz123", red)
        self.assertIn("[REDACTED]", red)

        long_msg = "x" * 1500
        self.assertEqual(len(logcat.redact_log_message(long_msg)), logcat.MAX_LOG_MESSAGE)

    def test_logcat_process_rate_limits_and_produces_valid_envelopes(self):
        emitted = []
        # Emit 5 threadtime lines quickly with max_per_sec=2 so 3 are rate-limited.
        script = (
            "for i in range(5):\n"
            "    print(f'12-09 10:15:01.00{i}  100  200 I Tag: line {i} token=secret{i}', flush=True)\n"
        )
        proc = logcat.LogcatProcess([sys.executable, "-c", script], emitted.append, max_per_sec=2)
        try:
            proc._thread.join(timeout=2.0)
        finally:
            proc.stop()
        self.assertEqual(len(emitted), 2)
        for idx, raw in enumerate(emitted):
            self.assertNotIn(f"secret{idx}", raw["data"]["message"])
            env = validate_event({
                "schema_version": 1, "session_id": "s1", "seq": idx + 1, "ts_ms": 1000 + idx, **raw,
            })
            self.assertEqual(env["source"], "logcat")
            self.assertEqual(env["kind"], "log.line")


class AndroidLogcatCmdTests(unittest.TestCase):
    def test_uses_uid_filter_on_sdk_29_plus(self):
        backend = AndroidBackend()
        backend._props["emu-1"] = {"ro.build.version.sdk": "33"}
        backend.app_uid = lambda serial, pkg: 10123
        with patch.object(logcat, "LogcatProcess", return_value="HANDLE") as lp:
            h = backend.open_logcat("emu-1", "com.example", lambda e: None)
        self.assertEqual(h, "HANDLE")
        cmd = lp.call_args[0][0]
        self.assertIn("--uid=10123", cmd)

    def test_omits_uid_filter_below_sdk_29(self):
        backend = AndroidBackend()
        backend._props["emu-0"] = {"ro.build.version.sdk": "28"}
        with patch.object(logcat, "LogcatProcess", return_value="HANDLE") as lp:
            backend.open_logcat("emu-0", "com.example", lambda e: None)
        cmd = lp.call_args[0][0]
        self.assertFalse(any(a.startswith("--uid=") for a in cmd))


class SessionManagerLogcatTests(unittest.IsolatedAsyncioTestCase):
    async def test_session_starts_and_stops_logcat_when_supported(self):
        import hashlib
        lib, body = "function makeMalimite() {}", "Java.perform(function () {});"
        sha = hashlib.sha256((lib + "\n" + body).encode()).hexdigest()
        out = []
        stopped = []

        class _Handle:
            def stop(self):
                stopped.append(True)

        backend = FakeBackend(FIXTURE, delay_s=0.02)

        def _open_logcat(serial, pkg, emit):
            emit({"source": "logcat", "kind": "log.line", "probe_id": None, "thread": "1/1",
                  "stack": [], "severity_hint": None, "data": {"level": "I", "tag": "App", "pid": 1, "tid": 1, "message": "hi"}})
            return _Handle()

        backend.open_logcat = _open_logcat
        mgr = SessionManager(backend, Config(web_url="http://127.0.0.1:1", token="t", workdir=Path("/tmp/m-lc")),
                             out.append, asyncio.get_running_loop())
        mgr._fetch_apk = lambda s, c: Path("/dev/null")
        cmd = {"type": "command", "op": "start", "session_id": "s1", "serial": "fake-0",
               "package": "com.example", "apk_path": "/x", "apk_sha256": "",
               "logcat": {"enabled": True},
               "probes": [{"id": "android.crypto.cipher-trace", "version": "1.0.0", "sha256": sha,
                           "lib": lib, "body": body, "params": {}}]}
        await mgr.handle_command(cmd)
        for _ in range(50):
            await asyncio.sleep(0.02)
            if any(m.get("state") == "done" for m in out if m.get("type") == "session_state"):
                break
        evs = [m["event"] for m in out if m.get("type") == "event"]
        self.assertTrue(any(e["kind"] == "runner.progress" and e["data"].get("step") == "logcat"
                            and e["data"].get("state") == "recording" for e in evs))
        self.assertTrue(any(e["source"] == "logcat" and e["kind"] == "log.line" for e in evs))
        self.assertEqual(stopped, [True])


if __name__ == "__main__":
    unittest.main()
