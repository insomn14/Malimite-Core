"""Real web service (uvicorn on a loopback port) with the real runner client (malimite_runner) and
FakeBackend. Covers: runner token, outbound WebSocket connect, device listing, APK download over
HTTP with the hash check, session start, events persisted, SSE, and the done state. No device needed."""
import asyncio
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

import uvicorn

from web.app import main
from web.app.config import settings
from web.app.dynamic import runners, sessions

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "runner"))
from malimite_runner.backends.fake import FakeBackend  # noqa: E402
from malimite_runner.client import RunnerClient  # noqa: E402
from malimite_runner.config import Config  # noqa: E402

FIXTURE = REPO / "runner" / "tests" / "fixtures" / "sample-events.jsonl"
APK = b"PK\x03\x04-e2e-apk"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _http(method: str, url: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read()
        return resp.status, (json.loads(raw) if raw and resp.headers.get("Content-Type", "").startswith("application/json") else raw)


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.patches = [
            patch.object(settings, "dynamic_enabled", True),
            patch.object(settings, "scan_dir", root / "scans"),
            patch.object(settings, "dynamic_runners_path", str(root / "runners.json")),
            patch.object(settings, "api_key", ""),
        ]
        for p in self.patches:
            p.start()
        runners.reset_live()
        sessions._active_device.clear()
        sessions._scan_of.clear()
        sessions._apk.clear()
        d = root / "scans" / "scan-e2e"
        d.mkdir(parents=True)
        (d / "meta.json").write_text(json.dumps({"scan_id": "scan-e2e", "filename": "lab.apk", "state": "done",
                                                 "decompiler": "jadx"}))
        (d / "scan.json").write_text(json.dumps({"bundleIdentifier": "com.lab.app"}))
        (d / "upload.apk").write_bytes(APK)

        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(main.app, host="127.0.0.1", port=self.port, log_level="warning", lifespan="off")
        self.server = uvicorn.Server(config)
        self.server_thread = threading.Thread(target=self.server.run, daemon=True)
        self.server_thread.start()
        deadline = time.time() + 10
        while not self.server.started and time.time() < deadline:
            time.sleep(0.02)
        self.assertTrue(self.server.started, "uvicorn did not start")

    def tearDown(self):
        self._stop_runner()
        self.server.should_exit = True
        self.server_thread.join(timeout=10)
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def _start_runner(self, token: str, backend: FakeBackend):
        cfg = Config(web_url=self.base, token=token, label="e2e", workdir=Path(self.tmp.name) / "runner")
        self.loop = asyncio.new_event_loop()
        self.runner_task = None

        async def main_coro():
            client = RunnerClient(cfg, backend)
            self.runner_task = asyncio.current_task()
            await client.run_forever()

        def run():
            asyncio.set_event_loop(self.loop)
            try:
                self.loop.run_until_complete(main_coro())
            except asyncio.CancelledError:
                pass

        self.runner_thread = threading.Thread(target=run, daemon=True)
        self.runner_thread.start()

    def _stop_runner(self):
        if getattr(self, "loop", None) is not None and self.runner_task is not None:
            self.loop.call_soon_threadsafe(self.runner_task.cancel)
            self.runner_thread.join(timeout=10)
            self.loop.close()
            self.loop = None

    def _wait(self, fn, timeout=20.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = fn()
            if value:
                return value
            time.sleep(0.05)
        self.fail("timed out waiting for condition")

    def test_full_session_through_real_websocket_and_http(self):
        _, token_body = _http("POST", f"{self.base}/api/v1/dynamic/runners/token", {"label": "e2e"})
        runner_id, token = token_body["runner_id"], token_body["token"]
        backend = FakeBackend(FIXTURE, delay_s=0.05)
        self._start_runner(token, backend)

        devices = self._wait(lambda: [d for d in _http("GET", f"{self.base}/api/v1/dynamic/devices")[1]] or None)
        self.assertEqual(devices[0]["device_id"], f"{runner_id}:fake-0")
        self.assertFalse(devices[0]["allowlist"])
        _, toggled = _http("PUT", f"{self.base}/api/v1/dynamic/devices/{devices[0]['device_id']}/allowlist",
                           {"allowed": True})
        self.assertTrue(toggled["allowed"])

        body = {"device_id": devices[0]["device_id"], "probes": [{"id": "android.crypto.cipher-trace"}],
                "consent": {"accepted": True, "statement_version": "2026-11", "scope_note": "e2e"}}
        _, created = _http("POST", f"{self.base}/api/v1/scans/scan-e2e/dynamic/sessions", body)
        session_id = created["session_id"]

        def finished():
            row = _http("GET", f"{self.base}/api/v1/scans/scan-e2e/dynamic/sessions/{session_id}")[1]
            return row if row["state"] in ("done", "error", "aborted") else None

        row = self._wait(finished)
        self.assertEqual(row["state"], "done", row)
        self.assertEqual(row["event_count"], 4)

        # The runner fetched the APK over HTTP and the hash check passed (or it would have errored).
        self.assertEqual(len(backend.prepared), 1)
        self.assertEqual(backend.prepared[0][3], APK)

        _, events = _http("GET", f"{self.base}/api/v1/scans/scan-e2e/dynamic/sessions/{session_id}/events")
        self.assertEqual([e["seq"] for e in events], [1, 2, 3, 4])
        self.assertEqual(events[1]["probe_id"], "android.crypto.cipher-trace@1.0.0")

        _, stream = _http("GET", f"{self.base}/api/v1/scans/scan-e2e/dynamic/sessions/{session_id}/stream")
        text = stream.decode()
        self.assertEqual(text.count("event: event"), 4)
        self.assertIn("event: status", text)
        self.assertTrue(text.rstrip().endswith("event: end\ndata: {}"))


if __name__ == "__main__":
    unittest.main()
