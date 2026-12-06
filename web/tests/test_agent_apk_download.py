"""The Malimite Agent APK download: off without DYNAMIC_AGENT_APK, no API key, its SHA-256, a per-IP limit."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.app import main
from web.app.config import settings
from web.app.dynamic import ratelimit


class AgentApkDownloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.apk = Path(self.tmp.name) / "malimite-agent-0.3.0.apk"
        self.apk.write_bytes(b"PK\x03\x04 fake apk")
        for p in (patch.object(settings, "dynamic_enabled", True), patch.object(settings, "api_key", "k"),
                  patch.object(settings, "dynamic_agent_apk", "")):
            p.start()
            self.addCleanup(p.stop)
        for lim in ratelimit.ALL:
            lim.reset()
        self.addCleanup(lambda: [lim.reset() for lim in ratelimit.ALL])
        self.client = TestClient(main.app)

    def test_off_without_a_configured_apk(self):
        self.assertEqual(self.client.get("/agent/download/info").json(), {"available": False})
        self.assertEqual(self.client.get("/agent/download").status_code, 404)

    def test_info_and_download_need_no_api_key(self):
        settings.dynamic_agent_apk = str(self.apk)
        info = self.client.get("/agent/download/info").json()
        self.assertEqual((info["available"], info["name"], info["size"]), (True, self.apk.name, self.apk.stat().st_size))
        self.assertEqual(info["sha256"], hashlib.sha256(self.apk.read_bytes()).hexdigest())
        r = self.client.get("/agent/download")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.content, self.apk.read_bytes())
        self.assertEqual(r.headers["content-type"], "application/vnd.android.package-archive")
        self.assertIn(self.apk.name, r.headers["content-disposition"])

    def test_downloads_are_limited_per_ip(self):
        settings.dynamic_agent_apk = str(self.apk)
        codes = [self.client.get("/agent/download").status_code for _ in range(11)]
        self.assertEqual(codes[:10], [200] * 10)
        self.assertEqual(codes[10], 429)
