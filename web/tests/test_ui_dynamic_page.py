"""The global Dynamic page (#/dynamic/<sub>) as headless Chrome renders it, against the real web service.
Skipped when no Chrome or Chromium is installed (see test_ui_vulnerabilities)."""
import re
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import uvicorn

from web.app import main
from web.app.config import settings
from web.tests.test_ui_vulnerabilities import BROWSER, _free_port


def _render(port: int, profile: Path, path: str) -> str:
    done = subprocess.run([BROWSER, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
                           f"--user-data-dir={profile}", "--virtual-time-budget=10000", "--dump-dom",
                           f"http://127.0.0.1:{port}/#/dynamic/{path}"], capture_output=True, text=True, timeout=120)
    return re.sub(r"<script\b.*?</script>", "", done.stdout, flags=re.S)


@unittest.skipUnless(BROWSER, "no Chrome or Chromium installed")
class DynamicPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "scans").mkdir()
        cls.patches = [patch.object(settings, "dynamic_enabled", True),
                       patch.object(settings, "scan_dir", root / "scans"),
                       patch.object(settings, "dynamic_runners_path", str(root / "runners.json")),
                       patch.object(settings, "api_key", "")]
        for p in cls.patches:
            p.start()
        port = _free_port()
        cls.server = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="warning",
                                                   lifespan="off"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.time() + 10
        while not cls.server.started and time.time() < deadline:
            time.sleep(0.05)
        cls.probes = _render(port, root / "chrome-probes", "probes")
        cls.devices = _render(port, root / "chrome-devices", "devices")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=10)
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def test_nav_link_is_shown_when_dynamic_is_enabled(self):
        link = re.search(r'<a [^>]*id="nav-dynamic"[^>]*>', self.probes).group(0)
        self.assertNotIn("hidden", link)

    def test_probes_view_lists_the_catalog_with_rules_and_no_script(self):
        self.assertIn('aria-selected="true"', re.search(r'<button [^>]*id="dyng-tab-probes"[^>]*>', self.probes).group(0))
        rows = re.findall(r'data-probe="([^"]+)"', self.probes)
        self.assertIn("android.storage.prefs-write", rows)
        self.assertIn("MASTG-TEST-0287", self.probes)
        self.assertNotIn("Java.perform", self.probes)  # script bodies are never shown here

    def test_devices_view_without_a_runner_says_how_to_connect_one(self):
        self.assertIn('aria-selected="true"', re.search(r'<button [^>]*id="dyng-tab-devices"[^>]*>', self.devices).group(0))
        self.assertIn("No device is connected", self.devices)
        self.assertIn("Create runner token", self.devices)


if __name__ == "__main__":
    unittest.main()
