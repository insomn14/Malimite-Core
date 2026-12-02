"""The Vulnerabilities tab as a browser renders it: the real web service on a loopback port, a finished .apk scan
built here, and headless Chrome/Chromium (--dump-dom). Checks the dynamic verification panel and filter on findings.
Skipped when no Chrome or Chromium is installed. Also checks the page's inline script parses (node --check)."""
import json
import re
from contextlib import closing
import shutil
import socket
import sqlite3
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

INDEX = Path(__file__).resolve().parents[1] / "index.html"
SCAN = "scan-ui"
EXE = "io.malimite.lab.crypto"
BROWSER = next((shutil.which(b) for b in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
                if shutil.which(b)), None)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _scan(root: Path) -> None:
    d = root / SCAN
    d.mkdir(parents=True)
    (d / "meta.json").write_text(json.dumps({"scan_id": SCAN, "filename": "lab.apk", "state": "done",
                                             "created_at": "2026-12-01T00:00:00+00:00", "decompiler": "jadx"}))
    db = d / "scan.sqlite"
    (d / "scan.json").write_text(json.dumps({"platform": "ANDROID", "bundleIdentifier": EXE, "bundleExecutable": EXE,
                                             "dbPath": str(db)}))
    ref = json.dumps({"session_id": "abcd1234ffff", "probe_id": "android.crypto.cipher-trace", "events": [3],
                      "confidence": "HIGH", "reason": "1 event(s) matched the probe's condition"})
    refuted = json.dumps({"session_id": "abcd1234ffff", "probe_id": "android.detect.root-frida", "events": [5],
                          "confidence": "MEDIUM",
                          "reason": "1 event(s) matched the probe's condition, which contradicts this finding"})
    with closing(sqlite3.connect(db)) as c:
        c.execute("""CREATE TABLE Vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, RuleId TEXT, Title TEXT,
            Category TEXT, Severity TEXT, CvssScore REAL, Cwe TEXT, Description TEXT, AffectedType TEXT,
            AffectedName TEXT, Evidence TEXT, EvidenceLocation TEXT, PocSteps TEXT, Remediation TEXT, ReferenceUrl TEXT,
            ExecutableName TEXT, CreatedAt INTEGER, DynVerdict TEXT, DynSessionId TEXT, DynEvidenceRef TEXT)""")
        rows = [("MASTG-TEST-0232", "Broken mode", "CONFIRMED", "abcd1234ffff", ref),   # verdict from a session
                ("MASTG-TEST-0221", "Broken algorithm", None, None, None),              # a probe covers it: NOT_TESTED
                ("MASTG-TEST-0324", "References to Root Detection", "INCONCLUSIVE", "abcd1234ffff", None),
                ("MASTG-TEST-9999", "No probe covers this", None, None, None),          # no dynamic state at all
                # No probe can decide hardcoded keys at runtime, so 0212 has no panel, like 0212b (API keys in
                # strings), a different rule that no probe names either.
                ("MASTG-TEST-0212", "Hardcoded key", None, None, None),
                ("MASTG-TEST-0212b", "Hardcoded API Keys in Strings", None, None, None),
                # The root probe names 0324b and refutes it when the app checks for root at runtime.
                ("MASTG-TEST-0324b", "Root Detection Absent", "REFUTED", "abcd1234ffff", refuted)]
        for rule, title, verdict, sid, evref in rows:
            c.execute("INSERT INTO Vulnerabilities (RuleId, Title, Category, Severity, CvssScore, AffectedName, "
                      "ExecutableName, CreatedAt, DynVerdict, DynSessionId, DynEvidenceRef) VALUES (?,?,?,?,?,?,?,1,?,?,?)",
                      (rule, title, "CRYPTO", "HIGH", 7.5, "MainActivity.onCreate", EXE, verdict, sid, evref))
        c.commit()


def _cards(dom: str) -> dict[str, str]:
    """Rule id -> that card's rendered HTML. Script text is dropped so template strings are not mistaken for cards."""
    dom = re.sub(r"<script\b.*?</script>", "", dom, flags=re.S)
    parts = re.split(r'(?=<div class="vuln-card)', dom)
    return {m.group(1): p for p in parts if (m := re.search(r'data-rule-id="([^"]+)"', p))}


class InlineScriptTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_inline_script_parses(self):
        blocks = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", INDEX.read_text(encoding="utf-8"), re.S)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
            f.write("\n;\n".join(blocks))
        try:
            done = subprocess.run(["node", "--check", f.name], capture_output=True, text=True, timeout=60)
        finally:
            Path(f.name).unlink(missing_ok=True)
        self.assertEqual(done.returncode, 0, done.stderr)


@unittest.skipUnless(BROWSER, "no Chrome or Chromium installed")
class VulnerabilitiesDynamicPanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        _scan(root / "scans")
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
        url = f"http://127.0.0.1:{port}/#/scan/{SCAN}/vulnerabilities"
        done = subprocess.run([BROWSER, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
                               f"--user-data-dir={root / 'chrome'}", "--virtual-time-budget=10000", "--dump-dom", url],
                              capture_output=True, text=True, timeout=120)
        cls.dom = done.stdout
        cls.cards = _cards(cls.dom)

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=10)
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def test_every_finding_is_rendered_with_its_dynamic_state(self):
        states = {rule: re.search(r'data-dyn="([^"]*)"', html).group(1) for rule, html in self.cards.items()}
        self.assertEqual(states, {"MASTG-TEST-0232": "CONFIRMED", "MASTG-TEST-0221": "NOT_TESTED",
                                  "MASTG-TEST-0324": "INCONCLUSIVE", "MASTG-TEST-9999": "",
                                  "MASTG-TEST-0212": "", "MASTG-TEST-0212b": "", "MASTG-TEST-0324b": "REFUTED"})

    def test_confirmed_panel_shows_the_session_and_offers_reverify(self):
        card = self.cards["MASTG-TEST-0232"]
        self.assertIn("Dynamic verification", card)
        self.assertIn("abcd1234", card)
        self.assertIn("Re-verify", card)
        self.assertIn("Open session", card)

    def test_untested_rule_offers_verify_dynamically(self):
        card = self.cards["MASTG-TEST-0221"]
        self.assertIn("Verify dynamically", card)
        self.assertNotIn("Re-verify", card)

    def test_inconclusive_is_never_presented_as_safe(self):
        self.assertIn("Not proof that the behavior cannot occur", self.cards["MASTG-TEST-0324"])

    def test_a_rule_no_probe_covers_has_no_panel(self):
        self.assertNotIn("Dynamic verification", self.cards["MASTG-TEST-9999"])
        self.assertNotIn("Dynamic verification", self.cards["MASTG-TEST-0212"])  # hardcoded keys: no runtime signal

    def test_a_suffixed_rule_is_not_verified_by_its_base_rules_probe(self):
        # A letter suffix is a different rule, sometimes the opposite of its base (0324b "Root Detection Absent"
        # vs 0324). It gets a panel only when a probe's manifest names it, and no probe names 0212b.
        self.assertNotIn("Dynamic verification", self.cards["MASTG-TEST-0212b"])

    def test_refuted_finding_says_the_evidence_contradicts_it_without_claiming_safety(self):
        card = self.cards["MASTG-TEST-0324b"]
        self.assertIn("REFUTED", card)
        self.assertIn("Runtime evidence contradicts this finding", card)
        self.assertIn("may be a false positive", card)
        self.assertNotIn("Not proof that the behavior cannot occur", card)

    def test_verdict_filter_is_offered(self):
        self.assertIn('id="vuln-dyn"', self.dom)
        self.assertIn('value="NOT_TESTED"', self.dom)
        self.assertIn('value="REFUTED"', self.dom)


if __name__ == "__main__":
    unittest.main()
