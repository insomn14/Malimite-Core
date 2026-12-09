"""A scan's Dynamic tab with finished sessions, as headless Chrome renders it against the real web service: the
session results (mockup screen 4) and the session console under them. Skipped when no Chrome or Chromium is installed."""
import asyncio
import json
import re
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import uvicorn

from web.app import main
from web.app.config import settings
from web.app.dynamic import store
from web.tests.test_ui_vulnerabilities import BROWSER, SCAN, _free_port, _scan, render

PROBES = [{"id": "android.crypto.cipher-trace", "version": "1.1.0", "sha256": "x"},
          {"id": "android.storage.prefs-write", "version": "1.1.0", "sha256": "x"}]


def _seed(scan_dir: Path) -> None:
    """Session A (done, confirms 0232 with event 2) and session B (error, finalized later, INCONCLUSIVE)."""
    asyncio.run(store.ensure_dynamic_store(scan_dir))
    with sqlite3.connect(store.dynamic_db_path(scan_dir)) as c:
        for sid, state, t, err in (("a" * 32, "done", 1796500000, None), ("b" * 32, "error", 1796500600, "The app exited while starting.")):
            c.execute("INSERT INTO dyn_sessions (session_id, scan_id, device_label, platform, state, mode, package, probes_json, "
                      "options_json, consent_json, created_at, started_at, finished_at, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (sid, SCAN, "Pixel 7", "ANDROID", state, "manual", "io.malimite.lab.crypto", json.dumps(PROBES), "{}",
                       json.dumps({"accepted": True, "actor": "api-key:1234abcd", "ts": t, "scope_note": "ENG-2291"}),
                       t, t + 2, t + 726, err))
        c.execute("INSERT INTO dyn_events (session_id, seq, ts_ms, source, kind, probe_id, data_json) VALUES (?,?,?,?,?,?,?)",
                  ("a" * 32, 2, 1796500010000, "frida", "crypto.cipher.init", "android.crypto.cipher-trace@1.1.0",
                   json.dumps({"algorithm": "AES/ECB/PKCS5Padding"})))
        for sid, rule, verdict, ev in (("a" * 32, "MASTG-TEST-0232", "CONFIRMED", [2]), ("a" * 32, "MASTG-TEST-0221", "INCONCLUSIVE", []),
                                       ("b" * 32, "MASTG-TEST-0232", "INCONCLUSIVE", []), ("b" * 32, "MASTG-TEST-0221", "INCONCLUSIVE", [])):
            c.execute("INSERT INTO dyn_verdicts (session_id, rule_id, verdict, reason, evidence_refs_json, confidence) "
                      "VALUES (?,?,?,?,?,'HIGH')", (sid, rule, verdict, "r", json.dumps(ev)))


@unittest.skipUnless(BROWSER, "no Chrome or Chromium installed")
class DynamicResultsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        _scan(root / "scans")
        _seed(root / "scans" / SCAN)
        cls.patches = [patch.object(settings, "dynamic_enabled", True),
                       patch.object(settings, "scan_dir", root / "scans"),
                       patch.object(settings, "dynamic_runners_path", str(root / "runners.json")),
                       patch.object(settings, "api_key", "")]
        for p in cls.patches:
            p.start()
        port = _free_port()
        cls.server = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.time() + 10
        while not cls.server.started and time.time() < deadline:
            time.sleep(0.05)
        cls.dom = render(port, root / "chrome", f"scan/{SCAN}/dynamic")
        cls.launcher = render(port, root / "chrome-new", f"scan/{SCAN}/dynamic/new")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=10)
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def test_the_tab_opens_on_the_newest_session_with_the_list_on_the_left(self):
        cards = re.findall(r'<button type="button" class="dynr-s" data-sid="([ab]+)" aria-current="(true|false)"', self.dom)
        self.assertEqual(cards, [("b" * 32, "true"), ("a" * 32, "false")])
        self.assertIn("#2 · Pixel 7", self.dom)
        self.assertIn("2 inconclusive", self.dom)
        self.assertIn("1 confirmed · 1 inconclusive", self.dom)
        self.assertRegex(self.dom, r'<button type="button" class="btn btn-ghost" disabled="" [^>]*>Compare sessions<span class="dyn-planned">Planned')

    def test_the_error_session_says_so_and_points_at_the_deciding_session(self):
        detail = re.search(r'<div class="card dynr-detail" id="dyn-res-detail">.*?</table>', self.dom, re.S).group(0)
        self.assertIn("Session #2", detail)
        self.assertIn("authorized by api-key:1234abcd (ENG-2291)", detail)
        self.assertIn("This session ended in error: The app exited while starting.", detail)
        row = re.search(r'<tr><td class="mono">MASTG-TEST-0232</td>.*?</tr>', detail, re.S).group(0)
        self.assertIn("INCONCLUSIVE", row)
        self.assertIn("Scan verdict: CONFIRMED, from session #1", row)   # the error session hides nothing
        # A finding no probe of the session covers is NOT_TESTED, and every finding links to its review.
        self.assertRegex(detail, r'(?s)MASTG-TEST-9999</td>.*?NOT TESTED')
        tiles = dict((v, int(n)) for n, v in re.findall(r'<div class="dynr-tile"><b>(\d+)</b><span class="badge badge-dyn [^"]+"[^>]*>[^ ]+ ([A-Z ]+)</span>', detail))
        self.assertEqual((tiles["CONFIRMED"], tiles["INCONCLUSIVE"]), (0, 2))

    def test_the_console_has_planned_items_and_no_toggles(self):
        self.assertRegex(self.dom, r'<button type="button" role="tab" class="dyn-tab" id="dyn-view-logs"[^>]*>Logs <span class="tab-n" id="dyn-n-logs">0</span></button>')
        self.assertRegex(self.dom, r'disabled="" title="An AI agent[^"]*">.*?AI agent<span class="dyn-planned">Planned', )
        probes = re.search(r'<div class="dynlc-body" id="dyn-side-probes">.*?</div></aside>', self.dom, re.S).group(0)
        self.assertNotIn('type="checkbox"', probes)
        self.assertIn("2 loaded · fixed", self.dom)

    def test_results_and_launcher_are_separate_views(self):
        self.assertNotIn('id="dyn-launch"', self.dom)
        self.assertIn('onclick="dynNewSession()"', self.dom)
        self.assertIn('id="dyn-launch"', self.launcher)
        self.assertNotIn('id="dyn-results"', self.launcher)
        self.assertNotIn('id="dyn-console"', self.launcher)
        crumb = re.search(r'<div class="dynl-crumb".*?</div>', self.launcher, re.S).group(0)
        self.assertIn(f'href="#/scan/{SCAN}/dynamic"', crumb)
        self.assertIn(">Cancel</a>", crumb)

    def test_a_finalized_error_session_keeps_its_results_and_ended_sessions_have_no_controls(self):
        self.assertNotIn('class="dynr-fail"', self.dom)   # session B recorded nothing, but it was finalized
        self.assertRegex(self.dom, r'<div class="dync-ctl" role="group" aria-label="Session controls" hidden=""')


if __name__ == "__main__":
    unittest.main()
