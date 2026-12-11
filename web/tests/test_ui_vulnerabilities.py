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
from fastapi import APIRouter, Body
from fastapi.responses import HTMLResponse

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
    # A reviewer overrode a session's CONFIRMED (D3): DynVerdict is the effective verdict, the session's is kept.
    overridden = json.dumps({"session_id": "abcd1234ffff", "probe_id": "android.crypto.cipher-trace", "events": [7],
                             "confidence": "HIGH", "reason": "1 event(s) matched the probe's condition",
                             "override": {"verdict": "REFUTED", "reason": "The call is in an SDK path the app never uses.",
                                          "actor": "api-key", "at": 1796260000, "session_verdict": "CONFIRMED"}})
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
                ("MASTG-TEST-0324b", "Root Detection Absent", "REFUTED", "abcd1234ffff", refuted),
                ("MASTG-TEST-0016", "Insecure random", "REFUTED", "abcd1234ffff", overridden)]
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


# The verdict override and history API (D3) as the spec defines it, answered with fixed data so these tests do not
# depend on the backend's store. Placed ahead of the app's own routes while a test class runs.
OVERRIDE = {"rule_id": "MASTG-TEST-0016", "verdict": "REFUTED", "reason": "The call is in an SDK path the app never uses.",
            "actor": "api-key", "at": 1796260000}
HISTORY = {"rule_id": "MASTG-TEST-0016", "effective": "REFUTED",
           "override": {k: OVERRIDE[k] for k in ("verdict", "reason", "actor", "at")},
           "entries": [{"kind": "override", **{k: OVERRIDE[k] for k in ("verdict", "reason", "actor", "at")}},
                       # an earlier override that was cleared: the backend records a clear as verdict null
                       {"kind": "override", "at": 1796255000, "verdict": None, "actor": "api-key",
                        "reason": "Set on the wrong rule, clearing it."},
                       {"kind": "session", "at": 1796250000, "session_id": "abcd1234ffff", "device_label": "Pixel 7",
                        "mode": "manual", "verdict": "CONFIRMED", "confidence": "HIGH",
                        "reason": "1 event(s) matched the probe's condition", "evidence_count": 1,
                        "occurrences": {"total": 1, "attributable": 1, "triggered": 1}}]}
SUMMARY = {"rules": [{"rule_id": "MASTG-TEST-0016", "effective": "REFUTED", "override": HISTORY["override"],
                      "sessions": 1, "last_session_verdict": "CONFIRMED"},
                     {"rule_id": "MASTG-TEST-0232", "effective": "CONFIRMED", "override": None,
                      "sessions": 2, "last_session_verdict": "CONFIRMED"}]}
# Scripts run on the real page after it loaded (served by /__test/ui), for what --dump-dom cannot do: click.
_WAIT = "const until = async f => { for (let i = 0; i < 200 && !f(); i++) await new Promise(r => setTimeout(r, 50)); };"
SCRIPTS = {
    # Open the Override dialog on an untested rule, pick a verdict, type a reason that is too short, press Save.
    "short-reason": _WAIT + """
        await until(() => document.querySelector('#vuln-list [data-rule-id="MASTG-TEST-0221"] [data-dyn-ov]'));
        document.querySelector('#vuln-list [data-rule-id="MASTG-TEST-0221"] [data-dyn-ov]').click();
        await until(() => document.querySelector('.ui-dlg-ov .dyn-ov-reason'));
        const ov = document.querySelector('.ui-dlg-ov');
        ov.querySelector('input[value="REFUTED"]').checked = true;
        ov.querySelector('.dyn-ov-reason').value = 'too short';
        ov.querySelector('[data-r=ok]').click();""",
    # The same with a valid reason: the dialog closes and the POST carries the choice.
    "save": _WAIT + """
        await until(() => document.querySelector('#vuln-list [data-rule-id="MASTG-TEST-0221"] [data-dyn-ov]'));
        document.querySelector('#vuln-list [data-rule-id="MASTG-TEST-0221"] [data-dyn-ov]').click();
        await until(() => document.querySelector('.ui-dlg-ov .dyn-ov-reason'));
        const ov = document.querySelector('.ui-dlg-ov');
        ov.querySelector('input[value="NOT_REPRODUCED"]').checked = true;
        ov.querySelector('.dyn-ov-reason').value = 'Exercised the login flow by hand, no ECB call.';
        ov.querySelector('[data-r=ok]').click();
        await until(() => !document.querySelector('.ui-dlg-ov'));
        await new Promise(r => setTimeout(r, 500));""",
    # Open a card's History.
    "card-history": _WAIT + """
        await until(() => document.querySelector('#vuln-list [data-rule-id="MASTG-TEST-0016"] .dynh-tog'));
        document.querySelector('#vuln-list [data-rule-id="MASTG-TEST-0016"] .dynh-tog').click();
        await until(() => document.querySelector('#vuln-list [data-rule-id="MASTG-TEST-0016"] .dynh-list'));""",
    # Batch verification: open the modal, select every verifiable rule, note the footer, hand the batch to the launcher.
    "batch": _WAIT + """
        await until(() => document.getElementById('dynb-open'));
        document.getElementById('dynb-open').click();
        await until(() => document.getElementById('dynb-all'));
        document.getElementById('dynb-all').click();
        document.body.dataset.batchFoot = document.querySelector('#dynb-overlay .ae-foot-info').textContent.trim();
        document.body.dataset.batchRows = [...document.querySelectorAll('#dynb-overlay tbody .ae-rule')].map(e => e.textContent).join(',');
        document.getElementById('dynb-go').click();
        await until(() => document.getElementById('dyn-launch'));""",
    # Expand a rule in the Dynamic tab's Verdicts card.
    "verdicts-history": _WAIT + """
        await until(() => document.querySelector('#dyn-verdicts .dynh-tog'));
        document.querySelector('#dyn-verdicts .dynh-tog').click();
        await until(() => document.querySelector('#dyn-verdicts .dynh-list'));""",
}


def install_fake_verdict_api(posted: list) -> list:
    r = APIRouter()

    @r.get("/api/v1/scans/{scan_id}/dynamic/overrides")
    def _overrides(scan_id: str):
        return [OVERRIDE]

    @r.get("/api/v1/scans/{scan_id}/dynamic/history")
    def _history(scan_id: str, rule_id: str | None = None):
        return SUMMARY if rule_id is None else dict(HISTORY, rule_id=rule_id)

    @r.post("/api/v1/scans/{scan_id}/dynamic/overrides", status_code=201)
    def _set(scan_id: str, body: dict = Body(...)):
        posted.append(body)
        return {"override": dict(body, actor="api-key", at=1796270000), "effective": body["verdict"],
                "report_regenerated": True}

    @r.get("/__test/ui", response_class=HTMLResponse)
    def _ui(script: str):
        js = "window.addEventListener('load', async () => {" + SCRIPTS[script] + "\n});"
        return INDEX.read_text(encoding="utf-8").replace("</body>", f"<script>{js}</script></body>")

    main.app.router.routes[:0] = r.routes
    return r.routes


def uninstall_fake_verdict_api(routes: list) -> None:
    for route in routes:
        main.app.router.routes.remove(route)


def render(port: int, profile: Path, path: str, script: str | None = None) -> str:
    """The page's DOM after scripts ran, without its <script> elements."""
    page = f"/__test/ui?script={script}" if script else "/"
    done = subprocess.run([BROWSER, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
                           f"--user-data-dir={profile}", "--virtual-time-budget=15000", "--dump-dom",
                           f"http://127.0.0.1:{port}{page}#/{path}"], capture_output=True, text=True, timeout=120)
    return re.sub(r"<script\b.*?</script>", "", done.stdout, flags=re.S)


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
                       # Without this the catalog also loads the probes this machine's user approved
                       # into ~/.malimite/probes, and their rules change what the cards claim.
                       patch.object(settings, "dynamic_probes_user_dir", str(root / "user-probes")),
                       patch.object(settings, "api_key", "")]
        for p in cls.patches:
            p.start()
        cls.posted = []
        cls.routes = install_fake_verdict_api(cls.posted)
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
        page = f"scan/{SCAN}/vulnerabilities"
        cls.short = render(port, root / "chrome-short", page, "short-reason")
        cls.saved = render(port, root / "chrome-save", page, "save")
        cls.history = _cards(render(port, root / "chrome-history", page, "card-history"))
        cls.batch = render(port, root / "chrome-batch", page, "batch")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=10)
        uninstall_fake_verdict_api(cls.routes)
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def test_every_finding_is_rendered_with_its_dynamic_state(self):
        states = {rule: re.search(r'data-dyn="([^"]*)"', html).group(1) for rule, html in self.cards.items()}
        self.assertEqual(states, {"MASTG-TEST-0232": "CONFIRMED", "MASTG-TEST-0221": "NOT_TESTED",
                                  "MASTG-TEST-0324": "INCONCLUSIVE", "MASTG-TEST-9999": "",
                                  "MASTG-TEST-0212": "", "MASTG-TEST-0212b": "", "MASTG-TEST-0324b": "REFUTED",
                                  "MASTG-TEST-0016": "REFUTED"})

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
        self.assertIn('value="OVERRIDDEN"', self.dom)

    def test_overridden_card_shows_the_effective_verdict_and_what_the_session_said(self):
        card = self.cards["MASTG-TEST-0016"]
        self.assertIn('data-dyn-over="1"', card)
        self.assertIn("Overridden", card)
        self.assertIn("Session said <strong>CONFIRMED</strong> · overridden by api-key on", card)
        self.assertIn("The call is in an SDK path the app never uses.", card)
        self.assertIn("Change override", card)
        self.assertIn("Clear override", card)
        self.assertIn('aria-expanded="false"', card)   # the History toggle starts closed
        self.assertNotIn('data-dyn-over="1"', self.cards["MASTG-TEST-0232"])
        self.assertIn(">Override</button>", self.cards["MASTG-TEST-0232"])
        self.assertNotIn("Clear override", self.cards["MASTG-TEST-0232"])

    def test_override_dialog_refuses_a_short_reason_and_says_why(self):
        dlg = re.search(r'<div class="ae-overlay ui-dlg-ov">.*', self.short, re.S).group(0)
        self.assertIn("Override the dynamic verdict", dlg)
        self.assertIn("Triage does not change", dlg)
        self.assertEqual(re.findall(r'<input type="radio" name="dyn-ov-\w+" value="(\w+)"', dlg),
                         ["CONFIRMED", "REFUTED", "NOT_REPRODUCED", "INCONCLUSIVE"])
        self.assertIn("The reason needs at least 10 characters (9 so far).", dlg)

    def test_override_dialog_posts_the_verdict_and_reason(self):
        self.assertNotIn('<div class="ae-overlay ui-dlg-ov">', self.saved)
        self.assertIn({"rule_id": "MASTG-TEST-0221", "verdict": "NOT_REPRODUCED",
                       "reason": "Exercised the login flow by hand, no ECB call."}, self.posted)

    def test_history_lists_the_override_and_the_session(self):
        card = self.history["MASTG-TEST-0016"]
        self.assertIn('aria-expanded="true"', card)
        hist = re.search(r'<ol class="dynh-list">.*?</ol>', card, re.S).group(0)
        self.assertIn("<strong>Override</strong> by api-key", hist)
        self.assertIn("<strong>Override cleared</strong> by api-key", hist)
        self.assertIn("Pixel 7 · manual · HIGH confidence", hist)
        self.assertIn("dynOpen(", hist)   # a session row opens its session


    def test_batch_selects_rules_and_hands_one_session_with_shared_probes_to_the_launcher(self):
        self.assertIn('id="dynb-open"', self.dom)
        acts = re.search(r'<div class="vuln-toolbar-acts">.*?</div>', self.dom, re.S).group(0)
        self.assertIn('id="dynb-open"', acts)
        self.assertIn('onclick="openAutoEnhance()"', acts)
        # Rules, not occurrences: the four rules probes cover. Two probes cover two rules each, so two are loaded.
        rows = re.search(r'data-batch-rows="([^"]*)"', self.batch).group(1).split(",")
        self.assertEqual(sorted(rows), ["MASTG-TEST-0221", "MASTG-TEST-0232", "MASTG-TEST-0324", "MASTG-TEST-0324b"])
        self.assertIn('data-batch-foot="4 rules selected · 2 probes after de-duplication"', self.batch)
        self.assertIn('Verifying <span class="mono">4 selected rules</span>', self.batch)
        ticked = re.findall(r'<input type="checkbox" name="dyn-probe" value="([^"]+)" checked', self.batch)
        self.assertEqual(sorted(ticked), ["android.crypto.cipher-trace", "android.detect.root-frida"])


if __name__ == "__main__":
    unittest.main()
