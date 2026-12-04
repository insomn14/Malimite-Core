"""Mark as evidence (D2): a reviewer attaches a captured flow to a rule with a finding, it shows up in the rule
history and dynamic_summary.json, it never changes a verdict, and it can be unmarked. Reuses the overrides test's
scan + mocks and the flows test's flow seeding."""
import json
import sqlite3
from unittest.mock import AsyncMock, patch

from web.tests import test_dynamic_sessions as base
from web.tests.test_dynamic_finalize import EXE, _vuln_db
from web.tests.test_dynamic_flows import _flow_event

EV = f"/api/v1/scans/{base.SCAN}/dynamic/evidence"
HIST = f"/api/v1/scans/{base.SCAN}/dynamic/history"
RULE = "MASTG-TEST-0232"          # has a finding in _vuln_db
NO_FINDING = "MASTG-TEST-1000"    # no finding in this scan


class EvidenceTests(base.DynamicSessionTestCase):
    def setUp(self):
        super().setUp()
        self.db_path = str(self.scans / base.SCAN / "scan.db")
        _vuln_db(self.db_path)
        (self.scans / base.SCAN / "scan.json").write_text(json.dumps(
            {"bundleIdentifier": base.BUNDLE, "dbPath": self.db_path, "bundleExecutable": EXE}))
        regen = patch("web.app.dynamic.evidence.scanner.get_scan_detail",
                      lambda sid: type("D", (), {"db_path": self.db_path, "bundle_executable": EXE})()
                      if sid == base.SCAN else None)
        regen.start()
        self.addCleanup(regen.stop)

    def _session_with_flows(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        sid = self.client.post(f"/api/v1/scans/{base.SCAN}/dynamic/sessions",
                               json=base._body(f"{runner_id}:emu-5554")).json()["session_id"]
        ws.receive_json()
        ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
        for ev in (_flow_event(sid, 1, "f1", host="api.example.com", path="/login"),
                   _flow_event(sid, 2, "f2", host="secure.example.com", scheme="https", cleartext=False)):
            ws.send_json({"type": "event", "event": ev})
            ws.receive_json()
        return cm, ws, sid

    def test_mark_lists_joins_the_flow_and_appears_in_history(self):
        cm, ws, sid = self._session_with_flows()
        try:
            r = self.client.post(EV, json={"rule_id": RULE, "flow_id": "f1", "session_id": sid, "note": "login over http"})
            self.assertEqual(r.status_code, 201, r.text)
            ev = r.json()["evidence"]
            self.assertEqual(len(ev), 1)
            # The same actor as overrides and consent: the test server runs without API_KEY.
            self.assertEqual((ev[0]["flow_id"], ev[0]["note"], ev[0]["actor"]),
                             ("f1", "login over http", "unauthenticated"))
            self.assertEqual((ev[0]["flow"]["host"], ev[0]["flow"]["path"]), ("api.example.com", "/login"))
            # listed for the rule and in the whole-scan map
            self.assertEqual([e["flow_id"] for e in self.client.get(EV, params={"rule_id": RULE}).json()["evidence"]], ["f1"])
            self.assertIn(RULE, self.client.get(EV).json()["by_rule"])
            # history carries an evidence entry
            entries = self.client.get(HIST, params={"rule_id": RULE}).json()["entries"]
            self.assertEqual([e for e in entries if e["kind"] == "evidence"][0]["flow_id"], "f1")
        finally:
            cm.__exit__(None, None, None)

    def test_mark_never_changes_the_verdict(self):
        cm, ws, sid = self._session_with_flows()
        with sqlite3.connect(self.db_path) as c:
            c.execute("ALTER TABLE Vulnerabilities ADD COLUMN DynVerdict TEXT")
            c.execute("UPDATE Vulnerabilities SET DynVerdict='CONFIRMED' WHERE RuleId=?", (RULE,))
        try:
            self.client.post(EV, json={"rule_id": RULE, "flow_id": "f2", "session_id": sid})
            with sqlite3.connect(self.db_path) as c:
                verdict = c.execute("SELECT DynVerdict FROM Vulnerabilities WHERE RuleId=?", (RULE,)).fetchone()[0]
            self.assertEqual(verdict, "CONFIRMED")  # marking evidence leaves the verdict exactly as it was
        finally:
            cm.__exit__(None, None, None)

    def test_remark_updates_the_note_and_unmark_removes_it(self):
        cm, ws, sid = self._session_with_flows()
        try:
            self.client.post(EV, json={"rule_id": RULE, "flow_id": "f1", "session_id": sid, "note": "first"})
            r = self.client.post(EV, json={"rule_id": RULE, "flow_id": "f1", "session_id": sid, "note": "second"})
            ev = r.json()["evidence"]
            self.assertEqual((len(ev), ev[0]["note"]), (1, "second"))  # one row, note updated
            d = self.client.delete(EV, params={"rule_id": RULE, "flow_id": "f1"})
            self.assertEqual(d.status_code, 200, d.text)
            self.assertEqual(d.json()["evidence"], [])
            self.assertEqual(self.client.delete(EV, params={"rule_id": RULE, "flow_id": "f1"}).status_code, 404)
        finally:
            cm.__exit__(None, None, None)

    def test_mark_refused_for_unknown_flow_or_rule_without_a_finding(self):
        cm, ws, sid = self._session_with_flows()
        try:
            self.assertEqual(self.client.post(
                EV, json={"rule_id": RULE, "flow_id": "nope", "session_id": sid}).status_code, 404)
            self.assertEqual(self.client.post(
                EV, json={"rule_id": NO_FINDING, "flow_id": "f1", "session_id": sid}).status_code, 404)
        finally:
            cm.__exit__(None, None, None)

    def test_evidence_lands_in_dynamic_summary_after_a_summary_exists(self):
        cm, ws, sid = self._session_with_flows()
        try:
            self.client.post(EV, json={"rule_id": RULE, "flow_id": "f1", "session_id": sid, "note": "n"})
            path = self.scans / base.SCAN / "dynamic_summary.json"
            self.assertFalse(path.is_file())  # no summary yet: marking does not create one
            from web.app.dynamic import dyn_findings, evidence
            dyn_findings.save_summary(self.scans / base.SCAN, {"schema_version": 1, "verdicts": []})
            import asyncio
            asyncio.run(evidence.stamp_summary(self.scans / base.SCAN))
            self.assertEqual(json.loads(path.read_text())["evidence"][RULE][0]["flow_id"], "f1")
        finally:
            cm.__exit__(None, None, None)

    def test_unmark_without_a_store_is_404_and_creates_nothing(self):
        store = self.scans / base.SCAN / "dynamic.sqlite"
        self.assertFalse(store.exists())
        self.assertEqual(self.client.delete(EV, params={"rule_id": RULE, "flow_id": "f1"}).status_code, 404)
        self.assertFalse(store.exists())

    def test_unmark_on_a_store_before_v7_is_404(self):
        store = self.scans / base.SCAN / "dynamic.sqlite"
        with sqlite3.connect(store) as c:
            c.execute("CREATE TABLE dyn_sessions (session_id TEXT)")
            c.execute("PRAGMA user_version=6")
        self.assertEqual(self.client.delete(EV, params={"rule_id": RULE, "flow_id": "f1"}).status_code, 404)

    def test_evidence_survives_a_verdict_override(self):
        cm, ws, sid = self._session_with_flows()
        try:
            from web.app.dynamic import dyn_findings
            dyn_findings.save_summary(self.scans / base.SCAN, {"schema_version": 1, "verdicts": []})
            self.client.post(EV, json={"rule_id": RULE, "flow_id": "f1", "session_id": sid})
            with patch("web.app.dynamic.overrides.scanner.get_scan_detail",
                       lambda s: type("D", (), {"db_path": self.db_path, "bundle_executable": EXE})()), \
                 patch("web.app.dynamic.overrides.scanner.regenerate_report", AsyncMock(return_value=True)), \
                 patch("web.app.dynamic.overrides.scanner.report_warning", lambda s: None, create=True):
                r = self.client.post(f"/api/v1/scans/{base.SCAN}/dynamic/overrides",
                                     json={"rule_id": RULE, "verdict": "REFUTED", "reason": "checked by hand here"})
            self.assertEqual(r.status_code, 201, r.text)
            summary = json.loads((self.scans / base.SCAN / "dynamic_summary.json").read_text())
            self.assertEqual(summary["evidence"][RULE][0]["flow_id"], "f1")
        finally:
            cm.__exit__(None, None, None)
