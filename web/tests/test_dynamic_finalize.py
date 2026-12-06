"""Finalize end to end: verdicts land on static findings without touching triage, network findings are
inserted once, dynamic_summary.json is written, and a running session cannot be finalized."""
import json
import sqlite3
from unittest.mock import AsyncMock, patch

from web.app import db, scanner
from web.app.config import settings
from web.tests import test_dynamic_sessions as base
from web.tests.test_dynamic_flows import BUNDLE_SESSIONS, _flow_event

EXE = "app"


def _vuln_db(path):
    with sqlite3.connect(path) as c:
        c.execute("""CREATE TABLE Vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, RuleId TEXT, Title TEXT,
            Category TEXT, Severity TEXT, CvssScore REAL, Cwe TEXT, Description TEXT, AffectedType TEXT,
            AffectedName TEXT, Evidence TEXT, EvidenceLocation TEXT, PocSteps TEXT, Remediation TEXT,
            ReferenceUrl TEXT, ExecutableName TEXT, CreatedAt INTEGER)""")
        for rule, title in (("MASTG-TEST-0221", "Broken algorithm"), ("MASTG-TEST-0232", "Broken mode"),
                            ("MASTG-TEST-9999", "Not covered by any probe")):
            c.execute("INSERT INTO Vulnerabilities (RuleId, Title, Severity, ExecutableName, CreatedAt) VALUES (?,?,?,?,1)",
                      (rule, title, "HIGH", EXE))
        c.commit()


def _crypto_event(sid, seq, algorithm):
    return {"schema_version": 1, "session_id": sid, "seq": seq, "ts_ms": 1000 + seq, "source": "frida",
            "kind": "crypto.cipher.init", "probe_id": "android.crypto.cipher-trace@1.0.0", "thread": None,
            "stack": [], "data": {"algorithm": algorithm}, "severity_hint": "HIGH", "redacted": True}


class FinalizeTests(base.DynamicSessionTestCase):
    def setUp(self):
        super().setUp()
        self.db_path = str(self.scans / base.SCAN / "scan.db")
        _vuln_db(self.db_path)
        scan_json = {"bundleIdentifier": base.BUNDLE, "dbPath": self.db_path, "bundleExecutable": EXE}
        (self.scans / base.SCAN / "scan.json").write_text(json.dumps(scan_json))
        regen = patch("web.app.dynamic.finalize.scanner.regenerate_report", AsyncMock(return_value=True))
        self.regen = regen.start()
        self.addCleanup(regen.stop)
        self.detail = type("D", (), {"db_path": self.db_path, "bundle_executable": EXE})()
        det = patch("web.app.dynamic.finalize.scanner.get_scan_detail", lambda sid: self.detail)
        det.start()
        self.addCleanup(det.stop)

    def _session(self, events, final="done"):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        sid = self.client.post(BUNDLE_SESSIONS, json=base._body(f"{runner_id}:emu-5554")).json()["session_id"]
        ws.receive_json()
        ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
        for ev in events(sid):
            ws.send_json({"type": "event", "event": ev})
            ws.receive_json()
        if final:
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/stop")
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": sid, "state": final})
            ws.send_json({"type": "heartbeat", "ts_ms": 1})
            self._wait_state(sid, final)
        return cm, ws, sid

    def _row(self, rule):
        with sqlite3.connect(self.db_path) as c:
            c.row_factory = sqlite3.Row
            return dict(c.execute("SELECT * FROM Vulnerabilities WHERE RuleId=? LIMIT 1", (rule,)).fetchone())

    def test_ecb_event_confirms_the_static_finding_and_leaves_triage_alone(self):
        with sqlite3.connect(self.db_path) as c:
            c.execute("ALTER TABLE Vulnerabilities ADD COLUMN Status TEXT DEFAULT 'open'")
            c.execute("UPDATE Vulnerabilities SET Status='false_positive' WHERE RuleId='MASTG-TEST-0232'")
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")])
        try:
            r = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertEqual(body["verdict_counts"]["CONFIRMED"], 1)
            row = self._row("MASTG-TEST-0232")
            self.assertEqual((row["DynVerdict"], row["DynSessionId"]), ("CONFIRMED", sid))
            self.assertEqual(json.loads(row["DynEvidenceRef"])["events"], [1])
            self.assertEqual(row["Status"], "false_positive")  # a verdict never changes triage
            self.assertEqual(row["Severity"], "HIGH")
            self.assertIsNone(self._row("MASTG-TEST-9999")["DynVerdict"])  # no probe covered this rule: NOT_TESTED is the absence of a verdict
        finally:
            cm.__exit__(None, None, None)

    def test_provisional_verdicts_follow_the_live_events_and_store_nothing(self):
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")], final=None)
        try:
            r = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/provisional")
            self.assertEqual(r.status_code, 200, r.text)
            v = next(v for v in r.json() if v["rule_id"] == "MASTG-TEST-0232")
            self.assertEqual((v["verdict"], v["evidence"]), ("CONFIRMED", [1]))
            self.assertIsNone(self._row("MASTG-TEST-0232").get("DynVerdict"))  # nothing reaches the findings
            self.assertEqual(self.client.get(f"{BUNDLE_SESSIONS}/{sid}/verdicts").json(), [])
            listed = next(s for s in self.client.get(BUNDLE_SESSIONS).json() if s["session_id"] == sid)
            self.assertIsNone(listed["verdict_counts"])  # not finalized
            self.assertEqual(self.client.get(f"{BUNDLE_SESSIONS}/nope/provisional").status_code, 404)
        finally:
            cm.__exit__(None, None, None)

    def test_provisional_is_evaluated_once_until_a_new_event_arrives(self):
        from web.app.dynamic import correlate, finalize as fin
        fin._provisional_cache.clear()
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")], final=None)
        try:
            real = correlate.evaluate
            with patch.object(correlate, "evaluate", side_effect=real) as ev:
                first = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/provisional").json()
                again = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/provisional").json()
                self.assertEqual((first, ev.call_count), (again, 1))  # the console polls; nothing new, no new work
                ws.send_json({"type": "event", "event": _crypto_event(sid, 2, "DES/CBC/PKCS5Padding")})
                ws.receive_json()
                self.client.get(f"{BUNDLE_SESSIONS}/{sid}/provisional")
                self.assertEqual(ev.call_count, 2)
        finally:
            cm.__exit__(None, None, None)

    def test_the_session_list_counts_each_finalized_session_verdicts(self):
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")])
        try:
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            listed = next(s for s in self.client.get(BUNDLE_SESSIONS).json() if s["session_id"] == sid)
            self.assertEqual(listed["verdict_counts"]["CONFIRMED"], 1)
        finally:
            cm.__exit__(None, None, None)

    def test_each_static_occurrence_says_whether_its_own_location_ran(self):
        with sqlite3.connect(self.db_path) as c:
            c.execute("DELETE FROM Vulnerabilities WHERE RuleId='MASTG-TEST-0232'")
            for name, loc, kind in (("encrypt", "io.lab.Crypto.encrypt", "FUNCTION"), ("decrypt", "io.lab.Crypto.decrypt", "FUNCTION"),
                                    ("Whole binary", "Whole binary", "BINARY")):
                c.execute("INSERT INTO Vulnerabilities (RuleId, Title, Severity, AffectedType, AffectedName, EvidenceLocation, "
                          "ExecutableName, CreatedAt) VALUES ('MASTG-TEST-0232','Broken mode','HIGH',?,?,?,?,1)", (kind, name, loc, EXE))

        def events(s):
            ev = _crypto_event(s, 1, "AES/ECB/PKCS5Padding")
            ev["stack"] = ["javax.crypto.Cipher.getInstance(Cipher.java:-2)", "io.lab.Crypto.encrypt(?:12)"]
            return [ev]
        cm, ws, sid = self._session(events)
        try:
            body = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            v = next(x for x in body["verdicts"] if x["rule_id"] == "MASTG-TEST-0232")
            self.assertEqual(v["occurrences"], {"total": 3, "attributable": 2, "triggered": 1})
            with sqlite3.connect(self.db_path) as c:
                refs = {r[0]: json.loads(r[1]) for r in c.execute(
                    "SELECT AffectedName, DynEvidenceRef FROM Vulnerabilities WHERE RuleId='MASTG-TEST-0232'")}
            self.assertEqual(refs["encrypt"]["occurrence"], {"attributable": True, "triggered": True, "events": [1],
                                                             "frame": "io.lab.Crypto.encrypt(?:12)"})
            self.assertFalse(refs["decrypt"]["occurrence"]["triggered"])
            self.assertFalse(refs["Whole binary"]["occurrence"]["attributable"])
            self.assertEqual(refs["decrypt"]["occurrences"]["triggered"], 1)
            stored = self.client.get(f"{BUNDLE_SESSIONS}/{sid}/verdicts").json()
            occ = next(x for x in stored if x["rule_id"] == "MASTG-TEST-0232")["occurrences"]
            self.assertEqual((occ["triggered"], occ["attributable"], len(occ["by_vuln"])), (1, 2, 3))
            summary = json.loads((self.scans / base.SCAN / "dynamic_summary.json").read_text())
            self.assertEqual(next(x for x in summary["verdicts"] if x["rule_id"] == "MASTG-TEST-0232")["occurrences"]["triggered"], 1)
        finally:
            cm.__exit__(None, None, None)

    def test_confirmed_verdict_without_a_static_row_becomes_a_dyn_finding_once(self):
        with sqlite3.connect(self.db_path) as c:
            c.execute("DELETE FROM Vulnerabilities WHERE RuleId='MASTG-TEST-0232'")
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES")])
        try:
            first = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            self.assertEqual(first["verdict_findings"], {"inserted": 1, "refreshed": 0})
            again = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            self.assertEqual(again["verdict_findings"], {"inserted": 0, "refreshed": 1})
            row = self._row("DYN-MASTG-TEST-0232")
            self.assertEqual((row["Source"], row["DynVerdict"], row["DynSessionId"], row["Severity"], row["Status"]),
                             ("dynamic", "CONFIRMED", sid, "MEDIUM", "open"))
            self.assertEqual(json.loads(row["DynEvidenceRef"])["events"], [1])
            with sqlite3.connect(self.db_path) as c:
                self.assertEqual(c.execute("SELECT COUNT(*) FROM Vulnerabilities WHERE RuleId LIKE 'DYN-MASTG%'").fetchone()[0], 1)
        finally:
            cm.__exit__(None, None, None)

    def test_report_from_an_older_jar_gets_a_warning_and_a_current_one_does_not(self):
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES")])
        report = self.scans / base.SCAN / "report.html"
        try:
            def render(html):
                def renderer(_scan_id):
                    report.write_text(html, encoding="utf-8")
                    return True
                return AsyncMock(side_effect=renderer)
            meta = '<meta name="malimite-report-template" content="{}">'.format
            want = int(scanner.HTML_REPORT_TEMPLATE_VERSION)
            with patch("web.app.dynamic.finalize.scanner.regenerate_report", render("<html>no template meta</html>")):
                none = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            with patch("web.app.dynamic.finalize.scanner.regenerate_report", render(meta(want - 1))):
                old = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            with patch("web.app.dynamic.finalize.scanner.regenerate_report", render(meta(want))):
                new = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            self.assertIn("template unknown", none["report_warning"])
            self.assertIn(f"report template {want - 1}, this server needs {want}", old["report_warning"])
            self.assertIsNone(new["report_warning"])
            # GET /scans/{id} carries the same text (scanner.report_warning), for the UI next to the report and overrides.
            with patch.object(scanner.settings, "scan_dir", self.scans):
                self.assertIsNone(scanner.report_warning(base.SCAN))
                report.write_text(meta(want - 1), encoding="utf-8")
                self.assertIn("older malimite-cli.jar", scanner.report_warning(base.SCAN))
                report.unlink()
                self.assertIsNone(scanner.report_warning(base.SCAN))  # no report, nothing to warn about
        finally:
            cm.__exit__(None, None, None)

    def test_probe_that_maps_to_a_rule_but_saw_nothing_is_inconclusive_never_safe(self):
        cm, ws, sid = self._session(lambda s: [])
        try:
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            rows = {v["rule_id"]: v for v in self.client.get(f"{BUNDLE_SESSIONS}/{sid}/verdicts").json()}
            self.assertEqual(rows["MASTG-TEST-0221"]["verdict"], "INCONCLUSIVE")
            self.assertNotIn("NOT_REPRODUCED", {v["verdict"] for v in rows.values()})
        finally:
            cm.__exit__(None, None, None)

    def test_guided_tick_through_the_api_and_a_probe_event_give_not_reproduced(self):
        # End to end: the tick is stored by PUT .../checklist (not patched); only the probe inputs are patched, to a
        # duration-only NOT_REPRODUCED rule, so the test does not depend on the shipped manifests' wording.
        nr = {"when": {"session_min_duration_s": 60}, "result": "NOT_REPRODUCED", "confidence": "LOW"}
        usable = [{"id": "android.crypto.cipher-trace", "rules": ["MASTG-TEST-0221", "MASTG-TEST-0232"],
                   "verdict": [dict(nr, rule="MASTG-TEST-0221"), dict(nr, rule="MASTG-TEST-0232")]}]
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            body = base._body(f"{runner_id}:emu-5554", mode="guided")
            sid = self.client.post(BUNDLE_SESSIONS, json=body).json()["session_id"]
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
            ws.send_json({"type": "event", "event": _crypto_event(sid, 1, "AES/GCM/NoPadding")})
            ws.receive_json()
            self._wait_state(sid, "running")
            tick = self.client.put(f"{BUNDLE_SESSIONS}/{sid}/checklist/MASTG-TEST-0232", json={"done": True})
            self.assertEqual(tick.status_code, 200, tick.text)
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/stop")
            ws.receive_json()
            ws.send_json({"type": "session_state", "session_id": sid, "state": "done"})
            self._wait_state(sid, "done")
            with sqlite3.connect(self.scans / base.SCAN / "dynamic.sqlite") as c:
                c.execute("UPDATE dyn_sessions SET started_at = finished_at - 300 WHERE session_id = ?", (sid,))
            with patch("web.app.dynamic.finalize._probe_inputs", lambda rows: (usable, [])):
                out = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            got = {v["rule_id"]: v["verdict"] for v in out["verdicts"]}
            # Ticked + a probe event: NOT_REPRODUCED. The same event without a tick: INCONCLUSIVE.
            self.assertEqual(got, {"MASTG-TEST-0221": "INCONCLUSIVE", "MASTG-TEST-0232": "NOT_REPRODUCED"})
        finally:
            cm.__exit__(None, None, None)

    def test_network_findings_are_inserted_once_and_refreshed(self):
        def events(sid):
            return [_flow_event(sid, 1, "f1"), _flow_event(sid, 2, "f2", path="/login",
                    sensitive_req_headers=["authorization"]),
                    _flow_event(sid, 3, "f3", host="cdn.example.com", cleartext=False, scheme="https",
                                path="/dl", query="token=<redacted>", token_in_url=["token"])]
        cm, ws, sid = self._session(events)
        try:
            first = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            self.assertEqual(first["network_findings"], {"inserted": 3, "refreshed": 0})
            again = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            self.assertEqual(again["network_findings"], {"inserted": 0, "refreshed": 3})
            with sqlite3.connect(self.db_path) as c:
                rules = sorted(r[0] for r in c.execute("SELECT RuleId FROM Vulnerabilities WHERE Source='dynamic'"))
            self.assertEqual(rules, ["DYN-NET-CLEARTEXT", "DYN-NET-CREDS", "DYN-NET-URLSECRET"])
            row = self._row("DYN-NET-CREDS")
            self.assertEqual((row["Severity"], row["Cwe"], row["DynVerdict"], row["Status"]),
                             ("HIGH", "CWE-319", "CONFIRMED", "open"))
            self.assertIn("Observe GET http://api.example.com/login", row["PocSteps"])
            self.assertNotIn("Bearer", json.dumps(row))
            # Not a verdict, so the rule's history lists the session from what finalize recorded (once, though it
            # was finalized twice).
            hist = f"/api/v1/scans/{base.SCAN}/dynamic/history"
            h = self.client.get(hist, params={"rule_id": "DYN-NET-CLEARTEXT"}).json()
            self.assertEqual(h["rule_id"], "NET-CLEARTEXT")
            self.assertEqual([(e["kind"], e["session_id"], e["flow_count"], e["hosts"]) for e in h["entries"]],
                             [("network", sid, 2, ["api.example.com"])])
            self.assertIsNotNone(h["entries"][0]["at"])
            self.assertIn("mode", h["entries"][0])
            creds = self.client.get(hist, params={"rule_id": "NET-CREDS"}).json()["entries"]
            self.assertEqual([(e["flow_count"], e["hosts"]) for e in creds], [(1, ["api.example.com"])])
            secret = self.client.get(hist, params={"rule_id": "NET-URLSECRET"}).json()["entries"]
            self.assertEqual([(e["flow_count"], e["hosts"]) for e in secret], [(1, ["cdn.example.com"])])
        finally:
            cm.__exit__(None, None, None)

    def test_summary_file_is_written_with_disclaimer_and_no_bodies(self):
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "DES/ECB/NoPadding"), _flow_event(s, 2, "f1")])
        try:
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            summary = json.loads((self.scans / base.SCAN / "dynamic_summary.json").read_text())
            self.assertEqual(summary["schema_version"], 1)
            self.assertEqual(summary["session"]["session_id"], sid)
            self.assertEqual(summary["verdict_counts"]["CONFIRMED"], 2)  # DES is a broken algorithm, ECB a broken mode
            self.assertIn("not proof", summary["disclaimer"])
            # The report's cover and Dynamic section show the static engine and the consent's reference.
            self.assertEqual(summary["session"]["static_engine"], "jadx")
            self.assertEqual(summary["session"]["consent"]["scope_note"], "lab build")
            self.assertTrue(summary["network"])
            self.assertNotIn("req_headers", json.dumps(summary))
            self.regen.assert_awaited()
        finally:
            cm.__exit__(None, None, None)

    def test_evidence_marked_before_finalize_stays_in_the_summary(self):
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding"), _flow_event(s, 2, "f1")])
        try:
            r = self.client.post(f"/api/v1/scans/{base.SCAN}/dynamic/evidence",
                                 json={"rule_id": "MASTG-TEST-0232", "flow_id": "f1", "session_id": sid})
            self.assertEqual(r.status_code, 201, r.text)
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")  # writes a fresh summary
            summary = json.loads((self.scans / base.SCAN / "dynamic_summary.json").read_text())
            self.assertEqual(summary["evidence"]["MASTG-TEST-0232"][0]["flow_id"], "f1")
        finally:
            cm.__exit__(None, None, None)

    def test_running_session_cannot_be_finalized(self):
        cm, ws, sid = self._session(lambda s: [], final=None)
        try:
            r = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            self.assertEqual(r.status_code, 409)
            self.assertFalse((self.scans / base.SCAN / "dynamic_summary.json").exists())
        finally:
            cm.__exit__(None, None, None)

    def test_changed_probe_source_is_reported_not_silently_reevaluated(self):
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "DES")])
        try:
            from web.app.dynamic import probes
            real = probes.load_catalog
            def changed(*a, **k):
                cat = real(*a, **k)
                d = cat["android.crypto.cipher-trace"]
                cat["android.crypto.cipher-trace"] = type(d)(d.manifest, d.lib, d.body + "\n// edited")
                return cat
            with patch.object(probes, "load_catalog", changed):
                out = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            self.assertEqual(out["verdict_counts"]["CONFIRMED"], 0)
            self.assertIn("source changed", out["verdicts"][0]["reason"])
        finally:
            cm.__exit__(None, None, None)

    def test_vulnerability_listing_exposes_dynamic_fields(self):
        import asyncio
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "RC4")])
        try:
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            rows = asyncio.run(db.get_vulnerabilities(self.db_path, EXE))
            by = {r["rule_id"]: r for r in rows}
            self.assertEqual(by["MASTG-TEST-0221"]["dyn_verdict"], "CONFIRMED")
            self.assertEqual(by["MASTG-TEST-0221"]["dyn_session_id"], sid)
            self.assertIsNone(by["MASTG-TEST-9999"]["dyn_verdict"])
        finally:
            cm.__exit__(None, None, None)
