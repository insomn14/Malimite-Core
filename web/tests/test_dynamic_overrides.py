"""Verdict overrides and verdict history (docs/dynamic-analysis/VERDICT_OVERRIDES.md): an override wins over every
session verdict on the rule's rows and in dynamic_summary.json, is kept by a later finalize, never touches triage,
and the history lists sessions and overrides newest first."""
import asyncio
import json
import sqlite3
from unittest.mock import AsyncMock, patch

from web.app.config import settings
from web.app.dynamic import routes, store
from web.tests import test_dynamic_sessions as base
from web.tests import test_dynamic_finalize as fin
from web.tests.test_dynamic_finalize import EXE, _crypto_event, _vuln_db
from web.tests.test_dynamic_flows import BUNDLE_SESSIONS

OVR = f"/api/v1/scans/{base.SCAN}/dynamic/overrides"
HIST = f"/api/v1/scans/{base.SCAN}/dynamic/history"
REASON = "The ECB call is in an unused SDK path."


class OverrideTests(base.DynamicSessionTestCase):
    def setUp(self):
        super().setUp()
        self.db_path = str(self.scans / base.SCAN / "scan.db")
        _vuln_db(self.db_path)
        with sqlite3.connect(self.db_path) as c:
            c.execute("ALTER TABLE Vulnerabilities ADD COLUMN Status TEXT DEFAULT 'open'")
            c.execute("UPDATE Vulnerabilities SET Status='false_positive'")
        (self.scans / base.SCAN / "scan.json").write_text(json.dumps(
            {"bundleIdentifier": base.BUNDLE, "dbPath": self.db_path, "bundleExecutable": EXE}))
        regen = patch("web.app.dynamic.finalize.scanner.regenerate_report", AsyncMock(return_value=True))
        self.regen = regen.start()
        self.addCleanup(regen.stop)
        self.detail = type("D", (), {"db_path": self.db_path, "bundle_executable": EXE})()
        det = patch("web.app.dynamic.finalize.scanner.get_scan_detail",
                    lambda sid: self.detail if sid == base.SCAN else None)
        det.start()
        self.addCleanup(det.stop)

    _session = fin.FinalizeTests._session
    _row = fin.FinalizeTests._row

    def _set(self, rule, verdict, reason=REASON):
        return self.client.post(OVR, json={"rule_id": rule, "verdict": verdict, "reason": reason})

    def _summary(self):
        return json.loads((self.scans / base.SCAN / "dynamic_summary.json").read_text())

    def _seed(self, sid, rule, verdict, finished_at, **extra):
        """A finalized session's verdict, written straight into dynamic.sqlite."""
        scan_dir = self.scans / base.SCAN
        asyncio.run(store.ensure_dynamic_store(scan_dir))
        with sqlite3.connect(store.dynamic_db_path(scan_dir)) as c:
            c.execute("INSERT OR IGNORE INTO dyn_sessions (session_id, scan_id, state, mode, device_label, created_at, "
                      "finished_at) VALUES (?, ?, 'done', 'manual', 'Pixel 7', ?, ?)",
                      (sid, base.SCAN, finished_at - 10, finished_at))
            c.execute("INSERT INTO dyn_verdicts (session_id, rule_id, verdict, reason, evidence_refs_json, confidence, "
                      "occurrences_json) VALUES (?, ?, ?, 'r', ?, 'HIGH', ?)",
                      (sid, rule, verdict, json.dumps(extra.get("events", [])), extra.get("occ")))

    def test_set_and_clear_on_a_static_finding_no_session_decided(self):
        r = self._set("MASTG-TEST-9999", "REFUTED")
        self.assertEqual(r.status_code, 201, r.text)
        body = r.json()
        self.assertEqual(body["effective"], "REFUTED")
        self.assertTrue(body["report_regenerated"])
        self.assertEqual({k: body["override"][k] for k in ("rule_id", "verdict", "reason", "actor")},
                         {"rule_id": "MASTG-TEST-9999", "verdict": "REFUTED", "reason": REASON,
                          "actor": "unauthenticated"})  # the test server runs without API_KEY
        self.regen.assert_awaited_with(base.SCAN)
        row = self._row("MASTG-TEST-9999")
        self.assertEqual((row["DynVerdict"], row["Status"]), ("REFUTED", "false_positive"))  # triage untouched
        ov = json.loads(row["DynEvidenceRef"])["override"]
        self.assertEqual((ov["verdict"], ov["actor"], ov["session_verdict"], ov["session_id"]),
                         ("REFUTED", "unauthenticated", None, None))
        entry = self._summary()["verdicts"][0]
        self.assertEqual((entry["rule_id"], entry["verdict"], entry["session_verdict"], entry["override"]["reason"]),
                         ("MASTG-TEST-9999", "REFUTED", None, REASON))
        self.assertEqual([o["rule_id"] for o in self.client.get(OVR).json()], ["MASTG-TEST-9999"])

        r = self._set("MASTG-TEST-9999", None, "Checked again by hand.")
        self.assertEqual(r.status_code, 201, r.text)
        self.assertIsNone(r.json()["effective"])
        row = self._row("MASTG-TEST-9999")
        self.assertEqual((row["DynVerdict"], row["DynEvidenceRef"], row["Status"]), (None, None, "false_positive"))
        self.assertEqual(self._summary()["verdicts"], [])
        self.assertEqual(self.client.get(OVR).json(), [])
        self.assertEqual(self._set("MASTG-TEST-9999", None, "Nothing to clear now.").status_code, 409)

    def test_validation_and_unknown_rule_or_scan(self):
        for bad in ({"rule_id": "x", "verdict": "REFUTED", "reason": REASON},
                    {"rule_id": "MASTG-TEST-9999", "verdict": "SAFE", "reason": REASON},
                    {"rule_id": "MASTG-TEST-9999", "verdict": "REFUTED", "reason": "  short   "},
                    {"rule_id": "MASTG-TEST-9999", "verdict": "REFUTED", "reason": "x" * 501},
                    {"rule_id": "MASTG-TEST-9999", "reason": REASON},
                    {"rule_id": "MASTG-TEST-9999", "verdict": "REFUTED", "reason": REASON, "extra": 1}):
            self.assertEqual(self.client.post(OVR, json=bad).status_code, 422, bad)
        self.assertEqual(self._set("MASTG-TEST-0001", "REFUTED").status_code, 404)
        self.assertEqual(self.client.post("/api/v1/scans/nope/dynamic/overrides",
                                          json={"rule_id": "MASTG-TEST-9999", "verdict": "REFUTED",
                                                "reason": REASON}).status_code, 404)
        self.assertEqual(self.client.get(HIST, params={"rule_id": "bad id"}).status_code, 422)
        # Lower-case suffixes are real rule ids (MASTG-TEST-0324b); a DYN- prefix is stripped.
        with sqlite3.connect(self.db_path) as c:
            c.execute("UPDATE Vulnerabilities SET RuleId='MASTG-TEST-0324b' WHERE RuleId='MASTG-TEST-9999'")
        r = self._set("DYN-MASTG-TEST-0324b", "INCONCLUSIVE")
        self.assertEqual((r.status_code, r.json()["override"]["rule_id"]), (201, "MASTG-TEST-0324b"))
        self.assertEqual(self.regen.await_count, 1)

    def test_finalize_keeps_the_override_and_records_the_new_session_verdict(self):
        self.assertEqual(self._set("MASTG-TEST-0232", "REFUTED").status_code, 201)
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")])
        try:
            body = self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize").json()
            self.assertEqual(next(v for v in body["verdicts"] if v["rule_id"] == "MASTG-TEST-0232")["verdict"],
                             "CONFIRMED")  # the session's own verdict is kept
            row = self._row("MASTG-TEST-0232")
            ref = json.loads(row["DynEvidenceRef"])
            self.assertEqual((row["DynVerdict"], row["DynSessionId"], row["Status"]), ("REFUTED", sid, "false_positive"))
            self.assertEqual((ref["events"], ref["override"]["session_verdict"]), ([1], "CONFIRMED"))
            entry = next(v for v in self._summary()["verdicts"] if v["rule_id"] == "MASTG-TEST-0232")
            self.assertEqual((entry["verdict"], entry["session_verdict"], entry["override"]["verdict"]),
                             ("REFUTED", "CONFIRMED", "REFUTED"))
            self.assertTrue(all("override" in v for v in self._summary()["verdicts"]))
            # Finalizing again does not lose the session verdict under the override.
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            self.assertEqual(json.loads(self._row("MASTG-TEST-0232")["DynEvidenceRef"])["override"]["session_verdict"],
                             "CONFIRMED")
            r = self._set("MASTG-TEST-0232", None, "The reviewer was wrong.")
            self.assertEqual(r.json()["effective"], "CONFIRMED")
            row = self._row("MASTG-TEST-0232")
            self.assertEqual(row["DynVerdict"], "CONFIRMED")
            self.assertNotIn("override", json.loads(row["DynEvidenceRef"]))
            entry = next(v for v in self._summary()["verdicts"] if v["rule_id"] == "MASTG-TEST-0232")
            self.assertEqual((entry["verdict"], entry["override"]), ("CONFIRMED", None))
        finally:
            cm.__exit__(None, None, None)

    def test_override_reaches_the_dyn_row_and_confirmed_creates_no_row(self):
        with sqlite3.connect(self.db_path) as c:
            c.execute("DELETE FROM Vulnerabilities WHERE RuleId='MASTG-TEST-0232'")
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES")])
        try:
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            self.assertEqual(self._set("DYN-MASTG-TEST-0232", "NOT_REPRODUCED").status_code, 201)
            row = self._row("DYN-MASTG-TEST-0232")
            self.assertEqual((row["DynVerdict"], json.loads(row["DynEvidenceRef"])["override"]["session_verdict"]),
                             ("NOT_REPRODUCED", "CONFIRMED"))
            self._set("MASTG-TEST-0232", None, "Back to the session.")
            self.assertEqual(self._row("DYN-MASTG-TEST-0232")["DynVerdict"], "CONFIRMED")
        finally:
            cm.__exit__(None, None, None)
        self._seed("s-x", "MASTG-TEST-0500", "INCONCLUSIVE", 100)
        self.assertEqual(self._set("MASTG-TEST-0500", "CONFIRMED").status_code, 201)
        with sqlite3.connect(self.db_path) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM Vulnerabilities WHERE RuleId LIKE '%MASTG-TEST-0500'")
                             .fetchone()[0], 0)
        self.assertEqual(self.client.get(HIST, params={"rule_id": "MASTG-TEST-0500"}).json()["effective"], "CONFIRMED")

    def test_history_is_newest_first_and_the_summary_lists_each_rule(self):
        occ = json.dumps({"total": 1, "attributable": 1, "triggered": 1, "by_vuln": {"2": {"triggered": True}}})
        self._seed("s-old", "MASTG-TEST-0232", "NOT_REPRODUCED", 100)
        self._seed("s-new", "MASTG-TEST-0232", "CONFIRMED", 300, events=[4, 5], occ=occ)
        self._seed("s-new", "MASTG-TEST-0221", "INCONCLUSIVE", 300)
        with patch("web.app.dynamic.overrides.time.time", return_value=200):
            self._set("MASTG-TEST-0232", "REFUTED")
        h = self.client.get(HIST, params={"rule_id": "DYN-MASTG-TEST-0232"}).json()
        self.assertEqual((h["rule_id"], h["effective"], h["override"]["at"]), ("MASTG-TEST-0232", "REFUTED", 200))
        self.assertEqual([(e["kind"], e["at"]) for e in h["entries"]],
                         [("session", 300), ("override", 200), ("session", 100)])
        top = h["entries"][0]
        self.assertEqual((top["session_id"], top["device_label"], top["mode"], top["verdict"], top["confidence"],
                          top["evidence_count"], top["occurrences"]),
                         ("s-new", "Pixel 7", "manual", "CONFIRMED", "HIGH", 2,
                          {"total": 1, "attributable": 1, "triggered": 1}))
        rules = self.client.get(HIST).json()["rules"]
        self.assertEqual(rules, [
            {"rule_id": "MASTG-TEST-0221", "effective": "INCONCLUSIVE", "override": None, "sessions": 1,
             "last_session_verdict": "INCONCLUSIVE", "session_id": "s-new"},
            {"rule_id": "MASTG-TEST-0232", "effective": "REFUTED", "override": h["override"], "sessions": 2,
             "last_session_verdict": "CONFIRMED", "session_id": "s-new"}])

    def test_a_store_before_v8_reads_as_no_network_observations_and_is_not_migrated(self):
        self._seed("s1", "MASTG-TEST-0232", "CONFIRMED", 100)
        path = store.dynamic_db_path(self.scans / base.SCAN)
        with sqlite3.connect(path) as c:
            c.execute("DROP TABLE dyn_network_observations")
            c.execute("PRAGMA user_version=7")
        r = self.client.get(HIST, params={"rule_id": "NET-CLEARTEXT"})
        self.assertEqual((r.status_code, r.json()["entries"]), (200, []))
        self.assertEqual(len(self.client.get(HIST, params={"rule_id": "MASTG-TEST-0232"}).json()["entries"]), 1)
        with sqlite3.connect(path) as c:
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], 7)

    def test_a_scan_without_dynamic_data_has_an_empty_history(self):
        self.assertEqual(self.client.get(HIST).json(), {"rules": []})
        self.assertEqual(self.client.get(OVR).json(), [])
        self.assertFalse((self.scans / base.SCAN / "dynamic.sqlite").exists())

    def test_disabled_dynamic_hides_the_routes(self):
        with patch.object(settings, "dynamic_enabled", False):
            self.assertEqual(self._set("MASTG-TEST-9999", "REFUTED").status_code, 404)
            self.assertEqual(self.client.get(OVR).status_code, 404)
            self.assertEqual(self.client.get(HIST).status_code, 404)
        self.regen.assert_not_awaited()


class OverrideFixTests(OverrideTests):
    """Review and E2E findings: counts, session_verdict outside the last session, locking, failure, read-only GETs."""

    def test_the_headline_counts_follow_the_effective_verdicts(self):
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")])
        try:
            self.client.post(f"{BUNDLE_SESSIONS}/{sid}/finalize")
            before = self._summary()["verdict_counts"]
            self._set("MASTG-TEST-0232", "REFUTED")
            after = self._summary()["verdict_counts"]
            self.assertEqual((after["CONFIRMED"], after["REFUTED"]), (before["CONFIRMED"] - 1, before["REFUTED"] + 1))
            self._set("MASTG-TEST-0232", None, "The reviewer was wrong.")
            self.assertEqual(self._summary()["verdict_counts"], before)
        finally:
            cm.__exit__(None, None, None)

    def test_an_override_outside_the_last_session_keeps_the_earlier_session_verdict(self):
        self._seed("old-1", "MASTG-TEST-0221", "CONFIRMED", 1000)   # decided only by an earlier session
        self._seed("new-2", "MASTG-TEST-0232", "CONFIRMED", 2000)
        self.assertEqual(self._set("MASTG-TEST-0221", "REFUTED").status_code, 201)
        entry = next(v for v in self._summary()["verdicts"] if v["rule_id"] == "MASTG-TEST-0221")
        self.assertEqual((entry["verdict"], entry["session_verdict"]), ("REFUTED", "CONFIRMED"))

    def test_concurrent_sets_on_different_rules_both_reach_the_summary(self):
        self._seed("s-1", "MASTG-TEST-0221", "CONFIRMED", 1000)
        self._seed("s-1", "MASTG-TEST-0232", "CONFIRMED", 1000)
        from web.app.dynamic import overrides

        async def both():
            await asyncio.gather(
                overrides.set_override(base.SCAN, "MASTG-TEST-0221", "REFUTED", REASON, "api-key"),
                overrides.set_override(base.SCAN, "MASTG-TEST-0232", "INCONCLUSIVE", REASON, "api-key"))
        with patch("web.app.dynamic.overrides.scanner.get_scan_detail", lambda sid: self.detail), \
                patch("web.app.dynamic.overrides.scanner.regenerate_report", AsyncMock(return_value=True)):
            asyncio.run(both())
        got = {v["rule_id"]: (v["override"] or {}).get("verdict") for v in self._summary()["verdicts"]}
        self.assertEqual((got["MASTG-TEST-0221"], got["MASTG-TEST-0232"]), ("REFUTED", "INCONCLUSIVE"))

    def test_a_failed_finalize_still_puts_the_override_back_on_the_rows(self):
        self.assertEqual(self._set("MASTG-TEST-0232", "REFUTED").status_code, 201)
        cm, ws, sid = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")])
        try:
            with patch("web.app.dynamic.finalize.dyn_findings.upsert_verdict_findings",
                       AsyncMock(side_effect=RuntimeError("boom"))), self.assertRaises(RuntimeError):
                from web.app.dynamic import finalize as finalize_mod
                asyncio.run(finalize_mod.finalize(base.SCAN, sid))
            self.assertEqual(self._row("MASTG-TEST-0232")["DynVerdict"], "REFUTED")
        finally:
            cm.__exit__(None, None, None)

    def test_reads_do_not_migrate_an_older_store(self):
        self._seed("s-1", "MASTG-TEST-0232", "CONFIRMED", 1000)
        path = store.dynamic_db_path(self.scans / base.SCAN)
        with sqlite3.connect(path) as c:
            c.execute("DROP TABLE dyn_verdict_overrides")
            c.execute("PRAGMA user_version=5")
        self.assertEqual(self.client.get(OVR).json(), [])
        self.assertEqual(self.client.get(HIST, params={"rule_id": "MASTG-TEST-0232"}).json()["effective"], "CONFIRMED")
        with sqlite3.connect(path) as c:
            self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], 5)  # untouched by the GETs

    def test_a_reason_with_control_characters_is_refused(self):
        self._seed("s-1", "MASTG-TEST-0232", "CONFIRMED", 1000)
        self.assertEqual(self._set("MASTG-TEST-0232", "REFUTED", "bad \x1b[31m reason here").status_code, 422)
        self.assertEqual(self._set("MASTG-TEST-0232", "REFUTED", "line one\nline two is fine").status_code, 201)

    def test_the_actor_is_a_fingerprint_of_the_key_never_the_key(self):
        import hashlib
        key = "s3cret-api-key-value"
        fp = "api-key:" + hashlib.sha256(key.encode()).hexdigest()[:8]
        with patch.object(settings, "api_key", key):
            self.assertEqual(routes.request_actor(), fp)
            r = self.client.post(OVR, headers={"X-Api-Key": key},
                                 json={"rule_id": "MASTG-TEST-9999", "verdict": "REFUTED", "reason": REASON})
            self.assertEqual(r.status_code, 201, r.text)
            self.assertEqual(r.json()["override"]["actor"], fp)
            hist = self.client.get(HIST, headers={"X-Api-Key": key}, params={"rule_id": "MASTG-TEST-9999"}).json()
        self.assertNotIn(key, json.dumps(hist))
        self.assertEqual(hist["entries"][0]["actor"], fp)
        # A session's consent records the same actor as an override.
        cm, ws, sid = self._session(lambda s: [], final=None)
        cm.__exit__(None, None, None)
        self.assertEqual(self.client.get(f"{BUNDLE_SESSIONS}/{sid}").json()["consent"]["actor"], "unauthenticated")
        # A row from before fingerprints still reads back as it was written.
        with sqlite3.connect(store.dynamic_db_path(self.scans / base.SCAN)) as c:
            c.execute("INSERT INTO dyn_verdict_overrides (rule_id, verdict, reason, actor, created_at) "
                      "VALUES ('MASTG-TEST-0232', 'REFUTED', 'an older override row', 'api-key', 1)")
        self.assertEqual(next(o for o in self.client.get(OVR).json() if o["rule_id"] == "MASTG-TEST-0232")["actor"],
                         "api-key")

    def test_a_dyn_row_keeps_its_own_session_while_the_summary_follows_the_latest(self):
        """VERDICT_OVERRIDES.md, "session_verdict on DYN- rows": session A confirms a rule that has no static row (a
        DYN- row), session B later leaves it INCONCLUSIVE. B could not tell, so A still speaks for the rule everywhere;
        the history says what B said as last_session_verdict."""
        with sqlite3.connect(self.db_path) as c:
            c.execute("DELETE FROM Vulnerabilities WHERE RuleId='MASTG-TEST-0232'")
        cm, ws, a = self._session(lambda s: [_crypto_event(s, 1, "AES")])
        try:
            self.assertEqual(self.client.post(f"{BUNDLE_SESSIONS}/{a}/finalize").status_code, 200)
        finally:
            cm.__exit__(None, None, None)
        cm, ws, b = self._session(lambda s: [])
        try:
            self.assertEqual(self.client.post(f"{BUNDLE_SESSIONS}/{b}/finalize").status_code, 200)
        finally:
            cm.__exit__(None, None, None)
        row = self._row("DYN-MASTG-TEST-0232")
        self.assertEqual((row["DynVerdict"], row["DynSessionId"]), ("CONFIRMED", a))  # B did not touch it

        body = self._set("DYN-MASTG-TEST-0232", "REFUTED").json()
        self.assertEqual(body["effective"], "REFUTED")
        ov = json.loads(self._row("DYN-MASTG-TEST-0232")["DynEvidenceRef"])["override"]
        self.assertEqual((ov["session_verdict"], ov["session_id"]), ("CONFIRMED", a))
        entry = next(v for v in self._summary()["verdicts"] if v["rule_id"] == "MASTG-TEST-0232")
        self.assertEqual((entry["verdict"], entry["session_verdict"], entry["session_id"]), ("REFUTED", "CONFIRMED", a))
        rule = next(r for r in self.client.get(HIST).json()["rules"] if r["rule_id"] == "MASTG-TEST-0232")
        self.assertEqual((rule["effective"], rule["last_session_verdict"]), ("REFUTED", "INCONCLUSIVE"))

        # Clearing: the rule's effective verdict is A's again, the DYN- row returns to its own CONFIRMED.
        body = self._set("MASTG-TEST-0232", None, "Back to the sessions.").json()
        self.assertEqual(body["effective"], "CONFIRMED")
        row = self._row("DYN-MASTG-TEST-0232")
        self.assertEqual(row["DynVerdict"], "CONFIRMED")
        self.assertNotIn("override", json.loads(row["DynEvidenceRef"]))
        entry = next(v for v in self._summary()["verdicts"] if v["rule_id"] == "MASTG-TEST-0232")
        self.assertEqual((entry["verdict"], entry["session_verdict"], entry["session_id"], entry["override"]),
                         ("CONFIRMED", "CONFIRMED", a, None))

    def test_a_session_that_ended_in_error_does_not_hide_an_earlier_confirmation(self):
        """Session A finishes and confirms MASTG-TEST-0232; session B fails while the app starts (state error, no
        events) and is finalized after it. B's INCONCLUSIVE is in its own verdicts and in the history, but the rows,
        the summary and the effective verdict keep A's CONFIRMED."""
        cm, ws, a = self._session(lambda s: [_crypto_event(s, 1, "AES/ECB/PKCS5Padding")])
        try:
            self.assertEqual(self.client.post(f"{BUNDLE_SESSIONS}/{a}/finalize").status_code, 200)
        finally:
            cm.__exit__(None, None, None)
        cm, ws, b = self._session(lambda s: [], final="error")
        try:
            body = self.client.post(f"{BUNDLE_SESSIONS}/{b}/finalize").json()
        finally:
            cm.__exit__(None, None, None)
        self.assertEqual(next(v for v in body["verdicts"] if v["rule_id"] == "MASTG-TEST-0232")["verdict"], "INCONCLUSIVE")
        row = self._row("MASTG-TEST-0232")
        self.assertEqual((row["DynVerdict"], row["DynSessionId"]), ("CONFIRMED", a))
        self.assertEqual(json.loads(row["DynEvidenceRef"])["events"], [1])
        summary = self._summary()
        entry = next(v for v in summary["verdicts"] if v["rule_id"] == "MASTG-TEST-0232")
        self.assertEqual((entry["verdict"], entry["session_verdict"], entry["session_id"], entry["evidence_events"]),
                         ("CONFIRMED", "CONFIRMED", a, [1]))
        self.assertEqual(summary["verdict_counts"]["CONFIRMED"], 1)
        rule = next(r for r in self.client.get(HIST).json()["rules"] if r["rule_id"] == "MASTG-TEST-0232")
        self.assertEqual((rule["effective"], rule["last_session_verdict"], rule["session_id"], rule["sessions"]),
                         ("CONFIRMED", "INCONCLUSIVE", a, 2))
        hist = self.client.get(HIST, params={"rule_id": "MASTG-TEST-0232"}).json()
        self.assertEqual([(e["session_id"], e["state"], e["verdict"]) for e in hist["entries"] if e["kind"] == "session"],
                         [(b, "error", "INCONCLUSIVE"), (a, "done", "CONFIRMED")])

    def test_which_session_speaks_for_a_rule(self):
        from web.app.dynamic.overrides import pick

        def r(i, v, state="done"):
            return {"rule_id": "R", "verdict": v, "state": state, "i": i}
        cases = [
            ([r(1, "CONFIRMED"), r(2, "INCONCLUSIVE")], 1),               # could not tell: the decision stays
            ([r(1, "CONFIRMED"), r(2, "NOT_REPRODUCED", "error")], 1),    # silence from a failed session says nothing
            ([r(1, "CONFIRMED"), r(2, "NOT_REPRODUCED")], 2),             # a later decided verdict replaces it
            ([r(1, "NOT_REPRODUCED"), r(2, "CONFIRMED", "error")], 2),    # an observation counts from any session
            ([r(1, "INCONCLUSIVE"), r(2, "INCONCLUSIVE", "error")], 2),   # nothing decided: the latest
            ([r(1, "NOT_REPRODUCED", "error"), r(2, "INCONCLUSIVE")], 2),
        ]
        for rows, want in cases:
            self.assertEqual(pick(rows)["R"]["i"], want, rows)
