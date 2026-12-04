"""Correlation rules (PLAN.md 4.2): what can and cannot be concluded from a session's events."""
import unittest

from web.app.dynamic import correlate

ECB = {"kind": "crypto.cipher.init", "data.algorithm": {"matches": r"^(DES|DESede|RC4|ARC4)(/|$)|/ECB(/|$)"}}
RULE = "MASTG-TEST-0221"


def probe(verdict=None, rules=(RULE,), pid="android.crypto.cipher-trace"):
    return {"id": pid, "rules": list(rules), "verdict": verdict if verdict is not None else [
        {"when": ECB, "rule": RULE, "result": "CONFIRMED", "confidence": "HIGH"},
        {"when": {"none_of_kind": ["crypto.cipher.init"], "session_min_duration_s": 60}, "rule": RULE,
         "result": "NOT_REPRODUCED", "confidence": "LOW"}]}


def ev(seq, kind="crypto.cipher.init", **data):
    return {"seq": seq, "kind": kind, "data": data}


class MatcherTests(unittest.TestCase):
    def test_kind_exact_and_prefix(self):
        self.assertTrue(correlate.event_matches({"kind": "crypto.cipher.init"}, ev(1)))
        self.assertTrue(correlate.event_matches({"kind": "crypto.*"}, ev(1)))
        self.assertFalse(correlate.event_matches({"kind": "crypto.cipher.dofinal"}, ev(1)))

    def test_data_operators(self):
        e = ev(1, algorithm="AES/ECB/PKCS5Padding", n=3, nested={"a": "x"})
        self.assertTrue(correlate.event_matches({"data.algorithm": {"matches": "/ECB/"}}, e))
        self.assertTrue(correlate.event_matches({"data.n": 3}, e))
        self.assertTrue(correlate.event_matches({"data.nested.a": {"in": ["x", "y"]}}, e))
        self.assertTrue(correlate.event_matches({"data.missing": {"exists": False}}, e))
        self.assertFalse(correlate.event_matches({"data.missing": {"equals": 1}}, e))

    def test_unknown_operator_key_or_bad_regex_never_matches(self):
        e = ev(1, algorithm="DES")
        self.assertFalse(correlate.event_matches({"data.algorithm": {"contains": "DES"}}, e))
        self.assertFalse(correlate.event_matches({"data.algorithm": {"matches": "("}}, e))
        self.assertFalse(correlate.event_matches({"bogus": 1}, e))
        self.assertFalse(correlate.event_matches({}, e))

    def test_matches_does_not_apply_to_non_strings(self):
        self.assertFalse(correlate.event_matches({"data.x": {"matches": "1"}}, ev(1, x=1)))


class VerdictTests(unittest.TestCase):
    def run_eval(self, events, mode="manual", state="done", duration=120, probes=None):
        return correlate.evaluate({"mode": mode, "state": state}, probes or [probe()], events, duration)

    def test_matching_event_confirms_with_evidence(self):
        out = self.run_eval([ev(1, algorithm="AES/CBC/PKCS5Padding"), ev(2, algorithm="DES/ECB/NoPadding"),
                             ev(5, algorithm="AES/ECB/PKCS5Padding")])
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["rule_id"], out[0]["verdict"], out[0]["confidence"]), (RULE, "CONFIRMED", "HIGH"))
        self.assertEqual(out[0]["evidence"], [2, 5])

    def test_manifest_severity_travels_with_the_confirmation(self):
        p = probe([{"when": ECB, "rule": RULE, "result": "CONFIRMED", "confidence": "HIGH", "severity": "LOW"}])
        out = self.run_eval([ev(1, algorithm="DES/ECB/NoPadding")], probes=[p])
        self.assertEqual((out[0]["confidence"], out[0]["severity"]), ("HIGH", "LOW"))

    def test_highest_confidence_confirmation_wins(self):
        p = probe([{"when": {"kind": "a.b", "data.x": 1}, "rule": RULE, "result": "CONFIRMED", "confidence": "LOW"},
                   {"when": {"kind": "a.b"}, "rule": RULE, "result": "CONFIRMED", "confidence": "HIGH"}])
        out = self.run_eval([{"seq": 1, "kind": "a.b", "data": {"x": 1}}], probes=[p])
        self.assertEqual(out[0]["confidence"], "HIGH")

    def test_manual_session_never_produces_not_reproduced(self):
        out = self.run_eval([], mode="manual", duration=300)
        self.assertEqual(out[0]["verdict"], "INCONCLUSIVE")
        self.assertIn("manual session", out[0]["reason"])


    def test_other_crypto_traffic_blocks_not_reproduced(self):
        out = self.run_eval([ev(1, algorithm="AES/GCM/NoPadding")], mode="guided", duration=300)
        self.assertEqual(out[0]["verdict"], "INCONCLUSIVE")  # none_of_kind fails: events existed but none was weak

    def test_confirmed_beats_anti_instrumentation(self):
        out = self.run_eval([ev(1, "detect.frida"), ev(2, algorithm="RC4")])
        self.assertEqual(out[0]["verdict"], "CONFIRMED")

    def test_frida_detection_makes_silence_inconclusive_even_when_guided(self):
        out = self.run_eval([ev(1, "detect.frida")], mode="guided", duration=300)
        self.assertEqual(out[0]["verdict"], "INCONCLUSIVE")
        self.assertIn("detected instrumentation", out[0]["reason"])
        self.assertEqual(out[0]["evidence"], [1])

    def test_errored_session_is_inconclusive(self):
        out = self.run_eval([], mode="guided", state="error", duration=300)
        self.assertEqual(out[0]["verdict"], "INCONCLUSIVE")

    def test_runtime_error_makes_silence_inconclusive(self):
        out = self.run_eval([ev(3, "runtime.error")], mode="guided", duration=300)
        self.assertEqual((out[0]["verdict"], out[0]["evidence"]), ("INCONCLUSIVE", [3]))

    def test_probe_without_verdict_rules_is_inconclusive_not_confirmed(self):
        out = self.run_eval([ev(1, algorithm="DES")], probes=[probe(verdict=[])])
        self.assertEqual(out[0]["verdict"], "INCONCLUSIVE")

    def test_one_verdict_per_rule_across_probes(self):
        other = probe(verdict=[], pid="android.other.p")
        out = self.run_eval([ev(1, algorithm="DES")], probes=[other, probe()])
        self.assertEqual([v["rule_id"] for v in out], [RULE])
        self.assertEqual(out[0]["verdict"], "CONFIRMED")

    def test_summarize(self):
        self.assertEqual(correlate.summarize([{"verdict": "CONFIRMED"}, {"verdict": "INCONCLUSIVE"},
                                              {"verdict": "CONFIRMED"}]),
                         {"CONFIRMED": 2, "REFUTED": 0, "NOT_REPRODUCED": 0, "INCONCLUSIVE": 1})

class GuidedCoverageTests(unittest.TestCase):
    """Coverage = the rule's checklist step was ticked AND a probe covering the rule emitted an event (ADR-013)."""
    PID = "android.crypto.cipher-trace"
    # A probe that saw the code path run (a safe AES/GCM init) and a duration-only NOT_REPRODUCED rule.
    P = probe([{"when": ECB, "rule": RULE, "result": "CONFIRMED", "confidence": "HIGH"},
               {"when": {"session_min_duration_s": 60}, "rule": RULE, "result": "NOT_REPRODUCED", "confidence": "LOW"}])

    def run_eval(self, events, mode="guided", ticked=(RULE,), duration=300, probes=None):
        session = {"mode": mode, "state": "done", "checklist": {r: 1 for r in ticked}}
        return correlate.evaluate(session, probes or [self.P], events, duration)[0]

    def safe(self, seq=1, pid=PID + "@1.0.0"):
        return dict(ev(seq, algorithm="AES/GCM/NoPadding"), probe_id=pid)

    def test_ticked_and_probe_event_can_be_not_reproduced_but_not_safe(self):
        out = self.run_eval([self.safe()])
        self.assertEqual((out["verdict"], out["confidence"], out["evidence"]), ("NOT_REPRODUCED", "LOW", []))
        self.assertIn("not proof", out["reason"])

    def test_ticked_without_probe_event_is_inconclusive(self):
        out = self.run_eval([])
        self.assertEqual(out["verdict"], "INCONCLUSIVE")
        self.assertIn("no probe covering this rule emitted", out["reason"])

    def test_event_from_a_probe_that_does_not_cover_the_rule_is_not_coverage(self):
        self.assertEqual(self.run_eval([self.safe(pid="android.other.p@1.0.0")])["verdict"], "INCONCLUSIVE")
        no_pid = ev(1, algorithm="AES/GCM/NoPadding")  # a runner or mitm event has no probe_id
        self.assertEqual(self.run_eval([no_pid])["verdict"], "INCONCLUSIVE")

    def test_probe_event_without_tick_is_inconclusive(self):
        out = self.run_eval([self.safe()], ticked=())
        self.assertEqual(out["verdict"], "INCONCLUSIVE")
        self.assertIn("did not tick", out["reason"])

    def test_manual_session_never_produces_not_reproduced_even_with_tick_and_event(self):
        for mode in ("manual", "automated", None):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_eval([self.safe()], mode=mode)["verdict"], "INCONCLUSIVE")

    def test_covered_but_too_short_is_inconclusive(self):
        self.assertEqual(self.run_eval([self.safe()], duration=10)["verdict"], "INCONCLUSIVE")

    def test_coverage_never_beats_a_confirmation(self):
        bad = dict(ev(2, algorithm="DES/ECB/NoPadding"), probe_id=self.PID + "@1.0.0")
        self.assertEqual(self.run_eval([self.safe(), bad])["verdict"], "CONFIRMED")

    def test_frida_detection_and_errors_still_win_over_coverage(self):
        self.assertEqual(self.run_eval([self.safe(), ev(2, "detect.frida")])["verdict"], "INCONCLUSIVE")
        self.assertEqual(self.run_eval([self.safe(), ev(2, "runtime.error")])["verdict"], "INCONCLUSIVE")

    def test_a_none_of_kind_condition_on_the_probes_own_kind_cannot_be_covered(self):
        # A self-built probe whose NOT_REPRODUCED rule says none_of_kind on the probe's own kind. Coverage needs an
        # event of that kind, so the two can never hold together: such a rule stays INCONCLUSIVE in every session.
        # This is why NOT_REPRODUCED rules must be duration-only (ADR-013).
        self.assertEqual(self.run_eval([self.safe()], probes=[probe()])["verdict"], "INCONCLUSIVE")
        self.assertEqual(self.run_eval([], probes=[probe()])["verdict"], "INCONCLUSIVE")


class RefutedTests(unittest.TestCase):
    ABSENT = "MASTG-TEST-0324b"

    def probe(self, *rules):
        return {"id": "android.detect.root-frida", "rules": [self.ABSENT], "verdict": list(rules)}

    def test_an_event_contradicting_an_absence_finding_refutes_it(self):
        p = self.probe({"when": {"kind": "detect.root"}, "rule": self.ABSENT, "result": "REFUTED", "confidence": "MEDIUM"})
        out = correlate.evaluate({"mode": "manual", "state": "done"}, [p], [ev(7, kind="detect.root")], 120)
        self.assertEqual((out[0]["verdict"], out[0]["confidence"], out[0]["evidence"]), ("REFUTED", "MEDIUM", [7]))
        self.assertIsNone(out[0]["severity"])
        self.assertIn("contradicts", out[0]["reason"])

    def test_silence_never_refutes(self):
        p = self.probe({"when": {"kind": "detect.root"}, "rule": self.ABSENT, "result": "REFUTED", "confidence": "HIGH"})
        out = correlate.evaluate({"mode": "guided", "state": "done"}, [p], [], 600)
        self.assertEqual(out[0]["verdict"], "INCONCLUSIVE")

    def test_evidence_both_ways_is_inconclusive(self):
        p = self.probe({"when": {"kind": "detect.root"}, "rule": self.ABSENT, "result": "REFUTED", "confidence": "MEDIUM"},
                       {"when": {"kind": "x.absent"}, "rule": self.ABSENT, "result": "CONFIRMED", "confidence": "HIGH"})
        out = correlate.evaluate({"mode": "manual", "state": "done"}, [p],
                                 [ev(1, kind="detect.root"), ev(2, kind="x.absent")], 120)
        self.assertEqual((out[0]["verdict"], out[0]["evidence"]), ("INCONCLUSIVE", [1, 2]))

    def test_summary_counts_refuted(self):
        self.assertEqual(correlate.summarize([{"verdict": "REFUTED"}])["REFUTED"], 1)


class ShippedProbeTests(unittest.TestCase):
    def test_webview_probe_confirms_cleartext_and_local_file_loads(self):
        from web.app.dynamic import probes
        m = probes.load_catalog(strict=True)["android.webview.load"].manifest
        self.assertNotIn("MASTG-TEST-0235", m.tests.rules)  # a loadUrl call cannot decide it
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        I, C = "INCONCLUSIVE", "CONFIRMED"
        for scheme, host, path, v0233, v0252 in [("http", "api.example.com", "/v1", C, I),
                                                 ("http", "localhost:8080", "/", I, I),
                                                 ("http", "127.0.0.1", "/", I, I),
                                                 ("https", "api.example.com", "/", I, I),
                                                 ("file", "", "/data/user/0/x/files/page.html", I, C),
                                                 ("file", "", "/android_asset/index.html", I, I)]:
            with self.subTest(url=f"{scheme}://{host}{path}"):
                out = correlate.evaluate({"mode": "manual", "state": "done"}, [p],
                                         [{"seq": 8, "kind": "webview.load",
                                           "data": {"scheme": scheme, "host": host, "path": path, "has_query": False}}], 120)
                got = {v["rule_id"]: v["verdict"] for v in out}
                self.assertEqual((got["MASTG-TEST-0233"], got["MASTG-TEST-0252"]), (v0233, v0252))

    def test_intent_probe_claims_no_rule_it_cannot_decide(self):
        from web.app.dynamic import probes
        self.assertEqual(probes.load_catalog(strict=True)["android.ipc.intent-recv"].manifest.tests.rules, [])

    def test_file_probe_confirms_0202_only_for_external_storage_writes(self):
        from web.app.dynamic import probes
        m = probes.load_catalog(strict=True)["android.storage.file-write"].manifest
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        for path, expected in [("/storage/emulated/0/Android/data/x/files/a.txt", "CONFIRMED"),
                               ("/sdcard/Download/export.csv", "CONFIRMED"),
                               ("/data/user/0/x/files/a.txt", "INCONCLUSIVE"),
                               ("/data/data/x/cache/storage/a.txt", "INCONCLUSIVE")]:
            for append in (False, True):  # the append overloads report the same path, so the same verdict
                with self.subTest(path=path, append=append):
                    out = correlate.evaluate({"mode": "manual", "state": "done"}, [p],
                                             [{"seq": 6, "kind": "storage.file.write",
                                               "data": {"path": path, "append": append, "via": "FileOutputStream"}}],
                                             120)
                    self.assertEqual(out[0]["verdict"], expected)

    def test_no_shipped_not_reproduced_rule_requires_the_probes_silence(self):
        # Guided coverage needs an event from the probe; a rule that also needs no event could never apply.
        from web.app.dynamic import probes
        rules = [(pid, v) for pid, d in probes.load_catalog(strict=True).items()
                 for v in d.manifest.verdict if v.result == "NOT_REPRODUCED"]
        self.assertTrue(rules)
        for pid, v in rules:
            with self.subTest(probe=pid, rule=v.rule):
                self.assertNotIn("none_of_kind", v.when)
                self.assertEqual(v.when.get("session_min_duration_s"), 60)

    def test_a_guided_session_with_only_non_matching_events_is_not_reproduced(self):
        from web.app.dynamic import probes
        cat = probes.load_catalog(strict=True)
        for pid, rule, event in [
                ("android.crypto.cipher-trace", "MASTG-TEST-0221", ev(1, algorithm="AES/GCM/NoPadding")),
                ("android.crypto.cipher-trace", "MASTG-TEST-0232", ev(1, algorithm="AES/GCM/NoPadding")),
                ("android.storage.file-write", "MASTG-TEST-0202",
                 ev(1, "storage.file.write", path="/data/user/0/x/files/a.txt", append=False, via="FileOutputStream")),
                ("android.storage.prefs-write", "MASTG-TEST-0287",
                 ev(1, "storage.prefs.write", pref_name="theme", value_info={"len": 4}, type="string")),
                ("android.webview.load", "MASTG-TEST-0233",
                 ev(1, "webview.load", scheme="https", host="api.example.com", path="/", has_query=False)),
                ("android.webview.load", "MASTG-TEST-0252",
                 ev(1, "webview.load", scheme="https", host="api.example.com", path="/", has_query=False))]:
            m = cat[pid].manifest
            p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
            event = dict(event, probe_id=f"{m.id}@{m.version}")   # coverage counts this probe's own events only
            # Guided coverage needs the tester's tick and the probe's event (ADR-013); without the tick it is INCONCLUSIVE.
            for mode, ticks, duration, expected in [("guided", {rule: 1}, 120, "NOT_REPRODUCED"),
                                                    ("guided", {}, 120, "INCONCLUSIVE"),
                                                    ("manual", {rule: 1}, 120, "INCONCLUSIVE"),
                                                    ("guided", {rule: 1}, 30, "INCONCLUSIVE")]:
                with self.subTest(rule=rule, mode=mode, ticked=bool(ticks), duration=duration):
                    out = correlate.evaluate({"mode": mode, "state": "done", "checklist": ticks}, [p], [event], duration)
                    self.assertEqual({v["rule_id"]: v["verdict"] for v in out}[rule], expected)
        # A matching event among them still wins over NOT_REPRODUCED.
        m = cat["android.crypto.cipher-trace"].manifest
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        pid = f"{m.id}@{m.version}"
        out = correlate.evaluate({"mode": "guided", "state": "done",
                                  "checklist": {"MASTG-TEST-0221": 1, "MASTG-TEST-0232": 1}}, [p],
                                 [dict(ev(1, algorithm="AES/GCM/NoPadding"), probe_id=pid),
                                  dict(ev(2, algorithm="AES"), probe_id=pid)], 120)
        self.assertEqual({v["rule_id"]: v["verdict"] for v in out},
                         {"MASTG-TEST-0221": "NOT_REPRODUCED", "MASTG-TEST-0232": "CONFIRMED"})

    def test_crypto_probe_claims_no_hardcoded_key_rule(self):
        # A constant key and a derived one reach the same APIs with the same kind of bytes; nothing decides 0212.
        from web.app.dynamic import probes
        m = probes.load_catalog(strict=True)["android.crypto.cipher-trace"].manifest
        self.assertNotIn("MASTG-TEST-0212", m.tests.rules)
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        out = correlate.evaluate({"mode": "manual", "state": "done"}, [p], [ev(1, algorithm="AES/ECB/PKCS5Padding")], 120)
        self.assertNotIn("MASTG-TEST-0212", {v["rule_id"] for v in out})

    def test_prefs_probe_confirms_0287_only_for_credential_like_keys(self):
        from web.app.dynamic import probes
        m = probes.load_catalog(strict=True)["android.storage.prefs-write"].manifest
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        for key, expected in [("auth_token", "CONFIRMED"), ("user_password", "CONFIRMED"), ("API_KEY", "CONFIRMED"),
                              ("refreshToken", "CONFIRMED"), ("user.auth", "CONFIRMED"),
                              ("theme", "INCONCLUSIVE"), ("author_name", "INCONCLUSIVE"),
                              # EncryptedSharedPreferences hands the plain store an encrypted key name.
                              ("AQhW3n1fR0x8y9Ezk4qV2bT6", "INCONCLUSIVE")]:
            with self.subTest(key=key):
                out = correlate.evaluate({"mode": "manual", "state": "done"}, [p],
                                         [{"seq": 2, "kind": "storage.prefs.write",
                                           "data": {"pref_name": key, "value_info": {"len": 12}, "type": "string"}}], 120)
                got = out[0]
                self.assertEqual(got["verdict"], expected)
                if expected == "CONFIRMED":
                    self.assertEqual((got["confidence"], got["severity"], got["evidence"]), ("HIGH", "MEDIUM", [2]))

    def test_root_probe_confirms_root_detection_only_from_a_root_check(self):
        from web.app.dynamic import probes
        m = probes.load_catalog(strict=True)["android.detect.root-frida"].manifest
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        for kind, present, absent in [("detect.root", "CONFIRMED", "REFUTED"),
                                      ("detect.frida", "INCONCLUSIVE", "INCONCLUSIVE")]:
            with self.subTest(kind=kind):
                out = correlate.evaluate({"mode": "manual", "state": "done"}, [p],
                                         [{"seq": 4, "kind": kind, "data": {"path": "/system/xbin/su"}}], 120)
                got = {v["rule_id"]: v for v in out}
                # One root check: "References to Root Detection" is confirmed, "Root Detection Absent" refuted.
                self.assertEqual((got["MASTG-TEST-0324"]["verdict"], got["MASTG-TEST-0324b"]["verdict"]), (present, absent))
                if present == "CONFIRMED":
                    self.assertEqual((got["MASTG-TEST-0324"]["confidence"], got["MASTG-TEST-0324"]["severity"],
                                      got["MASTG-TEST-0324"]["evidence"]), ("MEDIUM", "INFO", [4]))

    def test_crypto_probe_maps_algorithms_to_0221_and_modes_to_0232_like_the_static_catalog(self):
        from web.app.dynamic import probes
        m = probes.load_catalog(strict=True)["android.crypto.cipher-trace"].manifest
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        C, I = "CONFIRMED", "INCONCLUSIVE"
        for alg, v0221, v0232 in [("AES/ECB/PKCS5Padding", I, C), ("AES", I, C),
                                  ("DES/CBC/PKCS5Padding", C, I), ("DESede/CBC/PKCS5Padding", C, I),
                                  ("RC4", C, I), ("DES/ECB/NoPadding", C, C),
                                  ("AES/GCM/NoPadding", I, I), ("AES/CBC/PKCS5Padding", I, I)]:
            with self.subTest(alg=alg):
                out = correlate.evaluate({"mode": "manual", "state": "done"}, [p], [ev(1, algorithm=alg)], 120)
                got = {v["rule_id"]: v["verdict"] for v in out}
                self.assertEqual((got["MASTG-TEST-0221"], got["MASTG-TEST-0232"]), (v0221, v0232))


if __name__ == "__main__":
    unittest.main()
