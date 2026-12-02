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

    def test_guided_session_with_coverage_can_say_not_reproduced_but_not_safe(self):
        out = self.run_eval([], mode="guided", duration=300)
        self.assertEqual(out[0]["verdict"], "NOT_REPRODUCED")
        self.assertIn("not proof", out[0]["reason"])

    def test_guided_session_too_short_is_inconclusive(self):
        self.assertEqual(self.run_eval([], mode="guided", duration=10)[0]["verdict"], "INCONCLUSIVE")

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
                         {"CONFIRMED": 2, "NOT_REPRODUCED": 0, "INCONCLUSIVE": 1})


class ShippedProbeTests(unittest.TestCase):
    def test_root_probe_confirms_root_detection_only_from_a_root_check(self):
        from web.app.dynamic import probes
        m = probes.load_catalog(strict=True)["android.detect.root-frida"].manifest
        p = {"id": m.id, "rules": m.tests.rules, "verdict": [v.model_dump() for v in m.verdict]}
        for kind, expected in [("detect.root", "CONFIRMED"), ("detect.frida", "INCONCLUSIVE")]:
            with self.subTest(kind=kind):
                out = correlate.evaluate({"mode": "manual", "state": "done"}, [p],
                                         [{"seq": 4, "kind": kind, "data": {"path": "/system/xbin/su"}}], 120)
                got = {v["rule_id"]: v for v in out}["MASTG-TEST-0324"]
                self.assertEqual(got["verdict"], expected)
                if expected == "CONFIRMED":
                    self.assertEqual((got["confidence"], got["severity"], got["evidence"]), ("MEDIUM", "LOW", [4]))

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
