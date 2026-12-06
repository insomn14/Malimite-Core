"""Per-occurrence attribution: stack frames against static locations, including JADX's renamed short names."""
import unittest

from web.app.dynamic import occurrences


class OccurrenceTests(unittest.TestCase):
    def test_frames_and_jadx_aliases_normalize_to_the_runtime_names(self):
        self.assertEqual(occurrences.parse_frame("com.a.C2476m0.m6028a(?:9)"), ("com.a.m0", "a"))
        self.assertEqual(occurrences.parse_frame("p001a.AbstractC3573g$C0001b.mo1997a(?:1)"), ("a.g$b", "a"))
        self.assertIsNone(occurrences.parse_frame("<native>"))

    def test_a_lambda_frame_matches_the_method_the_static_scan_reports_it_under(self):
        cls = "io.malimite.sample.wallet.MainActivity"
        for frame in (f"{cls}.lambda$webview$4$io-malimite-sample-wallet-MainActivity(MainActivity.java:150)",
                      f"{cls}.lambda$webview$4(MainActivity.java:150)", f"{cls}.webview$lambda$0(?:1)"):
            self.assertEqual(occurrences.parse_frame(frame), (cls, "webview"), frame)
        rows = [{"id": 1, "affected_type": "FUNCTION", "affected_name": "webview", "evidence_location": f"{cls}.webview"},
                {"id": 2, "affected_type": "FUNCTION", "affected_name": "m6lambda$new$0$iomalimite",
                 "evidence_location": f"{cls}.m6lambda$new$0$iomalimite"}]
        hits = [{"seq": 3, "stack": [f"{cls}.lambda$webview$4$io-malimite-sample-wallet-MainActivity(?:1)",
                                     f"{cls}.lambda$new$0$io-malimite-sample-wallet-MainActivity(?:2)"]}]
        per_row, counts = occurrences.attribute(rows, hits)
        self.assertTrue(per_row[1]["triggered"] and per_row[2]["triggered"])
        self.assertEqual(counts["triggered"], 2)

    def test_only_the_location_on_the_stack_is_triggered_and_unlocatable_kinds_are_not_guessed(self):
        rows = [{"id": 1, "affected_type": "FUNCTION", "affected_name": "mo1997a",
                 "evidence_location": "com.x.p001a.BankLogin.mo1997a"},
                {"id": 2, "affected_type": "FUNCTION", "affected_name": "onCreate", "evidence_location": "com.x.Main.onCreate"},
                {"id": 3, "affected_type": "FUNCTION", "affected_name": "onCreate", "evidence_location": "com.x.Main.onCreate"},
                {"id": 4, "affected_type": "STRING", "affected_name": "C0000a", "evidence_location": "jadx:12 (__JADX)"},
                {"id": 5, "affected_type": "FUNCTION", "affected_name": "<class>", "evidence_location": "com.x.Keys.<class>"}]
        hits = [{"seq": 7, "stack": ["javax.crypto.Cipher.init(Cipher.java:-2)", "com.x.a.BankLogin.a(?:4)"]},
                {"seq": 9, "stack": ["com.x.Keys.<clinit>(?:3)"]}]
        per, counts = occurrences.attribute(rows, hits)
        self.assertEqual(per[1], {"attributable": True, "triggered": True, "events": [7], "frame": "com.x.a.BankLogin.a(?:4)"})
        self.assertFalse(per[2]["triggered"])
        self.assertIs(per[2], per[3])  # one location, one answer
        self.assertEqual(per[4], {"attributable": False})
        self.assertTrue(per[5]["triggered"])  # a class-level location matches any frame in that class
        self.assertEqual(counts, {"total": 4, "attributable": 3, "triggered": 2})


if __name__ == "__main__":
    unittest.main()
