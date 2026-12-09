"""FakeBackend replays recorded events and enforces the same rules as a live runner."""
import json
import tempfile
import unittest
from pathlib import Path

from malimite_runner.backends.fake import FakeBackend
from malimite_runner.events import InvalidEvent

FIXTURE = Path(__file__).parent / "fixtures" / "sample-events.jsonl"


class FakeBackendTests(unittest.TestCase):
    def test_replays_fixture_with_session_id_rewritten(self):
        events = list(FakeBackend(FIXTURE).events("live-42"))
        self.assertEqual([e["seq"] for e in events], [1, 2, 3, 4])
        self.assertTrue(all(e["session_id"] == "live-42" for e in events))
        self.assertEqual(events[1]["kind"], "crypto.cipher.init")

    def test_lists_one_fake_device(self):
        devices = FakeBackend(FIXTURE).list_devices()
        self.assertEqual(devices[0]["serial"], "fake-0")

    def test_frida_matrix_adds_one_device_per_client_status(self):
        from unittest.mock import patch
        with patch.dict("os.environ", {"MALIMITE_FAKE_FRIDA_MATRIX": "1"}):
            devices = FakeBackend(FIXTURE).list_devices()
        self.assertEqual([d["frida_client_status"] for d in devices],
                         ["available", "installable", "missing", "no_server"])
        self.assertEqual(len({d["serial"] for d in devices}), 4)

    def test_fake_device_reports_the_same_preflight_fields_as_android(self):
        from unittest.mock import patch
        from malimite_runner.backends.android import AndroidBackend
        with patch.object(AndroidBackend, "_dev", lambda *a, **k: (1, "")):
            real = AndroidBackend()._probe_device("x")
        fake = FakeBackend(FIXTURE).list_devices()[0]
        self.assertLessEqual(set(real), set(fake))
        self.assertEqual((fake["frida_server"], fake["frida_match"], fake["root"]), ("16.5.1", True, "adb"))

    def test_rejects_non_increasing_seq(self):
        lines = [
            {"schema_version": 1, "session_id": "f", "seq": 5, "ts_ms": 1, "source": "runner", "kind": "runner.progress"},
            {"schema_version": 1, "session_id": "f", "seq": 5, "ts_ms": 2, "source": "runner", "kind": "runner.progress"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.jsonl"
            path.write_text("\n".join(json.dumps(x) for x in lines), encoding="utf-8")
            with self.assertRaises(InvalidEvent):
                list(FakeBackend(path).events("s"))

    def test_fail_install_until_reinstall(self):
        from unittest.mock import patch
        with patch.dict("os.environ", {"MALIMITE_FAKE_FAIL": "install"}), tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "a.apk"
            apk.write_bytes(b"x")
            b = FakeBackend(FIXTURE)
            with self.assertRaisesRegex(RuntimeError, "INSTALL_FAILED_UPDATE_INCOMPATIBLE"):
                b.prepare("fake-0", str(apk), "com.example")
            b.prepare("fake-0", str(apk), "com.example", start={"reinstall": True})

    def test_ui_hierarchy_parser_redacts_passwords_and_android_enforces_scope(self):
        from unittest.mock import patch
        from malimite_runner.backends.android import AndroidBackend, parse_foreground_app, parse_ui_hierarchy
        xml = (
            '<hierarchy rotation="0">'
            '<node text="Welcome" resource-id="com.example:id/title" class="android.widget.TextView" '
            'clickable="false" scrollable="false" password="false" bounds="[0,0][100,50]"/>'
            '<node text="s3cr3tPass!" resource-id="com.example:id/pw" class="android.widget.EditText" '
            'clickable="true" scrollable="false" password="true" bounds="[10,100][210,160]"/>'
            '</hierarchy>'
        )
        parsed = parse_ui_hierarchy(xml)
        self.assertEqual(parsed["element_count"], 2)
        self.assertEqual(parsed["elements"][1]["text"], "[redacted]")
        self.assertEqual(parsed["elements"][1]["center"], [110, 130])
        self.assertEqual(parse_foreground_app("mCurrentFocus=Window{abc u0 com.example/.LoginActivity}"),
                         ("com.example", ".LoginActivity"))
        ab = AndroidBackend()
        with patch.object(ab, "_foreground_app", return_value=("com.android.settings", ".Settings")):
            with self.assertRaisesRegex(RuntimeError, "out_of_scope"):
                ab.ui_act("s", "tap", {"x": 10, "y": 20}, package="com.example")
        calls = []
        with patch.object(ab, "_foreground_app", return_value=("com.example", ".Login")), \
             patch.object(ab, "_dev", side_effect=lambda *a, **k: (calls.append(a) or (0, ""))):
            ab.ui_act("s", "text", {"text": "hello world"}, package="com.example")
        self.assertIn("hello%sworld", " ".join(calls[0]))

    def test_fake_backend_ui_dump_and_act_scope_lock(self):
        b = FakeBackend(FIXTURE)
        b.ui_foreground = "com.other.app"
        with self.assertRaisesRegex(RuntimeError, "out_of_scope"):
            b.ui_act("fake-0", "tap", {"x": 10, "y": 20}, package="com.example")
        b.ui_act("fake-0", "launch", {}, package="com.example")
        d = b.ui_dump("fake-0", package="com.example")
        self.assertTrue(d["in_scope"])
        b.ui_act("fake-0", "tap", {"x": 300, "y": 850}, package="com.example")
        self.assertEqual(b.ui_actions[-1][1], "tap")


if __name__ == "__main__":
    unittest.main()
