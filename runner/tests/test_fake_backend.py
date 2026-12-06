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


if __name__ == "__main__":
    unittest.main()
