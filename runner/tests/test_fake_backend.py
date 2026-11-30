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
        self.assertEqual(devices[0]["device_id"], "fake-0")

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


if __name__ == "__main__":
    unittest.main()
