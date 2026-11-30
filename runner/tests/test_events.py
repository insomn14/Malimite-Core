"""Envelope v1 validation on the runner side. Same accept/reject cases as web/tests/test_dynamic_models.py."""
import copy
import json
import unittest
from pathlib import Path

from malimite_runner.events import InvalidEvent, validate_event

FIXTURE = Path(__file__).parent / "fixtures" / "sample-events.jsonl"


def _base(**over):
    ev = {"schema_version": 1, "session_id": "s1", "seq": 0, "ts_ms": 0,
          "source": "frida", "kind": "crypto.cipher.init"}
    ev.update(over)
    return ev


class EventValidationTests(unittest.TestCase):
    def test_fixture_lines_are_valid(self):
        for line in FIXTURE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                validate_event(json.loads(line))

    def test_defaults_are_filled(self):
        out = validate_event(_base())
        self.assertEqual(out["stack"], [])
        self.assertEqual(out["data"], {})
        self.assertTrue(out["redacted"])
        self.assertIsNone(out["probe_id"])

    def test_rejects_wrong_schema_version(self):
        for bad in (2, True, "1"):
            with self.assertRaises(InvalidEvent):
                validate_event(_base(schema_version=bad))

    def test_rejects_unknown_kind_and_namespace(self):
        for bad in ("Crypto.Init", "unknown.thing", "crypto", "crypto..init"):
            with self.subTest(kind=bad), self.assertRaises(InvalidEvent):
                validate_event(_base(kind=bad))

    def test_rejects_unknown_fields(self):
        with self.assertRaises(InvalidEvent):
            validate_event(_base(extra=1))

    def test_rejects_raw_secret_when_redacted(self):
        with self.assertRaises(InvalidEvent):
            validate_event(_base(data={"key": "00112233445566778899aabbccddeeff"}))

    def test_allows_raw_secret_only_when_marked_unredacted(self):
        validate_event(_base(data={"key": "x"}, redacted=False))

    def test_rejects_bad_probe_id_and_severity(self):
        with self.assertRaises(InvalidEvent):
            validate_event(_base(probe_id="android.crypto.cipher-trace"))
        with self.assertRaises(InvalidEvent):
            validate_event(_base(severity_hint="CRITICAL"))

    def test_rejects_seq_and_ts_out_of_range(self):
        with self.assertRaises(InvalidEvent):
            validate_event(_base(seq=-1))
        with self.assertRaises(InvalidEvent):
            validate_event(_base(ts_ms=True))

    def test_does_not_mutate_input(self):
        ev = _base()
        original = copy.deepcopy(ev)
        validate_event(ev)
        self.assertEqual(ev, original)


if __name__ == "__main__":
    unittest.main()
