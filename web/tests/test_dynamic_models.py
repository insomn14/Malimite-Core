"""Dynamic Analysis contract (schema v1): EventEnvelope, ProbeManifest, and the JSON Schemas
committed under docs/dynamic-analysis/schemas/. The runner's validator must agree with the
models on every fixture (cross-check at the bottom)."""
import json
import sys
import unittest
from pathlib import Path

from pydantic import ValidationError

from web.app.dynamic.models import EventEnvelope, ProbeManifest, write_json_schemas

REPO = Path(__file__).resolve().parents[2]
RUNNER_FIXTURE = REPO / "runner" / "tests" / "fixtures" / "sample-events.jsonl"
SCHEMA_DIR = REPO / "docs" / "dynamic-analysis" / "schemas"


def _event(**over):
    ev = {"schema_version": 1, "session_id": "s1", "seq": 0, "ts_ms": 0,
          "source": "frida", "kind": "crypto.cipher.init"}
    ev.update(over)
    return ev


def _manifest(**over):
    m = {
        "id": "android.crypto.cipher-trace", "version": "1.2.0", "platform": "android",
        "title": "Trace javax.crypto.Cipher usage", "category": "CRYPTO", "phase": "SECRETS",
        "intrusiveness": "passive",
        "tests": {"rules": ["MASTG-TEST-0221"], "assessment_controls": ["ASSESS-KEYSTORE"]},
        "script": "crypto-cipher-trace.js",
        "params": {"redact_keys": {"type": "bool", "default": True}},
        "emits": ["crypto.cipher.init", "crypto.cipher.dofinal"],
        "verdict": [{"when": {"kind": "crypto.cipher.init"}, "rule": "MASTG-TEST-0221",
                     "result": "CONFIRMED", "confidence": "HIGH"}],
        "requires": {"frida": ">=16"},
    }
    m.update(over)
    return m


class EventEnvelopeTests(unittest.TestCase):
    def test_accepts_minimal_event(self):
        EventEnvelope.model_validate(_event())

    def test_rejects_wrong_schema_version(self):
        for bad in (2, True):
            with self.subTest(v=bad), self.assertRaises(ValidationError):
                EventEnvelope.model_validate(_event(schema_version=bad))

    def test_rejects_unknown_kind(self):
        for bad in ("Crypto.Init", "unknown.thing", "crypto"):
            with self.subTest(kind=bad), self.assertRaises(ValidationError):
                EventEnvelope.model_validate(_event(kind=bad))

    def test_rejects_unpinned_probe_id(self):
        with self.assertRaises(ValidationError):
            EventEnvelope.model_validate(_event(probe_id="android.crypto.cipher-trace"))
        EventEnvelope.model_validate(_event(probe_id="android.crypto.cipher-trace@1.0.0"))

    def test_rejects_raw_secret_unless_unredacted(self):
        with self.assertRaises(ValidationError):
            EventEnvelope.model_validate(_event(data={"password": "hunter2"}))
        EventEnvelope.model_validate(_event(data={"password": "hunter2"}, redacted=False))

    def test_rejects_extra_fields_and_stack_overflow(self):
        with self.assertRaises(ValidationError):
            EventEnvelope.model_validate(_event(unexpected=True))
        with self.assertRaises(ValidationError):
            EventEnvelope.model_validate(_event(stack=["f"] * 65))


class ProbeManifestTests(unittest.TestCase):
    def test_accepts_example_manifest(self):
        ProbeManifest.model_validate(_manifest())

    def test_rejects_platform_prefix_mismatch(self):
        with self.assertRaises(ValidationError):
            ProbeManifest.model_validate(_manifest(platform="ios"))

    def test_rejects_verdict_rule_not_in_tests(self):
        bad = _manifest(verdict=[{"when": {"kind": "crypto.cipher.init"}, "rule": "MASTG-TEST-9999",
                                  "result": "CONFIRMED", "confidence": "HIGH"}])
        with self.assertRaises(ValidationError):
            ProbeManifest.model_validate(bad)

    def test_rejects_script_path_and_bad_version(self):
        with self.assertRaises(ValidationError):
            ProbeManifest.model_validate(_manifest(script="../evil.js"))
        with self.assertRaises(ValidationError):
            ProbeManifest.model_validate(_manifest(version="1.2"))

    def test_rejects_unknown_emit_kind(self):
        with self.assertRaises(ValidationError):
            ProbeManifest.model_validate(_manifest(emits=["crypto.cipher.init", "made.up"]))

    def test_rejects_free_form_verdict_result(self):
        bad = _manifest(verdict=[{"when": {"kind": "crypto.cipher.init"}, "rule": "MASTG-TEST-0221",
                                  "result": "SAFE", "confidence": "HIGH"}])
        with self.assertRaises(ValidationError):
            ProbeManifest.model_validate(bad)


class SchemaFilesTests(unittest.TestCase):
    def test_committed_schemas_match_models(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            write_json_schemas(Path(tmp))
            for name in ("event-v1.schema.json", "probe-manifest-v1.schema.json"):
                with self.subTest(name=name):
                    generated = json.loads((Path(tmp) / name).read_text(encoding="utf-8"))
                    committed = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
                    self.assertEqual(committed, generated,
                                     f"regenerate with: python -m web.app.dynamic.models docs/dynamic-analysis/schemas")


class RunnerAgreementTests(unittest.TestCase):
    """The runner's stdlib validator and the web model must agree on the same inputs."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(REPO / "runner"))
        from malimite_runner import events as runner_events
        cls.runner_events = runner_events

    @classmethod
    def tearDownClass(cls):
        sys.path.remove(str(REPO / "runner"))

    def test_fixture_accepted_by_both(self):
        for line in RUNNER_FIXTURE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                ev = json.loads(line)
                EventEnvelope.model_validate(ev)
                self.runner_events.validate_event(ev)

    def test_same_rejections(self):
        cases = [
            _event(schema_version=2),
            _event(kind="unknown.thing"),
            _event(data={"key": "x"}),
            _event(probe_id="android.crypto.cipher-trace"),
            _event(severity_hint="CRITICAL"),
            _event(seq=-1),
            _event(extra=1),
        ]
        for ev in cases:
            with self.subTest(ev=ev):
                with self.assertRaises(ValidationError):
                    EventEnvelope.model_validate(ev)
                with self.assertRaises(self.runner_events.InvalidEvent):
                    self.runner_events.validate_event(ev)


if __name__ == "__main__":
    unittest.main()
