"""Java bridge selection: Frida 16 provides `Java` itself; Frida 17 needs the bundle prepended to the
script, and the runner refuses to start a session without it."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from malimite_runner.backends.android import combined_script
from malimite_runner.frida_worker import bridge_source
from malimite_runner.backends.base import ProbeSpec

LIB = "function makeMalimite(probeId, opts) { return { emit: function () {}, redact: function () {} }; }"


def _spec(name="android.a.one"):
    body = "Java.perform(function () {});"
    src = LIB + "\n" + body
    return ProbeSpec(id=name, version="1.0.0", sha256=hashlib.sha256(src.encode()).hexdigest(), lib=LIB, body=body)


class BridgeSelectionTests(unittest.TestCase):
    def test_frida_16_needs_no_bundle(self):
        self.assertEqual(bridge_source("16.5.1", None), "")

    def test_frida_17_without_a_bundle_is_refused_with_instructions(self):
        with self.assertRaises(RuntimeError) as ctx:
            bridge_source("17.5.2", None)
        self.assertIn("MALIMITE_JAVA_BRIDGE", str(ctx.exception))
        with self.assertRaises(RuntimeError):
            bridge_source("17.5.2", Path("/nonexistent/java-bridge.js"))

    def test_frida_17_reads_the_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "java-bridge.js"
            path.write_text("globalThis.Java = {};", encoding="utf-8")
            self.assertEqual(bridge_source("17.5.2", path), "globalThis.Java = {};")

    def test_bridge_comes_first_then_helper_then_probes(self):
        script = combined_script([_spec()], bridge="BRIDGE_MARK;")
        self.assertLess(script.index("BRIDGE_MARK;"), script.index("function makeMalimite"))
        self.assertLess(script.index("function makeMalimite"), script.index("makeMalimite(\"android.a.one@1.0.0\""))

    def test_no_bridge_leaves_the_script_unchanged(self):
        self.assertFalse(combined_script([_spec()], bridge="").startswith("BRIDGE"))


if __name__ == "__main__":
    unittest.main()
