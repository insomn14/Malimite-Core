"""The one Frida script a session loads: helper once, then each probe body wrapped with its own
`Malimite`. Checked for shape here and for JavaScript syntax with node when it is installed."""
import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from malimite_runner.backends.android import combined_script
from malimite_runner.backends.base import ProbeSpec

LIB = "function makeMalimite(probeId, opts) { return { emit: function () {}, redact: function () {} }; }"


def _spec(name, body, params=None):
    src = LIB + "\n" + body
    return ProbeSpec(id=name, version="1.0.0", sha256=hashlib.sha256(src.encode()).hexdigest(),
                     lib=LIB, body=body, params=params or {})


class CombinedScriptTests(unittest.TestCase):
    def test_each_probe_gets_its_own_wrapper_with_its_id_and_limit(self):
        script = combined_script([_spec("android.a.one", "Java.perform(function(){});", {"max_events_per_sec": 7}),
                                  _spec("android.b.two", "Java.perform(function(){});")])
        self.assertEqual(script.count("makeMalimite(\"android.a.one@1.0.0\""), 1)
        self.assertIn('"maxPerSec": 7', script)
        self.assertIn('"maxPerSec": 50', script)
        self.assertEqual(script.count("Java.perform"), 2)

    def test_mismatched_helpers_are_refused(self):
        other = _spec("android.b.two", "x();")
        other = ProbeSpec(id=other.id, version=other.version, sha256=other.sha256, lib="other lib", body=other.body)
        with self.assertRaises(RuntimeError):
            combined_script([_spec("android.a.one", "y();"), other])

    def test_script_is_valid_javascript(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        repo_lib = Path(__file__).resolve().parents[2] / "probes" / "lib" / "common.js"
        real_lib = repo_lib.read_text(encoding="utf-8")
        body = "Java.perform(function () { var x = 1; });"
        spec = ProbeSpec(id="android.x.y", version="1.0.0", sha256="", lib=real_lib, body=body)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "combined.js"
            path.write_text(combined_script([spec]), encoding="utf-8")
            done = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
