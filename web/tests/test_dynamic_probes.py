"""Probe lint: every manifest in probes/ validates, its rules exist in the Android catalog, its
scripts parse, and its hash is stable. This is the CI check the plan calls for (PLAN.md 10)."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from web.app.dynamic import probes

REPO = Path(__file__).resolve().parents[2]
PROBES = REPO / "probes"
ANDROID_CATALOG = REPO / "core" / "src" / "main" / "java" / "io" / "malimite" / "core" / "AndroidVulnerabilityCatalog.java"
ASSESSMENT = REPO / "web" / "app" / "assessment_catalog.py"


class ProbeLintTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = probes.load_catalog(PROBES, strict=True)
        cls.rule_ids = set(re.findall(r'r\("(MASTG-TEST-[0-9a-z]+)"', ANDROID_CATALOG.read_text(encoding="utf-8")))
        cls.control_ids = set(re.findall(r'\("(ASSESS-[A-Z0-9-]+)", "ANDROID"\)', ASSESSMENT.read_text(encoding="utf-8")))

    def test_android_probes_ship(self):
        self.assertEqual(
            sorted(self.catalog),
            ["android.biometric.auth-test",
             "android.clipboard.write-trace",
             "android.crypto.cipher-trace",
             "android.detect.emulator-debug-bypass",
             "android.detect.root-frida",
             "android.detect.root-frida-bypass",
             "android.ipc.intent-recv",
             "android.keystore.key-trace",
             "android.net.pinning-bypass",
             "android.net.pinning-observe",
             "android.recon.control-fingerprint",
             "android.storage.file-write",
             "android.storage.prefs-write",
             "android.ui.flag-secure-bypass",
             "android.ui.touch-filter-probe",
             "android.webview.debug-enable",
             "android.webview.load"])
        # Passive probes are observe-only; active probes modify runtime calls during testing;
        # bypass probes deliberately disable security controls and require explicit launcher + runner confirmation.
        intrusive = {p.manifest.id: p.manifest.intrusiveness for p in self.catalog.values()
                     if p.manifest.intrusiveness != "passive"}
        self.assertEqual(intrusive, {
            "android.biometric.auth-test": "active",
            "android.detect.emulator-debug-bypass": "bypass",
            "android.detect.root-frida-bypass": "bypass",
            "android.net.pinning-bypass": "bypass",
            "android.ui.flag-secure-bypass": "active",
            "android.ui.touch-filter-probe": "active",
            "android.webview.debug-enable": "active",
        })

    def test_no_probe_wraps_every_loaded_class(self):
        # Java.use over Java.enumerateLoadedClassesSync() blocked the Frida agent past its 25 s transport timeout
        # when attaching to a running app (agent bridge, frida-server 17.28.0); Java.enumerateMethods finds the few
        # classes that matter instead.
        for pid, defn in self.catalog.items():
            with self.subTest(probe=pid):
                self.assertNotIn("enumerateLoadedClassesSync", defn.source)

    def test_mapped_rules_and_controls_exist(self):
        for pid, defn in self.catalog.items():
            with self.subTest(probe=pid):
                for rule in defn.manifest.tests.rules:
                    self.assertIn(rule, self.rule_ids)
                for control in defn.manifest.tests.assessment_controls:
                    self.assertIn(control, self.control_ids)

    def test_scripts_parse(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        with tempfile.TemporaryDirectory() as tmp:
            for pid, defn in self.catalog.items():
                with self.subTest(probe=pid):
                    path = Path(tmp) / f"{pid}.js"
                    path.write_text(defn.source, encoding="utf-8")
                    done = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)

    def test_hash_matches_loaded_source(self):
        import hashlib
        for defn in self.catalog.values():
            self.assertEqual(defn.sha256, hashlib.sha256(defn.source.encode("utf-8")).hexdigest())

    def test_rejects_manifest_outside_its_platform_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            shutil.copy(PROBES / "lib" / "common.js", root / "lib" / "common.js")
            (root / "ios").mkdir()
            shutil.copy(PROBES / "android" / "crypto-cipher-trace.yaml", root / "ios" / "x.yaml")
            shutil.copy(PROBES / "android" / "crypto-cipher-trace.js", root / "ios" / "crypto-cipher-trace.js")
            with self.assertRaises(ValueError):
                probes.load_catalog(root, strict=True)

    def test_param_resolution_rejects_unknown_and_wrong_type(self):
        defn = self.catalog["android.crypto.cipher-trace"]
        self.assertEqual(probes.resolve_params(defn, {})["max_events_per_sec"], 50)
        with self.assertRaises(ValueError):
            probes.resolve_params(defn, {"nope": 1})
        with self.assertRaises(ValueError):
            probes.resolve_params(defn, {"max_events_per_sec": "fast"})
        with self.assertRaises(ValueError):
            probes.resolve_params(defn, {"max_events_per_sec": True})


# A fake Frida/ART for one class: java.io.FileOutputStream with Android libcore's constructor delegation
# (String -> File,boolean; String,boolean -> File,boolean; File -> File,boolean). Calling an overload from its own
# implementation runs the original, as in Frida; every Java-level call goes through the hook, as in ART.
# The real (File, boolean) throws for a null file and for "/boom"; getAbsolutePath throws for "/badpath", which
# stands in for any probe-side failure.
FAKE_FOS_RUNTIME = r"""
var sent = [];
function send(m) { sent.push(m.event); }
var Process = { getCurrentThreadId: function () { return 1; } };
function File(p) { this.p = p; }
File.prototype.getAbsolutePath = function () {
  if (this.p === '/badpath') { throw new Error('probe-side failure'); }
  return this.p;
};
var ovs = {};
function call(sig, self, args) { var o = ovs[sig]; return (o.implementation || o.orig).apply(self, args); }
function ov(sig, orig) { ovs[sig] = { orig: orig, implementation: null, apply: function (s, a) { return orig.apply(s, a); } }; }
function file(n) { return n !== null ? new File(n) : null; }
ov('java.lang.String', function (n) { return call('java.io.File,boolean', this, [file(n), false]); });
ov('java.lang.String,boolean', function (n, a) { return call('java.io.File,boolean', this, [file(n), a]); });
ov('java.io.File', function (f) { return call('java.io.File,boolean', this, [f, false]); });
ov('java.io.File,boolean', function (f, a) {
  if (f === null) { throw new Error('NullPointerException'); }
  if (f.p === '/boom') { throw new Error('FileNotFoundException'); }
  this.opened = f.p;
});
var Java = {
  perform: function (fn) { fn(); },
  use: function (c) {
    if (c !== 'java.io.FileOutputStream') { throw new Error('no class ' + c); }
    return { $init: { overload: function () { return ovs[Array.prototype.slice.call(arguments).join(',')]; } } };
  }
};
"""

# Each case is a list of [overload, args] calls made by app code on one thread. Per call the run reports the
# events' data, the error the app saw (or null) and the path the original constructor opened (or null).
FOS_CASES = {
    "overloads": "[['java.lang.String', ['/sdcard/a.txt']], ['java.lang.String,boolean', ['/sdcard/b.log', true]],"
                 " ['java.io.File', [new File('/data/user/0/x/files/c')]],"
                 " ['java.io.File,boolean', [new File('/sdcard/d.log'), true]]]",
    "original_throws": "[['java.lang.String', ['/boom']], ['java.lang.String', ['/sdcard/after.txt']]]",
    "null_path": "[['java.lang.String', [null]]]",
    "probe_fails": "[['java.io.File', [new File('/badpath')]]]",
}
FOS_RUN = r"""
var out = [];
CASES.forEach(function (c) {
  var before = sent.length, self = {}, error = null;
  try { call(c[0], self, c[1]); } catch (e) { error = e.message; }
  out.push({events: sent.slice(before).map(function (e) { return e.data; }), error: error,
            opened: self.opened || null});
});
console.log(JSON.stringify(out));
"""
FOS = {"via": "FileOutputStream"}


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class FileWriteScriptTests(unittest.TestCase):
    def run_case(self, name):
        import json
        defn = probes.load_catalog(PROBES, strict=True)["android.storage.file-write"]
        script = (FAKE_FOS_RUNTIME + defn.lib + "\n(function () {\nvar Malimite = makeMalimite('t', {});\n"
                  + defn.body + "\n})();\n" + FOS_RUN.replace("CASES", FOS_CASES[name]))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fos.js"
            path.write_text(script, encoding="utf-8")
            done = subprocess.run([shutil.which("node"), str(path)], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_every_overload_emits_exactly_once_with_its_append_mode(self):
        self.assertEqual([c["events"] for c in self.run_case("overloads")],
                         [[{"path": "/sdcard/a.txt", "append": False, **FOS}],
                          [{"path": "/sdcard/b.log", "append": True, **FOS}],
                          [{"path": "/data/user/0/x/files/c", "append": False, **FOS}],
                          [{"path": "/sdcard/d.log", "append": True, **FOS}]])

    def test_a_throwing_constructor_still_emits_once_propagates_and_resets_the_guard(self):
        boom, after = self.run_case("original_throws")
        self.assertEqual(boom, {"events": [{"path": "/boom", "append": False, **FOS}],
                                "error": "FileNotFoundException", "opened": None})
        self.assertEqual(after["events"], [{"path": "/sdcard/after.txt", "append": False, **FOS}])

    def test_a_null_path_is_reported_as_null_and_the_apps_error_propagates(self):
        self.assertEqual(self.run_case("null_path"),
                         [{"events": [{"path": None, "append": False, **FOS}], "error": "NullPointerException",
                           "opened": None}])

    def test_a_probe_side_failure_never_stops_the_original_constructor(self):
        self.assertEqual(self.run_case("probe_fails"), [{"events": [], "error": None, "opened": "/badpath"}])


if __name__ == "__main__":
    unittest.main()
