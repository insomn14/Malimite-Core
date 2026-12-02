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

    def test_seven_passive_android_probes_ship(self):
        self.assertEqual(
            sorted(self.catalog),
            ["android.crypto.cipher-trace", "android.detect.root-frida", "android.ipc.intent-recv", "android.net.pinning-observe",
             "android.storage.file-write", "android.storage.prefs-write", "android.webview.load"])
        self.assertTrue(all(p.manifest.intrusiveness == "passive" for p in self.catalog.values()))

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
FAKE_FOS_RUNTIME = r"""
var sent = [];
function send(m) { sent.push(m.event); }
var Process = { getCurrentThreadId: function () { return 1; } };
function File(p) { this.p = p; }
File.prototype.getAbsolutePath = function () { return this.p; };
var ovs = {};
function call(sig, self, args) { var o = ovs[sig]; return (o.implementation || o.orig).apply(self, args); }
function ov(sig, orig) { ovs[sig] = { orig: orig, implementation: null, apply: function (s, a) { return orig.apply(s, a); } }; }
ov('java.lang.String', function (n) { return call('java.io.File,boolean', this, [new File(n), false]); });
ov('java.lang.String,boolean', function (n, a) { return call('java.io.File,boolean', this, [new File(n), a]); });
ov('java.io.File', function (f) { return call('java.io.File,boolean', this, [f, false]); });
ov('java.io.File,boolean', function (f, a) { this.opened = f.p; });
var Java = {
  perform: function (fn) { fn(); },
  use: function (c) {
    if (c !== 'java.io.FileOutputStream') { throw new Error('no class ' + c); }
    return { $init: { overload: function () { return ovs[Array.prototype.slice.call(arguments).join(',')]; } } };
  }
};
"""

FOS_CALLS = r"""
var out = [];
[['java.lang.String', ['/sdcard/a.txt']], ['java.lang.String,boolean', ['/sdcard/b.log', true]],
 ['java.io.File', [new File('/data/user/0/x/files/c')]], ['java.io.File,boolean', [new File('/sdcard/d.log', 0), true]]
].forEach(function (c) {
  var before = sent.length;
  call(c[0], {}, c[1]);
  out.push(sent.slice(before).map(function (e) { return e.data; }));
});
console.log(JSON.stringify(out));
"""


class FileWriteScriptTests(unittest.TestCase):
    def test_every_overload_emits_exactly_once_with_its_append_mode(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        import json
        defn = probes.load_catalog(PROBES, strict=True)["android.storage.file-write"]
        script = (FAKE_FOS_RUNTIME + defn.lib + "\n(function () {\nvar Malimite = makeMalimite('t', {});\n"
                  + defn.body + "\n})();\n" + FOS_CALLS)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fos.js"
            path.write_text(script, encoding="utf-8")
            done = subprocess.run([node, str(path)], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        fos = {"via": "FileOutputStream"}
        self.assertEqual(json.loads(done.stdout), [[{"path": "/sdcard/a.txt", "append": False, **fos}],
                                                   [{"path": "/sdcard/b.log", "append": True, **fos}],
                                                   [{"path": "/data/user/0/x/files/c", "append": False, **fos}],
                                                   [{"path": "/sdcard/d.log", "append": True, **fos}]])


if __name__ == "__main__":
    unittest.main()
