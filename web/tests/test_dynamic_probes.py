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


if __name__ == "__main__":
    unittest.main()
