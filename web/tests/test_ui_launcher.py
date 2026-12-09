"""The session launcher's ABI check and presets (index.html dynAbiMismatch/dynPresetProbes), run in node."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

INDEX = Path(__file__).resolve().parents[1] / "index.html"


def _function(src: str, name: str) -> str:
    start = src.index(f"function {name}(")
    end = src.index("\n}\n", start) + 3
    return src[start:end]


def _const(src: str, name: str) -> str:
    start = src.index(f"const {name} =")
    end = src.index(";\n", start) + 2
    return src[start:end]


PROBES = [
    {"id": "cipher", "category": "CRYPTO", "intrusiveness": "passive", "rules": ["R1"]},
    {"id": "prefs", "category": "STORAGE", "intrusiveness": "passive", "rules": []},
    {"id": "pin-observe", "category": "NETWORK", "intrusiveness": "passive", "rules": ["R2"]},
    {"id": "webview", "category": "WEBVIEW", "intrusiveness": "passive", "rules": []},
    {"id": "pin-bypass", "category": "NETWORK", "intrusiveness": "bypass", "rules": ["R2"]},
    {"id": "root", "category": "ROOT_DETECTION", "intrusiveness": "passive", "rules": []},
]


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class LauncherTests(unittest.TestCase):
    def _run(self, expr: str):
        src = INDEX.read_text(encoding="utf-8")
        script = "\n".join([
            _const(src, "DYN_ABI_RUNS"), _function(src, "dynAbiMismatch"),
            _const(src, "DYN_PRESET_CATS"), _function(src, "dynPresetProbes"),
            "const dynLaunch = {openRules: new Set(['R1', 'R2'])};",
            f"const probes = {json.dumps(PROBES)};",
            f"console.log(JSON.stringify({expr}));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_abi_mismatch_only_when_no_native_abi_runs_on_the_device(self):
        out = self._run("[dynAbiMismatch(['arm64-v8a'], 'x86_64'), dynAbiMismatch(['armeabi-v7a'], 'arm64-v8a'),"
                        " dynAbiMismatch(['arm64-v8a', 'x86_64'], 'x86_64'), dynAbiMismatch([], 'x86_64'),"
                        " dynAbiMismatch(['arm64-v8a'], 'unknown'), dynAbiMismatch(['x86'], 'arm64-v8a')]")
        self.assertEqual(out, [True, False, False, False, False, True])

    def test_presets_follow_catalog_categories_and_never_include_the_bypass(self):
        out = self._run("Object.fromEntries(['findings', 'passive', 'storage', 'network', 'all', 'custom']"
                        ".map(k => [k, dynPresetProbes(k, probes)]))")
        self.assertEqual(out["storage"], ["cipher", "prefs"])
        self.assertEqual(out["network"], ["pin-observe", "webview"])
        self.assertEqual(out["findings"], ["cipher", "pin-observe"])
        self.assertIsNone(out["custom"])
        for k in ("findings", "passive", "storage", "network", "all"):
            self.assertNotIn("pin-bypass", out[k])

    def test_presets_keep_other_scans_ai_probes_separate(self):
        extra = json.dumps(PROBES + [
            {"id": "ai-this-scan", "category": "CRYPTO", "intrusiveness": "passive", "rules": ["R1"], "origin": "ai", "scan_id": "s-here", "package": "com.here"},
            {"id": "ai-other-scan", "category": "CRYPTO", "intrusiveness": "passive", "rules": ["R1"], "origin": "ai", "scan_id": "s-other", "package": "com.other"},
            {"id": "ai-unscoped", "category": "CRYPTO", "intrusiveness": "passive", "rules": ["R1"], "origin": "ai"},
        ])
        out = self._run(f"{{f: dynPresetProbes('findings', {extra}, 's-here', 'com.here'), a: dynPresetProbes('all', {extra}, 's-here', 'com.here')}}")
        self.assertIn("ai-this-scan", out["f"])
        self.assertIn("ai-this-scan", out["a"])
        self.assertNotIn("ai-other-scan", out["f"])
        self.assertNotIn("ai-other-scan", out["a"])
        self.assertNotIn("ai-unscoped", out["f"])
        self.assertNotIn("ai-unscoped", out["a"])


if __name__ == "__main__":
    unittest.main()
