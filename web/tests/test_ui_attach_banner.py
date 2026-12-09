"""The live console's attach-mode banner (index.html dynAttachBanner/dynLaunchText), run in node with a stub DOM:
while the runner waits for the app it says to open it and wait for 'Probes active'; once the probes are loaded it
says so; it is gone when the session ends."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

INDEX = Path(__file__).resolve().parents[1] / "index.html"


def _function(src: str, name: str) -> str:
    start = src.index(f"function {name}(")
    end = src.index("\n}\n", start) + 3
    return src[start:end]


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class AttachBannerTests(unittest.TestCase):
    def _run(self, state, launches):
        src = INDEX.read_text(encoding="utf-8")
        events = [{"kind": "runner.launch", "data": {"state": s, "package": "com.example"}} for s in launches]
        script = "\n".join([
            _function(src, "esc"), _function(src, "dynLaunchText"), _function(src, "dynAttachBanner"),
            "const box = {hidden: true, innerHTML: '', cls: new Set(),"
            " classList: {toggle(c, on) { on ? box.cls.add(c) : box.cls.delete(c); }}};",
            "globalThis.document = {getElementById: id => id === 'dyn-attach' ? box : null};",
            f"globalThis.dynView = {{state: {json.dumps(state)}, session: {{package: 'com.example'}}, "
            f"events: {json.dumps(events)}}};",
            "dynAttachBanner();",
            "console.log(JSON.stringify({hidden: box.hidden, text: box.innerHTML.replace(/<[^>]+>/g, ''),"
            " cls: [...box.cls].sort(), rows: dynView.events.map(e => dynLaunchText(e.data))}));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_waiting_tells_the_user_to_open_the_app_and_wait(self):
        out = self._run("preparing", ["attaching", "waiting"])
        self.assertFalse(out["hidden"])
        self.assertEqual(out["cls"], ["alert-warn"])
        self.assertIn("Open com.example on the phone now", out["text"])
        self.assertIn("wait for Probes active before using it", out["text"])
        self.assertEqual(out["rows"][1], "Open com.example now, then wait for 'Probes active' before using it")

    def test_attached_says_the_probes_are_active(self):
        out = self._run("running", ["attaching", "waiting", "attached"])
        self.assertFalse(out["hidden"])
        self.assertEqual(out["cls"], ["is-active"])
        self.assertEqual(re.sub(r"\s+", " ", out["text"]), "Probes active: exercise the app now.")

    def test_gone_once_the_session_ends_or_without_attach_mode(self):
        self.assertTrue(self._run("aborted", ["attaching", "waiting"])["hidden"])
        self.assertTrue(self._run("stopping", ["attached"])["hidden"])
        self.assertTrue(self._run("running", [])["hidden"])  # spawn mode: no launch event, no banner

    def test_detached_banner_prompts_reattach_while_paused(self):
        out = self._run("paused", ["attaching", "waiting", "attached", "detached"])
        self.assertFalse(out["hidden"])
        self.assertEqual(out["cls"], ["alert-warn"])
        self.assertIn("com.example closed or detached", out["text"])
        self.assertIn("Reattach probes", out["text"])


if __name__ == "__main__":
    unittest.main()
