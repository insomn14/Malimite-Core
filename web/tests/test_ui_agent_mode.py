"""The D4a UI in index.html, run in node: the confirmation card an analyst actually reads before a
dynamic tool touches the device, and the mode/floor texts of the Dynamic tab's AI Assistant card."""
import json
import shutil
import subprocess
import unittest

from web.tests.test_ui_launcher import INDEX, _const, _function


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class ConfirmCardTests(unittest.TestCase):
    def _preview(self, tu: dict) -> str:
        src = INDEX.read_text(encoding="utf-8")
        script = "\n".join([
            "const esc = s => String(s === undefined || s === null ? '' : s)"
            ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');",
            _const(src, "CHAT_CONSENT_LINES"),
            _function(src, "chatConfirmPreviewHtml"),
            f"console.log(JSON.stringify(chatConfirmPreviewHtml({json.dumps(tu)})));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_the_start_card_shows_device_probes_and_the_consent_it_records(self):
        html = self._preview({"name": "dynamic_start_session",
                              "args": {"device_id": "r1:emu-5554", "probes": ["android.crypto.cipher-trace"],
                                       "mode": "guided", "capture_traffic": True,
                                       "reason": "verify the DES usage at runtime"}})
        for text in ("r1:emu-5554", "android.crypto.cipher-trace", "guided",
                     "verify the DES usage at runtime", "Approving records your consent",
                     "You are authorized to test this app on this device."):
            self.assertIn(text, html)

    def test_the_draft_card_shows_the_script_and_says_it_cannot_run_yet(self):
        html = self._preview({"name": "dynamic_propose_probe",
                              "args": {"manifest_yaml": "id: android.storage.sqlite-open\n",
                                       "script": "send({kind: 'x'});", "rationale": "nothing covers sqlite"}})
        self.assertIn("cannot run until you approve it", html)
        self.assertIn("android.storage.sqlite-open", html)
        self.assertIn("send({kind: &#39;x&#39;});".replace("&#39;", "'"), html)
        self.assertIn("nothing covers sqlite", html)

    def test_a_scripts_html_is_escaped_not_rendered(self):
        html = self._preview({"name": "dynamic_propose_probe",
                              "args": {"manifest_yaml": "x", "script": "<img src=x onerror=alert(1)>"}})
        self.assertNotIn("<img", html)
        self.assertIn("&lt;img", html)

    def test_the_stop_card_names_the_session(self):
        self.assertIn("s-42", self._preview({"name": "dynamic_stop_session", "args": {"session_id": "s-42"}}))


class ModeAndFloorTests(unittest.TestCase):
    """Read straight from the file: these are the words the analyst is given about what is enforced."""

    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_bypass_is_not_offered_anywhere_in_the_ui(self):
        modes = _const(self.src, "DYN_AGENT_MODES")
        self.assertIn("'plan'", modes)
        self.assertIn("'ask'", modes)
        self.assertIn("'accept'", modes)
        self.assertNotIn("'bypass'", modes)

    def test_every_confirmation_tool_has_a_label(self):
        labels = _const(self.src, "CHAT_CONFIRM_LABEL")
        for tool in ("dynamic_start_session", "dynamic_stop_session", "dynamic_propose_probe"):
            self.assertIn(tool, labels)
            self.assertIn(tool, _const(self.src, "CHAT_CONFIRM_TOOLS"))

    def test_the_safety_floor_lists_all_eight_rules(self):
        floor = _const(self.src, "DYN_AGENT_FLOOR")
        self.assertEqual(floor.count("',\n"), 8)   # the eight items of PLAN.md 7.1
        for text in ("consent", "Stop agent", "bypass probe", "redacted", "hash-pinned", "budget", "audit log"):
            self.assertIn(text, floor)


if __name__ == "__main__":
    unittest.main()
