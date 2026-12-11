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

    def test_the_lifecycle_and_checklist_cards_name_their_targets(self):
        for tool in ("dynamic_pause_session", "dynamic_resume_session",
                     "dynamic_reattach_session", "dynamic_finalize_session"):
            self.assertIn("s-7", self._preview({"name": tool, "args": {"session_id": "s-7"}}), tool)
        tick = self._preview({"name": "dynamic_tick_checklist",
                              "args": {"session_id": "s-7", "rule_id": "MASTG-TEST-0221", "done": True}})
        self.assertIn("s-7", tick)
        self.assertIn("MASTG-TEST-0221", tick)
        start = self._preview({"name": "dynamic_start_session",
                               "args": {"device_id": "emu", "probes": ["p"], "capture_traffic": True,
                                        "traffic_mode": "tunnel", "system_ca": True, "capture_logcat": True,
                                        "reason": "check"}})
        self.assertIn("tunnel", start)
        self.assertIn("System CA", start)
        self.assertIn("Capture logcat", start)
        ev = self._preview({"name": "dynamic_mark_evidence",
                            "args": {"session_id": "s-7", "flow_id": "f-9",
                                     "rule_id": "MASTG-TEST-0232", "note": "Cleartext token"}})
        self.assertIn("f-9", ev)
        self.assertIn("MASTG-TEST-0232", ev)
        un = self._preview({"name": "dynamic_unmark_evidence",
                            "args": {"rule_id": "MASTG-TEST-0232", "flow_id": "f-9"}})
        self.assertIn("f-9", un)
        ov = self._preview({"name": "dynamic_set_override",
                            "args": {"rule_id": "MASTG-TEST-0232", "verdict": "CLEAR",
                                     "reason": "Revert override after checking flow"}})
        self.assertIn("CLEAR", ov)
        self.assertIn("MASTG-TEST-0232", ov)
        ui = self._preview({"name": "dynamic_ui_act",
                            "args": {"session_id": "s-7", "action": "tap", "x": 120, "y": 340,
                                     "reason": "Open settings screen"}})
        self.assertIn("120, 340", ui)
        self.assertIn("Open settings screen", ui)
        tr = self._preview({"name": "dynamic_trace_symbols",
                            "args": {"label": "Trace custom pinner",
                                     "targets": [{"class_name": "com.app.NetPin", "method_name": "verify"}]}})
        self.assertIn("com.app.NetPin.verify", tr)


class ModeAndFloorTests(unittest.TestCase):
    """Read straight from the file: these are the words the analyst is given about what is enforced."""

    def setUp(self):
        self.src = INDEX.read_text(encoding="utf-8")

    def test_every_mode_is_offered_and_bypass_says_what_it_does_not_change(self):
        """D4d: Bypass exists now. The option text has to say what it removes (the per-action
        approval) and what it does not (the floor, the budget, the lab-device limit)."""
        modes = _const(self.src, "DYN_AGENT_MODES")
        for mode in ("'plan'", "'ask'", "'accept'", "'bypass'"):
            self.assertIn(mode, modes)
        bypass = [line for line in modes.splitlines() if "'bypass'" in line][0]
        for text in ("without asking", "emulators only", "safety floor", "drops back to Plan"):
            self.assertIn(text, bypass)

    def test_turning_bypass_on_goes_through_a_danger_dialog_and_an_acknowledgement(self):
        self.assertIn("danger: true", _function(self.src, "setAgentMode"))
        self.assertIn("acknowledge: mode === 'bypass'", _function(self.src, "setAgentMode"))
        # and it leaves a banner up for as long as it is on
        self.assertIn("Bypass is on", _function(self.src, "dynBypassBanner"))

    def test_every_confirmation_tool_has_a_label(self):
        labels = _const(self.src, "CHAT_CONFIRM_LABEL")
        for tool in ("dynamic_start_session", "dynamic_pause_session", "dynamic_resume_session",
                     "dynamic_reattach_session", "dynamic_ui_act", "dynamic_stop_session",
                     "dynamic_tick_checklist", "dynamic_finalize_session", "dynamic_mark_evidence",
                     "dynamic_unmark_evidence", "dynamic_set_override", "dynamic_propose_probe",
                     "dynamic_trace_symbols"):
            self.assertIn(tool, labels)
            self.assertIn(tool, _const(self.src, "CHAT_CONFIRM_TOOLS"))
        self.assertIn("Security recon", _const(self.src, "DYN_PRESETS"))

    def test_the_safety_floor_lists_all_eight_rules(self):
        floor = _const(self.src, "DYN_AGENT_FLOOR")
        self.assertEqual(floor.count("',\n"), 8)   # the eight items of PLAN.md 7.1
        for text in ("consent", "Stop agent", "bypass probe", "redacted", "hash-pinned", "budget", "audit log"):
            self.assertIn(text, floor)


if __name__ == "__main__":
    unittest.main()
