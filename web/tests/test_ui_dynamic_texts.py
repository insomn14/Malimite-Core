"""The Dynamic tab's status texts (index.html dynFailHelp/dynCountsLine/dynNeverRan), run in node: every state says
what is true, and a session that never ran says why in plain words."""
import json
import shutil
import subprocess
import unittest

from web.tests.test_ui_launcher import INDEX, _const, _function


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class DynamicTextTests(unittest.TestCase):
    def _run(self, expr: str):
        src = INDEX.read_text(encoding="utf-8")
        script = "\n".join([
            "const esc = s => String(s);",
            "const DYN_ACTIVE = ['created', 'preparing', 'running', 'paused', 'stopping', 'device_lost'];",
            _const(src, "DYN_SIG_MISMATCH"), _function(src, "dynFailHelp"), _function(src, "dynCountsLine"),
            _function(src, "dynNeverRan"), f"console.log(JSON.stringify({expr}));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_known_errors_get_a_cause_and_what_to_do(self):
        cases = {
            "Malimite Agent could not install the app: pm install failed: Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: x]":
                ("signed with a different key", "Replace an install signed with another key"),
            "io.x was not opened within 90 s to attach to it": ("within 90 s", "Open io.x now"),
            "Malimite Agent is not connected to the server: check that Malimite Agent is running and that "
            "\"Sessions from this server\" is on in the app.":
                ("not connected", "Sessions from this server"),
            "Malimite Agent is not connected to the server: the phone stopped answering, but never closed the "
            "connection, so the link between it and this server went dead while it still looked up. Over USB "
            "this is the adb reverse channel wedging: `adb usb` brings it back.":
                ("not connected", "<code>adb usb</code>"),
            "No answer on the phone to the session prompt within 120s": ("answered", "Allow"),
            "The session was not allowed on the phone: denied": ("not allowed", "Allow"),
            "This device has no frida-server. Install one": ("Frida", "#/dynamic/devices"),
            "something new": ("ended before it recorded anything", "details"),
        }
        for err, (cause, todo) in cases.items():
            h = self._run(f"dynFailHelp({json.dumps(err)}, 'error', 'io.x')")
            self.assertIn(cause, h["cause"], err)
            self.assertIn(todo, h["todo"], err)
        self.assertIn("stopped before", self._run("dynFailHelp('web service restarted', 'aborted', 'io.x')")["cause"])

    def test_session_card_lines_and_never_ran(self):
        out = self._run("""[
          dynCountsLine({state: 'error', recorded_count: 0, event_count: 3, verdict_counts: null}),
          dynCountsLine({state: 'done', recorded_count: 2, event_count: 4, verdict_counts: null}),
          dynCountsLine({state: 'done', recorded_count: 2, verdict_counts: {CONFIRMED: 1, INCONCLUSIVE: 7}}),
          dynCountsLine({state: 'running', event_count: 5}),
          dynNeverRan({state: 'error', recorded_count: 0, verdict_counts: null}),
          dynNeverRan({state: 'error', recorded_count: 0, verdict_counts: {INCONCLUSIVE: 2}}),
          dynNeverRan({state: 'done', recorded_count: 0, verdict_counts: null}),
          dynNeverRan({state: 'aborted', recorded_count: 3, verdict_counts: null})]""")
        self.assertEqual(out, ["Nothing recorded", "Not finalized · 2 events", "1 confirmed · 7 inconclusive",
                               "Live · 5 events", True, False, False, False])


if __name__ == "__main__":
    unittest.main()
