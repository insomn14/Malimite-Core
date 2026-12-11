"""The runner reads the status line answering its own request: matched by a nonce, with a fallback for old agents."""
import json
import unittest
from unittest.mock import patch

from malimite_runner.backends import android


def _line(status):
    return "12-04 12:00:00.000 1 1 I MalimiteAgent: MALIMITE_AGENT " + json.dumps(status)


class NonceTests(unittest.TestCase):
    def test_waits_for_the_line_with_its_nonce(self):
        calls, logs = [], []

        def adb(*args):
            calls.append(args)
            if args[0] == "shell":
                nonce = args[args.index("nonce") + 1]
                # The first read still only has the stale line; the agent's answer comes on the second.
                logs.extend([_line({"frida": {"running": False}}),
                             _line({"frida": {"running": False}}) + "\n" + _line({"frida": {"running": True},
                                                                                  "nonce": nonce})])
                return 0, ""
            return 0, logs.pop(0)

        with patch.object(android, "AGENT_STATUS_WAIT", 5.0), patch.object(android.time, "sleep"):
            status = android.fresh_agent_status(adb)
        self.assertEqual(status, {"frida": {"running": True}})  # the nonce is not passed on
        self.assertEqual(sum(1 for c in calls if c[0] == "logcat"), 2)

    def test_an_old_agent_without_nonce_gives_its_last_line(self):
        def adb(*args):
            return 0, "" if args[0] == "shell" else _line({"frida": None})

        with patch.object(android, "AGENT_STATUS_WAIT", 0):
            self.assertEqual(android.fresh_agent_status(adb), {"frida": None})

    def test_a_forged_line_with_another_nonce_is_not_taken(self):
        self.assertIsNone(android.agent_status_from_log(_line({"nonce": "other"}), "mine"))
        self.assertEqual(android.agent_status_from_log(_line({"nonce": "mine", "x": 1}) + "\nnoise", "mine"),
                         {"nonce": "mine", "x": 1})
