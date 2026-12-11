"""#15 frida-server port protection (token + iptables owner guard) and #17 attach instead of spawn on Android 15+."""
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from malimite_runner import frida_worker
from malimite_runner.backends import agent, android
from malimite_runner.backends.android import AndroidBackend

HELP = "  --token=TOKEN   Require authentication\n  -P, --disable-preload\n  -C, --ignore-crashes\n"


class _Device(AndroidBackend):
    """adbd runs as root; the managed frida-server is started and found by pidof."""

    def __init__(self, help_text=HELP, sdk="33", **kw):
        super().__init__(**kw)
        self.help, self.calls, self.inputs, self.pids = help_text, [], [], ""
        self._props["emu-1"] = {"ro.build.version.sdk": sdk}

    def _dev(self, serial, *args, timeout=60.0, input=None):
        cmd = " ".join(str(a) for a in args)
        self.calls.append(cmd)
        self.inputs.append(input)
        if cmd == "shell id":
            return 0, "uid=0(root)"
        if cmd.endswith("--help 2>&1"):
            return 0, self.help
        if "-l 127.0.0.1" in cmd:
            self.pids = "333"
        if cmd.startswith("shell pidof"):
            return 0, self.pids
        if cmd.startswith("shell pm list packages -U io.malimite.agent"):
            return 0, "package:io.malimite.agent uid:10192\n"
        return 0, ""


def _managed(**kw):
    tmp = tempfile.TemporaryDirectory()
    binary = Path(tmp.name) / "frida-server"
    binary.write_bytes(b"frida")
    dev = _Device(frida_server=str(binary), **kw)
    dev._tmp = tmp
    return dev


@patch("malimite_runner.backends.android.time.sleep", lambda _s: None)
class TokenTests(unittest.TestCase):
    def test_token_goes_in_on_stdin_never_on_a_command_line(self):
        dev = _managed()
        dev._ensure_frida_server("emu-1")
        pids, token, attach = dev._started["emu-1"]
        self.assertEqual((pids, attach), ("333", False))
        self.assertTrue(token and len(token) >= 24)
        self.assertFalse(any(token in c for c in dev.calls))
        start = next(i for i, c in enumerate(dev.calls) if "-l 127.0.0.1" in c)
        self.assertIn('--token="$t"', dev.calls[start])
        self.assertEqual(dev.inputs[start], token + "\n")

    def test_a_fork_without_token_option_starts_without_one(self):
        dev = _managed(help_text="  -l, --listen=ADDRESS\n")
        dev._ensure_frida_server("emu-1")
        self.assertIsNone(dev._started["emu-1"][1])
        self.assertFalse(any("--token" in c for c in dev.calls if "-l 127.0.0.1" in c))

    def test_attach_mode_starts_frida_server_without_preload_and_crash_reporter(self):
        dev = _managed(sdk="36")
        dev._ensure_frida_server("emu-1")
        start = next(c for c in dev.calls if "-l 127.0.0.1" in c)
        self.assertIn(" -C -P", start)
        self.assertTrue(dev._started["emu-1"][2])


class GuardTests(unittest.TestCase):
    def test_script_lets_root_shell_and_agent_through_and_resets_the_rest(self):
        s = android.frida_guard_script(27062, [0, 2000, 10192])
        self.assertTrue(s.startswith(android.frida_guard_cleanup_script()))
        for uid in (0, 2000, 10192):
            self.assertIn(f"iptables -w -A MALIMITE_FRIDA_ADB -o lo -p tcp --dport 27062 -m owner --uid-owner {uid} "
                          "-j RETURN", s)
        self.assertIn("-o lo -p tcp --dport 27062 -j REJECT --reject-with tcp-reset", s)
        self.assertIn("iptables -w -I OUTPUT -j MALIMITE_FRIDA_ADB", s)
        self.assertIn("ip6tables -w -I OUTPUT -j MALIMITE_FRIDA_ADB", s)
        self.assertNotIn("MALIMITE ", s)  # never the traffic chain
        with self.assertRaises(ValueError):
            android.frida_guard_script(0, [0])

    def test_states(self):
        self.assertEqual(android.guard_state("", None)[0], "token+iptables")
        self.assertEqual(android.guard_state("", "no root")[0], "token")
        self.assertEqual(android.guard_state(android.NOT_OURS, None)[0], "iptables")
        self.assertEqual(android.guard_state(android.NOT_OURS, "no root")[0], "none")

    @patch("malimite_runner.backends.android.time.sleep", lambda _s: None)
    def test_session_installs_the_guard_and_every_end_removes_it_once(self):
        dev = _managed()
        dev._ensure_frida_server("emu-1")
        dev._ports["emu-1"] = 27200
        dev._server_version["emu-1"] = "16.5.1"
        captured = {}

        def fake_run(*args, **kw):
            captured.update(kw, on_end=args[4])
            return MagicMock()

        with patch.object(android.frida_pool, "ensure", lambda *_: "/py"), patch.object(android, "frida_run", fake_run):
            dev.open_run("emu-1", "com.example", [], lambda e: None, lambda r: None)
        self.assertEqual(captured["guard"][0], "token+iptables")
        self.assertEqual(captured["token"], dev._started["emu-1"][1])
        self.assertTrue(any("--uid-owner 10192" in c for c in dev.calls))
        self.assertEqual(dev.device_info("emu-1")["frida_guard"], "token+iptables")
        n = len(dev.calls)
        captured["on_end"](None)
        captured["cleanup"]()
        removals = [c for c in dev.calls[n:] if "-X MALIMITE_FRIDA_ADB" in c]
        self.assertEqual(len(removals), 1)

    def test_reconcile_removes_a_guard_left_by_an_earlier_runner(self):
        dev = _Device()
        dev._info["emu-1"] = (float("inf"), {"root": "adb"})
        dev.reconcile_traffic("emu-1")
        self.assertTrue(any("-X MALIMITE_FRIDA_ADB" in c for c in dev.calls))


class SpawnTests(unittest.TestCase):
    def test_auto_attaches_on_android_15_and_later(self):
        with patch.dict(os.environ, {"MALIMITE_FRIDA_SPAWN": ""}):
            self.assertTrue(android.spawn_wanted("34"))
            self.assertFalse(android.spawn_wanted("35"))
            self.assertTrue(android.spawn_wanted("unknown"))
        with patch.dict(os.environ, {"MALIMITE_FRIDA_SPAWN": "always"}):
            self.assertTrue(android.spawn_wanted("36"))
        with patch.dict(os.environ, {"MALIMITE_FRIDA_SPAWN": "never"}):
            self.assertFalse(android.spawn_wanted("30"))

    def test_worker_attach_mode_never_spawns_and_uses_the_token(self):
        fake = types.ModuleType("frida")
        fake.__version__ = "16.5.1"
        fake.manager = MagicMock()
        fake.get_device_manager = lambda: fake.manager
        device = fake.manager.add_remote_device.return_value
        device.enumerate_applications.return_value = [types.SimpleNamespace(identifier="com.example", pid=77)]
        events = []
        req = {"op": "start", "address": "127.0.0.1:1", "package": "com.example", "java_bridge": None,
               "token": "sekret", "spawn": False, "probes": []}
        with patch.object(frida_worker, "combined_script", lambda *_, **__: ""):
            _, _, resume = frida_worker.start(fake, req, events.append)
        fake.manager.add_remote_device.assert_called_once_with("127.0.0.1:1", token="sekret")
        device.spawn.assert_not_called()
        device.attach.assert_called_once_with(77)
        self.assertIsNone(resume)
        self.assertIn("Open com.example on the phone now.", events[0]["data"]["notes"][0])


class AgentGuardTests(unittest.TestCase):
    def test_frida_start_answer(self):
        self.assertEqual(agent.frida_guard({"guard": "iptables", "guard_reason": "no <b>token"}),
                         ("iptables", "no btoken"))
        self.assertEqual(agent.frida_guard({"port": 1}), agent.OLD_AGENT_GUARD)


if __name__ == "__main__":
    unittest.main()
