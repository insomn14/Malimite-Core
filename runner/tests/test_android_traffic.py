"""AndroidBackend traffic setup and teardown against a recording stand-in for adb."""
import unittest
from pathlib import Path

from malimite_runner.backends import android
from malimite_runner.backends.android import AndroidBackend


class RecordingBackend(AndroidBackend):
    def __init__(self, fail_on=None, proxy="", leftover="", adb_root=False, su=False):
        super().__init__()
        self.calls, self.fail_on, self.proxy, self.leftover = [], fail_on or (), proxy, leftover
        self.adb_root, self.su = adb_root, su

    def _run(self, *args, timeout=60.0, input=None):
        return 0, ""

    def _dev(self, serial, *args, timeout=60.0, input=None):
        self.calls.append(args)
        flat = " ".join(args)
        if any(f in flat for f in self.fail_on):
            return 1, "boom"
        if args == ("shell", "id"):
            return 0, "uid=0(root)" if self.adb_root else "uid=2000(shell)"
        if args == ("shell", "su", "-c", "id"):
            return (0, "uid=0(root)") if self.su else (1, "su: not found")
        if args[:4] == ("shell", "settings", "get", "global"):
            return 0, self.proxy
        if args[0] == "shell" and "[ -d" in flat and android.TRAFFIC_DIR in flat and "echo yes" in flat:
            return 0, self.leftover
        return 0, ""

    def flat(self):
        return [" ".join(c) for c in self.calls]


CA_PEM = "-----BEGIN CERTIFICATE-----\nAAEC\nAwQ=\n-----END CERTIFICATE-----\n"  # DER bytes 00 01 02 03 04


class AgentBackend(RecordingBackend):
    """A device with Malimite Agent installed. The agent reports `vpn` after a start command."""
    def __init__(self, vpn_after_start=None, **kw):
        super().__init__(**kw)
        self.vpn = {"active": False, "package": None, "proxy": None, "error": None}
        self.vpn_after_start = vpn_after_start
        self.modes = ["proxy"]  # what the agent build can do; 0.1.0 reports nothing

    def _dev(self, serial, *args, timeout=60.0, input=None):
        flat = " ".join(args)
        if flat == f"shell pm path {android.AGENT_PACKAGE}":
            self.calls.append(args)
            return 0, f"package:/data/app/{android.AGENT_PACKAGE}/base.apk"
        if "ControlActivity" in flat:
            self.calls.append(args)
            if "cmd start" in flat:
                self.vpn = self.vpn_after_start
            elif "cmd stop" in flat:
                self.vpn = {"active": False, "package": None, "proxy": None, "error": None}
            return 0, "Status: ok"
        if args[:2] == ("logcat", "-d"):
            self.calls.append(args)
            return 0, "12-03 I MalimiteAgent: MALIMITE_AGENT " + android.json.dumps({"vpn": self.vpn, "modes": self.modes})
        return super()._dev(serial, *args, timeout=timeout)


class AndroidTrafficTests(unittest.TestCase):
    def test_user_ca_mode_sets_proxy_and_tells_the_user_to_install_the_ca(self):
        b = RecordingBackend()
        notes = b.setup_traffic("emu", 18080, Path("/tmp/ca.pem"), system_ca=False)
        flat = b.flat()
        self.assertIn("reverse tcp:18080 tcp:18080", flat)
        self.assertIn("shell settings put global http_proxy 127.0.0.1:18080", flat)
        self.assertTrue(any(c.startswith("push /tmp/ca.pem /sdcard/Download/") for c in flat))
        self.assertIn("install", notes[0])

    def test_failed_proxy_setting_triggers_full_teardown_and_raises(self):
        b = RecordingBackend(fail_on=("settings put global http_proxy 127.0.0.1",))
        with self.assertRaises(RuntimeError):
            b.setup_traffic("emu", 18080, Path("/tmp/ca.pem"), system_ca=False)
        flat = b.flat()
        self.assertIn("shell settings put global http_proxy :0", flat)
        self.assertIn("reverse --remove tcp:18080", flat)

    def test_teardown_tries_every_step_and_reports_failures(self):
        b = RecordingBackend(fail_on=("settings put global http_proxy :0",))
        b._traffic_ports["emu"] = [18080]
        b._orig_proxy["emu"] = None
        failed = b.teardown_traffic("emu")
        flat = b.flat()
        self.assertEqual(len(failed), 1)
        self.assertIn("clear the device proxy", failed[0])
        self.assertIn("reverse --remove tcp:18080", flat)                   # later steps still ran
        self.assertTrue(any(android.TRAFFIC_DIR in c and "umount" in c for c in flat))
        self.assertTrue(any(c.startswith("shell rm -f /sdcard/Download/") for c in flat))

    def test_teardown_restores_the_original_proxy_value(self):
        for before, restored, deleted in ((":0\n", ":0", False), ("10.0.0.1:3128\n", "10.0.0.1:3128", False),
                                          ("null\n", ":0", True), ("", ":0", True)):
            b = RecordingBackend(proxy=before)
            b.setup_traffic("emu", 18080, Path("/tmp/ca.pem"), system_ca=False)
            b.calls.clear()
            b.teardown_traffic("emu")
            puts = [c for c in b.flat() if c.startswith("shell settings put global http_proxy")]
            self.assertEqual(puts, [f"shell settings put global http_proxy {restored}"], before)
            self.assertEqual("shell settings delete global http_proxy" in b.flat(), deleted, before)

    def test_teardown_without_setup_removes_all_reverses(self):
        b = RecordingBackend()
        self.assertEqual(b.teardown_traffic("emu"), [])
        self.assertIn("reverse --remove-all", b.flat())

    def test_reconcile_only_acts_on_our_leftovers(self):
        self.assertFalse(RecordingBackend(proxy="10.0.0.1:3128\n").reconcile_traffic("emu"))  # someone else's proxy
        self.assertFalse(RecordingBackend(proxy="null\n").reconcile_traffic("emu"))
        self.assertTrue(RecordingBackend(proxy="127.0.0.1:18080\n").reconcile_traffic("emu"))
        self.assertTrue(RecordingBackend(proxy="null\n", leftover="yes\n").reconcile_traffic("emu"))

    def test_system_ca_scripts_name_the_overlay_and_cover_apex(self):
        script = android.system_ca_script("abcd1234.0")
        self.assertIn("abcd1234.0", script)
        self.assertIn("/apex/com.android.conscrypt/cacerts", script)
        self.assertIn("nsenter", script)
        self.assertIn("rm -rf " + android.TRAFFIC_DIR, android.system_ca_teardown_script())

    def test_ca_is_mounted_in_zygote_children_and_is_idempotent(self):
        script = android.system_ca_script("abcd1234.0")
        self.assertIn("pgrep -P $z", script)                        # system_server, apps and the USAP pool
        self.assertIn("[ -e /apex/com.android.conscrypt/cacerts/abcd1234.0 ] ||", script)  # no stacked mounts
        self.assertEqual(android.system_ca_teardown_script().count("pgrep -P $z"), 1)

    def test_scripts_are_valid_shell(self):
        import shutil, subprocess
        if not shutil.which("sh"):
            self.skipTest("no sh")
        for script in (android.system_ca_script("abcd1234.0"), android.system_ca_teardown_script()):
            self.assertEqual(subprocess.run(["sh", "-n", "-c", script]).returncode, 0)



class RootModeTests(unittest.TestCase):
    CA = Path("/tmp/ca.pem")

    def setUp(self):
        self._orig = android.ca_file_name
        android.ca_file_name = lambda _p: "abcd1234.0"

    def tearDown(self):
        android.ca_file_name = self._orig

    def test_adb_root_runs_the_ca_script_directly(self):
        b = RecordingBackend(adb_root=True)
        b.setup_traffic("d", 18080, self.CA, system_ca=True)
        self.assertTrue(any(c.startswith("shell set -e;") for c in b.flat()))
        self.assertFalse(any("shell su -c" in c and "mount" in c for c in b.flat()))

    def test_su_wraps_install_and_teardown(self):
        b = RecordingBackend(su=True)
        b.setup_traffic("d", 18080, self.CA, system_ca=True)
        b.teardown_traffic("d")
        flat = b.flat()
        self.assertTrue(any(c.startswith("shell su -c '") and "mount --bind" in c for c in flat))
        self.assertTrue(any(c.startswith("shell su -c '") and "umount" in c for c in flat))

    def test_no_root_gives_an_actionable_error_and_cleans_up(self):
        b = RecordingBackend()
        with self.assertRaises(RuntimeError) as cm:
            b.setup_traffic("d", 18080, self.CA, system_ca=True)
        self.assertIn("install the CA by hand", str(cm.exception))
        self.assertIn("shell settings put global http_proxy :0", b.flat())


class ExternalFridaTests(unittest.TestCase):
    def test_no_binary_configured_skips_push_and_start(self):
        b = RecordingBackend()   # and no Malimite Agent on the device
        b._ensure_frida_server("S")
        self.assertEqual(b.calls, [("shell", "pm", "path", android.AGENT_PACKAGE)])

    def test_missing_binary_path_still_raises(self):
        b = RecordingBackend()
        b._frida_server = Path("/nonexistent/frida-server")
        with self.assertRaises(RuntimeError):
            b._ensure_frida_server("S")


class AgentTrafficTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ca = Path(tmp.name) / "ca.pem"
        self.ca.write_text(CA_PEM)
        from unittest.mock import patch
        p = patch.object(android, "AGENT_WAIT", 0.2)
        p.start()
        self.addCleanup(p.stop)

    def test_installed_agent_routes_only_the_app_and_leaves_the_global_proxy_alone(self):
        up = {"active": True, "package": "io.app", "proxy": "127.0.0.1:18080", "error": None}
        b = AgentBackend(vpn_after_start=up)
        notes = b.setup_traffic("emu", 18080, self.ca, system_ca=False, package="io.app")
        flat = b.flat()
        self.assertNotIn("shell settings put global http_proxy 127.0.0.1:18080", flat)
        self.assertIn(f"shell appops set {android.AGENT_PACKAGE} ACTIVATE_VPN allow", flat)
        start = next(c for c in flat if "cmd start" in c)
        self.assertIn("--es proxy 127.0.0.1:18080 --es package io.app --es ca AAECAwQ=", start)
        self.assertIn("only io.app", notes[0])
        b.teardown_traffic("emu")
        self.assertTrue(any("cmd stop" in c for c in b.flat()))
        self.assertFalse(any("http_proxy" in c for c in b.flat()))  # the agent path never touches it
        self.assertFalse(b.vpn["active"])

    def test_agent_that_reports_an_error_fails_setup_and_is_stopped(self):
        b = AgentBackend(vpn_after_start={"active": False, "package": None, "proxy": None,
                                          "error": "VPN permission not granted"})
        with self.assertRaisesRegex(RuntimeError, "VPN permission not granted"):
            b.setup_traffic("emu", 18080, self.ca, system_ca=False, package="io.app")
        self.assertTrue(any("cmd stop" in c for c in b.flat()))

    def test_without_a_package_the_device_wide_proxy_is_used(self):
        b = AgentBackend()
        b.setup_traffic("emu", 18080, self.ca, system_ca=False)
        self.assertIn("shell settings put global http_proxy 127.0.0.1:18080", b.flat())

    def test_tunnel_mode_reverses_both_ports_and_starts_the_agent_tunnel(self):
        up = {"active": True, "package": "io.app", "proxy": "127.0.0.1:18080", "mode": "tunnel", "error": None}
        b = AgentBackend(vpn_after_start=up)
        b.modes = ["proxy", "tunnel"]
        notes = b.setup_traffic("emu", 18080, self.ca, system_ca=False, package="io.app", socks_port=18081)
        flat = b.flat()
        self.assertIn("reverse tcp:18080 tcp:18080", flat)
        self.assertIn("reverse tcp:18081 tcp:18081", flat)
        start = next(c for c in flat if "cmd start" in c)
        self.assertIn("--es mode tunnel --es socks 127.0.0.1:18081", start)
        self.assertIn("all of io.app's TCP", notes[0])
        b.teardown_traffic("emu")
        self.assertIn("reverse --remove tcp:18081", b.flat())
        self.assertNotIn("reverse --remove-all", b.flat())

    def test_an_agent_without_tunnel_support_falls_back_to_proxy_mode_and_says_so(self):
        up = {"active": True, "package": "io.app", "proxy": "127.0.0.1:18080", "error": None}
        b = AgentBackend(vpn_after_start=up)
        notes = b.setup_traffic("emu", 18080, self.ca, system_ca=False, package="io.app", socks_port=18081)
        self.assertNotIn("--es mode", next(c for c in b.flat() if "cmd start" in c))
        self.assertIn("update it", notes[0])

    def test_an_agent_that_stays_in_proxy_mode_does_not_count_as_a_tunnel(self):
        up = {"active": True, "package": "io.app", "proxy": "127.0.0.1:18080", "mode": "proxy", "error": None}
        b = AgentBackend(vpn_after_start=up)
        b.modes = ["proxy", "tunnel"]
        with self.assertRaisesRegex(RuntimeError, "did not start"):
            b.setup_traffic("emu", 18080, self.ca, system_ca=False, package="io.app", socks_port=18081)

    def test_reconcile_stops_a_vpn_an_earlier_runner_left_pointing_at_its_proxy(self):
        b = AgentBackend(proxy="null\n")
        b.vpn = {"active": True, "package": "io.app", "proxy": "127.0.0.1:18080", "error": None}
        self.assertTrue(b.reconcile_traffic("emu"))
        self.assertFalse(b.vpn["active"])
        other = AgentBackend(proxy="null\n")
        other.vpn = {"active": True, "package": "io.app", "proxy": "10.0.0.5:8080", "error": None}
        self.assertFalse(other.reconcile_traffic("emu"))  # not ours


if __name__ == "__main__":
    unittest.main()
