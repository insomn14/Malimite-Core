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

    def _run(self, *args, timeout=60.0):
        return 0, ""

    def _dev(self, serial, *args, timeout=60.0):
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
        b._traffic_ports["emu"] = 18080
        failed = b.teardown_traffic("emu")
        flat = b.flat()
        self.assertEqual(len(failed), 1)
        self.assertIn("clear the device proxy", failed[0])
        self.assertIn("reverse --remove tcp:18080", flat)                   # later steps still ran
        self.assertTrue(any(android.TRAFFIC_DIR in c and "umount" in c for c in flat))
        self.assertTrue(any(c.startswith("shell rm -f /sdcard/Download/") for c in flat))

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
        b = RecordingBackend()
        b._ensure_frida_server("S")
        self.assertEqual(b.calls, [])

    def test_missing_binary_path_still_raises(self):
        b = RecordingBackend()
        b._frida_server = Path("/nonexistent/frida-server")
        with self.assertRaises(RuntimeError):
            b._ensure_frida_server("S")

if __name__ == "__main__":
    unittest.main()
