"""Device info for the hello payload, and frida-server selection from a directory. Adb is scripted, not run."""
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from malimite_runner.backends.android import AndroidBackend, frida_pids, parse_getprop, pick_frida_server

GETPROP = """[ro.build.version.release]: [13]
[ro.build.version.sdk]: [33]
[ro.product.cpu.abi]: [x86_64]
[ro.product.model]: [sdk_gphone64_x86_64]
"""
PS = """  PID NAME
    1 init
  812 malimite-frida-
  830 frida-helper-32
 1200 com.example
"""


class _Adb(AndroidBackend):
    """Answers adb calls from a table of {command prefix: (rc, output) or exception}. Unlisted calls return (1, "")."""

    def __init__(self, answers, **kw):
        super().__init__(**kw)
        self.answers = answers
        self.calls: list[str] = []

    def _run(self, *args, timeout=60.0):
        cmd = " ".join(args)
        self.calls.append(cmd)
        if cmd == "devices -l":
            return 0, "List of devices attached\nemu-1 device product:x model:Pixel_7 device:x\n"
        return 1, ""

    def _dev(self, serial, *args, timeout=60.0):
        cmd = " ".join(str(a) for a in args)
        self.calls.append(cmd)
        for prefix, answer in self.answers.items():
            if cmd.startswith(prefix):
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return 1, ""


ROOTED = {"shell getprop": (0, GETPROP), "shell id": (0, "uid=0(root) gid=0(root)"),
          "shell ps -A": (0, PS), "shell /proc/812/exe --version": (0, "16.5.1\n")}


@patch("malimite_runner.backends.android.frida_client_version", lambda: "16.5.1")
class DeviceInfoTests(unittest.TestCase):
    def test_rooted_emulator_with_matching_frida_server(self):
        b = _Adb(ROOTED)
        dev = b.list_devices()[0]
        self.assertEqual((dev["serial"], dev["label"]), ("emu-1", "Pixel 7"))
        self.assertEqual({k: dev[k] for k in ("adb_ok", "android_version", "sdk", "abi", "root", "frida_server",
                                              "frida_client", "frida_match")},
                         {"adb_ok": True, "android_version": "13", "sdk": "33", "abi": "x86_64", "root": "adb",
                          "frida_server": "16.5.1", "frida_client": "16.5.1", "frida_match": True})
        self.assertNotIn("shell /proc/830/exe --version", b.calls)  # the helper is not asked

    def test_info_is_cached_per_device(self):
        b = _Adb(ROOTED)
        b.list_devices()
        n = len(b.calls)
        b.list_devices()
        self.assertEqual(b.calls[n:], ["devices -l"])

    def test_su_root_and_a_mismatching_server(self):
        b = _Adb({"shell getprop": (0, GETPROP), "shell id": (0, "uid=2000(shell)"),
                  "shell su -c id": (0, "uid=0(root)"), "shell ps -A": (0, PS),
                  "shell su -c '/proc/812/exe --version'": (0, "17.5.2")})
        info = b.device_info("emu-1")
        self.assertEqual((info["root"], info["frida_server"], info["frida_match"]), ("su", "17.5.2", False))

    def test_no_root_and_no_frida_server(self):
        b = _Adb({"shell getprop": (0, GETPROP), "shell id": (0, "uid=2000(shell)"),
                  "shell su -c id": (1, "su: not found"), "shell ps -A": (0, "  PID NAME\n    1 init\n")})
        info = b.device_info("emu-1")
        self.assertEqual((info["root"], info["frida_server"], info["frida_match"]), ("none", "none", None))

    def test_running_server_without_root_is_unknown_not_guessed(self):
        b = _Adb({"shell getprop": (0, GETPROP), "shell id": (0, "uid=2000(shell)"), "shell ps -A": (0, PS)})
        info = b.device_info("emu-1")
        self.assertEqual((info["root"], info["frida_server"], info["frida_match"]), ("none", "unknown", None))

    def test_device_that_times_out_is_unknown_and_not_asked_further(self):
        b = _Adb({"shell getprop": subprocess.TimeoutExpired("adb", 5)})
        info = b.device_info("emu-1")
        self.assertEqual((info["adb_ok"], info["android_version"], info["abi"], info["root"], info["frida_server"]),
                         (False, "unknown", "unknown", "unknown", "unknown"))
        self.assertEqual(b.calls, ["shell getprop"])

    def test_root_check_that_times_out_is_unknown(self):
        b = _Adb({"shell getprop": (0, GETPROP), "shell id": subprocess.TimeoutExpired("adb", 10),
                  "shell ps -A": (0, PS)})
        info = b.device_info("emu-1")
        self.assertEqual((info["adb_ok"], info["root"], info["frida_server"]), (True, "unknown", "unknown"))

    def test_garbage_version_output_is_unknown(self):
        b = _Adb(dict(ROOTED, **{"shell /proc/812/exe --version": (0, "Segmentation fault")}))
        self.assertEqual(b.device_info("emu-1")["frida_server"], "unknown")

    def test_ps_failure_is_unknown(self):
        b = _Adb(dict(ROOTED, **{"shell ps -A": (1, "bad option")}))
        self.assertEqual(b.device_info("emu-1")["frida_server"], "unknown")

    def test_listing_is_passive_in_both_modes(self):
        for kw in ({}, {"external_port": 4321}):
            b = _Adb({"shell getprop": (0, GETPROP), "shell id": (0, "uid=2000(shell)"), "shell ps -A": (0, PS)}, **kw)
            b.list_devices()
            self.assertNotIn("root", b.calls, kw)
            self.assertNotIn("wait-for-device", b.calls, kw)
            self.assertEqual(b._root, {}, kw)   # the session path's root cache is not written by a listing

    def test_debuggable_non_user_build_reports_adb_root_available(self):
        props = GETPROP + "[ro.debuggable]: [1]\n[ro.build.type]: [userdebug]\n"
        b = _Adb({"shell getprop": (0, props), "shell id": (0, "uid=2000(shell)"), "shell ps -A": (0, PS)})
        self.assertEqual(b.device_info("emu-1")["root"], "adb-available")
        b = _Adb({"shell getprop": (0, props.replace("userdebug", "user")), "shell id": (0, "uid=2000(shell)"),
                  "shell ps -A": (0, PS)})
        self.assertEqual(b.device_info("emu-1")["root"], "none")

    def test_info_is_probed_again_after_the_ttl(self):
        b = _Adb({"shell getprop": subprocess.TimeoutExpired("adb", 5)})   # still booting
        self.assertFalse(b.device_info("emu-1")["adb_ok"])
        b.answers = dict(ROOTED)
        self.assertFalse(b.device_info("emu-1")["adb_ok"])   # within the TTL: cached
        with patch("malimite_runner.backends.android.time.monotonic", return_value=time.monotonic() + 31):
            self.assertTrue(b.device_info("emu-1")["adb_ok"])

    def test_a_slow_device_stops_at_the_deadline(self):
        clock = [0.0]

        class _Slow(_Adb):
            def _dev(self, serial, *args, timeout=60.0):
                clock[0] += 8   # every call takes 8 s
                return super()._dev(serial, *args, timeout=timeout)

        b = _Slow(dict(ROOTED, **{"shell id": (0, "uid=2000"), "shell su -c id": (0, "uid=2000")}))
        with patch("malimite_runner.backends.android.time.monotonic", side_effect=lambda: clock[0]):
            info = b.device_info("emu-1")
        self.assertEqual(b.calls, ["shell getprop", "shell id", "shell su -c id"])   # 24 s > 20 s: ps is skipped
        self.assertEqual((info["adb_ok"], info["root"], info["frida_server"]), (True, "none", "unknown"))

    def test_devices_are_probed_in_parallel(self):
        started = threading.Barrier(2, timeout=5)

        class _Two(_Adb):
            def _run(self, *args, timeout=60.0):
                if args == ("devices", "-l"):
                    return 0, "List of devices attached\na device\nb device\n"
                return super()._run(*args, timeout=timeout)

            def _dev(self, serial, *args, timeout=60.0):
                if args[:2] == ("shell", "getprop"):
                    started.wait()   # both devices must be inside getprop at the same time
                return super()._dev(serial, *args, timeout=timeout)

        devs = _Two(ROOTED).list_devices()
        self.assertEqual([(d["serial"], d["adb_ok"]) for d in devs], [("a", True), ("b", True)])

    def test_managed_mode_reports_the_binary_it_would_push(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "frida-server-16.5.1-android-x86_64").write_bytes(b"x")
            info = _Adb(ROOTED, frida_server=d).device_info("emu-1")
            self.assertEqual(info["frida_server_binary"], "frida-server-16.5.1-android-x86_64")
            self.assertIsNone(info["frida_server_binary_error"])
            info = _Adb(dict(ROOTED, **{"shell getprop": (0, GETPROP.replace("x86_64", "arm64-v8a"))}),
                        frida_server=d).device_info("emu-1")
            self.assertIsNone(info["frida_server_binary"])
            self.assertIn("frida-server-16.5.1-android-arm64 is missing", info["frida_server_binary_error"])


class FridaClientMissingTests(unittest.TestCase):
    @patch("malimite_runner.backends.android.frida_client_version", lambda: None)
    def test_no_frida_module_means_no_match_claim(self):
        info = _Adb(ROOTED).device_info("emu-1")
        self.assertEqual((info["frida_client"], info["frida_server"], info["frida_match"]), ("none", "16.5.1", None))


class ParserTests(unittest.TestCase):
    def test_getprop(self):
        props = parse_getprop(GETPROP + "garbage line\n[empty]: []\n")
        self.assertEqual(props["ro.product.cpu.abi"], "x86_64")
        self.assertEqual(props["empty"], "")

    def test_frida_pids(self):
        self.assertEqual(frida_pids(PS), [812])
        self.assertEqual(frida_pids("  PID NAME\n  44 frida-server-16\n  45 re.frida.server\n"), [44, 45])
        self.assertEqual(frida_pids(""), [])
        # Only frida-server names: other processes that mention frida are never run as root.
        self.assertEqual(frida_pids("  PID NAME\n  50 com.frida.game\n  51 myfrida\n  52 frida-inject\n"), [])


class RootModeTests(unittest.TestCase):
    """The session path's _root_mode: adb root, and a wait only when adbd actually restarts."""

    def test_waits_only_when_adbd_restarts(self):
        b = _Adb({"root": (0, "adbd is already running as root"), "shell id": (0, "uid=0(root)")})
        self.assertEqual(b._root_mode("emu-1"), "adb")
        self.assertNotIn("wait-for-device", b.calls)
        b = _Adb({"root": (0, "restarting adbd as root"), "wait-for-device": (0, ""), "shell id": (0, "uid=0(root)")})
        b._root_mode("emu-1")
        self.assertEqual(b.calls[:2], ["root", "wait-for-device"])

    def test_unplugged_device_does_not_wait(self):
        b = _Adb({"root": (1, "error: device 'emu-1' not found")})
        self.assertIsNone(b._root_mode("emu-1"))
        self.assertNotIn("wait-for-device", b.calls)

    def test_prepare_checks_root_again(self):
        b = _Adb({"install": (0, "Success"), "shell pm path": (0, "package:/x.apk"),
                  "root": (0, "adbd is already running as root"), "shell id": (0, "uid=2000(shell)")},
                 external_port=4321)
        b._root["emu-1"] = "adb"   # from before a reboot
        b.prepare("emu-1", "/tmp/app.apk", "com.example")
        self.assertNotIn("emu-1", b._root)
        self.assertIsNone(b._root_mode("emu-1"))


class PickFridaServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        for name in ("frida-server-16.5.1-android-x86_64", "frida-server-17.5.2-android-arm64"):
            (self.dir / name).write_bytes(name.encode())

    def tearDown(self):
        self.tmp.cleanup()

    def test_picks_by_frida_version_and_abi(self):
        self.assertEqual(pick_frida_server(self.dir, "16.5.1", "x86_64").name, "frida-server-16.5.1-android-x86_64")
        self.assertEqual(pick_frida_server(self.dir, "17.5.2", "arm64-v8a").name, "frida-server-17.5.2-android-arm64")

    def test_single_file_is_used_as_is(self):
        f = self.dir / "frida-server-17.5.2-android-arm64"
        self.assertEqual(pick_frida_server(f, None, None), f)

    def test_missing_combination_names_the_file_and_what_is_there(self):
        with self.assertRaises(RuntimeError) as ctx:
            pick_frida_server(self.dir, "16.5.1", "arm64-v8a")
        msg = str(ctx.exception)
        self.assertIn("frida-server-16.5.1-android-arm64 is missing", msg)
        self.assertIn("frida-server-17.5.2-android-arm64", msg)

    def test_unknown_abi_no_frida_or_bad_path(self):
        with self.assertRaisesRegex(RuntimeError, "ABI mips"):
            pick_frida_server(self.dir, "16.5.1", "mips")
        with self.assertRaisesRegex(RuntimeError, "ABI unknown"):
            pick_frida_server(self.dir, "16.5.1", None)
        with self.assertRaisesRegex(RuntimeError, "frida module is not installed"):
            pick_frida_server(self.dir, None, "x86_64")
        with self.assertRaisesRegex(RuntimeError, "neither a frida-server binary nor a directory"):
            pick_frida_server(self.dir / "nope", "16.5.1", "x86_64")

    @patch("malimite_runner.backends.android.frida_client_version", lambda: "17.5.2")
    def test_ensure_frida_server_pushes_the_picked_binary(self):
        b = _Adb({"shell getprop": (0, GETPROP.replace("x86_64", "arm64-v8a")), "shell id": (0, "uid=0"),
                  "shell pidof": (0, "")}, frida_server=str(self.dir))
        with patch("malimite_runner.backends.android.time.sleep"):
            with self.assertRaises(RuntimeError):  # pidof never reports the new server here
                b._ensure_frida_server("emu-1")
        push = [c for c in b.calls if c.startswith("push")]
        self.assertEqual(push, [f"push {self.dir}/frida-server-17.5.2-android-arm64 /data/local/tmp/malimite-frida-server"])

    def test_single_file_does_not_probe_the_device_for_its_abi(self):
        f = self.dir / "frida-server-17.5.2-android-arm64"
        b = _Adb({"shell pidof": (0, "")}, frida_server=str(f))
        with patch("malimite_runner.backends.android.time.sleep"):
            with self.assertRaises(RuntimeError):
                b._ensure_frida_server("emu-1")
        self.assertNotIn("shell getprop", b.calls)
        self.assertIn(f"push {f} /data/local/tmp/malimite-frida-server", b.calls)

    @patch("malimite_runner.backends.android.frida_client_version", lambda: "16.5.1")
    def test_ensure_frida_server_fails_clearly_when_nothing_matches(self):
        b = _Adb({"shell getprop": (0, GETPROP.replace("x86_64", "arm64-v8a"))}, frida_server=str(self.dir))
        with self.assertRaisesRegex(RuntimeError, "frida-server-16.5.1-android-arm64 is missing"):
            b._ensure_frida_server("emu-1")
        self.assertFalse(any(c.startswith("push") for c in b.calls))


if __name__ == "__main__":
    unittest.main()
