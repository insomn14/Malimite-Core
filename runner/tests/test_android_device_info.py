"""Device info for the hello payload, and frida-server selection from a directory. Adb is scripted, not run."""
import subprocess
import os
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

    def _run(self, *args, timeout=60.0, input=None):
        cmd = " ".join(args)
        self.calls.append(cmd)
        if cmd == "devices -l":
            return 0, "List of devices attached\nemu-1 device product:x model:Pixel_7 device:x\n"
        return 1, ""

    def _dev(self, serial, *args, timeout=60.0, input=None):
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


@patch("malimite_runner.frida_pool.available", lambda: {"16.5.1": "/pool/16.5.1/bin/python"})
class DeviceInfoTests(unittest.TestCase):
    def test_rooted_emulator_with_matching_frida_server(self):
        b = _Adb(ROOTED)
        dev = b.list_devices()[0]
        self.assertEqual((dev["serial"], dev["label"]), ("emu-1", "Pixel 7"))
        self.assertEqual({k: dev[k] for k in ("adb_ok", "android_version", "sdk", "abi", "root", "frida_server",
                                              "frida_client", "frida_match")},
                         {"adb_ok": True, "android_version": "13", "sdk": "33", "abi": "x86_64", "root": "adb",
                          "frida_server": "16.5.1", "frida_client": "16.5.1", "frida_match": True})
        self.assertEqual(dev["frida_client_status"], "available")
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
        self.assertEqual((info["frida_client"], info["frida_client_status"]), ("none", "no_server"))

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
            def _dev(self, serial, *args, timeout=60.0, input=None):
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
            def _run(self, *args, timeout=60.0, input=None):
                if args == ("devices", "-l"):
                    return 0, "List of devices attached\na device\nb device\n"
                return super()._run(*args, timeout=timeout)

            def _dev(self, serial, *args, timeout=60.0, input=None):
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
            self.assertIn("no frida-server-<version>-android-arm64 in", info["frida_server_binary_error"])


class FridaClientPoolTests(unittest.TestCase):
    @patch("malimite_runner.frida_pool.available", lambda: {})
    def test_a_version_the_pool_lacks_is_missing_or_installable(self):
        info = _Adb(ROOTED).device_info("emu-1")
        self.assertEqual((info["frida_client"], info["frida_server"], info["frida_match"], info["frida_client_status"]),
                         ("none", "16.5.1", False, "missing"))
        with patch.dict(os.environ, {"MALIMITE_FRIDA_AUTO_INSTALL": "1"}):
            info = _Adb(ROOTED).device_info("emu-1")
        self.assertEqual((info["frida_client"], info["frida_match"], info["frida_client_status"]),
                         ("16.5.1", True, "installable"))

    @patch("malimite_runner.frida_pool.available", lambda: {"17.5.2": "/pool/17.5.2/bin/python"})
    def test_managed_binary_version_wins_over_no_running_server(self):
        with tempfile.TemporaryDirectory() as d:
            for v in ("16.5.1", "17.5.2"):
                (Path(d) / f"frida-server-{v}-android-x86_64").write_bytes(b"x")
            info = _Adb(dict(ROOTED, **{"shell ps -A": (0, "  PID NAME\n")}), frida_server=d).device_info("emu-1")
        self.assertEqual((info["frida_server"], info["frida_server_binary"], info["frida_client"],
                          info["frida_client_status"]),
                         ("none", "frida-server-17.5.2-android-x86_64", "17.5.2", "available"))


class ParserTests(unittest.TestCase):
    def test_getprop(self):
        props = parse_getprop(GETPROP + "garbage line\n[empty]: []\n")
        self.assertEqual(props["ro.product.cpu.abi"], "x86_64")
        self.assertEqual(props["empty"], "")

    def test_frida_pids(self):
        self.assertEqual(frida_pids(PS), [812])
        self.assertEqual(frida_pids("  PID NAME\n  44 frida-server-16\n  45 re.frida.server\n"), [44, 45])
        self.assertEqual(frida_pids("  PID NAME\n  46 /data/local/tmp/frida-server-16.5.1\n  47 /data/local/tmp/x\n"), [46])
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

    def test_external_mode_root_shell_never_runs_adb_root(self):
        b = _Adb({"root": (0, "restarting adbd as root"), "shell id": (0, "uid=2000(shell)"),
                  "shell su -c id": (0, "uid=0(root)"), "shell su -c": (0, "")}, external_port=4321)
        b._root_shell("emu-1", "cat /proc/net/tcp")
        b.teardown_traffic("emu-1")
        self.assertNotIn("root", b.calls)
        self.assertNotIn("wait-for-device", b.calls)
        self.assertIn("shell su -c 'cat /proc/net/tcp'", b.calls)

    @patch("malimite_runner.frida_pool.available", lambda: {"16.5.1": "/pool/16.5.1/bin/python"})
    def test_managed_prepare_waits_for_adbd_before_touching_frida_server(self):
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d) / "frida-server"
            binary.write_bytes(b"x")
            b = _Adb({"root": (0, "restarting adbd as root"), "wait-for-device": (0, ""),
                      "shell id": (0, "uid=0(root)"), "push": (0, "1 file pushed"), "shell pidof": (0, "")},
                     frida_server=str(binary))
            with patch("malimite_runner.backends.android.time.sleep"):
                with self.assertRaises(RuntimeError):  # pidof never reports the started server here
                    b.prepare("emu-1", "/tmp/app.apk", "com.example")
        self.assertEqual(b.calls[:2], ["root", "wait-for-device"])
        self.assertLess(b.calls.index("wait-for-device"), next(i for i, c in enumerate(b.calls) if c.startswith("push")))
        self.assertEqual(b._root["emu-1"], "adb")

    def test_failed_push_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d) / "frida-server"
            binary.write_bytes(b"x")
            b = _Adb({"push": (1, "adb: error: failed to copy: No space left on device"), "shell pidof": (0, "")},
                     frida_server=str(binary))
            with self.assertRaisesRegex(RuntimeError, "could not push frida-server to the device: .*No space left"):
                b._ensure_frida_server("emu-1")
        self.assertFalse(any("chmod" in c for c in b.calls))


@patch("malimite_runner.frida_pool.available", lambda: {"16.5.1": "/pool/16.5.1/bin/python"})
class ProbeCachingTests(unittest.TestCase):
    def test_su_is_asked_once_until_prepare(self):
        answers = {"shell getprop": (0, GETPROP), "shell id": (0, "uid=2000(shell)"), "shell su -c id": (1, "denied"),
                   "shell ps -A": (0, PS), "install": (0, "Success"), "shell pm path": (0, "package:/x.apk")}
        b = _Adb(answers, external_port=4321)
        later = time.monotonic() + 31
        b.device_info("emu-1")
        with patch("malimite_runner.backends.android.time.monotonic", return_value=later):
            b.device_info("emu-1")   # info probed again after the TTL, su not asked again
        self.assertEqual(b.calls.count("shell su -c id"), 1)
        self.assertEqual(b.calls.count("shell id"), 2)
        b.prepare("emu-1", "/tmp/app.apk", "com.example")
        n = b.calls.count("shell su -c id")
        with patch("malimite_runner.backends.android.time.monotonic", return_value=later + 31):
            b.device_info("emu-1")
        self.assertEqual(b.calls.count("shell su -c id"), n + 1)

    def test_two_threads_probe_one_device_once(self):
        gate = threading.Event()

        class _Slow(_Adb):
            def _dev(self, serial, *args, timeout=60.0, input=None):
                if args[:2] == ("shell", "getprop"):
                    gate.wait(5)
                return super()._dev(serial, *args, timeout=timeout)

        b = _Slow(ROOTED)
        results = []
        threads = [threading.Thread(target=lambda: results.append(b.device_info("emu-1"))) for _ in range(2)]
        for t in threads:
            t.start()
        time.sleep(0.1)
        gate.set()
        for t in threads:
            t.join(5)
        self.assertEqual(b.calls.count("shell getprop"), 1)
        self.assertIs(results[0], results[1])


class PickFridaServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        for name in ("frida-server-16.5.1-android-x86_64", "frida-server-17.5.2-android-arm64"):
            (self.dir / name).write_bytes(name.encode())

    def tearDown(self):
        self.tmp.cleanup()

    def test_picks_the_running_version_then_a_pooled_one_then_the_newest(self):
        for v in ("17.5.2", "17.28.0"):
            (self.dir / f"frida-server-{v}-android-x86_64").write_bytes(b"x")
        pick = lambda running=None, clients=(): pick_frida_server(self.dir, "x86_64", running, clients).name
        self.assertEqual(pick(), "frida-server-17.28.0-android-x86_64")   # numeric, not string, order
        self.assertEqual(pick(clients={"17.5.2", "1.0.0"}), "frida-server-17.5.2-android-x86_64")
        self.assertEqual(pick("16.5.1", {"17.5.2"}), "frida-server-16.5.1-android-x86_64")
        self.assertEqual(pick("15.0.0", {"17.5.2"}), "frida-server-17.5.2-android-x86_64")
        self.assertEqual(pick_frida_server(self.dir, "arm64-v8a").name, "frida-server-17.5.2-android-arm64")

    def test_single_file_is_used_as_is(self):
        f = self.dir / "frida-server-17.5.2-android-arm64"
        self.assertEqual(pick_frida_server(f, None), f)

    def test_missing_arch_names_what_is_there(self):
        with self.assertRaises(RuntimeError) as ctx:
            pick_frida_server(self.dir, "armeabi-v7a")
        msg = str(ctx.exception)
        self.assertIn("no frida-server-<version>-android-arm in", msg)
        self.assertIn("frida-server-17.5.2-android-arm64", msg)

    def test_unknown_abi_or_bad_path(self):
        with self.assertRaisesRegex(RuntimeError, "ABI mips"):
            pick_frida_server(self.dir, "mips")
        with self.assertRaisesRegex(RuntimeError, "ABI unknown"):
            pick_frida_server(self.dir, None)
        with self.assertRaisesRegex(RuntimeError, "neither a frida-server binary nor a directory"):
            pick_frida_server(self.dir / "nope", "x86_64")

    def test_ensure_frida_server_pushes_the_picked_binary_and_remembers_its_version(self):
        b = _Adb({"shell getprop": (0, GETPROP.replace("x86_64", "arm64-v8a")), "shell id": (0, "uid=0"),
                  "shell pidof": (0, ""), "push": (0, "1 file pushed")}, frida_server=str(self.dir))
        with patch("malimite_runner.backends.android.time.sleep"):
            with self.assertRaises(RuntimeError):  # pidof never reports the new server here
                b._ensure_frida_server("emu-1")
        push = [c for c in b.calls if c.startswith("push")]
        self.assertEqual(push, [f"push {self.dir}/frida-server-17.5.2-android-arm64 /data/local/tmp/malimite-frida-server"])
        self.assertEqual(b._server_version["emu-1"], "17.5.2")

    def test_single_file_does_not_probe_the_device_for_its_abi(self):
        f = self.dir / "frida-server-17.5.2-android-arm64"
        b = _Adb({"shell pidof": (0, ""), "push": (0, "1 file pushed")}, frida_server=str(f))
        with patch("malimite_runner.backends.android.time.sleep"):
            with self.assertRaises(RuntimeError):
                b._ensure_frida_server("emu-1")
        self.assertNotIn("shell getprop", b.calls)
        self.assertIn(f"push {f} /data/local/tmp/malimite-frida-server", b.calls)

    @patch("malimite_runner.frida_pool.available", lambda: {"16.5.1": "/pool/16.5.1/bin/python"})
    def test_ensure_frida_server_fails_clearly_when_nothing_matches(self):
        b = _Adb({"shell getprop": (0, GETPROP.replace("x86_64", "armeabi-v7a"))}, frida_server=str(self.dir))
        with self.assertRaisesRegex(RuntimeError, "no frida-server-<version>-android-arm in"):
            b._ensure_frida_server("emu-1")
        self.assertFalse(any(c.startswith("push") for c in b.calls))


if __name__ == "__main__":
    unittest.main()
