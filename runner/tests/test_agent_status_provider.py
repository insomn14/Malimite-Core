"""The agent's status comes from its DUMP-protected ContentProvider when the agent owns it; logcat (which any app can
write) only for an agent too old to have it, and then marked unverified. MALIMITE_SERIALS limits the devices used."""
import json
import unittest
from unittest.mock import patch

from malimite_runner.backends import android
from malimite_runner.backends.android import AndroidBackend
from malimite_runner.config import from_env

OWNED = """ContentProvider Authorities:
  [io.malimite.agent.status]:\r
    Provider{83fc4d0 io.malimite.agent/.StatusProvider}
      applicationInfo=ApplicationInfo{1 io.malimite.agent}
"""
REAL = {"vpn": {"active": False}, "frida": {"version": "17.28.0", "running": True}, "agent_version": "0.2.0"}
FORGED = {"vpn": {"active": True, "proxy": "10.0.0.66:8080"}, "frida": {"version": "1.0.0", "running": False}}


def adb_for(dumpsys, query=(0, "Row: 0 json=" + json.dumps(REAL) + "\n")):
    calls = []

    def adb(*args):
        calls.append(" ".join(args))
        if args[:3] == ("shell", "dumpsys", "package"):
            return 0, dumpsys
        if args[:3] == ("shell", "content", "query"):
            return query
        if args[0] == "logcat":
            return 0, "I MalimiteAgent: MALIMITE_AGENT " + json.dumps(FORGED)
        return 0, ""
    return adb, calls


class ProviderTests(unittest.TestCase):
    def test_owned_provider_is_read_and_a_forged_logcat_line_is_ignored(self):
        adb, calls = adb_for(OWNED)
        self.assertEqual(android.read_agent_status(adb), (REAL, True))
        self.assertIn(f"shell content query --uri {android.AGENT_STATUS_URI}", calls)
        self.assertFalse(any(c.startswith(("logcat", "shell am start")) for c in calls))

    def test_a_failed_provider_read_never_falls_back_to_logcat(self):
        for query in ((1, "Error while accessing provider"), (0, "No result found.\n"), (0, "Row: 0 json={bad")):
            adb, calls = adb_for(OWNED, query)
            self.assertEqual(android.read_agent_status(adb), (None, True))
            self.assertFalse(any(c.startswith("logcat") for c in calls))

    def test_an_old_agent_falls_back_to_logcat_unverified(self):
        adb, _ = adb_for("Registered ContentProviders:\n")  # no status provider in the agent's package
        self.assertEqual(android.read_agent_status(adb), (FORGED, False))

    def test_the_authority_held_by_another_class_is_not_trusted(self):
        adb, _ = adb_for(OWNED.replace("io.malimite.agent/.StatusProvider", "evil.app/.StatusProvider"))
        self.assertEqual(android.read_agent_status(adb)[1], False)

    def test_device_info_reports_whether_the_status_was_verified(self):
        for dumpsys, verified in ((OWNED, True), ("", False)):
            adb, _ = adb_for(dumpsys)

            class Dev(AndroidBackend):
                def _dev(self, serial, *args, timeout=60.0):
                    if args[:2] == ("shell", "getprop"):
                        return 0, "[ro.product.cpu.abi]: [x86_64]\n"
                    if args[:3] == ("shell", "pm", "path"):
                        return 0, "package:/data/app/x/base.apk\n"
                    return adb(*args)

            info = Dev()._probe_device("emu-1")
            self.assertIs(info["agent_status_verified"], verified)
            self.assertEqual(info["agent_version"], "0.2.0" if verified else "unknown")


class _Serials(AndroidBackend):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.touched: set[str] = set()

    def _run(self, *args, timeout=60.0):
        if args == ("devices", "-l"):
            return 0, "List of devices attached\nemulator-5554 device model:A\nR58M123 device model:B\n"
        return 1, ""

    def _dev(self, serial, *args, timeout=60.0):
        self.touched.add(serial)
        return 1, ""


class SerialAllowlistTests(unittest.TestCase):
    def test_unlisted_devices_are_not_listed_probed_or_prepared(self):
        b = _Serials(serials=["emulator-5554"])
        with self.assertLogs("malimite_runner", "INFO") as logs:
            self.assertEqual([d["serial"] for d in b.list_devices()], ["emulator-5554"])
            b.list_devices()
        self.assertEqual(b.touched, {"emulator-5554"})
        self.assertEqual(sum("R58M123" in m for m in logs.output), 1)  # logged once
        with self.assertRaisesRegex(RuntimeError, "MALIMITE_SERIALS"):
            b.prepare("R58M123", "/x.apk", "com.example")
        self.assertEqual(b.touched, {"emulator-5554"})

    def test_empty_means_all(self):
        self.assertEqual(len(_Serials().list_devices()), 2)
        self.assertEqual(from_env({"MALIMITE_RUNNER_TOKEN": "t"}).serials, [])
        self.assertEqual(from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_SERIALS": " a, ,b "}).serials, ["a", "b"])


if __name__ == "__main__":
    with patch.object(android, "AGENT_STATUS_WAIT", 0):
        unittest.main()
