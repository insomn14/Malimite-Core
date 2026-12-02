"""Managed mode without MALIMITE_FRIDA_SERVER: the frida-server bundled in Malimite Agent, when its version matches."""
import json
import shlex
import unittest
from unittest.mock import patch

from malimite_runner.backends import android
from malimite_runner.backends.android import AndroidBackend, REMOTE_FRIDA

APK_DIR = "/data/app/~~a==/io.malimite.agent-b=="
AGENT_LIB = shlex.quote(f"{APK_DIR}/lib/x86_64/libfrida-server.so")
SHA = "ab" * 32


def status_line(frida):
    return "I MalimiteAgent: MALIMITE_AGENT " + json.dumps({"vpn": {"active": False}, "frida": frida})


class _Device(AndroidBackend):
    """adbd runs as root. No frida-server runs until one is started."""

    def __init__(self, frida, remote_sha="", running="", **kw):
        super().__init__(**kw)
        self.frida, self.remote_sha, self.running = frida, remote_sha, running
        self.calls: list[str] = []

    def _dev(self, serial, *args, timeout=60.0):
        cmd = " ".join(str(a) for a in args)
        self.calls.append(cmd)
        if cmd == "shell id":
            return 0, "uid=0(root)"
        if cmd == "shell getprop":
            return 0, "[ro.product.cpu.abi]: [x86_64]\n"
        if cmd == f"shell pm path {android.AGENT_PACKAGE}":
            return 0, f"package:{APK_DIR}/base.apk\n"
        if cmd.startswith("logcat -d"):
            return 0, status_line(self.frida)
        if cmd.startswith(f"shell sha256sum {AGENT_LIB}"):
            return 0, f"{SHA}  {AGENT_LIB}\n"
        if cmd.startswith(f"shell sha256sum {REMOTE_FRIDA}"):
            return 0, f"{self.remote_sha}  {REMOTE_FRIDA}\n" if self.remote_sha else ""
        if cmd.startswith("shell pidof"):
            return 0, self.running
        if "-l 127.0.0.1" in cmd:
            self.running = "333"
        return 0, ""


BUNDLED = {"abi": "x86_64", "version": "16.5.1", "path": "/data/local/tmp/evil; reboot", "running": False}


@patch("malimite_runner.backends.android.frida_client_version", lambda: "16.5.1")
@patch("malimite_runner.backends.android.time.sleep", lambda _s: None)
class AgentFridaTests(unittest.TestCase):
    def test_matching_agent_binary_is_copied_from_its_install_dir_and_started_as_root(self):
        dev = _Device(BUNDLED)
        dev._root_mode("emu-1")
        dev._ensure_frida_server("emu-1")
        # The path comes from `pm path`, never from the status line any app can write to logcat.
        self.assertIn(f"shell cp {AGENT_LIB} {REMOTE_FRIDA}", dev.calls)
        self.assertFalse(any("evil" in c for c in dev.calls))
        self.assertFalse(any(c.startswith("push") for c in dev.calls))
        self.assertEqual(dev.running, "333")

    def test_same_binary_already_running_is_kept(self):
        dev = _Device(BUNDLED, remote_sha=SHA, running="812")
        dev._ensure_frida_server("emu-1")
        self.assertFalse(any(c.startswith(("shell cp", "shell kill")) or "-l 127.0.0.1" in c for c in dev.calls))

    def test_version_mismatch_falls_back_with_a_reason(self):
        dev = _Device(dict(BUNDLED, version="17.5.2"))
        with self.assertLogs("malimite_runner", "INFO") as logs:
            dev._ensure_frida_server("emu-1")
        self.assertFalse(any(c.startswith("shell cp") or "-l 127.0.0.1" in c for c in dev.calls))
        self.assertIn("bundles frida-server 17.5.2 but the runner's frida module is 16.5.1", "\n".join(logs.output))

    def test_preflight_names_the_source_or_the_reason(self):
        info = _Device(BUNDLED).device_info("emu-1")
        self.assertEqual(info["frida_server_binary"], "frida-server 16.5.1 from Malimite Agent")
        info = _Device(dict(BUNDLED, version="17.5.2")).device_info("emu-1")
        self.assertIsNone(info["frida_server_binary"])
        self.assertIn("17.5.2", info["frida_server_binary_error"])

    def test_agent_without_bundle_and_external_mode(self):
        dev = _Device(None)
        self.assertEqual(dev._agent_frida("emu-1"), (None, "this Malimite Agent build has no bundled frida-server"))
        ext = _Device(BUNDLED, external_port=4321)
        ext.device_info("emu-1")
        self.assertFalse(any("pm path" in c for c in ext.calls))  # the operator runs frida-server; the agent is not asked


if __name__ == "__main__":
    unittest.main()
