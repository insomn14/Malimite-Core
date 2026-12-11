"""Managed mode without MALIMITE_FRIDA_SERVER: the frida-server bundled in (or downloaded by) Malimite Agent."""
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

    def __init__(self, frida, remote_sha="", running="", real_version="16.5.1", listen=27042, **kw):
        super().__init__(**kw)
        self.frida, self.remote_sha, self.running, self.real_version = frida, remote_sha, running, real_version
        self.listen = listen  # the port the running frida-server listens on
        self.calls: list[str] = []

    def _dev(self, serial, *args, timeout=60.0, input=None):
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
        if cmd == f"shell {android.AGENT_FRIDA_DOWNLOADED} --version":
            return 0, self.real_version + "\n"
        if cmd.startswith(f"shell sha256sum {android.AGENT_FRIDA_DOWNLOADED}"):
            return 0, f"{SHA}  {android.AGENT_FRIDA_DOWNLOADED}\n"
        if cmd.startswith(f"shell sha256sum {AGENT_LIB}"):
            return 0, f"{SHA}  {AGENT_LIB}\n"
        if cmd.startswith(f"shell sha256sum {REMOTE_FRIDA}"):
            return 0, f"{self.remote_sha}  {REMOTE_FRIDA}\n" if self.remote_sha else ""
        if cmd == "shell cat /proc/net/tcp /proc/net/tcp6":
            return 0, ("  sl  local_address rem_address   st\n"
                       f"   0: 0100007F:{self.listen:04X} 00000000:0000 0A 00000000:00000000\n" if self.running else "")
        if cmd.startswith("shell pidof"):
            return 0, self.running
        if "-l 127.0.0.1" in cmd:
            self.running = "333"
        return 0, ""


BUNDLED = {"abi": "x86_64", "version": "16.5.1", "path": "/data/local/tmp/evil; reboot", "running": False}


@patch("malimite_runner.frida_pool.available", lambda: {"16.5.1": "/pool/16.5.1/bin/python"})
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

    def test_same_binary_this_runner_started_is_kept(self):
        dev = _Device(BUNDLED, remote_sha=SHA, running="812")
        dev._started["emu-1"] = ("812", "tok", False)
        dev._ensure_frida_server("emu-1")
        self.assertFalse(any(c.startswith(("shell cp", "shell kill")) or "-l 127.0.0.1" in c for c in dev.calls))
        self.assertEqual(dev._started["emu-1"], ("812", "tok", False))

    def test_same_binary_started_by_someone_else_is_restarted_since_its_token_is_unknown(self):
        dev = _Device(BUNDLED, remote_sha=SHA, running="812")
        dev._ensure_frida_server("emu-1")
        self.assertIn("shell kill -9 812", dev.calls)
        self.assertEqual(dev._started["emu-1"][0], "333")

    def test_any_agent_version_is_used_and_remembered_for_the_client_choice(self):
        dev = _Device(dict(BUNDLED, version="17.5.2"))
        dev._root_mode("emu-1")
        dev._ensure_frida_server("emu-1")
        self.assertIn(f"shell cp {AGENT_LIB} {REMOTE_FRIDA}", dev.calls)
        self.assertEqual(dev._server_version["emu-1"], "17.5.2")

    def test_preflight_names_the_source_and_the_client(self):
        info = _Device(BUNDLED).device_info("emu-1")
        self.assertEqual(info["frida_server_binary"], "frida-server 16.5.1 from Malimite Agent")
        self.assertEqual((info["frida_client"], info["frida_client_status"]), ("16.5.1", "available"))
        info = _Device(dict(BUNDLED, version="17.5.2")).device_info("emu-1")  # the pool has no 17.5.2
        self.assertEqual(info["frida_server_binary"], "frida-server 17.5.2 from Malimite Agent")
        self.assertEqual((info["frida_client"], info["frida_match"], info["frida_client_status"]),
                         ("none", False, "missing"))
        info = _Device(dict(BUNDLED, version="17.5.2; reboot")).device_info("emu-1")
        self.assertIsNone(info["frida_server_binary"])
        self.assertIn("not a release version", info["frida_server_binary_error"])

    def test_downloaded_frida_server_wins_and_its_real_version_is_checked_as_root(self):
        downloaded = dict(BUNDLED, downloaded=True, source="Florida<script>")
        dev = _Device(downloaded)
        path, note = dev._agent_frida("emu-1")
        self.assertEqual(path, android.AGENT_FRIDA_DOWNLOADED)  # a fixed path, not the forged one in the status line
        self.assertEqual(note, "frida-server 16.5.1 from Malimite Agent (Floridascript)")
        dev._root_mode("emu-1")
        dev._ensure_frida_server("emu-1")
        self.assertIn(f"shell cp {android.AGENT_FRIDA_DOWNLOADED} {REMOTE_FRIDA}", dev.calls)
        # A forged status line claims 16.5.1, the binary itself says otherwise: nothing is started.
        liar = _Device(downloaded, real_version="17.5.2")
        liar._root_mode("emu-1")
        with self.assertRaisesRegex(RuntimeError, "reports version 17.5.2, but Malimite Agent said 16.5.1"):
            liar._ensure_frida_server("emu-1")
        self.assertFalse(any(c.startswith("shell cp") or "-l 127.0.0.1" in c for c in liar.calls))

    def test_the_port_set_in_the_agent_is_used_to_start_and_forward(self):
        dev = _Device(dict(BUNDLED, port=31337))
        self.assertTrue(dev._agent_frida("emu-1")[1].endswith(" on port 31337"))
        dev._root_mode("emu-1")
        dev._ensure_frida_server("emu-1")
        self.assertTrue(any("-l 127.0.0.1:31337 " in c for c in dev.calls))
        dev._forward("emu-1")
        self.assertIn("forward tcp:27200 tcp:31337", dev.calls)

    def test_a_running_copy_on_another_port_is_restarted(self):
        dev = _Device(dict(BUNDLED, port=31337), remote_sha=SHA, running="812", listen=27042)
        dev._root_mode("emu-1")
        dev._ensure_frida_server("emu-1")
        self.assertIn("shell kill -9 812", dev.calls)
        self.assertTrue(any("-l 127.0.0.1:31337 " in c for c in dev.calls))

    def test_a_port_out_of_range_or_not_a_number_falls_back_to_the_default(self):
        for bad in (80, 70000, "31337", True, None):
            dev = _Device(dict(BUNDLED, port=bad))
            dev._agent_frida("emu-1")
            self.assertEqual(dev._frida_port["emu-1"], 27042, bad)

    def test_agent_without_bundle_and_external_mode(self):
        dev = _Device(None)
        self.assertIn("has no frida-server yet", dev._agent_frida("emu-1")[1])
        ext = _Device(BUNDLED, external_port=4321)
        info = ext.device_info("emu-1")
        # The operator runs frida-server: the agent's is not offered, though its capture modes still are.
        self.assertIsNone(info["frida_server_binary"])
        self.assertFalse(any(c.startswith("shell sha256sum") for c in ext.calls))
        self.assertEqual(info["agent_modes"], ["proxy"])  # BUNDLED reports no modes: an agent before 0.2.0


if __name__ == "__main__":
    unittest.main()
