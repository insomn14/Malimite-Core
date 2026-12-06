"""Managed mode replaces frida-server: every running copy is stopped before the new one starts."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from malimite_runner.backends.android import AndroidBackend


class _Device(AndroidBackend):
    """Two old copies run until a kill arrives; the new copy runs once it is started."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.calls: list[str] = []
        self.pids = "111 222"

    def _dev(self, serial, *args, timeout=60.0, input=None):
        cmd = " ".join(str(a) for a in args)
        self.calls.append(cmd)
        if cmd.startswith("shell kill"):
            self.pids = ""
        elif "-l 127.0.0.1" in cmd:
            self.pids = "333"
        elif "pidof" in cmd:
            return 0, self.pids
        elif "sha256sum" in cmd:
            return 0, "0" * 64 + "  /data/local/tmp/malimite-frida-server"
        return 0, ""


class ReplaceFridaServerTests(unittest.TestCase):
    def test_every_old_copy_is_killed_before_the_new_binary_is_pushed(self):
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d) / "frida-server"
            binary.write_bytes(b"new frida-server")
            dev = _Device(frida_server=str(binary))
            with patch("malimite_runner.backends.android.time.sleep"):
                dev._ensure_frida_server("emu-1")
        kills = [c for c in dev.calls if c.startswith("shell kill")]
        self.assertEqual(kills, ["shell kill -9 111 222"])
        push = next(i for i, c in enumerate(dev.calls) if c.startswith("push"))
        self.assertLess(dev.calls.index(kills[0]), push)
        self.assertEqual(dev.pids, "333")

    def test_managed_server_listens_on_the_configured_port(self):
        with tempfile.TemporaryDirectory() as d:
            binary = Path(d) / "frida-server"
            binary.write_bytes(b"new frida-server")
            dev = _Device(frida_server=str(binary), server_port=27052)
            with patch("malimite_runner.backends.android.time.sleep"):
                dev._ensure_frida_server("emu-1")
        self.assertTrue(any("-l 127.0.0.1:27052" in c for c in dev.calls), dev.calls)
        # Its own file and process name, so Malimite Agent's malimite-frida-server on 27042 is left alone.
        self.assertTrue(any(c.startswith("push") and c.endswith("/data/local/tmp/malimite-frida-server-27052")
                            for c in dev.calls), dev.calls)
        self.assertIn("shell pidof malimite-frida-server-27052", dev.calls)


if __name__ == "__main__":
    unittest.main()
