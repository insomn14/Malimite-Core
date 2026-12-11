"""External frida-server mode: the operator runs frida-server and forwards the port; the runner must
not push, start, forward, or remove anything. Adb calls are recorded instead of executed."""
import unittest

from malimite_runner.backends.android import AndroidBackend
from malimite_runner.config import from_env


class _Recorder(AndroidBackend):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.calls: list[str] = []

    def _run(self, *args, timeout=60.0, input=None):
        self.calls.append(" ".join(str(a) for a in args))
        if "pm" in args:
            return 0, "package:/data/app/x/base.apk"
        return 0, "Success"

    def _dev(self, serial, *args, timeout=60.0, input=None):
        self.calls.append(" ".join(str(a) for a in (serial,) + args))
        if "pm" in args:
            return 0, "package:/data/app/x/base.apk"
        return 0, "Success"


class ExternalModeTests(unittest.TestCase):
    def test_prepare_only_installs_and_never_touches_frida_or_forwards(self):
        b = _Recorder(external_port=4321)
        b.prepare("serial-1", "/tmp/app.apk", "com.example")
        self.assertTrue(any("install" in c for c in b.calls), b.calls)
        for forbidden in ("root", "push", "forward", "pidof", "kill", "sha256sum", "malimite-frida"):
            self.assertFalse(any(forbidden in c for c in b.calls), (forbidden, b.calls))

    def test_reinstall_uninstalls_only_the_package_under_test_before_installing(self):
        b = _Recorder(external_port=4321)
        b.prepare("serial-1", "/tmp/app.apk", "com.example")
        self.assertFalse(any("uninstall" in c for c in b.calls), b.calls)   # off by default
        b.calls.clear()
        b.prepare("serial-1", "/tmp/app.apk", "com.example", start={"skip_if_installed": True})
        self.assertEqual(b.calls, ["serial-1 shell pm path com.example"])
        b.calls.clear()
        b.prepare("serial-1", "/tmp/app.apk", "com.example", start={"reinstall": True})
        self.assertEqual(b.calls[:2], ["serial-1 uninstall com.example", "serial-1 install -r -t /tmp/app.apk"])

    def test_a_signature_mismatch_says_what_happened_and_what_to_do(self):
        b = _Recorder(external_port=4321)
        b._dev = lambda serial, *args, **kw: (1, "Performing Streamed Install\nadb: failed to install /tmp/app.apk: "
                                              "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: Existing package "
                                              "com.example signatures do not match newer version; ignoring!]")
        with self.assertRaises(RuntimeError) as ctx:
            b.prepare("serial-1", "/tmp/app.apk", "com.example")
        self.assertIn("already has com.example signed with a different key", str(ctx.exception))
        self.assertIn("deletes its data on the device", str(ctx.exception))

    def test_unforward_is_a_no_op_in_external_mode(self):
        b = _Recorder(external_port=4321)
        b._ports["serial-1"] = 4321
        b._unforward("serial-1")
        self.assertEqual(b.calls, [])

    def test_managed_mode_still_forwards_and_removes_its_own_forward(self):
        b = _Recorder()
        b._forward("serial-1")
        b._unforward("serial-1")
        self.assertTrue(any("forward tcp:27200 tcp:27042" in c for c in b.calls), b.calls)
        self.assertTrue(any("forward --remove tcp:27200" in c for c in b.calls), b.calls)

    def test_managed_server_port_is_forwarded_to(self):
        b = _Recorder(server_port=27052)
        b._forward("serial-1")
        self.assertTrue(any("forward tcp:27200 tcp:27052" in c for c in b.calls), b.calls)


class ConfigTests(unittest.TestCase):
    def test_frida_server_port_is_read_and_validated(self):
        self.assertEqual(from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_FRIDA_SERVER_PORT": "27052"})
                         .frida_server_port, 27052)
        self.assertIsNone(from_env({"MALIMITE_RUNNER_TOKEN": "t"}).frida_server_port)
        with self.assertRaises(SystemExit):
            from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_FRIDA_SERVER_PORT": "x"})

    def test_frida_port_is_read_and_validated(self):
        cfg = from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_FRIDA_PORT": "4321"})
        self.assertEqual(cfg.frida_port, 4321)
        self.assertIsNone(from_env({"MALIMITE_RUNNER_TOKEN": "t"}).frida_port)

    def test_traffic_mode_defaults_to_proxy_and_rejects_typos(self):
        self.assertEqual(from_env({"MALIMITE_RUNNER_TOKEN": "t"}).traffic_mode, "proxy")
        self.assertEqual(from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_TRAFFIC_MODE": "Tunnel"}).traffic_mode,
                         "tunnel")
        with self.assertRaises(SystemExit):
            from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_TRAFFIC_MODE": "vpn"})
        with self.assertRaises(SystemExit):
            from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_FRIDA_PORT": "http"})
        with self.assertRaises(SystemExit):
            from_env({"MALIMITE_RUNNER_TOKEN": "t", "MALIMITE_FRIDA_PORT": "70000"})


if __name__ == "__main__":
    unittest.main()
