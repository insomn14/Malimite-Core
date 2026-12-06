"""Traffic capture inside a session: the proxy starts before the device is pointed at it, flow events
are numbered like any other event, and cleanup runs on every way a session can end."""
import asyncio
import hashlib
import threading
import time
import unittest
from pathlib import Path

from malimite_runner import traffic
from malimite_runner.backends.base import RunHandle
from malimite_runner.backends.fake import FakeBackend
from malimite_runner.config import Config
from malimite_runner.session_manager import SessionManager

FIXTURE = Path(__file__).parent / "fixtures" / "sample-events.jsonl"
LIB, BODY = "function makeMalimite() {}", "Java.perform(function () {});"
SHA = hashlib.sha256((LIB + "\n" + BODY).encode()).hexdigest()


class FakeProxy:
    instances: list = []

    def __init__(self, confdir, socks=False):
        self.confdir, self.port, self.ca_pem = confdir, 18080, confdir / "ca.pem"
        self.socks_port = 18081 if socks else None
        self.started = self.stopped = 0
        self.emit = None
        self.fail_start = False
        FakeProxy.instances.append(self)

    def start(self, emit):
        if self.fail_start:
            raise RuntimeError("mitmdump was not found")
        self.started += 1
        self.emit = emit

    def stop(self):
        self.stopped += 1


def _cmd(traffic_opts=None):
    cmd = {"type": "command", "op": "start", "session_id": "s1", "serial": "fake-0", "package": "com.example",
           "apk_path": "/x", "apk_sha256": "", "probes": [{"id": "android.crypto.cipher-trace", "version": "1.0.0",
           "sha256": SHA, "lib": LIB, "body": BODY, "params": {}}]}
    if traffic_opts is not None:
        cmd["traffic"] = traffic_opts
    return cmd


class TrafficSessionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        FakeProxy.instances = []
        self.out = []
        self.backend = FakeBackend(FIXTURE, delay_s=30)  # the run stays open until we stop it
        cfg = Config(web_url="http://127.0.0.1:1", token="t", workdir=Path("/tmp/malimite-runner-test"))
        self.mgr = SessionManager(self.backend, cfg, self.out.append, asyncio.get_running_loop(), FakeProxy)
        self.mgr._fetch_apk = lambda sess, cmd: Path("/dev/null")

    def states(self):
        return [m["state"] for m in self.out if m.get("type") == "session_state"]

    def kinds(self):
        return [m["event"]["kind"] for m in self.out if m.get("type") == "event"]

    async def test_no_traffic_option_means_no_proxy(self):
        await self.mgr.handle_command(_cmd())
        self.assertEqual(FakeProxy.instances, [])
        self.assertEqual(self.backend.traffic_calls, [])
        self.mgr.stop("s1")

    async def test_the_session_picks_tunnel_or_proxy_mode(self):
        for sid, mode, want in (("s1", "tunnel", 18081), ("s2", "proxy", None), ("s3", "evil", None)):  # evil: default
            await self.mgr.handle_command(dict(_cmd({"enabled": True, "mode": mode}), session_id=sid))
            self.assertEqual(FakeProxy.instances[-1].socks_port, want, mode)

    async def test_a_socks_only_backend_gets_socks_whatever_the_mode(self):
        self.backend.traffic_needs_socks = True
        for sid, mode in (("s1", "proxy"), ("s2", None)):
            await self.mgr.handle_command(dict(_cmd({"enabled": True, "mode": mode}), session_id=sid))
            self.assertEqual(FakeProxy.instances[-1].socks_port, 18081, mode)

    async def test_capture_starts_proxy_then_device_and_cleans_up_on_stop(self):
        await self.mgr.handle_command(_cmd({"enabled": True, "system_ca": True}))
        await asyncio.sleep(0.05)
        proxy = FakeProxy.instances[0]
        self.assertEqual((proxy.started, proxy.stopped), (1, 0))
        self.assertEqual(self.backend.traffic_calls, [("setup", "fake-0", True)])
        self.assertIn("runner.traffic", self.kinds())
        proxy.emit(traffic.flow_to_event({"method": "GET", "scheme": "http", "host": "a.example.com",
                                          "path": "/", "status": 200}))
        await asyncio.sleep(0.05)
        self.assertIn("net.http", self.kinds())
        self.mgr.stop("s1")
        self.assertEqual(proxy.stopped, 1)
        self.assertEqual(self.backend.traffic_calls[-1], ("teardown", "fake-0"))
        self.assertIn("runner.cleanup", self.kinds())
        self.assertEqual(self.states()[-1], "done")

    async def test_failed_device_setup_still_cleans_up_and_ends_in_error(self):
        self.backend.fail_traffic_setup = True
        await self.mgr.handle_command(_cmd({"enabled": True}))
        self.assertEqual(self.states()[-1], "error")
        self.assertEqual(FakeProxy.instances[0].stopped, 1)
        self.assertIn(("teardown", "fake-0"), self.backend.traffic_calls)

    async def test_missing_mitmdump_ends_in_error_and_tears_the_device_down(self):
        class NoMitm(FakeProxy):
            def __init__(self, confdir):
                super().__init__(confdir)
                self.fail_start = True
        self.mgr._proxy_factory = NoMitm
        await self.mgr.handle_command(_cmd({"enabled": True}))
        err = [m for m in self.out if m.get("state") == "error"][-1]
        self.assertIn("mitmdump", err["error"])
        self.assertIn(("teardown", "fake-0"), self.backend.traffic_calls)

    async def test_cleanup_failure_is_reported_loudly(self):
        self.backend.fail_traffic_teardown = ["clear the device proxy: device offline"]
        await self.mgr.handle_command(_cmd({"enabled": True}))
        await asyncio.sleep(0.05)
        self.mgr.stop("s1")
        ev = [m["event"] for m in self.out if m.get("type") == "event" and m["event"]["kind"] == "runner.cleanup"][-1]
        self.assertFalse(ev["data"]["clean"])
        self.assertEqual(ev["severity_hint"], "HIGH")

    async def test_reconcile_cleans_idle_devices_only(self):
        self.assertEqual(self.mgr.reconcile(), ["fake-0"])
        await self.mgr.handle_command(_cmd({"enabled": True}))
        await asyncio.sleep(0.05)
        self.backend.traffic_calls.clear()
        self.assertEqual(self.mgr.reconcile(), [])  # fake-0 has a live capture
        self.assertEqual(self.backend.traffic_calls, [])
        self.mgr.stop("s1")


if __name__ == "__main__":
    unittest.main()


class OwnerTagTests(TrafficSessionTests):
    async def test_flows_and_tls_failures_are_tagged_with_the_owner(self):
        self.backend.uid = 10200
        self.backend.connections = {41000: 1000}   # a system service holds the only connection
        await self.mgr.handle_command(_cmd({"enabled": True}))
        await asyncio.sleep(0.6)
        proxy = FakeProxy.instances[0]
        proxy.emit(traffic.flow_to_event({"method": "GET", "scheme": "http", "host": "a.example.com", "path": "/",
                                          "status": 200}))
        proxy.emit(traffic.tls_failure_event("b.example.com", 443, "x", "client"))
        await asyncio.sleep(0.05)
        owned = [m["event"]["data"].get("app_owned") for m in self.out
                 if m.get("type") == "event" and m["event"]["kind"] in ("net.http", "net.tls.pin")]
        self.assertEqual(owned, [False, False])
        self.mgr._sessions["s1"].tracker._window = 0.3  # let the system connection age out quickly
        self.backend.connections = {41001: 10200}  # now the app opens one
        await asyncio.sleep(0.6)
        proxy.emit(traffic.flow_to_event({"method": "GET", "scheme": "http", "host": "c.example.com", "path": "/"}))
        await asyncio.sleep(0.05)
        last = [m for m in self.out if m.get("type") == "event" and m["event"]["kind"] == "net.http"][-1]
        self.assertIs(last["event"]["data"]["app_owned"], True)
        self.mgr.stop("s1")

    async def test_a_tunnelled_flow_keeps_its_owner_whatever_the_sampler_sees(self):
        self.backend.uid = 10200
        self.backend.connections = {41000: 1000}   # the sampler would say "not the app"
        await self.mgr.handle_command(_cmd({"enabled": True}))
        await asyncio.sleep(0.6)
        ev = traffic.flow_to_event({"method": "GET", "scheme": "http", "host": "a.example.com", "path": "/"})
        ev["data"]["app_owned"] = True  # set by the addon for the SOCKS5 listener
        FakeProxy.instances[0].emit(ev)
        await asyncio.sleep(0.05)
        last = [m for m in self.out if m.get("type") == "event" and m["event"]["kind"] == "net.http"][-1]
        self.assertIs(last["event"]["data"]["app_owned"], True)
        self.mgr.stop("s1")

    async def test_unknown_uid_leaves_the_flag_out(self):
        await self.mgr.handle_command(_cmd({"enabled": True}))  # backend.uid is None
        await asyncio.sleep(0.05)
        FakeProxy.instances[0].emit(traffic.flow_to_event({"method": "GET", "scheme": "http", "host": "a.example.com",
                                                          "path": "/"}))
        await asyncio.sleep(0.05)
        data = [m["event"]["data"] for m in self.out if m.get("type") == "event" and m["event"]["kind"] == "net.http"][0]
        self.assertNotIn("app_owned", data)
        self.mgr.stop("s1")


class HungStopTests(TrafficSessionTests):
    async def test_hung_frida_stop_does_not_leave_the_proxy_or_ca_behind(self):
        import threading
        from malimite_runner import session_manager
        release = threading.Event()
        self.addCleanup(release.set)
        await self.mgr.handle_command(_cmd({"enabled": True, "system_ca": True}))
        await asyncio.sleep(0.05)
        self.mgr._sessions["s1"].handle.stop = lambda: release.wait()  # a wedged unload/detach
        old, session_manager.STOP_TIMEOUT_S = session_manager.STOP_TIMEOUT_S, 0.2
        self.addCleanup(setattr, session_manager, "STOP_TIMEOUT_S", old)
        await asyncio.wait_for(self.mgr.handle_command({"op": "stop", "session_id": "s1"}), 3)
        self.assertEqual(FakeProxy.instances[0].stopped, 1)
        self.assertEqual(self.backend.traffic_calls[-1], ("teardown", "fake-0"))
        self.assertEqual(self.states()[-1], "done")


class StopWhilePreparingTests(unittest.IsolatedAsyncioTestCase):
    """A stop while the session is still preparing (consent, install, waiting for the app in attach mode) ends it at
    once: the wait is cancelled or abandoned, the capture is torn down, and the session ends aborted."""

    async def asyncSetUp(self):
        FakeProxy.instances = []
        self.out = []
        self.backend = FakeBackend(FIXTURE, delay_s=30)
        cfg = Config(web_url="http://127.0.0.1:1", token="t", workdir=Path("/tmp/malimite-runner-test"))
        self.mgr = SessionManager(self.backend, cfg, self.out.append, asyncio.get_running_loop(), FakeProxy)
        self.mgr._fetch_apk = lambda sess, cmd: Path("/dev/null")

    def states(self):
        return [m["state"] for m in self.out if m.get("type") == "session_state"]

    def _waiting(self):
        return any(m.get("type") == "event" and m["event"]["kind"] == "runner.launch"
                   and m["event"]["data"]["state"] == "waiting" for m in self.out)

    async def _start_then_stop(self, cmd, ready=lambda: True):
        start = asyncio.create_task(self.mgr.handle_command(cmd))
        for _ in range(100):
            await asyncio.sleep(0.02)
            if ready():
                break
        self.assertEqual(self.states(), ["preparing"])
        t = time.monotonic()
        await asyncio.wait_for(self.mgr.handle_command({"op": "stop", "session_id": "s1"}), 3)
        await asyncio.wait_for(start, 3)
        return time.monotonic() - t

    async def test_stop_while_waiting_for_the_app_cancels_the_wait_and_tears_down(self):
        self.backend.attach_s = 600  # attach mode: the app is never opened
        took = await self._start_then_stop(_cmd({"enabled": True, "system_ca": True}), self._waiting)
        self.assertLess(took, 2)
        self.assertEqual(self.states(), ["preparing", "stopping", "aborted"])
        end = [m for m in self.out if m.get("state") == "aborted"][0]
        self.assertIn("stopped before the probes were loaded", end["error"])
        self.assertEqual(FakeProxy.instances[0].stopped, 1)
        self.assertEqual(self.backend.traffic_calls[-1], ("teardown", "fake-0"))
        self.assertIsNone(self.mgr._sessions["s1"].handle)

    async def test_stop_during_a_step_that_ignores_cancel_does_not_wait_for_it(self):
        release = threading.Event()
        self.addCleanup(release.set)
        self.backend.prepare = lambda *a, **kw: release.wait()  # e.g. the phone's consent prompt, unanswered
        took = await self._start_then_stop(_cmd())
        self.assertLess(took, 2)
        self.assertEqual(self.states(), ["preparing", "stopping", "aborted"])

    async def test_a_run_that_an_abandoned_step_starts_anyway_is_stopped(self):
        release, stopped = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        class Run(RunHandle):
            def pause(self): pass
            def resume(self): pass
            def stop(self): stopped.set()

        def open_run(*a, **kw):
            release.wait()
            return Run()
        self.backend.open_run = open_run
        await self._start_then_stop(_cmd())
        release.set()
        self.assertTrue(await asyncio.to_thread(stopped.wait, 3))
        self.assertEqual(self.states(), ["preparing", "stopping", "aborted"])

    async def test_attach_mode_says_when_the_probes_are_active(self):
        self.backend.attach_s = 0.05
        await self.mgr.handle_command(_cmd())
        launch = [m["event"]["data"] for m in self.out if m.get("type") == "event"
                  and m["event"]["kind"] == "runner.launch"]
        self.assertEqual([d["state"] for d in launch], ["attaching", "waiting", "attached"])
        self.assertIn("Probes are active", launch[-1]["notes"][0])
        self.assertEqual(self.states(), ["preparing", "running"])
        self.mgr.stop("s1")
        self.assertEqual(self.states()[-1], "done")
