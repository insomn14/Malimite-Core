"""The real frida_worker.py, run by frida_run() in a real venv (python -I) with a stub `frida`; and the client pool."""
import asyncio
import fcntl
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from malimite_runner import frida_pool, frida_worker
from malimite_runner.backends import android
from malimite_runner.backends.base import ProbeSpec

STUB = '''
import os, threading, time
__version__ = "16.5.1"
MODE = os.environ.get("STUB_FRIDA_MODE", "")
class NotSupportedError(Exception): pass
class TimedOutError(Exception): pass
class _Script:
    def __init__(self, s): self.s, self.handlers = s, []
    def on(self, sig, fn): self.handlers.append(fn)
    def load(self):
        assert "makeMalimite(\\"p@1\\"" in self.s.source
        for fn in self.handlers:
            fn({"type": "send", "payload": {"type": "event", "event": {"kind": "detect.root", "probe_id": "p@1",
                "data": {"n": 1}, "stack": [], "thread": None}}}, None)
        print("stray output must not break the protocol")
        if MODE == "crash":
            threading.Thread(target=lambda: (time.sleep(0.2), self.s.fire("process-terminated"))).start()
    def unload(self):
        if MODE == "hang":
            time.sleep(60)
class _Session:
    def __init__(self): self.handlers = []
    def create_script(self, source): self.source = source; return _Script(self)
    def on(self, sig, fn): self.handlers.append(fn)
    def fire(self, reason):
        for fn in self.handlers: fn(reason, None)
    def detach(self): self.fire("application-requested")
class _Device:
    def spawn(self, argv):
        if MODE == "fail": raise RuntimeError("unable to connect to remote frida-server")
        return 42
    def attach(self, pid):
        if MODE == "attach-hang": time.sleep(60)
        if os.environ.get("STUB_FRIDA_ATTACHED"): open(os.environ["STUB_FRIDA_ATTACHED"], "w").write(str(pid))
        return _Session()
    def enumerate_applications(self): raise RuntimeError("enumerate_applications must not be used in attach mode")
    def resume(self, pid): open(os.environ["STUB_FRIDA_RESUMED"], "w").write(str(pid))
class _Manager:
    def add_remote_device(self, address): return _Device()
def get_device_manager(): return _Manager()
'''


def make_venv(root: Path, stub: str = STUB) -> str:
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(root)], check=True)
    [site] = root.glob("lib/python*/site-packages")
    (site / "frida.py").write_text(stub)
    return str(root / "bin" / "python")


def _probe() -> ProbeSpec:
    lib, body = "function makeMalimite() {}", "send(1);"
    return ProbeSpec(id="p", version="1", sha256=hashlib.sha256((lib + "\n" + body).encode()).hexdigest(),
                     lib=lib, body=body)


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pool = Path(cls.tmp.name) / "pool"
        cls.python = make_venv(cls.pool / "16.5.1")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()


class WorkerProcessTests(_Base):
    def setUp(self):
        self.resumed = Path(self.tmp.name) / "resumed"
        self.resumed.unlink(missing_ok=True)
        self.env = patch.dict(os.environ, {"STUB_FRIDA_MODE": "", "STUB_FRIDA_RESUMED": str(self.resumed)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.events, self.ended, self.cleanup = [], [], MagicMock()
        self.done = threading.Event()

    def _on_end(self, reason):
        self.ended.append(reason)
        self.done.set()

    def _run(self):
        return android.frida_run("127.0.0.1:40001", "com.example", [_probe()], self.events.append, self._on_end,
                                 None, self.cleanup, python=self.python)

    def test_start_relays_events_resumes_and_stop_ends_once(self):
        with self.assertLogs("malimite_runner", "INFO") as logs:
            run = self._run()
            self.assertEqual(self.resumed.read_text(), "42")
            self.assertEqual([(e["kind"], e["source"], e["data"]) for e in self.events],
                             [("detect.root", "frida", {"n": 1})])
            run.stop()
            run.stop()
        self.assertIsNotNone(run._proc.poll())
        self.cleanup.assert_called_once()
        self.assertEqual(self.ended, [None])
        self.assertIn("stray output must not break the protocol", "\n".join(logs.output))  # stderr is logged

    def test_the_app_dying_ends_the_run_with_the_reason(self):
        os.environ["STUB_FRIDA_MODE"] = "crash"
        run = self._run()
        self.assertTrue(self.done.wait(10))
        self.assertEqual(self.ended, ["detached: process-terminated"])
        run.stop()  # still safe, and still cleans up
        self.cleanup.assert_called_once()
        self.assertEqual(self.ended, ["detached: process-terminated"])

    def test_a_failed_start_raises_the_worker_error(self):
        os.environ["STUB_FRIDA_MODE"] = "fail"
        with self.assertRaisesRegex(RuntimeError, "unable to connect to remote frida-server"):
            self._run()
        self.cleanup.assert_not_called()
        time.sleep(0.3)  # the reader thread sees the worker's exit after frida_run raised
        self.assertEqual(self.ended, [])  # a start that failed is reported by the exception only

    def test_a_failing_event_consumer_does_not_stop_the_reader(self):
        calls = []
        def emit(ev):
            calls.append(ev)
            raise ValueError("consumer bug")
        run = android.frida_run("127.0.0.1:40001", "com.example", [_probe()], emit, self._on_end, None,
                                self.cleanup, python=self.python)
        self.assertEqual(len(calls), 1)
        run.stop()  # the reader still saw the worker's end: stop finishes and ends once
        self.assertEqual(self.ended, [None])

    def test_attach_mode_finds_the_pid_without_frida_and_never_lists_apps(self):
        attached = Path(self.tmp.name) / "attached"
        os.environ["STUB_FRIDA_ATTACHED"] = str(attached)
        self.addCleanup(os.environ.pop, "STUB_FRIDA_ATTACHED", None)
        pids = iter([None, None, 4321, 4321])
        with patch.object(android.time, "sleep"):
            run = android.frida_run("127.0.0.1:40001", "com.example", [_probe()], self.events.append, self._on_end,
                                    None, self.cleanup, python=self.python, spawn=False, find_pid=lambda: next(pids))
        self.assertEqual(attached.read_text(), "4321")
        self.assertFalse(self.resumed.exists())  # attached, not spawned: nothing to resume
        states = [e["data"]["state"] for e in self.events if e["kind"] == "runner.launch"]
        self.assertEqual(states, ["attaching", "waiting", "attached"])  # attached: only once the probes are loaded
        attached_ev = [e for e in self.events if e["kind"] == "runner.launch"][-1]
        self.assertEqual(attached_ev["data"]["pid"], 4321)
        self.assertEqual(attached_ev["data"]["notes"], ["Probes are active: exercise the app now."])
        run.stop()

    def test_spawn_mode_sends_no_attached_event(self):
        run = self._run()
        self.assertEqual([e for e in self.events if e["kind"] == "runner.launch"], [])
        run.stop()

    def test_a_stop_while_waiting_for_the_app_cancels_the_wait(self):
        cancel = threading.Event()
        threading.Timer(0.3, cancel.set).start()
        t = time.monotonic()
        with self.assertRaises(android.Cancelled):
            android.wait_for_pid("com.example", lambda: None, self.events.append, wait=60, cancel=cancel)
        self.assertLess(time.monotonic() - t, 1.5)

    def test_a_stop_while_the_attach_hangs_kills_the_worker(self):
        os.environ["STUB_FRIDA_MODE"] = "attach-hang"
        cancel = threading.Event()
        threading.Timer(0.5, cancel.set).start()
        procs = []
        real = android.subprocess.Popen
        def popen(*a, **kw):
            procs.append(real(*a, **kw))
            return procs[-1]
        t = time.monotonic()
        with patch.object(android.subprocess, "Popen", popen), patch.object(android, "ATTACH_SETTLE", 0), \
                self.assertRaises(android.Cancelled):
            android.frida_run("127.0.0.1:40001", "com.example", [_probe()], self.events.append, self._on_end,
                              None, self.cleanup, python=self.python, spawn=False, find_pid=lambda: 4321,
                              cancel=cancel)
        self.assertLess(time.monotonic() - t, 2.5)
        self.assertIsNotNone(procs[0].poll())  # the worker stuck in attach is gone
        self.assertEqual(self.ended, [])  # a start that never finished is reported by the exception only

    def test_a_hung_unload_ends_the_worker_by_itself_within_the_detach_wait(self):
        # Unloading the probes from a live, attached app can block (reverting Java hooks). The worker gives
        # unload + detach DETACH_WAIT, then exits on its own: the runner neither waits STOP_WAIT nor terminates it.
        os.environ["STUB_FRIDA_MODE"] = "hang"
        run = self._run()
        t = time.monotonic()
        run.stop()
        took = time.monotonic() - t
        self.assertLess(took, android.STOP_WAIT)
        self.assertEqual(run._proc.poll(), 0)  # exited by itself, not by SIGTERM
        self.assertEqual(self.ended, [None])

    def test_attach_mode_gives_up_when_the_app_is_never_opened(self):
        with self.assertRaisesRegex(RuntimeError, "was not opened within"):
            android.wait_for_pid("com.example", lambda: None, self.events.append, wait=0)

    def test_pidof_parsing(self):
        self.assertEqual(android.parse_pidof("4321\n"), 4321)
        self.assertEqual(android.parse_pidof("17 18"), 17)
        self.assertIsNone(android.parse_pidof(""))
        self.assertIsNone(android.parse_pidof("pidof: not found"))

    def test_a_killed_worker_ends_the_run(self):
        run = self._run()
        run._proc.kill()
        self.assertTrue(self.done.wait(10))
        self.assertIn("the Frida worker exited unexpectedly", self.ended[0])

    def test_a_hung_worker_is_terminated_by_its_pid(self):
        os.environ["STUB_FRIDA_MODE"] = "hang"
        run = self._run()
        with patch.object(android, "STOP_WAIT", 0.5):
            t = time.monotonic()
            run.stop()
        self.assertLess(time.monotonic() - t, 5)
        self.assertIsNotNone(run._proc.poll())
        self.assertEqual(self.ended, [None])

    def test_a_tampered_probe_never_reaches_the_worker(self):
        bad = ProbeSpec(id="p", version="1", sha256="0" * 64, lib="x", body="y")
        with patch.object(android.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(RuntimeError, "does not match its pinned hash"):
                android.frida_run("a", "b", [bad], print, print, None, print, python=self.python)
        popen.assert_not_called()


class AttachStopTimingTests(_Base, unittest.IsolatedAsyncioTestCase):
    """A whole stop through the session manager, with the real worker stuck in unload (attach mode) and the device
    side as slow as over the agent bridge: the run's cleanup (tunnel close, force_stop) and the traffic teardown
    (redirect, CA, SOCKS target) take seconds each. Before the fix this was STOP_WAIT 4 s + cleanup in the 8 s
    join, then the teardown after it: about 10 s, with the 'took longer than 8.0s' warning."""
    CLEANUP_S = 3.0
    TEARDOWN_S = 3.0

    async def test_attach_mode_stop_finishes_within_the_stop_timeout(self):
        from malimite_runner.backends.fake import FakeBackend
        from malimite_runner.config import Config
        from malimite_runner.session_manager import STOP_TIMEOUT_S, SessionManager, _Session
        os.environ["STUB_FRIDA_MODE"] = "hang"
        self.addCleanup(os.environ.pop, "STUB_FRIDA_MODE", None)
        backend = FakeBackend(Path(__file__).parent / "fixtures" / "sample-events.jsonl")
        backend.teardown_traffic = lambda serial: time.sleep(self.TEARDOWN_S) or []
        out = []
        mgr = SessionManager(backend, Config(web_url="http://127.0.0.1:1", token="t", workdir=Path(self.tmp.name)),
                             out.append, asyncio.get_running_loop())
        with patch.object(android, "ATTACH_SETTLE", 0):
            run = android.frida_run("127.0.0.1:40001", "com.example", [_probe()], lambda e: None, lambda r: None,
                                    None, lambda: time.sleep(self.CLEANUP_S), python=self.python, spawn=False,
                                    find_pid=lambda: 4321)
        mgr._sessions["s1"] = _Session(session_id="s1", state="running", handle=run, traffic_serial="agent:a1")
        t = time.monotonic()
        with self.assertNoLogs("malimite_runner", "WARNING"):
            await asyncio.to_thread(mgr.stop, "s1")
        took = time.monotonic() - t
        print(f"\nattach-mode stop took {took:.2f} s (STOP_TIMEOUT_S {STOP_TIMEOUT_S})", file=sys.stderr)
        self.assertLess(took, STOP_TIMEOUT_S)
        self.assertEqual([m["state"] for m in out if m.get("type") == "session_state"], ["stopping", "done"])
        self.assertIsNotNone(run._proc.poll())


class PoolTests(_Base):
    def setUp(self):
        self.env = patch.dict(os.environ, {"MALIMITE_FRIDA_CLIENTS": str(self.pool), "MALIMITE_FRIDA_MATCH": "",
                                           "MALIMITE_FRIDA_AUTO_INSTALL": "0"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_available_checks_each_python_and_skips_a_wrong_one(self):
        (self.pool / "17.5.2").mkdir(exist_ok=True)
        (self.pool / "17.5.2" / "bin").mkdir(exist_ok=True)
        if not (self.pool / "17.5.2" / "bin" / "python").exists():
            os.symlink(self.python, self.pool / "17.5.2" / "bin" / "python")  # imports 16.5.1: skipped
        (self.pool / "notes").mkdir(exist_ok=True)
        self.assertEqual(frida_pool.available(), {"16.5.1": self.python})
        self.assertEqual(frida_pool.runner_info(), {"frida_clients": ["16.5.1"], "frida_auto_install": False})

    def test_exact_and_major_matching(self):
        self.assertEqual(frida_pool.resolve("16.5.1"), ("16.5.1", self.python, "exact"))
        self.assertIsNone(frida_pool.resolve("16.7.0"))
        os.environ["MALIMITE_FRIDA_MATCH"] = "major"
        self.assertEqual(frida_pool.resolve("16.7.0"), ("16.5.1", self.python, "major"))
        self.assertIsNone(frida_pool.resolve("17.5.2"))
        events = []
        self.assertEqual(frida_pool.ensure("16.7.0", events.append), self.python)
        self.assertEqual(events[0]["data"], {"state": "ready", "version": "16.5.1", "match": "major"})

    def test_client_info_states(self):
        self.assertEqual(frida_pool.client_info("16.5.1"),
                         {"frida_client": "16.5.1", "frida_match": True, "frida_client_status": "available"})
        self.assertEqual(frida_pool.client_info("17.28.0")["frida_client_status"], "missing")
        self.assertEqual(frida_pool.client_info("none")["frida_client_status"], "no_server")
        # An unreadable version does not block the session (status None); ensure() explains it at start.
        self.assertEqual(frida_pool.client_info("unknown"),
                         {"frida_client": "none", "frida_match": None, "frida_client_status": None})
        os.environ["MALIMITE_FRIDA_AUTO_INSTALL"] = "1"
        self.assertEqual(frida_pool.client_info("17.28.0"),
                         {"frida_client": "17.28.0", "frida_match": True, "frida_client_status": "installable"})

    def test_unknown_version_and_install_off_fail_with_what_to_do(self):
        events = []
        with self.assertRaisesRegex(RuntimeError, "reading it needs root"):
            frida_pool.ensure("unknown", events.append)
        with self.assertRaisesRegex(RuntimeError, "MALIMITE_FRIDA_AUTO_INSTALL=1 or add a venv under .*17.28.0"):
            frida_pool.ensure("17.28.0", events.append)
        self.assertEqual([e["data"]["state"] for e in events], ["failed", "failed"])

    def test_install_validates_locks_renames_and_logs(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["MALIMITE_FRIDA_CLIENTS"] = d
            for bad in ("17.5", "1.2.3; rm -rf /", "../17.5.2", "1.2.3 --index-url x", "\u0661\u0667.5.2",
                        "17.5.2.1"):
                with self.assertRaisesRegex(RuntimeError, "not a Frida release version"):
                    frida_pool.install(bad)

            def build(venv: Path, version: str):
                lock = Path(d) / f".install-{version}.lock"
                with open(lock) as fh:  # held by install() while it builds
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                make_venv(venv, STUB.replace("16.5.1", version))
                return [{"wheel": f"frida-{version}-cp37-abi3-x.whl", "record_sha256": "ab" * 32}]

            with patch.object(frida_pool, "_build", side_effect=build):
                python = frida_pool.install("16.6.0")
                self.assertEqual(frida_pool.install("16.6.0"), python)  # the second call reuses it
            self.assertEqual(python, str(Path(d) / "16.6.0" / "bin" / "python"))
            self.assertEqual(frida_pool.available(), {"16.6.0": python})
            with patch.object(frida_pool, "_build", side_effect=RuntimeError("no wheel for this platform")):
                with self.assertRaisesRegex(RuntimeError, "Installing the Frida client 16.7.0 failed: no wheel"):
                    frida_pool.install("16.7.0")
            self.assertEqual(sorted(p.name for p in Path(d).iterdir() if not p.name.startswith(".install-")),
                             ["16.6.0", "install.log"])  # the failed temp dir is gone
            log = [json.loads(line) for line in (Path(d) / "install.log").read_text().splitlines()]
            self.assertEqual([(e["version"], e["ok"]) for e in log], [("16.6.0", True), ("16.7.0", False)])
            self.assertEqual(log[0]["wheels"][0]["wheel"], "frida-16.6.0-cp37-abi3-x.whl")

    def test_a_version_with_a_trailing_newline_is_the_clean_version(self):
        # A phone's status line could carry "16.5.1\n": it must reach neither a path nor pip as is.
        self.assertEqual(frida_pool.resolve("16.5.1\n"), ("16.5.1", self.python, "exact"))
        self.assertEqual(frida_pool.client_info(" 16.5.1\n")["frida_client_status"], "available")
        self.assertIsNone(frida_pool.VERSION_RE.fullmatch("16.5.1\n"))

    def test_install_env_ignores_extra_indexes(self):
        with patch.dict(os.environ, {"PIP_EXTRA_INDEX_URL": "https://evil.example/simple",
                                     "UV_EXTRA_INDEX_URL": "https://evil.example/simple", "PATH": "/usr/bin"}):
            env = frida_pool._env()
        self.assertNotIn("PIP_EXTRA_INDEX_URL", env)
        self.assertNotIn("UV_EXTRA_INDEX_URL", env)
        self.assertEqual((env["PIP_CONFIG_FILE"], env["UV_NO_CONFIG"], env["PATH"]), (os.devnull, "1", "/usr/bin"))

    def test_a_broken_entry_is_checked_again_after_the_ttl(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"MALIMITE_FRIDA_CLIENTS": d}):
            (Path(d) / "16.9.9" / "bin").mkdir(parents=True)
            (Path(d) / "16.9.9" / "bin" / "python").write_text("")  # not runnable yet
            self.assertEqual(frida_pool.available(), {})
            (Path(d) / "16.9.9" / "bin" / "python").unlink()
            make_venv(Path(d) / "16.9.9", STUB.replace("16.5.1", "16.9.9"))  # the venv is finished
            self.assertEqual(frida_pool.available(), {})  # still cached as broken
            with patch.object(frida_pool, "NEGATIVE_TTL", -1):
                self.assertEqual(sorted(frida_pool.available()), ["16.9.9"])

    def test_ensure_installs_when_allowed(self):
        os.environ["MALIMITE_FRIDA_AUTO_INSTALL"] = "1"
        events = []
        with patch.object(frida_pool, "install", return_value="/new/python") as install:
            self.assertEqual(frida_pool.ensure("17.28.0", events.append), "/new/python")
        install.assert_called_once_with("17.28.0")
        self.assertEqual([e["data"]["state"] for e in events], ["installing", "ready"])
        with patch.object(frida_pool, "install", side_effect=RuntimeError("Installing ... failed: offline")):
            with self.assertRaisesRegex(RuntimeError, "offline"):
                frida_pool.ensure("17.28.0", events.append)
        self.assertEqual(events[-1]["data"]["state"], "failed")
        self.assertIn("offline", events[-1]["data"]["error"])


class FridaLogcatTests(unittest.TestCase):
    def test_combined_script_includes_logcat_only_when_requested_and_handler_emits_log_line(self):
        script_off = frida_worker.combined_script(
            [{"id": "p1", "version": "1.0.0", "lib": "var x = 1;", "body": "send(1);", "params": {}}],
            capture_logcat=False,
        )
        self.assertNotIn("android.util.Log", script_off)
        script_on = frida_worker.combined_script(
            [{"id": "p1", "version": "1.0.0", "lib": "var x = 1;", "body": "send(1);", "params": {}}],
            capture_logcat=True,
        )
        self.assertIn("android.util.Log", script_on)
        self.assertIn("__android_log_write", script_on)

        seen = []
        h = frida_worker.message_handler(seen.append)
        h({"type": "send", "payload": {"type": "logcat", "data": {
            "level": "e", "tag": "KromAuth", "pid": 42, "tid": 99, "message": "token=abc"}}}, None)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["source"], "logcat")
        self.assertEqual(seen[0]["kind"], "log.line")
        self.assertEqual(seen[0]["data"]["level"], "E")
        self.assertEqual(seen[0]["data"]["tag"], "KromAuth")
        self.assertEqual(seen[0]["severity_hint"], "LOW")


if __name__ == "__main__":
    unittest.main()
