"""SessionManager with FakeBackend: states, sequence numbers, acks, replay after reconnect, pause,
stop, and refusal of a probe whose source does not match its pinned hash."""
import asyncio
import hashlib
import unittest
from pathlib import Path

from malimite_runner.backends.base import ProbeSpec
from malimite_runner.backends.fake import FakeBackend
from malimite_runner.config import Config
from malimite_runner.session_manager import SessionManager, _Session

FIXTURE = Path(__file__).parent / "fixtures" / "sample-events.jsonl"
LIB = "function makeMalimite() {}"
BODY = "Java.perform(function () {});"
SOURCE = LIB + "\n" + BODY
SHA = hashlib.sha256(SOURCE.encode("utf-8")).hexdigest()


def _cfg():
    return Config(web_url="http://127.0.0.1:1", token="t", workdir=Path("/tmp/malimite-runner-test"))


def _start_cmd(sha=SHA, body=BODY):
    return {"type": "command", "op": "start", "session_id": "s1", "serial": "fake-0",
            "package": "com.example", "apk_path": "/x", "apk_sha256": "",
            "probes": [{"id": "android.crypto.cipher-trace", "version": "1.0.0", "sha256": sha,
                        "lib": LIB, "body": body, "params": {}}]}


class SessionManagerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.out = []
        # A small delay keeps the replay from finishing before start() reports "running" (instant replay raced).
        self.backend = FakeBackend(FIXTURE, delay_s=0.02)
        self.mgr = SessionManager(self.backend, _cfg(), self.out.append, asyncio.get_running_loop())
        # Skip the real APK download: the fake backend does not need a file.
        self.mgr._fetch_apk = lambda sess, cmd: Path("/dev/null")

    async def _settle(self, timeout=2.0):
        for _ in range(int(timeout / 0.02)):
            await asyncio.sleep(0.02)
            if any(m.get("state") in ("done", "error") for m in self.out if m.get("type") == "session_state"):
                await asyncio.sleep(0.05)
                return

    async def test_start_runs_to_done_with_numbered_events(self):
        await self.mgr.handle_command(_start_cmd())
        await self._settle()
        states = [m["state"] for m in self.out if m.get("type") == "session_state"]
        self.assertEqual(states, ["preparing", "running", "done"])
        events = [m["event"] for m in self.out if m.get("type") == "event"]
        self.assertEqual([e["seq"] for e in events], [1, 2, 3, 4])
        self.assertTrue(all(e["session_id"] == "s1" for e in events))
        self.assertEqual(events[1]["probe_id"], "android.crypto.cipher-trace@1.0.0")  # from the fixture
        self.assertEqual([p[:3] for p in self.backend.prepared], [("fake-0", "/dev/null", "com.example")])

    async def test_pinned_hash_mismatch_is_refused_before_any_device_call(self):
        await self.mgr.handle_command(_start_cmd(sha="0" * 64))
        states = [m for m in self.out if m.get("type") == "session_state"]
        self.assertEqual(states[-1]["state"], "error")
        self.assertIn("pinned hash", states[-1]["error"])
        self.assertEqual(self.backend.prepared, [])

    async def test_bypass_probe_is_refused_without_the_human_confirmation(self):
        cmd = _start_cmd()
        cmd["probes"][0]["intrusiveness"] = "bypass"  # command does not carry bypass_confirmed
        await self.mgr.handle_command(cmd)
        states = [m for m in self.out if m.get("type") == "session_state"]
        self.assertEqual(states[-1]["state"], "error")
        self.assertIn("bypass", states[-1]["error"])
        self.assertEqual(self.backend.prepared, [])

    async def test_bypass_probe_loads_when_the_confirmation_is_present(self):
        cmd = _start_cmd()
        cmd["probes"][0]["intrusiveness"] = "bypass"
        cmd["bypass_confirmed"] = True
        await self.mgr.handle_command(cmd)
        await self._settle()
        states = [m["state"] for m in self.out if m.get("type") == "session_state"]
        self.assertEqual(states, ["preparing", "running", "done"])

    async def test_ack_clears_pending_and_replay_resends_the_rest(self):
        self.backend = FakeBackend(FIXTURE, delay_s=0.0)
        self.mgr._backend = self.backend
        await self.mgr.handle_command(_start_cmd())
        await self._settle()
        self.mgr.ack("s1", 1)
        self.mgr.ack("s1", 2)
        replay = self.mgr.replay_messages()
        event_seqs = [m["event"]["seq"] for m in replay if m["type"] == "event"]
        self.assertEqual(event_seqs, [3, 4])
        self.assertEqual([m["state"] for m in replay if m["type"] == "session_state"], ["done"])

    def _live_session(self, sid="s1"):
        """A session in `running` without a device run, so the test controls every event."""
        self.mgr._sessions[sid] = _Session(session_id=sid, state="running")

    async def test_pause_drops_events_and_reports_the_count_on_resume(self):
        self._live_session()
        self.mgr._set_paused("s1", True)
        self.mgr._on_raw_event("s1", {"kind": "crypto.cipher.init", "data": {"algorithm": "AES"}})
        self.mgr._on_raw_event("s1", {"kind": "crypto.cipher.init", "data": {"algorithm": "DES"}})
        self.assertEqual([m for m in self.out if m.get("type") == "event"], [])
        self.mgr._set_paused("s1", False)
        last = [m["event"] for m in self.out if m.get("type") == "event"][-1]
        self.assertEqual(last["kind"], "runner.dropped")
        self.assertEqual(last["data"], {"count": 2, "reason": "paused"})

    async def test_stop_is_idempotent_and_final(self):
        self._live_session()
        self.mgr.stop("s1")
        self.mgr.stop("s1")
        states = [m["state"] for m in self.out if m.get("type") == "session_state"]
        self.assertEqual(states, ["stopping", "done"])

    async def test_rate_limit_drop_count_is_reported_before_the_next_event(self):
        self._live_session()
        self.mgr._on_raw_event("s1", {"kind": "net.http", "data": {"host": "a"}, "dropped_before": 7})
        kinds = [m["event"]["kind"] for m in self.out if m.get("type") == "event"]
        self.assertEqual(kinds, ["runner.dropped", "net.http"])
        self.assertEqual(self.out[-2]["event"]["data"], {"count": 7, "reason": "rate_limit"})

    async def test_invalid_event_from_a_probe_is_not_sent(self):
        self._live_session()
        before = len([m for m in self.out if m.get("type") == "event"])
        self.mgr._on_raw_event("s1", {"kind": "storage.prefs.write", "data": {"key": "SECRET"}})
        after = len([m for m in self.out if m.get("type") == "event"])
        self.assertEqual(before, after)

    async def test_app_detach_pauses_session_and_reattach_resumes_with_new_run(self):
        runs = []
        opened = []

        class StubHandle:
            def stop(self): pass
            def kill(self): pass

        def fake_open(serial, package, probes, emit, on_end, cancel=None):
            h = StubHandle()
            runs.append(on_end)
            opened.append((serial, package, len(probes)))
            return h

        self.backend.open_run = fake_open
        self.backend.prepare = lambda *a, **kw: None
        await self.mgr.handle_command(_start_cmd())
        self.assertEqual(len(runs), 1)
        self.assertEqual(self.mgr._sessions["s1"].state, "running")

        self.mgr._on_run_end("s1", "detached: process-terminated")
        self.assertEqual(self.mgr._sessions["s1"].state, "paused")
        launch_evs = [m["event"] for m in self.out if m.get("type") == "event" and m["event"]["kind"] == "runner.launch"]
        self.assertEqual(launch_evs[-1]["data"]["state"], "detached")

        await self.mgr.handle_command({"type": "command", "op": "reattach", "session_id": "s1"})
        self.assertEqual(len(runs), 2)
        self.assertEqual(self.mgr._sessions["s1"].state, "running")

    async def test_ui_rpc_executes_dump_and_act_and_reports_out_of_scope(self):
        self._live_session()
        self.mgr._sessions["s1"].serial = "fake-0"
        self.mgr._sessions["s1"].package = "com.example"
        await self.mgr.handle_command({
            "type": "command", "op": "ui_rpc", "session_id": "s1",
            "request_id": "req-1", "method": "ui_dump", "params": {},
        })
        res1 = [m for m in self.out if m.get("type") == "rpc_result"][-1]
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["request_id"], "req-1")
        self.assertTrue(res1["data"]["in_scope"])

        self.backend.ui_foreground = "com.other"
        await self.mgr.handle_command({
            "type": "command", "op": "ui_rpc", "session_id": "s1",
            "request_id": "req-2", "method": "ui_act", "params": {"action": "tap", "x": 1, "y": 2},
        })
        res2 = [m for m in self.out if m.get("type") == "rpc_result"][-1]
        self.assertFalse(res2["ok"])
        self.assertIn("out_of_scope", res2["error"])

    async def test_fsdiff_and_screenshots_emit_artifacts_and_events(self):
        self.backend.fake_fs = {"prefs.xml": (10, 1)}

        class SlowHandle:
            def stop(self): pass

        def open_and_hold(serial, package, probes, emit, on_end, cancel=None):
            return SlowHandle()

        self.backend.open_run = open_and_hold
        self.backend.prepare = lambda *a, **kw: None
        cmd = _start_cmd()
        cmd["fsdiff"] = {"enabled": True}
        cmd["screenshots"] = {"enabled": True}
        await self.mgr.handle_command(cmd)
        # Simulate new file written during run before stop
        self.backend.fake_fs = {"prefs.xml": (20, 2), "token.db": (512, 3)}
        self.mgr.stop("s1")
        await asyncio.sleep(0.05)
        arts = [m for m in self.out if m.get("type") == "artifact" and m.get("kind") == "fsdiff"]
        self.assertEqual(len(arts), 1)
        evs = [m["event"] for m in self.out if m.get("type") == "event" and m["event"]["kind"] == "storage.fsdiff.summary"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["data"]["created"], ["token.db"])
        self.assertEqual(evs[0]["data"]["modified_count"], 1)

    async def test_reload_probes_swaps_handle_and_refuses_bad_hash(self):
        opened_probes = []
        killed = []

        class SlowHandle:
            def __init__(self, idx): self.idx = idx
            def send(self, msg): pass
            def kill(self): killed.append(self.idx)
            def stop(self): killed.append(self.idx)

        def open_and_hold(serial, package, probes, emit, on_end, cancel=None):
            opened_probes.append([p.id for p in probes])
            return SlowHandle(len(opened_probes))

        self.backend.open_run = open_and_hold
        self.backend.prepare = lambda *a, **kw: None
        cmd = _start_cmd()
        await self.mgr.handle_command(cmd)
        self.assertEqual(opened_probes, [["android.crypto.cipher-trace"]])

        p1 = _start_cmd()["probes"][0]
        p2 = _start_cmd()["probes"][0]
        p2["id"] = "android.storage.prefs-write"
        await self.mgr.handle_command({
            "type": "command", "op": "reload_probes", "session_id": "s1",
            "probes": [p1, p2],
        })
        self.assertEqual(killed, [1])
        self.assertEqual(opened_probes[-1], ["android.crypto.cipher-trace", "android.storage.prefs-write"])
        self.assertEqual(self.mgr._sessions["s1"].state, "running")

        bad = _start_cmd(sha="0" * 64)["probes"][0]
        await self.mgr.handle_command({
            "type": "command", "op": "reload_probes", "session_id": "s1",
            "probes": [bad],
        })
        refused = [m for m in self.out if m.get("type") == "event" and (m["event"].get("data") or {}).get("state") == "reload_refused"]
        self.assertEqual(len(refused), 1)
        self.assertEqual(self.mgr._sessions["s1"].state, "running")

    async def test_agent_bridge_uses_frida_logcat_when_adb_logcat_is_unavailable_and_redacts(self):
        captured = []

        class BridgeLikeHandle:
            def stop(self): pass

        def open_run_with_logcat(serial, package, probes, emit, on_end, cancel=None, capture_logcat=False):
            captured.append(capture_logcat)
            emit({"source": "logcat", "kind": "log.line", "probe_id": None, "thread": "1/2", "stack": [],
                  "data": {"level": "I", "tag": "Auth", "pid": 1, "tid": 2,
                           "message": "Authorization: Bearer supersecret123"}})
            return BridgeLikeHandle()

        self.backend.supports_frida_logcat = True
        self.backend.open_logcat = lambda serial, package, emit: None
        self.backend.open_run = open_run_with_logcat
        self.backend.prepare = lambda *a, **kw: None
        cmd = _start_cmd()
        cmd["logcat"] = {"enabled": True}
        await self.mgr.handle_command(cmd)
        self.assertEqual(captured, [True])
        logs = [m["event"] for m in self.out if m.get("type") == "event" and m["event"].get("source") == "logcat"]
        self.assertEqual(len(logs), 1)
        self.assertNotIn("supersecret123", logs[0]["data"]["message"])
        self.assertIn("[REDACTED]", logs[0]["data"]["message"])

        await self.mgr.handle_command({"type": "command", "op": "reattach", "session_id": "s1"})
        self.assertEqual(captured, [True, True])


if __name__ == "__main__":
    unittest.main()
