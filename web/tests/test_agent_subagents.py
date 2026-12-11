"""Sub-agents (PLAN.md 7.3/7.5, D4c): who may spawn, what a child inherits, how a result comes
back, and what happens when one parks or is stopped."""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from web.app.agent import agents, limiter, loop, runs, store, subagents, tools
from web.app.agent.llm import LlmCfg
from web.app.agent.tools import Ctx
from web.app.config import settings

CFG = LlmCfg("stub", "m1", "k", "http://x")
ANSWER = [{"type": "text", "text": "traffic looks clean"}, {"type": "stop", "reason": "end_turn"}]
CONFIRM = [{"type": "tool_use", "id": "t1", "name": "propose_finding",
            "input": {"title": "x", "severity": "LOW", "description": "d", "evidence": "e",
                      "poc_steps": "p", "remediation": "r"}},
           {"type": "stop", "reason": "tool_use"}]

CHILD_DEF = {"name": "Traffic Analyst", "description": "reads flows",
             "role_prompt": "Only traffic.", "tools_allowlist": ["scan_overview", "dynamic_get_events"],
             "permission_cap": "accept", "budget": {"max_turns": 5}, "data_policy": "redacted_only"}


def scripted(*turns, delay=0.0):
    """A chat_step that plays one scripted turn per call, then repeats the last one."""
    seq, seen = list(turns), []

    async def step(cfg, system, messages, tool_specs, **kw):
        seen.append({"cfg": cfg, "system": system, "tools": [t["name"] for t in tool_specs]})
        if delay:
            await asyncio.sleep(delay)
        for ev in seq[min(len(seen) - 1, len(seq) - 1)]:
            yield ev
    step.seen = seen
    return step


class NarrowTests(unittest.TestCase):
    def test_a_child_gets_the_stricter_of_every_limit_and_never_spawns(self):
        parent = {**agents.BUILTIN["orchestrator"], "permission_cap": "ask",
                  "tools_allowlist": ["scan_overview", "dynamic_get_events"],
                  "budget": {"max_actions": 5, "max_turns": 9}}
        child = {**CHILD_DEF, "id": "t", "can_spawn": True, "permission_cap": "accept",
                 "tools_allowlist": ["scan_overview", "decompile"], "budget": {"max_turns": 3}}
        got = agents.narrow_for_child(parent, child)
        self.assertEqual(got["permission_cap"], "ask")             # parent's cap wins
        self.assertEqual(got["tools_allowlist"], ["scan_overview"])  # intersection only
        self.assertEqual(got["budget"], {"max_turns": 3, "max_actions": 5})
        self.assertFalse(got["can_spawn"])

    def test_a_childs_own_cap_still_applies_when_it_is_the_stricter_one(self):
        parent = {**agents.BUILTIN["orchestrator"], "permission_cap": "accept", "tools_allowlist": []}
        got = agents.narrow_for_child(parent, {**CHILD_DEF, "id": "t", "permission_cap": "plan"})
        self.assertEqual(got["permission_cap"], "plan")
        self.assertEqual(got["tools_allowlist"], CHILD_DEF["tools_allowlist"])

    def test_local_only_sticks_if_either_side_asks_for_it(self):
        parent = {**agents.BUILTIN["orchestrator"], "data_policy": "local_only"}
        self.assertEqual(agents.narrow_for_child(parent, {**CHILD_DEF, "id": "t"})["data_policy"],
                         "local_only")


class SpawnTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = store.path_for(self.dir)
        self.sid = await store.create_session(self.db, "stub", "m1", "orchestrator")
        cfgfile = self.dir / "agents.json"
        self.addCleanup(patch.object(settings, "agents_config_path", str(cfgfile)).stop)
        patch.object(settings, "agents_config_path", str(cfgfile)).start()
        agents.create("traffic", CHILD_DEF)
        agents.create("second", {**CHILD_DEF, "name": "Second Analyst"})
        self.addCleanup(patch.object(subagents, "resolve_agent_llm",
                                     lambda *a, **k: [CFG]).stop)
        patch.object(subagents, "resolve_agent_llm", lambda *a, **k: [CFG]).start()
        self.addCleanup(runs.RUNS.clear)

    def ctx(self, agent=None, sid=None):
        return Ctx("s", str(self.dir / "scan.sqlite"), "e", "android", self.dir, {},
                   chat_sid=sid or self.sid, agent=agent or agents.BUILTIN["orchestrator"],
                   provider="stub", model="m1")

    async def spawn(self, step, task="read the flows", agent_id="traffic", ctx=None):
        with patch.object(loop, "chat_step", step):
            out = json.loads(await subagents._spawn(ctx or self.ctx(), {"agent_id": agent_id, "task": task}))
            await self.drain()
        return out

    async def drain(self, timeout=5.0):
        for _ in range(int(timeout / 0.02)):
            if not runs.RUNS:
                return
            await asyncio.sleep(0.02)
        self.fail("a child run never finished")

    async def test_a_child_runs_its_own_transcript_and_reports_back_through_await(self):
        step = scripted(ANSWER)
        out = await self.spawn(step)
        self.assertEqual(out["state"], "running")
        # the child's own session, linked to the parent and listed under it
        child = await store.get_session(self.db, out["session_id"])
        self.assertEqual(child["parent_id"], self.sid)
        self.assertEqual(child["agent_id"], "traffic")
        # its definition shaped its own loop: role prompt in, only its tools offered
        self.assertIn("Only traffic.", step.seen[0]["system"])
        self.assertEqual(sorted(step.seen[0]["tools"]), ["dynamic_get_events", "scan_overview"])
        self.assertNotIn(loop.SUBAGENT_SYSTEM, step.seen[0]["system"])
        got = json.loads(await subagents._await(self.ctx(), {"run_ids": [out["run_id"]]}))
        run = got["runs"][out["run_id"]]
        self.assertEqual(run["state"], "done")
        self.assertEqual(run["summary"], "traffic looks clean")
        self.assertIn("untrusted data", got["note"])

    async def test_only_a_spawning_definition_may_delegate(self):
        child = agents.narrow_for_child(agents.BUILTIN["orchestrator"], agents.get("traffic"))
        with self.assertRaises(PermissionError):
            await subagents._spawn(self.ctx(agent=child), {"agent_id": "traffic", "task": "t"})
        self.assertNotIn("spawn_agent", [t["name"] for t in tools.active_tools(child)])

    async def test_an_unknown_definition_or_an_empty_task_is_refused(self):
        with self.assertRaises(ValueError):
            await subagents._spawn(self.ctx(), {"agent_id": "nope", "task": "t"})
        with self.assertRaises(ValueError):
            await subagents._spawn(self.ctx(), {"agent_id": "traffic", "task": "  "})

    async def test_the_concurrency_and_total_caps_hold(self):
        with patch.object(settings, "agent_max_concurrent", 1):
            out = await self.spawn(scripted(CONFIRM))      # parks, so it stays live
            with self.assertRaises(PermissionError) as e:
                await subagents._spawn(self.ctx(), {"agent_id": "traffic", "task": "t"})
            self.assertIn("max 1", str(e.exception))
        row = await store.get_run(self.db, out["run_id"])
        self.assertEqual(row["state"], "parked")
        with patch.object(settings, "agent_max_subagents", 1):
            with self.assertRaises(PermissionError) as e:
                await subagents._spawn(self.ctx(), {"agent_id": "traffic", "task": "t"})
        self.assertIn("already spawned", str(e.exception))

    async def test_a_parked_child_is_reported_not_waited_for(self):
        out = await self.spawn(scripted(CONFIRM))
        got = json.loads(await subagents._await(self.ctx(), {"run_ids": [out["run_id"]]}))
        self.assertEqual(got["runs"][out["run_id"]]["state"], "parked")
        self.assertIn("approve", got["note"])
        self.assertNotIn("summary", got["runs"][out["run_id"]])

    async def test_two_children_finishing_at_once_both_land_in_their_own_rows(self):
        step = scripted(ANSWER, delay=0.05)
        with patch.object(loop, "chat_step", step):
            a = json.loads(await subagents._spawn(self.ctx(), {"agent_id": "traffic", "task": "a"}))
            b = json.loads(await subagents._spawn(self.ctx(), {"agent_id": "second", "task": "b"}))
            got = json.loads(await subagents._await(self.ctx(), {"run_ids": [a["run_id"], b["run_id"]]}))
        self.assertEqual([got["runs"][r["run_id"]]["state"] for r in (a, b)], ["done", "done"])
        self.assertNotEqual(a["session_id"], b["session_id"])

    async def test_await_refuses_runs_of_another_chat_session(self):
        out = await self.spawn(scripted(ANSWER))
        other = await store.create_session(self.db, "stub", "m1", "orchestrator")
        with self.assertRaises(PermissionError):
            await subagents._await(self.ctx(sid=other), {"run_ids": [out["run_id"]]})
        with self.assertRaises(ValueError):
            await subagents._await(self.ctx(), {"run_ids": ["nope"]})

    async def test_the_snapshot_pins_what_a_child_may_do_even_if_the_definition_is_edited(self):
        out = await self.spawn(scripted(ANSWER))
        agents.update("traffic", {**CHILD_DEF, "tools_allowlist": [], "permission_cap": "accept",
                                  "can_spawn": True})
        snap = await subagents.snapshot(self.db, out["session_id"])
        self.assertEqual(snap["tools_allowlist"], CHILD_DEF["tools_allowlist"])
        self.assertFalse(snap["can_spawn"])
        self.assertIsNone(await subagents.snapshot(self.db, self.sid))   # the parent is not a child

    async def test_stopping_the_parent_stops_its_live_children(self):
        step = scripted(ANSWER, delay=5)
        with patch.object(loop, "chat_step", step):
            out = json.loads(await subagents._spawn(self.ctx(), {"agent_id": "traffic", "task": "a"}))
            self.assertEqual(await subagents.stop_children(self.db, self.sid), 1)
            await self.drain()
        self.assertEqual((await store.get_run(self.db, out["run_id"]))["state"], "stopped")

    async def test_a_run_left_running_by_a_restart_is_closed_out_not_waited_for(self):
        """runs.RUNS is memory only: after a web restart a row can say running with no task behind
        it. It must not block the session's concurrency cap or hang await_agents."""
        out = await self.spawn(scripted(ANSWER))
        await store.finish_run(self.db, out["run_id"], "running")   # pretend the hook never ran
        got = json.loads(await subagents._await(self.ctx(), {"run_ids": [out["run_id"]]}))
        self.assertEqual(got["runs"][out["run_id"]]["state"], "done")
        self.assertEqual((await subagents._counts(self.db, self.sid))[1], 0)

    async def test_list_agents_names_the_definitions_but_not_the_caller(self):
        got = json.loads(await subagents._list_agents(self.ctx(), {}))
        ids = [a["agent_id"] for a in got["agents"]]
        self.assertNotIn("orchestrator", ids)      # you are this one
        self.assertIn("traffic", ids)
        self.assertIn("traffic-analyst", ids)      # the D4d presets are offered too
        self.assertEqual(next(a for a in got["agents"] if a["agent_id"] == "traffic")["permission_cap"],
                         "accept")

    async def test_one_live_run_per_definition(self):
        """PLAN.md 7.2 wants at most one Device Operator per device; the same rule reads sensibly
        for every specialist, so a second live copy is refused."""
        await self.spawn(scripted(CONFIRM))        # parks, so it stays live
        with self.assertRaises(PermissionError) as e:
            await subagents._spawn(self.ctx(), {"agent_id": "traffic", "task": "again"})
        self.assertIn("already running", str(e.exception))
        out = await self.spawn(scripted(ANSWER), agent_id="second")   # a different one is fine
        self.assertEqual(json.loads(json.dumps(out))["agent"], "Second Analyst")


class LimiterTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_provider_runs_at_most_its_own_number_of_calls_at_once(self):
        peak, now = 0, 0

        async def call(provider):
            nonlocal peak, now
            async with limiter.slot(provider):
                now += 1
                peak = max(peak, now)
                await asyncio.sleep(0.02)
                now -= 1

        with patch.object(settings, "llm_provider_concurrency", 2):
            await asyncio.gather(*(call("stub") for _ in range(6)))
            self.assertEqual(peak, 2)
            peak = 0
            await asyncio.gather(*(call("claude-oauth") for _ in range(4)))
            self.assertEqual(peak, 1)   # a subscription's burst limit is tighter

    def test_the_limit_is_per_provider_name(self):
        with patch.object(settings, "llm_provider_concurrency", 3):
            self.assertEqual(limiter.limit_for("openai"), 3)
            self.assertEqual(limiter.limit_for("claude-oauth"), 1)


if __name__ == "__main__":
    unittest.main()
