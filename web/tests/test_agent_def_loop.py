"""What an agent definition changes inside the loop (PLAN.md 7.2/7.4, D4b): the role prompt, the
tool set, the turn budget, and the provider fallback chain."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from web.app.agent import agents, loop, store, tools
from web.app.agent.llm import LlmCfg, LlmError
from web.app.agent.tools import Ctx
from web.app.config import settings

PRIMARY = LlmCfg("primary", "m1", "k", "http://x")
SPARE = LlmCfg("spare", "m2", "k", "http://y")
ANSWER = [{"type": "text", "text": "done"}, {"type": "stop", "reason": "end_turn"}]
TOOL = {"type": "tool_use", "id": "t1", "name": "list_classes", "input": {}}

calls: list = []


def scripted(*turns):
    calls.clear()
    it = iter(turns)

    async def step(cfg, system, messages, tool_specs, **kw):
        calls.append({"cfg": cfg, "system": system, "tools": [t["name"] for t in tool_specs]})
        for ev in next(it):
            if isinstance(ev, Exception):
                raise ev
            yield ev
    return step


async def ran(ctx, name, args):
    return True, "<tool_data>[]</tool_data>"


class AgentLoopTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = store.path_for(Path(self.tmp.name))
        self.sid = await store.create_session(self.db, "primary", "m1")

    def _ctx(self, **agent_over):
        agent = {**agents.BUILTIN["orchestrator"], **agent_over}
        return Ctx("s", "/nope", "e", "android", Path(self.tmp.name), {}, agent=agent)

    async def _run(self, ctx, step, fallbacks=()):
        return [e async for e in loop.run_chat(ctx, self.db, self.sid, "hi", PRIMARY,
                                                fallbacks=list(fallbacks), step=step, run=ran)]

    async def test_the_role_prompt_is_appended_under_a_header_that_bounds_it(self):
        await self._run(self._ctx(role_prompt="Only look at traffic."), scripted(ANSWER))
        system = calls[0]["system"]
        self.assertTrue(system.startswith(loop.SYSTEM))
        self.assertIn(loop.ROLE_HEADER, system)
        self.assertIn("Only look at traffic.", system)

    async def test_no_role_prompt_leaves_the_system_prompt_untouched(self):
        await self._run(self._ctx(), scripted(ANSWER))
        self.assertNotIn(loop.ROLE_HEADER, calls[0]["system"])

    async def test_an_allowlist_is_the_only_tool_set_the_model_is_offered(self):
        await self._run(self._ctx(tools_allowlist=["scan_overview"]), scripted(ANSWER))
        self.assertEqual(calls[0]["tools"], ["scan_overview"])

    async def test_the_agent_budget_can_lower_the_turn_cap_but_not_raise_it(self):
        tool_round = [TOOL, {"type": "stop", "reason": "tool_use"}]
        evs = await self._run(self._ctx(budget={"max_turns": 1}), scripted(tool_round, ANSWER))
        # One turn only: it is already the last round, so tools are refused and an answer is forced.
        self.assertEqual(len(calls), 1)
        self.assertIn(loop.FINAL_ROUND, calls[0]["system"])
        self.assertNotIn("tool_call", [e["type"] for e in evs])
        with patch.object(settings, "chat_max_turns", 2):
            await self._run(self._ctx(budget={"max_turns": 99}), scripted(tool_round, ANSWER))
        self.assertEqual(len(calls), 2)

    async def test_a_failing_provider_falls_back_to_the_next_in_the_chain(self):
        evs = await self._run(self._ctx(), scripted([LlmError("primary is down")], ANSWER),
                              fallbacks=[SPARE])
        fb = [e for e in evs if e["type"] == "fallback"]
        self.assertEqual(len(fb), 1)
        self.assertEqual((fb[0]["provider"], fb[0]["model"]), ("spare", "m2"))
        self.assertIn("primary is down", fb[0]["message"])
        self.assertEqual([c["cfg"].provider for c in calls], ["primary", "spare"])
        self.assertEqual(evs[-1]["type"], "done")

    async def test_the_last_provider_failing_is_an_error_not_a_silent_stop(self):
        evs = await self._run(self._ctx(), scripted([LlmError("down")], [LlmError("also down")]),
                              fallbacks=[SPARE])
        self.assertEqual(evs[-1]["type"], "error")
        self.assertEqual([c["cfg"].provider for c in calls], ["primary", "spare"])

    async def test_a_failure_after_the_round_produced_text_does_not_switch_provider(self):
        evs = await self._run(self._ctx(), scripted([{"type": "text", "text": "half an ans"},
                                                     LlmError("died mid-answer")]), fallbacks=[SPARE])
        self.assertNotIn("fallback", [e["type"] for e in evs])
        self.assertEqual(evs[-1]["type"], "error")
        self.assertEqual([c["cfg"].provider for c in calls], ["primary"])


class ActiveToolsTests(unittest.TestCase):
    def test_an_allowlist_narrows_the_set_and_an_empty_one_means_everything(self):
        with patch.object(settings, "dynamic_enabled", True):
            every = {t["name"] for t in tools.active_tools()}
            self.assertEqual({t["name"] for t in tools.active_tools({"tools_allowlist": []})}, every)
            self.assertEqual({t["name"] for t in tools.active_tools(
                {"tools_allowlist": ["scan_overview", "dynamic_get_events", "not_a_tool"]})},
                {"scan_overview", "dynamic_get_events"})

    def test_an_allowlist_cannot_add_a_dynamic_tool_while_dynamic_is_off(self):
        with patch.object(settings, "dynamic_enabled", False):
            names = {t["name"] for t in tools.active_tools({"tools_allowlist": ["dynamic_get_events",
                                                                                 "scan_overview"]})}
        self.assertEqual(names, {"scan_overview"})


if __name__ == "__main__":
    unittest.main()
