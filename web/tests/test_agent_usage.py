"""Token accounting (PLAN.md 7.4, D4d): what the provider reported, never an estimate."""
import json
import tempfile
import unittest
from pathlib import Path

from web.app.agent import llm, loop, store
from web.app.agent.llm import LlmCfg
from web.app.agent.tools import Ctx

CFG = LlmCfg("stub", "m1", "k", "http://x")


async def feed(chunks):
    for c in chunks:
        yield c


async def drain(gen):
    return [ev async for ev in gen]


class ParserUsageTests(unittest.IsolatedAsyncioTestCase):
    async def test_anthropic_reports_what_the_message_events_carry(self):
        evs = await drain(llm.parse_anthropic(feed([
            json.dumps({"type": "message_start", "message": {"usage": {"input_tokens": 1200}}}),
            json.dumps({"type": "content_block_start", "index": 0, "content_block": {"type": "text"}}),
            json.dumps({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "hi"}}),
            json.dumps({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                        "usage": {"output_tokens": 48}}),
        ])))
        self.assertIn({"type": "usage", "in": 1200, "out": 48}, evs)
        self.assertEqual(evs[-1]["type"], "stop")   # usage never replaces the stop event

    async def test_openai_reports_the_final_chunk_and_nothing_when_absent(self):
        body = [json.dumps({"choices": [{"delta": {"content": "hi"}, "finish_reason": "stop"}]})]
        with_usage = body + [json.dumps({"choices": [],
                                         "usage": {"prompt_tokens": 90, "completion_tokens": 7}})]
        self.assertIn({"type": "usage", "in": 90, "out": 7},
                      await drain(llm.parse_openai(feed(with_usage))))
        self.assertNotIn("usage", [e["type"] for e in await drain(llm.parse_openai(feed(body)))])

    async def test_ollama_reports_its_eval_counts(self):
        evs = await drain(llm.parse_ollama(feed([
            json.dumps({"message": {"content": "hi"}}),
            json.dumps({"done": True, "done_reason": "stop", "prompt_eval_count": 31, "eval_count": 9}),
        ])))
        self.assertIn({"type": "usage", "in": 31, "out": 9}, evs)

    def test_only_the_two_built_ins_are_asked_for_usage_on_a_stream(self):
        # A custom OpenAI-compatible server can 400 on an unknown field, so it is never sent one.
        self.assertEqual(llm._USAGE_IN_STREAM, ("openai", "deepseek"))

    def test_nothing_reported_means_no_event_at_all(self):
        self.assertIsNone(llm._usage_event(None, None))
        self.assertIsNone(llm._usage_event(0, 0))
        self.assertIsNone(llm._usage_event("many", None))
        self.assertEqual(llm._usage_event(0, 5), {"type": "usage", "in": 0, "out": 5})


class LoopUsageTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = store.path_for(Path(self.tmp.name))
        self.sid = await store.create_session(self.db, "stub", "m1")

    async def _run(self, turns):
        it = iter(turns)

        async def step(cfg, system, messages, tool_specs, **kw):
            for ev in next(it):
                yield ev

        async def ran(ctx, name, args):
            return True, "<tool_data>[]</tool_data>"

        ctx = Ctx("s", "/nope", "e", "android", Path(self.tmp.name), {}, chat_sid=self.sid)
        return [e async for e in loop.run_chat(ctx, self.db, self.sid, "hi", CFG, step=step, run=ran)]

    async def test_every_round_adds_to_the_sessions_total(self):
        tool_round = [{"type": "tool_use", "id": "t1", "name": "list_classes", "input": {}},
                      {"type": "usage", "in": 100, "out": 10},
                      {"type": "stop", "reason": "tool_use"}]
        answer = [{"type": "text", "text": "done"}, {"type": "usage", "in": 150, "out": 20},
                  {"type": "stop", "reason": "end_turn"}]
        evs = await self._run([tool_round, answer])
        used = await store.usage(self.db, self.sid)
        self.assertEqual((used["tokens_in"], used["tokens_out"], used["rounds"]), (250, 30, 2))
        self.assertEqual(used["by"], [{"provider": "stub", "model": "m1", "tokens_in": 250,
                                       "tokens_out": 30, "rounds": 2}])
        # and it is visible live, so the UI does not have to wait for the turn to end
        self.assertEqual([e for e in evs if e["type"] == "usage"][0],
                         {"type": "usage", "provider": "stub", "model": "m1", "in": 100, "out": 10})

    async def test_a_provider_that_reports_nothing_leaves_no_row(self):
        await self._run([[{"type": "text", "text": "done"}, {"type": "stop", "reason": "end_turn"}]])
        used = await store.usage(self.db, self.sid)
        self.assertEqual((used["tokens_in"], used["by"]), (0, []))


if __name__ == "__main__":
    unittest.main()
