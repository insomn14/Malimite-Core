import json
import unittest
from unittest.mock import patch

from web.app import scanner
from web.app.agent import llm


async def _feed(*events):
    for e in events:
        yield e if isinstance(e, str) else json.dumps(e)


async def _collect(gen):
    return [e async for e in gen]


CONVO = [
    {"role": "user", "content": [{"type": "text", "text": "explain"}]},
    {"role": "assistant", "content": [{"type": "text", "text": "ok"},
                                      {"type": "tool_use", "id": "t1", "name": "get_source", "input": {"class_name": "a.B"}}]},
    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "CODE"}]},
]


class TranslateTests(unittest.TestCase):
    def test_to_openai_maps_tool_use_and_result(self):
        out = llm.to_openai("SYS", CONVO)
        self.assertEqual(out[0], {"role": "system", "content": "SYS"})
        self.assertEqual(out[2]["tool_calls"][0]["function"]["name"], "get_source")
        self.assertEqual(json.loads(out[2]["tool_calls"][0]["function"]["arguments"]), {"class_name": "a.B"})
        self.assertEqual(out[3], {"role": "tool", "tool_call_id": "t1", "content": "CODE"})

    def test_to_openai_text_only_user_message_stays_a_plain_string(self):
        convo = [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]
        out = llm.to_openai("SYS", convo)
        self.assertEqual(out[1], {"role": "user", "content": "hi"})

    def test_to_openai_image_becomes_multipart_content_with_data_uri(self):
        convo = [{"role": "user", "content": [
            {"type": "text", "text": "what is this"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "QUJD"}},
        ]}]
        out = llm.to_openai("SYS", convo)
        msg = out[1]
        self.assertEqual(msg["role"], "user")
        self.assertIsInstance(msg["content"], list)
        self.assertEqual(msg["content"][0], {"type": "text", "text": "what is this"})
        self.assertEqual(msg["content"][1],
                         {"type": "image_url", "image_url": {"url": "data:image/png;base64,QUJD"}})

    def test_to_openai_image_only_user_message_has_no_text_part(self):
        convo = [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": "XYZ"}},
        ]}]
        out = llm.to_openai("SYS", convo)
        self.assertEqual(len(out[1]["content"]), 1)
        self.assertEqual(out[1]["content"][0]["type"], "image_url")


class ParserTests(unittest.IsolatedAsyncioTestCase):
    async def test_anthropic_text_and_fragmented_tool_use(self):
        evs = await _collect(llm.parse_anthropic(_feed(
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text"}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hi"}},
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_start", "index": 1,
             "content_block": {"type": "tool_use", "id": "t9", "name": "search_code"}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '{"que'}},
            {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": 'ry":"DES"}'}},
            {"type": "content_block_stop", "index": 1},
            {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
        )))
        self.assertEqual(evs[0], {"type": "text", "text": "Hi"})
        self.assertEqual(evs[1], {"type": "tool_use", "id": "t9", "name": "search_code", "input": {"query": "DES"}})
        self.assertEqual(evs[2], {"type": "stop", "reason": "tool_use"})

    async def test_anthropic_error_event_raises(self):
        with self.assertRaises(llm.LlmError):
            await _collect(llm.parse_anthropic(_feed({"type": "error", "error": {"message": "overloaded"}})))

    async def test_anthropic_thinking_only_stream_logs_diagnostics_not_an_event(self):
        # Regression for a real, reported symptom: claude-opus-5-5 (and other models that reason
        # by default with no `thinking` request param) can spend its whole output budget on a
        # thinking block and stop with no visible text/tool_use — loop.py's empty-round fallback
        # already covers this from the user's side; this checks the stream itself is diagnosable
        # instead of silently indistinguishable from a truly empty response.
        with self.assertLogs("malimite", level="WARNING") as cm:
            evs = await _collect(llm.parse_anthropic(_feed(
                {"type": "message_start", "message": {"usage": {"input_tokens": 64000}}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking"}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "..."}},
                {"type": "content_block_stop", "index": 0},
                {"type": "message_delta", "delta": {"stop_reason": "max_tokens"},
                 "usage": {"output_tokens": 8192}},
            )))
        # No fabricated text/tool_use event — but the tokens it spent thinking are still reported (D4d).
        self.assertEqual(evs, [{"type": "usage", "in": 64000, "out": 8192},
                               {"type": "stop", "reason": "max_tokens"}])
        self.assertIn("thinking", cm.output[0])
        self.assertIn("max_tokens", cm.output[0])
        self.assertIn("8192", cm.output[0])

    async def test_openai_fragmented_tool_calls_and_done(self):
        def tc(args, **extra):
            return {"choices": [{"delta": {"tool_calls": [{"index": 0, **extra, "function": args}]}}]}
        evs = await _collect(llm.parse_openai(_feed(
            {"choices": [{"delta": {"content": "Hey"}}]},
            tc({"name": "list_classes", "arguments": '{"quer'}, id="c1"),
            tc({"arguments": 'y":"net"}'}),
            {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
            "[DONE]",
        )))
        self.assertEqual(evs[0], {"type": "text", "text": "Hey"})
        self.assertEqual(evs[1], {"type": "tool_use", "id": "c1", "name": "list_classes", "input": {"query": "net"}})
        self.assertEqual(evs[2], {"type": "stop", "reason": "tool_use"})

    async def test_openai_dict_arguments_and_bad_json(self):
        evs = await _collect(llm.parse_openai(_feed(
            {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "o", "function": {"name": "x", "arguments": {"a": 1}}}]}}]},
            {"choices": [{"delta": {"tool_calls": [{"index": 1, "id": "p", "function": {"name": "y", "arguments": "{bad"}}]}}]},
        )))
        self.assertEqual(evs[0]["input"], {"a": 1})
        self.assertIn("_invalid_json", evs[1]["input"])


class RequestBodyTests(unittest.IsolatedAsyncioTestCase):
    async def _body(self, provider, **kw):
        import httpx
        seen = {}

        def handler(req):
            seen.update(json.loads(req.content))
            return httpx.Response(200, text="data: [DONE]\n\n" if provider != "claude" else "")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            cfg = llm.LlmCfg(provider, "m", "k", "http://x")
            async for _ in llm.chat_step(cfg, "S", CONVO, [{"name": "t", "description": "d", "schema": {}}], client=c, **kw):
                pass
        return seen

    async def test_output_limit_is_configurable_and_stop_reasons_reach_the_loop(self):
        from unittest.mock import patch
        with patch.object(llm.settings, "chat_max_output_tokens", 1234):
            self.assertEqual((await self._body("deepseek"))["max_tokens"], 1234)
            self.assertEqual((await self._body("claude"))["max_tokens"], 1234)
        self.assertEqual(llm.TRUNCATED, {"length", "max_tokens"})
        evs = [e async for e in llm.parse_openai(_feed({"choices": [{"delta": {"content": "hi"}, "finish_reason": "length"}]}, "[DONE]"))]
        self.assertEqual(evs[-1], {"type": "stop", "reason": "length"})
        evs = [e async for e in llm.parse_anthropic(_feed({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}}))]
        self.assertEqual(evs[-1], {"type": "stop", "reason": "max_tokens"})

    async def test_tool_choice_none_only_when_tools_are_disallowed(self):
        self.assertNotIn("tool_choice", await self._body("openai"))
        self.assertNotIn("tool_choice", await self._body("claude"))
        self.assertEqual((await self._body("deepseek", allow_tools=False))["tool_choice"], "none")
        self.assertEqual((await self._body("claude", allow_tools=False))["tool_choice"], {"type": "none"})
        self.assertIn("tools", await self._body("claude", allow_tools=False))  # history has tool blocks: defs must stay


class OllamaNativeTests(unittest.IsolatedAsyncioTestCase):
    def test_to_ollama_uses_object_args_and_tool_name(self):
        out = llm.to_ollama("S", CONVO)
        self.assertEqual(out[2]["tool_calls"][0]["function"], {"name": "get_source", "arguments": {"class_name": "a.B"}})
        self.assertEqual(out[3], {"role": "tool", "tool_name": "get_source", "content": "CODE"})

    def test_to_ollama_images_are_base64_list(self):
        msgs = [{"role": "user", "content": [{"type": "text", "text": "look"},
                {"type": "image", "source": {"media_type": "image/png", "data": "QUJD"}}]}]
        self.assertEqual(llm.to_ollama("S", msgs)[1], {"role": "user", "content": "look", "images": ["QUJD"]})

    async def test_request_uses_native_endpoint_with_options(self):
        import httpx
        seen = {}

        def handler(req):
            seen["url"] = str(req.url)
            seen["body"] = json.loads(req.content)
            return httpx.Response(200, text='{"message":{"content":"hi"},"done":true,"done_reason":"stop"}\n')
        opts = {"num_ctx": 16384, "think": False, "temperature": 0.3, "keep_alive": "30m"}
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            cfg = llm.LlmCfg("ollama", "qwen3.5:4b", "", "http://h:11434", options=opts)
            evs = await _collect(llm.chat_step(cfg, "S", CONVO, [{"name": "t", "description": "d", "schema": {}}], client=c))
        self.assertEqual(seen["url"], "http://h:11434/api/chat")
        b = seen["body"]
        self.assertEqual((b["options"]["num_ctx"], b["options"]["num_predict"], b["think"], b["keep_alive"]),
                         (16384, 2048, False, "30m"))
        self.assertIn("tools", b)
        self.assertEqual(evs[0], {"type": "text", "text": "hi"})

    async def test_parse_tool_call_error_and_length(self):
        evs = await _collect(llm.parse_ollama(_feed(
            {"message": {"content": "", "tool_calls": [{"function": {"name": "t", "arguments": {"a": 1}}}]}, "done": False},
            {"done": True, "done_reason": "stop"})))
        self.assertEqual(evs[0], {"type": "tool_use", "id": "call_0", "name": "t", "input": {"a": 1}})
        self.assertEqual(evs[-1], {"type": "stop", "reason": "tool_use"})
        evs = await _collect(llm.parse_ollama(_feed({"message": {"content": "x"}, "done": True, "done_reason": "length"})))
        self.assertEqual(evs[-1], {"type": "stop", "reason": "length"})
        with self.assertRaises(llm.LlmError):
            await _collect(llm.parse_ollama(_feed({"error": "boom"})))


class ResolveTests(unittest.TestCase):
    def test_key_from_settings_and_scan_provider_model(self):
        with patch.object(scanner.settings, "anthropic_api_key", "K"), \
             patch.object(scanner.settings, "llm_provider", "none"):
            cfg = llm.resolve_llm("claude", "my-model")
        self.assertEqual((cfg.provider, cfg.model, cfg.api_key), ("claude", "my-model", "K"))

    def test_override_provider_does_not_inherit_foreign_model(self):
        with patch.object(scanner.settings, "openai_api_key", "O"), \
             patch.object(scanner.settings, "llm_provider", "none"):
            cfg = llm.resolve_llm("claude", "claude-x", provider="openai")
        self.assertEqual(cfg.model, "gpt-4o-mini")

    def test_missing_key_and_unknown_provider(self):
        with patch.object(scanner.settings, "deepseek_api_key", ""), \
             patch.object(scanner.settings, "llm_provider", "none"):
            with self.assertRaises(llm.LlmError):
                llm.resolve_llm("deepseek", "")
            with self.assertRaises(llm.LlmError):
                llm.resolve_llm("none", "", provider="evil")

    def test_config_default_used_when_scan_has_no_provider(self):
        import tempfile, os
        from web.app.agent import llm_config
        with tempfile.TemporaryDirectory() as d, \
             patch.object(llm.settings, "llm_config_path", os.path.join(d, "c.json")), \
             patch.object(scanner.settings, "llm_provider", "none"):
            llm_config.set_default("ollama", "qwen3.5:4b")
            cfg = llm.resolve_llm("none", "")                       # scan ran without LLM: Config default applies
            self.assertEqual((cfg.provider, cfg.model), ("ollama", "qwen3.5:4b"))
            cfg = llm.resolve_llm("ollama", "scan-model")           # the scan's own provider/model still wins
            self.assertEqual(cfg.model, "scan-model")
            cfg = llm.resolve_llm("none", "", provider="ollama", model="x")   # explicit pick wins over both
            self.assertEqual(cfg.model, "x")

    def test_ollama_needs_no_key(self):
        cfg = llm.resolve_llm("ollama", "")
        self.assertEqual((cfg.provider, cfg.api_key), ("ollama", ""))


if __name__ == "__main__":
    unittest.main()
