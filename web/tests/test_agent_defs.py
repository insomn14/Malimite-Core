"""Agent definitions and per-agent provider resolution (PLAN.md 7.2/7.4, D4b).

What matters here: a definition can narrow the assistant (fewer tools, a lower cap, a smaller
budget, a local-only vendor) but never widen it, the built-ins stay immutable, and a fallback chain
resolves in order while dropping what is not usable.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.app import main
from web.app.agent import agents, llm, llm_config
from web.app.agent.llm import LlmError
from web.app.config import settings


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = patch.object(settings, "agents_config_path", str(Path(self.tmp.name) / "agents.json"))
        p.start()
        self.addCleanup(p.stop)

    def test_orchestrator_is_the_default_and_is_builtin(self):
        self.assertEqual(agents.default()["id"], "orchestrator")
        self.assertTrue(agents.get("orchestrator")["builtin"])
        ids = [a["id"] for a in agents.listing()]
        self.assertEqual(ids[0], "orchestrator")
        # D4d: the specialists PLAN.md 7.2 names ship as built-ins too, all copy-only.
        self.assertEqual(set(ids), set(agents.BUILTIN))
        self.assertTrue(all(agents.get(i)["builtin"] for i in ids))
        self.assertIn("traffic-analyst", ids)

    def test_an_unknown_id_resolves_to_the_orchestrator_instead_of_failing_the_chat(self):
        self.assertEqual(agents.resolve("deleted-yesterday")["id"], "orchestrator")

    def test_a_builtin_cannot_be_created_edited_or_deleted(self):
        for call in (lambda: agents.create("orchestrator", {"name": "Mine"}),
                     lambda: agents.update("orchestrator", {"name": "Mine"}),
                     lambda: agents.delete("orchestrator")):
            with self.assertRaises(ValueError):
                call()

    def test_create_normalizes_and_round_trips(self):
        out = agents.create("traffic", {"name": "Traffic Analyst", "role_prompt": "Focus on traffic.",
                                        "tools_allowlist": ["dynamic_get_events", "dynamic_get_events", ""],
                                        "permission_cap": "PLAN", "provider": "OpenAI",
                                        "budget": {"max_actions": "3"}})
        self.assertEqual(out["permission_cap"], "plan")
        self.assertEqual(out["provider"], "openai")
        self.assertEqual(out["tools_allowlist"], ["dynamic_get_events"])
        self.assertEqual(out["budget"], {"max_actions": 3})
        self.assertFalse(out["builtin"])
        self.assertEqual(agents.get("traffic")["name"], "Traffic Analyst")
        self.assertEqual(oct(Path(settings.agents_config_path).stat().st_mode & 0o777), "0o600")

    def test_a_definition_may_delegate_but_a_sub_agent_of_it_never_can(self):
        """D4c: can_spawn is a real field (the built-in Orchestrator has it), and depth stays 1
        because narrow_for_child clears it for whatever a child's own definition says."""
        out = agents.create("a", {"name": "A", "can_spawn": True})
        self.assertTrue(out["can_spawn"])
        self.assertTrue(agents.default()["can_spawn"])
        self.assertFalse(agents.create("b", {"name": "B"})["can_spawn"])   # off unless asked for
        self.assertFalse(agents.narrow_for_child(agents.default(), out)["can_spawn"])

    def test_bad_input_is_refused_with_a_message(self):
        for fields in ({"name": ""},
                       {"name": "A", "permission_cap": "whatever"},
                       {"name": "A", "data_policy": "anything"},
                       {"name": "A", "role_prompt": "x" * (agents.ROLE_PROMPT_MAX + 1)},
                       {"name": "A", "budget": {"max_actions": -1}},
                       {"name": "A", "budget": {"nope": 1}},
                       {"name": "A", "fallback": [{"model": "m"}]},
                       {"name": "A", "tools_allowlist": "dynamic_get_events"}):
            with self.assertRaises(ValueError, msg=fields):
                agents.create("a", fields)

    def test_a_bad_id_is_refused_and_a_duplicate_too(self):
        with self.assertRaises(ValueError):
            agents.create("Not Valid!", {"name": "A"})
        agents.create("a", {"name": "A"})
        with self.assertRaises(ValueError):
            agents.create("a", {"name": "A"})

    def test_update_merges_and_delete_removes(self):
        agents.create("a", {"name": "A", "role_prompt": "keep me", "permission_cap": "plan"})
        out = agents.update("a", {"permission_cap": "accept"})
        self.assertEqual((out["role_prompt"], out["permission_cap"]), ("keep me", "accept"))
        self.assertIsNone(agents.update("nope", {"name": "x"}))
        self.assertTrue(agents.delete("a"))
        self.assertFalse(agents.delete("a"))

    def test_role_hash_pins_the_prompt_a_run_used(self):
        agents.create("a", {"name": "A", "role_prompt": "v1"})
        first = agents.role_hash(agents.get("a"))
        agents.update("a", {"role_prompt": "v2"})
        self.assertNotEqual(first, agents.role_hash(agents.get("a")))


class CapsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = patch.object(settings, "llm_config_path", str(Path(self.tmp.name) / "llm.json"))
        p.start()
        self.addCleanup(p.stop)

    def test_every_builtin_provider_declares_a_tool_use_level(self):
        for provider in llm.PROVIDERS:
            self.assertIn(llm.caps(provider)["tool_use"], ("yes", "experimental"), provider)

    def test_ollama_and_glm_are_experimental_and_ollama_is_local(self):
        self.assertEqual(llm.caps("ollama")["tool_use"], "experimental")
        self.assertEqual(llm.caps("glm")["tool_use"], "experimental")
        self.assertTrue(llm.caps("ollama")["local"])
        self.assertFalse(llm.caps("claude")["local"])

    def test_vision_matches_the_one_list_that_already_tracked_it(self):
        for provider in llm.PROVIDERS:
            self.assertEqual(llm.caps(provider)["vision"], provider in llm.VISION_CAPABLE_PROVIDERS)

    def test_a_custom_endpoint_is_experimental_and_local_only_when_it_is_loopback(self):
        llm_config.set_custom("mine", base_url="https://api.example.com/v1", api_key="k", models=["m"])
        llm_config.set_custom("home", base_url="http://127.0.0.1:1234/v1", api_key="k", models=["m"])
        self.assertEqual(llm.caps("mine"), {"tool_use": "experimental", "vision": True,
                                            "local": False, "custom": True})
        self.assertTrue(llm.caps("home")["local"])

    def test_an_unknown_provider_has_no_tool_use(self):
        self.assertEqual(llm.caps("nope")["tool_use"], "none")


class ResolveAgentLlmTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = patch.object(settings, "llm_config_path", str(Path(self.tmp.name) / "llm.json"))
        p.start()
        self.addCleanup(p.stop)
        llm_config.set_custom("primary", base_url="http://127.0.0.1:1/v1", api_key="k", models=["m1"])
        llm_config.set_custom("spare", base_url="https://api.example.com/v1", api_key="k", models=["m2"])

    def _agent(self, **over):
        return {**agents.BUILTIN["orchestrator"], **over}

    def test_the_chain_is_primary_then_fallbacks_in_order(self):
        cfgs = llm.resolve_agent_llm(self._agent(provider="primary", model="m1",
                                                 fallback=[{"provider": "spare", "model": "m2"}]), "", "")
        self.assertEqual([(c.provider, c.model) for c in cfgs], [("primary", "m1"), ("spare", "m2")])

    def test_an_agent_without_a_provider_follows_the_scan_default(self):
        cfgs = llm.resolve_agent_llm(self._agent(), "primary", "m1")
        self.assertEqual((cfgs[0].provider, cfgs[0].model), ("primary", "m1"))

    def test_an_unusable_fallback_is_dropped_but_a_usable_primary_stands(self):
        cfgs = llm.resolve_agent_llm(self._agent(provider="primary", model="m1",
                                                 fallback=[{"provider": "does-not-exist"}]), "", "")
        self.assertEqual([c.provider for c in cfgs], ["primary"])

    def test_a_duplicate_entry_is_not_tried_twice(self):
        cfgs = llm.resolve_agent_llm(self._agent(provider="primary", model="m1",
                                                 fallback=[{"provider": "primary", "model": "m1"}]), "", "")
        self.assertEqual(len(cfgs), 1)

    def test_local_only_refuses_a_remote_vendor_and_keeps_a_loopback_one(self):
        with self.assertRaises(LlmError) as e:
            llm.resolve_agent_llm(self._agent(provider="spare", model="m2", data_policy="local_only"), "", "")
        self.assertIn("local_only", str(e.exception))
        cfgs = llm.resolve_agent_llm(self._agent(provider="primary", model="m1",
                                                 data_policy="local_only"), "", "")
        self.assertEqual(cfgs[0].provider, "primary")

    def test_a_provider_without_tool_calling_is_refused(self):
        with patch.object(llm, "_TOOL_USE", {**llm._TOOL_USE, "openai": "none"}), \
             patch.object(settings, "openai_api_key", "sk-test"):
            with self.assertRaises(LlmError) as e:
                llm.resolve_agent_llm(self._agent(provider="openai", model="gpt-4o-mini"), "", "")
        self.assertIn("tool calling", str(e.exception))

    def test_nothing_resolvable_raises_the_primary_reason(self):
        with self.assertRaises(LlmError):
            llm.resolve_agent_llm(self._agent(provider="does-not-exist"), "", "")


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for p in (patch.object(settings, "agents_config_path", str(Path(self.tmp.name) / "agents.json")),
                  patch.object(settings, "llm_config_path", str(Path(self.tmp.name) / "llm.json")),
                  patch.object(settings, "api_key", "")):
            p.start()
            self.addCleanup(p.stop)
        self.c = TestClient(main.app)

    def test_list_returns_the_builtin_the_caps_and_the_tool_names(self):
        body = self.c.get("/api/v1/agents").json()
        self.assertEqual([a["id"] for a in body["agents"]], list(agents.BUILTIN))
        self.assertEqual(body["caps"], list(agents.CAPS))
        self.assertIn("scan_overview", body["tools"])

    def test_put_creates_then_updates_and_delete_removes(self):
        r = self.c.put("/api/v1/agents/traffic", json={"name": "Traffic", "permission_cap": "plan"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["agent"]["permission_cap"], "plan")
        r = self.c.put("/api/v1/agents/traffic", json={"name": "Traffic", "permission_cap": "ask"})
        self.assertEqual(r.json()["agent"]["permission_cap"], "ask")
        self.assertEqual(len(self.c.get("/api/v1/agents").json()["agents"]), len(agents.BUILTIN) + 1)
        self.assertEqual(self.c.delete("/api/v1/agents/traffic").status_code, 204)
        self.assertEqual(self.c.delete("/api/v1/agents/traffic").status_code, 404)

    def test_a_builtin_is_refused_by_the_api_too(self):
        r = self.c.put("/api/v1/agents/orchestrator", json={"name": "Mine"})
        self.assertEqual(r.status_code, 422)
        self.assertEqual(self.c.delete("/api/v1/agents/orchestrator").status_code, 422)

    def test_a_bad_definition_answers_422_with_the_reason(self):
        r = self.c.put("/api/v1/agents/x", json={"name": "X", "permission_cap": "whatever"})
        self.assertEqual(r.status_code, 422)
        self.assertIn("permission_cap", r.json()["detail"])

    def test_a_cap_of_bypass_is_an_upper_bound_not_a_grant(self):
        """D4d: 'bypass' is a legal cap — it means the definition does not narrow the session. The
        session's own mode still decides, which is what the built-in Orchestrator relies on."""
        r = self.c.put("/api/v1/agents/wide", json={"name": "Wide", "permission_cap": "bypass"})
        self.assertEqual(r.status_code, 200, r.text)
        from web.app.dynamic import policy
        self.assertEqual(policy.effective_mode("ask", "bypass"), "ask")
        self.assertEqual(policy.effective_mode("bypass", "bypass"), "bypass")
        self.assertEqual(policy.effective_mode("bypass", "ask"), "ask")

    def test_providers_carry_their_capabilities(self):
        rows = {p["provider"]: p for p in self.c.get("/api/v1/config/providers").json()["providers"]}
        self.assertEqual(rows["claude"]["caps"]["tool_use"], "yes")
        self.assertEqual(rows["ollama"]["caps"]["tool_use"], "experimental")
        self.assertIn("caps", rows["claude-oauth"])


if __name__ == "__main__":
    unittest.main()
