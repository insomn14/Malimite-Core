"""The server-side gate for the assistant's dynamic tools (PLAN.md 7.1, D4a).

The point of these tests is that nothing the model can say changes a decision: the mode lives on
the session, the scope is the scan's package, and bypass and consent are out of reach entirely.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from web.app.config import settings
from web.app.dynamic import policy
from web.app.dynamic.store import ensure_dynamic_store

ASYNC = unittest.IsolatedAsyncioTestCase
PKG = "io.malimite.sample.wallet"


class DecideTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        for p in (patch.object(settings, "dynamic_enabled", True),
                  patch.object(settings, "dynamic_budget_config_path",
                               str(Path(self._tmp.name) / "dynamic-budget.json"))):
            p.start()
            self.addCleanup(p.stop)

    def test_reads_are_allowed_in_every_mode(self):
        for mode in policy.MODES:
            for tool in ("dynamic_list_sessions", "dynamic_get_events", "dynamic_get_flows",
                         "dynamic_get_flow_detail", "dynamic_get_verdicts", "dynamic_triage_session",
                         "dynamic_list_overrides", "dynamic_ui_dump", "dynamic_plan_session",
                         "dynamic_recon_controls"):
                d = policy.decide(tool, {}, mode=mode)
                self.assertEqual((d.decision, d.tier), (policy.ALLOW, "read"), (mode, tool))

    def test_plan_mode_denies_every_device_action_and_says_why(self):
        for tool in ("dynamic_start_session", "dynamic_pause_session", "dynamic_resume_session",
                     "dynamic_reattach_session", "dynamic_ui_act", "dynamic_stop_session",
                     "dynamic_tick_checklist", "dynamic_finalize_session", "dynamic_mark_evidence",
                     "dynamic_unmark_evidence", "dynamic_set_override", "dynamic_propose_probe",
                     "dynamic_trace_symbols"):
            d = policy.decide(tool, {}, mode="plan")
            self.assertEqual(d.decision, policy.DENY, tool)
            self.assertIn("plan_mode", d.reason)

    def test_ask_mode_asks_for_both_tiers(self):
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_pause_session", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_reattach_session", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_ui_act", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_propose_probe", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_trace_symbols", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_mark_evidence", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_unmark_evidence", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_set_override", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_tick_checklist", {}, mode="ask").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_finalize_session", {}, mode="ask").decision, policy.ASK)

    def test_accept_mode_lets_a_draft_through_but_still_asks_before_the_device(self):
        self.assertEqual(policy.decide("dynamic_propose_probe", {}, mode="accept").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_trace_symbols", {}, mode="accept").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_mark_evidence", {}, mode="accept").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_unmark_evidence", {}, mode="accept").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_set_override", {}, mode="accept").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_tick_checklist", {}, mode="accept").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_finalize_session", {}, mode="accept").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="accept").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_ui_act", {}, mode="accept").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_ui_act", {}, mode="bypass").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_pause_session", {}, mode="accept").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_resume_session", {}, mode="accept").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_reattach_session", {}, mode="accept").decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_stop_session", {}, mode="accept").decision, policy.ASK)

    def test_bypass_runs_device_actions_without_asking_but_keeps_every_floor(self):
        """D4d: Bypass removes the per-action approval, nothing else. Everything the floor covers
        answers exactly as it does in Ask."""
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="bypass").decision, policy.ALLOW)
        self.assertEqual(policy.decide("dynamic_propose_probe", {}, mode="bypass").decision, policy.ALLOW)
        out = policy.decide("dynamic_start_session", {"package": "com.other.app"}, mode="bypass", package=PKG)
        self.assertEqual((out.decision, "out_of_scope" in out.reason), (policy.DENY, True))
        armed = policy.decide("dynamic_start_session", {"probes": ["p.bypass"]}, mode="bypass",
                              bypass_probe_ids=["p.bypass"])
        self.assertEqual((armed.decision, "bypass_requires_human" in armed.reason), (policy.DENY, True))
        spent = policy.decide("dynamic_start_session", {}, mode="bypass", actions_used=999)
        self.assertEqual((spent.decision, "budget_exhausted" in spent.reason), (policy.DENY, True))
        # An agent definition capped lower still caps it.
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="bypass", cap="ask").decision,
                         policy.ASK)

    def test_an_unknown_mode_still_falls_back_to_ask(self):
        self.assertEqual(policy.normalize_mode("something"), policy.DEFAULT_MODE)
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode=None).decision, policy.ASK)

    def test_bypass_is_only_offered_on_a_lab_device(self):
        # Stated here, never inherited: this machine's web/.env may set the admin override.
        with patch.object(settings, "dynamic_agent_bypass_physical", False):
            self.assertTrue(policy.is_lab_device("emulator-5554", "Pixel_7 API 33"))
            self.assertTrue(policy.is_lab_device("abc123", "Lab phone"))
            self.assertFalse(policy.is_lab_device("R5CT30XXXXX", "Galaxy S21"))
            self.assertFalse(policy.is_lab_device("", ""))
        with patch.object(settings, "dynamic_agent_bypass_physical", True):
            self.assertTrue(policy.is_lab_device("R5CT30XXXXX", "Galaxy S21"))

    def test_scope_lock_denies_another_package(self):
        d = policy.decide("dynamic_start_session", {"package": "com.other.app"}, mode="accept", package=PKG)
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("out_of_scope", d.reason)
        self.assertEqual(policy.decide("dynamic_start_session", {"package": PKG}, mode="ask",
                                       package=PKG).decision, policy.ASK)

    def test_the_assistant_cannot_arm_a_bypass_probe(self):
        args = {"probes": ["android.net.pinning-bypass"]}
        d = policy.decide("dynamic_start_session", args, mode="accept", package=PKG,
                          bypass_probe_ids=["android.net.pinning-bypass"])
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("bypass_requires_human", d.reason)

    def test_confirm_bypass_in_the_arguments_is_refused_too(self):
        d = policy.decide("dynamic_start_session", {"confirm_bypass": True}, mode="accept")
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("bypass_requires_human", d.reason)

    def test_budget_exhaustion_denies_further_device_actions(self):
        with patch.object(settings, "dynamic_agent_max_actions", 2):
            self.assertEqual(policy.decide("dynamic_start_session", {}, mode="ask",
                                           actions_used=1).decision, policy.ASK)
            d = policy.decide("dynamic_start_session", {}, mode="ask", actions_used=2)
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("budget_exhausted", d.reason)

    def test_a_long_running_chat_runs_out_of_minutes(self):
        with patch.object(settings, "dynamic_agent_max_minutes", 10.0):
            d = policy.decide("dynamic_stop_session", {}, mode="accept", minutes_used=11.0)
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("budget_exhausted", d.reason)

    def test_reads_do_not_spend_the_budget(self):
        with patch.object(settings, "dynamic_agent_max_actions", 1):
            d = policy.decide("dynamic_get_events", {}, mode="ask", actions_used=99)
        self.assertEqual(d.decision, policy.ALLOW)

    def test_an_agent_cap_narrows_the_session_mode_but_never_widens_it(self):
        self.assertEqual(policy.effective_mode("accept", "plan"), "plan")
        self.assertEqual(policy.effective_mode("plan", "accept"), "plan")
        self.assertEqual(policy.effective_mode("accept", None), "accept")
        self.assertEqual(policy.effective_mode("accept", "bypass"), "accept")   # a cap never raises
        d = policy.decide("dynamic_start_session", {}, mode="accept", cap="plan")
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("plan_mode", d.reason)
        # The reverse is the point: a permissive cap cannot lift a session the analyst put in Plan.
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="plan",
                                       cap="accept").decision, policy.DENY)

    def test_a_tool_outside_the_agents_allowlist_is_denied_with_a_reason_for_the_model(self):
        d = policy.decide("dynamic_start_session", {}, mode="accept",
                          tools_allowlist=["dynamic_get_events", "dynamic_plan_session"])
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("not_allowed_for_agent", d.reason)
        # An allowlist that does include it leaves the mode to decide, and an empty one means "all".
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="ask",
                                       tools_allowlist=["dynamic_start_session"]).decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="ask",
                                       tools_allowlist=[]).decision, policy.ASK)

    def test_an_allowlist_without_a_read_tool_blocks_that_read_too(self):
        d = policy.decide("dynamic_get_events", {}, mode="accept", tools_allowlist=["dynamic_plan_session"])
        self.assertEqual(d.decision, policy.DENY)
        self.assertIn("not_allowed_for_agent", d.reason)

    def test_an_agent_budget_can_only_be_smaller_than_the_servers(self):
        with patch.object(settings, "dynamic_agent_max_actions", 30):
            d = policy.decide("dynamic_start_session", {}, mode="ask", actions_used=2, max_actions=2)
            self.assertEqual(d.decision, policy.DENY)
            self.assertIn("budget_exhausted", d.reason)
            # A definition asking for more than the server allows gets the server's number.
            self.assertEqual(policy.decide("dynamic_start_session", {}, mode="ask", actions_used=30,
                                           max_actions=9999).decision, policy.DENY)
        with patch.object(settings, "dynamic_agent_max_minutes", 60.0):
            self.assertEqual(policy.decide("dynamic_stop_session", {}, mode="ask", minutes_used=6.0,
                                           max_minutes=5.0).decision, policy.DENY)

    def test_an_unknown_tool_is_denied(self):
        self.assertEqual(policy.decide("dynamic_wipe_phone", {}, mode="accept").decision, policy.DENY)

    def test_everything_is_denied_while_dynamic_analysis_is_off(self):
        with patch.object(settings, "dynamic_enabled", False):
            for tool in policy.TIERS:
                self.assertEqual(policy.decide(tool, {}, mode="accept").decision, policy.DENY, tool)

    def test_budget_override_persists_and_enforces_decide_limits(self):
        policy.set_budget_override(250, 360)
        eff = policy.budget_limits()
        self.assertEqual((eff["max_actions"], eff["max_minutes"], eff["source"]), (250, 360.0, "ui"))
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="ask", actions_used=160).decision, policy.ASK)
        self.assertEqual(policy.decide("dynamic_start_session", {}, mode="ask", actions_used=250).decision, policy.DENY)
        policy.clear_budget_override()
        eff2 = policy.budget_limits()
        self.assertEqual((eff2["max_actions"], eff2["source"]), (settings.dynamic_agent_max_actions, "default"))


class AuditAndModeTests(ASYNC):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scan_dir = Path(self.tmp.name) / "scan-1"
        self.scan_dir.mkdir(parents=True)
        self.addCleanup(self.tmp.cleanup)
        for p in (patch.object(settings, "dynamic_enabled", True),
                  patch.object(settings, "dynamic_budget_config_path",
                               str(Path(self.tmp.name) / "dynamic-budget.json"))):
            p.start()
            self.addCleanup(p.stop)

    async def _session(self, session_id="s-1", agent_mode=None, created_at=1, state="running",
                       device_id="emulator-5554", device_label="Pixel_7"):
        import aiosqlite
        path = await ensure_dynamic_store(self.scan_dir)
        async with aiosqlite.connect(path) as db:
            await db.execute("INSERT INTO dyn_sessions (session_id, scan_id, state, agent_mode, created_at, "
                             "device_id, device_label) VALUES (?,?,?,?,?,?,?)",
                             (session_id, "scan-1", state, agent_mode, created_at, device_id, device_label))
            await db.commit()

    async def test_default_mode_without_any_session_is_ask(self):
        self.assertEqual(await policy.session_mode(self.scan_dir), (policy.DEFAULT_MODE, None))

    async def test_the_newest_session_decides_the_mode(self):
        await self._session("old", "accept", created_at=1)
        await self._session("new", "plan", created_at=2)
        self.assertEqual(await policy.session_mode(self.scan_dir), ("plan", "new"))

    async def test_set_mode_rejects_an_unknown_mode_and_a_missing_session(self):
        await self._session("s-1")
        with self.assertRaises(ValueError):
            await policy.set_mode(self.scan_dir, "s-1", "something")
        self.assertFalse(await policy.set_mode(self.scan_dir, "nope", "plan"))
        self.assertTrue(await policy.set_mode(self.scan_dir, "s-1", "accept"))
        self.assertEqual(await policy.session_mode(self.scan_dir), ("accept", "s-1"))

    async def test_bypass_needs_an_acknowledgement_and_a_live_lab_device(self):
        await self._session("s-1")
        with self.assertRaises(ValueError) as e:   # the danger dialog's confirmation is required
            await policy.set_mode(self.scan_dir, "s-1", "bypass")
        self.assertIn("acknowledge", str(e.exception))
        self.assertTrue(await policy.set_mode(self.scan_dir, "s-1", "bypass", acknowledged=True))
        self.assertEqual(await policy.session_mode(self.scan_dir), ("bypass", "s-1"))

    async def test_bypass_is_refused_on_a_physical_device_unless_the_admin_allowed_it(self):
        await self._session("phone", device_id="R5CT30XXXXX", device_label="Galaxy S21")
        with patch.object(settings, "dynamic_agent_bypass_physical", False):   # not web/.env's value
            with self.assertRaises(ValueError) as e:
                await policy.set_mode(self.scan_dir, "phone", "bypass", acknowledged=True)
            self.assertIn("lab device", str(e.exception))
        with patch.object(settings, "dynamic_agent_bypass_physical", True):
            self.assertTrue(await policy.set_mode(self.scan_dir, "phone", "bypass", acknowledged=True))
            self.assertEqual((await policy.session_mode(self.scan_dir))[0], "bypass")
        # With the flag off again the stored value no longer holds: it reads back as Plan.
        with patch.object(settings, "dynamic_agent_bypass_physical", False):
            self.assertEqual(await policy.session_mode(self.scan_dir), ("plan", "phone"))

    async def test_bypass_drops_to_plan_once_the_session_is_no_longer_live(self):
        await self._session("s-1")
        await policy.set_mode(self.scan_dir, "s-1", "bypass", acknowledged=True)
        import aiosqlite
        from web.app.dynamic.store import dynamic_db_path
        for state in ("device_lost", "done", "error", "stopping"):
            async with aiosqlite.connect(dynamic_db_path(self.scan_dir)) as db:
                await db.execute("UPDATE dyn_sessions SET state=? WHERE session_id='s-1'", (state,))
                await db.commit()
            self.assertEqual(await policy.session_mode(self.scan_dir), ("plan", "s-1"), state)
        # And it cannot be set again on a session that already ended.
        with self.assertRaises(ValueError) as e:
            await policy.set_mode(self.scan_dir, "s-1", "bypass", acknowledged=True)
        self.assertIn("live session", str(e.exception))

    async def test_a_denial_is_logged_as_plainly_as_an_action(self):
        allowed = policy.Decision(policy.ALLOW, "modify_device")
        denied = policy.Decision(policy.DENY, "modify_device", "out_of_scope: locked to " + PKG)
        await policy.record(self.scan_dir, chat_session_id="c1", tool="dynamic_stop_session",
                            args={"session_id": "s-1"}, decision=allowed, mode="accept", approver="auto_accept")
        await policy.record(self.scan_dir, chat_session_id="c1", tool="dynamic_start_session",
                            args={"package": "com.other"}, decision=denied, mode="accept")
        rows = await policy.actions(self.scan_dir, "c1")
        self.assertEqual([r["decision"] for r in rows], ["deny", "allow"])   # newest first
        self.assertEqual(rows[1]["approver"], "auto_accept")
        self.assertIn("out_of_scope", rows[0]["reason"])
        # The arguments themselves are never in the log, only their hash.
        self.assertNotIn("com.other", json.dumps(rows))

    async def test_spent_counts_only_allowed_device_actions_of_this_chat(self):
        await policy.record(self.scan_dir, chat_session_id="c1", tool="dynamic_get_events", args={},
                            decision=policy.Decision(policy.ALLOW, "read"), mode="ask")
        await policy.record(self.scan_dir, chat_session_id="c1", tool="dynamic_stop_session", args={},
                            decision=policy.Decision(policy.DENY, "modify_device", "nope"), mode="plan")
        await policy.record(self.scan_dir, chat_session_id="c1", tool="dynamic_stop_session", args={},
                            decision=policy.Decision(policy.ALLOW, "modify_device"), mode="accept")
        await policy.record(self.scan_dir, chat_session_id="other", tool="dynamic_stop_session", args={},
                            decision=policy.Decision(policy.ALLOW, "modify_device"), mode="accept")
        used, minutes = await policy.spent(self.scan_dir, "c1")
        self.assertEqual(used, 1)
        self.assertLess(minutes, 1.0)
        self.assertEqual((await policy.spent(self.scan_dir, "unknown-chat"))[0], 0)
        # None means the whole scan: what the Dynamic tab's card reports when no chat is named.
        self.assertEqual((await policy.spent(self.scan_dir, None))[0], 2)


    async def test_an_audit_read_migrates_a_database_from_an_older_release(self):
        """A scan whose dynamic.sqlite predates a column must not 500 the audit card: the read
        paths migrate in place rather than assuming the schema they were written against."""
        import aiosqlite
        from web.app.dynamic.store import dynamic_db_path
        await ensure_dynamic_store(self.scan_dir)
        path = dynamic_db_path(self.scan_dir)
        async with aiosqlite.connect(path) as db:   # roll one column back to a v10 database
            await db.execute("ALTER TABLE dyn_agent_actions DROP COLUMN root_session_id")
            await db.execute("PRAGMA user_version=10")
            await db.commit()
        self.assertEqual(await policy.actions(self.scan_dir), [])
        self.assertEqual((await policy.spent(self.scan_dir, None))[0], 0)
        async with aiosqlite.connect(path) as db:
            async with db.execute("PRAGMA table_info(dyn_agent_actions)") as cur:
                have = {r[1] for r in await cur.fetchall()}
        self.assertIn("root_session_id", have)

    async def test_a_sub_agents_actions_spend_the_orchestrators_budget(self):
        """PLAN.md 7.3: the budget is per chat session, shared by every agent in it — so a child's
        own transcript must not get a fresh 30 actions of its own."""
        for child in ("kid-a", "kid-b"):
            await policy.record(self.scan_dir, chat_session_id=child, root_session_id="c1",
                                tool="dynamic_stop_session", args={}, agent_id="traffic",
                                decision=policy.Decision(policy.ALLOW, "modify_device"), mode="accept")
        self.assertEqual((await policy.spent(self.scan_dir, "c1"))[0], 2)
        # The parent's audit view is the family's: the rows still name which transcript acted.
        rows = await policy.actions(self.scan_dir, "c1")
        self.assertEqual({r["chat_session_id"] for r in rows}, {"kid-a", "kid-b"})
        self.assertEqual({r["root_session_id"] for r in rows}, {"c1"})

    async def test_a_row_names_the_agent_definition_and_the_vendor_it_ran_on(self):
        await policy.record(self.scan_dir, chat_session_id="c1", tool="dynamic_stop_session", args={},
                            decision=policy.Decision(policy.ALLOW, "modify_device"), mode="accept",
                            approver="user", agent_id="traffic", provider="openai", model="gpt-4o-mini")
        row = (await policy.actions(self.scan_dir, "c1"))[0]
        self.assertEqual((row["agent_id"], row["provider"], row["model"]),
                         ("traffic", "openai", "gpt-4o-mini"))


if __name__ == "__main__":
    unittest.main()
