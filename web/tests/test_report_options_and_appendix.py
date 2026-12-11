"""Tests for D2/D3 completions: capture_logcat option, bypass active_sessions, fallback_used,
data egress, and per-scan HTML report options."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from web.app import main, scanner
from web.app.agent import llm, loop, store as chat_store
from web.app.agent.llm import LlmCfg
from web.app.agent.tools import Ctx
from web.app.config import settings
from web.app.dynamic import policy, report_opts, runners, sessions, store
from web.app.models import ScanDetail


class FallbackTrackingTests(unittest.IsolatedAsyncioTestCase):
    async def test_fallback_is_recorded_in_usage_even_when_provider_reports_no_tokens(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = chat_store.path_for(Path(tmp.name))
        sid = await chat_store.create_session(db, "primary", "m1")
        calls = []

        async def step(cfg, system, messages, tool_specs, **kw):
            calls.append(cfg.provider)
            if cfg.provider == "primary":
                raise llm.LlmError("rate limited")
            yield {"type": "text", "text": "answered from fallback"}
            yield {"type": "stop", "reason": "end_turn"}

        ctx = Ctx("s", "/nope", "e", "android", Path(tmp.name), {}, chat_sid=sid)
        evs = [e async for e in loop.run_chat(
            ctx, db, sid, "hi", LlmCfg("primary", "m1", "k", "http://x"),
            fallbacks=[LlmCfg("spare", "m2", "k", "http://y")], step=step)]
        self.assertEqual(calls, ["primary", "spare"])
        self.assertTrue(any(e["type"] == "fallback" and e["provider"] == "spare" for e in evs))
        used = await chat_store.usage(db, sid)
        self.assertEqual(used["fallback_used"], 1)
        self.assertEqual(used["by"][0]["provider"], "spare")


class ReportOptionsAndEgressTests(unittest.IsolatedAsyncioTestCase):
    async def test_enrich_summary_includes_egress_and_respects_toggles(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        scan_dir = Path(tmp.name)
        await store.ensure_dynamic_store(scan_dir)
        await policy.record(scan_dir, chat_session_id="c1", tool="dynamic_get_events", args={"q": 1},
                            decision=policy.Decision(policy.ALLOW, "read"), mode="plan",
                            agent_id="orchestrator", provider="claude", model="claude-sonnet-5")
        chat_db = chat_store.path_for(scan_dir)
        csid = await chat_store.create_session(chat_db, "claude", "claude-sonnet-5", agent_id="orchestrator",
                                               title="Check crypto")
        await chat_store.append(chat_db, csid, "user", [{"type": "text", "text": "Check ECB"}])
        await chat_store.append(chat_db, csid, "assistant", [{"type": "text", "text": "Confirmed."}])

        summary = {
            "schema_version": 1,
            "agents": [
                {"agent_id": "orchestrator", "name": "Orchestrator", "provider": "claude",
                 "model": "claude-sonnet-5", "data_policy": "redacted_only"},
                {"agent_id": "independent-reviewer", "name": "Independent Reviewer", "provider": "openai",
                 "model": "gpt-4o-mini", "data_policy": "redacted_only"},
            ],
        }
        # Defaults: action_log on, chat_transcript off, unreviewed_drafts off.
        enriched = await report_opts.enrich_summary_data(scan_dir, summary)
        self.assertEqual(len(enriched["egress"]), 2)
        self.assertEqual(len(enriched["agent_actions"]), 1)
        self.assertNotIn("chat_transcript", enriched)
        self.assertNotIn("unreviewed_drafts", enriched)

        # Toggle chat_transcript on, action_log off, default_lang en.
        report_opts.save_options(scan_dir, {
            "include_dynamic": True, "include_agent_appendix": True,
            "include_action_log": False, "include_unreviewed_drafts": True,
            "include_chat_transcript": True, "default_lang": "en",
        })
        enriched2 = await report_opts.enrich_summary_data(scan_dir, summary)
        self.assertEqual(enriched2["report_options"]["default_lang"], "en")
        self.assertNotIn("agent_actions", enriched2)
        self.assertEqual(enriched2["unreviewed_drafts"], [])
        self.assertEqual(len(enriched2["chat_transcript"]), 1)
        self.assertEqual(enriched2["chat_transcript"][0]["messages"][0]["text"], "Check ECB")


class ReportOptionsRouteAndSessionLogcatTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scan_dir = Path(self.tmp.name) / "scans"
        self.sdir = self.scan_dir / "scan-1"
        self.sdir.mkdir(parents=True)
        (self.sdir / "upload.apk").write_bytes(b"PK\x03\x04fakeapk")
        (self.sdir / "scan.json").write_text(json.dumps({"bundleIdentifier": "com.example.app"}))
        (self.sdir / "meta.json").write_text(json.dumps({"scan_id": "scan-1", "filename": "app.apk", "state": "done"}))
        (self.sdir / "report.html").write_text("<html></html>")
        (self.sdir / "dynamic_summary.json").write_text(json.dumps({"schema_version": 1, "agents": []}))
        self.patches = [
            patch.object(settings, "scan_dir", self.scan_dir),
            patch.object(settings, "dynamic_enabled", True),
            patch.object(settings, "dynamic_agent_bridge", False),
            patch.object(settings, "api_key", ""),
            patch.object(settings, "dynamic_runners_path", str(Path(self.tmp.name) / "runners.json")),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_report_options_roundtrip_updates_summary_and_regenerates(self):
        detail = ScanDetail(scan_id="scan-1", filename="app.apk", state="done",
                            created_at="2026-12-09T00:00:00Z", has_html=True)
        with patch.object(scanner, "get_scan_detail", return_value=detail), \
                patch.object(scanner, "regenerate_report", AsyncMock(return_value=True)) as regen:
            with TestClient(main.app) as client:
                r = client.get("/api/v1/scans/scan-1/report-options")
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.json()["options"]["default_lang"], "both")

                r2 = client.put("/api/v1/scans/scan-1/report-options", json={
                    "include_dynamic": True, "include_agent_appendix": True,
                    "include_action_log": False, "include_unreviewed_drafts": False,
                    "include_chat_transcript": True, "default_lang": "id",
                })
                self.assertEqual(r2.status_code, 200)
                self.assertTrue(r2.json()["report_regenerated"])
                regen.assert_awaited_once_with("scan-1")
                saved_summary = json.loads((self.sdir / "dynamic_summary.json").read_text())
                self.assertEqual(saved_summary["report_options"]["default_lang"], "id")
                self.assertIn("chat_transcript", saved_summary)

    def test_session_create_forwards_capture_logcat_in_start_command(self):
        sent = []

        class _WS:
            async def send_json(self, msg):
                sent.append(msg)

        conn = runners.attach("r1", _WS())
        conn.devices = [{"device_id": "r1:emu-1", "runner_id": "r1", "serial": "emu-1",
                         "label": "Emulator", "platform": "android", "frida_client_status": "available"}]
        runners.set_device_allowed("emu-1", True, actor="test", label="Emulator", reason="test")
        self.addCleanup(runners.reset_live)
        self.addCleanup(sessions._active_device.clear)
        self.addCleanup(sessions._scan_of.clear)

        with TestClient(main.app) as client:
            r = client.post("/api/v1/scans/scan-1/dynamic/sessions", json={
                "device_id": "r1:emu-1",
                "mode": "manual",
                "probes": [{"id": "android.crypto.cipher-trace"}],
                "options": {"capture_traffic": False, "capture_logcat": True},
                "consent": {"accepted": True, "statement_version": "2026-11"},
            })
            self.assertEqual(r.status_code, 201, r.text)
            self.assertTrue(r.json()["capture_logcat"])
            self.assertEqual(sent[0]["logcat"], {"enabled": True})


class UiLogsBypassAndTemplateTests(unittest.TestCase):
    def test_android_template_includes_egress_fallback_blocked_and_crosscheck(self):
        tpl = (Path(__file__).resolve().parents[2]
               / "core/src/main/resources/report-template/va-report-android.html").read_text(encoding="utf-8")
        for needle in ("egressTitle", "reviewerCrossOk", "reviewerCrossSame", "fbL", "blockedL",
                       "actionLogTitle", "draftsTitle", "transcriptTitle", "RO.default_lang"):
            self.assertIn(needle, tpl)

    def test_ui_logs_tab_and_nav_bypass_chip_in_index(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        from web.tests.test_ui_launcher import INDEX, _function
        src = INDEX.read_text(encoding="utf-8")
        self.assertIn('id="nav-bypass"', src)
        self.assertIn('id="dyn-view-logs"', src)
        self.assertIn('id="dyn-pane-logs"', src)
        self.assertIn('id="dyn-logcat"', src)
        self.assertIn('id="rpt-opts-card"', src)

        # Verify dynRenderLogs() filters and escapes XSS in node.
        script = "\n".join([
            "const esc = s => String(s ?? '').replace(/[&<>\"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));",
            "const escAttr = esc;",
            "const ico = () => '';",
            "const dynTimeMs = ms => '12:00:00.000';",
            "const dynTime = ms => '2026-12-09 12:00:00';",
            "const DYN_EV_CAP = 400;",
            "const els = {'dyn-logs': {innerHTML:'', scrollTop:0, scrollHeight:0}, 'dyn-log-count': {textContent:''}, 'dyn-log-detail': {innerHTML:''}};",
            "const document = {getElementById: id => els[id] || null};",
            "const dynView = {events:[",
            "  {seq:1, ts_ms:1000, source:'logcat', kind:'log.line', data:{level:'E', tag:'Auth', pid:1, tid:2, message:'<img src=x onerror=alert(1)>'}},",
            "  {seq:2, ts_ms:2000, source:'logcat', kind:'log.line', data:{level:'I', tag:'OkHttp', pid:1, tid:2, message:'GET /ok'}}",
            "], logQ:'', logLvl:'E', logSel:1, follow:false, session:{capture_logcat:true}};",
            _function(src, "dynRenderLogs"),
            "dynRenderLogs();",
            "console.log(JSON.stringify({html: els['dyn-logs'].innerHTML, count: els['dyn-log-count'].textContent, detail: els['dyn-log-detail'].innerHTML}));",
        ])
        done = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        res = json.loads(done.stdout)
        self.assertEqual(res["count"], "1 line")
        self.assertIn("Auth", res["html"])
        self.assertNotIn("OkHttp", res["html"])
        self.assertNotIn("<img", res["html"])
        self.assertIn("&lt;img", res["html"])
        self.assertNotIn("<img", res["detail"])


if __name__ == "__main__":
    unittest.main()
