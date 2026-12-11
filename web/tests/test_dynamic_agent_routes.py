"""The D4a REST surface: the per-session agent mode, the audit log, and probe-draft review."""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aiosqlite
from fastapi.testclient import TestClient

from web.app import main
from web.app.config import settings
from web.app.dynamic import drafts, policy
from web.app.dynamic.store import ensure_dynamic_store

SCAN = "scan-1"
PKG = "io.malimite.sample.wallet"
MANIFEST = """
id: android.storage.sqlite-open
version: 1.0.0
platform: android
title: Trace SQLiteDatabase opens
category: STORAGE
phase: SECRETS
intrusiveness: passive
tests:
  rules: [MASTG-TEST-0203]
script: sqlite-open.js
emits: [storage.sqlite.open]
"""


class AgentRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.scans = root / "scans"
        self.scan_dir = self.scans / SCAN
        self.scan_dir.mkdir(parents=True)
        (self.scan_dir / "meta.json").write_text(json.dumps({"scan_id": SCAN, "filename": "app.apk",
                                                             "state": "done"}))
        (self.scan_dir / "scan.json").write_text(json.dumps({"bundleIdentifier": PKG}))
        for p in (patch.object(settings, "dynamic_enabled", True),
                  patch.object(settings, "scan_dir", self.scans),
                  patch.object(settings, "api_key", ""),
                  patch.object(settings, "dynamic_budget_config_path", str(root / "dynamic-budget.json")),
                  patch.object(settings, "dynamic_probes_user_dir", str(root / "user-probes"))):
            p.start()
            self.addCleanup(p.stop)
        asyncio.run(self._seed())
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    async def _seed(self):
        path = await ensure_dynamic_store(self.scan_dir)
        async with aiosqlite.connect(path) as db:
            await db.execute("INSERT INTO dyn_sessions (session_id, scan_id, state, mode, created_at) "
                             "VALUES ('s-1', ?, 'done', 'manual', 1)", (SCAN,))
            await db.commit()
        self.draft = await drafts.create(self.scan_dir, chat_session_id="chat-1", manifest_yaml=MANIFEST,
                                         script="// draft\n", rationale="verify sqlite writes")

    def test_mode_round_trip_and_the_refusal_of_bypass(self):
        r = self.client.put(f"/api/v1/scans/{SCAN}/dynamic/sessions/s-1/agent/mode", json={"mode": "plan"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["agent_mode"], "plan")
        self.assertEqual(asyncio.run(policy.session_mode(self.scan_dir)), ("plan", "s-1"))
        self.assertEqual(self.client.put(f"/api/v1/scans/{SCAN}/dynamic/sessions/s-1/agent/mode",
                                         json={"mode": "bypass"}).status_code, 422)
        self.assertEqual(self.client.put(f"/api/v1/scans/{SCAN}/dynamic/sessions/nope/agent/mode",
                                         json={"mode": "ask"}).status_code, 404)

    def test_the_audit_log_reports_the_mode_and_what_is_left_of_the_budget(self):
        asyncio.run(policy.record(self.scan_dir, chat_session_id="chat-1", tool="dynamic_start_session",
                                  args={"device_id": "r1:emu-5554"},
                                  decision=policy.Decision(policy.ALLOW, "modify_device"), mode="accept",
                                  approver="user"))
        body = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/agent/actions",
                               params={"chat_session_id": "chat-1"}).json()
        self.assertEqual(body["mode"], "ask")   # no session set a mode: the default is in force
        self.assertEqual(body["budget"]["actions_used"], 1)
        self.assertEqual(body["budget"]["max_actions"], settings.dynamic_agent_max_actions)
        self.assertEqual([a["tool"] for a in body["actions"]], ["dynamic_start_session"])
        self.assertEqual(body["actions"][0]["approver"], "user")

    def test_a_draft_is_listed_with_its_hash_and_its_source(self):
        listed = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/probe-drafts").json()
        self.assertEqual([d["id"] for d in listed], [self.draft["id"]])
        self.assertNotIn("script", listed[0])   # the list stays small; the detail carries the source
        one = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/probe-drafts/{self.draft['id']}").json()
        self.assertIn("sqlite-open", one["manifest_yaml"])
        self.assertEqual(one["script"], "// draft\n")
        self.assertEqual(self.client.get(f"/api/v1/scans/{SCAN}/dynamic/probe-drafts/nope").status_code, 404)

    def test_approving_a_draft_writes_the_probe_and_cannot_be_repeated(self):
        url = f"/api/v1/scans/{SCAN}/dynamic/probe-drafts/{self.draft['id']}/decide"
        r = self.client.post(url, json={"approve": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "approved")
        self.assertTrue((Path(settings.dynamic_probes_user_dir) / "android" / "sqlite-open.yaml").exists())
        self.assertTrue((Path(settings.dynamic_probes_user_dir) / "android" / "sqlite-open.meta.json").exists())
        ai_rows = self.client.get("/api/v1/dynamic/probes", params={"origin": "ai"}).json()
        self.assertEqual([(p["id"], p["origin"], p["scan_id"], p["package"], p["app_name"]) for p in ai_rows],
                         [("android.storage.sqlite-open", "ai", SCAN, PKG, "app.apk")])
        builtin_rows = self.client.get("/api/v1/dynamic/probes", params={"origin": "builtin"}).json()
        self.assertTrue(all(p["origin"] == "builtin" for p in builtin_rows))
        self.assertNotIn("android.storage.sqlite-open", {p["id"] for p in builtin_rows})
        self.assertEqual(self.client.delete("/api/v1/dynamic/probes/android.crypto.cipher-trace").status_code, 403)
        self.assertEqual(self.client.delete("/api/v1/dynamic/probes/android.storage.sqlite-open").status_code, 204)
        self.assertEqual(self.client.get("/api/v1/dynamic/probes", params={"origin": "ai"}).json(), [])
        self.assertEqual(self.client.post(url, json={"approve": False}).status_code, 409)

    def test_every_d4a_route_is_gone_while_dynamic_analysis_is_off(self):
        with patch.object(settings, "dynamic_enabled", False):
            for method, url in (("get", f"/api/v1/scans/{SCAN}/dynamic/agent/actions"),
                                ("get", f"/api/v1/scans/{SCAN}/dynamic/probe-drafts"),
                                ("get", f"/api/v1/scans/{SCAN}/dynamic/probe-drafts/{self.draft['id']}")):
                self.assertEqual(getattr(self.client, method)(url).status_code, 404, url)
            self.assertEqual(self.client.put(f"/api/v1/scans/{SCAN}/dynamic/sessions/s-1/agent/mode",
                                             json={"mode": "plan"}).status_code, 404)

    def test_config_dynamic_budget_get_put_and_delete(self):
        r = self.client.get("/api/v1/config/dynamic-budget")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["source"], "default")
        put = self.client.put("/api/v1/config/dynamic-budget", json={"max_actions": 300, "max_minutes": 480})
        self.assertEqual(put.status_code, 200)
        self.assertEqual((put.json()["max_actions"], put.json()["max_minutes"], put.json()["source"]), (300, 480.0, "ui"))
        actions_body = self.client.get(f"/api/v1/scans/{SCAN}/dynamic/agent/actions").json()
        self.assertEqual(actions_body["budget"]["max_actions"], 300)
        self.assertEqual(actions_body["budget"]["max_minutes"], 480.0)
        self.assertEqual(self.client.put("/api/v1/config/dynamic-budget", json={"max_actions": 0, "max_minutes": 60}).status_code, 422)
        reset = self.client.delete("/api/v1/config/dynamic-budget")
        self.assertEqual(reset.status_code, 200)
        self.assertEqual(reset.json()["source"], "default")


if __name__ == "__main__":
    unittest.main()
