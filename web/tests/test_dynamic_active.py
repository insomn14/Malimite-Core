"""GET /api/v1/dynamic/sessions/active: the sessions that are recording right now across every scan, which the
navigation's REC chip shows. It must list a live session, drop it once it ends, and stay empty while the
feature is off."""
from unittest.mock import patch

from web.app.config import settings
from web.tests import test_dynamic_sessions as base

ACTIVE_URL = "/api/v1/dynamic/sessions/active"


class ActiveSessionsTests(base.DynamicSessionTestCase):
    def test_empty_when_nothing_runs(self):
        self.assertEqual(self.client.get(ACTIVE_URL).json(), [])

    def test_empty_while_the_feature_is_off(self):
        with patch.object(settings, "dynamic_enabled", False):
            r = self.client.get(ACTIVE_URL)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), [])

    def test_lists_a_live_session_with_its_scan_and_drops_it_when_it_ends(self):
        runner_id, token = self._runner()
        cm, ws = self._connect(token)
        try:
            created = self.client.post(f"/api/v1/scans/{base.SCAN}/dynamic/sessions",
                                       json=base._body(f"{runner_id}:emu-5554")).json()
            sid = created["session_id"]
            ws.receive_json()   # the runner's start command
            ws.send_json({"type": "session_state", "session_id": sid, "state": "running"})
            self._wait_state(sid, "running")

            live = self.client.get(ACTIVE_URL).json()
            self.assertEqual([s["session_id"] for s in live], [sid])
            self.assertEqual(live[0]["scan_id"], base.SCAN)
            self.assertEqual(live[0]["state"], "running")
            self.assertEqual(live[0]["package"], base.BUNDLE)
            self.assertFalse(live[0]["capture_traffic"])
            # what the chip needs, and nothing it must not carry
            self.assertNotIn("consent", live[0])
            self.assertNotIn("probes", live[0])

            self.client.post(f"/api/v1/scans/{base.SCAN}/dynamic/sessions/{sid}/stop")
            ws.receive_json()   # the runner's stop command
            ws.send_json({"type": "session_state", "session_id": sid, "state": "done"})
            self._wait_state(sid, "done")
            self.assertEqual(self.client.get(ACTIVE_URL).json(), [])
        finally:
            cm.__exit__(None, None, None)
