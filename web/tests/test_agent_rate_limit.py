"""Rate limits on the Malimite Agent endpoints, with a clock the tests move by hand."""
from unittest.mock import patch

from starlette.websockets import WebSocketDisconnect

from web.app.dynamic import agent_hub, ratelimit
from web.tests.test_agent_bridge import BridgeTestCase

PAIR = "/api/v1/dynamic/agents/pair"
BEAT = "/api/v1/dynamic/agents/heartbeat"
DEVICE = {"model": "Pixel 7", "android": "14", "sdk": 34, "abi": "arm64-v8a", "agent_version": "0.3.0"}


class RateLimitTests(BridgeTestCase):
    def setUp(self):
        super().setUp()  # pairs one agent through the real route, then the limits start clean
        ratelimit.reset()
        self.now = 1000.0
        p = patch.object(ratelimit, "clock", lambda: self.now)
        p.start()
        self.addCleanup(p.stop)

    def _guess(self):
        return self.client.post(PAIR, json={"code": "wrong", "device": DEVICE})

    def test_pair_brute_force_is_locked_out_with_retry_after(self):
        for _ in range(10):
            self.assertEqual(self._guess().status_code, 403)
        r = self._guess()
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.headers["Retry-After"], "60")
        self.now += 60
        for _ in range(10):  # 20 failures in 10 minutes
            self.assertEqual(self._guess().status_code, 403)
        self.now += 60
        r = self._guess()
        self.assertEqual(r.status_code, 429)  # the per-minute window is clear; the failure lockout is not
        self.assertEqual(r.headers["Retry-After"], "480")
        self.now += 480
        self.assertEqual(self._guess().status_code, 403)

    def test_failures_from_many_addresses_hit_the_global_cap(self):
        for i in range(60):
            ratelimit.pair_failed(f"10.0.0.{i}")
        self.assertEqual(self._guess().status_code, 429)

    def test_a_heartbeat_every_30_s_for_an_hour_is_never_limited(self):
        h = {"Authorization": f"Bearer {self.agent_token}"}
        for _ in range(120):
            self.assertEqual(self.client.post(BEAT, json={}, headers=h).status_code, 200)
            self.now += 30

    def test_bad_tokens_lock_out_the_address(self):
        for _ in range(20):
            self.assertEqual(self.client.post(BEAT, json={}, headers={"Authorization": "Bearer no"}).status_code, 401)
        r = self.client.post(BEAT, json={}, headers={"Authorization": f"Bearer {self.agent_token}"})
        self.assertEqual(r.status_code, 429)
        self.assertIn("Retry-After", r.headers)

    def _ws(self, token):
        with self.assertRaises(WebSocketDisconnect) as cm:
            with self.client.websocket_connect("/api/v1/dynamic/agents/ws",
                                               headers={"Authorization": f"Bearer {token}"}) as ws:
                ws.receive()  # the first connect replaces nothing and then ends when the client leaves
        return cm.exception.code

    def test_websocket_attempts_are_limited_per_agent_and_per_address(self):
        for _ in range(20):
            self._connect(hello=False)
        self.assertEqual(self._ws(self.agent_token), 4429)
        self.now += 60
        self._connect()  # the window passed: the agent connects again
        self.assertIsNotNone(agent_hub.get(self.agent_id))

    def test_websocket_bad_tokens_lock_out_the_address(self):
        for _ in range(20):
            self.assertEqual(self._ws("no"), 4401)
        self.assertEqual(self._ws(self.agent_token), 4429)
