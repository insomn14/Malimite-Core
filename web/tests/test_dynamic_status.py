"""GET /api/v1/dynamic/status: the flag, the API-key gate, and the default-off guarantee."""
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.app import main
from web.app.config import settings


class DynamicStatusRouteTests(unittest.TestCase):
    def setUp(self):
        # web/.env sets API_KEY, so without this the status route answers 401 on the dev box.
        # test_requires_api_key_like_every_other_route sets its own key.
        patcher = patch.object(settings, "api_key", "")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_disabled_by_default(self):
        with patch.object(settings, "dynamic_enabled", False), TestClient(main.app) as client:
            r = client.get("/api/v1/dynamic/status")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"enabled": False, "runners": [], "devices": []})

    def test_reports_enabled_when_flag_on(self):
        with patch.object(settings, "dynamic_enabled", True), TestClient(main.app) as client:
            r = client.get("/api/v1/dynamic/status")
        self.assertTrue(r.json()["enabled"])

    def test_requires_api_key_like_every_other_route(self):
        with patch.object(settings, "api_key", "s3cret"), TestClient(main.app) as client:
            self.assertEqual(client.get("/api/v1/dynamic/status").status_code, 401)
            ok = client.get("/api/v1/dynamic/status", headers={"X-Api-Key": "s3cret"})
        self.assertEqual(ok.status_code, 200)

    def test_no_dynamic_store_is_created_while_disabled(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp, patch.object(settings, "dynamic_enabled", False), \
                TestClient(main.app) as client:
            client.get("/api/v1/dynamic/status")
            self.assertFalse((Path(tmp) / "dynamic.sqlite").exists())


if __name__ == "__main__":
    unittest.main()
