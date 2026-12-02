"""Malimite Agent pairing: a one-time code behind the API key, the app's own token afterwards, and the QR code."""
import base64
import json
import subprocess
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from web.app import main
from web.app.config import settings
from web.app.dynamic import agents, qr

KEY = {"X-Api-Key": "s3cret"}
DEVICE = {"model": "Google Pixel 7", "android": "13", "sdk": 33, "abi": "x86_64", "agent_version": "0.1.0",
          "serial_secret": "dropped"}


class AgentPairingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for p in (patch.object(settings, "api_key", "s3cret"), patch.object(settings, "dynamic_enabled", True),
                  patch.object(settings, "dynamic_runners_path", str(Path(tmp.name) / "runners.json"))):
            p.start()
            self.addCleanup(p.stop)
        agents.reset()
        self.client = TestClient(main.app)

    def _pairing(self):
        r = self.client.post("/api/v1/dynamic/agents/pairing", json={"urls": ["http://127.0.0.1:7070"]}, headers=KEY)
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def test_code_is_single_use_and_the_link_carries_urls_and_code(self):
        p = self._pairing()
        data = json.loads(base64.urlsafe_b64decode(p["link"].split("d=", 1)[1] + "=="))
        self.assertEqual(data, {"v": 1, "urls": ["http://127.0.0.1:7070"], "code": p["code"]})
        self.assertTrue(p["qr_svg"].startswith("<svg"))
        first = self.client.post("/api/v1/dynamic/agents/pair", json={"code": p["code"], "device": DEVICE})
        self.assertEqual(first.status_code, 200, first.text)
        again = self.client.post("/api/v1/dynamic/agents/pair", json={"code": p["code"], "device": DEVICE})
        self.assertEqual(again.status_code, 403)
        stored = json.loads(Path(settings.dynamic_runners_path).read_text())["agents"][0]
        self.assertNotIn(first.json()["token"], json.dumps(stored))  # only the digest is kept
        self.assertNotIn("serial_secret", stored["device"])

    def test_expired_code_is_refused(self):
        p = self._pairing()
        with patch("web.app.dynamic.agents.time.time", return_value=agents.time.time() + agents.PAIR_TTL_S + 1):
            r = self.client.post("/api/v1/dynamic/agents/pair", json={"code": p["code"]})
        self.assertEqual(r.status_code, 403)

    def test_pairing_needs_the_api_key_but_the_app_does_not(self):
        self.assertEqual(self.client.post("/api/v1/dynamic/agents/pairing", json={"urls": ["http://x:1"]}).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/dynamic/agents/pair", json={"code": "nope"}).status_code, 403)
        bad = self.client.post("/api/v1/dynamic/agents/pairing", json={"urls": ["javascript:alert(1)"]}, headers=KEY)
        self.assertEqual(bad.status_code, 422)

    def test_heartbeat_with_the_agent_token_shows_in_the_list_and_unpair_revokes_it(self):
        token = self.client.post("/api/v1/dynamic/agents/pair", json={"code": self._pairing()["code"],
                                                                      "device": DEVICE}).json()["token"]
        beat = {"vpn": {"active": True, "package": "io.malimite.lab.crypto", "proxy": "127.0.0.1:8899", "error": None},
                "ca": {"present": True, "trust": "user"}, "paired": {"server": "x"}, "agent_version": "0.1.0"}
        self.assertEqual(self.client.post("/api/v1/dynamic/agents/heartbeat", json=beat).status_code, 401)
        ok = self.client.post("/api/v1/dynamic/agents/heartbeat", json=beat, headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(ok.status_code, 200, ok.text)
        beat = dict(beat, modes=["proxy", "tunnel"], vpn=dict(beat["vpn"], mode="tunnel"),
                    frida={"version": "16.5.6", "abi": "x86_64", "source": "strongR-frida", "port": 31337,
                           "downloaded": True, "running": False, "path": "/ignored"})
        self.client.post("/api/v1/dynamic/agents/heartbeat", json=beat, headers={"Authorization": f"Bearer {token}"})
        [a] = self.client.get("/api/v1/dynamic/agents", headers=KEY).json()
        self.assertEqual((a["status"]["vpn"]["mode"], a["status"]["frida"]["port"], a["status"]["modes"]),
                         ("tunnel", 31337, ["proxy", "tunnel"]))
        self.assertNotIn("path", a["status"]["frida"])  # a device path is not shown or kept
        self.assertEqual((a["device"]["model"], a["status"]["vpn"]["package"], a["status"]["ca"]["trust"]),
                         ("Google Pixel 7", "io.malimite.lab.crypto", "user"))
        self.assertEqual(self.client.delete(f"/api/v1/dynamic/agents/{a['agent_id']}", headers=KEY).status_code, 204)
        gone = self.client.post("/api/v1/dynamic/agents/heartbeat", json=beat, headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(gone.status_code, 401)

    def test_disabled_dynamic_hides_the_agent_routes(self):
        with patch.object(settings, "dynamic_enabled", False):
            self.assertEqual(self.client.post("/api/v1/dynamic/agents/pair", json={"code": "x"}).status_code, 404)
            self.assertEqual(self.client.get("/agent/pair").status_code, 404)

    def test_qr_opens_the_pair_page_with_the_code_in_the_fragment(self):
        p = self._pairing()
        self.assertEqual(p["page_url"], f"http://127.0.0.1:7070/agent/pair#{p['code']}")
        self.assertTrue(p["link"].startswith("malimite://pair?d="))
        page = self.client.get("/agent/pair")  # no API key: the phone's browser has none
        self.assertEqual(page.status_code, 200)
        self.assertIn("intent://pair?d=", page.text)
        self.assertIn("package=io.malimite.agent", page.text)
        self.assertEqual(page.headers["referrer-policy"], "no-referrer")

    def test_longest_origin_still_fits_in_the_qr_and_longer_is_refused(self):
        origin = "https://" + "a" * 171  # 179 characters
        r = self.client.post("/api/v1/dynamic/agents/pairing", json={"urls": [origin]}, headers=KEY)
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(len(qr.matrix(r.json()["page_url"])), 17 + 4 * 10)
        r = self.client.post("/api/v1/dynamic/agents/pairing", json={"urls": [origin + "a"]}, headers=KEY)
        self.assertEqual(r.status_code, 422)

    def test_the_app_unpairs_itself_with_its_token(self):
        token = self.client.post("/api/v1/dynamic/agents/pair", json={"code": self._pairing()["code"],
                                                                      "device": DEVICE}).json()["token"]
        auth = {"Authorization": f"Bearer {token}"}
        self.assertEqual(self.client.post("/api/v1/dynamic/agents/unpair").status_code, 401)
        self.assertEqual(self.client.post("/api/v1/dynamic/agents/unpair", headers=auth).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/dynamic/agents", headers=KEY).json(), [])
        self.assertEqual(self.client.post("/api/v1/dynamic/agents/unpair", headers=auth).status_code, 401)


@unittest.skipUnless(shutil.which("zbarimg"), "zbarimg not installed")
class QrDecodeTests(unittest.TestCase):
    def test_codes_of_every_supported_version_decode_back_to_the_text(self):
        from PIL import Image
        with tempfile.TemporaryDirectory() as tmp:
            for n in (10, 30, 70, 110, 150, 213):  # versions 1, 3, 5, 7, 8 (version info) and 10
                text = ("malimite://pair?d=" + "Ab9_-" * 50)[:n]
                g = qr.matrix(text)
                size = len(g) + 8
                img = Image.new("L", (size, size), 255)
                for y, row in enumerate(g):
                    for x, dark in enumerate(row):
                        if dark:
                            img.putpixel((x + 4, y + 4), 0)
                path = Path(tmp) / "qr.png"
                img.resize((size * 6, size * 6), Image.NEAREST).save(path)
                out = subprocess.run(["zbarimg", "-q", "--raw", str(path)], capture_output=True, text=True).stdout
                self.assertEqual(out.rstrip("\n"), text)


if __name__ == "__main__":
    unittest.main()
