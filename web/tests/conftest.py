"""pytest only: keep a developer's web/.env from turning on the built-in agent bridge during tests. With it on,
every TestClient(main.app) would start a real bridge runner process. Environment variables override .env."""
import os

os.environ["DYNAMIC_AGENT_BRIDGE"] = "0"
