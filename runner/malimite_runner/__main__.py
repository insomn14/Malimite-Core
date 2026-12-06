"""Entry point: python -m malimite_runner   (or the malimite-runner console script).

Environment (see config.py): MALIMITE_RUNNER_TOKEN, MALIMITE_WEB_URL, MALIMITE_FRIDA_SERVER,
MALIMITE_ADB_CONNECT, MALIMITE_API_KEY, MALIMITE_RUNNER_LABEL, MALIMITE_ADB, MALIMITE_RUNNER_WORKDIR, MALIMITE_BACKEND
(android, the default, or agent: phones reached through the web's Malimite Agent bridge).
Add --fake FIXTURE to replay a recorded event file instead of driving a device (no Frida needed).
"""
import argparse
import asyncio
import logging
from pathlib import Path

from .backends.base import Backend
from .client import RunnerClient
from .config import from_env


def _backend(args, cfg) -> Backend:
    if args.fake:
        from .backends.fake import FakeBackend
        return FakeBackend(Path(args.fake), delay_s=args.fake_delay)
    if cfg.backend == "agent":
        from .backends.agent import AgentBridgeBackend
        return AgentBridgeBackend(cfg.web_url, cfg.token, api_key=cfg.api_key,
                                  java_bridge=Path(cfg.java_bridge) if cfg.java_bridge else None)
    from .backends.android import AndroidBackend
    return AndroidBackend(adb=cfg.adb, frida_server=cfg.frida_server, adb_connect=cfg.adb_connect,
                          external_port=cfg.frida_port, server_port=cfg.frida_server_port, serials=cfg.serials,
                          java_bridge=Path(cfg.java_bridge) if cfg.java_bridge else None)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="malimite-runner")
    parser.add_argument("--fake", metavar="FIXTURE", help="replay a JSON Lines fixture instead of a device")
    parser.add_argument("--fake-delay", type=float, default=0.2, help="seconds between replayed events")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = from_env()
    client = RunnerClient(cfg, _backend(args, cfg))
    try:
        asyncio.run(client.run_forever())
    except KeyboardInterrupt:
        logging.getLogger("malimite_runner").info("stopped")


if __name__ == "__main__":
    main()
