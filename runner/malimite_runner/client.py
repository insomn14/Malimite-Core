"""WebSocket client: connects outbound to the web service, reconnects with backoff, and keeps the
session manager's replay buffer flowing. Protocol: docs/dynamic-analysis/PROTOCOL.md, section 4."""
import asyncio
import json
import logging
from typing import Any

import websockets
from websockets.asyncio.client import connect

from . import frida_pool
from .backends.base import Backend
from .config import Config
from .session_manager import SessionManager

log = logging.getLogger("malimite_runner")
MAX_BACKOFF_S = 30.0


class RunnerClient:
    def __init__(self, cfg: Config, backend: Backend):
        self._cfg = cfg
        self._backend = backend

    async def run_forever(self) -> None:
        backoff = 1.0
        while True:
            try:
                await self._connect_once()
                backoff = 1.0
            except (OSError, websockets.exceptions.WebSocketException) as exc:
                log.warning("connection to the web service failed: %s", exc)
            except asyncio.CancelledError:
                raise
            log.info("reconnecting in %.0fs", backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF_S)

    async def _connect_once(self) -> None:
        loop = asyncio.get_running_loop()
        out: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

        def enqueue(msg: dict[str, Any]) -> None:
            out.put_nowait(msg)

        manager = SessionManager(self._backend, self._cfg, enqueue, loop)
        headers = {"Authorization": f"Bearer {self._cfg.token}"}
        async with connect(self._cfg.ws_url, additional_headers=headers, max_size=8 * 1024 * 1024) as ws:
            devices = await asyncio.to_thread(manager.devices)
            clients = await asyncio.to_thread(frida_pool.runner_info)  # frida_clients, frida_auto_install
            await ws.send(json.dumps({"type": "hello", "runner_id": self._cfg.label, "version": "0.1.0",
                                      "devices": devices, "active_sessions": manager.active_session_ids(),
                                      **clients}))
            reply = json.loads(await ws.recv())
            if reply.get("type") != "hello_ack" or not reply.get("accepted"):
                raise websockets.exceptions.InvalidMessage(f"hello refused: {reply}")
            await asyncio.to_thread(manager.stop_all_unknown, reply.get("stop_sessions") or [])
            cleaned = await asyncio.to_thread(manager.reconcile)
            if cleaned:
                log.warning("removed a leftover proxy or CA from: %s", ", ".join(cleaned))
            for msg in manager.replay_messages():
                await ws.send(json.dumps(msg))
            log.info("connected to %s with %d device(s)", self._cfg.web_url, len(devices))

            sender = asyncio.create_task(self._sender(ws, out))
            beat = asyncio.create_task(self._heartbeat(ws))
            poll = asyncio.create_task(self._poll_devices(manager, devices, enqueue))
            commands: set[asyncio.Task] = set()
            try:
                async for raw in ws:
                    msg = json.loads(raw)
                    kind = msg.get("type")
                    if kind == "command":
                        # A start can wait minutes (consent, install, the app being opened): run each command as its
                        # own task, so a stop (and acks) arriving meanwhile are read and acted on at once.
                        task = asyncio.create_task(manager.handle_command(msg))
                        commands.add(task)
                        task.add_done_callback(commands.discard)
                    elif kind == "ack":
                        manager.ack(str(msg.get("session_id")), int(msg.get("seq")))
            finally:
                sender.cancel()
                beat.cancel()
                poll.cancel()

    async def _sender(self, ws, out: asyncio.Queue) -> None:
        while True:
            msg = await out.get()
            if msg is None:
                return
            await ws.send(json.dumps(msg))

    async def _poll_devices(self, manager, last: list[dict[str, Any]], enqueue) -> None:
        """Send `devices` whenever the backend's list changes (only for backends with device_poll_s)."""
        interval = getattr(self._backend, "device_poll_s", None)
        if not interval:
            return
        while True:
            await asyncio.sleep(interval)
            try:
                now = await asyncio.to_thread(manager.devices)
            except Exception as exc:  # a failed listing must not drop the connection
                log.warning("listing devices failed: %s", exc)
                continue
            if now != last:
                last = now
                enqueue({"type": "devices", "devices": now})

    async def _heartbeat(self, ws) -> None:
        import time
        while True:
            await asyncio.sleep(self._cfg.heartbeat_s)
            await ws.send(json.dumps({"type": "heartbeat", "ts_ms": int(time.time() * 1000)}))
