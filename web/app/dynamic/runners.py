"""Runner registry: hashed tokens on disk, live WebSocket connections in memory.

Tokens are created by POST /api/v1/dynamic/runners/token and shown once. Only the SHA-256 of
a token is stored. A runner connects outbound (ADR-001) and presents its token as a Bearer
header. A second connection with the same runner_id replaces the first.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import WebSocket

from ..config import settings

log = logging.getLogger("malimite")
_lock = threading.Lock()


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _read_tokens() -> dict[str, Any]:
    path = Path(settings.dynamic_runners_path)
    if not path.exists():
        return {"runners": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        log.warning("dynamic runner store %s is unreadable; treating as empty", path)
        return {"runners": []}


def _write_tokens(data: dict[str, Any]) -> None:
    path = Path(settings.dynamic_runners_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def create_runner_token(label: str, bridge: bool = False) -> tuple[str, str]:
    """Returns (runner_id, token). The token is not recoverable afterwards.

    bridge=True is the web's own agent bridge runner (agent_hub.py): it gets a new token on every start, so the
    previous bridge record is revoked in the same write."""
    runner_id = "r-" + uuid.uuid4().hex[:12]
    token = secrets.token_urlsafe(32)
    with _lock:
        data = _read_tokens()
        if bridge:
            data["runners"] = [r for r in data["runners"] if not r.get("bridge")]
        data["runners"].append({
            "runner_id": runner_id,
            "label": label,
            "token_sha256": _digest(token),
            "created_at": int(time.time()),
            **({"bridge": True} if bridge else {}),
        })
        _write_tokens(data)
    return runner_id, token


def list_runner_records() -> list[dict[str, Any]]:
    return [{"runner_id": r["runner_id"], "label": r["label"], "created_at": r["created_at"]}
            for r in _read_tokens()["runners"]]


def runner_for_token(token: str) -> str | None:
    if not token:
        return None
    digest = _digest(token)
    for rec in _read_tokens()["runners"]:
        if hmac.compare_digest(rec["token_sha256"], digest):
            return rec["runner_id"]
    return None


def label_for(runner_id: str) -> str:
    for rec in _read_tokens()["runners"]:
        if rec["runner_id"] == runner_id:
            return rec["label"]
    return runner_id


@dataclass
class RunnerConn:
    runner_id: str
    label: str
    ws: WebSocket
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    devices: list[dict[str, Any]] = field(default_factory=list)
    active_sessions: list[str] = field(default_factory=list)
    frida_clients: list[str] | None = None    # versions in the runner's Frida client pool; None: not reported
    frida_auto_install: bool | None = None
    version: str | None = None                # the runner's own version from hello; None: not reported
    _pending: dict[str, asyncio.Future] = field(default_factory=dict, init=False, repr=False)

    async def send(self, message: dict[str, Any]) -> None:
        await self.ws.send_json(message)

    async def request(self, message: dict[str, Any], timeout: float = 20.0) -> dict[str, Any]:
        req_id = str(message.get("request_id") or uuid.uuid4().hex)
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[req_id] = fut
        try:
            await self.send({**message, "request_id": req_id})
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(req_id, None)

    def resolve_rpc(self, msg: dict[str, Any]) -> bool:
        req_id = str(msg.get("request_id") or "")
        fut = self._pending.get(req_id)
        if fut is None or fut.done():
            return False
        fut.set_result(msg)
        return True

    def fail_pending(self, reason: str) -> None:
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(ConnectionError(reason))
        self._pending.clear()


_live: dict[str, RunnerConn] = {}
_gone: dict[str, float] = {}   # runner_id -> last message time of its last socket (this process only)


def attach(runner_id: str, ws: WebSocket) -> RunnerConn:
    conn = RunnerConn(runner_id=runner_id, label=label_for(runner_id), ws=ws)
    previous = _live.get(runner_id)
    _live[runner_id] = conn
    if previous is not None:
        previous.fail_pending("runner reconnected")
        log.info("runner %s reconnected; the previous socket is replaced", runner_id)
    return conn


def detach(conn: RunnerConn) -> None:
    conn.fail_pending("runner disconnected")
    if _live.get(conn.runner_id) is conn:
        del _live[conn.runner_id]
        _gone[conn.runner_id] = conn.last_seen


def last_seen(runner_id: str) -> float | None:
    """When the runner last sent anything: now-ish while connected, else when its socket closed (None: not since
    this server started)."""
    conn = _live.get(runner_id)
    return conn.last_seen if conn else _gone.get(runner_id)


def get(runner_id: str) -> RunnerConn | None:
    return _live.get(runner_id)


def all_live() -> list[RunnerConn]:
    return list(_live.values())


def reset_live() -> None:
    """Test helper and startup: forget every connection."""
    _live.clear()
    _gone.clear()
