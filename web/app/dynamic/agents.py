"""Malimite Agent (the Android app in the malimite-android repository): pairing codes, paired agents, heartbeats.

Pairing: the web UI asks for a one-time code (10 minutes, single use). The QR code opens <origin>/agent/pair#<code>
in the phone's browser (a camera app does not open a custom scheme), and that page hands the malimite://pair link to
the app. The code rides in the fragment, so it never reaches a server log or a Referer header. The app presents the code once and receives its own token. Only the SHA-256 of a code or a token is kept.
Agents are stored next to the runners, in the same file (settings.dynamic_runners_path, key "agents").
The last heartbeat of each agent is kept in memory only: it is status, not history.
"""
import base64
import hmac
import json
import secrets
import time
import uuid
from typing import Any

from . import runners

PAIR_TTL_S = 600
_codes: dict[str, float] = {}           # code sha256 -> expiry (unix time)
_beats: dict[str, dict[str, Any]] = {}  # agent_id -> {"at": unix time, "status": {...}}


def create_pairing(urls: list[str]) -> dict[str, Any]:
    now = time.time()
    for k in [k for k, exp in _codes.items() if exp < now]:
        del _codes[k]
    code = secrets.token_urlsafe(16)
    _codes[runners._digest(code)] = now + PAIR_TTL_S
    data = json.dumps({"v": 1, "urls": urls, "code": code}, separators=(",", ":")).encode()
    link = "malimite://pair?d=" + base64.urlsafe_b64encode(data).decode().rstrip("=")
    # The page builds the same link from its own origin, which the phone has just proved it can reach.
    page_url = f"{urls[0]}/agent/pair#{code}"
    return {"code": code, "link": link, "page_url": page_url, "expires_at": int(now + PAIR_TTL_S)}


def redeem(code: str, device: dict[str, Any]) -> tuple[str, str] | None:
    """(agent_id, token) for a valid unused code, else None. The code is spent either way it matches."""
    digest = runners._digest(code or "")
    exp = next((v for k, v in _codes.items() if hmac.compare_digest(k, digest)), None)
    if exp is None:
        return None
    del _codes[digest]
    if exp < time.time():
        return None
    agent_id = "a-" + uuid.uuid4().hex[:12]
    token = secrets.token_urlsafe(32)
    with runners._lock:
        data = runners._read_tokens()
        data.setdefault("agents", []).append({"agent_id": agent_id, "token_sha256": runners._digest(token),
                                              "device": device, "paired_at": int(time.time())})
        runners._write_tokens(data)
    runners.set_device_allowed(
        f"agent:{agent_id}",
        True,
        actor="pairing",
        label=str((device or {}).get("model") or f"Agent {agent_id}"),
        reason="agent_paired",
    )
    return agent_id, token


def agent_for_token(token: str) -> str | None:
    if not token:
        return None
    digest = runners._digest(token)
    for rec in runners._read_tokens().get("agents", []):
        if hmac.compare_digest(rec["token_sha256"], digest):
            return rec["agent_id"]
    return None


def heartbeat(agent_id: str, status: dict[str, Any]) -> None:
    _beats[agent_id] = {"at": int(time.time()), "status": status}


def list_agents() -> list[dict[str, Any]]:
    out = []
    for rec in runners._read_tokens().get("agents", []):
        beat = _beats.get(rec["agent_id"]) or {}
        out.append({"agent_id": rec["agent_id"], "device": rec.get("device") or {}, "paired_at": rec.get("paired_at"),
                    "last_seen": beat.get("at"), "status": beat.get("status")})
    return out


def remove(agent_id: str) -> bool:
    with runners._lock:
        data = runners._read_tokens()
        before = len(data.get("agents", []))
        data["agents"] = [a for a in data.get("agents", []) if a["agent_id"] != agent_id]
        if len(data["agents"]) == before:
            return False
        allow_map = data.get("device_allowlist")
        if isinstance(allow_map, dict):
            allow_map.pop(f"agent:{agent_id}", None)
        runners._write_tokens(data)
    _beats.pop(agent_id, None)
    return True


def reset() -> None:
    """Tests only."""
    from . import ratelimit
    _codes.clear()
    _beats.clear()
    ratelimit.reset()
