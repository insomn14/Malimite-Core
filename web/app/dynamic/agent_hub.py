"""Agent bridge, web side (docs/dynamic-analysis/AGENT_BRIDGE.md sections 1-4 and 7.1-7.2).

A paired Malimite Agent holds a WebSocket to /api/v1/dynamic/agents/ws. The web's own bridge runner (a child
process started here) drives the phone through it: commands go out as `cmd` and come back as `result`, and its
frida client reaches the phone's frida-server through a TCP relay (a 127.0.0.1 listener per tunnel; each accepted
connection becomes a stream of binary frames on the agent socket). For traffic capture the agent opens streams too
(`tcp_connect`, even ids) to a named target the bridge runner registered, which maps to a 127.0.0.1 port here.

Trust: the agent authenticates with its pairing token and may only answer commands, report status, open streams to
registered targets and send bytes for open streams. The bridge API takes only the token of the runner this process
started. Everything an agent or the runner sends is validated here; neither is trusted with a file path, a host or a
stream id it did not get.
"""
import asyncio
import itertools
import json
import logging
import os
import re
import secrets
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..config import settings
from . import agents, ratelimit, runners, sessions
from .models import AgentStatusIn

log = logging.getLogger("malimite")

PING_S = 20.0           # module-level so tests can shorten it
MISSED_PONGS = 3
OPEN_TIMEOUT_S = 15.0   # tcp_open: the agent only connects to a local port
CONNECT_TIMEOUT_S = 5.0  # tcp_connect: the web connects to a registered 127.0.0.1 target
MAX_AGENT_STREAMS = 64  # open agent-initiated streams per connection
INSTALL_TIMEOUT_S = 300.0  # download + pm install of a large APK over a phone link
MAX_QUEUED = 1 << 20    # 1 MiB, the back-pressure limit of section 3
APK_TTL_S = 600

# Why an agent's last connection ended, so a session that cannot reach it says something the user can act on
# rather than "is the switch on?". A socket that stops answering pings without closing is the signature of a
# wedged link, not of a phone that went away: TCP is still up, nothing crosses it.
_drops: dict[str, tuple[str, float]] = {}
DROP_UNANSWERED = "unanswered"
DROP_CLOSED = "closed"
DROP_HINTS = {
    DROP_UNANSWERED:
        "the phone stopped answering, but never closed the connection, so the link between it and this server "
        "went dead while it still looked up. Over USB this is the adb reverse channel wedging: `adb usb` brings "
        "it back (`adb reconnect`, restarting the adb server and restarting adbd do not). Then start again.",
    DROP_CLOSED:
        "the phone closed the connection, so check that Malimite Agent is still running and that "
        "\"Sessions from this server\" is on, then start again.",
}


def _note_drop(agent_id: str, reason: str) -> None:
    _drops[agent_id] = (reason, time.time())


def drop_hint(agent_id: str) -> str | None:
    """One sentence on why the agent is not here, from how its last connection ended."""
    entry = _drops.get(agent_id)
    return DROP_HINTS.get(entry[0]) if entry else None
BRIDGE_LABEL = "Malimite Agent bridge"
RESTART_EVERY_S = 60.0
_CHUNK = 64 * 1024
_RUNNER_DIR = Path(__file__).resolve().parents[3] / "runner"
_APK_PATH = re.compile(r"^/api/v1/dynamic/apk/([A-Za-z0-9_-]{8,64})$")

router = APIRouter(prefix="/api/v1/dynamic", tags=["dynamic"])


class AgentGone(Exception):
    pass


def _gate() -> None:
    if not settings.dynamic_enabled:
        raise HTTPException(status_code=404, detail="Dynamic analysis is disabled (DYNAMIC_ENABLED=false)")


# ── one connected agent ────────────────────────────────────────────────────────

class _Tunnel:
    def __init__(self, port: int, session_id: str):
        self.port = port
        self.session_id = session_id
        self.server: asyncio.base_events.Server | None = None
        self.local_port = 0
        self.streams: set[int] = set()


class _Target:
    """A name the agent may tcp_connect to (section 7.2), mapped to 127.0.0.1:port on the server."""

    def __init__(self, name: str, port: int, session_id: str):
        self.name = name
        self.port = port
        self.session_id = session_id
        self.streams: set[int] = set()


class _Stream:
    def __init__(self, sid: int, writer: asyncio.StreamWriter | None, owner: _Tunnel | _Target):
        self.sid = sid
        self.writer = writer    # None while an agent-initiated stream is still connecting
        self.owner = owner
        self.opened = False


class AgentConn:
    def __init__(self, agent_id: str, ws: WebSocket, origin: str):
        self.agent_id = agent_id
        self.ws = ws
        self.origin = origin
        self.connected_at = int(time.time())
        self.status: dict[str, Any] | None = None   # None until hello
        self.root = False
        self.sessions_enabled = False
        self.missed = 0
        self.closed = False
        self._ids = itertools.count(1)
        self._next_sid = 1
        self._pending: dict[str, asyncio.Future] = {}
        self._send_lock = asyncio.Lock()
        # Section 2.1: the stream socket, when the agent opened one. Relay bytes are the only thing that can be
        # megabytes long, so they get their own socket and their own lock; commands and pings never queue behind
        # them. An agent that opens no stream socket (before 0.3.4) keeps everything on the one socket.
        self.data_ws: WebSocket | None = None
        self._data_lock = asyncio.Lock()
        self.streams: dict[int, _Stream] = {}
        self.tunnels: dict[int, _Tunnel] = {}   # local_port -> tunnel
        self.targets: dict[str, _Target] = {}   # name -> target

    async def send_json(self, msg: dict[str, Any]) -> None:
        async with self._send_lock:
            await self.ws.send_text(json.dumps(msg, separators=(",", ":")))

    async def send_stream_json(self, msg: dict[str, Any]) -> None:
        """Everything that must stay in order with a stream's bytes: it travels on the same socket as they do."""
        ws, lock = (self.data_ws, self._data_lock) if self.data_ws is not None else (self.ws, self._send_lock)
        async with lock:
            await ws.send_text(json.dumps(msg, separators=(",", ":")))

    async def send_bytes(self, data: bytes) -> None:
        # Awaited by the stream's reader, so a slow agent link stops it from reading the local socket: the queue
        # for the agent is bounded by the socket's own send buffer, well under MAX_QUEUED.
        ws, lock = (self.data_ws, self._data_lock) if self.data_ws is not None else (self.ws, self._send_lock)
        async with lock:
            await ws.send_bytes(data)

    async def cmd(self, op: str, args: dict[str, Any], timeout: float, stream: bool = False) -> dict[str, Any]:
        """The agent's result as {"ok": True, "data": {...}} or {"ok": False, "error": "..."}.
        Raises asyncio.TimeoutError or AgentGone."""
        if self.closed:
            raise AgentGone()
        cid = f"c{next(self._ids)}"
        fut = asyncio.get_running_loop().create_future()
        self._pending[cid] = fut
        try:
            msg = {"type": "cmd", "id": cid, "op": op, "args": args}
            await (self.send_stream_json(msg) if stream else self.send_json(msg))
            return await asyncio.wait_for(fut, timeout)
        except (WebSocketDisconnect, RuntimeError) as exc:
            raise AgentGone() from exc
        finally:
            self._pending.pop(cid, None)

    # ── messages from the agent ──

    def on_text(self, msg: dict[str, Any]) -> None:
        kind = msg.get("type")
        if kind in ("hello", "status"):
            self._on_status(msg)
            if kind == "hello":
                # Offer the stream socket (section 2.1). An agent that does not know the message ignores it, and
                # one that does opens its second socket only because this server said it understands one.
                _spawn(self.send_json({"type": "welcome", "stream_socket": True}))
        elif kind == "result":
            fut = self._pending.get(msg.get("id")) if isinstance(msg.get("id"), str) else None
            if fut is None or fut.done():
                return
            if msg.get("ok") is True:
                data = msg.get("data")
                fut.set_result({"ok": True, "data": data if isinstance(data, dict) else {}})
            else:
                err = msg.get("error")
                fut.set_result({"ok": False, "error": err[:500] if isinstance(err, str) and err
                                else "The agent refused the command"})
        elif kind == "pong":
            self.missed = 0
            if self.status is not None:  # keeps Last seen in Paired agents current while nothing changes
                agents.heartbeat(self.agent_id, self.status)
        elif kind == "ping":
            _spawn(self.send_json({"type": "pong"}))
        elif kind == "tcp_close":
            sid = msg.get("stream")
            if isinstance(sid, int) and not isinstance(sid, bool):
                self.end_stream(sid, notify=False)
        elif kind == "tcp_connect":
            self._on_tcp_connect(msg.get("stream"), msg.get("target"))

    def _on_status(self, msg: dict[str, Any]) -> None:
        raw = msg.get("status")
        if not isinstance(raw, dict):
            return
        try:
            status = AgentStatusIn.model_validate(raw).model_dump()
        except ValidationError:
            return
        # The spec puts root and sessions_enabled in the status object; a flat message is accepted too.
        self.root = (raw.get("root", msg.get("root"))) is True
        self.sessions_enabled = (raw.get("sessions_enabled", msg.get("sessions_enabled"))) is True
        self.status = status
        agents.heartbeat(self.agent_id, status)

    def on_bytes(self, frame: bytes) -> None:
        if len(frame) <= 4:  # a bare id is a keep-alive
            return
        stream = self.streams.get(struct.unpack(">I", frame[:4])[0])
        if stream is None or not stream.opened:  # only streams that are open on both sides
            return
        stream.writer.write(frame[4:])
        # ponytail: no per-stream pause towards the agent (one socket carries every stream). A local reader that
        # falls this far behind is dropped instead; frida's client reads as fast as loopback allows.
        if stream.writer.transport.get_write_buffer_size() > 8 * MAX_QUEUED:
            log.warning("agent %s: stream %d dropped, its local reader is not keeping up", self.agent_id, stream.sid)
            self.end_stream(stream.sid, notify=True)

    # ── TCP relay ──

    async def open_tunnel(self, port: int, session_id: str) -> int:
        tun = _Tunnel(port, session_id)
        tun.server = await asyncio.start_server(lambda r, w: self._serve(tun, r, w), "127.0.0.1", 0)
        tun.local_port = tun.server.sockets[0].getsockname()[1]
        self.tunnels[tun.local_port] = tun
        return tun.local_port

    def close_tunnel(self, local_port: int) -> bool:
        tun = self.tunnels.pop(local_port, None)
        if tun is None:
            return False
        tun.server.close()
        for sid in list(tun.streams):
            self.end_stream(sid, notify=True)
        return True

    async def _serve(self, tun: _Tunnel, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.closed or tun.local_port not in self.tunnels:
            writer.close()
            return
        sid = self._next_sid
        self._next_sid += 2
        stream = _Stream(sid, writer, tun)
        self.streams[sid] = stream
        tun.streams.add(sid)
        try:
            res = await self.cmd("tcp_open", {"stream": sid, "port": tun.port, "session_id": tun.session_id},
                                 OPEN_TIMEOUT_S)
            if not res["ok"]:
                log.info("agent %s refused stream %d to port %d: %s", self.agent_id, sid, tun.port, res["error"])
                return
            stream.opened = True
            await self._pump(sid, reader)
        except (AgentGone, asyncio.TimeoutError, ConnectionError, WebSocketDisconnect, RuntimeError):
            pass
        finally:
            self.end_stream(sid, notify=True)

    async def _pump(self, sid: int, reader: asyncio.StreamReader) -> None:
        """Local socket -> agent until either side ends the stream."""
        while sid in self.streams:
            data = await reader.read(_CHUNK)
            if not data:
                break
            await self.send_bytes(struct.pack(">I", sid) + data)

    # ── agent-initiated streams (section 7.1) ──

    def add_target(self, name: str, port: int, session_id: str) -> None:
        self.close_target(name)  # re-registering a name replaces it and ends its streams
        self.targets[name] = _Target(name, port, session_id)

    def close_target(self, name: str) -> bool:
        target = self.targets.pop(name, None)
        if target is None:
            return False
        for sid in list(target.streams):
            self.end_stream(sid, notify=True)
        return True

    def _refuse_connect(self, sid: Any, error: str) -> None:
        log.info("agent %s: tcp_connect %r refused: %s", self.agent_id, sid, error)
        _spawn(self.send_stream_json({"type": "tcp_connected", "stream": sid, "ok": False, "error": error}))

    def _on_tcp_connect(self, sid: Any, name: Any) -> None:
        if self.closed:
            return
        if isinstance(sid, bool) or not isinstance(sid, int) or not 0 < sid <= 0xFFFFFFFF or sid % 2:
            # Not echoed back: a value that is no valid stream id means nothing to the agent either.
            return self._refuse_connect(None, "stream must be an even uint32 above 0")
        if sid in self.streams:
            return self._refuse_connect(sid, "stream id is in use")
        target = self.targets.get(name) if isinstance(name, str) else None
        if target is None:
            return self._refuse_connect(sid, "unknown target")
        if sum(1 for s in self.streams if s % 2 == 0) >= MAX_AGENT_STREAMS:
            return self._refuse_connect(sid, f"too many open streams (at most {MAX_AGENT_STREAMS})")
        # Reserved now, so a duplicate id or the limit is seen before the connect finishes.
        self.streams[sid] = _Stream(sid, None, target)
        target.streams.add(sid)
        _spawn(self._connect(sid, target))

    async def _connect(self, sid: int, target: _Target) -> None:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", target.port),
                                                    CONNECT_TIMEOUT_S)
        except (OSError, asyncio.TimeoutError) as exc:
            self.end_stream(sid, notify=False)
            if not self.closed:
                self._refuse_connect(sid, f"cannot connect to {target.name}: {str(exc) or 'timed out'}")
            return
        stream = self.streams.get(sid)
        if stream is None:  # the agent closed it, the target was removed or the socket ended meanwhile
            writer.close()
            if not self.closed:
                self._refuse_connect(sid, "stream was closed")
            return
        stream.writer = writer
        stream.opened = True
        try:
            await self.send_stream_json({"type": "tcp_connected", "stream": sid, "ok": True})
            await self._pump(sid, reader)
        except (ConnectionError, WebSocketDisconnect, RuntimeError):
            pass
        finally:
            self.end_stream(sid, notify=True)

    def end_stream(self, sid: int, notify: bool) -> None:
        stream = self.streams.pop(sid, None)
        if stream is None:
            return
        stream.owner.streams.discard(sid)
        if stream.writer is not None:
            stream.writer.close()
        if notify and stream.opened and not self.closed:
            _spawn(self._tcp_close(sid))

    async def _tcp_close(self, sid: int) -> None:
        try:
            await self.cmd("tcp_close", {"stream": sid}, OPEN_TIMEOUT_S, stream=True)
        except (AgentGone, asyncio.TimeoutError):
            pass

    def shutdown(self) -> None:
        """Idempotent: the socket is gone or replaced. Fails waiting commands and closes every tunnel and stream."""
        self.closed = True
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(AgentGone())
        for port in list(self.tunnels):
            self.close_tunnel(port)
        for name in list(self.targets):
            self.close_target(name)
        for sid in list(self.streams):
            self.end_stream(sid, notify=False)


_live: dict[str, AgentConn] = {}
_background: set[asyncio.Task] = set()


def _spawn(coro) -> None:
    task = asyncio.create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)


def get(agent_id: str) -> AgentConn | None:
    return _live.get(agent_id)


def bridge_state(agent_id: str) -> dict[str, Any] | None:
    """For Paired agents: None when the agent has no bridge socket."""
    conn = _live.get(agent_id)
    if conn is None or conn.status is None:
        return None
    return {"connected": True, "sessions_enabled": conn.sessions_enabled, "root": conn.root,
            "connected_at": conn.connected_at,
            "runner": bool(_bridge_runner and runners.get(_bridge_runner))}


async def frida_prompt(agent_id: str, reason: str) -> bool:
    """The agent shows a notification that opens its Frida server screen. 409 without a bridge socket. True when the
    agent did not show it because it showed one less than 60 s ago (it answers {throttled: true})."""
    conn = _live.get(agent_id)
    if conn is None or conn.status is None:
        raise HTTPException(status_code=409, detail="This phone is not connected to the server. Open Malimite Agent "
                                                    "and switch on Sessions from this server.")
    try:
        res = await conn.cmd("frida_prompt", {"reason": reason}, 15)
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="The agent did not answer in 15 s")
    except AgentGone:
        raise HTTPException(status_code=409, detail="The agent disconnected")
    if not res.get("ok"):
        raise HTTPException(status_code=502, detail=str(res.get("error") or "The agent refused the prompt")[:300])
    data = res.get("data")
    return isinstance(data, dict) and data.get("throttled") is True


async def disconnect(agent_id: str) -> None:
    """An unpaired agent's token is revoked; its open socket must not outlive it."""
    conn = _live.pop(agent_id, None)
    if conn is not None:
        conn.shutdown()
        try:
            await conn.ws.close(code=4401)
        except Exception:  # already gone
            pass


async def release_session(device_id: str, session_id: str) -> None:
    """The bridge runner went away during a session (crash, restart), so its teardown never ran: undo the traffic
    redirect and the system CA on the phone the way teardown_traffic would, so the app is not left without network.
    Best effort; an agent whose socket dropped cleans up by itself (section 7.3)."""
    prefix = f"{_bridge_runner}:agent:"
    if not _bridge_runner or not device_id.startswith(prefix):
        return
    conn = _live.get(device_id[len(prefix):])
    if conn is None or conn.status is None:
        return
    for op in ("redirect_stop", "system_ca_remove"):
        try:
            await conn.cmd(op, {"session_id": session_id}, 30)
        except Exception as exc:  # AgentGone, timeout: the agent's own cleanup on disconnect remains
            log.warning("could not %s for session %s after the bridge runner left: %s", op, session_id, exc)
    conn.close_target("socks")


def reset() -> None:
    """Tests only."""
    global _bridge_runner
    for conn in list(_live.values()):
        conn.closed = True
    _live.clear()
    _drops.clear()
    _apk_codes.clear()
    _bridge_runner = None


# ── agent socket ───────────────────────────────────────────────────────────────

def _origin(ws: WebSocket) -> str:
    """The origin the agent reached this server at: the install URL must be same-origin for the agent."""
    scheme = "https" if ws.url.scheme in ("wss", "https") else "http"
    return f"{scheme}://{ws.url.netloc}"


async def _pinger(conn: AgentConn) -> None:
    while True:
        await asyncio.sleep(PING_S)
        if conn.missed >= MISSED_PONGS:
            log.info("agent %s missed %d pongs; closing its socket", conn.agent_id, conn.missed)
            return
        conn.missed += 1
        await conn.send_json({"type": "ping"})


async def _stream_socket(ws: WebSocket, agent_id: str) -> None:
    """The agent's second socket (section 2.1), carrying relay bytes and the messages ordered with them. It joins
    the control connection that is already up; losing it ends that connection, so no stream is left half-open."""
    conn = _live.get(agent_id)
    if conn is None or conn.closed or conn.data_ws is not None:
        await ws.close(code=4412)  # no control connection to join, or it already has one
        return
    await ws.accept()
    conn.data_ws = ws
    log.info("agent %s opened its stream socket; the relay no longer shares the control socket", agent_id)
    try:
        await _reader(conn, ws)
    finally:
        if conn.data_ws is ws:
            conn.data_ws = None
            _drop_conn(conn, DROP_CLOSED)
            try:
                await conn.ws.close(code=4408)
            except Exception:  # already gone
                pass
        try:
            await ws.close(code=4408)
        except Exception:
            pass


def _drop_conn(conn: AgentConn, reason: str) -> None:
    """Take the agent out of the listing and shut its connection down. Either socket's handler may get here first."""
    if _live.get(conn.agent_id) is conn:
        _note_drop(conn.agent_id, reason)
        del _live[conn.agent_id]
    conn.shutdown()


async def _reader(conn: AgentConn, ws: WebSocket | None = None) -> None:
    ws = ws if ws is not None else conn.ws
    while True:
        msg = await ws.receive()
        if msg["type"] == "websocket.disconnect":
            return
        if msg.get("bytes") is not None:
            conn.on_bytes(msg["bytes"])
        elif msg.get("text") is not None:
            try:
                obj = json.loads(msg["text"])
            except ValueError:
                continue
            if isinstance(obj, dict):
                conn.on_text(obj)


@router.websocket("/agents/ws")
async def agent_socket(ws: WebSocket) -> None:
    if not settings.dynamic_enabled:
        await ws.close(code=4404)
        return
    ip = ratelimit.client_ip(ws)
    if ratelimit.BAD_TOKEN_IP.retry_after(ip) or ratelimit.WS_IP.hit(ip):
        await ws.close(code=4429)  # before accept: the client sees an HTTP 403 and keeps backing off
        return
    auth = ws.headers.get("authorization", "")
    agent_id = agents.agent_for_token(auth[7:] if auth.lower().startswith("bearer ") else "")
    if agent_id is None:
        ratelimit.BAD_TOKEN_IP.add(ip)
        await ws.close(code=4401)
        return
    if ratelimit.WS_AGENT.hit(agent_id):
        await ws.close(code=4429)
        return
    if ws.query_params.get("role") == "stream":
        await _stream_socket(ws, agent_id)
        return
    await ws.accept()
    conn = AgentConn(agent_id, ws, _origin(ws))
    previous = _live.get(agent_id)
    _live[agent_id] = conn
    if previous is not None:
        log.info("agent %s reconnected; the previous socket is replaced", agent_id)
        previous.shutdown()
        try:
            await previous.ws.close(code=4409)
        except Exception:  # already gone
            pass
    _drops.pop(agent_id, None)
    tasks = [asyncio.create_task(_reader(conn)), asyncio.create_task(_pinger(conn))]
    pinger = tasks[1]
    unanswered = False
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        unanswered = pinger in done  # the pinger only returns when the agent has missed MISSED_PONGS pongs
    finally:
        for t in tasks:
            t.cancel()
            if t.done() and not t.cancelled():
                t.exception()  # a send or receive on a dead socket; already handled by ending the connection
        # Not for a socket already replaced by a reconnect: that agent is here, this handler is just catching up.
        _drop_conn(conn, DROP_UNANSWERED if unanswered else DROP_CLOSED)
        data, conn.data_ws = conn.data_ws, None  # its reader ends with it, which is what frees the stream socket
        for sock in (data, ws):
            if sock is None:
                continue
            try:
                await sock.close(code=4408)
            except Exception:
                pass


# ── one-time APK download for agents ──────────────────────────────────────────

_apk_codes: dict[str, tuple[str, Path, float]] = {}  # code sha256 -> (agent_id, file, expiry)


def _issue_apk_code(agent_id: str, path: Path) -> str:
    now = time.time()
    for k in [k for k, (_, _, exp) in _apk_codes.items() if exp < now]:
        del _apk_codes[k]
    code = secrets.token_urlsafe(24)
    _apk_codes[runners._digest(code)] = (agent_id, path, now + APK_TTL_S)
    return code


@router.get("/agents/apk/{code}")
async def agent_apk(code: str, request: Request, authorization: str = Header("")) -> FileResponse:
    _gate()
    agent_id = ratelimit.agent_from_header(ratelimit.client_ip(request), authorization)
    digest = runners._digest(code)
    entry = _apk_codes.get(digest)
    # Another agent's code stays valid for its owner: a wrong agent learns nothing and spends nothing.
    if entry is None or entry[0] != agent_id:
        raise HTTPException(status_code=404, detail="APK code is unknown, used or expired")
    del _apk_codes[digest]
    if entry[2] < time.time() or not entry[1].exists():
        raise HTTPException(status_code=404, detail="APK code is unknown, used or expired")
    return FileResponse(entry[1], media_type="application/vnd.android.package-archive", filename="app.apk")


# ── bridge API (the bridge runner only) ────────────────────────────────────────

_bridge_runner: str | None = None   # the runner id this process started; set by start_bridge


def _bridge_auth(authorization: str) -> None:
    _gate()
    runner_id = runners.runner_for_token(authorization.removeprefix("Bearer ").strip())
    if runner_id is None:
        raise HTTPException(status_code=401, detail="unknown runner token")
    if _bridge_runner is None or runner_id != _bridge_runner:
        raise HTTPException(status_code=403, detail="Only the agent bridge runner may use the bridge API")


def _conn(agent_id: str) -> AgentConn:
    conn = _live.get(agent_id)
    if conn is None or conn.status is None:
        raise HTTPException(status_code=404, detail="agent is not connected")
    return conn


async def _call(conn: AgentConn, op: str, args: dict[str, Any], timeout: float) -> dict[str, Any]:
    try:
        return await conn.cmd(op, args, timeout)
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail=f"The agent did not answer {op} in {timeout:g} s")
    except AgentGone:
        raise HTTPException(status_code=404, detail="agent is not connected")


_SID = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class CmdIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # install and tcp_* are not here: the web builds the install URL itself and owns the stream ids.
    op: Literal["status", "consent", "frida_start", "frida_stop", "frida_prompt", "app_uid", "app_pid", "force_stop",
                "redirect_start", "redirect_stop", "system_ca_install", "system_ca_remove"]
    args: dict[str, Any] = Field(default_factory=dict)
    timeout_s: float = Field(default=30, gt=0, le=180)


class InstallIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    apk_path: str = Field(max_length=300)
    package: str = Field(max_length=200)
    session_id: str = _SID
    # Uninstall the package first (it is on the phone signed with another key). Only for a session whose options
    # say so: the tester agreed to delete the app's data in the consent dialog.
    reinstall: bool = False
    # Skip APK installation when the package is already present on the phone (unless reinstall=True).
    skip_if_installed: bool = False


class TunnelIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port: int = Field(ge=1, le=65535)
    session_id: str = _SID


class TargetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z]{1,16}$")
    port: int = Field(ge=1, le=65535)
    session_id: str = _SID


def _on_agent(session_id: str, agent_id: str) -> bool:
    """The session is live on this agent's bridge device."""
    return sessions._active_device.get(session_id) == f"{_bridge_runner}:agent:{agent_id}"


@router.get("/bridge/agents")
async def bridge_agents(authorization: str = Header("")) -> list[dict[str, Any]]:
    _bridge_auth(authorization)
    paired = {a["agent_id"]: a for a in agents.list_agents()}
    out = []
    for conn in list(_live.values()):
        if conn.status is None or conn.agent_id not in paired:
            continue
        dev = paired[conn.agent_id]["device"]
        out.append({"agent_id": conn.agent_id,
                    "device": {k: dev.get(k) for k in ("model", "android", "sdk", "abi", "agent_version")},
                    "status": dict(conn.status, root=conn.root, sessions_enabled=conn.sessions_enabled),
                    "connected_at": conn.connected_at})
    return out


@router.get("/bridge/agents/{agent_id}/drop")
async def bridge_agent_drop(agent_id: str, authorization: str = Header("")) -> dict[str, Any]:
    """Why this agent is not connected, asked only when it is missing from the listing: the answer turns a dead
    end into something to do. Unknown to this process (a restart, or it never connected) gives a null hint."""
    _bridge_auth(authorization)
    entry = _drops.get(agent_id)
    return {"reason": entry[0] if entry else None, "at": entry[1] if entry else None,
            "hint": drop_hint(agent_id)}


@router.post("/bridge/agents/{agent_id}/cmd")
async def bridge_cmd(agent_id: str, body: CmdIn, authorization: str = Header("")) -> dict[str, Any]:
    _bridge_auth(authorization)
    # A CA certificate is up to 8 KiB of DER, about 11 KiB as base64; nothing else comes close to 4 KiB.
    if len(json.dumps(body.args)) > (16384 if body.op == "system_ca_install" else 4096):
        raise HTTPException(status_code=422, detail="args are too large")
    if body.op in ("redirect_start", "redirect_stop", "system_ca_install", "system_ca_remove") and \
            not _on_agent(str(body.args.get("session_id") or ""), agent_id):
        raise HTTPException(status_code=403, detail="that session is not running on this agent")
    if body.op == "frida_prompt" and not (isinstance(body.args.get("reason"), str) and len(body.args["reason"]) <= 200):
        raise HTTPException(status_code=422, detail="frida_prompt needs a reason of at most 200 characters")
    if body.op == "consent":
        summary, wait = body.args.get("summary"), body.args.get("timeout_s", 60)
        if not isinstance(summary, str) or len(summary) > 500:
            raise HTTPException(status_code=422, detail="consent needs a summary of at most 500 characters")
        if isinstance(wait, bool) or not isinstance(wait, (int, float)) or not 0 < wait <= 120:
            raise HTTPException(status_code=422, detail="consent timeout_s must be between 0 and 120")
    return await _call(_conn(agent_id), body.op, body.args, body.timeout_s)


@router.post("/bridge/agents/{agent_id}/install")
async def bridge_install(agent_id: str, body: InstallIn, authorization: str = Header("")) -> dict[str, Any]:
    _bridge_auth(authorization)
    conn = _conn(agent_id)
    # The APK is the one the web itself sent this session's start command for, never a path the runner names:
    # apk_path must be that command's token URL, the session must be live on this agent's bridge device, and the
    # package must be the session's (the scan's) package.
    m = _APK_PATH.match(urlparse(body.apk_path).path)
    path = sessions.resolve_apk_token(m.group(1)) if m else None
    scan_dir = sessions._scan_of.get(body.session_id)
    if (path is None or scan_dir is None
            or path not in (scan_dir / "upload.apk", scan_dir / "upload.merged.apk",
                            scan_dir / "upload.merged.signed.apk")
            or not _on_agent(body.session_id, agent_id)):
        raise HTTPException(status_code=403, detail="apk_path does not belong to an active session on this agent")
    row = await sessions._fetch_row(scan_dir, body.session_id)
    if row is None or row.get("package") != body.package:
        raise HTTPException(status_code=403, detail="package is not the session's package")
    if not path.exists():
        raise HTTPException(status_code=404, detail="The scan's APK is no longer stored")
    if body.reinstall:
        if not json.loads(row.get("options_json") or "{}").get("reinstall"):
            raise HTTPException(status_code=403, detail="this session was not started with reinstall")
        # The session's package only, checked above; the agent checks it against the consented session again.
        gone = await _call(conn, "uninstall", {"package": body.package, "session_id": body.session_id}, 60.0)
        if not gone.get("ok"):
            return {"ok": False, "error": f"uninstall before install: {gone.get('error') or 'no reason given'}"}
    elif body.skip_if_installed:
        installed = await _call(conn, "app_uid", {"package": body.package, "session_id": body.session_id}, 15.0)
        uid_data = installed.get("data") if isinstance(installed.get("data"), dict) else {}
        uid = installed.get("uid") if "uid" in installed else uid_data.get("uid")
        if installed.get("ok") and isinstance(uid, int) and not isinstance(uid, bool):
            return {"ok": True, "already_installed": True, "uid": uid, "data": {"uid": uid}}
    sha256 = await asyncio.to_thread(sessions._sha256_file, path)
    url = f"{conn.origin}/api/v1/dynamic/agents/apk/{_issue_apk_code(agent_id, path)}"
    return await _call(conn, "install", {"url": url, "sha256": sha256, "package": body.package,
                                         "size": path.stat().st_size, "session_id": body.session_id},
                       INSTALL_TIMEOUT_S)


@router.post("/bridge/agents/{agent_id}/tunnels")
async def bridge_tunnel(agent_id: str, body: TunnelIn, authorization: str = Header("")) -> dict[str, int]:
    _bridge_auth(authorization)
    return {"local_port": await _conn(agent_id).open_tunnel(body.port, body.session_id)}


@router.delete("/bridge/agents/{agent_id}/tunnels/{local_port}", status_code=204)
async def bridge_tunnel_close(agent_id: str, local_port: int, authorization: str = Header("")) -> None:
    _bridge_auth(authorization)
    conn = _live.get(agent_id)
    if conn is None or not conn.close_tunnel(local_port):
        raise HTTPException(status_code=404, detail="tunnel not found")


@router.post("/bridge/agents/{agent_id}/targets")
async def bridge_target(agent_id: str, body: TargetIn, authorization: str = Header("")) -> dict[str, Any]:
    _bridge_auth(authorization)
    conn = _conn(agent_id)
    if not _on_agent(body.session_id, agent_id):
        raise HTTPException(status_code=403, detail="session_id is not an active session on this agent")
    conn.add_target(body.name, body.port, body.session_id)
    return {}


@router.delete("/bridge/agents/{agent_id}/targets/{name}", status_code=204)
async def bridge_target_close(agent_id: str, name: str, authorization: str = Header("")) -> None:
    _bridge_auth(authorization)
    conn = _live.get(agent_id)
    if conn is None or not conn.close_target(name):
        raise HTTPException(status_code=404, detail="target not found")


# ── built-in bridge runner (section 4) ─────────────────────────────────────────

def start_bridge() -> asyncio.Task | None:
    """Called from the lifespan. A no-op unless DYNAMIC_ENABLED and DYNAMIC_AGENT_BRIDGE are both on."""
    global _bridge_runner
    if not (settings.dynamic_enabled and settings.dynamic_agent_bridge):
        return None
    _bridge_runner, token = runners.create_runner_token(BRIDGE_LABEL, bridge=True)
    return asyncio.create_task(_supervise(token))


def _bridge_env(token: str) -> dict[str, str]:
    env = dict(os.environ,
               MALIMITE_BACKEND="agent",
               MALIMITE_WEB_URL=settings.dynamic_agent_bridge_web_url or f"http://127.0.0.1:{settings.port}",
               MALIMITE_RUNNER_TOKEN=token,
               MALIMITE_RUNNER_LABEL=BRIDGE_LABEL,
               MALIMITE_API_KEY=settings.api_key,  # the runner fetches the APK token URL behind the API key
               MALIMITE_FRIDA_CLIENTS=os.path.expanduser(settings.dynamic_frida_clients),
               MALIMITE_FRIDA_AUTO_INSTALL="1" if settings.dynamic_frida_auto_install else "0",
               MALIMITE_FRIDA_MATCH=settings.dynamic_frida_match)
    if settings.dynamic_agent_bridge_java_bridge:
        env["MALIMITE_JAVA_BRIDGE"] = settings.dynamic_agent_bridge_java_bridge
    return env


async def _supervise(token: str) -> None:
    python = settings.dynamic_agent_bridge_python or sys.executable
    log_path = Path(settings.scan_dir).parent / "agent-bridge.log"
    while True:
        started = time.monotonic()
        proc = None
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "ab") as out:
                proc = await asyncio.create_subprocess_exec(
                    python, "-m", "malimite_runner", cwd=str(_RUNNER_DIR), env=_bridge_env(token),
                    stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
            code = await proc.wait()
            log.warning("agent bridge runner exited with code %s (log: %s)", code, log_path)
        except asyncio.CancelledError:
            if proc is not None and proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 5)
                except asyncio.TimeoutError:
                    proc.kill()
            raise
        except OSError as exc:
            log.warning("agent bridge runner could not start (%s): %s", python, exc)
        await asyncio.sleep(max(0.0, RESTART_EVERY_S - (time.monotonic() - started)))
