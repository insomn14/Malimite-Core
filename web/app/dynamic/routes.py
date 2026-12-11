"""REST, SSE and WebSocket routes for Dynamic Analysis.

Every route except /dynamic/status returns 404 while DYNAMIC_ENABLED is off, so a default install
exposes nothing beyond the status flag. The REST routers get the API-key check from main.py. The
runner socket is not under that check: a runner authenticates with its own token.
"""
import asyncio
import hashlib
import json
from typing import Any

from fastapi import APIRouter, HTTPException, Header, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, StreamingResponse

from ..config import settings
from . import finalize as finalize_mod
from . import (agent_hub, agents, drafts, evidence, flows, overrides, policy, probes, qr, ratelimit,
               runners, sessions)
from .models import (AgentModeIn, AgentPairIn, AgentPairingIn, AgentStatusIn, ChecklistTick,
                     DeviceAllowlistIn, DeviceAllowlistOut, DeviceOut, DraftDecisionIn, DynamicStatus,
                     EvidenceIn, FridaPromptIn, ProbeOut, RepeaterRequestIn, RepeaterResponseOut,
                     RunnerTokenIn, RunnerTokenOut, SessionCreate, SessionProbesUpdate, VerdictOverrideIn,
                     validate_rule_id)

router = APIRouter(prefix="/api/v1/dynamic", tags=["dynamic"])
scan_router = APIRouter(prefix="/api/v1", tags=["dynamic"])
ws_router = APIRouter(prefix="/api/v1/dynamic", tags=["dynamic"])
# The Android agent authenticates with a pairing code, then with its own token; not with the API key.
agent_router = APIRouter(prefix="/api/v1/dynamic/agents", tags=["dynamic"])


_background: set[asyncio.Task] = set()


def _spawn(coro) -> None:
    task = asyncio.create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)


def _gate() -> None:
    if not settings.dynamic_enabled:
        raise HTTPException(status_code=404, detail="Dynamic analysis is disabled (DYNAMIC_ENABLED=false)")


def request_actor() -> str:
    """Who a session's consent and a verdict override are recorded for. The auth layer has one API key and no user
    names, so it is the key's fingerprint ("api-key:" and 8 hex digits of its SHA-256, which tells keys apart after
    a rotation; it does not reveal a strong key, but a short guessable one could be found by trying guesses against it), or "unauthenticated" on a server without API_KEY. Rows written before this
    say just "api-key"."""
    if not settings.api_key:
        return "unauthenticated"
    return "api-key:" + hashlib.sha256(settings.api_key.encode("utf-8")).hexdigest()[:8]


def _raise(exc: sessions.SessionError) -> None:
    raise HTTPException(status_code=exc.status, detail=str(exc))


_INFO_STR = ("android_version", "sdk", "abi", "root", "frida_server", "frida_client", "frida_server_binary",
             "agent_version")
_INFO_BOOL = ("adb_ok", "frida_match", "agent_status_verified")


def _device_info(d: dict[str, Any]) -> dict[str, Any]:
    """The optional preflight fields a runner reported. Anything of the wrong type is dropped, not trusted."""
    out: dict[str, Any] = {}
    for k in _INFO_STR:
        v = d.get(k)
        if isinstance(v, bool):  # bool is an int subclass; True must not become "True"
            continue
        if isinstance(v, (str, int)):
            out[k] = str(v)[:80]
    out.update({k: d[k] for k in _INFO_BOOL if isinstance(d.get(k), bool)})
    if d.get("frida_client_status") in ("available", "installable", "missing", "no_server"):
        out["frida_client_status"] = d["frida_client_status"]
    if isinstance(d.get("frida_server_binary_error"), str):
        out["frida_server_binary_error"] = d["frida_server_binary_error"][:400]
    if d.get("frida_guard") in ("token+iptables", "token", "iptables", "none"):
        out["frida_guard"] = d["frida_guard"]
        if isinstance(d.get("frida_guard_reason"), str):
            out["frida_guard_reason"] = d["frida_guard_reason"][:300]
    if isinstance(d.get("agent_modes"), list):
        out["agent_modes"] = [m for m in ("proxy", "tunnel") if m in d["agent_modes"]]
    return out


def _device_list() -> list[dict[str, Any]]:
    out = []
    for conn in runners.all_live():
        for d in conn.devices:
            busy = next((sid for sid, did in sessions._active_device.items() if did == d["device_id"]), None)
            serial = d.get("serial") or ""
            out.append(DeviceOut(device_id=d["device_id"], runner_id=conn.runner_id, runner_label=conn.label,
                                 platform=d.get("platform") or "android", label=d.get("label") or "device",
                                 serial=serial,
                                 allowlist=runners.is_device_allowed(serial=serial, device_id=d["device_id"]),
                                 busy_session_id=busy, **_device_info(d)).model_dump())
    return out


def _find_live_device(device_id: str) -> dict[str, Any] | None:
    """Locate a connected device by full `device_id` (`runner_id:serial`) or bare allowlist key/serial."""
    for conn in runners.all_live():
        for d in conn.devices:
            if d.get("device_id") == device_id:
                return d
    for conn in runners.all_live():
        for d in conn.devices:
            if runners.device_allowlist_key(d.get("serial"), d.get("device_id")) == device_id:
                return d
    return None


def _runner_frida(conn: runners.RunnerConn | None) -> dict[str, Any]:
    """The runner's Frida client pool as it reported it in hello; frida_pool (the directory) only for the web's own
    bridge runner, whose setting the web knows."""
    bridge = conn is not None and conn.runner_id == agent_hub._bridge_runner
    return {"frida_clients": conn.frida_clients if conn else None,
            "frida_auto_install": conn.frida_auto_install if conn else None,
            "frida_pool": settings.dynamic_frida_clients if bridge else None}


@router.get("/status", response_model=DynamicStatus)
async def dynamic_status() -> DynamicStatus:
    if not settings.dynamic_enabled:
        return DynamicStatus(enabled=False)
    return DynamicStatus(
        enabled=True,
        runners=[{"runner_id": c.runner_id, "label": c.label, "connected": True, "version": c.version,
                  "last_seen": c.last_seen, "devices": len(c.devices), **_runner_frida(c)} for c in runners.all_live()],
        devices=_device_list())


@router.get("/sessions/active")
async def active_sessions() -> list[dict[str, Any]]:
    """Sessions that are recording right now, across every scan (the navigation's REC chip). Like /status it answers
    an empty list while the feature is off, so a client can poll it without checking the flag first."""
    if not settings.dynamic_enabled:
        return []
    return await sessions.active_sessions()


@router.post("/runners/token", response_model=RunnerTokenOut, status_code=201)
async def create_runner_token(body: RunnerTokenIn) -> RunnerTokenOut:
    _gate()
    runner_id, token = runners.create_runner_token(body.label)
    return RunnerTokenOut(runner_id=runner_id, label=body.label, token=token)


@router.get("/runners")
async def list_runners() -> list[dict[str, Any]]:
    _gate()
    out = []
    for r in runners.list_runner_records():
        conn = runners.get(r["runner_id"])
        out.append(dict(r, connected=conn is not None, version=conn.version if conn else None,
                        last_seen=runners.last_seen(r["runner_id"]), **_runner_frida(conn)))
    return out


@router.get("/devices")
async def list_devices() -> list[dict[str, Any]]:
    _gate()
    return _device_list()


@router.put("/devices/{device_id}/allowlist", response_model=DeviceAllowlistOut)
async def set_device_allowlist(device_id: str, body: DeviceAllowlistIn) -> DeviceAllowlistOut:
    _gate()
    dev = _find_live_device(device_id)
    if dev is None:
        raise HTTPException(status_code=404, detail="Device not found on any connected runner")
    serial = str(dev.get("serial") or "")
    rec = runners.set_device_allowed(
        serial,
        body.allowed,
        actor=request_actor(),
        device_id=str(dev.get("device_id") or device_id),
        label=str(dev.get("label") or ""),
        reason=body.reason,
    )
    return DeviceAllowlistOut(
        device_id=str(dev.get("device_id") or device_id),
        serial=serial or rec["device_key"],
        allowed=bool(rec["allowed"]),
        updated_at=rec.get("updated_at"),
        actor=rec.get("actor"),
    )


@router.get("/devices/allowlist/audit")
async def list_device_allowlist_audit(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    _gate()
    return {"entries": runners.list_allowlist_audit(limit=limit)}


def _probe_out(defn: probes.ProbeDef) -> ProbeOut:
    m = defn.manifest
    return ProbeOut(id=m.id, version=m.version, platform=m.platform, title=m.title, category=m.category,
                    phase=m.phase, intrusiveness=m.intrusiveness, rules=m.tests.rules,
                    assessment_controls=m.tests.assessment_controls, emits=m.emits, params=m.params,
                    sha256=defn.sha256, origin=defn.origin, scan_id=defn.scan_id,
                    package=defn.package, app_name=defn.app_name)


@router.get("/probes", response_model=list[ProbeOut])
async def list_probes(platform: str | None = None, intrusiveness: str | None = None,
                      origin: str | None = None) -> list[ProbeOut]:
    _gate()
    out = [_probe_out(d) for d in probes.load_catalog().values()]
    if platform:
        out = [p for p in out if p.platform == platform]
    if intrusiveness:
        out = [p for p in out if p.intrusiveness == intrusiveness]
    if origin:
        out = [p for p in out if p.origin == origin]
    return out


@router.get("/probes/{probe_id}", response_model=ProbeOut)
async def get_probe(probe_id: str) -> ProbeOut:
    _gate()
    defn = probes.load_catalog().get(probe_id)
    if defn is None:
        raise HTTPException(status_code=404, detail="probe not found")
    return _probe_out(defn)


@router.delete("/probes/{probe_id}", status_code=204)
async def delete_probe(probe_id: str) -> None:
    _gate()
    try:
        if not probes.delete_user_probe(probe_id):
            raise HTTPException(status_code=404, detail="probe not found")
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None


@router.get("/apk/{token}")
async def fetch_apk(token: str) -> FileResponse:
    """The runner downloads a scan's APK with a token from a start command. Valid for a short time."""
    _gate()
    path = sessions.resolve_apk_token(token)
    if path is None or not path.exists():
        raise HTTPException(status_code=404, detail="APK token is unknown or expired")
    return FileResponse(path, media_type="application/vnd.android.package-archive", filename="app.apk")


@ws_router.websocket("/runners/connect")
async def runner_socket(ws: WebSocket) -> None:
    if not settings.dynamic_enabled:
        await ws.close(code=4404)
        return
    auth = ws.headers.get("authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    runner_id = runners.runner_for_token(token)
    if runner_id is None:
        await ws.close(code=4401)
        return
    await ws.accept()
    conn = runners.attach(runner_id, ws)
    try:
        while True:
            msg = await ws.receive_json()
            if not isinstance(msg, dict):
                continue
            await sessions.handle_runner_message(conn, msg)
    except WebSocketDisconnect:
        pass
    except (ValueError, json.JSONDecodeError):
        await ws.close(code=4400)
    finally:
        runners.detach(conn)
        # A socket replaced by a newer one for the same runner must not abort the sessions the newer
        # socket owns. Only a runner with no live socket left has lost its sessions.
        # Not awaited here: if this handler is being cancelled (as the test client does on close),
        # the cleanup must still run to completion. The task keeps a reference until it finishes.
        if runners.get(runner_id) is None:
            _spawn(sessions.on_runner_lost(runner_id))


# ── scan-scoped session routes ─────────────────────────────────────────────────

@scan_router.post("/scans/{scan_id}/dynamic/sessions", status_code=201)
async def create_session(scan_id: str, body: SessionCreate) -> dict[str, Any]:
    _gate()
    try:
        return await sessions.create_and_start(scan_id, body, actor=request_actor())
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/sessions")
async def list_sessions(scan_id: str) -> list[dict[str, Any]]:
    _gate()
    return await sessions.list_sessions(scan_id)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}")
async def get_session(scan_id: str, session_id: str) -> dict[str, Any]:
    _gate()
    row = await sessions.get_session(scan_id, session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    return row


async def _control(scan_id: str, session_id: str, op: str) -> dict[str, Any]:
    _gate()
    row = await sessions.get_session(scan_id, session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    try:
        return await sessions.control(session_id, op)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.post("/scans/{scan_id}/dynamic/sessions/{session_id}/stop")
async def stop_session(scan_id: str, session_id: str) -> dict[str, Any]:
    return await _control(scan_id, session_id, "stop")


@scan_router.post("/scans/{scan_id}/dynamic/sessions/{session_id}/pause")
async def pause_session(scan_id: str, session_id: str) -> dict[str, Any]:
    return await _control(scan_id, session_id, "pause")


@scan_router.post("/scans/{scan_id}/dynamic/sessions/{session_id}/resume")
async def resume_session(scan_id: str, session_id: str) -> dict[str, Any]:
    return await _control(scan_id, session_id, "resume")


@scan_router.post("/scans/{scan_id}/dynamic/sessions/{session_id}/reattach")
async def reattach_session(scan_id: str, session_id: str) -> dict[str, Any]:
    return await _control(scan_id, session_id, "reattach")


@scan_router.put("/scans/{scan_id}/dynamic/sessions/{session_id}/probes")
async def update_session_probes(scan_id: str, session_id: str, body: SessionProbesUpdate) -> dict[str, Any]:
    _gate()
    try:
        return await sessions.update_session_probes(scan_id, session_id, body)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.put("/scans/{scan_id}/dynamic/sessions/{session_id}/checklist/{rule_id}")
async def tick_checklist(scan_id: str, session_id: str, rule_id: str, body: ChecklistTick) -> dict[str, Any]:
    """Guided mode: tick (done=true) or untick the step for one rule. Coverage also needs a probe event."""
    _gate()
    try:
        return await sessions.set_checklist(scan_id, session_id, rule_id, body.done)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/events")
async def list_events(scan_id: str, session_id: str, after_seq: int = Query(-1, ge=-1),
                      limit: int = Query(200, ge=1, le=500), kind: str | None = Query(None, max_length=80)
                      ) -> list[dict[str, Any]]:
    _gate()
    row = await sessions.get_session(scan_id, session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    return await sessions.list_events(settings.scan_dir / scan_id, session_id, after_seq, limit, kind)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/stream")
async def stream_session(scan_id: str, session_id: str,
                         last_event_id: str | None = Header(None, alias="Last-Event-ID")) -> StreamingResponse:
    """Server-sent events: one `event` per stored envelope (id = seq), `status` on each state change,
    and `end` once the session is terminal and every stored event has been sent. A reconnecting
    client sends Last-Event-ID and gets what it missed."""
    _gate()
    row = await sessions.get_session(scan_id, session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    try:
        after = int(last_event_id) if last_event_id is not None else -1
    except ValueError:
        after = -1
    scan_dir = settings.scan_dir / scan_id

    async def gen():
        wake = sessions.subscribe(session_id)
        last = after
        last_state = None
        try:
            while True:
                wake.clear()  # before reading: a notification that lands after the read must wake us
                rows = await sessions.list_events(scan_dir, session_id, last, 200)
                for ev in rows:
                    last = ev["seq"]
                    yield f"id: {ev['seq']}\nevent: event\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"
                cur = await sessions.get_session(scan_id, session_id)
                if cur is None:
                    return
                if cur["state"] != last_state:
                    last_state = cur["state"]
                    yield f"event: status\ndata: {json.dumps({'state': last_state, 'error': cur['error']})}\n\n"
                if cur["state"] in sessions.TERMINAL and not rows:
                    tail = await sessions.list_events(scan_dir, session_id, last, 1)
                    if not tail:
                        yield "event: end\ndata: {}\n\n"
                        return
                if rows:
                    continue
                try:
                    await asyncio.wait_for(wake.wait(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            sessions.unsubscribe(session_id, wake)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── AI Assistant on this scan's sessions (D4a) ─────────────────────────────────

@scan_router.put("/scans/{scan_id}/dynamic/sessions/{session_id}/agent/mode")
async def set_agent_mode(scan_id: str, session_id: str, body: AgentModeIn) -> dict[str, Any]:
    """Raise or lower the mode the assistant's dynamic tools run in for this session. Enforced by
    policy.decide() on the server; the chat cannot change it."""
    scan_dir = await _session_dir(scan_id, session_id)
    try:
        ok = await policy.set_mode(scan_dir, session_id, body.mode, acknowledged=body.acknowledge)
    except ValueError as e:   # bypass without the acknowledgement, off a lab device, or not live
        raise HTTPException(status_code=422, detail=str(e))
    if not ok:
        raise HTTPException(status_code=404, detail="session not found")
    mode, _ = await policy.session_mode(scan_dir)
    return {"session_id": session_id, "agent_mode": mode}


@scan_router.get("/scans/{scan_id}/dynamic/agent/actions")
async def agent_actions(scan_id: str, chat_session_id: str | None = Query(None, max_length=80),
                        limit: int = Query(200, ge=1, le=500)) -> dict[str, Any]:
    """The append-only audit log: every dynamic tool call the assistant made for this scan, with the
    mode it ran under, the decision and who approved it (PLAN.md 7.1 floor 8)."""
    _gate()
    scan_dir = settings.scan_dir / scan_id
    mode, session_id = await policy.session_mode(scan_dir)
    # The budget is per chat session; without one named, report what the whole scan has spent so a
    # reviewer looking at the card is not told "0 of 30" while the log below shows actions.
    used, minutes = await policy.spent(scan_dir, chat_session_id)
    eff = policy.budget_limits()
    return {"mode": mode, "mode_from_session": session_id,
            "scope": "chat" if chat_session_id else "scan",
            "budget": {"actions_used": used, "max_actions": eff["max_actions"],
                       "minutes_used": round(minutes, 1), "max_minutes": eff["max_minutes"]},
            "actions": await policy.actions(scan_dir, chat_session_id, limit)}


@scan_router.get("/scans/{scan_id}/dynamic/probe-drafts")
async def list_probe_drafts(scan_id: str, status: str | None = Query(None, max_length=16)) -> list[dict[str, Any]]:
    _gate()
    return await drafts.listing(settings.scan_dir / scan_id, status)


@scan_router.get("/scans/{scan_id}/dynamic/probe-drafts/{draft_id}")
async def get_probe_draft(scan_id: str, draft_id: str) -> dict[str, Any]:
    _gate()
    row = await drafts.get(settings.scan_dir / scan_id, draft_id)
    if row is None:
        raise HTTPException(status_code=404, detail="draft not found")
    return row


@scan_router.post("/scans/{scan_id}/dynamic/probe-drafts/{draft_id}/decide")
async def decide_probe_draft(scan_id: str, draft_id: str, body: DraftDecisionIn) -> dict[str, Any]:
    """Approve a draft into the user probe catalog (where it becomes hash-pinned and loadable), or
    reject it. This is the only path from a drafted probe to one a session can run."""
    _gate()
    try:
        return await drafts.decide(settings.scan_dir / scan_id, draft_id, approve=body.approve,
                                   actor=request_actor())
    except drafts.DraftError as exc:
        raise HTTPException(status_code=404 if "not found" in str(exc) else 409, detail=str(exc)) from None


# ── traffic (D2) ───────────────────────────────────────────────────────────────

async def _session_dir(scan_id: str, session_id: str):
    _gate()
    if await sessions.get_session(scan_id, session_id) is None:
        raise HTTPException(status_code=404, detail="session not found")
    return settings.scan_dir / scan_id


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/flows")
async def list_flows(scan_id: str, session_id: str, after_seq: int = Query(-1, ge=-1),
                     limit: int = Query(200, ge=1, le=500), host: str | None = Query(None, max_length=255),
                     q: str | None = Query(None, max_length=100), cleartext: bool | None = None
                     ) -> list[dict[str, Any]]:
    scan_dir = await _session_dir(scan_id, session_id)
    return await flows.list_flows(scan_dir, session_id, after_seq, limit, host, q, cleartext)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/flows/{flow_id}")
async def get_flow(scan_id: str, session_id: str, flow_id: str, reveal: bool = False) -> dict[str, Any]:
    scan_dir = await _session_dir(scan_id, session_id)
    flow = await flows.get_flow(scan_dir, session_id, flow_id, reveal=reveal)
    if flow is None:
        raise HTTPException(status_code=404, detail="flow not found")
    return flow


@scan_router.post("/scans/{scan_id}/dynamic/sessions/{session_id}/repeater", response_model=RepeaterResponseOut)
async def repeat_flow_request(scan_id: str, session_id: str, body: RepeaterRequestIn) -> dict[str, Any]:
    scan_dir = await _session_dir(scan_id, session_id)
    try:
        return await flows.replay_request(
            scan_dir,
            method=body.method,
            url=body.url,
            headers=body.headers,
            body=body.body,
            follow_redirects=body.follow_redirects,
            timeout_s=body.timeout_s,
        )
    except flows.RepeaterError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc))


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/net-candidates")
async def net_candidates(scan_id: str, session_id: str) -> dict[str, Any]:
    """Network findings the session's traffic supports. Candidates only: nothing is written to the scan."""
    scan_dir = await _session_dir(scan_id, session_id)
    all_flows = await flows.list_flows(scan_dir, session_id, -1, flows.MAX_PAGE)
    return {"candidates": flows.analyze(all_flows, await flows.pin_events(scan_dir, session_id)),
            "flow_count": len(all_flows)}


# ── verdicts (D3) ──────────────────────────────────────────────────────────────

@scan_router.post("/scans/{scan_id}/dynamic/sessions/{session_id}/finalize")
async def finalize_session(scan_id: str, session_id: str) -> dict[str, Any]:
    """Correlate a finished session: verdicts onto static findings, new DYN- network findings, and a refreshed
    report. Repeating it on the same session is safe."""
    _gate()
    try:
        return await finalize_mod.finalize(scan_id, session_id)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/provisional")
async def provisional_verdicts(scan_id: str, session_id: str) -> list[dict[str, Any]]:
    """Verdicts the events so far would give, for the live console. Not stored, not on any finding."""
    _gate()
    try:
        return await finalize_mod.provisional(scan_id, session_id)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/verdicts")
async def list_verdicts(scan_id: str, session_id: str) -> list[dict[str, Any]]:
    scan_dir = await _session_dir(scan_id, session_id)
    async with sessions._connect(scan_dir) as db:
        db.row_factory = sessions.aiosqlite.Row
        async with db.execute("SELECT rule_id, verdict, reason, evidence_refs_json, confidence, occurrences_json "
                              "FROM dyn_verdicts "
                              "WHERE session_id = ? ORDER BY rule_id", (session_id,)) as cur:
            rows = await cur.fetchall()
    return [{"rule_id": r["rule_id"], "verdict": r["verdict"], "reason": r["reason"], "confidence": r["confidence"],
             "evidence": json.loads(r["evidence_refs_json"] or "[]"),
             "occurrences": json.loads(r["occurrences_json"]) if r["occurrences_json"] else None} for r in rows]


@scan_router.post("/scans/{scan_id}/dynamic/overrides", status_code=201)
async def set_override(scan_id: str, body: VerdictOverrideIn) -> dict[str, Any]:
    """Set (verdict) or clear (verdict null) the reviewer's verdict for one rule. Triage is not changed."""
    _gate()
    try:
        return await overrides.set_override(scan_id, body.rule_id, body.verdict, body.reason, actor=request_actor())
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/overrides")
async def list_overrides(scan_id: str) -> list[dict[str, Any]]:
    _gate()
    try:
        return await overrides.list_current(scan_id)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.post("/scans/{scan_id}/dynamic/evidence", status_code=201)
async def mark_evidence(scan_id: str, body: EvidenceIn) -> dict[str, Any]:
    """Attach one captured flow to a rule as evidence, with an optional note. Does not change any verdict."""
    _gate()
    try:
        return await evidence.mark(scan_id, body.rule_id, body.flow_id, body.session_id, body.note,
                                   actor=request_actor())
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.delete("/scans/{scan_id}/dynamic/evidence")
async def unmark_evidence(scan_id: str, rule_id: str = Query(..., max_length=80),
                          flow_id: str = Query(..., max_length=128)) -> dict[str, Any]:
    """Remove a flow's evidence mark for a rule."""
    _gate()
    try:
        rule_id = validate_rule_id(rule_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    try:
        return await evidence.unmark(scan_id, rule_id, flow_id)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/compare")
async def compare_sessions_route(scan_id: str, a: str = Query(..., min_length=1, max_length=64),
                                 b: str = Query(..., min_length=1, max_length=64)) -> dict[str, Any]:
    """Compare two sessions of the same scan side by side (verdicts and observed endpoints)."""
    _gate()
    try:
        return await sessions.compare_sessions(scan_id, a, b)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/artifacts")
async def list_session_artifacts(scan_id: str, session_id: str) -> list[dict[str, Any]]:
    scan_dir = await _session_dir(scan_id, session_id)
    return await sessions.list_artifacts(scan_dir, session_id)


@scan_router.get("/scans/{scan_id}/dynamic/sessions/{session_id}/artifacts/{artifact_id}")
async def download_session_artifact(scan_id: str, session_id: str, artifact_id: str) -> Response:
    scan_dir = await _session_dir(scan_id, session_id)
    found = await sessions.read_artifact(scan_dir, session_id, artifact_id)
    if found is None:
        raise HTTPException(status_code=404, detail="artifact not found")
    meta, blob = found
    media = "image/png" if meta["kind"] == "screenshot" else "application/json"
    return Response(content=blob, media_type=media)


@scan_router.get("/scans/{scan_id}/dynamic/evidence")
async def list_evidence(scan_id: str, rule_id: str | None = Query(None, max_length=80)) -> dict[str, Any]:
    """Evidence flows for one rule, or {by_rule: {...}} for the whole scan."""
    _gate()
    if rule_id is not None:
        try:
            rule_id = validate_rule_id(rule_id)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
    try:
        return await evidence.list_evidence(scan_id, rule_id)
    except sessions.SessionError as exc:
        _raise(exc)


@scan_router.get("/scans/{scan_id}/dynamic/history")
async def verdict_history(scan_id: str, rule_id: str | None = Query(None, max_length=80)) -> dict[str, Any]:
    """One rule's session verdicts and overrides, newest first; without rule_id, a line per rule."""
    _gate()
    if rule_id is not None:
        try:
            rule_id = validate_rule_id(rule_id)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
    try:
        return await overrides.history(scan_id, rule_id)
    except sessions.SessionError as exc:
        _raise(exc)


# ── Malimite Agent (Android app) ───────────────────────────────────────────────

@router.post("/agents/pairing", status_code=201)
async def create_agent_pairing(body: AgentPairingIn) -> dict[str, Any]:
    """A one-time pairing code as a malimite://pair link, the /agent/pair page URL and a QR code of that page (SVG).
    Valid for 10 minutes."""
    _gate()
    out = agents.create_pairing(body.urls)
    try:
        return dict(out, qr_svg=qr.svg(out["page_url"]))
    except ValueError:  # a version 10 QR code holds a server address of up to 179 characters
        raise HTTPException(status_code=422, detail="The server address is too long for a pairing QR code.")


@router.get("/agents")
async def list_agents() -> list[dict[str, Any]]:
    _gate()
    return [dict(a, bridge=agent_hub.bridge_state(a["agent_id"])) for a in agents.list_agents()]


FRIDA_LINK = "malimite://frida"


@router.get("/agents/frida-link")
async def agent_frida_link() -> dict[str, str]:
    """The deep link that opens Malimite Agent's Frida server screen, and a QR code of it (SVG)."""
    _gate()
    return {"link": FRIDA_LINK, "qr_svg": qr.svg(FRIDA_LINK)}


@router.post("/agents/{agent_id}/frida-prompt")
async def agent_frida_prompt(agent_id: str, body: FridaPromptIn | None = None) -> dict[str, bool]:
    """Ask a bridge-connected agent to show its "Install a frida-server" notification. 409 when it is not connected.
    {sent: false, throttled: true} when the agent showed one less than 60 s ago and so shows nothing now."""
    _gate()
    throttled = await agent_hub.frida_prompt(agent_id, (body or FridaPromptIn()).reason)
    return {"sent": not throttled, "throttled": throttled}


@router.delete("/agents/{agent_id}", status_code=204)
async def delete_agent(agent_id: str) -> None:
    _gate()
    if not agents.remove(agent_id):
        raise HTTPException(status_code=404, detail="agent not found")
    await agent_hub.disconnect(agent_id)


@agent_router.post("/pair")
async def agent_pair(body: AgentPairIn, request: Request) -> dict[str, str]:
    _gate()
    ip = ratelimit.client_ip(request)
    ratelimit.check_pair(ip)
    got = agents.redeem(body.code, body.device.model_dump())
    if got is None:
        ratelimit.pair_failed(ip)
        raise HTTPException(status_code=403, detail="This pairing code is unknown, used or expired. Show a new QR code.")
    return {"agent_id": got[0], "token": got[1]}


@agent_router.post("/heartbeat")
async def agent_heartbeat(body: AgentStatusIn, request: Request, authorization: str = Header("")) -> dict[str, bool]:
    _gate()
    agent_id = ratelimit.agent_from_header(ratelimit.client_ip(request), authorization)
    agents.heartbeat(agent_id, body.model_dump())
    return {"ok": True}


@agent_router.post("/unpair", status_code=204)
async def agent_unpair(request: Request, authorization: str = Header("")) -> None:
    """The app forgets its pairing and tells the server, so the device leaves Paired agents too."""
    _gate()
    agent_id = ratelimit.agent_from_header(ratelimit.client_ip(request), authorization)
    agents.remove(agent_id)
    await agent_hub.disconnect(agent_id)
