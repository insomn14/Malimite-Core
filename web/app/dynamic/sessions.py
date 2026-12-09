"""Dynamic sessions: state machine, persistence in dynamic.sqlite, event ingestion, live fan-out.

One session is one probe run against one device for one scan (PLAN.md 5.1). Every state change
goes through transition(), so an illegal move is an error and never a silent write. Events are
validated against the envelope model before they are stored, and stored by (session, seq), so a
runner that resends after a reconnect cannot create duplicates.
"""
import asyncio
import hashlib
import json
import logging
import secrets
import time
import uuid
from pathlib import Path
from typing import Any

import aiosqlite
from pydantic import ValidationError

from .. import scanner
from ..config import settings
from . import flows, policy, probes, runners
from .models import EventEnvelope, SessionCreate
from .store import dynamic_db_path, ensure_dynamic_store

log = logging.getLogger("malimite")

TERMINAL = frozenset({"done", "error", "aborted"})
ACTIVE = frozenset({"created", "preparing", "running", "paused", "stopping", "device_lost"})
TICKABLE = ("running", "paused", "stopping")  # guided checklist ticks: only while the app runs under the probes
_ALLOWED = {
    "created": {"preparing", "aborted", "error"},
    "preparing": {"running", "error", "device_lost", "stopping", "aborted"},
    "running": {"paused", "stopping", "device_lost", "aborted", "error", "done"},
    "paused": {"running", "stopping", "aborted", "error"},
    "device_lost": {"running", "error", "stopping", "aborted"},
    "stopping": {"done", "error", "aborted"},
}


class SessionError(Exception):
    status = 400


class InvalidRequest(SessionError):
    status = 400


class NotFound(SessionError):
    status = 404


class Conflict(SessionError):
    status = 409


class InvalidTransition(Conflict):
    pass


# Device frida_client_status values that block a session (PROTOCOL.md section 4), with the fix to show.
FRIDA_BLOCKED = {
    "missing": "The runner has no Frida client for this device's frida-server and automatic install is off. Turn on "
               "automatic install (MALIMITE_FRIDA_AUTO_INSTALL=1, or DYNAMIC_FRIDA_AUTO_INSTALL=true for the agent "
               "bridge) or add a venv under <pool>/<version> (MALIMITE_FRIDA_CLIENTS).",
    "no_server": "This device has no frida-server. Install one with Malimite Agent (its Frida server screen, "
                 "malimite://frida), or start frida-server on the device yourself.",
}


# In-memory indexes. They are rebuilt from the databases at startup (reconcile_on_startup).
_scan_of: dict[str, Path] = {}          # session_id -> scan directory
_active_device: dict[str, str] = {}      # session_id -> device_id, while the session is active
_apk: dict[str, tuple[Path, float]] = {}  # one-shot-ish APK tokens: token -> (file, expiry)
_subs: dict[str, set[asyncio.Event]] = {}
_stop_sent: dict[str, float] = {}         # session_id -> monotonic time its first stop went to the runner
# Seconds a runner has to end a stopped session before a second Stop ends it on the web side. A runner stop takes
# under 8 s (STOP_TIMEOUT_S), plus the traffic teardown on the device.
STOP_CONFIRM_S = 30.0


def transition_allowed(current: str, new: str) -> bool:
    return current == new or new in _ALLOWED.get(current, set())


def _now_ms() -> int:
    return int(time.time() * 1000)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _connect(scan_dir: Path) -> aiosqlite.Connection:
    return aiosqlite.connect(dynamic_db_path(scan_dir))


async def _fetch_row(scan_dir: Path, session_id: str) -> dict[str, Any] | None:
    async with _connect(scan_dir) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM dyn_sessions WHERE session_id = ?", (session_id,)) as cur:
            row = await cur.fetchone()
    return dict(row) if row else None


async def _locate(session_id: str) -> Path | None:
    scan_dir = _scan_of.get(session_id)
    if scan_dir is not None:
        return scan_dir
    for db_file in settings.scan_dir.glob("*/" + "dynamic.sqlite"):
        if await _fetch_row(db_file.parent, session_id):
            _scan_of[session_id] = db_file.parent
            return db_file.parent
    return None


def _row_out(row: dict[str, Any], event_count: int = 0, recorded_count: int = 0) -> dict[str, Any]:
    out = {k: row[k] for k in (
        "session_id", "scan_id", "runner_id", "device_id", "device_label", "platform", "state", "mode",
        "package", "static_engine", "created_at", "started_at", "finished_at", "error")}
    out["probes"] = json.loads(row["probes_json"] or "[]")
    out["options"] = json.loads(row["options_json"] or "{}")   # "Start again with the same plan" reuses them
    out["capture_traffic"] = bool(out["options"].get("capture_traffic"))
    out["capture_logcat"] = bool(out["options"].get("capture_logcat"))
    out["capture_raw_secrets"] = bool(out["options"].get("capture_raw_secrets"))
    out["consent"] = json.loads(row["consent_json"] or "null")
    out["checklist"] = json.loads(row.get("checklist_json") or "{}")
    out["event_count"] = event_count
    # Events from probes or traffic, not the runner's own progress notes: 0 means the session never observed the app.
    out["recorded_count"] = recorded_count
    return out


async def _set_state(scan_dir: Path, session_id: str, new: str, error: str | None = None) -> dict[str, Any]:
    """Apply one transition, checking it against the table. Raises InvalidTransition.

    The write is conditional on the state that was checked. Runner messages and HTTP handlers both
    write these rows, so a write based on a stale read must not overwrite a newer state; it is checked
    again against the state that is there now."""
    for _ in range(3):
        row = await _fetch_row(scan_dir, session_id)
        if row is None:
            raise NotFound("session not found")
        current = row["state"]
        if current == new:
            return row
        if not transition_allowed(current, new):
            raise InvalidTransition(f"cannot move a {current} session to {new}")
        now = int(time.time())
        sets = ["state = ?"]
        args: list[Any] = [new]
        if new == "running" and row["started_at"] is None:
            sets.append("started_at = ?")
            args.append(now)
        if new in TERMINAL:
            sets.append("finished_at = ?")
            args.append(now)
        if error is not None:
            sets.append("error = ?")
            args.append(error[:500])
        args += [session_id, current]
        async with _connect(scan_dir) as db:
            cur = await db.execute(
                f"UPDATE dyn_sessions SET {', '.join(sets)} WHERE session_id = ? AND state = ?", args)
            changed = cur.rowcount
            await db.commit()
        if changed:
            if new in TERMINAL:
                _active_device.pop(session_id, None)
                _stop_sent.pop(session_id, None)
            _notify(session_id)
            return await _fetch_row(scan_dir, session_id) or row
    raise InvalidTransition(f"the session kept changing while it moved to {new}; try again")


def _notify(session_id: str) -> None:
    for ev in list(_subs.get(session_id, ())):
        ev.set()


def subscribe(session_id: str) -> asyncio.Event:
    ev = asyncio.Event()
    _subs.setdefault(session_id, set()).add(ev)
    return ev


def unsubscribe(session_id: str, ev: asyncio.Event) -> None:
    _subs.get(session_id, set()).discard(ev)


# ── APK hand-off to the runner ─────────────────────────────────────────────────

def issue_apk_token(scan_dir: Path) -> str:
    now = time.time()
    for tok in [t for t, (_, exp) in _apk.items() if exp < now]:
        del _apk[tok]
    token = secrets.token_urlsafe(24)
    _apk[token] = (scan_dir / "upload.apk", now + settings.dynamic_apk_token_ttl_s)
    return token


def resolve_apk_token(token: str) -> Path | None:
    entry = _apk.get(token)
    if entry is None or entry[1] < time.time():
        return None
    return entry[0]


# ── create, start, control ─────────────────────────────────────────────────────

async def create_and_start(scan_id: str, body: SessionCreate, actor: str) -> dict[str, Any]:
    meta = scanner._read_meta(scan_id)
    if meta is None:
        raise NotFound("scan not found")
    filename = str(meta.get("filename") or "")
    if not filename.lower().endswith(".apk"):
        raise InvalidRequest("Dynamic analysis currently supports Android .apk scans only (iOS arrives in D5; "
                             "XAPK bundles are not supported yet).")
    if not body.consent.accepted:
        raise InvalidRequest("Consent is required: the session will run code on a device and record its behavior.")
    scan_dir = settings.scan_dir / scan_id
    apk = scan_dir / "upload.apk"
    if not apk.exists():
        raise InvalidRequest("The scan's APK is no longer stored, so it cannot be installed on a device.")

    scan_json = scanner._read_scan_json(scan_id) or {}
    bundle = scan_json.get("bundleIdentifier")
    if not bundle:
        raise InvalidRequest("The scan does not record a package name.")
    if body.package and body.package != bundle:
        raise InvalidRequest(f"Scope lock: this session may only target the scan's package {bundle}.")

    runner_id, _, serial = body.device_id.partition(":")
    conn = runners.get(runner_id)
    if conn is None:
        raise Conflict("The runner for this device is offline.")
    device = next((d for d in conn.devices if d.get("device_id") == body.device_id), None)
    if device is None:
        raise NotFound("device not found on that runner")
    if body.device_id in _active_device.values():
        raise Conflict("This device already has an active session. Stop it first.")
    # The runner picks a Frida client per session, so a version mismatch no longer blocks; only these two do.
    blocked = FRIDA_BLOCKED.get(device.get("frida_client_status"))
    if blocked:
        raise Conflict(blocked)

    catalog = probes.load_catalog()
    probe_rows: list[dict[str, Any]] = []
    for req in body.probes:
        defn = catalog.get(req.id)
        if defn is None:
            raise InvalidRequest(f"unknown probe: {req.id}")
        try:
            params = probes.resolve_params(defn, req.params)
        except ValueError as exc:
            raise InvalidRequest(str(exc)) from exc
        probe_rows.append({"id": defn.manifest.id, "version": defn.manifest.version,
                           "sha256": defn.sha256, "params": params})

    # Double confirmation for a bypass probe: the consent gate is the first, confirm_bypass the second. The runner
    # checks it again (defense in depth), so a bypass probe cannot load without a human saying so here.
    bypass_probes = [r["id"] for r in probe_rows if catalog[r["id"]].manifest.intrusiveness == "bypass"]
    if bypass_probes and not body.confirm_bypass:
        raise InvalidRequest(
            "This selection includes a bypass probe (" + ", ".join(bypass_probes) + ") that disables a security "
            "control. Set confirm_bypass=true to proceed; it is recorded in the consent.")

    session_id = uuid.uuid4().hex
    created = int(time.time())
    consent = {"accepted": True, "statement_version": body.consent.statement_version,
               "scope_note": body.consent.scope_note, "actor": actor, "ts": created,
               **({"bypass_confirmed": True, "bypass_probes": bypass_probes} if bypass_probes else {}),
               # The tester agreed to delete the app's data on the device (uninstall before install).
               **({"reinstall_confirmed": True} if body.options.reinstall else {})}
    await ensure_dynamic_store(scan_dir)
    async with _connect(scan_dir) as db:
        await db.execute(
            """INSERT INTO dyn_sessions (session_id, scan_id, runner_id, device_id, device_label, platform,
                 state, mode, package, build_sha256, static_engine, probes_json, options_json, consent_json,
                 created_at)
               VALUES (?, ?, ?, ?, ?, 'ANDROID', 'created', ?, ?, ?, ?, ?, ?, ?, ?)""",
            (session_id, scan_id, runner_id, body.device_id, device.get("label") or serial, body.mode, bundle,
             _sha256_file(apk), str(meta.get("decompiler") or "jadx"), json.dumps(probe_rows),
             json.dumps(body.options.model_dump()), json.dumps(consent), created))
        await db.commit()
    _scan_of[session_id] = scan_dir
    _active_device[session_id] = body.device_id

    token = issue_apk_token(scan_dir)
    payload = {
        "type": "command", "op": "start", "session_id": session_id, "serial": serial,
        "package": bundle, "apk_path": f"/api/v1/dynamic/apk/{token}",
        "apk_sha256": _sha256_file(apk),
        "traffic": {"enabled": body.options.capture_traffic,
                    "system_ca": body.options.capture_traffic and body.options.system_ca,
                    **({"mode": body.options.traffic_mode}
                       if body.options.capture_traffic and body.options.traffic_mode else {}),
                    **({"raw_secrets": True}
                       if body.options.capture_traffic and body.options.capture_raw_secrets else {})},
        "logcat": {"enabled": body.options.capture_logcat},
        "bypass_confirmed": bool(bypass_probes),
        "reinstall": body.options.reinstall,
        "probes": [
            {"id": defn.manifest.id, "version": defn.manifest.version, "sha256": defn.sha256,
             "lib": defn.lib, "body": defn.body, "params": row["params"], "emits": defn.manifest.emits,
             "intrusiveness": defn.manifest.intrusiveness}
            for row in probe_rows for defn in [catalog[row["id"]]]],
    }
    # 'preparing' is written before the command leaves, so the runner's own replies (preparing, running,
    # done) can only arrive after it. A late write from here could otherwise undo them.
    await _set_state(scan_dir, session_id, "preparing")
    try:
        await conn.send(payload)
    except Exception as exc:  # the socket died between the check and the send
        await _set_state(scan_dir, session_id, "error", error=f"could not reach runner: {exc}")
        raise Conflict("The runner disconnected before the session could start.") from exc
    return _row_out(await _fetch_row(scan_dir, session_id) or {}, 0)


async def control(session_id: str, op: str) -> dict[str, Any]:
    scan_dir = await _locate(session_id)
    if scan_dir is None:
        raise NotFound("session not found")
    row = await _fetch_row(scan_dir, session_id)
    if row is None:
        raise NotFound("session not found")
    if op == "stop" and row["state"] in TERMINAL:
        return _row_out(row, 0)  # idempotent
    if op == "stop" and row["state"] == "stopping" and \
            time.monotonic() - _stop_sent.get(session_id, time.monotonic()) > STOP_CONFIRM_S:
        # The runner took the stop but never ended the session (an older runner busy with a start that waits for
        # the app, or a wedged one). A second Stop ends it here, and undoes a bridge capture on the phone.
        device_id = _active_device.get(session_id)
        row = await _set_state(scan_dir, session_id, "aborted", error="the runner did not confirm the stop")
        _stop_sent.pop(session_id, None)
        if device_id:
            from . import agent_hub  # agent_hub imports this module
            await agent_hub.release_session(device_id, session_id)
        return _row_out(row, 0)
    if op == "reattach":
        if row["state"] not in ("running", "paused"):
            raise InvalidTransition(f"cannot reattach a {row['state']} session")
        conn = runners.get(row["runner_id"]) if row["runner_id"] else None
        if conn is None:
            raise Conflict("The runner for this session is offline.")
        await conn.send({"type": "command", "op": "reattach", "session_id": session_id})
        return _row_out(row, 0)
    target = {"stop": "stopping", "pause": "paused", "resume": "running"}[op]
    if not transition_allowed(row["state"], target):
        raise InvalidTransition(f"cannot {op} a {row['state']} session")
    conn = runners.get(row["runner_id"]) if row["runner_id"] else None
    if conn is None:
        if op == "stop":
            row = await _set_state(scan_dir, session_id, "aborted", error="runner offline at stop")
            return _row_out(row, 0)
        raise Conflict("The runner for this session is offline.")
    await conn.send({"type": "command", "op": op, "session_id": session_id})
    row = await _set_state(scan_dir, session_id, target)
    if op == "stop":
        _stop_sent.setdefault(session_id, time.monotonic())
    return _row_out(row, 0)


async def ui_command(scan_id: str, session_id: str, method: str,
                     params: dict[str, Any] | None = None, timeout: float = 20.0) -> dict[str, Any]:
    scan_dir = settings.scan_dir / scan_id
    row = await _fetch_row(scan_dir, session_id) if dynamic_db_path(scan_dir).exists() else None
    if row is None or row["scan_id"] != scan_id:
        raise NotFound("session not found")
    if row["state"] not in ("running", "paused"):
        raise InvalidTransition(f"UI commands require an active session (current state: {row['state']})")
    conn = runners.get(row["runner_id"]) if row["runner_id"] else None
    if conn is None:
        raise Conflict("The runner for this session is offline.")
    try:
        reply = await conn.request(
            {"type": "command", "op": "ui_rpc", "session_id": session_id,
             "method": method, "package": row["package"], "params": params or {}},
            timeout=timeout,
        )
    except (TimeoutError, asyncio.TimeoutError):
        raise Conflict("The runner timed out answering the UI command.") from None
    except (ConnectionError, Exception) as exc:
        raise Conflict(f"Could not reach runner for UI command: {exc}") from None
    if not reply.get("ok"):
        raise Conflict(str(reply.get("error") or "UI command failed on runner"))
    return dict(reply.get("data") or {})


async def set_checklist(scan_id: str, session_id: str, rule_id: str, done: bool) -> dict[str, Any]:
    """Tick or untick the guided checklist step for one rule. Only while the app runs under the probes (running,
    paused, stopping): a tick says the tester exercised the feature during the session, so it cannot be added
    before the app is instrumented or after the session ended."""
    scan_dir = settings.scan_dir / scan_id
    row = await _fetch_row(scan_dir, session_id) if dynamic_db_path(scan_dir).exists() else None
    if row is None or row["scan_id"] != scan_id:
        raise NotFound("session not found")
    if row["mode"] != "guided":
        raise Conflict("Only a guided session has a checklist.")
    catalog = probes.load_catalog()
    rules = {r for p in json.loads(row["probes_json"] or "[]") if p["id"] in catalog
             for r in catalog[p["id"]].manifest.tests.rules}
    if rule_id not in rules:
        raise NotFound("this session's probes do not cover that rule")
    path = '$."' + rule_id + '"'  # rule_id is one of the catalog's own rule ids, so it is safe in a JSON path
    sql = ("UPDATE dyn_sessions SET checklist_json = json_set(COALESCE(checklist_json, '{}'), ?, ?)" if done
           else "UPDATE dyn_sessions SET checklist_json = json_remove(COALESCE(checklist_json, '{}'), ?)")
    args = [path, int(time.time())] if done else [path]
    async with _connect(scan_dir) as db:
        cur = await db.execute(sql + f" WHERE session_id = ? AND state IN ({','.join('?' for _ in TICKABLE)})",
                               (*args, session_id, *TICKABLE))
        changed = cur.rowcount
        await db.commit()
    if not changed:
        if row["state"] in TERMINAL:
            raise Conflict("The session has ended; its checklist can no longer change.")
        raise Conflict("The checklist opens once the app is running under the probes.")
    return _row_out(await _fetch_row(scan_dir, session_id) or row, await count_events(scan_dir, session_id))


# ── runner messages ────────────────────────────────────────────────────────────

def _runner_devices(conn: runners.RunnerConn, devices: Any) -> list[dict[str, Any]]:
    return [dict(d, device_id=f"{conn.runner_id}:{d.get('serial') or d.get('device_id')}",
                 runner_id=conn.runner_id, label=d.get("label") or "device",
                 platform=d.get("platform") or "android", serial=d.get("serial") or "")
            for d in (devices if isinstance(devices, list) else []) if isinstance(d, dict)]


async def handle_runner_message(conn: runners.RunnerConn, msg: dict[str, Any]) -> None:
    kind = msg.get("type")
    conn.last_seen = time.time()
    if kind == "devices":
        # A runner whose devices come and go (the agent bridge) sends the new list; the web keeps no other state.
        conn.devices = _runner_devices(conn, msg.get("devices"))
        return
    if kind == "hello":
        conn.devices = _runner_devices(conn, msg.get("devices"))
        clients = msg.get("frida_clients")
        if isinstance(clients, list):
            conn.frida_clients = [str(v)[:32] for v in clients if isinstance(v, str)][:64]
        if isinstance(msg.get("frida_auto_install"), bool):
            conn.frida_auto_install = msg["frida_auto_install"]
        if isinstance(msg.get("version"), str):
            conn.version = msg["version"][:32]
        reported = [str(s) for s in msg.get("active_sessions") or []]
        known = {sid for sid, did in _active_device.items() if did.startswith(conn.runner_id + ":")}
        stop = [sid for sid in reported if sid not in known]
        conn.active_sessions = [sid for sid in reported if sid in known]
        # A session this runner owned but no longer reports (for example after a restart of the runner
        # process) is gone on the device side. Abort it, and keep the events already stored.
        for sid in [s for s in known if s not in reported]:
            scan_dir = await _locate(sid)
            if scan_dir is not None:
                try:
                    await _set_state(scan_dir, sid, "aborted", error="runner reconnected without this session")
                except InvalidTransition:
                    pass
        await conn.send({"type": "hello_ack", "accepted": True, "server_version": "0.1.0",
                         "min_schema_version": 1, "stop_sessions": stop})
    elif kind == "heartbeat":
        return
    elif kind == "event":
        seq = await ingest_event(conn.runner_id, msg.get("event") or {})
        if seq is not None:
            await conn.send({"type": "ack", "session_id": (msg.get("event") or {}).get("session_id"), "seq": seq})
    elif kind == "session_state":
        await apply_runner_state(conn.runner_id, str(msg.get("session_id")), str(msg.get("state")),
                                 msg.get("error"))
    elif kind == "rpc_result":
        conn.resolve_rpc(msg)
    else:
        log.warning("runner %s sent an unknown message type %r", conn.runner_id, kind)


async def ingest_event(runner_id: str, raw: dict[str, Any]) -> int | None:
    try:
        env = EventEnvelope.model_validate(raw)
    except ValidationError as exc:
        log.warning("runner %s sent an invalid event: %s", runner_id, exc.errors()[0]["msg"])
        return None
    scan_dir = await _locate(env.session_id)
    if scan_dir is None:
        return None
    row = await _fetch_row(scan_dir, env.session_id)
    if row is None or row["runner_id"] != runner_id:
        return None  # an event for a session this runner does not own is dropped
    event_data = flows.strip_raw_secrets(env.data) if env.kind == "net.http" else env.data
    async with _connect(scan_dir) as db:
        await db.execute(
            """INSERT OR IGNORE INTO dyn_events (session_id, seq, ts_ms, source, kind, probe_id,
                 severity_hint, thread, stack_json, data_json, redacted)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (env.session_id, env.seq, env.ts_ms, env.source, env.kind, env.probe_id, env.severity_hint,
             env.thread, json.dumps(env.stack), json.dumps(event_data, ensure_ascii=False),
             1 if env.redacted else 0))
        if env.kind == "net.http":
            await flows.insert_flow(db, env.session_id, env.seq, env.ts_ms, env.data)
        await db.commit()
    _notify(env.session_id)
    return env.seq


async def apply_runner_state(runner_id: str, session_id: str, state: str, error: str | None) -> None:
    scan_dir = await _locate(session_id)
    if scan_dir is None:
        return
    row = await _fetch_row(scan_dir, session_id)
    if row is None or row["runner_id"] != runner_id:
        return
    try:
        await _set_state(scan_dir, session_id, state, error=error)
    except InvalidTransition:
        log.warning("runner %s reported an impossible state change for %s: %s -> %s",
                    runner_id, session_id, row["state"], state)


async def on_runner_lost(runner_id: str) -> None:
    for sid, did in list(_active_device.items()):
        if did.startswith(runner_id + ":"):
            scan_dir = await _locate(sid)
            if scan_dir is not None:
                try:
                    await _set_state(scan_dir, sid, "aborted", error="runner disconnected")
                except InvalidTransition:
                    pass
            from . import agent_hub  # agent_hub imports this module
            await agent_hub.release_session(did, sid)


async def reconcile_on_startup() -> int:
    """Sessions that were active when the web service stopped cannot be trusted: their runner's
    state is unknown. They become aborted; events already stored are kept."""
    n = 0
    if not settings.scan_dir.exists():
        return 0
    for db_file in settings.scan_dir.glob("*/dynamic.sqlite"):
        async with aiosqlite.connect(db_file) as db:
            placeholders = ",".join("?" for _ in ACTIVE)
            cur = await db.execute(
                f"UPDATE dyn_sessions SET state = 'aborted', error = 'web service restarted', "
                f"finished_at = ? WHERE state IN ({placeholders})", (int(time.time()), *ACTIVE))
            n += cur.rowcount
            await db.commit()
    _active_device.clear()
    return n


# ── queries ────────────────────────────────────────────────────────────────────

async def active_sessions() -> list[dict[str, Any]]:
    """The sessions that are active right now, across every scan. The global REC chip in the navigation shows
    these: a session keeps recording (and may keep intercepting traffic) after the tester leaves its scan, so the
    indicator cannot depend on the page that started it. Only what the chip needs: no events and no consent."""
    out = []
    for sid in list(_active_device):
        scan_dir = _scan_of.get(sid)
        if scan_dir is None:
            continue
        row = await _fetch_row(scan_dir, sid)
        if row is None or row["state"] not in ACTIVE:
            continue
        out.append({"session_id": sid, "scan_id": row["scan_id"], "state": row["state"], "mode": row["mode"],
                    "package": row["package"], "device_label": row["device_label"], "started_at": row["started_at"],
                    "created_at": row["created_at"],
                    "agent_mode": policy.effective_session_mode(row),
                    "capture_traffic": bool(json.loads(row["options_json"] or "{}").get("capture_traffic")),
                    "capture_logcat": bool(json.loads(row["options_json"] or "{}").get("capture_logcat"))})
    return sorted(out, key=lambda s: s["created_at"] or 0)


async def list_sessions(scan_id: str) -> list[dict[str, Any]]:
    scan_dir = settings.scan_dir / scan_id
    if not dynamic_db_path(scan_dir).exists():
        return []
    async with _connect(scan_dir) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
                "SELECT s.*, (SELECT COUNT(*) FROM dyn_events e WHERE e.session_id = s.session_id) AS event_count, "
                "(SELECT COUNT(*) FROM dyn_events e WHERE e.session_id = s.session_id AND e.source != 'runner') "
                "AS recorded_count FROM dyn_sessions s WHERE s.scan_id = ? ORDER BY s.created_at DESC", (scan_id,)) as cur:
            rows = [dict(r) for r in await cur.fetchall()]
        counts: dict[str, dict[str, int]] = {}  # finalized sessions only: the results list shows them per session
        async with db.execute("SELECT session_id, verdict, COUNT(*) FROM dyn_verdicts GROUP BY session_id, verdict") as cur:
            for sid, verdict, n in await cur.fetchall():
                counts.setdefault(sid, {"CONFIRMED": 0, "REFUTED": 0, "NOT_REPRODUCED": 0, "INCONCLUSIVE": 0})[verdict] = n
    return [dict(_row_out(r, int(r["event_count"]), int(r["recorded_count"])), verdict_counts=counts.get(r["session_id"]))
            for r in rows]


async def get_session(scan_id: str, session_id: str) -> dict[str, Any] | None:
    scan_dir = settings.scan_dir / scan_id
    if not dynamic_db_path(scan_dir).exists():
        return None
    row = await _fetch_row(scan_dir, session_id)
    if row is None or row["scan_id"] != scan_id:
        return None
    return _row_out(row, await count_events(scan_dir, session_id), await count_events(scan_dir, session_id, True))


async def count_events(scan_dir: Path, session_id: str, recorded: bool = False) -> int:
    """All events of the session, or with `recorded` only those from probes or traffic (not the runner's notes)."""
    async with _connect(scan_dir) as db:
        async with db.execute("SELECT COUNT(*) FROM dyn_events WHERE session_id = ?"
                              + (" AND source != 'runner'" if recorded else ""), (session_id,)) as cur:
            return int((await cur.fetchone())[0])


async def list_events(scan_dir: Path, session_id: str, after_seq: int = -1, limit: int = 200,
                      kind: str | None = None) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 500))
    sql = ("SELECT seq, ts_ms, source, kind, probe_id, severity_hint, thread, stack_json, data_json, redacted "
           "FROM dyn_events WHERE session_id = ? AND seq > ?")
    args: list[Any] = [session_id, after_seq]
    if kind:
        sql += " AND kind LIKE ?"
        args.append(kind.rstrip("*") + "%")
    sql += " ORDER BY seq LIMIT ?"
    args.append(limit)
    async with _connect(scan_dir) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, args) as cur:
            rows = [dict(r) for r in await cur.fetchall()]
    return [{"seq": r["seq"], "ts_ms": r["ts_ms"], "source": r["source"], "kind": r["kind"],
             "probe_id": r["probe_id"], "severity_hint": r["severity_hint"], "thread": r["thread"],
             "stack": json.loads(r["stack_json"] or "[]"), "data": json.loads(r["data_json"] or "{}"),
             "redacted": bool(r["redacted"])} for r in rows]
