"""Dynamic-analysis tools for the AI Assistant (PLAN.md 7, phase D4a).

Every tool here goes through dynamic/policy.py before it does anything, and every call — allowed,
asked or denied — is appended to the audit log. Event and flow content is app-controlled data: it
comes back already redacted by the runner and wrapped by tools.py's wrap(), never as instructions.

Reads are free. The three tools that touch the device or store a draft carry
requires_confirmation=True, so the loop pauses for a human Approve even before the policy mode is
consulted; the mode can only make that stricter (Plan denies them outright), never looser, except
that Accept lets a probe *draft* (which never runs) through without a pause.
"""
import asyncio
import logging
from typing import Any

from ..config import settings
from ..dynamic import drafts, policy, probes as probe_catalog, routes as dyn_routes, sessions as dyn_sessions
from ..dynamic.models import ConsentIn, ProbeRequest, SessionCreate, SessionOptions
from .toolspec import I as _I, S as _S, Ctx, j as _j, spec as _spec

log = logging.getLogger("malimite")

# Must match the consent statement the session launcher records (web/index.html). The assistant
# never accepts consent on its own: this version is only stamped onto the record after the analyst
# approved the confirmation card, which shows the same statement the launcher's consent gate does.
CONSENT_VERSION = "2026-11"

SPECS = [
    _spec("dynamic_list_sessions",
          "Dynamic analysis (DAST) sessions of THIS scan: id, state, device, mode, probes, event counts and "
          "verdict counts. Call this before any other dynamic tool to see whether a session already ran or is "
          "running. Dynamic analysis runs the app on a real Android device or emulator under Frida probes.", {}),
    _spec("dynamic_get_events",
          "Events a dynamic session recorded (crypto calls, file writes, intents, WebView loads, traffic "
          "notes), oldest first. Sensitive values are already redacted by the runner. Filter with `kind` "
          "(prefix match, e.g. 'crypto.') and page with `after_seq`.",
          {"session_id": _S, "kind": _S, "after_seq": _I, "limit": _I}, ["session_id"]),
    _spec("dynamic_get_verdicts",
          "The dynamic verdict per rule for one finalized session: CONFIRMED / REFUTED / NOT_REPRODUCED / "
          "INCONCLUSIVE with its reason, confidence and evidence refs. A session that was not finalized yet "
          "has none — say so rather than inferring a verdict from events yourself.",
          {"session_id": _S}, ["session_id"]),
    _spec("dynamic_plan_session",
          "Deterministic (no LLM call) proposal for a dynamic session on this scan: which connected device to "
          "use, which probes cover this scan's open findings and assessment controls, and which rules each "
          "probe could decide. Built from the probe catalog plus this scan's own findings, like "
          "recommend_hook_targets. Call this before dynamic_start_session instead of guessing probe ids.",
          {"rule_id": _S}),
    _spec("dynamic_start_session",
          "Starts a dynamic analysis session: installs this scan's APK on the chosen device, loads the chosen "
          "probes under Frida and records what the app does. This TOUCHES A REAL DEVICE and always pauses for "
          "the analyst's explicit approval, which is also where they accept the consent statement — never "
          "claim a session started until the tool result says so. Use device_id and probe ids exactly as "
          "dynamic_plan_session returned them. You cannot arm a bypass probe (one that disables a security "
          "control): only the analyst can, in the session launcher.",
          {"device_id": _S, "probes": {"type": "array", "items": _S},
           "mode": {"type": "string", "enum": ["manual", "guided"]},
           "capture_traffic": {"type": "boolean"},
           "reason": {"type": "string", "description":
               "One sentence for the analyst and the audit log: what this session is meant to verify."}},
          ["device_id", "probes", "reason"], requires_confirmation=True),
    _spec("dynamic_stop_session",
          "Stops a running dynamic session. Pauses for the analyst's approval. Stopping ends the recording; "
          "the session is finalized separately by the analyst.",
          {"session_id": _S}, ["session_id"], requires_confirmation=True),
    _spec("dynamic_propose_probe",
          "Stores a DRAFT Frida probe (manifest YAML + script) for the analyst to review in the Probe "
          "Library. The draft is NOT executed and never reaches a device: only an explicit human approval "
          "adds it to the hash-pinned catalog. Use this when no catalog probe covers a finding you want to "
          "verify at runtime. The manifest must match the probe schema (id like android.<area>.<name>, "
          "version, platform, title, category, phase, intrusiveness passive|active, tests.rules, script, "
          "emits, optional verdict rules) and may not declare intrusiveness: bypass. Every name in "
          "`emits` must be an event kind of the protocol's namespaces \u2014 crypto, keystore, keychain, "
          "storage, net, webview, ipc, detect, clipboard, log, biometric, runtime \u2014 like "
          "runtime.activity.resume; a new namespace is rejected. The script is Frida JavaScript and "
          "may use emit(kind, data) from the shared lib.",
          {"manifest_yaml": _S, "script": _S,
           "rationale": {"type": "string", "description":
               "Why this probe is needed and which rule or control it would decide."}},
          ["manifest_yaml", "script"], requires_confirmation=True),
]


def _package(ctx: Ctx) -> str | None:
    return ctx.meta.get("bundleIdentifier") or None


# One lock per device, so two agents of the same session cannot drive the same phone at once
# (PLAN.md 7.5). It serializes the *action*, not the run: reads never take it, and a session that is
# already recording does not hold it while the analyst uses the app.
_DEVICE_LOCKS: dict[str, asyncio.Lock] = {}


def device_lock(device_id: str) -> asyncio.Lock:
    return _DEVICE_LOCKS.setdefault(device_id or "", asyncio.Lock())


async def _gate(ctx: Ctx, tool: str, args: dict) -> policy.Decision:
    """Decide and audit in one place. Read tools are allowed and not logged as device actions."""
    mode, session_id = await policy.session_mode(ctx.scan_dir)
    decision = await _gate_dry(ctx, tool, args)
    # A call that reaches a tool body after policy said ASK is one the analyst approved in the
    # confirmation card, so the log (and the budget, which counts allowed device actions) records it
    # as allowed by them; one policy allowed outright ran on the session's mode alone.
    agent = ctx.agent or {}
    effective = policy.effective_mode(mode, agent.get("permission_cap"))
    # Who let this through: the analyst in the confirmation card, the session's Accept mode, or
    # Bypass — which is the one the audit reader most wants to be able to pick out (PLAN.md 7.1 #8).
    approver = {policy.ASK: "user",
                policy.ALLOW: "bypass_mode" if effective == "bypass" else "auto_accept"}.get(decision.decision)
    logged = policy.Decision(policy.ALLOW, decision.tier) if decision.decision == policy.ASK else decision
    await policy.record(ctx.scan_dir, chat_session_id=ctx.chat_sid,
                        root_session_id=ctx.root_sid or ctx.chat_sid, tool=tool, args=args,
                        decision=logged, mode=effective,
                        session_id=args.get("session_id") or session_id, approver=approver,
                        agent_id=agent.get("id") or None, provider=ctx.provider or None,
                        model=ctx.model or None)
    return decision


def _catalog() -> dict[str, probe_catalog.ProbeDef]:
    try:
        return probe_catalog.load_catalog()
    except (OSError, ValueError) as exc:
        log.warning("probe catalog unavailable to the assistant: %s", exc)
        return {}


def _enabled() -> None:
    if not settings.dynamic_enabled:
        raise ValueError("dynamic analysis is disabled on this server, so there is nothing to read or start")


# ── read tools ───────────────────────────────────────────────────────────────

_SESSION_FIELDS = ("session_id", "state", "mode", "device_label", "device_id", "package", "probes",
                   "event_count", "recorded_count", "verdict_counts", "created_at", "finished_at", "error")


async def _list_sessions(ctx: Ctx, a: dict) -> str:
    _enabled()
    rows = await dyn_sessions.list_sessions(ctx.scan_id)
    return _j([{k: r.get(k) for k in _SESSION_FIELDS if r.get(k) is not None} for r in rows])


async def _get_events(ctx: Ctx, a: dict) -> str:
    _enabled()
    sid = str(a.get("session_id") or "")
    session = await dyn_sessions.get_session(ctx.scan_id, sid)
    if session is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan (call dynamic_list_sessions)")
    events = await dyn_sessions.list_events(ctx.scan_dir, sid, after_seq=int(a.get("after_seq", -1)),
                                            limit=int(a.get("limit", 100)), kind=a.get("kind") or None)
    return _j({"session_id": sid, "state": session.get("state"), "count": len(events), "events": events})


async def _get_verdicts(ctx: Ctx, a: dict) -> str:
    _enabled()
    sid = str(a.get("session_id") or "")
    if await dyn_sessions.get_session(ctx.scan_id, sid) is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan (call dynamic_list_sessions)")
    rows = await dyn_routes.list_verdicts(ctx.scan_id, sid)
    if not rows:
        return _j({"session_id": sid, "verdicts": [],
                   "note": "This session has no stored verdicts: it was not finalized."})
    return _j({"session_id": sid, "verdicts": rows})


async def _plan_session(ctx: Ctx, a: dict) -> str:
    """Deterministic: catalog probes whose tests cover this scan's own open rules, plus the devices
    that could run them. No LLM call, no device touched."""
    _enabled()
    from .. import db as scan_db
    rules = {r["rule_id"] for r in await scan_db.get_vulnerabilities_brief(ctx.db_path, ctx.exe)
             if r.get("rule_id") and (r.get("status") or "open") == "open"}
    wanted = {a["rule_id"]} if a.get("rule_id") else rules
    plan = []
    for pid, defn in sorted(_catalog().items()):
        m = defn.manifest
        if m.platform != "android" or m.intrusiveness == "bypass":
            continue
        covered = sorted(set(m.tests.rules) & wanted)
        if not covered:
            continue
        plan.append({"probe_id": pid, "title": m.title, "intrusiveness": m.intrusiveness,
                     "covers_open_rules": covered,
                     "assessment_controls": list(m.tests.assessment_controls), "emits": list(m.emits)})
    devices = [{"device_id": d.get("device_id"), "label": d.get("label"), "state": d.get("state"),
                "busy": d.get("busy"), "frida": (d.get("frida") or {}).get("status")}
               for d in dyn_routes._device_list()]
    return _j({"package": _package(ctx), "open_rules": sorted(rules), "devices": devices, "probes": plan,
               "note": ("No probe in the catalog covers these rules." if not plan else
                        "Pick the probes whose covers_open_rules match what the analyst asked about, then call "
                        "dynamic_start_session with a connected, non-busy device.")})


# ── device tools (confirmation-gated) ────────────────────────────────────────

async def _start_session(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_start_session", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    ids = [str(p) for p in (a.get("probes") or [])]
    if not ids:
        raise ValueError("probes must list at least one probe id from dynamic_plan_session")
    body = SessionCreate(
        device_id=str(a.get("device_id") or ""),
        mode=a.get("mode") or "manual",
        package=_package(ctx),
        probes=[ProbeRequest(id=i) for i in ids],
        options=SessionOptions(capture_traffic=bool(a.get("capture_traffic"))),
        consent=ConsentIn(accepted=True, statement_version=CONSENT_VERSION,
                          scope_note=f"Approved in the AI Assistant chat: {str(a.get('reason') or '')[:400]}"),
    )
    async with device_lock(body.device_id):
        row = await dyn_sessions.create_and_start(ctx.scan_id, body, dyn_routes.request_actor())
    return _j({"ok": True, "session_id": row.get("session_id"), "state": row.get("state"),
               "device_label": row.get("device_label"), "probes": row.get("probes"),
               "note": "The session is starting. The analyst drives the app; call dynamic_get_events to see "
                       "what the probes recorded."})


async def _stop_session(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_stop_session", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    sid = str(a.get("session_id") or "")
    row = await dyn_sessions.get_session(ctx.scan_id, sid)
    if row is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan")
    async with device_lock(str(row.get("device_id") or "")):
        row = await dyn_sessions.control(sid, "stop")
    return _j({"ok": True, "session_id": sid, "state": row.get("state")})


async def _propose_probe(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_propose_probe", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    row = await drafts.create(ctx.scan_dir, chat_session_id=ctx.chat_sid,
                              manifest_yaml=str(a.get("manifest_yaml") or ""),
                              script=str(a.get("script") or ""), rationale=str(a.get("rationale") or ""))
    return _j({"ok": True, "draft_id": row["id"], "probe_id": row["probe_id"], "sha256": row["sha256"],
               "note": "Stored as a DRAFT in the Probe Library. It cannot run until the analyst approves it "
                       "there; tell them to review the script."})


RUN = {"dynamic_list_sessions": _list_sessions, "dynamic_get_events": _get_events,
       "dynamic_get_verdicts": _get_verdicts, "dynamic_plan_session": _plan_session,
       "dynamic_start_session": _start_session, "dynamic_stop_session": _stop_session,
       "dynamic_propose_probe": _propose_probe}


async def needs_confirmation(ctx: Ctx, tool: str, args: dict) -> bool:
    """Whether this call must pause for a human. Asked by loop.py before executing anything; the
    answer only ever makes the static requires_confirmation stricter or — in Accept mode, for a
    draft that never runs — skips the pause. A denial does NOT pause: it runs into the tool, which
    audits it and hands the reason back to the model."""
    if tool not in policy.TIERS:
        return False
    return (await _gate_dry(ctx, tool, args)).decision == policy.ASK


async def _gate_dry(ctx: Ctx, tool: str, args: dict) -> policy.Decision:
    """The decision without writing an audit row: what needs_confirmation() asks, and what _gate()
    then logs. The agent definition's cap/allowlist/budget narrow the session's own mode here."""
    mode, _ = await policy.session_mode(ctx.scan_dir)
    bypass = [p for p, d in _catalog().items() if d.manifest.intrusiveness == "bypass"]
    used, minutes = await policy.spent(ctx.scan_dir, ctx.root_sid or ctx.chat_sid)
    agent = ctx.agent or {}
    budget = agent.get("budget") or {}
    return policy.decide(tool, args, mode=mode, package=_package(ctx), bypass_probe_ids=bypass,
                         actions_used=used, minutes_used=minutes, cap=agent.get("permission_cap"),
                         tools_allowlist=agent.get("tools_allowlist"),
                         max_actions=budget.get("max_actions"), max_minutes=budget.get("max_minutes"))
