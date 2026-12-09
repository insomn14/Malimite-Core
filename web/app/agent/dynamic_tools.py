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
from ..dynamic import drafts, evidence, finalize as finalize_mod, flows, overrides, policy, probes as probe_catalog, routes as dyn_routes, sessions as dyn_sessions
from ..dynamic.models import ConsentIn, EvidenceIn, ProbeRequest, SessionCreate, SessionOptions, VerdictOverrideIn, validate_rule_id
from .toolspec import I as _I, S as _S, Ctx, j as _j, spec as _spec

_B = {"type": "boolean"}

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
    _spec("dynamic_get_flows",
          "Captured HTTP(S) traffic flows of a dynamic session, oldest first: method, scheme, host, path, "
          "status, cleartext flag and timing. Filter by `host`, substring `q` or `cleartext` (boolean), "
          "and page with `after_seq`. Use dynamic_get_flow_detail to inspect redacted headers and bodies.",
          {"session_id": _S, "host": _S, "q": _S, "cleartext": _B, "after_seq": _I, "limit": _I},
          ["session_id"]),
    _spec("dynamic_get_flow_detail",
          "Inspect one captured HTTP(S) flow's headers and request/response bodies. Always returns redacted "
          "data (sensitive headers and credentials stay masked) so secrets never leave the scan store.",
          {"session_id": _S, "flow_id": _S}, ["session_id", "flow_id"]),
    _spec("dynamic_get_verdicts",
          "The dynamic verdict per rule for one finalized session: CONFIRMED / REFUTED / NOT_REPRODUCED / "
          "INCONCLUSIVE with its reason, confidence and evidence refs. A session that was not finalized yet "
          "has none — say so rather than inferring a verdict from events yourself.",
          {"session_id": _S}, ["session_id"]),
    _spec("dynamic_triage_session",
          "Continuous guided triage snapshot for one dynamic session: combines network findings analysis "
          "(cleartext, tokens in URL, sensitive headers, pinning), provisional/stored rule verdicts, "
          "flagged evidence counts, event kind summary, and open static rules still awaiting runtime proof.",
          {"session_id": _S}, ["session_id"]),
    _spec("dynamic_list_overrides",
          "Lists active reviewer verdict overrides on this scan along with actor and rationale.", {}),
    _spec("dynamic_ui_dump",
          "Inspects the foreground app and interactive UI hierarchy (elements, text, resource_id, "
          "clickable bounds and center coordinates; password inputs stay redacted) during a live ADB "
          "dynamic session. Always call this before dynamic_ui_act so coordinates come from the real screen.",
          {"session_id": _S}, ["session_id"]),
    _spec("dynamic_ui_act",
          "Drives one UI navigation step on an active ADB dynamic session: tap(x,y), swipe(x1,y1,x2,y2), "
          "text(text), key(keycode), back, or launch (re-foregrounds this scan's package). Enforces app "
          "scope lock so tap/text/swipe cannot act outside this scan's package. Requires Ask approval "
          "unless Bypass mode is active on a lab device.",
          {"session_id": _S,
           "action": {"type": "string", "enum": ["tap", "swipe", "text", "key", "back", "launch"]},
           "x": _I, "y": _I, "x1": _I, "y1": _I, "x2": _I, "y2": _I, "duration_ms": _I,
           "text": _S, "keycode": _S, "reason": _S},
          ["session_id", "action"], requires_confirmation=True),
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
           "mode": {"type": "string", "enum": ["manual", "guided", "automated"]},
           "capture_traffic": _B,
           "capture_logcat": _B,
           "capture_fsdiff": _B,
           "capture_screenshots": _B,
           "system_ca": _B,
           "traffic_mode": {"type": "string", "enum": ["proxy", "tunnel"]},
           "reason": {"type": "string", "description":
               "One sentence for the analyst and the audit log: what this session is meant to verify."}},
          ["device_id", "probes", "reason"], requires_confirmation=True),
    _spec("dynamic_pause_session",
          "Pauses event/traffic recording on a running dynamic session without detaching Frida probes.",
          {"session_id": _S}, ["session_id"], requires_confirmation=True),
    _spec("dynamic_resume_session",
          "Resumes recording on a paused dynamic session.",
          {"session_id": _S}, ["session_id"], requires_confirmation=True),
    _spec("dynamic_reattach_session",
          "Reattaches the session's Frida probes if the target app exited or was restarted on the device.",
          {"session_id": _S}, ["session_id"], requires_confirmation=True),
    _spec("dynamic_stop_session",
          "Stops a running or paused dynamic session. Pauses for the analyst's approval. Stopping ends the "
          "recording; finalize afterwards with dynamic_finalize_session.",
          {"session_id": _S}, ["session_id"], requires_confirmation=True),
    _spec("dynamic_tick_checklist",
          "In a guided dynamic session, marks a rule's checklist step done (true) or undone (false).",
          {"session_id": _S, "rule_id": _S, "done": _B}, ["session_id", "rule_id"],
          requires_confirmation=True),
    _spec("dynamic_finalize_session",
          "Correlates a finished session's events and traffic into rule verdicts, creates any DYN- network "
          "findings, and refreshes the scan report. Repeating it on the same session is safe.",
          {"session_id": _S}, ["session_id"], requires_confirmation=True),
    _spec("dynamic_mark_evidence",
          "Attaches one suspicious captured HTTP flow to a scan rule as evidence with an analyst note. "
          "Marking never alters the verdict by itself.",
          {"session_id": _S, "flow_id": _S, "rule_id": _S, "note": _S},
          ["session_id", "flow_id", "rule_id"], requires_confirmation=True),
    _spec("dynamic_unmark_evidence",
          "Removes a previously attached HTTP flow evidence mark from a rule.",
          {"rule_id": _S, "flow_id": _S}, ["rule_id", "flow_id"], requires_confirmation=True),
    _spec("dynamic_set_override",
          "Sets (CONFIRMED, REFUTED, NOT_REPRODUCED, INCONCLUSIVE) or clears ('CLEAR' or omit) a reviewer "
          "verdict override for one rule, regenerating the scan summary/report. Reason must be at least 10 chars.",
          {"rule_id": _S,
           "verdict": {"type": "string",
                       "enum": ["CONFIRMED", "REFUTED", "NOT_REPRODUCED", "INCONCLUSIVE", "CLEAR"]},
           "reason": _S},
          ["rule_id", "reason"], requires_confirmation=True),
    _spec("dynamic_propose_probe",
          "Stores a DRAFT Frida probe (manifest YAML + script) for the analyst to review in the Probe "
          "Library. The draft is NOT executed and never reaches a device: only an explicit human approval "
          "adds it to the hash-pinned catalog. Use this when no catalog probe covers a finding you want to "
          "verify at runtime. The manifest must match the probe schema (id like android.<area>.<name>, "
          "version '1.0.0', platform android|ios, title <=120 chars, category, "
          "phase ENVIRONMENT|TRANSPORT|SECRETS|SESSION, intrusiveness passive|active, "
          "tests: {rules: [...], assessment_controls: []}, script like my-probe.js "
          "[lowercase letters, digits, hyphens only], emits: [...], optional params and verdict, "
          "requires: {frida: '>=16'}) and may not declare intrusiveness: bypass. Every name in `emits` "
          "must use a protocol namespace — crypto, keystore, keychain, storage, net, webview, ipc, "
          "detect, clipboard, log, biometric, runtime — like runtime.activity.resume; unknown namespaces "
          "are rejected. Write Frida JavaScript wrapped in Java.perform(function () { ... }) (or "
          "Interceptor.attach for native), return original values unchanged in passive probes, redact secrets "
          "with Malimite.redact(value), and emit events with Malimite.emit(kind, data, { severity_hint }) "
          "— use Malimite.emit, never bare emit().",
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


async def _get_flows(ctx: Ctx, a: dict) -> str:
    _enabled()
    sid = str(a.get("session_id") or "")
    session = await dyn_sessions.get_session(ctx.scan_id, sid)
    if session is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan (call dynamic_list_sessions)")
    cleartext = bool(a["cleartext"]) if a.get("cleartext") is not None else None
    rows = await flows.list_flows(
        ctx.scan_dir, sid, after_seq=int(a.get("after_seq", -1)),
        limit=int(a.get("limit", 100)), host=a.get("host") or None,
        q=a.get("q") or None, cleartext=cleartext)
    return _j({"session_id": sid, "state": session.get("state"), "count": len(rows), "flows": rows})


async def _get_flow_detail(ctx: Ctx, a: dict) -> str:
    _enabled()
    sid = str(a.get("session_id") or "")
    fid = str(a.get("flow_id") or "")
    if await dyn_sessions.get_session(ctx.scan_id, sid) is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan (call dynamic_list_sessions)")
    # Floor 5: flow headers/bodies reaching the AI model stay strictly redacted (reveal=False).
    row = await flows.get_flow(ctx.scan_dir, sid, fid, reveal=False)
    if row is None:
        raise ValueError(f"no flow {fid!r} in dynamic session {sid!r}")
    return _j(row)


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


async def _triage_session(ctx: Ctx, a: dict) -> str:
    _enabled()
    sid = str(a.get("session_id") or "")
    session = await dyn_sessions.get_session(ctx.scan_id, sid)
    if session is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan (call dynamic_list_sessions)")
    all_flows = await flows.list_flows(ctx.scan_dir, sid, -1, flows.MAX_PAGE)
    candidates = flows.analyze(all_flows, await flows.pin_events(ctx.scan_dir, sid))
    stored = await dyn_routes.list_verdicts(ctx.scan_id, sid)
    provisional = not stored
    verdicts = stored if stored else await finalize_mod.provisional(ctx.scan_id, sid)
    ev_rows = await dyn_sessions.list_events(ctx.scan_dir, sid, after_seq=-1, limit=200)
    kind_counts: dict[str, int] = {}
    for ev in ev_rows:
        kind_counts[ev["kind"]] = kind_counts.get(ev["kind"], 0) + 1
    highlights = [{"seq": ev["seq"], "kind": ev["kind"], "probe_id": ev.get("probe_id"),
                   "severity_hint": ev.get("severity_hint")}
                  for ev in ev_rows[-10:]]
    from .. import db as scan_db
    open_rules = sorted({r["rule_id"] for r in await scan_db.get_vulnerabilities_brief(ctx.db_path, ctx.exe)
                         if r.get("rule_id") and (r.get("status") or "open") == "open"})
    decided_rules = {v["rule_id"] for v in verdicts if v.get("verdict") in ("CONFIRMED", "REFUTED")}
    ev_by_rule = await evidence.all_by_rule(ctx.scan_dir)
    return _j({
        "session_id": sid,
        "state": session.get("state"),
        "mode": session.get("mode"),
        "flow_count": len(all_flows),
        "network_candidates": candidates,
        "verdicts_provisional": provisional,
        "verdicts": verdicts,
        "evidence_counts_by_rule": {k: len(v) for k, v in ev_by_rule.items()},
        "event_counts_by_kind": kind_counts,
        "recent_event_highlights": highlights,
        "undecided_open_rules": [r for r in open_rules if r not in decided_rules],
    })


async def _list_overrides(ctx: Ctx, a: dict) -> str:
    _enabled()
    return _j({"overrides": await overrides.list_current(ctx.scan_id)})


async def _ui_dump(ctx: Ctx, a: dict) -> str:
    _enabled()
    sid = str(a.get("session_id") or "")
    out = await _call_dyn(dyn_sessions.ui_command(ctx.scan_id, sid, "ui_dump"))
    return _j({"session_id": sid, **out})


async def _ui_act(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_ui_act", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    sid = str(a.get("session_id") or "")
    row = await dyn_sessions.get_session(ctx.scan_id, sid)
    if row is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan")
    params = {k: a[k] for k in ("action", "x", "y", "x1", "y1", "x2", "y2",
                                 "duration_ms", "text", "keycode") if k in a and a[k] is not None}
    async with device_lock(str(row.get("device_id") or "")):
        out = await _call_dyn(dyn_sessions.ui_command(ctx.scan_id, sid, "ui_act", params))
    return _j({"session_id": sid, **out})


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
                "allowlist": d.get("allowlist"), "busy": bool(d.get("busy_session_id")),
                "frida": (d.get("frida") or {}).get("status")}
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
        options=SessionOptions(
            capture_traffic=bool(a.get("capture_traffic")),
            capture_logcat=bool(a.get("capture_logcat")),
            capture_fsdiff=bool(a.get("capture_fsdiff")),
            capture_screenshots=bool(a.get("capture_screenshots")),
            system_ca=bool(a.get("system_ca")),
            traffic_mode=a.get("traffic_mode") or None,
        ),
        consent=ConsentIn(accepted=True, statement_version=CONSENT_VERSION,
                          scope_note=f"Approved in the AI Assistant chat: {str(a.get('reason') or '')[:400]}"),
    )
    async with device_lock(body.device_id):
        row = await _call_dyn(dyn_sessions.create_and_start(ctx.scan_id, body, dyn_routes.request_actor()))
    return _j({"ok": True, "session_id": row.get("session_id"), "state": row.get("state"),
               "device_label": row.get("device_label"), "probes": row.get("probes"),
               "note": "The session is starting. The analyst drives the app; call dynamic_get_events to see "
                       "what the probes recorded."})


async def _call_dyn(coro) -> Any:
    try:
        return await coro
    except dyn_sessions.SessionError as exc:
        raise ValueError(str(exc)) from None


async def _session_control(ctx: Ctx, tool: str, op: str, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, tool, a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    sid = str(a.get("session_id") or "")
    row = await dyn_sessions.get_session(ctx.scan_id, sid)
    if row is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan")
    async with device_lock(str(row.get("device_id") or "")):
        row = await _call_dyn(dyn_sessions.control(sid, op))
    return _j({"ok": True, "session_id": sid, "action": op, "state": row.get("state")})


async def _stop_session(ctx: Ctx, a: dict) -> str:
    return await _session_control(ctx, "dynamic_stop_session", "stop", a)


async def _pause_session(ctx: Ctx, a: dict) -> str:
    return await _session_control(ctx, "dynamic_pause_session", "pause", a)


async def _resume_session(ctx: Ctx, a: dict) -> str:
    return await _session_control(ctx, "dynamic_resume_session", "resume", a)


async def _reattach_session(ctx: Ctx, a: dict) -> str:
    return await _session_control(ctx, "dynamic_reattach_session", "reattach", a)


async def _tick_checklist(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_tick_checklist", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    sid = str(a.get("session_id") or "")
    rule_id = str(a.get("rule_id") or "")
    done = True if a.get("done") is None else bool(a.get("done"))
    out = await _call_dyn(dyn_sessions.set_checklist(ctx.scan_id, sid, rule_id, done))
    return _j({"ok": True, **out})


async def _finalize_session(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_finalize_session", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    sid = str(a.get("session_id") or "")
    if await dyn_sessions.get_session(ctx.scan_id, sid) is None:
        raise ValueError(f"no dynamic session {sid!r} in this scan")
    out = await _call_dyn(finalize_mod.finalize(ctx.scan_id, sid))
    return _j({"ok": True, **out})


def _agent_actor(ctx: Ctx) -> str:
    aid = (ctx.agent or {}).get("id") or "orchestrator"
    return f"agent:{aid}"


async def _mark_evidence(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_mark_evidence", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    parsed = EvidenceIn(
        rule_id=str(a.get("rule_id") or ""),
        flow_id=str(a.get("flow_id") or ""),
        session_id=str(a.get("session_id") or ""),
        note=str(a.get("note") or ""),
    )
    out = await _call_dyn(evidence.mark(
        ctx.scan_id, parsed.rule_id, parsed.flow_id, parsed.session_id,
        parsed.note, actor=_agent_actor(ctx)))
    return _j({"ok": True, **out})


async def _unmark_evidence(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_unmark_evidence", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    rule_id = validate_rule_id(str(a.get("rule_id") or ""))
    flow_id = str(a.get("flow_id") or "")
    out = await _call_dyn(evidence.unmark(ctx.scan_id, rule_id, flow_id))
    return _j({"ok": True, **out})


async def _set_override(ctx: Ctx, a: dict) -> str:
    _enabled()
    decision = await _gate(ctx, "dynamic_set_override", a)
    if decision.decision == policy.DENY:
        raise PermissionError(decision.reason)
    raw_v = a.get("verdict")
    verdict = None if raw_v in (None, "", "CLEAR") else raw_v
    parsed = VerdictOverrideIn(
        rule_id=str(a.get("rule_id") or ""),
        verdict=verdict,
        reason=str(a.get("reason") or ""),
    )
    out = await _call_dyn(overrides.set_override(
        ctx.scan_id, parsed.rule_id, parsed.verdict, parsed.reason, actor=_agent_actor(ctx)))
    return _j({"ok": True, **out})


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


RUN = {
    "dynamic_list_sessions": _list_sessions,
    "dynamic_get_events": _get_events,
    "dynamic_get_flows": _get_flows,
    "dynamic_get_flow_detail": _get_flow_detail,
    "dynamic_get_verdicts": _get_verdicts,
    "dynamic_triage_session": _triage_session,
    "dynamic_list_overrides": _list_overrides,
    "dynamic_ui_dump": _ui_dump,
    "dynamic_ui_act": _ui_act,
    "dynamic_plan_session": _plan_session,
    "dynamic_start_session": _start_session,
    "dynamic_pause_session": _pause_session,
    "dynamic_resume_session": _resume_session,
    "dynamic_reattach_session": _reattach_session,
    "dynamic_stop_session": _stop_session,
    "dynamic_tick_checklist": _tick_checklist,
    "dynamic_finalize_session": _finalize_session,
    "dynamic_mark_evidence": _mark_evidence,
    "dynamic_unmark_evidence": _unmark_evidence,
    "dynamic_set_override": _set_override,
    "dynamic_propose_probe": _propose_probe,
}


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
