"""Server-side gate for the AI Assistant's dynamic tools (PLAN.md 7.1).

Every dynamic tool call the assistant makes passes through decide(). The UI only renders what
this returns: the mode a session runs in cannot be loosened from the chat, by a role prompt, or
by the tool's own arguments. Decisions are appended to dyn_agent_actions whether the tool ran or
not, so a denial is as auditable as an action.

Modes are Plan < Ask < Accept < Bypass. Bypass (PLAN.md 7.1) lets the assistant run a device action
without asking each time; it is NOT a way around the safety floor. Arming a bypass probe, accepting
consent, leaving the scan's package and the per-session budget all behave exactly as they do in
every other mode, and the mode itself only holds while the session is live on a lab device —
session_mode() drops it back to Plan otherwise.
"""
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import aiosqlite

from ..config import settings
from .store import ensure_dynamic_store, migrated_db_path

BUDGET_MIN_ACTIONS = 1
BUDGET_MAX_ACTIONS = 10000
BUDGET_MIN_MINUTES = 1.0
BUDGET_MAX_MINUTES = 1440.0
_budget_lock = threading.Lock()

MODES = ("plan", "ask", "accept", "bypass")
DEFAULT_MODE = "ask"
_ORDER = {m: i for i, m in enumerate(MODES)}

ALLOW, ASK, DENY = "allow", "ask", "deny"

# Risk tier per tool (PLAN.md 7.1). read runs in every mode; observe writes nothing a device can
# feel (a probe draft is text until a human approves it); modify_device touches the phone.
TIERS: dict[str, str] = {
    "dynamic_list_sessions": "read",
    "dynamic_get_events": "read",
    "dynamic_get_flows": "read",
    "dynamic_get_flow_detail": "read",
    "dynamic_get_verdicts": "read",
    "dynamic_triage_session": "read",
    "dynamic_list_overrides": "read",
    "dynamic_plan_session": "read",
    "dynamic_recon_controls": "read",
    "dynamic_ui_dump": "read",
    "dynamic_propose_probe": "observe",
    "dynamic_trace_symbols": "observe",
    "dynamic_mark_evidence": "observe",
    "dynamic_unmark_evidence": "observe",
    "dynamic_set_override": "observe",
    "dynamic_tick_checklist": "observe",
    "dynamic_finalize_session": "observe",
    "dynamic_start_session": "modify_device",
    "dynamic_pause_session": "modify_device",
    "dynamic_resume_session": "modify_device",
    "dynamic_reattach_session": "modify_device",
    "dynamic_ui_act": "modify_device",
    "dynamic_stop_session": "modify_device",
}

# What each mode grants per tier. Anything not ALLOW here still needs a human: ASK pauses the loop
# for an explicit Approve (the existing confirm-tool round trip), DENY never runs.
_TABLE: dict[str, dict[str, str]] = {
    "plan":   {"read": ALLOW, "observe": DENY, "modify_device": DENY},
    "ask":    {"read": ALLOW, "observe": ASK, "modify_device": ASK},
    "accept": {"read": ALLOW, "observe": ALLOW, "modify_device": ASK},
    # Bypass: no per-action approval for a device action that is already inside the scope lock. The
    # floors below in decide() still run, so a bypass probe, another package or an exhausted budget
    # is refused here exactly as in Ask.
    "bypass": {"read": ALLOW, "observe": ALLOW, "modify_device": ALLOW},
}

# Bypass is only offered on a device that is obviously a lab one (PLAN.md 7.1). There is no field
# for this in the runner's hello, so it is read off the serial and label the runner did report;
# DYNAMIC_AGENT_BYPASS_PHYSICAL=1 is the admin's way to say "I know what this device is".
_LAB_HINTS = ("emulator", "sdk_gphone", "sdk gphone", "genymotion", "avd", "lab", "simulator")


def is_lab_device(device_id: str | None, label: str | None) -> bool:
    if settings.dynamic_agent_bypass_physical:
        return True
    text = f"{device_id or ''} {label or ''}".lower()
    return text.strip() != "" and any(h in text for h in _LAB_HINTS)

_PLAN_REASON = ("plan_mode: this session's agent mode is Plan, so the assistant may only read and "
                "propose. Describe the step you want and let the analyst raise the mode or run it.")
_BYPASS_LIVE = ("running", "paused")   # Bypass holds only while the session is actually on the device


@dataclass(frozen=True)
class Decision:
    decision: str              # allow | ask | deny
    tier: str
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW


def normalize_mode(mode: str | None) -> str:
    return mode if mode in MODES else DEFAULT_MODE


def effective_mode(session_mode: str | None, cap: str | None) -> str:
    """The stricter of the session's mode and the agent definition's permission_cap (PLAN.md 7.5).
    An agent can only narrow what the analyst set for the session, never widen it."""
    mode = normalize_mode(session_mode)
    if cap not in MODES:
        return mode
    return mode if _ORDER[mode] <= _ORDER[cap] else cap


def args_hash(args: Any) -> str:
    return hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _bypass_requested(args: dict[str, Any], bypass_probe_ids: Iterable[str]) -> bool:
    """Floor 4: only a human, in the launcher, may arm a bypass probe."""
    if args.get("confirm_bypass"):
        return True
    ids = {str(p.get("id") if isinstance(p, dict) else p) for p in (args.get("probes") or [])}
    return bool(ids & set(bypass_probe_ids))


def _budget_path() -> Path:
    return Path(settings.dynamic_budget_config_path)


def _read_budget_override() -> dict[str, Any]:
    path = _budget_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def budget_limits() -> dict[str, Any]:
    """Effective global dynamic safety budget (UI override in dynamic-budget.json, else Settings)."""
    default_actions = int(settings.dynamic_agent_max_actions)
    default_minutes = float(settings.dynamic_agent_max_minutes)
    saved = _read_budget_override()
    max_actions = default_actions
    max_minutes = default_minutes
    has_override = False
    if isinstance(saved.get("max_actions"), int) and not isinstance(saved.get("max_actions"), bool):
        v = saved["max_actions"]
        if BUDGET_MIN_ACTIONS <= v <= BUDGET_MAX_ACTIONS:
            max_actions = v
            has_override = True
    if isinstance(saved.get("max_minutes"), (int, float)) and not isinstance(saved.get("max_minutes"), bool):
        v_m = float(saved["max_minutes"])
        if BUDGET_MIN_MINUTES <= v_m <= BUDGET_MAX_MINUTES:
            max_minutes = v_m
            has_override = True
    return {
        "max_actions": max_actions,
        "max_minutes": max_minutes,
        "default_actions": default_actions,
        "default_minutes": default_minutes,
        "source": "ui" if has_override else "default",
        "updated_at": saved.get("updated_at") if has_override else None,
    }


def set_budget_override(max_actions: int, max_minutes: float) -> dict[str, Any]:
    """Persists global dynamic safety budget limits to disk (0600, atomic replace)."""
    if not (BUDGET_MIN_ACTIONS <= max_actions <= BUDGET_MAX_ACTIONS):
        raise ValueError(f"max_actions must be between {BUDGET_MIN_ACTIONS} and {BUDGET_MAX_ACTIONS}")
    if not (BUDGET_MIN_MINUTES <= max_minutes <= BUDGET_MAX_MINUTES):
        raise ValueError(f"max_minutes must be between {int(BUDGET_MIN_MINUTES)} and {int(BUDGET_MAX_MINUTES)}")
    path = _budget_path()
    with _budget_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "max_actions": int(max_actions),
            "max_minutes": round(float(max_minutes), 1),
            "updated_at": int(time.time()),
        }
        tmp = path.with_suffix(f".tmp-{time.monotonic_ns()}")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(path)
    return budget_limits()


def clear_budget_override() -> dict[str, Any]:
    """Removes stored budget overrides, restoring Settings defaults."""
    path = _budget_path()
    with _budget_lock:
        path.unlink(missing_ok=True)
    return budget_limits()


def decide(tool: str, args: dict[str, Any], *, mode: str, package: str | None = None,
           bypass_probe_ids: Iterable[str] = (), actions_used: int = 0,
           minutes_used: float = 0.0, cap: str | None = None,
           tools_allowlist: Iterable[str] | None = None, max_actions: int | None = None,
           max_minutes: float | None = None) -> Decision:
    """The one decision function. `package` is the scan's own package: the scope lock (floor 2).

    `cap`, `tools_allowlist`, `max_actions` and `max_minutes` come from the agent definition in
    force (agent/agents.py): each one can only make this stricter than the session's own mode and
    the server's budget, which is why they are applied here rather than trusted to the prompt.
    """
    tier = TIERS.get(tool, "")
    if not tier:
        return Decision(DENY, "unknown", f"unknown dynamic tool {tool!r}")
    mode = effective_mode(mode, cap)
    if not settings.dynamic_enabled:
        return Decision(DENY, tier, "dynamic analysis is disabled on this server (DYNAMIC_ENABLED=0)")
    allow = list(tools_allowlist or [])
    if allow and tool not in allow:
        return Decision(DENY, tier, f"not_allowed_for_agent: this agent's tools_allowlist does not "
                                     f"include {tool}. Say what you would run and let the analyst "
                                     f"pick an agent that may.")
    if tier == "read":   # reads are never gated, and never spend the budget
        return Decision(ALLOW, tier)
    target = args.get("package")
    if target and package and target != package:
        return Decision(DENY, tier, f"out_of_scope: this session is locked to {package}")
    if _bypass_requested(args, bypass_probe_ids):
        return Decision(DENY, tier, "bypass_requires_human: a bypass probe is armed by the analyst in the "
                                     "session launcher, never by the assistant")
    eff = budget_limits()
    srv_actions = eff["max_actions"]
    srv_minutes = eff["max_minutes"]
    cap_actions = min(srv_actions, max_actions or srv_actions)
    cap_minutes = min(srv_minutes, max_minutes or srv_minutes)
    if actions_used >= cap_actions:
        return Decision(DENY, tier, f"budget_exhausted: {actions_used} device actions in this chat "
                                     f"(max {cap_actions}); ask the analyst to continue")
    if minutes_used >= cap_minutes:
        return Decision(DENY, tier, f"budget_exhausted: {minutes_used:.0f} minutes since this chat's first "
                                     f"device action (max {cap_minutes})")
    decision = _TABLE[mode][tier]
    return Decision(decision, tier, _PLAN_REASON if decision == DENY else "")


# ── audit log ────────────────────────────────────────────────────────────────

async def record(scan_dir: Path, *, chat_session_id: str, tool: str, args: dict[str, Any],
                 decision: Decision, mode: str, session_id: str | None = None,
                 approver: str | None = None, agent_id: str | None = None,
                 provider: str | None = None, model: str | None = None,
                 root_session_id: str | None = None) -> None:
    """Appends one row. agent_id/provider/model name which definition and which vendor the call ran
    on — the egress record PLAN.md 7.4 asks for; arguments are only ever stored hashed."""
    path = await ensure_dynamic_store(scan_dir)
    async with aiosqlite.connect(path) as db:
        await db.execute(
            "INSERT INTO dyn_agent_actions (ts_ms, chat_session_id, root_session_id, session_id, tool, "
            "tier, args_hash, mode, decision, reason, approver, agent_id, provider, model) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (int(time.time() * 1000), chat_session_id, root_session_id or chat_session_id, session_id, tool,
             decision.tier, args_hash(args), mode, decision.decision, decision.reason or None, approver,
             agent_id, provider, model))
        await db.commit()


async def spent(scan_dir: Path, chat_session_id: str | None) -> tuple[int, float]:
    """(device actions allowed so far, minutes since the first one) for this chat's budget — or,
    with chat_session_id None, for the whole scan (what the Dynamic tab's card reports).

    An orchestrator and its sub-agents share one budget (PLAN.md 7.3): a child's rows carry the
    parent's id in root_session_id, so passing the parent's id counts the whole family."""
    path = await migrated_db_path(scan_dir)
    if path is None:
        return 0, 0.0
    sql = ("SELECT COUNT(*), MIN(ts_ms) FROM dyn_agent_actions "
           "WHERE decision = 'allow' AND tier != 'read'")
    args: list[Any] = []
    if chat_session_id is not None:
        sql += " AND COALESCE(root_session_id, chat_session_id) = ?"
        args.append(chat_session_id)
    async with aiosqlite.connect(path) as db:
        async with db.execute(sql, args) as cur:
            count, first = await cur.fetchone()
    if not count:
        return 0, 0.0
    return int(count), max(0.0, (time.time() * 1000 - float(first)) / 60_000)


async def actions(scan_dir: Path, chat_session_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    path = await migrated_db_path(scan_dir)
    if path is None:
        return []
    sql = ("SELECT id, ts_ms, chat_session_id, root_session_id, session_id, tool, tier, args_hash, mode, "
           "decision, reason, approver, agent_id, provider, model FROM dyn_agent_actions")
    args: list[Any] = []
    if chat_session_id:   # a parent's view includes what its sub-agents did (same shared budget)
        sql += " WHERE COALESCE(root_session_id, chat_session_id) = ?"
        args.append(chat_session_id)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(limit, 500)))
    async with aiosqlite.connect(path) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, args) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def agents_seen(scan_dir: Path) -> list[dict[str, Any]]:
    """One row per (agent, provider, model) that acted on this scan, for the report's agent appendix
    (PLAN.md 7.4): how many actions it was allowed, asked for or denied, and when. Which vendor saw
    this app's data is the point — arguments stay hashed, nothing of the conversation is here."""
    path = await migrated_db_path(scan_dir)
    if path is None:
        return []
    async with aiosqlite.connect(path) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT COALESCE(agent_id,'') AS agent_id, COALESCE(provider,'') AS provider, "
            "COALESCE(model,'') AS model, COUNT(*) AS actions, "
            "SUM(decision='allow') AS allowed, SUM(decision='ask') AS asked, SUM(decision='deny') AS denied, "
            "SUM(decision='allow' AND tier!='read') AS device_actions, "
            "MIN(ts_ms) AS first_ts, MAX(ts_ms) AS last_ts, "
            "GROUP_CONCAT(DISTINCT chat_session_id) AS sessions "
            "FROM dyn_agent_actions GROUP BY agent_id, provider, model ORDER BY actions DESC") as cur:
            rows = [dict(r) for r in await cur.fetchall()]
    for r in rows:
        r["sessions"] = sorted(set((r.pop("sessions") or "").split(","))) if r.get("sessions") else []
    return rows


def effective_session_mode(row: dict[str, Any] | tuple[Any, ...]) -> str:
    """Derive a session's active agent mode, dropping Bypass to Plan unless the session is live on a lab device."""
    if isinstance(row, dict):
        raw, state, dev_id, dev_lbl = row.get("agent_mode"), row.get("state"), row.get("device_id"), row.get("device_label")
    else:
        raw, state, dev_id, dev_lbl = row[1], row[2], row[3], row[4]
    mode = normalize_mode(raw)
    if mode == "bypass" and not (state in _BYPASS_LIVE and is_lab_device(dev_id, dev_lbl)):
        return "plan"
    return mode


async def session_mode(scan_dir: Path) -> tuple[str, str | None]:
    """The agent mode in force for this scan: the newest session's, else the default. Returns
    (mode, session_id) so the audit row can name the session the mode came from.

    Bypass is re-checked on every read, not only when it is set: it drops back to Plan as soon as
    the session is no longer live on the device (stopped, finished, device lost) or the device is
    not a lab one (PLAN.md 7.1). A budget that ran out is handled in decide(), which refuses the
    action with the reason rather than silently changing the mode.
    """
    path = await migrated_db_path(scan_dir)
    if path is None:
        return DEFAULT_MODE, None
    async with aiosqlite.connect(path) as db:
        async with db.execute("SELECT session_id, agent_mode, state, device_id, device_label "
                              "FROM dyn_sessions ORDER BY created_at DESC LIMIT 1") as cur:
            row = await cur.fetchone()
    if row is None:
        return DEFAULT_MODE, None
    return effective_session_mode(row), row[0]


async def set_mode(scan_dir: Path, session_id: str, mode: str, *, acknowledged: bool = False) -> bool:
    """Writes the session's mode. Bypass needs the analyst's explicit acknowledgement (the danger
    dialog in the UI) and a live lab device; both are checked here so the API is as strict as the
    UI, and session_mode() re-checks the device on every read."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {list(MODES)}")
    path = await migrated_db_path(scan_dir)
    if path is None:
        return False
    async with aiosqlite.connect(path) as db:
        if mode == "bypass":
            async with db.execute("SELECT state, device_id, device_label FROM dyn_sessions "
                                  "WHERE session_id = ?", (session_id,)) as cur:
                row = await cur.fetchone()
            if row is None:
                return False
            if not acknowledged:
                raise ValueError("bypass needs the analyst's explicit acknowledgement")
            if not is_lab_device(row[1], row[2]):
                raise ValueError("bypass is only available on a lab device or emulator; set "
                                 "DYNAMIC_AGENT_BYPASS_PHYSICAL=1 to allow it on this device")
            if row[0] not in _BYPASS_LIVE:
                raise ValueError(f"bypass needs a live session; this one is {row[0]}")
        cur = await db.execute("UPDATE dyn_sessions SET agent_mode = ? WHERE session_id = ?", (mode, session_id))
        await db.commit()
        return cur.rowcount > 0
