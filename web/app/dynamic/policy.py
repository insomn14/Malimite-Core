"""Server-side gate for the AI Assistant's dynamic tools (PLAN.md 7.1).

Every dynamic tool call the assistant makes passes through decide(). The UI only renders what
this returns: the mode a session runs in cannot be loosened from the chat, by a role prompt, or
by the tool's own arguments. Decisions are appended to dyn_agent_actions whether the tool ran or
not, so a denial is as auditable as an action.

Modes are Plan < Ask < Accept. Bypass is deliberately absent: PLAN.md 14 #6 holds it back until
the security review, and there is no value of agent_mode that reaches the bypass column.
"""
import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import aiosqlite

from ..config import settings
from .store import ensure_dynamic_store, migrated_db_path

MODES = ("plan", "ask", "accept")
DEFAULT_MODE = "ask"
_ORDER = {m: i for i, m in enumerate(MODES)}

ALLOW, ASK, DENY = "allow", "ask", "deny"

# Risk tier per tool (PLAN.md 7.1). read runs in every mode; observe writes nothing a device can
# feel (a probe draft is text until a human approves it); modify_device touches the phone.
TIERS: dict[str, str] = {
    "dynamic_list_sessions": "read",
    "dynamic_get_events": "read",
    "dynamic_get_verdicts": "read",
    "dynamic_plan_session": "read",
    "dynamic_propose_probe": "observe",
    "dynamic_start_session": "modify_device",
    "dynamic_stop_session": "modify_device",
}

# What each mode grants per tier. Anything not ALLOW here still needs a human: ASK pauses the loop
# for an explicit Approve (the existing confirm-tool round trip), DENY never runs.
_TABLE: dict[str, dict[str, str]] = {
    "plan":   {"read": ALLOW, "observe": DENY, "modify_device": DENY},
    "ask":    {"read": ALLOW, "observe": ASK, "modify_device": ASK},
    "accept": {"read": ALLOW, "observe": ALLOW, "modify_device": ASK},
}

_PLAN_REASON = ("plan_mode: this session's agent mode is Plan, so the assistant may only read and "
                "propose. Describe the step you want and let the analyst raise the mode or run it.")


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
    cap_actions = min(settings.dynamic_agent_max_actions, max_actions or settings.dynamic_agent_max_actions)
    cap_minutes = min(settings.dynamic_agent_max_minutes, max_minutes or settings.dynamic_agent_max_minutes)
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


async def session_mode(scan_dir: Path) -> tuple[str, str | None]:
    """The agent mode in force for this scan: the newest session's, else the default. Returns
    (mode, session_id) so the audit row can name the session the mode came from."""
    path = await migrated_db_path(scan_dir)
    if path is None:
        return DEFAULT_MODE, None
    async with aiosqlite.connect(path) as db:
        async with db.execute("SELECT session_id, agent_mode FROM dyn_sessions "
                              "ORDER BY created_at DESC LIMIT 1") as cur:
            row = await cur.fetchone()
    if row is None:
        return DEFAULT_MODE, None
    return normalize_mode(row[1]), row[0]


async def set_mode(scan_dir: Path, session_id: str, mode: str) -> bool:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {list(MODES)}")
    path = await migrated_db_path(scan_dir)
    if path is None:
        return False
    async with aiosqlite.connect(path) as db:
        cur = await db.execute("UPDATE dyn_sessions SET agent_mode = ? WHERE session_id = ?", (mode, session_id))
        await db.commit()
        return cur.rowcount > 0
