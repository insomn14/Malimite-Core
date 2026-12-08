"""Agent definitions (PLAN.md 7.2, phase D4b): who the assistant is for one chat session.

A definition names the role prompt, the tools it may call, its permission cap, its budget, and
which provider/model (plus fallbacks) its turns run on. It can only ever *narrow* what the server
already allows: the safety floor and the session's own agent mode are enforced in
dynamic/policy.py, and a role prompt has no power there (floor is server-side by design).

Stored in ~/.malimite/agents.json — same pattern as llm_config.py (0600, atomic write). The
built-in definitions live in BUILTIN below: they cannot be edited or deleted, only copied.
"""
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any, Optional

from ..config import settings

CAPS = ("plan", "ask", "accept")          # permission_cap; Bypass deliberately absent (PLAN.md 14 #6)
DATA_POLICIES = ("redacted_only", "local_only")
ROLE_PROMPT_MAX = 4096
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

BUILTIN: dict[str, dict[str, Any]] = {
    "orchestrator": {
        "id": "orchestrator",
        "name": "Orchestrator",
        "description": "The default assistant: every tool this server offers, device actions still "
                       "gated by the session's agent mode.",
        "role_prompt": "",
        "tools_allowlist": [],      # empty = every tool active_tools() offers
        "provider": "",             # empty = the scan's / Config default (resolve_llm's precedence)
        "model": "",
        "fallback": [],
        "permission_cap": "accept",
        "budget": {},
        "can_spawn": True,          # only a spawning definition may delegate (PLAN.md 7.3)
        "data_policy": "redacted_only",
    },
}

_BUDGET_KEYS = {"max_actions": int, "max_turns": int, "max_minutes": float, "max_output_tokens": int}


def _path() -> Path:
    return Path(settings.agents_config_path)


def _load_file() -> dict[str, dict]:
    p = _path()
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    agents = data.get("agents") if isinstance(data, dict) else None
    return agents if isinstance(agents, dict) else {}


def _save(agents: dict[str, dict]) -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(f".tmp-{time.monotonic_ns()}")
    tmp.write_text(json.dumps({"agents": agents}, indent=2), "utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    tmp.replace(p)


def listing() -> list[dict]:
    """Built-ins first, then the user's own, each with `builtin` set."""
    out = [{**d, "builtin": True} for d in BUILTIN.values()]
    out += [{**d, "builtin": False} for _, d in sorted(_load_file().items())]
    return out


def get(agent_id: str) -> Optional[dict]:
    aid = (agent_id or "").strip()
    if aid in BUILTIN:
        return {**BUILTIN[aid], "builtin": True}
    stored = _load_file().get(aid)
    return {**stored, "builtin": False} if stored else None


def default() -> dict:
    return get("orchestrator")


def resolve(agent_id: str) -> dict:
    """The definition for a chat turn: the named one, else the Orchestrator. A definition the user
    deleted while a session still names it falls back rather than failing the chat."""
    return get(agent_id) or default()


def role_hash(agent: dict) -> str:
    """Pinned in the audit log: the exact role prompt a run used, even if the definition is edited."""
    return hashlib.sha256((agent.get("role_prompt") or "").encode("utf-8")).hexdigest()[:16]


def narrow_for_child(parent: dict, child: dict) -> dict:
    """The definition a sub-agent actually runs under: `child` narrowed by `parent` (PLAN.md 7.5).

    A spawn can only ever hand over less than the orchestrator holds — a stricter permission cap, a
    subset of its tools, the smaller budget, the stricter data policy — and never the right to spawn
    again (depth 1). Applied here, server-side, so neither a role prompt nor a hand-edited
    agents.json can widen a child past its parent.
    """
    cap = child.get("permission_cap") or "ask"
    pcap = parent.get("permission_cap") or "accept"
    if CAPS.index(pcap) < CAPS.index(cap if cap in CAPS else "ask"):
        cap = pcap
    p_tools, c_tools = list(parent.get("tools_allowlist") or []), list(child.get("tools_allowlist") or [])
    if p_tools and c_tools:
        tools = [t for t in c_tools if t in set(p_tools)]
    else:
        tools = c_tools or p_tools
    budget = dict(child.get("budget") or {})
    for k, v in (parent.get("budget") or {}).items():
        budget[k] = min(budget[k], v) if k in budget else v
    local = "local_only" in (parent.get("data_policy"), child.get("data_policy"))
    return {**child, "permission_cap": cap, "tools_allowlist": tools, "budget": budget,
            "can_spawn": False, "data_policy": "local_only" if local else "redacted_only"}


def _clean_budget(raw: Any) -> dict:
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("budget must be an object")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if k not in _BUDGET_KEYS:
            raise ValueError(f"unknown budget key '{k}'")
        if v is None or v == "":
            continue
        try:
            num = _BUDGET_KEYS[k](v)
        except (TypeError, ValueError):
            raise ValueError(f"budget.{k} must be a number") from None
        if num <= 0:
            raise ValueError(f"budget.{k} must be positive")
        out[k] = num
    return out


def _clean_fallback(raw: Any) -> list[dict]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, list):
        raise ValueError("fallback must be a list of {provider, model}")
    out = []
    for item in raw[:4]:
        if not isinstance(item, dict) or not str(item.get("provider") or "").strip():
            raise ValueError("every fallback entry needs a provider")
        out.append({"provider": str(item["provider"]).strip().lower(),
                    "model": str(item.get("model") or "").strip()})
    return out


def validate(fields: dict, *, agent_id: str) -> dict:
    """Normalize one definition. Raises ValueError with a message meant for the user."""
    known = set(BUILTIN["orchestrator"]) | {"builtin"}
    unknown = sorted(set(fields) - known)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(unknown)}")
    name = str(fields.get("name") or "").strip()
    if not name:
        raise ValueError("name is required")
    role = str(fields.get("role_prompt") or "")
    if len(role) > ROLE_PROMPT_MAX:
        raise ValueError(f"role_prompt is longer than {ROLE_PROMPT_MAX} characters")
    cap = str(fields.get("permission_cap") or "ask").strip().lower()
    if cap not in CAPS:
        raise ValueError(f"permission_cap must be one of {', '.join(CAPS)}")
    policy = str(fields.get("data_policy") or "redacted_only").strip().lower()
    if policy not in DATA_POLICIES:
        raise ValueError(f"data_policy must be one of {', '.join(DATA_POLICIES)}")
    tools = fields.get("tools_allowlist") or []
    if not isinstance(tools, list) or any(not isinstance(t, str) for t in tools):
        raise ValueError("tools_allowlist must be a list of tool names")
    return {
        "id": agent_id,
        "name": name[:80],
        "description": str(fields.get("description") or "").strip()[:300],
        "role_prompt": role,
        "tools_allowlist": list(dict.fromkeys(t.strip() for t in tools if t.strip())),
        "provider": str(fields.get("provider") or "").strip().lower(),
        "model": str(fields.get("model") or "").strip(),
        "fallback": _clean_fallback(fields.get("fallback")),
        "permission_cap": cap,
        "budget": _clean_budget(fields.get("budget")),
        # A definition may ask to delegate, but depth stays 1: narrow_for_child() below clears this
        # for every sub-agent, so a child can never spawn whatever its own definition says.
        "can_spawn": bool(fields.get("can_spawn")),
        "data_policy": policy,
    }


def create(agent_id: str, fields: dict) -> dict:
    aid = (agent_id or "").strip().lower()
    if not _ID_RE.match(aid):
        raise ValueError("id must be 1-32 chars of a-z, 0-9, '-' or '_'")
    if aid in BUILTIN:
        raise ValueError(f"'{aid}' is a built-in definition; copy it under another id instead")
    agents = _load_file()
    if aid in agents:
        raise ValueError(f"an agent with id '{aid}' already exists")
    agents[aid] = {**validate(fields, agent_id=aid), "updated_at": _now()}
    _save(agents)
    return get(aid)


def update(agent_id: str, fields: dict) -> Optional[dict]:
    aid = (agent_id or "").strip().lower()
    if aid in BUILTIN:
        raise ValueError(f"'{aid}' is a built-in definition and cannot be edited; save a copy instead")
    agents = _load_file()
    if aid not in agents:
        return None
    merged = {**agents[aid], **fields}
    merged.pop("updated_at", None)
    agents[aid] = {**validate(merged, agent_id=aid), "updated_at": _now()}
    _save(agents)
    return get(aid)


def delete(agent_id: str) -> bool:
    aid = (agent_id or "").strip().lower()
    if aid in BUILTIN:
        raise ValueError(f"'{aid}' is a built-in definition and cannot be deleted")
    agents = _load_file()
    if aid not in agents:
        return False
    del agents[aid]
    _save(agents)
    return True


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
