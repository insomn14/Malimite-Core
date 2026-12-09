"""Per-scan HTML report options and dynamic summary enrichment (D3 / Appendix A).

Stores choices in `<scan_dir>/report_options.json` and folds optional sections (data egress,
agent action log, unreviewed probe drafts, opt-in chat transcript) into `dynamic_summary.json`
before `ReportRenderer` rebuilds `report.html`.
"""
import json
import time
from pathlib import Path
from typing import Any, Literal

import aiosqlite
from pydantic import BaseModel, ConfigDict

from ..agent import store as chat_store
from . import drafts, policy
from .dyn_findings import save_summary
from .store import migrated_db_path

DEFAULT_OPTIONS: dict[str, Any] = {
    "include_dynamic": True,
    "include_agent_appendix": True,
    "include_action_log": True,
    "include_unreviewed_drafts": False,
    "include_chat_transcript": False,
    "default_lang": "both",
}


class ReportOptionsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    include_dynamic: bool = True
    include_agent_appendix: bool = True
    include_action_log: bool = True
    include_unreviewed_drafts: bool = False
    include_chat_transcript: bool = False
    default_lang: Literal["both", "id", "en"] = "both"


def options_path(scan_dir: Path) -> Path:
    return scan_dir / "report_options.json"


def load_options(scan_dir: Path) -> dict[str, Any]:
    p = options_path(scan_dir)
    if not p.is_file():
        return dict(DEFAULT_OPTIONS)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return dict(DEFAULT_OPTIONS)
    if not isinstance(raw, dict):
        return dict(DEFAULT_OPTIONS)
    return ReportOptionsIn(**{k: raw[k] for k in DEFAULT_OPTIONS if k in raw}).model_dump()


def save_options(scan_dir: Path, raw: dict[str, Any]) -> dict[str, Any]:
    opts = ReportOptionsIn(**raw).model_dump()
    p = options_path(scan_dir)
    tmp = p.with_suffix(f".tmp-{time.monotonic_ns()}")
    tmp.write_text(json.dumps(opts, indent=2) + "\n", encoding="utf-8")
    tmp.replace(p)
    return opts


def build_egress(agents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group agent appendix rows by (provider, model) to show which external vendors received context."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for a in agents:
        prov = str(a.get("provider") or "").strip() or "—"
        model = str(a.get("model") or "").strip() or "—"
        key = (prov, model)
        entry = grouped.setdefault(key, {"provider": prov, "model": model, "agents": [], "local_only": False})
        name = str(a.get("name") or a.get("agent_id") or "AI Assistant")
        if name not in entry["agents"]:
            entry["agents"].append(name)
        if a.get("data_policy") == "local_only":
            entry["local_only"] = True
    return list(grouped.values())


async def _transcript_excerpts(scan_dir: Path, limit_sessions: int = 10, limit_msgs: int = 80) -> list[dict[str, Any]]:
    """Read-only excerpts of parent chat transcripts when explicitly requested by the reviewer."""
    chat_path = Path(chat_store.path_for(scan_dir))
    if not chat_path.is_file():
        return []
    out: list[dict[str, Any]] = []
    async with aiosqlite.connect(str(chat_path)) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id, title, agent_id, provider, model FROM ChatSessions "
            "WHERE COALESCE(parent_id, '') = '' ORDER BY created DESC LIMIT ?",
            (limit_sessions,),
        ) as cur:
            sessions = [dict(r) for r in await cur.fetchall()]
        for s in sessions:
            async with db.execute(
                "SELECT role, content_json, created FROM ChatMessages WHERE session_id = ? "
                "ORDER BY id ASC LIMIT ?",
                (s["id"], limit_msgs),
            ) as cur:
                msgs = []
                for row in await cur.fetchall():
                    try:
                        blocks = json.loads(row["content_json"] or "[]")
                    except ValueError:
                        blocks = []
                    texts = [str(b.get("text") or "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
                    tools = [str(b.get("name") or "") for b in blocks if isinstance(b, dict) and b.get("type") == "tool_use"]
                    text = "\n".join(t for t in texts if t).strip()
                    if not text and tools:
                        text = "[tools: " + ", ".join(tools) + "]"
                    if text:
                        msgs.append({"role": row["role"], "text": text[:1200], "ts": row["created"]})
                if msgs:
                    out.append({"session_id": s["id"], "title": s["title"] or s["id"],
                                "agent_id": s["agent_id"] or "orchestrator",
                                "provider": s["provider"] or "", "model": s["model"] or "",
                                "messages": msgs})
    return out


async def enrich_summary_data(scan_dir: Path, data: dict[str, Any]) -> dict[str, Any]:
    opts = load_options(scan_dir)
    out = dict(data)
    out["report_options"] = opts
    agents = out.get("agents") or []
    out["egress"] = build_egress(agents) if agents else []

    if opts["include_action_log"] and await migrated_db_path(scan_dir) is not None:
        acts = await policy.actions(scan_dir, limit=200)
        out["agent_actions"] = [
            {"ts_ms": a["ts_ms"], "agent_id": a.get("agent_id") or "", "tool": a["tool"],
             "tier": a["tier"], "mode": a["mode"], "decision": a["decision"],
             "approver": a.get("approver") or "", "args_hash": a["args_hash"],
             "reason": a.get("reason") or ""}
            for a in reversed(acts)
        ]
    else:
        out.pop("agent_actions", None)

    if opts["include_unreviewed_drafts"] and await migrated_db_path(scan_dir) is not None:
        pending = await drafts.listing(scan_dir, status="draft")
        out["unreviewed_drafts"] = [
            {"draft_id": d["draft_id"], "probe_id": d["probe_id"], "title": d["title"],
             "intrusiveness": d["intrusiveness"], "sha256": d["sha256"],
             "rationale": d.get("rationale") or ""}
            for d in pending
        ]
    else:
        out.pop("unreviewed_drafts", None)

    if opts["include_chat_transcript"]:
        out["chat_transcript"] = await _transcript_excerpts(scan_dir)
    else:
        out.pop("chat_transcript", None)
    return out


async def stamp_summary(scan_dir: Path) -> bool:
    """Apply report_options to an existing dynamic_summary.json; returns True if rewritten."""
    path = scan_dir / "dynamic_summary.json"
    if not path.is_file():
        return False
    data = json.loads(path.read_text(encoding="utf-8"))
    enriched = await enrich_summary_data(scan_dir, data)
    save_summary(scan_dir, enriched)
    return True
