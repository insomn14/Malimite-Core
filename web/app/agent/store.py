"""Sidecar chat DB (<scan_dir>/<id>/chat.sqlite): sessions, messages, decompile cache.

Kept apart from the scan DB so the assistant can never alter scan data and the
Java SqliteStore schema/WAL setup is untouched.
"""
import json
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import aiosqlite

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ChatSessions(
    id TEXT PRIMARY KEY, title TEXT, provider TEXT, model TEXT, created REAL, agent_id TEXT,
    parent_id TEXT);
CREATE TABLE IF NOT EXISTS AgentRuns(
    run_id TEXT PRIMARY KEY,
    parent_session_id TEXT NOT NULL, child_session_id TEXT NOT NULL,
    agent_id TEXT, agent_name TEXT, task TEXT,
    state TEXT NOT NULL, summary TEXT, reason TEXT,
    provider TEXT, model TEXT, role_hash TEXT, agent_json TEXT,
    created REAL, ended REAL);
CREATE INDEX IF NOT EXISTS ix_agent_runs_parent ON AgentRuns(parent_session_id);
CREATE TABLE IF NOT EXISTS AgentUsage(
    session_id TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0, tokens_out INTEGER NOT NULL DEFAULT 0,
    rounds INTEGER NOT NULL DEFAULT 0, fallback_used INTEGER NOT NULL DEFAULT 0,
    updated REAL,
    PRIMARY KEY(session_id, provider, model));
CREATE TABLE IF NOT EXISTS ChatMessages(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES ChatSessions(id) ON DELETE CASCADE,
    role TEXT NOT NULL, content_json TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS AgentDecompiles(
    tool TEXT NOT NULL, lib TEXT NOT NULL DEFAULT '', target TEXT NOT NULL,
    code TEXT NOT NULL, created REAL, PRIMARY KEY(tool, lib, target));
"""


def path_for(scan_dir: Path) -> str:
    return str(scan_dir / "chat.sqlite")


_FIELDS = ("id", "title", "provider", "model", "created", "agent_id", "parent_id")
_SELECT = ",".join(_FIELDS)


@asynccontextmanager
async def _conn(path: str):
    async with aiosqlite.connect(path) as db:
        await db.execute("PRAGMA foreign_keys=ON")
        await db.executescript(_SCHEMA)
        # Sessions created before D4b/D4c have no agent definition and no parent column.
        async with db.execute("PRAGMA table_info(ChatSessions)") as c:
            have = {row[1] for row in await c.fetchall()}
        for col in ("agent_id", "parent_id"):
            if col not in have:
                await db.execute(f"ALTER TABLE ChatSessions ADD COLUMN {col} TEXT")
        async with db.execute("PRAGMA table_info(AgentUsage)") as c:
            uhave = {row[1] for row in await c.fetchall()}
        if "fallback_used" not in uhave:
            await db.execute("ALTER TABLE AgentUsage ADD COLUMN fallback_used INTEGER NOT NULL DEFAULT 0")
        yield db


async def create_session(path: str, provider: str, model: str, agent_id: str = "",
                         parent_id: str = "", title: str = "") -> str:
    """`parent_id` set = a sub-agent's own transcript (PLAN.md 7.3): it belongs to the parent chat
    session that spawned it and is listed under it rather than as a chat of its own."""
    sid = uuid.uuid4().hex[:16]
    async with _conn(path) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute(f"INSERT INTO ChatSessions({_SELECT}) VALUES (?,?,?,?,?,?,?)",
                         (sid, title[:60], provider, model, time.time(), agent_id or "", parent_id or ""))
        await db.commit()
    return sid


async def get_session(path: str, sid: str) -> Optional[dict]:
    async with _conn(path) as db:
        async with db.execute(f"SELECT {_SELECT} FROM ChatSessions WHERE id=?", (sid,)) as c:
            r = await c.fetchone()
    return dict(zip(_FIELDS, r)) if r else None


async def list_sessions(path: str) -> list[dict]:
    async with _conn(path) as db:
        async with db.execute(
            f"SELECT {_SELECT} FROM ChatSessions ORDER BY created DESC LIMIT 50") as c:
            rows = await c.fetchall()
    return [dict(zip(_FIELDS, r)) for r in rows]


async def set_agent(path: str, sid: str, agent_id: str) -> None:
    async with _conn(path) as db:
        await db.execute("UPDATE ChatSessions SET agent_id=? WHERE id=?", (agent_id or "", sid))
        await db.commit()


async def set_title_if_empty(path: str, sid: str, text: str) -> None:
    async with _conn(path) as db:
        await db.execute("UPDATE ChatSessions SET title=? WHERE id=? AND title=''", (text[:60], sid))
        await db.commit()


async def set_title(path: str, sid: str, title: str) -> bool:
    async with _conn(path) as db:
        cur = await db.execute("UPDATE ChatSessions SET title=? WHERE id=?", (title.strip()[:60], sid))
        await db.commit()
        return cur.rowcount > 0


async def fork_session(path: str, sid: str) -> Optional[str]:
    """Copy a session's title/provider/model and full message history into a new, independent
    session the user can keep going from without touching the original."""
    async with _conn(path) as db:
        async with db.execute("SELECT title,provider,model,agent_id,parent_id FROM ChatSessions WHERE id=?",
                              (sid,)) as c:
            row = await c.fetchone()
        if not row:
            return None
        title, provider, model, agent_id, parent_id = row
        new_sid = uuid.uuid4().hex[:16]
        await db.execute(f"INSERT INTO ChatSessions({_SELECT}) VALUES (?,?,?,?,?,?,?)",
                         (new_sid, ("Fork: " + title)[:60] if title else "", provider, model, time.time(),
                          agent_id or "", parent_id or ""))
        async with db.execute(
            "SELECT role, content_json, created FROM ChatMessages WHERE session_id=? ORDER BY id", (sid,)) as c:
            rows = await c.fetchall()
        if rows:
            await db.executemany(
                "INSERT INTO ChatMessages(session_id,role,content_json,created) VALUES (?,?,?,?)",
                [(new_sid, role, content_json, created) for role, content_json, created in rows])
        await db.commit()
    return new_sid


async def set_llm(path: str, sid: str, provider: str, model: str) -> None:
    async with _conn(path) as db:
        await db.execute("UPDATE ChatSessions SET provider=?, model=? WHERE id=?", (provider, model, sid))
        await db.commit()


async def append(path: str, sid: str, role: str, content: list[dict]) -> None:
    async with _conn(path) as db:
        await db.execute("INSERT INTO ChatMessages(session_id,role,content_json,created) VALUES (?,?,?,?)",
                         (sid, role, json.dumps(content), time.time()))
        await db.commit()


async def history(path: str, sid: str) -> list[dict]:
    async with _conn(path) as db:
        async with db.execute(
            "SELECT role, content_json FROM ChatMessages WHERE session_id=? ORDER BY id", (sid,)) as c:
            rows = await c.fetchall()
    return [{"role": r, "content": json.loads(j)} for r, j in rows]


async def delete_session(path: str, sid: str) -> bool:
    async with _conn(path) as db:
        cur = await db.execute("DELETE FROM ChatSessions WHERE id=?", (sid,))
        await db.commit()
        return cur.rowcount > 0


async def cache_get(path: str, tool: str, lib: str, target: str) -> Optional[str]:
    async with _conn(path) as db:
        async with db.execute("SELECT code FROM AgentDecompiles WHERE tool=? AND lib=? AND target=?",
                              (tool, lib, target)) as c:
            r = await c.fetchone()
    return r[0] if r else None


async def cache_put(path: str, tool: str, lib: str, target: str, code: str) -> None:
    async with _conn(path) as db:
        await db.execute("INSERT OR REPLACE INTO AgentDecompiles VALUES (?,?,?,?,?)",
                         (tool, lib, target, code, time.time()))
        await db.commit()


# ── sub-agent runs (PLAN.md 7.3, D4c) ────────────────────────────────────────
# One row per spawn_agent: who ran, on which transcript, and how it ended. The row is the
# orchestrator's only view of a child — await_agents reads it, never the child's live task — so a
# child that finished while nobody was awaiting is still collectable afterwards.

# agent_json: the narrowed definition this run actually used, pinned at spawn time (PLAN.md 7.2's
# immutable snapshot) — editing or deleting the definition afterwards cannot change a run or widen
# what it may do when the analyst resumes a parked one.
RUN_FIELDS = ("run_id", "parent_session_id", "child_session_id", "agent_id", "agent_name", "task",
              "state", "summary", "reason", "provider", "model", "role_hash", "agent_json",
              "created", "ended")
_RUN_SELECT = ",".join(RUN_FIELDS)
RUN_STATES = ("running", "parked", "done", "error", "stopped")


async def create_run(path: str, *, parent_session_id: str, child_session_id: str, agent_id: str,
                     agent_name: str, task: str, provider: str, model: str, role_hash: str,
                     agent_json: str = "") -> str:
    run_id = uuid.uuid4().hex[:16]
    async with _conn(path) as db:
        await db.execute(f"INSERT INTO AgentRuns({_RUN_SELECT}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (run_id, parent_session_id, child_session_id, agent_id, agent_name, task,
                          "running", "", "", provider, model, role_hash, agent_json, time.time(), None))
        await db.commit()
    return run_id


async def finish_run(path: str, run_id: str, state: str, summary: str = "", reason: str = "") -> None:
    """A child's terminal (or parked) state, written by its own run's finally_ hook."""
    async with _conn(path) as db:
        await db.execute(
            "UPDATE AgentRuns SET state=?, summary=?, reason=?, ended=? WHERE run_id=?",
            (state, summary, reason, None if state == "parked" else time.time(), run_id))
        await db.commit()


async def get_run(path: str, run_id: str) -> Optional[dict]:
    async with _conn(path) as db:
        async with db.execute(f"SELECT {_RUN_SELECT} FROM AgentRuns WHERE run_id=?", (run_id,)) as c:
            r = await c.fetchone()
    return dict(zip(RUN_FIELDS, r)) if r else None


async def run_for_child(path: str, child_session_id: str) -> Optional[dict]:
    async with _conn(path) as db:
        async with db.execute(f"SELECT {_RUN_SELECT} FROM AgentRuns WHERE child_session_id=?",
                              (child_session_id,)) as c:
            r = await c.fetchone()
    return dict(zip(RUN_FIELDS, r)) if r else None


async def list_runs(path: str, parent_session_id: str = "", limit: int = 100) -> list[dict]:
    sql = f"SELECT {_RUN_SELECT} FROM AgentRuns"
    args: list = []
    if parent_session_id:
        sql += " WHERE parent_session_id=?"
        args.append(parent_session_id)
    sql += " ORDER BY created DESC LIMIT ?"
    args.append(max(1, min(limit, 500)))
    async with _conn(path) as db:
        async with db.execute(sql, args) as c:
            rows = await c.fetchall()
    return [dict(zip(RUN_FIELDS, r)) for r in rows]


async def count_runs(path: str, parent_session_id: str) -> tuple[int, int]:
    """(spawns so far, still running or parked) for this parent — the two caps spawn_agent enforces."""
    async with _conn(path) as db:
        async with db.execute(
            "SELECT COUNT(*), SUM(state IN ('running','parked')) FROM AgentRuns WHERE parent_session_id=?",
            (parent_session_id,)) as c:
            total, live = await c.fetchone()
    return int(total or 0), int(live or 0)


# ── token usage (PLAN.md 7.4, D4d) ───────────────────────────────────────────
# One row per (chat session, provider, model): a session can change provider, and a sub-agent runs
# on its own. Only what the provider itself reported is stored — nothing here is estimated, and a
# provider that reports nothing simply has no row.


async def add_usage(path: str, sid: str, provider: str, model: str, tokens_in: int, tokens_out: int) -> None:
    async with _conn(path) as db:
        await db.execute(
            "INSERT INTO AgentUsage(session_id,provider,model,tokens_in,tokens_out,rounds,updated) "
            "VALUES (?,?,?,?,?,1,?) ON CONFLICT(session_id,provider,model) DO UPDATE SET "
            "tokens_in=tokens_in+excluded.tokens_in, tokens_out=tokens_out+excluded.tokens_out, "
            "rounds=rounds+1, updated=excluded.updated",
            (sid, provider or "", model or "", int(tokens_in), int(tokens_out), time.time()))
        await db.commit()


async def mark_fallback(path: str, sid: str, provider: str, model: str) -> None:
    """Record that a round switched to this fallback provider/model, even when it reports no tokens."""
    async with _conn(path) as db:
        await db.execute(
            "INSERT INTO AgentUsage(session_id,provider,model,tokens_in,tokens_out,rounds,fallback_used,updated) "
            "VALUES (?,?,?,0,0,0,1,?) ON CONFLICT(session_id,provider,model) DO UPDATE SET "
            "fallback_used=fallback_used+1, updated=excluded.updated",
            (sid, provider or "", model or "", time.time()))
        await db.commit()


async def usage(path: str, sid: str) -> dict:
    """{tokens_in, tokens_out, rounds, fallback_used, by: [{provider, model, tokens_in, tokens_out, rounds}]}
    for one chat session. Empty counts mean the providers used never reported any."""
    async with _conn(path) as db:
        async with db.execute("SELECT provider,model,tokens_in,tokens_out,rounds,fallback_used FROM AgentUsage "
                              "WHERE session_id=? ORDER BY tokens_in DESC", (sid,)) as c:
            rows = await c.fetchall()
    by = [{"provider": p, "model": m, "tokens_in": i, "tokens_out": o, "rounds": r}
          for p, m, i, o, r, _ in rows]
    return {"tokens_in": sum(b["tokens_in"] for b in by), "tokens_out": sum(b["tokens_out"] for b in by),
            "rounds": sum(b["rounds"] for b in by), "fallback_used": sum(f for _, _, _, _, _, f in rows),
            "by": by}


async def usage_many(path: str, sids: list[str]) -> dict[str, dict]:
    return {sid: await usage(path, sid) for sid in sids}
