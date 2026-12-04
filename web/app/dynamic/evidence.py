"""Mark a captured flow as evidence for a rule (D2 Traffic inspector).

A reviewer picks one HTTP flow and attaches it, with an optional note, to a rule that has a finding in this scan.
It is stored in dynamic.sqlite (dyn_flow_evidence, schema v7). Marking NEVER changes a verdict: it only records
why a flow matters, shown on the finding's Dynamic verification panel, in the rule history and in
dynamic_summary.json. Unmarking removes the mark. The per-scan lock (overrides.scan_lock) is held for every write,
because a mark rewrites the summary, which finalize and verdict overrides also rewrite.

Reads never migrate, exactly like overrides._query: a store older than v7 has no table, which reads as no evidence.
"""
import json
import time
from pathlib import Path
from typing import Any

import aiosqlite

from .. import scanner
from ..config import settings
from . import dyn_findings
from .overrides import _query, scan_lock
from .sessions import Conflict, NotFound
from .store import dynamic_db_path, ensure_dynamic_store

MAX_PER_RULE = 200


def _scan(scan_id: str):
    detail = scanner.get_scan_detail(scan_id)
    if detail is None:
        raise NotFound("scan not found")
    return detail, settings.scan_dir / scan_id


def _row(r: dict[str, Any]) -> dict[str, Any]:
    """One evidence mark joined with its flow's summary (left join: a mark survives even if the flow row is gone)."""
    return {"rule_id": r["rule_id"], "flow_id": r["flow_id"], "session_id": r["session_id"],
            "note": r["note"] or "", "actor": r["actor"], "at": r["created_at"],
            "flow": None if r.get("method") is None and r.get("host") is None else {
                "method": r.get("method"), "scheme": r.get("scheme"), "host": r.get("host"),
                "path": r.get("path"), "status": r.get("status"), "cleartext": bool(r.get("cleartext"))}}


_JOIN = ("SELECT e.*, f.method, f.scheme, f.host, f.path, f.status, f.cleartext "
         "FROM dyn_flow_evidence e LEFT JOIN dyn_flows f ON f.flow_id = e.flow_id")


async def for_rule(scan_dir: Path, rule_id: str) -> list[dict[str, Any]]:
    rows = await _query(scan_dir, _JOIN + " WHERE e.rule_id = ? ORDER BY e.id", (rule_id,))
    return [_row(r) for r in rows]


async def all_by_rule(scan_dir: Path) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for r in await _query(scan_dir, _JOIN + " ORDER BY e.id"):
        out.setdefault(r["rule_id"], []).append(_row(r))
    return out


async def stamp_summary(scan_dir: Path) -> None:
    """Write the current evidence (keyed by rule) into dynamic_summary.json, next to the verdicts. Finalize and
    verdict overrides rewrite the whole summary, so they call this after they write it; marking calls it too, so the
    JSON is current immediately. Nothing to do when there is no summary yet and no evidence."""
    path = scan_dir / "dynamic_summary.json"
    by_rule = await all_by_rule(scan_dir)
    if not path.is_file():
        return  # finalize writes the summary; evidence is folded in once one exists
    data = json.loads(path.read_text(encoding="utf-8"))
    if not by_rule and "evidence" not in data:
        return
    data["evidence"] = by_rule
    dyn_findings.save_summary(scan_dir, data)


async def _rule_has_finding(db_path: str, rule_id: str) -> bool:
    async with aiosqlite.connect(db_path) as db:
        async with db.execute("SELECT 1 FROM Vulnerabilities WHERE RuleId IN (?, ?) LIMIT 1",
                              (rule_id, "DYN-" + rule_id)) as cur:
            return await cur.fetchone() is not None


async def _flow_exists(scan_dir: Path, session_id: str, flow_id: str) -> bool:
    rows = await _query(scan_dir, "SELECT 1 FROM dyn_flows WHERE session_id = ? AND flow_id = ? LIMIT 1",
                        (session_id, flow_id))
    return bool(rows)


async def mark(scan_id: str, rule_id: str, flow_id: str, session_id: str, note: str, actor: str) -> dict[str, Any]:
    detail, scan_dir = _scan(scan_id)
    if not detail.db_path:
        raise Conflict("The scan database is not available.")
    async with scan_lock(scan_id):
        await ensure_dynamic_store(scan_dir)
        if not await _flow_exists(scan_dir, session_id, flow_id):
            raise NotFound("No such flow in that session.")
        if not await _rule_has_finding(detail.db_path, rule_id):
            raise NotFound("This scan has no finding for that rule, so a flow cannot be attached to it.")
        existing = await for_rule(scan_dir, rule_id)
        if not any(e["flow_id"] == flow_id for e in existing) and len(existing) >= MAX_PER_RULE:
            raise Conflict(f"A rule can hold at most {MAX_PER_RULE} evidence flows.")
        now = int(time.time())
        async with aiosqlite.connect(dynamic_db_path(scan_dir)) as db:
            # INSERT OR REPLACE on the (rule_id, flow_id) unique key: re-marking updates the note and actor.
            await db.execute(
                "INSERT INTO dyn_flow_evidence (rule_id, flow_id, session_id, note, actor, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (rule_id, flow_id) DO UPDATE SET "
                "note = excluded.note, actor = excluded.actor, session_id = excluded.session_id",
                (rule_id, flow_id, session_id, note, actor, now))
            await db.commit()
        await stamp_summary(scan_dir)
    return {"rule_id": rule_id, "flow_id": flow_id, "evidence": await for_rule(scan_dir, rule_id)}


async def unmark(scan_id: str, rule_id: str, flow_id: str) -> dict[str, Any]:
    detail, scan_dir = _scan(scan_id)
    async with scan_lock(scan_id):
        removed = 0
        if dynamic_db_path(scan_dir).exists():  # connecting would create an empty store
            async with aiosqlite.connect(dynamic_db_path(scan_dir)) as db:
                try:
                    cur = await db.execute("DELETE FROM dyn_flow_evidence WHERE rule_id = ? AND flow_id = ?",
                                           (rule_id, flow_id))
                except aiosqlite.OperationalError as exc:
                    if "no such table" not in str(exc):  # a store before v7 has no marks to remove
                        raise
                else:
                    await db.commit()
                    removed = cur.rowcount
        if not removed:
            raise NotFound("That flow was not marked as evidence for this rule.")
        await stamp_summary(scan_dir)
    return {"rule_id": rule_id, "flow_id": flow_id, "evidence": await for_rule(scan_dir, rule_id)}


async def list_evidence(scan_id: str, rule_id: str | None = None) -> dict[str, Any]:
    _, scan_dir = _scan(scan_id)
    if rule_id:
        return {"rule_id": rule_id, "evidence": await for_rule(scan_dir, rule_id)}
    return {"by_rule": await all_by_rule(scan_dir)}
