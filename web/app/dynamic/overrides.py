"""Reviewer verdict overrides and the per-rule verdict history (docs/dynamic-analysis/VERDICT_OVERRIDES.md).

An override is a row in dyn_verdict_overrides, append-only: setting and clearing both add one. It changes what the
scan shows as the rule's verdict (DynVerdict on its rows, dynamic_summary.json, the report and SARIF). It never
changes triage, and never the session's own verdict in dyn_verdicts: that stays next to it as `session_verdict`.
"""
import json
import time
from pathlib import Path
from typing import Any

import aiosqlite

from .. import scanner
from ..config import settings
from ..db import _ensure_triage_columns
from . import dyn_findings
from .sessions import Conflict, NotFound
from .store import dynamic_db_path, ensure_dynamic_store


def _scan(scan_id: str):
    detail = scanner.get_scan_detail(scan_id)
    if detail is None:
        raise NotFound("scan not found")
    return detail, settings.scan_dir / scan_id


async def _query(scan_dir: Path, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    """Rows from dynamic.sqlite, or [] for a scan that never used dynamic analysis. An older store is migrated
    first, so the overrides table exists."""
    if not dynamic_db_path(scan_dir).exists():
        return []
    await ensure_dynamic_store(scan_dir)
    async with aiosqlite.connect(dynamic_db_path(scan_dir)) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, args) as cur:
            return [dict(r) for r in await cur.fetchall()]


def _ov(row: dict[str, Any]) -> dict[str, Any]:
    return {"verdict": row["verdict"], "reason": row["reason"], "actor": row["actor"], "at": row["created_at"]}


async def current(scan_dir: Path) -> dict[str, dict[str, Any]]:
    """{rule_id: {verdict, reason, actor, at}} for every rule whose last override row is not a clear."""
    rows = await _query(scan_dir, "SELECT * FROM dyn_verdict_overrides o WHERE o.id = "
                                  "(SELECT MAX(id) FROM dyn_verdict_overrides WHERE rule_id = o.rule_id)")
    return {r["rule_id"]: _ov(r) for r in rows if r["verdict"] is not None}


async def session_verdicts(scan_dir: Path) -> dict[str, str]:
    """The latest finalized verdict per rule. Finalize rewrites a session's rows, so the highest id is the session
    finalized last: the one whose verdict apply_verdicts left on the findings."""
    rows = await _query(scan_dir, "SELECT rule_id, verdict FROM dyn_verdicts v WHERE v.id = "
                                  "(SELECT MAX(id) FROM dyn_verdicts WHERE rule_id = v.rule_id)")
    return {r["rule_id"]: r["verdict"] for r in rows}


async def stamp_rows(db_path: str, rule_id: str, override: dict[str, Any] | None) -> int:
    """Put the override (or, with None, the session's verdict back) on the rule's static rows and its DYN- row.

    Each row remembers its own session verdict in DynEvidenceRef.override.session_verdict. A ref without `override`
    was just written by a session (or never overridden), so its DynVerdict is the session's. That is what lets
    finalize call this after apply_verdicts and get the new session's verdict as session_verdict."""
    n = 0
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        async with db.execute("SELECT id, DynVerdict, DynEvidenceRef FROM Vulnerabilities WHERE RuleId IN (?, ?)",
                              (rule_id, "DYN-" + rule_id)) as cur:
            rows = await cur.fetchall()
        for row_id, verdict, ref_json in rows:
            ref = json.loads(ref_json) if ref_json else {}
            prior = ref.pop("override", None)
            session_verdict = prior["session_verdict"] if prior else verdict
            if override:
                ref["override"] = dict(override, session_verdict=session_verdict)
            await db.execute("UPDATE Vulnerabilities SET DynVerdict=?, DynEvidenceRef=? WHERE id=?",
                             (override["verdict"] if override else session_verdict,
                              json.dumps(ref) if ref else None, row_id))
            n += 1
        await db.commit()
    return n


def stamp_summary(scan_dir: Path, overrides: dict[str, dict[str, Any]]) -> None:
    """dynamic_summary.json: each verdict entry's `verdict` becomes the effective one, next to `session_verdict` and
    `override` (or null). A rule only a reviewer decided is listed with session_verdict null. Without a summary
    and without overrides there is nothing to write."""
    path = scan_dir / "dynamic_summary.json"
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
    elif overrides:
        data = {"schema_version": 1, "verdicts": [], "disclaimer": dyn_findings.DISCLAIMER}
    else:
        return
    out = []
    for v in data.get("verdicts") or []:
        sv = v["session_verdict"] if "session_verdict" in v else v["verdict"]
        ov = overrides.get(v["rule_id"])
        if sv is None and ov is None:
            continue  # was listed only for an override that is now cleared
        out.append(dict(v, verdict=ov["verdict"] if ov else sv, session_verdict=sv, override=ov))
    seen = {v["rule_id"] for v in out}
    out += [{"rule_id": rule, "verdict": ov["verdict"], "session_verdict": None, "confidence": "", "probe_id": None,
             "evidence_events": [], "reason": "", "occurrences": None, "override": ov}
            for rule, ov in sorted(overrides.items()) if rule not in seen]
    data["verdicts"] = out
    dyn_findings.save_summary(scan_dir, data)


async def reapply(scan_dir: Path, db_path: str) -> None:
    """After finalize: the session wrote its verdicts onto the rows and a fresh summary; the overrides win again."""
    overrides = await current(scan_dir)
    for rule_id, ov in overrides.items():
        await stamp_rows(db_path, rule_id, ov)
    stamp_summary(scan_dir, overrides)


async def set_override(scan_id: str, rule_id: str, verdict: str | None, reason: str, actor: str) -> dict[str, Any]:
    detail, scan_dir = _scan(scan_id)
    if not detail.db_path:
        raise Conflict("The scan database is not available.")
    await ensure_dynamic_store(scan_dir)
    by_session = await session_verdicts(scan_dir)
    if rule_id not in by_session:
        async with aiosqlite.connect(detail.db_path) as db:
            async with db.execute("SELECT 1 FROM Vulnerabilities WHERE RuleId IN (?, ?) LIMIT 1",
                                  (rule_id, "DYN-" + rule_id)) as cur:
                if await cur.fetchone() is None:
                    raise NotFound("This scan has no finding and no session verdict for that rule.")
    overrides = await current(scan_dir)
    if verdict is None and rule_id not in overrides:
        raise Conflict("This rule has no override to clear.")
    now = int(time.time())
    async with aiosqlite.connect(dynamic_db_path(scan_dir)) as db:
        await db.execute("INSERT INTO dyn_verdict_overrides (rule_id, verdict, reason, actor, created_at) "
                         "VALUES (?, ?, ?, ?, ?)", (rule_id, verdict, reason, actor, now))
        await db.commit()
    ov = {"verdict": verdict, "reason": reason, "actor": actor, "at": now}
    if verdict is None:
        overrides.pop(rule_id)
    else:
        overrides[rule_id] = ov
    await stamp_rows(detail.db_path, rule_id, overrides.get(rule_id))
    stamp_summary(scan_dir, overrides)
    report_ok = await scanner.regenerate_report(scan_id)
    return {"override": dict(ov, rule_id=rule_id), "effective": verdict or by_session.get(rule_id),
            "report_regenerated": report_ok}


async def list_current(scan_id: str) -> list[dict[str, Any]]:
    _, scan_dir = _scan(scan_id)
    return [dict(ov, rule_id=rule) for rule, ov in sorted((await current(scan_dir)).items())]


def _occurrences(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    occ = json.loads(raw)
    occ.pop("by_vuln", None)
    return occ


async def history(scan_id: str, rule_id: str | None = None) -> dict[str, Any]:
    """One rule's sessions and overrides, newest first; without rule_id, one summary line per rule."""
    _, scan_dir = _scan(scan_id)
    where, args = (" WHERE rule_id = ?", (rule_id,)) if rule_id else ("", ())
    ovs = await _query(scan_dir, "SELECT * FROM dyn_verdict_overrides" + where + " ORDER BY id", args)
    sess = await _query(
        scan_dir, "SELECT v.id, v.rule_id, v.session_id, v.verdict, v.confidence, v.reason, v.evidence_refs_json, "
                  "v.occurrences_json, s.finished_at, s.created_at, s.device_label, s.mode FROM dyn_verdicts v "
                  "JOIN dyn_sessions s ON s.session_id = v.session_id" + where.replace("rule_id", "v.rule_id")
                  + " ORDER BY v.id", args)
    last_ov = {r["rule_id"]: r for r in ovs}  # ordered by id: the last row per rule wins
    last_sess = {r["rule_id"]: r for r in sess}

    def effective(rule: str) -> str | None:
        o = last_ov.get(rule)
        if o and o["verdict"] is not None:
            return o["verdict"]
        return last_sess[rule]["verdict"] if rule in last_sess else None

    def override(rule: str) -> dict[str, Any] | None:
        o = last_ov.get(rule)
        return _ov(o) if o and o["verdict"] is not None else None

    if not rule_id:
        rules = sorted(set(last_ov) | set(last_sess))
        return {"rules": [{"rule_id": r, "effective": effective(r), "override": override(r),
                           "sessions": len({s["session_id"] for s in sess if s["rule_id"] == r}),
                           "last_session_verdict": last_sess[r]["verdict"] if r in last_sess else None}
                          for r in rules]}
    entries = [(o["created_at"], 1, o["id"], dict(kind="override", **_ov(o))) for o in ovs]
    entries += [(s["finished_at"] or s["created_at"] or 0, 0, s["id"],
                 {"kind": "session", "at": s["finished_at"] or s["created_at"], "session_id": s["session_id"],
                  "device_label": s["device_label"], "mode": s["mode"], "verdict": s["verdict"],
                  "confidence": s["confidence"], "reason": s["reason"],
                  "evidence_count": len(json.loads(s["evidence_refs_json"] or "[]")),
                  "occurrences": _occurrences(s["occurrences_json"])}) for s in sess]
    entries.sort(key=lambda e: e[:3], reverse=True)
    return {"rule_id": rule_id, "effective": effective(rule_id), "override": override(rule_id),
            "entries": [e[3] for e in entries]}
