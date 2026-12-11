"""Reviewer verdict overrides and the per-rule verdict history (docs/dynamic-analysis/VERDICT_OVERRIDES.md).

An override is a row in dyn_verdict_overrides, append-only: setting and clearing both add one. It changes what the
scan shows as the rule's verdict (DynVerdict on its rows, dynamic_summary.json, the report and SARIF). It never
changes triage, and never the session's own verdict in dyn_verdicts: that stays next to it as `session_verdict`.
"""
import asyncio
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


_locks: dict[str, asyncio.Lock] = {}


def scan_lock(scan_id: str) -> asyncio.Lock:
    """Finalize and override both rewrite a scan's rows, its summary and its report. One at a time per scan, or a
    finalize can write an old ref back over a new override (or the reverse) and the two report writes can land in
    either order."""
    return _locks.setdefault(scan_id, asyncio.Lock())


def _scan(scan_id: str):
    detail = scanner.get_scan_detail(scan_id)
    if detail is None:
        raise NotFound("scan not found")
    return detail, settings.scan_dir / scan_id


async def _query(scan_dir: Path, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    """Rows from dynamic.sqlite, or [] for a scan that never used dynamic analysis. Reads never migrate (that takes
    the write lock while events stream in): a store from before v6 has no overrides table yet, which reads as none.
    Finalize and set_override migrate it."""
    if not dynamic_db_path(scan_dir).exists():
        return []
    async with aiosqlite.connect(dynamic_db_path(scan_dir)) as db:
        db.row_factory = aiosqlite.Row
        try:
            async with db.execute(sql, args) as cur:
                return [dict(r) for r in await cur.fetchall()]
        except aiosqlite.OperationalError as exc:
            if "no such table" in str(exc) or "no such column" in str(exc):
                return []
            raise


def _ov(row: dict[str, Any]) -> dict[str, Any]:
    return {"verdict": row["verdict"], "reason": row["reason"], "actor": row["actor"], "at": row["created_at"]}


async def current(scan_dir: Path) -> dict[str, dict[str, Any]]:
    """{rule_id: {verdict, reason, actor, at}} for every rule whose last override row is not a clear."""
    rows = await _query(scan_dir, "SELECT * FROM dyn_verdict_overrides o WHERE o.id = "
                                  "(SELECT MAX(id) FROM dyn_verdict_overrides WHERE rule_id = o.rule_id)")
    return {r["rule_id"]: _ov(r) for r in rows if r["verdict"] is not None}


def decides(verdict: str | None, state: str | None) -> bool:
    """Whether a session's verdict can stand for the rule (VERDICT_OVERRIDES.md, "Which session speaks for a rule").
    CONFIRMED and REFUTED are observations, kept from any finished session. NOT_REPRODUCED counts only from a session
    that ended normally (done): a session that ended in error stopped early, so its silence says nothing.
    INCONCLUSIVE never decides: it is a session saying it could not tell."""
    return verdict in ("CONFIRMED", "REFUTED") or (verdict == "NOT_REPRODUCED" and state == "done")


def pick(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """{rule_id: row} from dyn_verdicts rows (with the session's `state`) in id order: the last row that decides the
    rule, else the last row. A later session that could not tell never hides what an earlier one decided."""
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        prev = out.get(r["rule_id"])
        if prev is None or decides(r["verdict"], r.get("state")) or not decides(prev["verdict"], prev.get("state")):
            out[r["rule_id"]] = r
    return out


async def session_verdicts(scan_dir: Path) -> dict[str, dict[str, Any]]:
    """{rule_id: {verdict, session_id, confidence, reason, evidence_events, occurrences}}: the session verdict that
    speaks for each rule (see pick). Finalize rewrites a session's rows, so ids order sessions by finalize time."""
    rows = await _query(scan_dir, "SELECT v.rule_id, v.verdict, v.session_id, v.confidence, v.reason, "
                                  "v.evidence_refs_json, v.occurrences_json, s.state FROM dyn_verdicts v "
                                  "LEFT JOIN dyn_sessions s ON s.session_id = v.session_id ORDER BY v.id")
    return {rule: {"verdict": r["verdict"], "session_id": r["session_id"], "confidence": r["confidence"],
                   "reason": r["reason"], "evidence_events": json.loads(r["evidence_refs_json"] or "[]"),
                   "occurrences": _occurrences(r["occurrences_json"])}
            for rule, r in pick(rows).items()}


async def stamp_rows(db_path: str, rule_id: str, override: dict[str, Any] | None) -> int:
    """Put the override (or, with None, the session's verdict back) on the rule's static rows and its DYN- row.

    Each row remembers its own session verdict in DynEvidenceRef.override.session_verdict, and the session that
    gave it in override.session_id (the row's DynSessionId). A ref without `override` was just written by a session
    (or never overridden), so its DynVerdict is the session's. That is what lets finalize call this after
    apply_verdicts and get the new session's verdict as session_verdict.

    A static row's session is always the latest one that decided the rule (apply_verdicts rewrites them all). A DYN-
    row is written only by a session that CONFIRMED the rule, and a later session that did not confirm it leaves the
    row alone, so its session_verdict stays CONFIRMED with that older session_id while the history and the summary
    show the later verdict. Clearing the override gives the DYN- row back its own CONFIRMED."""
    n = 0
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        await db.execute("BEGIN IMMEDIATE")  # read and rewrite each ref in one transaction
        async with db.execute("SELECT id, DynVerdict, DynEvidenceRef FROM Vulnerabilities WHERE RuleId IN (?, ?)",
                              (rule_id, "DYN-" + rule_id)) as cur:
            rows = await cur.fetchall()
        for row_id, verdict, ref_json in rows:
            ref = json.loads(ref_json) if ref_json else {}
            prior = ref.pop("override", None)
            session_verdict = prior["session_verdict"] if prior else verdict
            if override:
                ref["override"] = dict(override, session_verdict=session_verdict, session_id=ref.get("session_id"))
            await db.execute("UPDATE Vulnerabilities SET DynVerdict=?, DynEvidenceRef=? WHERE id=?",
                             (override["verdict"] if override else session_verdict,
                              json.dumps(ref) if ref else None, row_id))
            n += 1
        await db.commit()
    return n


def stamp_summary(scan_dir: Path, overrides: dict[str, dict[str, Any]], by_session: dict[str, dict[str, str]]) -> None:
    """dynamic_summary.json: each verdict entry's `verdict` becomes the effective one, next to `session_verdict`,
    `session_id` and `override` (or null), and verdict_counts counts the effective verdicts. An entry speaks for the
    rule, like the history: session_verdict and session_id are the latest finalized session's for the rule
    (`by_session`), null only when no session ever decided it. That can be a later session than the one a DYN- row
    came from (see stamp_rows). The summary holds the last finalized session's rules, plus every overridden rule
    outside it. Without a summary and without overrides there is nothing to write."""
    path = scan_dir / "dynamic_summary.json"
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
    elif overrides:
        data = {"schema_version": 1, "verdicts": [], "disclaimer": dyn_findings.DISCLAIMER}
    else:
        return
    own = (data.get("session") or {}).get("session_id")
    out = []
    for v in data.get("verdicts") or []:
        latest = by_session.get(v["rule_id"])
        if latest:
            sv, sid = latest["verdict"], latest["session_id"]
            if sid != v.get("session_id", own):  # an earlier session speaks for the rule: its record, not this one's
                v = dict(v, probe_id=latest.get("probe_id"),  # every field from the deciding session, none mixed
                         **{k: latest[k] for k in ("confidence", "reason", "evidence_events", "occurrences")})
        else:  # not in dyn_verdicts: the entry's own record, or none for an override-only entry
            sv = v["session_verdict"] if "session_verdict" in v else v["verdict"]
            sid = v.get("session_id", own) if sv is not None else None
        ov = overrides.get(v["rule_id"])
        if sv is None and ov is None:
            continue  # was listed only for an override that is now cleared
        out.append(dict(v, verdict=ov["verdict"] if ov else sv, session_verdict=sv, session_id=sid, override=ov))
    seen = {v["rule_id"] for v in out}
    out += [{"rule_id": rule, "verdict": ov["verdict"], "session_verdict": (by_session.get(rule) or {}).get("verdict"),
             "session_id": (by_session.get(rule) or {}).get("session_id"), "confidence": "",
             "probe_id": None, "evidence_events": [], "reason": "", "occurrences": None, "override": ov}
            for rule, ov in sorted(overrides.items()) if rule not in seen]
    data["verdicts"] = out
    counts = {"CONFIRMED": 0, "REFUTED": 0, "NOT_REPRODUCED": 0, "INCONCLUSIVE": 0}
    for v in out:
        if v["verdict"] in counts:
            counts[v["verdict"]] += 1
    data["verdict_counts"] = counts  # the report's headline must agree with its table
    dyn_findings.save_summary(scan_dir, data)


async def reapply(scan_dir: Path, db_path: str) -> None:
    """After finalize: the session wrote its verdicts onto the rows and a fresh summary; the overrides win again."""
    overrides = await current(scan_dir)
    for rule_id, ov in overrides.items():
        await stamp_rows(db_path, rule_id, ov)
    stamp_summary(scan_dir, overrides, await session_verdicts(scan_dir))


async def set_override(scan_id: str, rule_id: str, verdict: str | None, reason: str, actor: str) -> dict[str, Any]:
    detail, scan_dir = _scan(scan_id)
    if not detail.db_path:
        raise Conflict("The scan database is not available.")
    async with scan_lock(scan_id):
        return await _set_locked(scan_id, detail, scan_dir, rule_id, verdict, reason, actor)


async def _set_locked(scan_id, detail, scan_dir, rule_id, verdict, reason, actor) -> dict[str, Any]:
    await ensure_dynamic_store(scan_dir)
    by_session = await session_verdicts(scan_dir)
    if rule_id not in by_session:
        async with aiosqlite.connect(detail.db_path) as db:
            async with db.execute("SELECT 1 FROM Vulnerabilities WHERE RuleId IN (?, ?) LIMIT 1",
                                  (rule_id, "DYN-" + rule_id)) as cur:
                if await cur.fetchone() is None:
                    raise NotFound("This scan has no finding and no session verdict for that rule.")
    if verdict is None and rule_id not in await current(scan_dir):
        raise Conflict("This rule has no override to clear.")
    now = int(time.time())
    async with aiosqlite.connect(dynamic_db_path(scan_dir)) as db:
        await db.execute("INSERT INTO dyn_verdict_overrides (rule_id, verdict, reason, actor, created_at) "
                         "VALUES (?, ?, ?, ?, ?)", (rule_id, verdict, reason, actor, now))
        await db.commit()
    ov = {"verdict": verdict, "reason": reason, "actor": actor, "at": now}
    overrides = await current(scan_dir)  # read after the insert: the table, not a snapshot, is the truth
    await stamp_rows(detail.db_path, rule_id, overrides.get(rule_id))
    stamp_summary(scan_dir, overrides, by_session)
    from . import evidence  # lazy: evidence imports scan_lock from here
    await evidence.stamp_summary(scan_dir)
    report_ok = await scanner.regenerate_report(scan_id)
    return {"override": dict(ov, rule_id=rule_id), "effective": verdict or (by_session.get(rule_id) or {}).get("verdict"),
            "report_regenerated": report_ok,
            "report_warning": scanner.report_warning(scan_id) if report_ok else None}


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
                  "v.occurrences_json, s.finished_at, s.created_at, s.device_label, s.mode, s.state FROM dyn_verdicts v "
                  "JOIN dyn_sessions s ON s.session_id = v.session_id" + where.replace("rule_id", "v.rule_id")
                  + " ORDER BY v.id", args)
    last_ov = {r["rule_id"]: r for r in ovs}  # ordered by id: the last row per rule wins
    last_sess = {r["rule_id"]: r for r in sess}  # what the last session said, shown next to the effective verdict
    speaks = pick(sess)

    def effective(rule: str) -> str | None:
        o = last_ov.get(rule)
        if o and o["verdict"] is not None:
            return o["verdict"]
        return speaks[rule]["verdict"] if rule in speaks else None

    def override(rule: str) -> dict[str, Any] | None:
        o = last_ov.get(rule)
        return _ov(o) if o and o["verdict"] is not None else None

    if not rule_id:
        rules = sorted(set(last_ov) | set(last_sess))
        return {"rules": [{"rule_id": r, "effective": effective(r), "override": override(r),
                           "sessions": len({s["session_id"] for s in sess if s["rule_id"] == r}),
                           "last_session_verdict": last_sess[r]["verdict"] if r in last_sess else None,
                           "session_id": speaks[r]["session_id"] if r in speaks else None}
                          for r in rules]}
    evs = await _query(scan_dir, "SELECT * FROM dyn_flow_evidence WHERE rule_id = ? ORDER BY id", (rule_id,))
    entries = [(o["created_at"], 1, o["id"], dict(kind="override", **_ov(o))) for o in ovs]
    entries += [(e["created_at"], 2, e["id"],
                 {"kind": "evidence", "at": e["created_at"], "flow_id": e["flow_id"], "session_id": e["session_id"],
                  "note": e["note"] or "", "actor": e["actor"]}) for e in evs]
    entries += [(s["finished_at"] or s["created_at"] or 0, 0, s["id"],
                 {"kind": "session", "at": s["finished_at"] or s["created_at"], "session_id": s["session_id"],
                  "device_label": s["device_label"], "mode": s["mode"], "state": s["state"], "verdict": s["verdict"],
                  "confidence": s["confidence"], "reason": s["reason"],
                  "evidence_count": len(json.loads(s["evidence_refs_json"] or "[]")),
                  "occurrences": _occurrences(s["occurrences_json"])}) for s in sess]
    # Sessions whose traffic showed a network rule (DYN-NET-*): not verdicts, so recorded apart at finalize.
    net = await _query(scan_dir, "SELECT n.id, n.session_id, n.flow_count, n.hosts_json, s.finished_at, s.created_at, "
                                 "s.device_label, s.mode FROM dyn_network_observations n JOIN dyn_sessions s "
                                 "ON s.session_id = n.session_id WHERE n.rule_id = ? ORDER BY n.id", (rule_id,))
    entries += [(n["finished_at"] or n["created_at"] or 0, 0, n["id"],
                 {"kind": "network", "at": n["finished_at"] or n["created_at"], "session_id": n["session_id"],
                  "device_label": n["device_label"], "mode": n["mode"], "flow_count": n["flow_count"],
                  "hosts": json.loads(n["hosts_json"] or "[]")}) for n in net]
    entries.sort(key=lambda e: e[:3], reverse=True)
    return {"rule_id": rule_id, "effective": effective(rule_id), "override": override(rule_id),
            "entries": [e[3] for e in entries]}
