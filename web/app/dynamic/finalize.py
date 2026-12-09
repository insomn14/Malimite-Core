"""Finalize a session: correlate, store verdicts, update findings, write dynamic_summary.json, re-render the report.

Safe to run again on the same session: verdict rows are replaced, findings are refreshed by (RuleId, AffectedName).
Only a finished session (done or error) can be finalized, because verdicts from a running session would be a guess.
"""
import asyncio
import json
import time
from typing import Any

import aiosqlite

from .. import scanner
from ..config import settings
from ..agent import agents as agent_defs, store as chat_store
from . import correlate, dyn_findings, evidence, flows, occurrences, overrides, policy, probes, report_opts, sessions
from .store import ensure_dynamic_store


async def _all_events(scan_dir, session_id: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    last = -1
    while True:
        page = await sessions.list_events(scan_dir, session_id, last, 500)
        out.extend(page)
        if len(page) < 500:
            return out
        last = page[-1]["seq"]


async def _agent_appendix(scan_dir) -> list[dict[str, Any]]:
    """The report's agent appendix (PLAN.md 7.4): every agent that acted on this scan, the vendor
    and model it ran on, what it was allowed to do, and the tokens those vendors reported. The names
    come from the definitions; the numbers come from the audit log and the chat store, so a deleted
    definition still shows its id."""
    rows = await policy.agents_seen(scan_dir)
    if not rows:
        return []
    chat_db = chat_store.path_for(scan_dir)
    out = []
    for r in rows:
        used = {"tokens_in": 0, "tokens_out": 0, "rounds": 0, "fallback_used": 0}
        for sid in r.pop("sessions", []):
            try:
                u = await chat_store.usage(chat_db, sid)
            except Exception:   # a chat database that is gone must not fail a finalize
                continue
            for k in used:
                used[k] += u.get(k, 0)
        definition = agent_defs.get(r["agent_id"]) if r["agent_id"] else None
        out.append({**r, "name": (definition or {}).get("name") or r["agent_id"] or "AI Assistant",
                    "role_hash": agent_defs.role_hash(definition) if definition else None,
                    "data_policy": (definition or {}).get("data_policy") or "redacted_only", **used})
    return out


def _probe_inputs(row_probes: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(probes the correlator can evaluate, verdicts for probes whose source changed since the session)."""
    catalog = probes.load_catalog()
    usable, stale = [], []
    for p in row_probes:
        defn = catalog.get(p["id"])
        if defn is None or defn.sha256 != p.get("sha256"):
            if defn is not None:
                for rule in defn.manifest.tests.rules:
                    stale.append({"rule_id": rule, "verdict": "INCONCLUSIVE", "confidence": "LOW", "probe_id": p["id"],
                                  "evidence": [], "reason": "The probe's source changed after this session ran, so "
                                                            "its rules were not re-evaluated against new logic."})
            continue
        m = defn.manifest
        usable.append({"id": m.id, "rules": list(m.tests.rules),
                       "verdict": [v.model_dump() for v in m.verdict]})
    return usable, stale


async def _attribute(db_path: str, verdicts: list[dict[str, Any]], usable: list[dict[str, Any]],
                     events: list[dict[str, Any]]) -> dict[str, dict[int, dict[str, Any]]]:
    """Per-occurrence evidence for each CONFIRMED rule that has static rows. Sets v["occurrences"] (the counts) and
    returns {rule_id: {vuln id: occurrence}}."""
    out: dict[str, dict[int, dict[str, Any]]] = {}
    async with aiosqlite.connect(db_path) as db:
        db.row_factory = aiosqlite.Row
        for v in verdicts:
            if v["verdict"] != "CONFIRMED":
                continue
            async with db.execute("SELECT id, AffectedType, AffectedName, EvidenceLocation FROM Vulnerabilities "
                                  "WHERE RuleId = ? ORDER BY id", (v["rule_id"],)) as cur:
                rows = [{"id": r["id"], "affected_type": r["AffectedType"], "affected_name": r["AffectedName"],
                         "evidence_location": r["EvidenceLocation"]} for r in await cur.fetchall()]
            if not rows:
                continue  # a DYN- finding of its own; there is no static location to attribute
            hits = correlate.confirming_events(v["rule_id"], usable, events)
            out[v["rule_id"]], v["occurrences"] = occurrences.attribute(rows, hits)
    return out


async def provisional(scan_id: str, session_id: str) -> list[dict[str, Any]]:
    """What finalize would decide from the events recorded so far, with the same correlation, stored nowhere. The live
    console shows it as PROVISIONAL; only finalize writes verdicts."""
    row = await sessions.get_session(scan_id, session_id)
    if row is None:
        raise sessions.NotFound("session not found")
    scan_dir = settings.scan_dir / scan_id
    events = await _all_events(scan_dir, session_id)
    end = row["finished_at"] or int(time.time())
    duration = max(0, end - (row["started_at"] or row["created_at"] or end))
    usable, _ = _probe_inputs(row["probes"])  # a probe whose source changed is left out: finalize says so
    key = (session_id, len(events), events[-1].get("seq") if events else None, row["state"])
    if key not in _provisional_cache:
        # CPU-bound on a large session: off the event loop, so runner sockets and other requests keep moving.
        verdicts = await asyncio.to_thread(correlate.evaluate, row, usable, events, float(duration))
        if len(_provisional_cache) >= 32:
            _provisional_cache.pop(next(iter(_provisional_cache)))
        _provisional_cache[key] = [{k: v[k] for k in ("rule_id", "verdict", "confidence", "reason", "evidence")}
                                   for v in verdicts]
    return _provisional_cache[key]


# ponytail: per process and small (32 entries); the console polls every 2.5 s and most polls see no new event.
_provisional_cache: dict[tuple, list[dict[str, Any]]] = {}


async def finalize(scan_id: str, session_id: str) -> dict[str, Any]:
    async with overrides.scan_lock(scan_id):
        return await _finalize_locked(scan_id, session_id)


async def _finalize_locked(scan_id: str, session_id: str) -> dict[str, Any]:
    scan_dir = settings.scan_dir / scan_id
    row = await sessions.get_session(scan_id, session_id)
    if row is None:
        raise sessions.NotFound("session not found")
    if row["state"] not in ("done", "error"):
        raise sessions.Conflict("Stop the session first. Verdicts are only computed for a finished session.")
    detail = scanner.get_scan_detail(scan_id)
    if not detail or not detail.db_path or not detail.bundle_executable:
        raise sessions.Conflict("The scan database is not available.")

    await ensure_dynamic_store(scan_dir)
    events = await _all_events(scan_dir, session_id)
    duration = max(0, (row["finished_at"] or int(time.time())) - (row["started_at"] or row["created_at"] or 0))
    usable, stale = _probe_inputs(row["probes"])
    verdicts = correlate.evaluate(row, usable, events, float(duration))
    have = {v["rule_id"] for v in verdicts}
    verdicts += [v for v in stale if v["rule_id"] not in have]
    counts = correlate.summarize(verdicts)
    by_vuln = await _attribute(detail.db_path, verdicts, usable, events)

    all_flows = await flows.list_flows(scan_dir, session_id, -1, flows.MAX_PAGE)
    candidates = flows.analyze(all_flows, await flows.pin_events(scan_dir, session_id))

    async with sessions._connect(scan_dir) as db:
        await db.execute("DELETE FROM dyn_verdicts WHERE session_id = ?", (session_id,))
        for v in verdicts:
            await db.execute(
                "INSERT INTO dyn_verdicts (session_id, vuln_id, rule_id, verdict, reason, evidence_refs_json, confidence, "
                "occurrences_json) VALUES (?, NULL, ?, ?, ?, ?, ?, ?)",
                (session_id, v["rule_id"], v["verdict"], v["reason"], json.dumps(v["evidence"]), v["confidence"],
                 json.dumps(dict(v["occurrences"], by_vuln=by_vuln[v["rule_id"]])) if "occurrences" in v else None))
        # Network findings are not verdicts; this record is what the DYN-NET rule history lists for the session.
        await db.execute("DELETE FROM dyn_network_observations WHERE session_id = ?", (session_id,))
        for rule_id, o in dyn_findings.network_observations(candidates).items():
            await db.execute("INSERT INTO dyn_network_observations (session_id, rule_id, flow_count, hosts_json) "
                             "VALUES (?, ?, ?, ?)", (session_id, rule_id, o["flow_count"], json.dumps(o["hosts"])))
        await db.commit()

    try:
        # The rows carry the verdict of the session that speaks for each rule (overrides.pick): a session that could
        # not tell (INCONCLUSIVE, or NOT_REPRODUCED after an error) leaves an earlier session's decision on them.
        speaks = await overrides.session_verdicts(scan_dir)
        mine = [v for v in verdicts if (speaks.get(v["rule_id"]) or {}).get("session_id") == session_id]
        updated = await dyn_findings.apply_verdicts(detail.db_path, session_id, mine, by_vuln)
        net = await dyn_findings.upsert_network_findings(detail.db_path, detail.bundle_executable, session_id,
                                                         candidates, all_flows)
        catalog = probes.load_catalog()
        titles = {pid: (d.manifest.title, d.manifest.category) for pid, d in catalog.items()}
        own = await dyn_findings.upsert_verdict_findings(detail.db_path, detail.bundle_executable, session_id,
                                                         row.get("package") or "", verdicts, titles)
        dyn_findings.write_summary(scan_dir, row, verdicts, candidates, counts,
                                   await _agent_appendix(scan_dir))
    finally:
        # apply_verdicts took the overrides off the rows; they must go back even if a later step failed.
        await overrides.reapply(scan_dir, detail.db_path)
        # write_summary wrote a fresh summary without the reviewer's evidence; fold it back in before the report.
        await evidence.stamp_summary(scan_dir)
        await report_opts.stamp_summary(scan_dir)
    report_ok = await scanner.regenerate_report(scan_id)
    return {"session_id": session_id, "verdict_counts": counts, "verdicts": verdicts,
            "findings_updated": updated, "network_findings": net, "verdict_findings": own, "network_candidates": len(candidates),
            "report_regenerated": report_ok,
            # A malimite-cli.jar older than this server writes a report without the newer sections, and says nothing.
            "report_warning": scanner.report_warning(scan_id) if report_ok else None}
