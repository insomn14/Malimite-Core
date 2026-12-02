"""Finalize a session: correlate, store verdicts, update findings, write dynamic_summary.json, re-render the report.

Safe to run again on the same session: verdict rows are replaced, findings are refreshed by (RuleId, AffectedName).
Only a finished session (done or error) can be finalized, because verdicts from a running session would be a guess.
"""
import json
import time
from typing import Any

from .. import scanner
from ..config import settings
from . import correlate, dyn_findings, flows, probes, sessions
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


async def finalize(scan_id: str, session_id: str) -> dict[str, Any]:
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

    all_flows = await flows.list_flows(scan_dir, session_id, -1, flows.MAX_PAGE)
    candidates = flows.analyze(all_flows, await flows.pin_events(scan_dir, session_id))

    async with sessions._connect(scan_dir) as db:
        await db.execute("DELETE FROM dyn_verdicts WHERE session_id = ?", (session_id,))
        for v in verdicts:
            await db.execute(
                "INSERT INTO dyn_verdicts (session_id, vuln_id, rule_id, verdict, reason, evidence_refs_json, confidence) "
                "VALUES (?, NULL, ?, ?, ?, ?, ?)",
                (session_id, v["rule_id"], v["verdict"], v["reason"], json.dumps(v["evidence"]), v["confidence"]))
        await db.commit()

    updated = await dyn_findings.apply_verdicts(detail.db_path, session_id, verdicts)
    net = await dyn_findings.upsert_network_findings(detail.db_path, detail.bundle_executable, session_id,
                                                     candidates, all_flows)
    catalog = probes.load_catalog()
    titles = {pid: (d.manifest.title, d.manifest.category) for pid, d in catalog.items()}
    own = await dyn_findings.upsert_verdict_findings(detail.db_path, detail.bundle_executable, session_id,
                                                     row.get("package") or "", verdicts, titles)
    dyn_findings.write_summary(scan_dir, row, verdicts, candidates, counts)
    report_ok = await scanner.regenerate_report(scan_id)
    # A malimite-cli.jar built before the Dynamic section existed writes a report without it, and says nothing.
    report_html = scan_dir / "report.html"
    stale_jar = report_ok and report_html.is_file() and \
        "dynamicSec" not in report_html.read_text(encoding="utf-8", errors="replace")
    return {"session_id": session_id, "verdict_counts": counts, "verdicts": verdicts,
            "findings_updated": updated, "network_findings": net, "verdict_findings": own, "network_candidates": len(candidates),
            "report_regenerated": report_ok,
            "report_warning": ("The report was written by an older cli/target/malimite-cli.jar without the Dynamic "
                               "Verification section. Rebuild it: mvn -pl cli -am package -DskipTests") if stale_jar else None}
