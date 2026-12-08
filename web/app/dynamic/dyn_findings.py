"""Write the outcome of a session into the scan: verdicts onto existing findings, new DYN- findings, and
dynamic_summary.json for the report (PLAN.md 4.3, ADR-004, ADR-005).

Triage is never touched here. A verdict is information on a row; Status, severity overrides and AI Fix text
stay exactly as the reviewer left them. NOT_REPRODUCED in particular never changes Status.
"""
import json
import time
from pathlib import Path
from typing import Any

import aiosqlite

from ..db import _ensure_triage_columns

NET_RULES = {
    "cleartext_http": ("DYN-NET-CLEARTEXT", "CWE-319", "Cleartext HTTP traffic",
                       "Use HTTPS for every request and set android:usesCleartextTraffic=\"false\" or a network "
                       "security config that blocks cleartext."),
    "credentials_cleartext": ("DYN-NET-CREDS", "CWE-319", "Credentials sent in cleartext",
                              "Never send credentials or session tokens over http://. Enforce TLS and rotate any "
                              "credential that was exposed."),
    "secret_in_url": ("DYN-NET-URLSECRET", "CWE-598", "Secret passed in the URL query",
                      "Send secrets in a header or request body over TLS, not in the URL, which is logged by "
                      "servers, proxies and browsers."),
}
DISCLAIMER = ("Dynamic analysis can show that behavior occurs. A verdict other than CONFIRMED is not proof that the "
              "behavior cannot occur.")
_SEV_CVSS = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.3, "LOW": 3.1}


async def apply_verdicts(db_path: str, session_id: str, verdicts: list[dict[str, Any]],
                         by_vuln: dict[str, dict[int, dict[str, Any]]] | None = None) -> int:
    """Set DynVerdict, DynSessionId and DynEvidenceRef on the rule's rows. The latest session wins. Returns rows updated.
    by_vuln: {rule_id: {row id: occurrence}} from occurrences.attribute; each row's ref then says whether its own
    location ran, next to the rule's counts."""
    updated = 0
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        for v in verdicts:
            base = {"session_id": session_id, "probe_id": v.get("probe_id"), "events": v["evidence"],
                    "confidence": v["confidence"], "reason": v["reason"]}
            per_row = (by_vuln or {}).get(v["rule_id"])
            if not per_row:
                cur = await db.execute(
                    "UPDATE Vulnerabilities SET DynVerdict=?, DynSessionId=?, DynEvidenceRef=? WHERE RuleId=?",
                    (v["verdict"], session_id, json.dumps(base), v["rule_id"]))
                updated += cur.rowcount
                continue
            for row_id, occ in per_row.items():
                ref = json.dumps(dict(base, occurrences=v["occurrences"], occurrence=occ))
                cur = await db.execute(
                    "UPDATE Vulnerabilities SET DynVerdict=?, DynSessionId=?, DynEvidenceRef=? WHERE id=? AND RuleId=?",
                    (v["verdict"], session_id, ref, row_id, v["rule_id"]))
                updated += cur.rowcount
        await db.commit()
    return updated


_CONF_SEV = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}


async def upsert_verdict_findings(db_path: str, executable: str, session_id: str, package: str,
                                  verdicts: list[dict[str, Any]], titles: dict[str, tuple[str, str]]) -> dict[str, int]:
    """A CONFIRMED verdict whose static rule has no row in this scan becomes a finding of its own:
    RuleId DYN-<rule>, one row per (RuleId, AffectedName), refreshed rather than duplicated. Severity follows
    the manifest's severity for the rule, else the verdict's confidence. `titles` maps probe id to (probe title, category)."""
    inserted = refreshed = 0
    now_ms = int(time.time() * 1000)
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        for v in verdicts:
            if v["verdict"] != "CONFIRMED":
                continue
            async with db.execute("SELECT 1 FROM Vulnerabilities WHERE RuleId=?", (v["rule_id"],)) as cur:
                if await cur.fetchone():
                    continue  # the static finding carries the verdict (apply_verdicts)
            rule_id = "DYN-" + v["rule_id"]
            probe_title, category = titles.get(v.get("probe_id") or "", ("Dynamic observation", "DYNAMIC"))
            sev = v.get("severity") or _CONF_SEV.get(v["confidence"], "LOW")
            ref = json.dumps({"session_id": session_id, "probe_id": v.get("probe_id"), "events": v["evidence"],
                              "confidence": v["confidence"], "reason": v["reason"]})
            evidence = f"{v['reason']} (events {', '.join(str(e) for e in v['evidence'][:5])})"
            async with db.execute("SELECT id FROM Vulnerabilities WHERE RuleId=? AND AffectedName=? AND ExecutableName=?",
                                  (rule_id, package, executable)) as cur:
                row = await cur.fetchone()
            if row:
                await db.execute("UPDATE Vulnerabilities SET DynVerdict='CONFIRMED', DynSessionId=?, DynEvidenceRef=?, "
                                 "Evidence=?, UpdatedAt=? WHERE id=?", (session_id, ref, evidence, now_ms, row[0]))
                refreshed += 1
                continue
            await db.execute(
                """INSERT INTO Vulnerabilities
                     (RuleId, Title, Category, Severity, CvssScore, Cwe, Description, AffectedType, AffectedName,
                      Evidence, EvidenceLocation, PocSteps, Remediation, ReferenceUrl, ExecutableName, CreatedAt,
                      Status, Source, DynVerdict, DynSessionId, DynEvidenceRef)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open','dynamic','CONFIRMED',?,?)""",
                (rule_id, f"{probe_title} ({v['rule_id']})", category, sev, _SEV_CVSS.get(sev, 0.0), None,
                 f"Confirmed at runtime for {v['rule_id']}: {v['reason']}. Found by a dynamic session.",
                 "app", package, evidence, f"dynamic session {session_id[:8]}",
                 "1. Start a dynamic session with the same probe on this app and exercise the feature.\n"
                 f"2. Observe event(s) {', '.join(str(e) for e in v['evidence'][:5])} in the session's event list.",
                 f"Review the code path behind {v['rule_id']} against the MASTG test.", None, executable,
                 now_ms, session_id, ref))
            inserted += 1
        await db.commit()
    return {"inserted": inserted, "refreshed": refreshed}


def _poc(candidate: dict[str, Any], flows_by_id: dict[str, dict[str, Any]]) -> str:
    steps = ["1. Start a dynamic session with traffic capture on, and use the app."]
    n = 2
    for fid in candidate["evidence_flow_ids"][:3]:
        f = flows_by_id.get(fid)
        if f:
            steps.append(f"{n}. Observe {f['method']} {f['scheme']}://{f['host']}{f['path']}"
                         + (f"?{f['query']}" if f.get("query") else "") + f" (status {f.get('status')}).")
            n += 1
    if candidate.get("params"):
        steps.append(f"{n}. Note the sensitive field(s): {', '.join(candidate['params'])} (values are masked).")
    return "\n".join(steps)


async def upsert_network_findings(db_path: str, executable: str, session_id: str, candidates: list[dict[str, Any]],
                                  flows: list[dict[str, Any]]) -> dict[str, int]:
    """Insert one row per (RuleId, AffectedName); an existing row is refreshed, not duplicated, so repeating a
    session does not multiply findings. INFO candidates (pinning observed) are context, not findings."""
    by_id = {f["flow_id"]: f for f in flows}
    inserted = refreshed = 0
    now_ms = int(time.time() * 1000)
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        for c in candidates:
            spec = NET_RULES.get(c["kind"])
            if spec is None or c["severity"] == "INFO":
                continue
            rule_id, cwe, title, remediation = spec
            affected = c["hosts"][0] if c["kind"] != "secret_in_url" else c["key"].split(":", 1)[1]
            ref = json.dumps({"session_id": session_id, "probe_id": None, "flows": c["evidence_flow_ids"],
                              "confidence": "HIGH", "reason": c["summary"]})
            async with db.execute("SELECT id FROM Vulnerabilities WHERE RuleId=? AND AffectedName=? AND ExecutableName=?",
                                  (rule_id, affected, executable)) as cur:
                row = await cur.fetchone()
            if row:
                await db.execute("UPDATE Vulnerabilities SET DynVerdict='CONFIRMED', DynSessionId=?, DynEvidenceRef=?, "
                                 "Evidence=?, UpdatedAt=? WHERE id=?", (session_id, ref, c["summary"], now_ms, row[0]))
                refreshed += 1
                continue
            await db.execute(
                """INSERT INTO Vulnerabilities
                     (RuleId, Title, Category, Severity, CvssScore, Cwe, Description, AffectedType, AffectedName,
                      Evidence, EvidenceLocation, PocSteps, Remediation, ReferenceUrl, ExecutableName, CreatedAt,
                      Status, Source, DynVerdict, DynSessionId, DynEvidenceRef)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open','dynamic','CONFIRMED',?,?)""",
                (rule_id, title, "NETWORK", c["severity"], _SEV_CVSS.get(c["severity"], 0.0), cwe,
                 f"{c['title']}. Found by observing the app's traffic during a dynamic session.", "host", affected,
                 c["summary"], f"dynamic session {session_id[:8]}", _poc(c, by_id), remediation, None, executable,
                 now_ms, session_id, ref))
            inserted += 1
        await db.commit()
    return {"inserted": inserted, "refreshed": refreshed}


def network_observations(candidates: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """{base rule: {flow_count, hosts}} for the candidates that become DYN-NET findings (INFO is context only)."""
    out: dict[str, dict[str, Any]] = {}
    for c in candidates:
        spec = NET_RULES.get(c["kind"])
        if spec is None or c["severity"] == "INFO":
            continue
        o = out.setdefault(spec[0].removeprefix("DYN-"), {"flow_count": 0, "hosts": set()})
        o["flow_count"] += c.get("flow_count", len(c["evidence_flow_ids"]))
        o["hosts"].update(c["hosts"])
    return {r: {"flow_count": o["flow_count"], "hosts": sorted(o["hosts"])} for r, o in out.items()}


def write_summary(scan_dir: Path, session: dict[str, Any], verdicts: list[dict[str, Any]],
                  candidates: list[dict[str, Any]], counts: dict[str, int],
                  agents: list[dict[str, Any]] | None = None) -> Path:
    """dynamic_summary.json is what ReportRenderer reads. Only counts and masked evidence go in; no flow bodies."""
    data = {
        "schema_version": 1,
        "session": {"session_id": session["session_id"], "device": session.get("device_label"),
                    "mode": session.get("mode"), "state": session.get("state"),
                    "started_at": session.get("started_at"), "finished_at": session.get("finished_at"),
                    "probes": [p.get("id") for p in session.get("probes") or []],
                    "static_engine": session.get("static_engine"),
                    "consent": {"statement_version": (session.get("consent") or {}).get("statement_version"),
                                "actor": (session.get("consent") or {}).get("actor"),
                                "ts": (session.get("consent") or {}).get("ts"),
                                "scope_note": (session.get("consent") or {}).get("scope_note") or None}},
        "verdict_counts": counts,
        "verdicts": [{"rule_id": v["rule_id"], "verdict": v["verdict"], "confidence": v["confidence"],
                      "probe_id": v.get("probe_id"), "evidence_events": v["evidence"], "reason": v["reason"],
                      "occurrences": v.get("occurrences")}
                     for v in verdicts],
        "network": [{"kind": c["kind"], "severity": c["severity"], "title": c["title"], "hosts": c["hosts"],
                     "params": c["params"], "summary": c["summary"], "cwe": c["cwe"]} for c in candidates],
        # Which AI agent acted, on which vendor, and what it cost (PLAN.md 7.4's egress record).
        # Empty for a session no agent touched, and then the report renders no agent appendix.
        "agents": agents or [],
        "disclaimer": DISCLAIMER,
    }
    return save_summary(scan_dir, data)


def save_summary(scan_dir: Path, data: dict[str, Any]) -> Path:
    path = scan_dir / "dynamic_summary.json"
    tmp = scan_dir / "dynamic_summary.json.tmp"
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    return path
