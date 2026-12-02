"""Async SQLite queries against the analysis.sqlite produced by the CLI."""
import json
import time
import uuid

import aiosqlite
from pathlib import Path
from typing import Optional

from .assessment_catalog import enrich_assessment
from .models import (
    FunctionItem,
    FunctionPage,
    LlmFinding,
    LlmFindingPage,
    ResourceItem,
    ResourcePage,
    StringItem,
    StringPage,
)


async def _open(db_path: str):
    return await aiosqlite.connect(db_path)


# Columns added in the triage feature — kept as a list so older DBs created
# before the triage feature can be migrated forward on first read.
_TRIAGE_COLUMNS = [
    ("Status",            "TEXT DEFAULT 'open'"),
    ("OverrideSeverity",  "TEXT"),
    ("OverrideCvssScore", "REAL"),
    ("OverrideNote",      "TEXT"),
    ("UpdatedAt",         "INTEGER"),
]

# 'rule' (default — the scan engine's own rule-based findings) or 'ai_assistant' (added by a
# human confirming the AI Assistant's /add-finding proposal — see
# agent/tools.py's propose_finding()). Purely informational: it never changes how a row is
# triaged, scored, or reported, only how the Vulnerabilities tab labels its origin for a
# reviewer. Existing rows backfill to 'rule' (the only thing that could have created them before
# this column existed).
_SOURCE_COLUMN = [("Source", "TEXT DEFAULT 'rule'")]

# Columns added for the "AI Fix" feature: LLM-rewritten report text, stored as reversible
# overrides (never touch Description/Evidence/PocSteps/Remediation). Risk (severity/CVSS)
# reuses the triage OverrideSeverity/OverrideCvssScore columns above; AiFixSeverityWasAi
# records whether THIS AI fix is the one that last wrote them, so a revert never clobbers a
# human's own manual triage override on severity/CVSS. Mirrors SqliteStore.java's createTables().
_AI_FIX_COLUMNS = [
    ("OverrideDescription", "TEXT"),
    ("OverrideEvidence",    "TEXT"),
    ("OverridePocSteps",    "TEXT"),
    ("OverrideRemediation", "TEXT"),
    ("AiFixStatus",         "TEXT DEFAULT 'none'"),
    ("AiFixProvider",       "TEXT"),
    ("AiFixModel",          "TEXT"),
    ("AiFixAt",             "INTEGER"),
    ("AiFixSeverityWasAi",  "TEXT"),
]


# Dynamic verification (docs/dynamic-analysis, PLAN.md 3.2). All nullable, so scans without a
# dynamic session read exactly as before. DynVerdict is the verdict of the rule's latest session.
_DYNAMIC_COLUMNS = [
    ("DynVerdict",    "TEXT"),
    ("DynSessionId",  "TEXT"),
    ("DynEvidenceRef", "TEXT"),
]


async def _ensure_triage_columns(db) -> None:
    """ALTER TABLE Vulnerabilities to add any missing triage / AI-fix / source / dynamic columns."""
    async with db.execute("PRAGMA table_info(Vulnerabilities)") as cur:
        rows = await cur.fetchall()
    existing = {r[1].lower() for r in rows}  # column names (case-insensitive)
    for col, decl in _TRIAGE_COLUMNS + _AI_FIX_COLUMNS + _SOURCE_COLUMN + _DYNAMIC_COLUMNS:
        if col.lower() not in existing:
            try:
                await db.execute(f"ALTER TABLE Vulnerabilities ADD COLUMN {col} {decl}")
                await db.commit()
            except Exception:
                pass  # best-effort migration; concurrent process may have added it


# ── counts ────────────────────────────────────────────────────────────────────

async def get_counts(db_path: str, executable: str) -> dict:
    async with aiosqlite.connect(db_path) as db:
        async with db.execute(
            "SELECT COUNT(DISTINCT ParentClass) FROM Functions WHERE ExecutableName=?",
            (executable,)
        ) as cur:
            row = await cur.fetchone()
            class_count = row[0] if row else 0

        async with db.execute(
            "SELECT COUNT(*) FROM Functions WHERE ExecutableName=?",
            (executable,)
        ) as cur:
            row = await cur.fetchone()
            func_count = row[0] if row else 0

        async with db.execute(
            "SELECT COUNT(*) FROM MachoStrings WHERE ExecutableName=?",
            (executable,)
        ) as cur:
            row = await cur.fetchone()
            str_count = row[0] if row else 0

        async with db.execute(
            "SELECT COUNT(*) FROM EntryPoints WHERE ExecutableName=?",
            (executable,)
        ) as cur:
            row = await cur.fetchone()
            ep_count = row[0] if row else 0

        async with db.execute(
            "SELECT COUNT(*) FROM LlmFindings WHERE ExecutableName=?",
            (executable,)
        ) as cur:
            row = await cur.fetchone()
            llm_count = row[0] if row else 0

    return {
        "class_count": class_count,
        "function_count": func_count,
        "string_count": str_count,
        "entry_point_count": ep_count,
        "llm_finding_count": llm_count,
    }


# ── functions ─────────────────────────────────────────────────────────────────

async def get_classes(db_path: str, executable: str) -> list[str]:
    async with aiosqlite.connect(db_path) as db:
        async with db.execute(
            "SELECT DISTINCT ParentClass FROM Functions WHERE ExecutableName=? ORDER BY ParentClass",
            (executable,)
        ) as cur:
            rows = await cur.fetchall()
    return [r[0] for r in rows if r[0]]


async def get_functions(
    db_path: str,
    executable: str,
    class_name: Optional[str],
    page: int,
    size: int,
) -> FunctionPage:
    size = min(size, 200)
    offset = page * size
    classes = await get_classes(db_path, executable)

    async with aiosqlite.connect(db_path) as db:
        if class_name:
            count_sql = "SELECT COUNT(*) FROM Functions WHERE ParentClass=? AND ExecutableName=?"
            fetch_sql = """SELECT FunctionName, DecompilationCode FROM Functions
                           WHERE ParentClass=? AND ExecutableName=?
                           LIMIT ? OFFSET ?"""
            params_count = (class_name, executable)
            params_fetch = (class_name, executable, size, offset)
        else:
            count_sql = "SELECT COUNT(*) FROM Functions WHERE ExecutableName=?"
            fetch_sql = """SELECT FunctionName, DecompilationCode FROM Functions
                           WHERE ExecutableName=?
                           LIMIT ? OFFSET ?"""
            params_count = (executable,)
            params_fetch = (executable, size, offset)

        async with db.execute(count_sql, params_count) as cur:
            row = await cur.fetchone()
            total = row[0] if row else 0

        async with db.execute(fetch_sql, params_fetch) as cur:
            rows = await cur.fetchall()

    items = [FunctionItem(function_name=r[0], decompiled=r[1]) for r in rows]
    return FunctionPage(class_name=class_name, page=page, size=size,
                        total=total, items=items, classes=classes)


# ── strings ───────────────────────────────────────────────────────────────────

# Quick filters for Decompiled › Strings (`kind=`). Heuristics, not detectors: each is a FIXED SQL fragment picked from this
# whitelist by key (the request only ever supplies the key; q stays a bound parameter), tuned on a real Android and a real
# iOS scan to keep obvious noise out — expect some false positives (and misses) and treat a hit as a lead, not a finding.
#   url     anything with a scheme separator (http/https/ws/ftp/file/content/…://)
#   email   the value contains an address (local part, "@", a letter-led domain with a dot) — so "%@" format specifiers and iOS
#           "icon@2x.png" asset names do not count
#   path    absolute POSIX paths (/system/bin/su) and Windows drive paths, no spaces, no "%"/"@" format specifiers
#   secret  known credential shapes (Google API key, AWS key id, JWT, sk-…, GitHub PAT, Slack token, PEM private key,
#           "Bearer …"); a credential word (token / secret / password / apikey …) either in a key=value / "key": pair or as a bare
#           key name (short, identifier characters only, not a get…/set…/on…/has…/is… method or an ivar/mangled symbol);
#           or a random-looking token (32–128 hex characters, or padded base64 that contains a digit)
_STRING_KINDS = {
    "url": "value LIKE '%://%'",
    "email": "value GLOB '*[A-Za-z0-9._+-]@[A-Za-z]*.[A-Za-z][A-Za-z]*'",
    "path": ("((value GLOB '/[A-Za-z0-9._-]*/*' AND value NOT GLOB '* *' AND value NOT GLOB '*[%@]*') "
             "OR (value GLOB '[A-Za-z]:\\*' AND value NOT GLOB '* *'))"),
    "secret": (
        "(((value GLOB 'AIza*' AND length(value) >= 30) OR (value GLOB 'AKIA[A-Z0-9]*' AND length(value) = 20) "
        "OR (value GLOB 'eyJ*.*.*' AND value NOT GLOB '* *') OR (value GLOB 'sk-*' AND length(value) >= 20 AND value NOT GLOB '* *') "
        "OR value GLOB 'sk_live_*' OR value GLOB 'rk_live_*' OR (value GLOB 'ghp_*' AND length(value) >= 36) OR value GLOB 'xox[bp]-*' "
        "OR value GLOB '*-----BEGIN*PRIVATE KEY-----*' OR (value GLOB 'Bearer *' AND length(value) > 7)) "
        "OR ((value LIKE '%api_key%' OR value LIKE '%apikey%' OR value LIKE '%api-key%' OR value LIKE '%secret%' "
        "OR value LIKE '%passwd%' OR value LIKE '%password%' OR value LIKE '%token%') "
        "AND ((length(value) <= 120 AND (value GLOB '*[A-Za-z_\"]=*' OR value GLOB '*\"*\"*:*') "
        "AND value NOT GLOB '*[(;]*' AND value NOT GLOB '[-+_$]*') "
        "OR (length(value) <= 48 AND value NOT GLOB '*[^A-Za-z0-9_.-]*' AND value NOT GLOB '[_+$-]*' AND value NOT GLOB 'N[0-9]*' "
        "AND value NOT GLOB 'get[A-Z]*' AND value NOT GLOB 'set[A-Z]*' AND value NOT GLOB 'on[A-Z]*' "
        "AND value NOT GLOB 'has[A-Z]*' AND value NOT GLOB 'is[A-Z]*'))) "
        "OR (length(value) BETWEEN 32 AND 128 AND value NOT GLOB '*[^0-9A-Fa-f]*') "
        "OR (length(value) >= 24 AND value GLOB '*=' AND value NOT GLOB '*[^A-Za-z0-9+/=]*' AND value GLOB '*[0-9]*' "
        "AND value NOT GLOB 'iVBOR*'))"),
}
STRING_KINDS = tuple(_STRING_KINDS)


def _strings_where(executable: str, query: Optional[str], kind: Optional[str]) -> tuple[str, tuple]:
    """WHERE clause + bound parameters shared by the list and the paged query. `kind` must be one of STRING_KINDS."""
    if kind is not None and kind not in _STRING_KINDS:
        raise ValueError(f"unknown string kind: {kind!r}")
    sql, params = "ExecutableName=?", [executable]
    if query:
        sql += " AND value LIKE ?"
        params.append(f"%{query}%")
    if kind:
        sql += f" AND ({_STRING_KINDS[kind]})"
    return sql, tuple(params)


async def get_strings(
    db_path: str,
    executable: str,
    query: Optional[str],
    limit: int,
    kind: Optional[str] = None,
) -> list[StringItem]:
    limit = min(limit, 2000)
    where, params = _strings_where(executable, query, kind)
    async with aiosqlite.connect(db_path) as db:
        sql = f"SELECT address, value, segment, label FROM MachoStrings WHERE {where} LIMIT ?"
        async with db.execute(sql, (*params, limit)) as cur:
            rows = await cur.fetchall()

    return [StringItem(address=r[0], value=r[1], segment=r[2], label=r[3]) for r in rows]


async def get_strings_page(
    db_path: str,
    executable: str,
    query: Optional[str],
    page: int,
    size: int,
    kind: Optional[str] = None,
) -> StringPage:
    """Return one stable, one-based page of strings and its filtered count. `kind` (one of STRING_KINDS) narrows the
    scope with a heuristic filter and combines with `query` by AND; without it the result is unchanged."""
    page = max(page, 1)
    size = max(10, min(size, 200))
    offset = (page - 1) * size
    where, where_params = _strings_where(executable, (query or "").strip(), kind)
    count_sql = f"SELECT COUNT(*) FROM MachoStrings WHERE {where}"
    fetch_sql = f"""SELECT address, value, segment, label FROM MachoStrings
                    WHERE {where}
                    ORDER BY rowid LIMIT ? OFFSET ?"""

    async with aiosqlite.connect(db_path) as db:
        async with db.execute(count_sql, where_params) as cur:
            row = await cur.fetchone()
            total = row[0] if row else 0

        async with db.execute(
            fetch_sql,
            (*where_params, size, offset),
        ) as cur:
            rows = await cur.fetchall()

    items = [
        StringItem(address=r[0], value=r[1], segment=r[2], label=r[3])
        for r in rows
    ]
    pages = (total + size - 1) // size
    return StringPage(
        items=items,
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


# ── resources ─────────────────────────────────────────────────────────────────

async def get_resources(db_path: str, limit: int) -> list[ResourceItem]:
    limit = min(limit, 2000)
    async with aiosqlite.connect(db_path) as db:
        async with db.execute(
            "SELECT resourceId, value, type FROM ResourceStrings LIMIT ?",
            (limit,)
        ) as cur:
            rows = await cur.fetchall()
    return [ResourceItem(resource_id=r[0], value=r[1], type=r[2]) for r in rows]


# ── entry points ──────────────────────────────────────────────────────────────

async def get_entry_points(db_path: str, executable: str) -> list[str]:
    async with aiosqlite.connect(db_path) as db:
        async with db.execute(
            "SELECT ClassName, FunctionName FROM EntryPoints WHERE ExecutableName=?",
            (executable,)
        ) as cur:
            rows = await cur.fetchall()
    return [f"{r[0]}.{r[1]}" if r[0] else r[1] for r in rows]


# ── Assessments (security controls inventory) ─────────────────────────────────

async def get_assessments(db_path: str, executable: str) -> list[dict]:
    async with aiosqlite.connect(db_path) as db:
        # Table may be absent on pre-Assessment DBs
        async with db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='Assessments'"
        ) as cur:
            if await cur.fetchone() is None:
                return []
        async with db.execute(
            """SELECT id, ControlId, Title, Category, Status, Confidence,
                      Evidence, Detail, Platform, CreatedAt
               FROM Assessments WHERE ExecutableName=?
               ORDER BY Category, ControlId""",
            (executable,),
        ) as cur:
            rows = await cur.fetchall()
    return [
        enrich_assessment(
            {
                "id": r[0],
                "control_id": r[1],
                "title": r[2],
                "category": r[3],
                "status": r[4],
                "confidence": r[5],
                "evidence": r[6],
                "detail": r[7],
                "platform": r[8],
                "created_at": r[9],
            }
        )
        for r in rows
    ]


# ── LLM findings ──────────────────────────────────────────────────────────────

async def get_vulnerabilities(db_path: str, executable: str) -> list[dict]:
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        # Sort: active before suppressed, then effective severity (CRITICAL→LOW),
        # then effective CVSS DESC, then RuleId for stability.
        async with db.execute(
            """SELECT id, RuleId, Title, Category, Severity, CvssScore, Cwe, Description,
                      AffectedType, AffectedName, Evidence, EvidenceLocation,
                      PocSteps, Remediation, ReferenceUrl,
                      COALESCE(Status,'open'), OverrideSeverity, OverrideCvssScore,
                      OverrideNote, UpdatedAt,
                      OverrideDescription, OverrideEvidence, OverridePocSteps, OverrideRemediation,
                      COALESCE(AiFixStatus,'none'), AiFixProvider, AiFixModel, AiFixAt,
                      COALESCE(Source,'rule'), DynVerdict, DynSessionId, DynEvidenceRef
               FROM Vulnerabilities WHERE ExecutableName=?
               ORDER BY
                 CASE WHEN COALESCE(Status,'open') IN ('false_positive','fixed') THEN 1 ELSE 0 END,
                 CASE UPPER(COALESCE(OverrideSeverity, Severity, ''))
                     WHEN 'CRITICAL' THEN 0
                     WHEN 'HIGH'     THEN 1
                     WHEN 'MEDIUM'   THEN 2
                     WHEN 'LOW'      THEN 3
                     WHEN 'INFO'     THEN 4
                     ELSE 5
                 END,
                 COALESCE(OverrideCvssScore, CvssScore) DESC,
                 RuleId""",
            (executable,)
        ) as cur:
            rows = await cur.fetchall()
    out = []
    for r in rows:
        sev = r[4] or "INFO"
        cvss = r[5] or 0.0
        override_sev = r[16]
        override_cvss = r[17]
        description, evidence, poc_steps, remediation = r[7], r[10], r[12], r[13]
        override_description, override_evidence, override_poc_steps, override_remediation = r[20], r[21], r[22], r[23]
        out.append({
            "id":                 r[0],
            "rule_id":            r[1],
            "title":              r[2],
            "category":           r[3],
            "severity":           sev,
            "cvss_score":         cvss,
            "cwe":                r[6],
            "description":        description,
            "affected_type":      r[8],
            "affected_name":      r[9],
            "evidence":           evidence,
            "evidence_location":  r[11],
            "poc_steps":          poc_steps,
            "remediation":        remediation,
            "reference_url":      r[14],
            # triage fields
            "status":             r[15],
            "override_severity":  override_sev,
            "override_cvss_score": override_cvss,
            "override_note":      r[18],
            "updated_at":         r[19],
            # derived: effective values after triage override
            "effective_severity": override_sev or sev,
            "effective_cvss_score": override_cvss if override_cvss is not None else cvss,
            "is_false_positive":  (r[15] == "false_positive"),
            # AI Fix fields — LLM-rewritten report text, stored as reversible overrides
            "override_description": override_description,
            "override_evidence":    override_evidence,
            "override_poc_steps":   override_poc_steps,
            "override_remediation": override_remediation,
            "ai_fix_status":    r[24],
            "ai_fix_provider":  r[25],
            "ai_fix_model":     r[26],
            "ai_fix_at":        r[27],
            # 'rule' (scan engine) or 'ai_assistant' (added via /add-finding — see
            # agent/tools.py's propose_finding()). Display-only, never affects triage/scoring.
            "source":           r[28],
            # Dynamic verification (D3). None when no session covered this rule. NOT_REPRODUCED is
            # information only: it never changes `status`.
            "dyn_verdict":      r[29],
            "dyn_session_id":   r[30],
            "dyn_evidence_ref": r[31],
            # derived: effective text after AI Fix override (falls back to the original)
            "effective_description": override_description or description,
            "effective_evidence":    override_evidence or evidence,
            "effective_poc_steps":   override_poc_steps or poc_steps,
            "effective_remediation": override_remediation or remediation,
            "is_ai_fixed": (r[24] == "applied"),
        })
    return out


async def get_vulnerability_row(db_path: str, executable: str, vuln_id: int) -> Optional[dict]:
    """Single row by id, same shape as get_vulnerabilities()'s entries, or None if not found."""
    rows = await get_vulnerabilities(db_path, executable)
    for r in rows:
        if r["id"] == vuln_id:
            return r
    return None


async def update_vulnerability_triage(
    db_path: str,
    vuln_id: int,
    status: str | None = None,
    override_severity: str | None = None,
    override_cvss_score: float | None = None,
    override_note: str | None = None,
) -> bool:
    sets = []
    args = []
    if status is not None:
        sets.append("Status=?");           args.append(status)
    if override_severity is not None:
        # "" means clear the override
        sets.append("OverrideSeverity=?"); args.append(override_severity or None)
    if override_cvss_score is not None:
        sets.append("OverrideCvssScore=?"); args.append(override_cvss_score)
    if override_note is not None:
        sets.append("OverrideNote=?");     args.append(override_note or None)
    sets.append("UpdatedAt=?")
    args.append(int(__import__("time").time() * 1000))

    # The Vulnerabilities tab (and the reports) show one issue per RuleId, so a triage change applies to
    # every occurrence of the finding's rule. Updating only the one row left the card's representative
    # (an untouched "open" sibling) on screen, so the change looked like it never happened.
    sql = (f"UPDATE Vulnerabilities SET {', '.join(sets)} WHERE id=? OR (COALESCE(RuleId,'')<>'' "
           "AND RuleId=(SELECT RuleId FROM Vulnerabilities WHERE id=?))")
    args += [vuln_id, vuln_id]

    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        async with db.execute(sql, args) as cur:
            await db.commit()
            return cur.rowcount > 0


async def update_vulnerability_ai_fix(
    db_path: str,
    vuln_id: int,
    *,
    description: str | None = None,
    evidence: str | None = None,
    poc_steps: str | None = None,
    remediation: str | None = None,
    severity: str | None = None,
    cvss_score: float | None = None,
    provider: str,
    model: str,
) -> bool:
    """Applies an LLM "AI Fix": each non-empty text field is stored as an Override* column,
    never touching the original Description/Evidence/PocSteps/Remediation — always reversible
    via revert_vulnerability_ai_fix(). Risk (severity/cvss_score) reuses the triage
    OverrideSeverity/OverrideCvssScore columns; AiFixSeverityWasAi is set only when THIS call
    wrote them, so a later revert never clobbers a human's own manual triage override.
    Mirrors SqliteStore.java's updateVulnerabilityAiFix()."""
    sets: list[str] = []
    args: list = []
    if description:
        sets.append("OverrideDescription=?"); args.append(description)
    if evidence:
        sets.append("OverrideEvidence=?"); args.append(evidence)
    if poc_steps:
        sets.append("OverridePocSteps=?"); args.append(poc_steps)
    if remediation:
        sets.append("OverrideRemediation=?"); args.append(remediation)
    if severity:
        sets.append("OverrideSeverity=?"); args.append(severity)
        sets.append("AiFixSeverityWasAi=?"); args.append("yes")
    if cvss_score is not None:
        sets.append("OverrideCvssScore=?"); args.append(cvss_score)
    now_ms = int(__import__("time").time() * 1000)
    sets += ["AiFixStatus=?", "AiFixProvider=?", "AiFixModel=?", "AiFixAt=?", "UpdatedAt=?"]
    args += ["applied", provider, model, now_ms, now_ms]

    # The Vulnerabilities tab (and the reports) show one issue per RuleId, so a triage change applies to
    # every occurrence of the finding's rule. Updating only the one row left the card's representative
    # (an untouched "open" sibling) on screen, so the change looked like it never happened.
    sql = (f"UPDATE Vulnerabilities SET {', '.join(sets)} WHERE id=? OR (COALESCE(RuleId,'')<>'' "
           "AND RuleId=(SELECT RuleId FROM Vulnerabilities WHERE id=?))")
    args += [vuln_id, vuln_id]

    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        async with db.execute(sql, args) as cur:
            await db.commit()
            return cur.rowcount > 0


async def insert_vulnerability_manual(
    db_path: str,
    executable: str,
    *,
    title: str,
    severity: str,
    cvss_score: Optional[float] = None,
    cwe: Optional[str] = None,
    category: Optional[str] = None,
    description: Optional[str] = None,
    evidence: Optional[str] = None,
    evidence_location: Optional[str] = None,
    poc_steps: Optional[str] = None,
    remediation: Optional[str] = None,
    reference_url: Optional[str] = None,
    affected_type: Optional[str] = None,
    affected_name: Optional[str] = None,
) -> int:
    """Inserts one new finding the AI Assistant's /add-finding proposed and a human confirmed —
    see agent/tools.py's propose_finding(). Unlike every other row in this table, this one was
    never produced by the rule-based scan engine, so RuleId is a synthesized `AI-<8 hex chars>`
    (the schema allows any TEXT/NULL there — nothing downstream assumes a rule-catalog RuleId
    format; 8 hex chars is the same length convention as a git short hash, short enough to read
    in the MSTG ID column and collision-safe for the realistic volume of manual findings one
    scan accumulates) and Source='ai_assistant' marks it as such for the Vulnerabilities tab to
    badge distinctly. Participates in the same triage/AI-Fix/report pipeline as every other row
    from this point on — this function's only job is the one-time insert; status defaults to
    'open' like a freshly scanned finding.

    Returns the new row's id."""
    rule_id = f"AI-{uuid.uuid4().hex[:8]}"
    now_ms = int(time.time() * 1000)
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        async with db.execute(
            """INSERT INTO Vulnerabilities
                 (RuleId, Title, Category, Severity, CvssScore, Cwe, Description,
                  AffectedType, AffectedName, Evidence, EvidenceLocation,
                  PocSteps, Remediation, ReferenceUrl, ExecutableName, CreatedAt,
                  Status, Source)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open','ai_assistant')""",
            (rule_id, title, category, severity.upper(), cvss_score, cwe, description,
             affected_type, affected_name, evidence, evidence_location,
             poc_steps, remediation, reference_url, executable, now_ms),
        ) as cur:
            await db.commit()
            return cur.lastrowid


async def revert_vulnerability_ai_fix(db_path: str, vuln_id: int) -> bool:
    """Reverts an AI Fix: clears the four field overrides and, only when THIS AI fix was the
    one that wrote severity/CVSS (AiFixSeverityWasAi='yes'), also clears those two triage
    columns — a human's own manual triage override is left untouched. Mirrors
    SqliteStore.java's revertVulnerabilityAiFix()."""
    sql = """UPDATE Vulnerabilities SET
                OverrideDescription = NULL,
                OverrideEvidence = NULL,
                OverridePocSteps = NULL,
                OverrideRemediation = NULL,
                OverrideSeverity = CASE WHEN AiFixSeverityWasAi='yes' THEN NULL ELSE OverrideSeverity END,
                OverrideCvssScore = CASE WHEN AiFixSeverityWasAi='yes' THEN NULL ELSE OverrideCvssScore END,
                AiFixSeverityWasAi = NULL,
                AiFixStatus = 'reverted',
                UpdatedAt = ?
              WHERE id=?"""
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        async with db.execute(sql, (int(__import__("time").time() * 1000), vuln_id)) as cur:
            await db.commit()
            return cur.rowcount > 0


# Prefer open/active for triage; then higher severity; then lower id (stable).
# Mirrors web/index.html groupFindingsByRule / countUniqueIssueSeverities.
_STATUS_PREF = {"open": 0, "accepted_risk": 1, "fixed": 2, "false_positive": 3}
_SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


async def get_vulnerability_counts(db_path: str, executable: str) -> dict:
    """
    Count unique open/active issues by RuleId (same grouping as the
    Vulnerabilities tab). Effective severity uses override when set.
    Groups whose representative status is false_positive or fixed are
    excluded from severity/total. ``occurrences`` is the raw row count.
    """
    async with aiosqlite.connect(db_path) as db:
        await _ensure_triage_columns(db)
        async with db.execute(
            """SELECT id, RuleId,
                      COALESCE(OverrideSeverity, Severity, 'INFO') AS sev,
                      COALESCE(Status, 'open') AS status
               FROM Vulnerabilities
               WHERE ExecutableName=?""",
            (executable,),
        ) as cur:
            rows = await cur.fetchall()

    # rule_key -> (status_pref, sev_rank, id, sev, status)
    reps: dict[str, tuple[int, int, int, str, str]] = {}
    for vid, rule_id, sev, status in rows:
        key = rule_id if rule_id else f"__id_{vid}"
        st = (status or "open").lower()
        sev_u = (sev or "INFO").upper()
        cand = (
            _STATUS_PREF.get(st, 9),
            _SEV_RANK.get(sev_u, 0),
            int(vid or 0),
            sev_u,
            st,
        )
        cur = reps.get(key)
        if cur is None:
            reps[key] = cand
            continue
        # Prefer lower status_pref; then higher sev_rank; then lower id
        if (cand[0] < cur[0]
                or (cand[0] == cur[0] and cand[1] > cur[1])
                or (cand[0] == cur[0] and cand[1] == cur[1] and cand[2] < cur[2])):
            reps[key] = cand

    counts = {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0,
        "suppressed": 0, "false_positive": 0,
        "occurrences": len(rows),
    }
    for _pref, _rank, _vid, sev, status in reps.values():
        if status in ("false_positive", "fixed"):
            counts["suppressed"] += 1
            if status == "false_positive":
                counts["false_positive"] += 1
            continue
        if sev in counts:
            counts[sev] += 1
        else:
            counts["INFO"] += 1
    counts["total"] = (
        counts["CRITICAL"] + counts["HIGH"] + counts["MEDIUM"]
        + counts["LOW"] + counts["INFO"]
    )
    return counts


async def get_llm_findings(db_path: str, executable: str) -> list[LlmFinding]:
    async with aiosqlite.connect(db_path) as db:
        async with db.execute(
            "SELECT FunctionName, ClassName, Mode, Finding FROM LlmFindings WHERE ExecutableName=?",
            (executable,)
        ) as cur:
            rows = await cur.fetchall()
    return [LlmFinding(function_name=r[0], class_name=r[1], mode=r[2], finding=r[3])
            for r in rows]


_LLM_SORT_COLUMNS = {
    "function": "FunctionName",
    "class": "ClassName",
    "mode": "Mode",
}


def _llm_order_sql(sort: Optional[str], direction: Optional[str]) -> str:
    """Whitelist ORDER BY for LLM pages. Status/preview stay client-side."""
    column = _LLM_SORT_COLUMNS.get((sort or "").strip().lower())
    if not column:
        return "rowid"
    order = "DESC" if (direction or "").strip().lower() == "desc" else "ASC"
    return f"{column} COLLATE NOCASE {order}, rowid"


async def get_llm_findings_page(
    db_path: str,
    executable: str,
    query: Optional[str],
    page: int,
    size: int,
    sort: Optional[str] = None,
    direction: Optional[str] = None,
) -> LlmFindingPage:
    """Return one stable, one-based page of LLM findings and its filtered count."""
    page = max(page, 1)
    size = max(10, min(size, 200))
    offset = (page - 1) * size
    normalized_query = (query or "").strip()
    order_sql = _llm_order_sql(sort, direction)

    if normalized_query:
        like = f"%{normalized_query}%"
        count_sql = """SELECT COUNT(*) FROM LlmFindings
                       WHERE ExecutableName=? AND (
                         FunctionName LIKE ? OR IFNULL(ClassName,'') LIKE ?
                         OR Mode LIKE ? OR Finding LIKE ?)"""
        fetch_sql = f"""SELECT FunctionName, ClassName, Mode, Finding FROM LlmFindings
                        WHERE ExecutableName=? AND (
                          FunctionName LIKE ? OR IFNULL(ClassName,'') LIKE ?
                          OR Mode LIKE ? OR Finding LIKE ?)
                        ORDER BY {order_sql} LIMIT ? OFFSET ?"""
        where_params = (executable, like, like, like, like)
    else:
        count_sql = """SELECT COUNT(*) FROM LlmFindings
                       WHERE ExecutableName=?"""
        fetch_sql = f"""SELECT FunctionName, ClassName, Mode, Finding FROM LlmFindings
                        WHERE ExecutableName=?
                        ORDER BY {order_sql} LIMIT ? OFFSET ?"""
        where_params = (executable,)

    async with aiosqlite.connect(db_path) as db:
        async with db.execute(count_sql, where_params) as cur:
            row = await cur.fetchone()
            total = row[0] if row else 0

        async with db.execute(
            fetch_sql,
            (*where_params, size, offset),
        ) as cur:
            rows = await cur.fetchall()

    items = [
        LlmFinding(function_name=r[0], class_name=r[1], mode=r[2], finding=r[3])
        for r in rows
    ]
    pages = (total + size - 1) // size if size else 0
    return LlmFindingPage(
        items=items,
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


# ── read-only helpers for the AI assistant ────────────────────────────────────

def _ro(db_path: str):
    """Open the scan DB read-only: the assistant must never alter scan data."""
    return aiosqlite.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True)


def _like(q: str) -> str:
    q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{q}%"


async def list_classes(db_path: str, executable: str, query: str, limit: int, offset: int, cap: int = 200) -> list[dict]:
    """`cap` keeps the chat agent's tool (`cap=200`, the default) from flooding the model's context;
    the Decompiled › Functions class browser needs the whole inventory at once, so its route passes a much higher cap."""
    limit = max(1, min(limit, cap))
    async with _ro(db_path) as db:
        async with db.execute(
            """SELECT ClassName, Functions FROM Classes
               WHERE ExecutableName=? AND ClassName LIKE ? ESCAPE '\\'
               ORDER BY ClassName LIMIT ? OFFSET ?""",
            (executable, _like(query), limit, max(offset, 0)),
        ) as cur:
            rows = await cur.fetchall()
    out = []
    for name, fns in rows:
        try:
            n = len(json.loads(fns or "[]"))
        except ValueError:
            n = 0
        out.append({"class": name, "methods": n})
    return out


async def get_source(db_path: str, executable: str, class_name: str, function_name: Optional[str]) -> list[dict]:
    """Stored decompilation. No function_name -> whole-class body ('<class>') if present."""
    fn = function_name or "<class>"
    async with _ro(db_path) as db:
        async with db.execute(
            """SELECT FunctionName, ParentClass, DecompilationCode, Origin FROM Functions
               WHERE ExecutableName=? AND ParentClass=? AND FunctionName=?""",
            (executable, class_name, fn),
        ) as cur:
            rows = await cur.fetchall()
        if not rows and function_name is None:
            # Ghidra/iOS rows have no '<class>' body: fall back to the class's functions.
            async with db.execute(
                """SELECT FunctionName, ParentClass, DecompilationCode, Origin FROM Functions
                   WHERE ExecutableName=? AND ParentClass=? ORDER BY FunctionName LIMIT 50""",
                (executable, class_name),
            ) as cur:
                rows = await cur.fetchall()
    return [{"function": r[0], "class": r[1], "code": r[2] or "", "origin": r[3]} for r in rows]


async def search_code(db_path: str, executable: str, query: str, limit: int) -> list[dict]:
    limit = max(1, min(limit, 50))
    async with _ro(db_path) as db:
        async with db.execute(
            """SELECT FunctionName, ParentClass, DecompilationCode, Origin FROM Functions
               WHERE ExecutableName=? AND DecompilationCode LIKE ? ESCAPE '\\'
               ORDER BY ParentClass, FunctionName LIMIT ?""",
            (executable, _like(query), limit),
        ) as cur:
            rows = await cur.fetchall()
    out = []
    needle = query.lower()
    for fn, cls, code, origin in rows:
        i = (code or "").lower().find(needle)
        snippet = (code or "")[max(0, i - 80): i + len(query) + 80] if i >= 0 else ""
        out.append({"class": cls, "function": fn, "origin": origin, "snippet": snippet})
    return out


async def search_strings(db_path: str, executable: str, query: str, limit: int) -> list[dict]:
    limit = max(1, min(limit, 100))
    async with _ro(db_path) as db:
        async with db.execute(
            """SELECT address, value, segment, label FROM MachoStrings
               WHERE ExecutableName=? AND value LIKE ? ESCAPE '\\' ORDER BY rowid LIMIT ?""",
            (executable, _like(query), limit),
        ) as cur:
            rows = await cur.fetchall()
    return [{"address": r[0], "value": r[1], "segment": r[2], "label": r[3]} for r in rows]


async def get_references(db_path: str, executable: str, function: str, direction: str) -> list[dict]:
    """Call-graph edges; table is only populated by Ghidra ingest (empty on JADX/ASC)."""
    col, other = ("targetFunction", "source") if direction == "callers" else ("sourceFunction", "target")
    async with _ro(db_path) as db:
        async with db.execute(
            f"""SELECT {other}Class, {other}Function, lineNumber FROM FunctionReferences
                WHERE ExecutableName=? AND {col}=? LIMIT 100""",
            (executable, function),
        ) as cur:
            rows = await cur.fetchall()
    return [{"class": r[0], "function": r[1], "line": r[2]} for r in rows]


async def has_references(db_path: str) -> bool:
    async with _ro(db_path) as db:
        async with db.execute("SELECT 1 FROM FunctionReferences LIMIT 1") as cur:
            return await cur.fetchone() is not None


async def origin_counts(db_path: str, executable: str) -> dict:
    async with _ro(db_path) as db:
        async with db.execute(
            "SELECT COALESCE(Origin,'GHIDRA'), COUNT(*) FROM Functions WHERE ExecutableName=? GROUP BY 1",
            (executable,),
        ) as cur:
            return {r[0]: r[1] for r in await cur.fetchall()}


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SUPPRESSED = ("false_positive", "fixed")


async def get_vulnerabilities_brief(db_path: str, executable: str) -> list[dict]:
    """Raw finding rows for the assistant. Strictly read-only: never runs the triage-column migration.
    Includes `id` — the only writable identifier apply_triage() accepts — so the assistant can act on a
    specific occurrence it just read about without ever having to guess or infer a row id."""
    async with _ro(db_path) as db:
        async with db.execute("PRAGMA table_info(Vulnerabilities)") as cur:
            cols = {r[1] for r in await cur.fetchall()}
        sel = lambda c, default: c if c in cols else default  # noqa: E731
        async with db.execute(
            f"""SELECT id, RuleId, Title, Category, Severity, CvssScore, Cwe, AffectedType, AffectedName, Evidence,
                       EvidenceLocation, COALESCE({sel('Status', 'NULL')}, 'open'), {sel('OverrideSeverity', 'NULL')},
                       {sel('OverrideCvssScore', 'NULL')}
                FROM Vulnerabilities WHERE ExecutableName=?""", (executable,)) as cur:
            rows = await cur.fetchall()
    keys = ("id", "rule_id", "title", "category", "severity", "cvss", "cwe", "affected_type", "affected_name",
            "evidence", "evidence_location", "status", "override_severity", "override_cvss")
    return [dict(zip(keys, r)) for r in rows]


def group_issues(rows: list[dict]) -> list[dict]:
    """Same grouping as the Vulnerabilities tab: one issue per RuleId, effective (override) severity/CVSS,
    `hits` = number of occurrences. Active issues first, then by severity. Each `evidence` entry carries
    its own `id` (the specific row apply_triage()/propose_finding's "don't duplicate this" check need) —
    the representative's `id` alone isn't enough once a rule_id has more than one occurrence, since a
    human/assistant may need to act on one that ISN'T the representative."""
    groups: dict[str, list[dict]] = {}
    for i, r in enumerate(rows):
        groups.setdefault(r["rule_id"] or f"__row_{i}", []).append(r)
    out = []
    for key, rs in groups.items():
        def sev(r):
            return (r["override_severity"] or r["severity"] or "INFO").upper()
        active = [r for r in rs if (r["status"] or "open").lower() not in _SUPPRESSED] or rs
        rep = min(active, key=lambda r: _SEV_ORDER.get(sev(r), 5))
        cvss = rep["override_cvss"] if rep["override_cvss"] is not None else rep["cvss"]
        out.append({
            "rule_id": None if key.startswith("__row_") else key, "title": rep["title"],
            "severity": sev(rep), "cvss": cvss, "cwe": rep["cwe"], "category": rep["category"],
            "status": (rep["status"] or "open").lower(), "hits": len(rs), "id": rep["id"],
            "evidence": [{"id": r["id"], "where": r["affected_name"], "evidence": (r["evidence"] or "")[:200]}
                        for r in rs[:5]],
        })
    out.sort(key=lambda g: (g["status"] in _SUPPRESSED, _SEV_ORDER.get(g["severity"], 5), -(g["cvss"] or 0)))
    return out


# ── read-only helpers: assessments and manifest/config for the assistant ─────

async def _has_table(db, name: str) -> bool:
    async with db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)) as cur:
        return await cur.fetchone() is not None


async def get_assessments_brief(db_path: str, executable: str) -> Optional[list[dict]]:
    """Controls inventory, or None when the scan never ran the Assessment (table absent: older DBs, --no-assessment)."""
    async with _ro(db_path) as db:
        if not await _has_table(db, "Assessments"):
            return None
        async with db.execute(
            """SELECT ControlId, Title, Category, Status, Confidence, Evidence, Detail
               FROM Assessments WHERE ExecutableName=? ORDER BY Category, ControlId""", (executable,)) as cur:
            rows = await cur.fetchall()
    keys = ("control_id", "title", "category", "status", "confidence", "evidence", "detail")
    return [dict(zip(keys, r)) for r in rows]


async def resource_type_counts(db_path: str) -> dict:
    async with _ro(db_path) as db:
        async with db.execute("SELECT type, COUNT(*) FROM ResourceStrings GROUP BY type") as cur:
            return {r[0]: r[1] for r in await cur.fetchall()}


async def get_resources_by_type(db_path: str, types: list[str], query: str, limit: int, offset: int) -> tuple[int, list[dict]]:
    """(total matching, one page) of ResourceStrings rows, optionally scoped to `types` (empty list
    = no type filter, i.e. every resource) and an optional substring filter on value."""
    limit = max(1, min(limit, 200))
    conds, args = [], []
    if types:
        conds.append(f"type IN ({','.join('?' * len(types))})")
        args += types
    if query:
        conds.append("value LIKE ? ESCAPE '\\'")
        args.append(_like(query))
    where = " AND ".join(conds) if conds else "1=1"
    async with _ro(db_path) as db:
        async with db.execute(f"SELECT COUNT(*) FROM ResourceStrings WHERE {where}", args) as cur:
            total = (await cur.fetchone())[0]
        async with db.execute(
            f"SELECT resourceId, value, type FROM ResourceStrings WHERE {where} ORDER BY id LIMIT ? OFFSET ?",
            [*args, limit, max(offset, 0)]) as cur:
            rows = await cur.fetchall()
    return total, [{"id": r[0], "value": r[1], "type": r[2]} for r in rows]


async def get_resources_page(db_path: str, type_: Optional[str], query: Optional[str],
                              page: int, size: int) -> ResourcePage:
    """One stable, one-based page of ResourceStrings (optionally one `type`, optional substring
    filter on value) for Decompiled › Resources, mirroring get_strings_page's shape."""
    page = max(page, 1)
    size = max(10, min(size, 200))
    offset = (page - 1) * size
    types = [type_] if type_ else []
    total, rows = await get_resources_by_type(db_path, types, (query or "").strip(), size, offset)
    items = [ResourceItem(resource_id=r["id"], value=r["value"], type=r["type"]) for r in rows]
    pages = (total + size - 1) // size if total else 0
    return ResourcePage(items=items, total=total, page=page, size=size, pages=pages,
                         type_counts=await resource_type_counts(db_path))


async def iter_function_code(db_path: str, executable: str):
    """Yield (class, function, code) for every function that has decompiled code, class by class."""
    async with _ro(db_path) as db:
        async with db.execute(
            """SELECT ParentClass, FunctionName, DecompilationCode FROM Functions
               WHERE ExecutableName=? AND DecompilationCode IS NOT NULL AND DecompilationCode != ''
               ORDER BY ParentClass, FunctionName""", (executable,)) as cur:
            async for cls, fn, code in cur:
                yield cls, fn, code


async def get_entry_points_ro(db_path: str, executable: str) -> list[dict]:
    async with _ro(db_path) as db:
        async with db.execute(
            "SELECT ClassName, FunctionName FROM EntryPoints WHERE ExecutableName=? ORDER BY ClassName, FunctionName",
            (executable,)) as cur:
            rows = await cur.fetchall()
    return [{"class": r[0], "function": r[1]} for r in rows]


# ── read-only helper: hook-target candidates for the assistant's recommend_hook_targets tool ─────

# VulnerabilityCatalog/AndroidVulnerabilityCatalog Category -> offensive_phases bucket (see main.py's
# offensive kit, which uses the same bucket names to pick a phase folder).
_VULN_CATEGORY_BUCKET = {"NETWORK": "SSL_PINNING", "RESILIENCE": "ROOT_DETECTION", "CRYPTO": "CRYPTO", "AUTH": "BIOMETRIC"}

# AssessmentCatalog control id -> bucket, restricted to controls a pentest hook target would actually bypass
# (not e.g. ASSESS-PIE/ASSESS-FLAG-SECURE, which aren't hookable bypass targets).
_ASSESS_CONTROL_BUCKET = {
    "ASSESS-ROOT-DETECTION": "ROOT_DETECTION", "ASSESS-JAILBREAK-DETECTION": "JAILBREAK",
    "ASSESS-FRIDA-DETECTION": "ROOT_DETECTION", "ASSESS-ANTIDEBUG": "ROOT_DETECTION",
    "ASSESS-DEBUG-DETECTION": "ROOT_DETECTION", "ASSESS-EMULATOR-DETECTION": "ROOT_DETECTION",
    "ASSESS-SSL-PINNING": "SSL_PINNING", "ASSESS-BIOMETRIC": "BIOMETRIC",
    "ASSESS-KEYCHAIN": "CRYPTO", "ASSESS-KEYSTORE": "CRYPTO",
}


async def get_candidate_symbols(db_path: str, executable: str) -> list[dict]:
    """Bypass-relevant candidates for recommend_hook_targets: Vulnerabilities rows in a hook-relevant
    category (symbol known when AffectedType=='FUNCTION', via EvidenceLocation='Class.function'), plus
    PRESENT/PARTIAL Assessment controls (symbol unknown: the scanner only recorded matched text)."""
    out: list[dict] = []
    for r in await get_vulnerabilities_brief(db_path, executable):
        bucket = _VULN_CATEGORY_BUCKET.get((r["category"] or "").upper())
        if not bucket or (r["status"] or "open").lower() in _SUPPRESSED:
            continue
        has_symbol = r["affected_type"] == "FUNCTION" and bool(r["evidence_location"])
        cls, _, fn = (r["evidence_location"] or "").rpartition(".")
        out.append({
            "symbol": fn if has_symbol else None, "class": cls if has_symbol else None, "bucket": bucket,
            "severity": r["severity"], "rule_id": r["rule_id"], "evidence": (r["evidence"] or "")[:200],
            "source": "vulnerability", "has_symbol": has_symbol,
        })
    rows = await get_assessments_brief(db_path, executable)
    for a in rows or []:
        bucket = _ASSESS_CONTROL_BUCKET.get(a["control_id"])
        if not bucket or a["status"] not in ("PRESENT", "PARTIAL"):
            continue
        out.append({
            "symbol": None, "class": None, "bucket": bucket, "severity": None, "rule_id": a["control_id"],
            "evidence": (a["evidence"] or "")[:200], "source": "assessment", "has_symbol": False,
        })
    return out
