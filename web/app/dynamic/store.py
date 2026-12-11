"""dynamic.sqlite: the per-scan store owned by the web service (PLAN.md 3.1).

Created lazily, the first time a session is started for a scan, so a scan that never uses
dynamic analysis never gets the file. Tables are created with IF NOT EXISTS; PRAGMA user_version
records the schema version for future migrations. The agent tables (agent_runs, agent_actions)
are not here yet: they arrive with D4a.
"""
from pathlib import Path

import aiosqlite

DYNAMIC_DB_NAME = "dynamic.sqlite"
DYNAMIC_SCHEMA_VERSION = 12

_DDL = """
CREATE TABLE IF NOT EXISTS dyn_sessions (
  session_id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  runner_id TEXT,
  device_id TEXT,
  device_label TEXT,
  platform TEXT CHECK (platform IN ('ANDROID', 'IOS')),
  state TEXT NOT NULL CHECK (state IN
    ('created','preparing','running','paused','stopping','done','error','aborted','device_lost')),
  mode TEXT CHECK (mode IN ('manual', 'guided', 'automated')),
  package TEXT,
  app_version TEXT,
  build_sha256 TEXT,
  static_engine TEXT,
  probes_json TEXT,
  options_json TEXT,
  consent_json TEXT,
  checklist_json TEXT,
  created_at INTEGER,
  started_at INTEGER,
  finished_at INTEGER,
  error TEXT,
  agent_mode TEXT CHECK (agent_mode IN ('plan', 'ask', 'accept', 'bypass')),
  ci_pipeline_url TEXT,
  ci_commit_sha TEXT,
  ci_triggered_by TEXT
);

CREATE TABLE IF NOT EXISTS dyn_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL REFERENCES dyn_sessions(session_id),
  seq INTEGER NOT NULL,
  ts_ms INTEGER NOT NULL,
  source TEXT NOT NULL,
  kind TEXT NOT NULL,
  probe_id TEXT,
  severity_hint TEXT,
  thread TEXT,
  stack_json TEXT,
  data_json TEXT,
  redacted INTEGER NOT NULL DEFAULT 1,
  UNIQUE (session_id, seq)
);
CREATE INDEX IF NOT EXISTS dyn_events_kind ON dyn_events (session_id, kind);
CREATE INDEX IF NOT EXISTS dyn_events_ts ON dyn_events (session_id, ts_ms);

CREATE TABLE IF NOT EXISTS dyn_flows (
  flow_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES dyn_sessions(session_id),
  seq INTEGER NOT NULL,
  ts_ms INTEGER NOT NULL,
  method TEXT,
  scheme TEXT,
  host TEXT,
  port INTEGER,
  path TEXT,
  status INTEGER,
  req_headers_json TEXT,
  req_body_ref TEXT,
  resp_headers_json TEXT,
  resp_body_ref TEXT,
  tls_pinned INTEGER,
  cleartext INTEGER,
  query TEXT,
  flags_json TEXT,
  size_req INTEGER,
  size_resp INTEGER,
  redacted INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS dyn_flows_session ON dyn_flows (session_id, seq);

CREATE TABLE IF NOT EXISTS dyn_artifacts (
  artifact_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES dyn_sessions(session_id),
  kind TEXT NOT NULL,
  path TEXT NOT NULL,
  sha256 TEXT,
  size INTEGER,
  ts_ms INTEGER
);

CREATE TABLE IF NOT EXISTS dyn_verdicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL REFERENCES dyn_sessions(session_id),
  vuln_id INTEGER,
  rule_id TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK (verdict IN
    ('CONFIRMED', 'REFUTED', 'NOT_REPRODUCED', 'INCONCLUSIVE', 'NOT_TESTED')),
  reason TEXT,
  evidence_refs_json TEXT,
  confidence TEXT CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
  occurrences_json TEXT  -- CONFIRMED only: {total, attributable, triggered, by_vuln: {id: occurrence}}
);

-- A reviewer's verdict for one rule of the scan (docs/dynamic-analysis/VERDICT_OVERRIDES.md). Append-only: a set and
-- a clear (verdict NULL) both add a row; the rule's current override is its last row when that verdict is not NULL.
CREATE TABLE IF NOT EXISTS dyn_verdict_overrides (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,
  verdict TEXT CHECK (verdict IN ('CONFIRMED', 'REFUTED', 'NOT_REPRODUCED', 'INCONCLUSIVE')),
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS dyn_verdict_overrides_rule ON dyn_verdict_overrides(rule_id, id);

-- A reviewer attaches one captured flow to a rule as evidence (schema v7). Add-only. Marking never changes a
-- verdict; it records why a flow matters. Unmarking deletes the row. One mark per (rule_id, flow_id).
CREATE TABLE IF NOT EXISTS dyn_flow_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,
  flow_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  note TEXT,
  actor TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (rule_id, flow_id)
);
CREATE INDEX IF NOT EXISTS dyn_flow_evidence_rule ON dyn_flow_evidence(rule_id);

-- What a finalized session's traffic showed for each network rule (schema v8). Add-only. Network findings
-- (DYN-NET-*) are not session verdicts, so this is how the rule history lists the sessions that observed them.
-- rule_id is the base rule (NET-CLEARTEXT, without DYN-), like overrides and evidence. Finalize rewrites a
-- session's rows.
CREATE TABLE IF NOT EXISTS dyn_network_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  flow_count INTEGER NOT NULL,
  hosts_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS dyn_network_observations_rule ON dyn_network_observations(rule_id);

-- Append-only audit log of every dynamic tool call the AI Assistant made (PLAN.md 7.1 floor 8).
-- One row per decision, written whether the tool ran or not, so a denial is as visible as an action.
CREATE TABLE IF NOT EXISTS dyn_agent_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  chat_session_id TEXT NOT NULL,
  -- The chat session whose shared budget this action spends: the orchestrator's, for a sub-agent's
  -- own transcript too (PLAN.md 7.3 — the budget is per session, not per agent). NULL on rows
  -- written before D4c, which is why every read COALESCEs it onto chat_session_id.
  root_session_id TEXT,
  session_id TEXT,
  tool TEXT NOT NULL,
  tier TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  mode TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allow', 'ask', 'deny')),
  reason TEXT,
  approver TEXT,
  agent_id TEXT,
  provider TEXT,
  model TEXT
);
CREATE INDEX IF NOT EXISTS dyn_agent_actions_chat ON dyn_agent_actions (chat_session_id, id);

-- Probe drafts the assistant wrote (dynamic_propose_probe). A draft never runs: it is stored for a
-- human to read in the Probe Library and approve into the user catalog, which is what pins its hash.
CREATE TABLE IF NOT EXISTS dyn_probe_drafts (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  chat_session_id TEXT,
  probe_id TEXT NOT NULL,
  platform TEXT NOT NULL,
  title TEXT NOT NULL,
  rationale TEXT,
  manifest_yaml TEXT NOT NULL,
  script TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft', 'approved', 'rejected')) DEFAULT 'draft',
  decided_at INTEGER,
  decided_by TEXT
);
"""


async def _allow_refuted(db: aiosqlite.Connection) -> None:
    """Version 2 scans have a dyn_verdicts CHECK without REFUTED. SQLite cannot alter a CHECK, so the table is
    rebuilt with the current definition and its rows copied, in one transaction."""
    async with db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='dyn_verdicts'") as cur:
        row = await cur.fetchone()
    if row is None or "'REFUTED'" in row[0]:
        return
    ddl = _DDL[_DDL.index("CREATE TABLE IF NOT EXISTS dyn_verdicts"):].split(";")[0]
    await db.execute("BEGIN")
    await db.execute("ALTER TABLE dyn_verdicts RENAME TO dyn_verdicts_v2")
    await db.execute(ddl)
    await db.execute("INSERT INTO dyn_verdicts SELECT * FROM dyn_verdicts_v2")
    await db.execute("DROP TABLE dyn_verdicts_v2")
    await db.commit()


async def _allow_bypass_mode(db: aiosqlite.Connection) -> None:
    """Scans from before D4d have a dyn_sessions CHECK without 'bypass'. SQLite cannot alter a
    CHECK, so the table is rebuilt with the current definition and its rows copied by name — by
    name, not SELECT *, because older databases got agent_mode and checklist_json from an ALTER and
    carry them in a different column order. Other tables reference dyn_sessions by name, and the
    rebuilt table keeps that name, so their foreign keys still resolve."""
    async with db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='dyn_sessions'") as cur:
        row = await cur.fetchone()
    if row is None or "'bypass'" in row[0]:
        return
    ddl = _DDL[_DDL.index("CREATE TABLE IF NOT EXISTS dyn_sessions"):].split(";")[0]
    cols = [line.strip().split()[0] for line in ddl.splitlines()[1:]
            if line.strip() and not line.strip().startswith((")", "('", "CHECK"))]
    async with db.execute("PRAGMA table_info(dyn_sessions)") as cur:
        have = {r[1] for r in await cur.fetchall()}
    names = ", ".join(c for c in cols if c in have)
    await db.execute("PRAGMA foreign_keys=off")
    await db.execute("BEGIN")
    await db.execute(ddl.replace("CREATE TABLE IF NOT EXISTS dyn_sessions",
                                 "CREATE TABLE dyn_sessions_new", 1))
    await db.execute(f"INSERT INTO dyn_sessions_new ({names}) SELECT {names} FROM dyn_sessions")
    await db.execute("DROP TABLE dyn_sessions")
    await db.execute("ALTER TABLE dyn_sessions_new RENAME TO dyn_sessions")
    await db.commit()
    await db.execute("PRAGMA foreign_keys=on")
    await db.executescript(_DDL)   # the indexes that went with the old table


def dynamic_db_path(scan_dir: Path) -> Path:
    return scan_dir / DYNAMIC_DB_NAME


async def migrated_db_path(scan_dir: Path) -> Path | None:
    """The scan's dynamic.sqlite, migrated to the current schema — or None when it has none yet.

    Read paths (the audit log, probe drafts, the agent mode) must not create a database for a scan
    that never ran a session, but they also cannot assume the columns of the version they were
    written against: a scan from an older release keeps its file until something writes to it. This
    migrates in place only when the file is actually behind, which costs one PRAGMA otherwise.
    """
    path = dynamic_db_path(scan_dir)
    if not path.exists():
        return None
    async with aiosqlite.connect(path) as db:
        async with db.execute("PRAGMA user_version") as cur:
            version = (await cur.fetchone())[0]
    if version < DYNAMIC_SCHEMA_VERSION:
        await ensure_dynamic_store(scan_dir)
    return path


async def ensure_dynamic_store(scan_dir: Path) -> Path:
    """Create dynamic.sqlite in scan_dir if needed and return its path. Idempotent."""
    path = dynamic_db_path(scan_dir)
    async with aiosqlite.connect(path) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.executescript(_DDL)
        # Version 1 scans created dyn_flows without these columns; add them in place.
        async with db.execute("PRAGMA table_info(dyn_flows)") as cur:
            have = {row[1] for row in await cur.fetchall()}
        for column in ("query", "flags_json"):
            if column not in have:
                await db.execute(f"ALTER TABLE dyn_flows ADD COLUMN {column} TEXT")
        # Version 3 scans have no guided-mode checklist on dyn_sessions.
        async with db.execute("PRAGMA table_info(dyn_sessions)") as cur:
            if "checklist_json" not in {row[1] for row in await cur.fetchall()}:
                await db.execute("ALTER TABLE dyn_sessions ADD COLUMN checklist_json TEXT")
        # Version 4 scans have no per-occurrence evidence. Added before the REFUTED rebuild, which copies SELECT *.
        async with db.execute("PRAGMA table_info(dyn_verdicts)") as cur:
            if "occurrences_json" not in {row[1] for row in await cur.fetchall()}:
                await db.execute("ALTER TABLE dyn_verdicts ADD COLUMN occurrences_json TEXT")
        # Version 8 scans have no per-session agent permission mode (D4a).
        async with db.execute("PRAGMA table_info(dyn_sessions)") as cur:
            if "agent_mode" not in {row[1] for row in await cur.fetchall()}:
                await db.execute("ALTER TABLE dyn_sessions ADD COLUMN agent_mode TEXT")
        # Version 9 scans have no agent definition / provider on the audit rows (D4b).
        async with db.execute("PRAGMA table_info(dyn_agent_actions)") as cur:
            have = {row[1] for row in await cur.fetchall()}
        for column in ("agent_id", "provider", "model", "root_session_id"):
            if column not in have:
                await db.execute(f"ALTER TABLE dyn_agent_actions ADD COLUMN {column} TEXT")
        await _allow_refuted(db)
        await _allow_bypass_mode(db)
        await db.execute(f"PRAGMA user_version={DYNAMIC_SCHEMA_VERSION}")
        await db.commit()
    return path
