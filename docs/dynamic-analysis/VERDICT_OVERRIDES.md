# Verdict overrides and verdict history (D3)

A dynamic verdict is computed per rule when a session is finalized. A reviewer can disagree: the probe matched a
library the app never uses, or an INCONCLUSIVE rule was checked by hand. An **override** records the reviewer's
verdict for one rule of one scan, with a reason. It never changes triage (Status, severity overrides, AI Fix), and
the session's own verdict is kept: both are shown.

The **history** of a rule lists every finalized session's verdict for it and every override, newest first. A network
rule (DYN-NET-CLEARTEXT / -CREDS / -URLSECRET) has no session verdict; its history lists the finalized sessions whose
traffic showed it instead (see "Network observations" below).

## Storage (dynamic.sqlite, schema v6)

```sql
CREATE TABLE IF NOT EXISTS dyn_verdict_overrides (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,                       -- the static rule id (MASTG-TEST-0232), never the DYN- id
  verdict TEXT CHECK (verdict IN ('CONFIRMED', 'REFUTED', 'NOT_REPRODUCED', 'INCONCLUSIVE')),  -- NULL: cleared
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,                         -- as the session consent records it (see "Actor" below)
  created_at INTEGER NOT NULL                  -- unix seconds
);
CREATE INDEX IF NOT EXISTS dyn_verdict_overrides_rule ON dyn_verdict_overrides(rule_id, id);
```

Append-only: setting and clearing both add a row. The current override of a rule is its last row, when that row's
verdict is not NULL. Migration from v5 creates the table; nothing else changes.

## Effective verdict

`effective = current override verdict if any, else the session verdict that speaks for the rule` (next section).

## Which session speaks for a rule

Every finalized session keeps its own verdicts in `dyn_verdicts`, and the history lists all of them. One of them
speaks for the rule: it is the session verdict on the rule's rows, in `dynamic_summary.json`, in the report and in
`effective`.

- A verdict **decides** the rule when it is CONFIRMED or REFUTED (an observation, from any finished session), or
  NOT_REPRODUCED from a session that ended normally (`done`). A session that ended in `error` stopped early, so its
  silence is not evidence. INCONCLUSIVE never decides: it is the session saying it could not tell.
- The speaking verdict is the one from the **last finalized session that decided the rule**; when no session decided
  it, the last finalized session's (INCONCLUSIVE, or a NOT_REPRODUCED from a failed session).

So a session that failed while the app was starting (no events, every rule INCONCLUSIVE) and was finalized after a
session that confirmed rules does not hide those confirmations: finalize stores its INCONCLUSIVE rows, the history
and `last_session_verdict` show them, but it does not rewrite the rows of a rule an earlier session decided, and the
summary entry for that rule carries the deciding session's `session_id`, `confidence`, `reason`, `evidence_events`
and `occurrences`. A later decided verdict still replaces an earlier one (a guided session's NOT_REPRODUCED after a
CONFIRMED is the newer decision; an override is how a reviewer says the confirmation stands).

`GET .../history` rule lines carry `session_id` (the speaking session, or null), and history `session` entries carry
the session's `state`.

Rows written before this rule existed keep what they had until the next finalize or override on the scan;
finalizing the deciding session again puts its verdict back on them.

- Setting or clearing an override updates the scan's Vulnerabilities rows for the rule (the static rows with that
  RuleId and the `DYN-<rule>` row, if any): `DynVerdict` = the effective verdict (NULL when cleared and no session
  ever decided the rule), and `DynEvidenceRef` keeps its session fields and gains
  `"override": {"verdict", "reason", "actor", "at", "session_verdict", "session_id"}` (removed on clear).
  `session_verdict` and `session_id` are the row's own session (its `DynSessionId`); see "session_verdict on DYN-
  rows" below.
- Finalize still stores the session's verdicts in `dyn_verdicts` as today, but where an override exists it writes
  the override as `DynVerdict` and keeps `override` in `DynEvidenceRef`, with `session_verdict` = the new session's.
- An override to CONFIRMED does not create a `DYN-` row for a rule that has no static row (the reviewer can add a
  finding through the existing AI Assistant path instead); it is still stored and shown in the history.
- `dynamic_summary.json` verdict entries gain `"override": {...}` or `null`, `session_verdict` and `session_id` (the
  latest finalized session that decided the rule), and a verdict that exists only as an override (no session decided
  the rule) is listed with `"session_verdict": null, "session_id": null`. The report template shows an
  override as "Overridden by reviewer: <verdict> (session: <session verdict or none>) — <reason>". SARIF
  `properties.dynamicVerdict` is the effective verdict; `properties.dynamicVerdictOverride` holds the override object
  when there is one. Report template version 14 (Java `HtmlReporter.TEMPLATE_VERSION` and Python
  `_HTML_REPORT_TEMPLATE_VERSION`).

## session_verdict on DYN- rows

A rule's verdict has two readers that can name different sessions, and each says which one:

- **The rule** (history, `effective` in API replies, `dynamic_summary.json` entries and so the report table): the
  session that speaks for the rule (see above). Summary entries carry its `session_id`.
- **A row** (`Vulnerabilities.DynVerdict`, `DynEvidenceRef.override.session_verdict` / `.session_id`): the session
  that last wrote that row, its `DynSessionId`.

For static rows the two are always the same session: finalize rewrites a rule's static rows only when the session
being finalized is the one that speaks for the rule. A `DYN-<rule>` row is different. Only a session that CONFIRMED
the rule (and found no static row) creates or refreshes it; a later session does not touch it, because the row
records a run that did observe the behavior. While the later sessions are INCONCLUSIVE the confirmation still speaks
for the rule, so the row and the summary agree. They differ only after a later session decides otherwise (a guided
NOT_REPRODUCED, or a REFUTED). After session A confirmed and session B then decided NOT_REPRODUCED:

| | session_verdict | session_id | effective without override |
|---|---|---|---|
| `DYN-<rule>` row (`override` object, `DynVerdict`) | CONFIRMED | A | CONFIRMED |
| summary entry, history, API `effective` | NOT_REPRODUCED | B | NOT_REPRODUCED |

Clearing an override puts the DYN- row back on its own CONFIRMED and the rule (summary, history) back on its
speaking session's verdict. A reviewer who decides the observation does not stand sets an override; the row is never
deleted.

## Actor

The auth layer has a single API key and no user names, so the actor is the key's fingerprint: `api-key:` and the
first 8 hex digits of the SHA-256 of `API_KEY`. It tells keys apart after a rotation and never reveals the key. A
server without `API_KEY` records `unauthenticated`. Session consent (`consent.actor`) and overrides use the same
value. Rows written before this say `api-key` and are shown as they are.

## Report from an older CLI jar

The web service re-renders the report with `cli/target/malimite-cli.jar`. A jar whose report template is older than
the web service's (`scanner.HTML_REPORT_TEMPLATE_VERSION`, read from the report's `malimite-report-template` meta tag)
writes a report without the override lines and never says so. The web service checks the written report and returns
`report_warning` (text, or null) from `POST .../overrides`, `POST .../finalize` and `GET /api/v1/scans/{id}`; the UI
shows it next to the Override actions and in the Vulnerabilities toolbar.

## API (API key, like every other /api/v1 route; 404 while dynamic is disabled)

`POST /api/v1/scans/{scan_id}/dynamic/overrides`

```json
{"rule_id": "MASTG-TEST-0232", "verdict": "REFUTED", "reason": "The ECB call is in an unused SDK path."}
```

- `rule_id`: `^[A-Z][A-Za-z0-9-]{2,63}$` (a `DYN-` prefix is stripped; later characters may be lower case, as in
  `MASTG-TEST-0324b`).
- `verdict`: one of the four, or `null` to clear.
- `reason`: 10–500 characters, required for set and clear.
- 201 → `{"override": {"rule_id", "verdict", "reason", "actor", "at"}, "effective": "<verdict or null>"}`.
- 404 when the scan has no finding and no session verdict for that rule; 409 when clearing a rule that has no
  current override.
- Regenerates the report (like finalize does) and returns `report_regenerated: bool` and `report_warning` too.

`GET /api/v1/scans/{scan_id}/dynamic/overrides` → `[{"rule_id", "verdict", "reason", "actor", "at"}]`, current
overrides only.

`GET /api/v1/scans/{scan_id}/dynamic/history?rule_id=MASTG-TEST-0232` →

```json
{"rule_id": "MASTG-TEST-0232", "effective": "REFUTED",
 "override": {"verdict": "REFUTED", "reason": "...", "actor": "api-key:3f9a1c2e", "at": 1796260000},
 "entries": [
   {"kind": "override", "at": 1796260000, "verdict": "REFUTED", "reason": "...", "actor": "api-key:3f9a1c2e"},
   {"kind": "session", "at": 1796250000, "session_id": "ccd35af6...", "device_label": "Xiaomi 2410FPCC5G",
    "mode": "manual", "verdict": "CONFIRMED", "confidence": "HIGH", "reason": "2 event(s) matched...",
    "evidence_count": 2, "occurrences": {"total": 1, "attributable": 1, "triggered": 1}}
 ]}
```

A network rule's history (`rule_id=NET-CLEARTEXT`, or `DYN-NET-CLEARTEXT`) has `network` entries instead of
`session` ones:

```json
{"kind": "network", "at": 1796250000, "session_id": "ccd35af6...", "device_label": "Xiaomi 2410FPCC5G",
 "mode": "manual", "flow_count": 3, "hosts": ["api.example.com"]}
```

`at` of a session or network entry is the session's `finished_at` (else `created_at`). A clear is an `override` entry with
`verdict: null`. A `rule_id` that nothing decided returns `effective: null` and no entries (not 404). Without `rule_id`: `{"rules": [{rule_id,
effective, override, sessions: <count>, last_session_verdict}]}` for every rule that has a session verdict or an
override, for the scan's Dynamic tab.

## Network observations (dynamic.sqlite, schema v8)

Network findings come from the session's flows (`flows.analyze`), not from probe verdicts, so `dyn_verdicts` has no
row for them. Finalize records, per session and network rule, how many flows showed it and to which hosts:

```sql
CREATE TABLE IF NOT EXISTS dyn_network_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,       -- the base rule (NET-CLEARTEXT), never the DYN- id, like overrides and evidence
  flow_count INTEGER NOT NULL, -- every flow that showed it (the finding's evidence list is capped at 20)
  hosts_json TEXT NOT NULL     -- sorted JSON array of hosts
);
```

Add-only: a store migrates on its next write (finalize, an override, a mark), and reads of an older store see no
observations. Re-finalizing a session replaces its rows. Sessions finalized before v8 are not back-filled.

## UI

- Vulnerabilities card, Dynamic verification panel:
  - a **Override** button (and **Change / Clear override** when one exists) opening an in-app dialog (uiDialog):
    verdict choice (four radio options with one-line meanings), reason (required, 10–500), and a note that triage is
    not changed;
  - when overridden: the chip shows the effective verdict with an "Overridden" marker, and a line "Session said
    <verdict> · overridden by <actor> on <date>: <reason>";
  - a **History** toggle listing the rule's entries (session rows link to Open session; override rows show reason and
    actor; a network rule's "Observed in traffic" rows show session, device, mode, flow count and hosts), loaded from
    the history API.
- The "All dynamic verdicts" filter matches the effective verdict, plus an "Overridden" option.
- Scan › Dynamic: a "Verdicts" card listing every rule from the history summary (effective verdict, sessions count,
  overridden marker), each expandable to its history.
- Session console side list: when a rule is overridden, show "Overridden: <verdict>" under the session verdict.
