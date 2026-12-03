# Verdict overrides and verdict history (D3)

A dynamic verdict is computed per rule when a session is finalized. A reviewer can disagree: the probe matched a
library the app never uses, or an INCONCLUSIVE rule was checked by hand. An **override** records the reviewer's
verdict for one rule of one scan, with a reason. It never changes triage (Status, severity overrides, AI Fix), and
the session's own verdict is kept: both are shown.

The **history** of a rule lists every finalized session's verdict for it and every override, newest first.

## Storage (dynamic.sqlite, schema v6)

```sql
CREATE TABLE IF NOT EXISTS dyn_verdict_overrides (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,                       -- the static rule id (MASTG-TEST-0232), never the DYN- id
  verdict TEXT CHECK (verdict IN ('CONFIRMED', 'REFUTED', 'NOT_REPRODUCED', 'INCONCLUSIVE')),  -- NULL: cleared
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,                         -- as the session consent records it (api-key, or the key label)
  created_at INTEGER NOT NULL                  -- unix seconds
);
CREATE INDEX IF NOT EXISTS dyn_verdict_overrides_rule ON dyn_verdict_overrides(rule_id, id);
```

Append-only: setting and clearing both add a row. The current override of a rule is its last row, when that row's
verdict is not NULL. Migration from v5 creates the table; nothing else changes.

## Effective verdict

`effective = current override verdict if any, else the latest finalized session verdict for the rule`.

- Setting or clearing an override updates the scan's Vulnerabilities rows for the rule (the static rows with that
  RuleId and the `DYN-<rule>` row, if any): `DynVerdict` = the effective verdict (NULL when cleared and no session
  ever decided the rule), and `DynEvidenceRef` keeps its session fields and gains
  `"override": {"verdict", "reason", "actor", "at", "session_verdict"}` (removed on clear).
- Finalize still stores the session's verdicts in `dyn_verdicts` as today, but where an override exists it writes
  the override as `DynVerdict` and keeps `override` in `DynEvidenceRef`, with `session_verdict` = the new session's.
- An override to CONFIRMED does not create a `DYN-` row for a rule that has no static row (the reviewer can add a
  finding through the existing AI Assistant path instead); it is still stored and shown in the history.
- `dynamic_summary.json` verdict entries gain `"override": {...}` or `null`, and a verdict that exists only as an
  override (no session decided the rule) is listed with `"session_verdict": null`. The report template shows an
  override as "Overridden by reviewer: <verdict> (session: <session verdict or none>) — <reason>". SARIF
  `properties.dynamicVerdict` is the effective verdict; `properties.dynamicVerdictOverride` holds the override object
  when there is one. Report template version 14 (Java `HtmlReporter.TEMPLATE_VERSION` and Python
  `_HTML_REPORT_TEMPLATE_VERSION`).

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
- Regenerates the report (like finalize does) and returns `report_regenerated: bool` too.

`GET /api/v1/scans/{scan_id}/dynamic/overrides` → `[{"rule_id", "verdict", "reason", "actor", "at"}]`, current
overrides only.

`GET /api/v1/scans/{scan_id}/dynamic/history?rule_id=MASTG-TEST-0232` →

```json
{"rule_id": "MASTG-TEST-0232", "effective": "REFUTED",
 "override": {"verdict": "REFUTED", "reason": "...", "actor": "api-key", "at": 1796260000},
 "entries": [
   {"kind": "override", "at": 1796260000, "verdict": "REFUTED", "reason": "...", "actor": "api-key"},
   {"kind": "session", "at": 1796250000, "session_id": "ccd35af6...", "device_label": "Xiaomi 2410FPCC5G",
    "mode": "manual", "verdict": "CONFIRMED", "confidence": "HIGH", "reason": "2 event(s) matched...",
    "evidence_count": 2, "occurrences": {"total": 1, "attributable": 1, "triggered": 1}}
 ]}
```

`at` of a session entry is the session's `finished_at` (else `created_at`). A clear is an `override` entry with
`verdict: null`. A `rule_id` that nothing decided returns `effective: null` and no entries (not 404). Without `rule_id`: `{"rules": [{rule_id,
effective, override, sessions: <count>, last_session_verdict}]}` for every rule that has a session verdict or an
override, for the scan's Dynamic tab.

## UI

- Vulnerabilities card, Dynamic verification panel:
  - a **Override** button (and **Change / Clear override** when one exists) opening an in-app dialog (uiDialog):
    verdict choice (four radio options with one-line meanings), reason (required, 10–500), and a note that triage is
    not changed;
  - when overridden: the chip shows the effective verdict with an "Overridden" marker, and a line "Session said
    <verdict> · overridden by <actor> on <date>: <reason>";
  - a **History** toggle listing the rule's entries (session rows link to Open session; override rows show reason and
    actor), loaded from the history API.
- The "All dynamic verdicts" filter matches the effective verdict, plus an "Overridden" option.
- Scan › Dynamic: a "Verdicts" card listing every rule from the history summary (effective verdict, sessions count,
  overridden marker), each expandable to its history.
- Session console side list: when a rule is overridden, show "Overridden: <verdict>" under the session verdict.
