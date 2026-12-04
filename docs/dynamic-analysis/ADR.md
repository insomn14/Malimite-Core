# Architecture decision records: Dynamic Analysis

Status: draft, internal. Decisions A1 to A9 come from PLAN.md section 2.1. D0 records them here
so the code can cite them. Each ADR is final once the user has reviewed it.

## ADR-001: Runner is a separate Python process that connects outbound

Status: Accepted (draft).

Context: `deploy/web.Dockerfile` has no adb or USB access, and port 7070 is bound to loopback.

Decision: `runner/` (package `malimite_runner`) runs on the host next to the device. It connects
outbound over WebSocket to `/api/v1/dynamic/runners/connect` with a per-runner token.

Consequences: no ports are opened on the device host, and the web container needs no
privileges. Runner and web communicate only through the protocol in PROTOCOL.md. The runner's
event validator is stdlib-only and must agree with the web model (see the cross-check tests).

Rejected: web calls adb directly (needs `--privileged` or USB passthrough in the container);
runner as an HTTP server (needs an open port and two-way auth).

## ADR-002: Frida is the instrumentation engine; mitmproxy handles traffic

Status: Accepted (draft).

Context: the repo already uses Frida (Offensive tab, `recommend_hook_targets`,
`offensive_phases.py`). mitmproxy has a Python addon API that makes streaming events simple.

Decision: Frida for runtime hooks. mitmproxy as an addon for HTTP(S) traffic.

Rejected: Xposed/LSPosed (Android only, needs Magisk); Burp (not scriptable headless);
Objection as a dependency (a wrapper that adds nothing).

## ADR-003: Separate `dynamic.sqlite` per scan, owned by the web service

Status: Accepted (draft).

Context: the Java `SqliteStore` owns the scan schema. Dynamic events arrive in volumes that
differ from findings and are written concurrently.

Decision: `scan_dir/<id>/dynamic.sqlite` in WAL mode, created lazily by
`web/app/dynamic/store.py`. Java does not read it.

Rejected: adding tables to the scan database. That couples Java and Python releases and invites
lock contention.

## ADR-004: Dynamic findings are ordinary `Vulnerabilities` rows with a `DYN-` RuleId

Status: Accepted (draft).

Context: triage, AI Fix, Auto Enhance, `--fail-on` and SARIF all work on `Vulnerabilities`.
Java derives a finding's source from the `RuleId` prefix, not from the `Source` column.

Decision: dynamic findings use `RuleId = DYN-<probe>-<n>` with `Source='dynamic'`. New nullable
columns `DynVerdict`, `DynSessionId` and `DynEvidenceRef` are added by a safe-add migration in
`db.py`, next to the triage columns (D0, done). `HtmlReporter` gets a `DYNAMIC` branch in D3.

Rejected: a separate findings table, which would duplicate the triage and report pipeline.

## ADR-005: Reports read `dynamic_summary.json`, not the dynamic database

Status: Accepted (draft).

Decision: Python exports `dynamic_summary.json` into the scan directory. `ReportRenderer` reads
that file, the same way it reads `scan.json`.

Rejected: Java opening `dynamic.sqlite` through JDBC, which adds a second database to Java.

## ADR-006: Probes are a manifest plus a script, with no free-form code

Status: Accepted (draft).

Decision: a probe is `probes/<platform>/<name>.yaml` plus `<name>.js`. The manifest is
validated against `schemas/probe-manifest-v1.schema.json`. Verdict rules are declarative and
interpreted by `correlate.py`. There is no `eval`.

Consequences: each probe maps to rules and controls, so the UI can filter probes and the
correlation can be audited. Probe scripts are pinned by hash in `dyn_sessions.probes_json`.

## ADR-007: No endpoint runs arbitrary shell or JavaScript on a device

Status: Accepted (draft).

Decision: the web service can only start registered, hash-pinned probes with validated
parameters. A prompt injection into the AI Assistant therefore cannot turn into code execution
on a device. A free-form REPL may come later as a separate "Advanced" mode with its own consent.

## ADR-008: SSE from web to browser, WebSocket from runner to web

Status: Accepted (draft).

Decision: the SPA already streams chat over SSE (`text/event-stream`), so the dynamic live
console uses SSE too, with `Last-Event-ID` for resume. The runner connection uses WebSocket,
because it must stay open and be bidirectional.

Rejected: WebSocket to the browser, which has no precedent in the codebase and needs a different
auth path.

## ADR-009: Android emulator first, then Android device, then iOS

Status: Accepted (draft). The user has not yet confirmed this order explicitly.

Context: emulators are reproducible and can run headless in CI. iOS needs a jailbroken device,
which CI cannot provide.

Decision: D1 to D4 target Android. D5 covers iOS. D6 (CI and automation) is in the backlog.

## ADR-010: One Frida script per session, with each probe wrapped

Status: Accepted (found in D1 testing).

Context: the first D1 design loaded one Frida script per probe. With two or more scripts in the
same app process, Android's app process died with `process-terminated` in every combination tried,
including two empty `Java.perform` scripts. One script containing several `Java.perform` blocks
ran cleanly. The probe helper is included once, and each probe body runs inside its own function
with its own `Malimite` instance (`probeId`, rate limit).

Consequences: a probe cannot be reloaded on its own while a session runs. That is acceptable for
D1, where probes are chosen at session start. Per-probe rate limits still apply.

## ADR-011: The web service sends probe source and the runner verifies it

Status: Accepted.

Context: a runner that loads probe code from its own disk can drift from what the web service
reviewed and recorded.

Decision: the start command carries each probe's `lib` and `body`. The session records the
SHA-256 of `lib + "\n" + body` at creation. The runner recomputes it before loading anything and
refuses the session on a mismatch. The runner has no probe catalog of its own.

Consequences: the session record proves exactly which code ran, and a stale runner cannot run
different probe code. Each start sends the full probe text, a few kilobytes per probe.

## Notes from D0

- The feature flag is `DYNAMIC_ENABLED` (default `false`). With it off, no dynamic route returns
  data, and no `dynamic.sqlite` is created.
- The migration function is `_ensure_triage_columns` with a `_DYNAMIC_COLUMNS` list, not a
  separate `_ensure_dynamic_columns`. It runs at the same call sites, so the behavior is the same.
- The Java `SqliteStore.addColumnIfMissing` for the dynamic columns was added in D3.

## ADR-012: The proxy is observe-only, bound to localhost, and always cleaned up

Status: Accepted.

Context: traffic capture changes the device's network path and trust store, so a crash must not leave a
device routing through a dead proxy or trusting a stray CA.

Decision: mitmdump listens on `127.0.0.1` only and is reached through `adb reverse`. It never modifies a
flow. Pinning is reported (`net.tls.pin`), not bypassed; a bypass probe is a separate, higher-intrusiveness
decision. Teardown runs on every session end, tries every step even when one fails, and reports failures as a
HIGH `runner.cleanup` event. The runner also reconciles leftovers when it connects.

Consequences: capture is device-wide, not per app (a proxy cannot tell which app a request came from), so the
consent text says so. Sensitive values are masked in the runner, so the web service never holds them.

## ADR-013: Verdicts are asymmetric

Status: Accepted.

Decision: dynamic evidence can confirm behavior but cannot disprove it. `NOT_REPRODUCED` needs a declared
rule and an established coverage (guided or automated mode). A manual session, a Frida-detecting app, a probe
error or an errored session give `INCONCLUSIVE`. A verdict never changes triage or severity. The UI and the
report say that anything but `CONFIRMED` is not proof of safety.

Not done in D3: guided mode (so `NOT_REPRODUCED` cannot occur yet), "Verify dynamically" from a finding, and
`POST /scans/{id}/dynamic/verify`.

Update (guided mode): a session can be created with `mode: guided`. Its console shows a checklist, one step per
rule the session's probes cover, and the tester ticks a step after exercising that feature
(`PUT .../checklist/{rule_id}`, only while the app runs under the probes: `running`, `paused` or `stopping`).
Coverage for a rule needs both: the step was ticked AND a probe covering the rule emitted at least one event in the
session. A tick alone is a claim, not evidence, and silence is never proof. Only with coverage, and only when the
probe's manifest has a `NOT_REPRODUCED` rule whose session conditions hold (the minimum duration), is the verdict
`NOT_REPRODUCED`; otherwise it stays `INCONCLUSIVE` with the missing piece as the reason. Manual sessions never give
it, and `automated` sessions neither until they record coverage the same way. The checklist is stored as
`dyn_sessions.checklist_json` (store schema version 4 adds the column to older scans).

Rule for manifests: a `NOT_REPRODUCED` rule must not use `none_of_kind` on the probe's own event kind. Coverage needs
an event of that kind, so such a rule could never hold together with coverage and would stay `INCONCLUSIVE`. The
shipped probes use duration-only rules (`session_min_duration_s: 60`); a confirming event still wins over them,
because CONFIRMED and REFUTED are decided first.

## ADR-014: REFUTED, for findings that claim an absence

Status: Accepted. Refines ADR-013.

Context: some static rules report that something is missing, for example MASTG-TEST-0324b "Root Detection
Absent". For those, a runtime event is evidence against the finding: an app that checks for `su` at runtime does
have root detection. CONFIRMED cannot say that, and mapping the rule to its opposite (MASTG-TEST-0324) would show
the check as confirming the absence.

Decision: a probe's verdict rule may return `REFUTED`. It follows the same evidence rule as `CONFIRMED`: it needs
events that matched the rule's `when` condition, and silence never refutes anything, so ADR-013 still holds for
absence of events. If one rule has both a confirming and a refuting match, the verdict is `INCONCLUSIVE`. A
probe verifies a rule with a letter suffix only when its manifest names that rule; a suffix is never stripped.
`REFUTED` never changes triage or severity; the UI and the report ask the reviewer to look at it as a possible
false positive.

Consequences: `dyn_verdicts` allows `REFUTED` (store schema version 3 rebuilds the table for older scans),
`verdict_counts` gains a `REFUTED` key, and the report template is version 11.
