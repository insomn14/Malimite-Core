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

## ADR-015: The assistant proposes a dynamic session; the analyst's Approve *is* the consent

Status: Accepted (D4a).

Context: PLAN.md 7 says consent is collected in the UI and that no agent tool may accept it on the
user's behalf. But `dynamic_start_session` has to produce a session, and a session without a
consent record is refused by `sessions.create_and_start`.

Decision: the tool pauses the loop (`requires_confirmation`), and the confirmation card renders the
same consent statement the launcher's consent dialog shows, with the device, the probes, the mode
and the capture flags the assistant chose. The analyst's Approve click is what stamps the consent
record, with `scope_note` naming the chat and the reason the assistant gave. Declining settles the
tool call with "nothing was changed". The assistant never sees a path that sets `accepted` itself:
it cannot send a consent field at all, and the statement version lives in `agent/dynamic_tools.py`.

Consequences: there is one consent gate per session either way, and the audit log records who
approved it (`approver: user`). The launcher's dialog and the chat card must keep the same wording —
both are tested (`test_ui_agent_mode.py`, `test_ui_launcher.py`).

## ADR-016: Bypass mode ships as a mode that does not exist

Status: Accepted (D4a).

Context: PLAN.md 7.1 describes four permission modes and 14 #6 holds Bypass back until a security
review. A mode that exists in the column of a table but is "not implemented" invites being enabled
by a flag later, quietly.

Decision: `policy.MODES` is `(plan, ask, accept)`. There is no value of `dyn_sessions.agent_mode`,
no API value, and no UI option that reaches the bypass column; `normalize_mode` folds anything
unknown down to `ask`, the strictest mode that still lets work happen. Arming a bypass probe is
denied for every mode, so an assistant in Accept cannot disable a security control even once.

Consequences: the Bypass review in PLAN.md 14 #6 stays a real gate rather than a flag flip, and D4c
(sub-agents) can be built on the three modes that exist. When Bypass is approved it arrives as a
new mode plus its own dialog, not as a config switch.

## ADR-017: A probe the assistant writes is text until a human approves it, and never lands in the repo

Status: Accepted (D4a). Refines ADR-006 and ADR-007.

Context: `dynamic_propose_probe` lets the assistant write a probe for a finding no catalog probe
covers. A probe is Frida code that runs inside the app: it cannot be loadable because a model asked.

Decision: a draft is stored in the scan's `dynamic.sqlite` (`dyn_probe_drafts`), validated against
`ProbeManifest` at write time, and refused outright when it declares `intrusiveness: bypass` or
shadows a catalog id. It is not in the catalog, so no session can load it. Approving one — only
through `POST .../probe-drafts/{id}/decide` — writes it into `DYNAMIC_PROBES_USER_DIR`
(`~/.malimite/probes` by default), which `load_catalog()` reads alongside the repo's `probes/` and
pins by the same hash. The repo tree is never written to by the web service.

Consequences: approved probes survive an upgrade of the repo, a draft can be read and diffed before
it ever runs, and the hash pinning of ADR-011 holds for assistant-written probes without a second
mechanism. A user probe may not take a built-in's id: `load_catalog` raises rather than shadow one.


---

## ADR-018: An agent definition may only narrow the assistant, and the server is where that happens

Status: Accepted (D4b).

Context: PLAN.md 7.2 lets a user write agent definitions: a role prompt, a tool allowlist, a
permission cap, a budget and a provider. A definition is user data in a JSON file, and a role prompt
is text handed to a model — neither can be trusted to hold a boundary.

Decision: a definition is applied in exactly two places, both server-side. `active_tools(agent)`
offers the model only its allowlist, and `policy.decide()` takes the definition's `permission_cap`,
`tools_allowlist` and budget alongside the session's own mode: the effective mode is
`min(session_mode, permission_cap)` over `plan < ask < accept`, the allowlist can only remove a
tool, and the budget is `min(server limit, definition)`. Nothing in a definition can raise any of
them, `can_spawn` is forced to false until D4c, and the role prompt goes into the system prompt
under a header that says it cannot widen what the assistant may do. The safety floor (PLAN.md 7.1)
is untouched by all of it.

Consequences: a hand-edited `agents.json` is as safe as one written through the API, and an agent
built for reading can be handed to someone without the session's mode having to change. The cost is
that a definition cannot express "more than the session allows" at all — raising a cap is the
analyst's action on the session, which is where it belongs.

---

## ADR-019: A provider falls back only before a round has produced anything

Status: Accepted (D4b).

Context: PLAN.md 7.4 asks for `fallback[{provider, model}]` per agent. The loop streams tokens to
the browser as they arrive, so a provider can fail after the user has already read half an answer.

Decision: `resolve_agent_llm()` resolves the whole chain up front (dropping entries that are not
configured, have no tool calling, or fall outside `data_policy`), and `_loop` moves to the next
entry only when the current one raised before that round emitted any text or tool call. A failure
after output is an error, not a switch, and a switch emits a `fallback` event the UI shows: the
answer below it came from a different vendor than the picker names.

Consequences: no duplicated or spliced answers, and `tool_use: none` or a remote vendor under
`local_only` is refused at resolve time rather than failing mid-conversation. A provider that dies
mid-answer still needs the user to retry — deliberately, since the alternative is a model
continuing someone else's half-written text.

## ADR-020: A sub-agent is a chat session, and the orchestrator waits for it inside its own tool call

Status: Accepted (D4c).

Context: PLAN.md 7.3/7.5 asks for sub-agents that can park for a human's approval, and sketched a
wake-up: `await_agents` returns as soon as anything parks, the orchestrator ends its turn, and a
child's `finally_` hook writes its result into the parent's history and restarts the parent if it is
idle. PLAN.md itself calls that the hardest part of D4 — it races a finishing child against a parent
that may be mid-turn, parked, or gone.

Decision: a spawn creates a real chat session (`ChatSessions.parent_id`) with its own run in
`runs.py`, and the only shared state is an `AgentRuns` row. `await_agents` polls that row inside the
parent's own tool call: a generation already outlives its HTTP request and the loop pings while a
tool is slow, so blocking there costs nothing. There is no wake-up path and no cross-run message
passing. A parked child is reported as `parked` and the orchestrator says so instead of waiting; the
analyst approves it in that child's own transcript (its own `/confirm-tool`), and the route's hook
closes the row out, so the next `await_agents` — or the Sub-agents strip in the UI — sees the result.
A child that finished while nobody was awaiting is not lost: the row holds the summary.

Consequences: no races, no new primitive in the loop, and the "unified approval queue" is just the
session list with the children listed under their parent. The cost is that collecting a result the
orchestrator did not wait for needs one more turn (the analyst says "lanjutkan", or the orchestrator
awaits again), and a parent that is stopped mid-await stops its children with it.

## ADR-021: The definition a sub-agent runs under is narrowed and pinned at spawn time

Status: Accepted (D4c).

Context: a child's own definition is editable at any moment, and the analyst can also type into a
child's transcript or approve a card there hours later. Re-resolving the definition on each of those
turns would mean an edit — or just a wider `permission_cap` on the child's own definition — silently
widening a run that is already in flight.

Decision: `agents.narrow_for_child(parent, child)` computes the effective definition once (stricter
cap, intersected tool allowlist, smaller budget, stickier data policy, `can_spawn` cleared) and the
JSON is stored on the run row. Every later turn of that transcript — a resume after approval, a
message the analyst types — reads that snapshot instead of the definition file, and
`dyn_agent_actions.root_session_id` makes the whole family spend one budget. Depth stays 1 because
the snapshot has `can_spawn: false`, which also means the spawn tools are never offered to a child.

Consequences: a run is reproducible from its row (definition snapshot plus `role_hash`), editing or
deleting a definition cannot change a running child, and the only way to widen a child is to spawn a
new one from a wider parent — which the parent's own cap still bounds.

## ADR-022: Bypass removes the per-action approval and nothing else, and it expires with the session

Status: Accepted (D4d), shipped behind the limits below. PLAN.md 14 #6 asks for a security review
before a release that offers it; this ADR records what was actually built so that review has
something concrete to read.

Context: PLAN.md 7.1 describes a fourth mode in which the assistant acts on the device without
asking each time. The risk is obvious — it is the only mode where a model's output reaches a device
with no human in the loop — and the earlier phases deliberately left it out entirely.

Decision: `bypass` is a value of `dyn_sessions.agent_mode` whose single effect is that the
`modify_device` tier is ALLOW instead of ASK. Everything else in `policy.decide()` runs unchanged:
the scope lock, the refusal to arm a bypass probe, consent, the shared budget, the agent
definition's own cap (`min(session_mode, permission_cap)` still applies, so a definition capped at
Ask stays at Ask). Three limits bound it:
  * it is written only with an explicit `acknowledge: true` — the danger dialog in the UI, not a
    stray PUT;
  * only on a device whose serial or label reads as an emulator or lab device, unless the admin
    sets `DYNAMIC_AGENT_BYPASS_PHYSICAL=1`;
  * `session_mode()` re-derives it on every read: a session that is not `running` or `paused`, or a
    device that no longer qualifies, reads back as `plan`. The mode cannot outlive the session, a
    lost device, or a change of that setting.
Every action it allows is audited with `approver: bypass_mode`, and the UI carries a permanent
banner while it is on.

Consequences: the dangerous part of the mode is small and reviewable — one cell of the mode table,
plus three guards. "Consent revoked" from PLAN.md 7.1 is covered only indirectly (revoking it ends
the session, which drops the mode); there is no separate consent-revocation signal yet.

## ADR-023: Token counts are the provider's, or they are absent

Status: Accepted (D4d).

Context: PLAN.md 7.4 wants usage per run in the UI and in the report. Vendors differ: Anthropic
sends usage on `message_start`/`message_delta`, Ollama on its final object, OpenAI-compatible
servers only when the request asks (`stream_options.include_usage`), and some custom endpoints 400
on a field they do not know.

Decision: each stream parser normalizes what its vendor sent through one helper and emits a `usage`
event; nothing is ever estimated from message lengths. `stream_options` is sent only to `openai` and
`deepseek`, the two built-ins known to accept it — a custom endpoint is left alone and simply
reports nothing. `_loop` records each round into `AgentUsage(session_id, provider, model)`, so a
session that changed provider keeps both rows and a sub-agent keeps its own. The UI and the report
show a count only where one exists, rather than a zero that would read as "free".

Consequences: numbers shown are defensible — they are the vendor's own — at the cost of being
missing for self-hosted OpenAI-compatible servers. Cost in currency is still not computed; that
needs a price table per model (PLAN.md 14 #8) and is not part of this phase.
