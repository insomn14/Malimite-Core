# Dynamic Analysis protocol

Status: v1, internal. Implemented in D1, tested end to end on an Android emulator.

- **Envelope, kind catalog, redaction** (sections 1 to 3): enforced by the code and the JSON Schemas.
- **Runner WebSocket and session messages** (section 4) and **SSE** (section 5): implemented.
  Changes need a version bump once the runner ships to anyone else.

Machine-readable schemas: `docs/dynamic-analysis/schemas/event-v1.schema.json` and
`docs/dynamic-analysis/schemas/probe-manifest-v1.schema.json`. They are generated from
`web/app/dynamic/models.py`. Regenerate with:

    python -m web.app.dynamic.models docs/dynamic-analysis/schemas

## 1. Event envelope v1

Every event, from any source, has this shape. Unknown fields are rejected.

| Field | Type | Required | Rule |
|---|---|---|---|
| `schema_version` | integer | yes | Exactly `1`. A boolean is rejected even though `True == 1` in Python. |
| `session_id` | string | yes | 1 to 64 characters |
| `seq` | integer | yes | `>= 0`, unique per session, increasing in arrival order |
| `ts_ms` | integer | yes | `>= 0`, milliseconds since the Unix epoch, from the runner's clock |
| `source` | string | yes | `frida`, `mitm`, `logcat`, `fsdiff`, `ui`, or `runner` |
| `kind` | string | yes | Dotted name from the catalog in section 2 |
| `probe_id` | string or null | no | `<platform>.<name>@<semver>`, for example `android.crypto.cipher-trace@1.0.0` |
| `thread` | string or null | no | Thread name when available |
| `stack` | list of strings | no | At most 64 frames, for example `com.example.Vault.encrypt(Vault.java:88)` |
| `data` | object | no | Kind-specific payload. See section 3. |
| `severity_hint` | string or null | no | `INFO`, `LOW`, `MEDIUM`, or `HIGH`. A hint only. Verdicts come from correlation. |
| `redacted` | boolean | no | Default `true` |

Example:

```json
{"schema_version":1,"session_id":"s1","seq":1042,"ts_ms":1760000000123,"source":"frida",
 "kind":"crypto.cipher.init","probe_id":"android.crypto.cipher-trace@1.2.0","thread":"main",
 "stack":["com.example.bank.Vault.encrypt(Vault.java:88)"],
 "data":{"algorithm":"AES/ECB/PKCS5Padding","key_len":16,"key_sha256_8":"a1b2c3d4","mode":"ENCRYPT"},
 "severity_hint":"HIGH"}
```

## 2. Kind catalog (v1)

A kind's first segment must be one of these namespaces. Within a namespace, new kinds can be
added without breaking v1.

| Namespace | Examples |
|---|---|
| `crypto` | `crypto.cipher.init`, `crypto.cipher.dofinal` |
| `keystore`, `keychain` | `keystore.key.generate`, `keychain.item.add` |
| `storage` | `storage.prefs.write`, `storage.file.write`, `storage.sqlite.exec` |
| `net` | `net.http`, `net.tls.pin` |
| `webview` | `webview.load`, `webview.js_bridge` |
| `ipc` | `ipc.intent.recv`, `ipc.urlscheme.open` |
| `detect` | `detect.root`, `detect.jailbreak`, `detect.frida`, `detect.debug`, `detect.emulator` |
| `clipboard` | `clipboard.write` |
| `log` | `log.line`, `log.leak` |
| `biometric` | `biometric.prompt` |
| `runtime` | `runtime.error`, `runtime.recon` (a security control a recon probe saw in use: `data.control` = `root_frida` / `anti_frida` / `anti_tamper_sdk` / `tls_native` / `flag_secure`, `recon_type` = `native_module` or `control_observed`, plus the app `caller` frame when there is one), `runtime.flag_secure`, `runtime.touch_filter`, `runtime.trace` (one call of a symbol a generated trace probe watches: `kind` = `java_call` / `native_call` / `hook_skipped`, `class_name`/`method_name` or `module`/`symbol`, `args_summary` already redacted) |
| `runner` | `runner.progress`, `runner.dropped` (events dropped under backpressure; never dropped silently), `runner.frida_client` (`data`: `state` = `installing` / `ready` / `failed`, `version`, `match` = `exact` / `major`, `error` when failed; before Frida starts), `runner.launch` (`data`: `state` = `attaching` or `spawning` (sent in attach mode: Android 15+ or `MALIMITE_FRIDA_SPAWN=never`, or when the port guard is weaker than `token+iptables`; with `spawn`, `frida_guard`, `frida_guard_reason`, `notes`) or `waiting` (open the app now; `timeout_s`, `reason`, `notes`) or `attached` (attach mode: the probes are loaded and the app is observed from now on; `package`, `pid`, `notes`)) |

Any other first segment is rejected.

## 3. Redaction

- With `redacted: true`, the runner must replace the value of any key named `key`, `secret`,
  `password`, `token`, `plaintext` or `value` with `{"len": n, "sha256_8": "...",
  "preview_masked": "..."}` before the event leaves the runner. Keys are matched
  case-insensitively at the top level of `data`.
- The validators reject an envelope that has `redacted: true` and a raw value under one of these
  keys. This is a second line of defense. The runner is the first.
- Showing raw values requires the session option `capture_raw_secrets=true`, which needs its own
  consent. Such events carry `redacted: false`.

## 4. Runner WebSocket

Connection: `GET /api/v1/dynamic/runners/connect`, upgraded to WebSocket. The runner sends
`Authorization: Bearer <runner-token>`. The token comes from `POST /api/v1/dynamic/runners/token`,
is shown once, and only its SHA-256 is stored. This route does not use the API key: a runner
authenticates with its own token. A second connection with the same runner id replaces the first.

Every message is a JSON object with a `type` field.

| Direction | `type` | Fields |
|---|---|---|
| runner to web | `hello` | `runner_id` (label, informational), `version`, `devices[]` (`serial`, `label`, `platform`, and the optional preflight fields below), `active_sessions[]`, `frida_clients[]` (optional: versions in the runner's Frida client pool, oldest first), `frida_auto_install` (optional bool: a missing client is installed for a session) |
| web to runner | `hello_ack` | `accepted`, `server_version`, `min_schema_version`, `stop_sessions[]` (sessions the web no longer considers active; the runner stops them) |
| runner to web | `heartbeat` | `ts_ms`. Every 15 seconds. |
| runner to web | `devices` | `devices[]`, as in `hello`: the whole new list. Sent by a runner whose devices come and go (the agent bridge, every 3 s when it changed); replaces the list from `hello`. |
| runner to web | `event` | `event`: one envelope from section 1, with `seq` numbered per session by the runner |
| web to runner | `ack` | `session_id`, `seq`. Sent for each stored event. The runner keeps an event until it is acked. |
| runner to web | `session_state` | `session_id`, `state`, `error` (optional) |
| web to runner | `command` | `op` = `start`, `stop`, `pause`, `resume`; see below |

#### Device preflight fields (optional)

Each `devices[]` entry may carry these. All are optional, so an older runner that sends only `serial`,
`label` and `platform` still works; the web service then reports them as `null`. The runner gathers them
with short, read-only adb calls (5 s each, 20 s per device in total, several devices in parallel) and reuses
them for 30 s. Listing never runs `adb root` (that restarts adbd and drops every forward and reverse).
A check that fails or times out is reported as `"unknown"`, never guessed. The web service drops a field
of the wrong type.

| Field | Type | Meaning |
|---|---|---|
| `adb_ok` | bool | `adb shell getprop` answered. When `false`, the other checks were skipped and are `"unknown"`. |
| `android_version` | string | `ro.build.version.release`, e.g. `"13"`, or `"unknown"` |
| `sdk` | string | `ro.build.version.sdk`, e.g. `"33"`, or `"unknown"` |
| `abi` | string | `ro.product.cpu.abi`, e.g. `"x86_64"`, `"arm64-v8a"`, or `"unknown"` |
| `root` | string | `"adb"` (adbd runs as root now), `"su"` (`su -c id` gives uid 0), `"adb-available"` (neither, but `ro.debuggable=1` on a non-`user` build, so the `adb root` a managed session runs should work), `"none"`, or `"unknown"` |
| `frida_server` | string | Version reported by a running frida-server (a process named `frida-server*`, `re.frida.server*` or `malimite-frida-*`; `/proc/<pid>/exe --version`, needs `adb` or `su` root), `"none"` when none runs, or `"unknown"` |
| `frida_client` | string | The Frida client pool version a session on this device would use (RUNNER.md, Frida client pool), the version that would be installed when `frida_client_status` is `"installable"`, or `"none"` |
| `frida_match` | bool or null | `true` when a matching client is available or installable, `false` when it is missing, `null` when the frida-server version is not known (or there is none) |
| `frida_client_status` | string | `"available"` (in the pool), `"installable"` (automatic install is on), `"missing"`, or `"no_server"` (no frida-server: the agent reports none, or adb sees none running and the runner manages none) |
| `frida_server_binary` | string or null | Managed mode: file name of the frida-server the runner would push to this device |
| `frida_server_binary_error` | string or null | Managed mode: why no frida-server could be picked (for example the file for this version and ABI is missing) |
| `agent_version` | string or null | Malimite Agent (the malimite-android app) installed on the device, or null |
| `agent_modes` | string array or null | Capture modes the agent supports: `proxy`, `tunnel` (an agent before 0.2.0 reports only `proxy`) |
| `agent_status_verified` | bool or null | `true` when the agent's status was read from its DUMP-protected status provider (or, for a bridge device, sent by the paired agent), `false` when it came from a logcat line (an agent without the provider; any app can write such a line), null without an agent |
| `frida_guard` | string or null | What keeps other apps on the device off frida-server's port: `"token+iptables"`, `"token"`, `"iptables"` or `"none"` (RUNNER.md, frida-server port guard). adb: before a session what one would get, then the last session's; agent bridge: the last `frida_start` answer's, null before one |
| `frida_guard_reason` | string or null | One line for the user explaining `frida_guard` (at most 300 characters kept) |

#### Frida client pool

The runner runs Frida in a worker subprocess per session, with a client from its pool whose version matches the
device's frida-server (`MALIMITE_FRIDA_MATCH`: `exact`, the default, or `major`). Runner environment:
`MALIMITE_FRIDA_CLIENTS` (pool directory, one venv per version `<dir>/<version>/`, default
`~/.cache/malimite/frida-clients`), `MALIMITE_FRIDA_AUTO_INSTALL` (`1`, the default, or `0`), `MALIMITE_FRIDA_MATCH`.
The web refuses a session (409, with the fix) only when the device's `frida_client_status` is `missing` or
`no_server`; any other version difference is the runner's to resolve. A device without the field (an older
runner) is never blocked.

While it prepares a session, the runner reports the client with a `runner.frida_client` event (source `runner`):

| `data.state` | Other fields |
|---|---|
| `installing` | `version`, `match` (`exact` or `major`) |
| `ready` | `version`, `match` |
| `failed` | `version`, `match`, `error` |

### Session states

`created` → `preparing` → `running` ⇄ `paused`; `running` → `stopping` → `done`; any active state
can become `device_lost`, `error`, or `aborted`. `done`, `error` and `aborted` are final. A
transition not in the table is rejected by the web service, and the rejection is logged.

- `aborted` is set when the runner disconnects, and for every session that was active when the web
  service restarted. Events already stored are kept.
- `stop` is idempotent. Stopping a finished session returns it unchanged.
- A stop while `preparing` ends the session `aborted` with the error `stopped before the probes were loaded` (the
  runner cancels the wait for the app and tears the capture down). If the runner has not ended a stopped session
  after 30 s, a second stop ends it `aborted` on the web side (`the runner did not confirm the stop`).
- `resume` on a running session is a no-op that returns 200.

### The `start` command

```json
{"type":"command","op":"start","session_id":"...","serial":"emulator-5554",
 "package":"com.example.app","apk_path":"/api/v1/dynamic/apk/<token>","apk_sha256":"...",
 "bypass_confirmed":false,"reinstall":false,
 "probes":[{"id":"android.crypto.cipher-trace","version":"1.0.0","sha256":"...","intrusiveness":"passive",
            "lib":"<helper source>","body":"<probe source>","params":{"max_events_per_sec":50}}]}
```

- `apk_path` is relative to the web service. The runner downloads it with the API key if one is
  set, and refuses the file when its SHA-256 differs from `apk_sha256`. The token is valid for
  `DYNAMIC_APK_TOKEN_TTL_S` seconds (default 600).
- A probe is pinned by `sha256 = SHA-256(lib + "\n" + body)`. The runner recomputes it and refuses
  to start the session if any probe differs. The runner never loads probe code from disk.
- `bypass_confirmed` is `true` only when the session includes a probe whose `intrusiveness` is
  `bypass` and the reviewer confirmed it at the launcher. The runner refuses to load a `bypass`
  probe unless this is set, so a bypass needs both the launcher confirmation and the consent gate.
- `reinstall` is `true` only when the reviewer switched on "Replace an install signed with another key" and
  confirmed in the consent dialog that the app's data on the device is deleted (`consent.reinstall_confirmed`). The
  runner then uninstalls `package` (and nothing else) before installing the APK: `adb uninstall` on the adb backend,
  the bridge install endpoint's `reinstall` on the agent backend.
- All probes of a session go into one Frida script. The helper appears once, and each probe body is
  wrapped in its own function with its own `Malimite`. Two separate Frida scripts in one Android
  process terminated the app during testing, so this rule is required, not a preference.
- The scope lock is enforced by the web service: `package` is the scan's package, and the device
  must be one the runner reported.

## 5. Server-sent events (SSE)

`GET /api/v1/scans/{scan_id}/dynamic/sessions/{session_id}/stream`

| SSE `event` | `id` | `data` |
|---|---|---|
| `event` | the event's `seq` | the stored event (envelope fields without `session_id`) |
| `status` | (none) | `{state, error}` whenever the state changes |
| `end` | (none) | `{}`: the session is final and every stored event has been sent |
| (comment) | | `: keepalive` every 15 seconds while idle |

Reconnect with `Last-Event-ID: <seq>`: the stream resumes after that seq, with no gap and no
duplicates. The stream reads from the database, so it also works for finished sessions.

## 5a. Other routes

| Method and path | Purpose |
|---|---|
| `GET /api/v1/dynamic/status` | `{enabled, runners[], devices[]}`. The only route that answers when the flag is off. |
| `POST /api/v1/dynamic/runners/token` | Create a runner token (`{label}`). |
| `GET /api/v1/dynamic/runners` | Runner records, with `connected` (no token material), `frida_clients` and `frida_auto_install` from the runner's hello (`null` when not reported), and `frida_pool` (the pool directory; only for the web's own bridge runner). `GET /status` lists the same fields for connected runners. |
| `GET /api/v1/dynamic/devices` | Devices from connected runners, with `busy_session_id` and the preflight fields from section 4 (`null` when the runner did not report one). |
| `GET /api/v1/dynamic/probes` | Catalog, filterable by `platform` and `intrusiveness`. |
| `GET /api/v1/dynamic/probes/{id}` | One probe, including its pinned `sha256`. |
| `POST /api/v1/scans/{id}/dynamic/sessions` | Create and start. Body: `{device_id, mode?, package?, probes[{id, params?}], consent{accepted, statement_version, scope_note?}}`. `mode` is `manual` (default) or `guided`; anything else is 422. 400 without consent, for a non-APK scan, for a package mismatch, or for an unknown probe or parameter. 409 when the runner is offline, the device is busy, or its `frida_client_status` is `missing` or `no_server`. 201 on success. |
| `GET /api/v1/scans/{id}/dynamic/sessions` | Sessions of the scan, newest first, with `event_count` and `verdict_counts` (`{CONFIRMED, REFUTED, NOT_REPRODUCED, INCONCLUSIVE}` of a finalized session, else null). |
| `GET /api/v1/scans/{id}/dynamic/sessions/{sid}` | One session, with `mode` and `checklist` (`{rule_id: unix time of the tick}`). |
| `PUT .../{sid}/checklist/{rule_id}` | Guided mode: tick (`{"done": true}`) or untick (`false`) the step for one rule. Returns the session. 404 for a rule the session's probes do not cover, 409 for a manual session, before the session is `running` (created, preparing), or once it has ended (the checklist is frozen then); ticks are accepted while `running`, `paused` or `stopping`. |
| `POST .../{sid}/stop`, `.../pause`, `.../resume` | Control. |
| `GET .../{sid}/events?after_seq=&limit=&kind=` | History, keyset pagination by `seq`. `kind` filters by prefix. |
| `GET /api/v1/dynamic/apk/{token}` | The runner's APK download. |
| `PUT .../{sid}/agent/mode` | The AI Assistant's permission mode for this session: `{"mode": "plan"\|"ask"\|"accept"\|"bypass", "acknowledge": false}`. `bypass` (PLAN.md 7.1) runs a device action inside the scope lock without a per-action approval; it needs `acknowledge: true` plus a live session on a lab device (serial/label hints, or `DYNAMIC_AGENT_BYPASS_PHYSICAL=1`), and 422 names which of those failed. The response returns the mode now **in force**, which is not always the one sent: bypass reads back as `plan` once the session is no longer running or paused, so it cannot outlive the device. The safety floor is identical in every mode. The newest session's mode is the one in force for the chat. |
| `GET /api/v1/scans/{id}/dynamic/agent/actions?chat_session_id=&limit=` | The append-only audit log of the assistant's dynamic tool calls: `{mode, mode_from_session, budget{actions_used, max_actions, minutes_used, max_minutes}, actions[{ts_ms, chat_session_id, root_session_id, tool, tier, args_hash, mode, decision, reason, approver, agent_id, provider, model}]}`. `root_session_id` is the chat session whose shared budget the action spent — a sub-agent's row names its own transcript in `chat_session_id` and the orchestrator's in `root_session_id`, so one `chat_session_id=` query returns the whole family and `budget` counts it once (PLAN.md 7.3). `mode` on a row is the effective one (the session's mode narrowed by the agent's `permission_cap`), and `provider`/`model` is the vendor that turn ran on — the egress record of PLAN.md 7.4. Arguments are only hashed, never stored. `approver` is `user` (the confirmation card), `auto_accept` (the session's Accept mode) or `bypass_mode`. |
| `GET /api/v1/scans/{id}/dynamic/probe-drafts?status=` | Probe drafts the assistant wrote (`dynamic_propose_probe`), newest first, without their source. |
| `GET .../probe-drafts/{draft_id}` | One draft, with `manifest_yaml`, `script` and the `sha256` it would be pinned by. |
| `POST .../probe-drafts/{draft_id}/decide` | `{"approve": true}` writes the manifest and script into `DYNAMIC_PROBES_USER_DIR` (never the repo's `probes/`), where the catalog loads it hash-pinned; `false` rejects it. 409 once a draft was decided. This is the only path from a draft to a probe a session can load. |
| `GET /api/v1/agents` | Agent definitions (PLAN.md 7.2, D4b): `{agents[], caps, data_policies, tools}`. `agents` lists the built-ins first, each with `builtin`; `tools` is every tool this server currently offers, which is what `tools_allowlist` is picked from. Not scan-scoped: definitions are per installation (`~/.malimite/agents.json`). |
| `PUT /api/v1/agents/{agent_id}` | Create or replace one user definition: `{name, description?, role_prompt?, tools_allowlist?, provider?, model?, fallback?[{provider, model?}], permission_cap?, budget?{max_actions, max_turns, max_minutes, max_output_tokens}, data_policy?}`. 422 for a built-in id, an unknown field, `permission_cap` outside `plan\|ask\|accept` (there is no `bypass`), a `role_prompt` over 4 KB, or a non-positive budget. `can_spawn` may be set (D4c) and lets that definition delegate; a sub-agent of it never can, whatever its own definition says. |
| `DELETE /api/v1/agents/{agent_id}` | 204, or 422 for a built-in. A chat session that still names a deleted definition falls back to the Orchestrator. |
| `GET /api/v1/scans/{id}/chat/{sid}/agent-runs` | The sub-agent runs of one chat session (PLAN.md 7.3, D4c): `{runs[{run_id, parent_session_id, child_session_id, agent_id, agent_name, task, state, summary, reason, provider, model, role_hash, created, ended, live, usage}]}`, newest first, plus the parent's own `usage` and a `usage_total` over the family (D4d). `usage` is `{tokens_in, tokens_out, rounds, by[{provider, model, …}]}` — only what the provider itself reported (Anthropic and Ollama always, OpenAI and DeepSeek because the request asks for it, other OpenAI-compatible endpoints never), never an estimate, so an absent count means "not reported". `state` is `running\|parked\|done\|error\|stopped`; `parked` means that child is waiting for a human's Approve in its own transcript. A child is an ordinary chat session with `parent_id` set, so `GET /chat` lists it (under its parent in the UI), its transcript is read the same way, and its pending confirmation is settled by its own `POST /chat/{child_sid}/confirm-tool`. |
| `POST /api/v1/scans/{id}/chat/{sid}/stop` | `{stopped, children_stopped}`: stops this session's generation and every live sub-agent it spawned. Passing a child's own session id stops just that run. |
| `GET /api/v1/config/providers` | Each provider row carries `caps{tool_use: yes\|experimental\|none, vision, local, custom}`. An agent may not run on `tool_use: none`, `experimental` is warned about in the agent editor, and `local` is what `data_policy: local_only` accepts (Ollama, or a custom endpoint on a loopback host). |
| `WS /api/v1/dynamic/runners/connect` | Section 4. |
| `GET /api/v1/dynamic/agents/frida-link` | `{link, qr_svg}`: `malimite://frida`, which opens Malimite Agent's Frida server screen, and a QR code of it. |
| `POST /api/v1/dynamic/agents/{agent_id}/frida-prompt` | Body `{reason?}` (at most 200 characters). Sends `frida_prompt` (AGENT_BRIDGE.md section 1) to a bridge-connected agent: `{sent: true, throttled: false}`, or `{sent: false, throttled: true}` when the agent showed a prompt less than 60 s ago and shows nothing now; 409 when the agent is not connected, 502 when it refuses, 504 on timeout. |

All routes except `status` return 404 while `DYNAMIC_ENABLED` is false. The REST routes need the
API key when the server has one, like every other `/api/v1` route.

## 6. Versioning

- A change that adds an optional field or a new kind in an existing namespace stays at v1.
- Removing or renaming a field, or changing a type, requires `schema_version: 2`. The web service
  accepts both during the transition.
- The runner declares the highest version it speaks in `hello`. The web service answers with
  `min_schema_version` in `hello_ack`.

## 7. Traffic capture (D2)

Opt-in per session: `options: {capture_traffic, capture_logcat, system_ca, traffic_mode, reinstall}` (`reinstall`: strict bool, see the start command) on `POST /scans/{id}/dynamic/sessions`.
The start command then carries `"traffic": {"enabled": true, "system_ca": false}`, `"logcat": {"enabled": true}`, plus `"mode": "proxy" | "tunnel"`
when the session chose one (only with capture on). Without `mode` the runner uses `MALIMITE_TRAFFIC_MODE`. `system_ca` is only sent when capture
is on.

The runner starts `mitmdump` on `127.0.0.1` (never a LAN address), points the device at it with
`adb reverse` plus the global `http_proxy` setting, and trusts the proxy CA (system CA overlay on a rootable
emulator, or a file for a manual user-CA install). It never changes a request or response. Teardown puts back the
`http_proxy` value the device had before the session (or removes the setting when there was none).

Events (all redacted in the runner before they leave it):

| kind | source | data |
|---|---|---|
| `net.http` | `mitm` | `flow_id, method, scheme, host, port, path, query, status, req_headers, resp_headers, cleartext, token_in_url[], sensitive_req_headers[], req_body{size,sha256_8}, resp_body{size,sha256_8}` |
| `net.tls.pin` | `mitm` or `frida` | `host, port, side, error, likely_pinning` (client refused the proxy certificate). The bypass probe emits it with `action: "bypassed", bypassed: true` and no `likely_pinning` for each pinning check it defeated. |
| `runner.traffic` | `runner` | `state: capturing, system_ca, notes[]` |
| `runner.cleanup` | `runner` | `clean, failed[]`. `severity_hint: HIGH` when the device may still route traffic through the proxy |

Redaction: header values for Authorization, Cookie, Set-Cookie, X-Api-Key and similar become
`{len, sha256_8, preview_masked}`; query values for names such as `token`, `api_key`, `password` become
`<redacted>`; bodies are never sent, only their size and an 8-hex digest.

Cleanup always runs when a session ends (done, error, stop). On connect the runner also removes a proxy or CA
that an earlier runner process left on a device with no session of ours.

REST (scan-scoped, under `/dynamic/sessions/{sid}`): `GET /flows?after_seq=&limit=&host=&q=&cleartext=`,
`GET /flows/{flow_id}`, `GET /net-candidates`.

**Mark as evidence.** A reviewer attaches one captured flow to a rule that has a finding, with an optional note.
Scan-scoped (under `/dynamic`): `POST /evidence` (body `{rule_id, flow_id, session_id, note?}`; 404 for an unknown
flow or a rule with no finding), `DELETE /evidence?rule_id=&flow_id=` (unmark), `GET /evidence?rule_id=` (one rule,
or `{by_rule}` for all). Stored in `dyn_flow_evidence` (schema v7, add-only). Marking never changes a verdict; it
shows on the finding's Dynamic panel, in the rule history and in `dynamic_summary.json` (`evidence` keyed by rule).
Writes take the per-scan lock and refresh the summary.

## 8. Verdicts (D3)

`POST /dynamic/sessions/{sid}/finalize` works on a finished session (`done` or `error`; otherwise 409) and is
safe to repeat. It evaluates each selected probe's declarative `verdict` rules (`correlate.py`), stores
`dyn_verdicts`, sets `DynVerdict`/`DynSessionId`/`DynEvidenceRef` on the rule's rows, inserts `DYN-NET-*`
findings (deduped by RuleId and AffectedName), writes `dynamic_summary.json` into the scan directory and
re-renders the report. `GET /verdicts` lists the stored verdicts. The rows of a rule carry the verdict of the
session that speaks for it (VERDICT_OVERRIDES.md, "Which session speaks for a rule").

`GET /dynamic/sessions/{sid}/provisional` runs the same evaluation on the events recorded so far, in any state, and
returns `[{rule_id, verdict, confidence, reason, evidence}]` without storing anything. The live console shows these
as PROVISIONAL; they never reach a finding, the summary or the report.

| verdict | meaning |
|---|---|
| `CONFIRMED` | an event matched a probe condition; evidence is the event numbers |
| `REFUTED` | an event contradicted a finding that claims an absence (ADR-014); evidence is the event numbers |
| `NOT_REPRODUCED` | only from a guided session with coverage for the rule (its checklist step ticked AND an event from a probe covering it) and a manifest rule that says so; never proof of safety |
| `INCONCLUSIVE` | probe ran but nothing decided the rule, the app detected Frida, a probe errored, or the session errored |
| (none) | `NOT_TESTED`: no probe was selected for the rule |

Triage is never touched: a verdict does not change `Status`, severity or AI Fix text.

Condition keys in a probe's `verdict[].when`: `kind` (exact or prefix ending in `*`), `data.<path>` with a
scalar or one of `equals`, `matches` (regex), `in`, `exists`, and the session-level `none_of_kind` and
`session_min_duration_s`. An unknown key or operator never matches.
