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
| `log` | `log.leak` |
| `biometric` | `biometric.prompt` |
| `runtime` | `runtime.error` |
| `runner` | `runner.progress`, `runner.dropped` (events dropped under backpressure; never dropped silently) |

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
| runner to web | `hello` | `runner_id` (label, informational), `version`, `devices[]` (`serial`, `label`, `platform`), `active_sessions[]` |
| web to runner | `hello_ack` | `accepted`, `server_version`, `min_schema_version`, `stop_sessions[]` (sessions the web no longer considers active; the runner stops them) |
| runner to web | `heartbeat` | `ts_ms`. Every 15 seconds. |
| runner to web | `event` | `event`: one envelope from section 1, with `seq` numbered per session by the runner |
| web to runner | `ack` | `session_id`, `seq`. Sent for each stored event. The runner keeps an event until it is acked. |
| runner to web | `session_state` | `session_id`, `state`, `error` (optional) |
| web to runner | `command` | `op` = `start`, `stop`, `pause`, `resume`; see below |

### Session states

`created` → `preparing` → `running` ⇄ `paused`; `running` → `stopping` → `done`; any active state
can become `device_lost`, `error`, or `aborted`. `done`, `error` and `aborted` are final. A
transition not in the table is rejected by the web service, and the rejection is logged.

- `aborted` is set when the runner disconnects, and for every session that was active when the web
  service restarted. Events already stored are kept.
- `stop` is idempotent. Stopping a finished session returns it unchanged.
- `resume` on a running session is a no-op that returns 200.

### The `start` command

```json
{"type":"command","op":"start","session_id":"...","serial":"emulator-5554",
 "package":"com.example.app","apk_path":"/api/v1/dynamic/apk/<token>","apk_sha256":"...",
 "probes":[{"id":"android.crypto.cipher-trace","version":"1.0.0","sha256":"...",
            "lib":"<helper source>","body":"<probe source>","params":{"max_events_per_sec":50}}]}
```

- `apk_path` is relative to the web service. The runner downloads it with the API key if one is
  set, and refuses the file when its SHA-256 differs from `apk_sha256`. The token is valid for
  `DYNAMIC_APK_TOKEN_TTL_S` seconds (default 600).
- A probe is pinned by `sha256 = SHA-256(lib + "\n" + body)`. The runner recomputes it and refuses
  to start the session if any probe differs. The runner never loads probe code from disk.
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
| `GET /api/v1/dynamic/runners` | Runner records, with `connected` (no token material). |
| `GET /api/v1/dynamic/devices` | Devices from connected runners, with `busy_session_id`. |
| `GET /api/v1/dynamic/probes` | Catalog, filterable by `platform` and `intrusiveness`. |
| `GET /api/v1/dynamic/probes/{id}` | One probe, including its pinned `sha256`. |
| `POST /api/v1/scans/{id}/dynamic/sessions` | Create and start. Body: `{device_id, package?, probes[{id, params?}], consent{accepted, statement_version, scope_note?}}`. 400 without consent, for a non-APK scan, for a package mismatch, or for an unknown probe or parameter. 409 when the runner is offline or the device is busy. 201 on success. |
| `GET /api/v1/scans/{id}/dynamic/sessions` | Sessions of the scan, newest first, with `event_count`. |
| `GET /api/v1/scans/{id}/dynamic/sessions/{sid}` | One session. |
| `POST .../{sid}/stop`, `.../pause`, `.../resume` | Control. |
| `GET .../{sid}/events?after_seq=&limit=&kind=` | History, keyset pagination by `seq`. `kind` filters by prefix. |
| `GET /api/v1/dynamic/apk/{token}` | The runner's APK download. |
| `WS /api/v1/dynamic/runners/connect` | Section 4. |

All routes except `status` return 404 while `DYNAMIC_ENABLED` is false. The REST routes need the
API key when the server has one, like every other `/api/v1` route.

## 6. Versioning

- A change that adds an optional field or a new kind in an existing namespace stays at v1.
- Removing or renaming a field, or changing a type, requires `schema_version: 2`. The web service
  accepts both during the transition.
- The runner declares the highest version it speaks in `hello`. The web service answers with
  `min_schema_version` in `hello_ack`.
