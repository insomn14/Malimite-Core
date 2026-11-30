# Dynamic Analysis protocol

Status: draft v1, internal. This document covers two parts:

- **Final for D0**: the event envelope v1, the event kind catalog, and the redaction rule. The
  code and the JSON Schemas enforce these now.
- **Draft for D1**: the runner WebSocket messages and the SSE mapping. Nothing implements them
  yet. Changes are allowed until D1 ships.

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

## 4. Runner WebSocket (draft, D1)

Connection: `GET /api/v1/dynamic/runners/connect`, upgraded to WebSocket. The runner
authenticates with `Authorization: Bearer <runner-token>`. The token is created with
`POST /api/v1/dynamic/runners/token` and shown once.

Messages are JSON objects with a `type` field.

| Direction | `type` | Payload (draft) |
|---|---|---|
| runner to web | `hello` | `runner_id`, `version`, `devices[]`, `active_sessions[]` (used to reconcile after a web restart) |
| runner to web | `heartbeat` | `ts_ms` |
| runner to web | `event` | one envelope from section 1 |
| runner to web | `ack` | `session_id`, `seq` (highest persisted) |
| web to runner | `command` | `op` (`start`, `stop`, `pause`, `resume`, `load_probe`, `unload_probe`), `session_id`, parameters |
| web to runner | `hello_ack` | `accepted`, `server_version`, `min_schema_version` |

Probe scripts are sent by hash. The runner refuses a probe whose hash does not match its manifest.

## 5. SSE to the browser (draft, D1)

`GET /api/v1/scans/{id}/dynamic/sessions/{sid}/stream` sends `text/event-stream`. Each event
uses `id: <seq>`, so a reconnect with `Last-Event-ID` resumes without gaps. Event names are
`event` (envelope), `status` (session state), `verdict`, and the agent events from PLAN.md
section 6.

## 6. Versioning

- A change that adds an optional field or a new kind in an existing namespace stays at v1.
- Removing or renaming a field, or changing a type, requires `schema_version: 2`. The web service
  accepts both during the transition.
- The runner declares the highest version it speaks in `hello`. The web service answers with
  `min_schema_version` in `hello_ack`.
