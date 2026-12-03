# Agent bridge: dynamic sessions without a runner next to the phone

Status: design for D-A1/A3. A paired Malimite Agent (the malimite-android app) connects to the Malimite server
over a WebSocket. The server starts a built-in runner, the **agent bridge runner**, whose backend drives the phone
through that WebSocket instead of adb. Sessions, probes, events, verdicts and the web UI are unchanged: the bridge
runner is a runner like any other, and the phones are its devices.

```
phone: Malimite Agent ══ WSS, agent token ══▶ malimite-web (AgentHub) ◀══ HTTP + WS, runner token ══ agent bridge runner
  install APK (su), frida-server (su),          relays TCP streams to                       frida client ─▶ 127.0.0.1:<local>
  session consent, TCP relay to its frida port  127.0.0.1:<local> listeners                 (a tunnel to the phone's frida-server)
```

Traffic capture through the bridge is phase 2 and not part of this document. A session that asks for it on an
agent device fails at start with a clear reason.

## 1. Agent ⇄ web WebSocket

`wss://<server>/api/v1/dynamic/agents/ws` (or `ws://` for an http server), header `Authorization: Bearer <agent
token>` (the token from pairing). Unknown token: close 4401. Dynamic disabled: close 4404. A second connection for
the same agent replaces the first. The app connects only while **Sessions from this server** is on (a switch in the
app, on by default after pairing) and keeps the connection in a foreground service with a visible notification.

Text frames are JSON objects with a `type`. Binary frames carry relayed TCP bytes (section 3).

| Direction | `type` | Fields |
|---|---|---|
| agent → web | `hello` | `status`: the same object as `MALIMITE_AGENT` / heartbeat, plus `root` (bool: su works for the app), `sessions_enabled` (bool) |
| agent → web | `status` | `status`: sent whenever it changes |
| web → agent | `cmd` | `id` (string, unique per connection), `op`, `args` (object) |
| agent → web | `result` | `id`, `ok` (bool), `data` (object, on success) or `error` (string, on failure) |
| either | `ping` / `pong` | none; the web pings every 20 s, the agent answers; 3 missed pongs close the socket |

### Commands (`op`)

| `op` | `args` | `data` on success | Notes |
|---|---|---|---|
| `status` | none | `status` | |
| `consent` | `session_id`, `package`, `summary` (string, ≤ 500 chars), `timeout_s` (≤ 120) | `{}` | Shows a full-screen prompt on the phone: Allow / Deny. Deny or timeout: `ok: false`, `error` says which. Every session asks. |
| `install` | `url` (absolute, same origin as the server), `sha256`, `package`, `size` | `version_name` | Downloads with the agent's Bearer token, checks size and SHA-256, installs with `su -c pm install -r -t`. No root: `ok: false`, "Root is not granted to Malimite Agent". |
| `frida_start` | none | `port`, `version` | Starts the agent's own frida-server (downloaded or bundled) on its configured port. Already listening: ok. |
| `frida_stop` | none | `{}` | |
| `app_uid` | `package` | `uid` | PackageManager, no root. |
| `force_stop` | `package` | `{}` | `su -c am force-stop`. |
| `tcp_open` | `stream` (uint32), `port` | `{}` | Connects to `127.0.0.1:port` on the phone. **Only the frida-server port the agent itself runs is allowed**; any other port: `ok: false`. |
| `tcp_close` | `stream` | `{}` | Either side may send it (as a `cmd` from web, or as `{"type": "tcp_close", "stream": n}` from the agent when the phone side closes). |

The agent refuses every command except `status` while sessions are switched off, and every command except `status`
and `consent` for a session that was not allowed on the phone (the web passes `session_id` in `args` of `install`,
`frida_start`, `force_stop` and `tcp_open`, and the agent checks it against the last allowed one).

## 2. Web ⇄ bridge runner (runner token)

The bridge runner authenticates with a runner token like any runner (`Authorization: Bearer`). The web only accepts
these calls from the runner whose id it started as the bridge runner.

| Call | Body | Answer |
|---|---|---|
| `GET /api/v1/dynamic/bridge/agents` | | `[{agent_id, device: {model, android, sdk, abi, agent_version}, status, connected_at}]`, connected agents only |
| `POST /api/v1/dynamic/bridge/agents/{agent_id}/cmd` | `{op, args, timeout_s}` | the agent's `result` (`ok`, `data`/`error`); 504 on timeout; 404 when the agent is not connected |
| `POST /api/v1/dynamic/bridge/agents/{agent_id}/install` | `{apk_path, package, session_id}` | resolves `apk_path` (the path from the start command) to the scan's file, creates a one-time download URL valid for 10 minutes, sends `install`, returns the result |
| `POST /api/v1/dynamic/bridge/agents/{agent_id}/tunnels` | `{port, session_id}` | `{local_port}`: a listener on `127.0.0.1` only; each accepted connection becomes a stream (`tcp_open`) |
| `DELETE /api/v1/dynamic/bridge/agents/{agent_id}/tunnels/{local_port}` | | closes the listener and its streams |

One-time APK download: `GET /api/v1/dynamic/agents/apk/{one_time_code}` with the agent's Bearer token. The code is
bound to that agent and spent on use.

## 3. TCP relay

Binary frame: 4-byte big-endian stream id, then payload bytes (may be empty only as a keep-alive; ignored). Stream
ids are chosen by the web (odd numbers, increasing). A stream ends with `tcp_close` from either side; the other side
closes its socket. Back-pressure: the web stops reading the local socket while more than 1 MiB is queued for the
agent; the agent does the same for 1 MiB queued for the web.

## 4. Built-in bridge runner

With `DYNAMIC_AGENT_BRIDGE=1` in web/.env, the web starts `python -m malimite_runner` as a child process at
startup with `MALIMITE_BACKEND=agent`, `MALIMITE_WEB_URL=http://127.0.0.1:<its port>`, a runner token it creates for
this purpose on each start (the previous bridge token is revoked), label `Malimite Agent bridge`, and:

| web/.env | Passed as | Meaning |
|---|---|---|
| `DYNAMIC_AGENT_BRIDGE_PYTHON` | the interpreter | A Python with the `frida` module whose version matches the agents' frida-server |
| `DYNAMIC_AGENT_BRIDGE_JAVA_BRIDGE` | `MALIMITE_JAVA_BRIDGE` | Frida 17 Java bridge bundle |
| `DYNAMIC_AGENT_BRIDGE_WEB_URL` | `MALIMITE_WEB_URL` | Optional. Default `http://127.0.0.1:<PORT>`, with `PORT` the same setting `web/run.sh` and the Dockerfile pass to uvicorn; set it when the server does not listen on loopback |

The web restarts the child if it exits (at most once a minute) and stops it on shutdown. Its log goes to
`<scan_dir>/../agent-bridge.log`.

## 5. Bridge runner backend (`MALIMITE_BACKEND=agent`)

`AgentBridgeBackend` (runner/malimite_runner/backends/agent.py):

- `list_devices` / `device_info`: one device per connected agent: serial `agent:<agent_id>`, label = model, platform
  android, preflight from the agent's status (`abi`, Android version, `root` = `su` when the agent reports root,
  `frida_server` = running version or `none`, `frida_client`, `frida_match`, `agent_version`, `agent_modes`).
- `prepare(serial, apk, package)`: `consent` (summary: package, probes, server) → `force_stop` → `install` →
  `frida_start`.
- `open_run`: `tunnels` to the agent's frida port → `frida.get_device_manager().add_remote_device("127.0.0.1:<local>")`
  → spawn/attach/script exactly as `AndroidBackend.open_run` (shared code, not a copy).
- `setup_traffic`: raises "Traffic capture through Malimite Agent without a runner is not available yet".
- `app_uid`: `app_uid` command. Teardown: close tunnels, `force_stop`.

## 6. Security

- The phone owner decides: sessions are off with one switch, and each session needs a tap on the phone.
- The relay reaches only the agent's frida-server port, never other localhost services on the phone.
- Tunnel listeners bind to 127.0.0.1 on the server; bridge calls need the bridge runner's token.
- The APK URL is one-time, agent-bound and short-lived; the agent verifies size and SHA-256 before installing.
- Root actions (install, frida, force-stop) use su and fail clearly without it.
