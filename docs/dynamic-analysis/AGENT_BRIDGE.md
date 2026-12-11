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

Traffic capture through the bridge is section 7 (phase 2).

## 1. Agent ⇄ web WebSocket

`wss://<server>/api/v1/dynamic/agents/ws` (or `ws://` for an http server), header `Authorization: Bearer <agent
token>` (the token from pairing). Unknown token: close 4401. Dynamic disabled: close 4404. Over a rate limit
(§ 6): close 4429. A second connection for the same agent replaces the first. The app connects only while **Sessions from this server** is on (a switch in the
app, on by default after pairing) and keeps the connection in a foreground service with a visible notification.

Text frames are JSON objects with a `type`. Binary frames carry relayed TCP bytes (section 3).

| Direction | `type` | Fields |
|---|---|---|
| agent → web | `hello` | `status`: the same object as the status provider (RUNNER.md, Agent status) / heartbeat, plus `root` (bool: su works for the app), `sessions_enabled` (bool) |
| agent → web | `status` | `status`: sent whenever it changes |
| web → agent | `cmd` | `id` (string, unique per connection), `op`, `args` (object) |
| agent → web | `result` | `id`, `ok` (bool), `data` (object, on success) or `error` (string, on failure) |
| either | `ping` / `pong` | none; the web pings every 20 s, the agent answers; 3 missed pongs close the socket |

### Commands (`op`)

| `op` | `args` | `data` on success | Notes |
|---|---|---|---|
| `status` | none | `status` | |
| `consent` | `session_id`, `package`, `summary` (string, ≤ 500 chars), `bypass` (ids of the session's probes with intrusiveness `bypass`, may be empty), `timeout_s` (≤ 120) | `{}` | Shows a full-screen prompt on the phone: Allow / Deny. Deny or timeout: `ok: false`, `error` says which. Every session asks. With a bypass probe the summary starts with a warning that certificate pinning is switched off, and agent 0.3.0+ also shows it as a warning block and in the prompt's notification. |
| `install` | `url` (absolute, same origin as the server), `sha256`, `package`, `size` | `version_name` | Downloads with the agent's Bearer token, checks size and SHA-256, installs with `su -c pm install -r -t`. No root: `ok: false`, "Root is not granted to Malimite Agent". |
| `uninstall` (**not in Malimite Agent yet**, see below) | `session_id`, `package` | `{}` | `su -c pm uninstall <package>`. Only for the package of the session allowed on the phone (add it to `SESSION_OPS`, and refuse a `package` other than the consented session's). A package that is not installed is success. The web sends it only from the install endpoint below, for a session started with `options.reinstall`. |
| `frida_start` | none | `port`, `version`, `token`, `guard`, `guard_reason` | (Re)starts the agent's own frida-server (downloaded or bundled) on its configured port with a new random `--token` (null: a fork without the option, or a frida-server that is not the agent's holds the port and is kept), and adds the port guard: iptables chain `MALIMITE_FRIDA` lets only root, shell and the agent's uid (the relay) connect to the port. `guard`: `token+iptables` / `token` / `iptables` / `none`. The token travels only in this answer, over the authenticated WebSocket, to the runner; it is never logged or in the status. The guard is removed by `frida_stop`, `force_stop`, a bridge drop and the service's start. An agent that answers no `guard` is reported `none`. |
| `frida_stop` | none | `{}` | |
| `frida_prompt` | `reason` (string, ≤ 200 chars) | `{}` | Shows a notification "Install a frida-server" with the reason; tapping it opens the agent's Frida server screen (the same screen the deep link `malimite://frida` opens). Needs no session, but like every command except `status` it is refused while sessions are switched off on the phone (the bridge is only connected while they are on). At most one prompt per 60 s is shown; a later one answers `{throttled: true}`. The web sends it from `POST /api/v1/dynamic/agents/{agent_id}/frida-prompt` (API key) when a reviewer presses **Send prompt to phone** for a device without frida-server; the bridge runner may send it through `cmd` too. |
| `app_uid` | `package` | `uid` | PackageManager, no root. |
| `app_pid` | `session_id`, `package` | `pid` or null | `su -c pidof`. The runner waits for the app with it in attach mode, instead of Frida's application list, which injects into system_server. Agent 0.3.0 and later. |
| `force_stop` | `package` | `{}` | `su -c am force-stop`. |
| `tcp_open` | `stream` (uint32), `port` | `{}` | Connects to `127.0.0.1:port` on the phone. **Only the frida-server port the agent itself runs is allowed**; any other port: `ok: false`. |
| `tcp_close` | `stream` | `{}` | Either side may send it (as a `cmd` from web, or as `{"type": "tcp_close", "stream": n}` from the agent when the phone side closes). |

The agent refuses every command except `status` while sessions are switched off, and every command except `status`,
`consent` and `frida_prompt` for a session that was not allowed on the phone (the web passes `session_id` in `args` of `install`,
`frida_start`, `force_stop` and `tcp_open`, and the agent checks it against the last allowed one).

## 2. Web ⇄ bridge runner (runner token)

The bridge runner authenticates with a runner token like any runner (`Authorization: Bearer`). The web only accepts
these calls from the runner whose id it started as the bridge runner.

| Call | Body | Answer |
|---|---|---|
| `GET /api/v1/dynamic/bridge/agents` | | `[{agent_id, device: {model, android, sdk, abi, agent_version}, status, connected_at}]`, connected agents only |
| `GET /api/v1/dynamic/bridge/agents/{agent_id}/drop` | | `{reason, at, hint}`: why that agent's last connection ended, asked when it is missing from the listing. `unanswered` (it stopped answering pings without closing: the link went dead while it still looked up, which over USB is the `adb reverse` channel wedging) or `closed` (it closed the socket: the app or the switch). `null` when this process never saw it drop. `hint` is the sentence a failed session shows |
| `POST /api/v1/dynamic/bridge/agents/{agent_id}/cmd` | `{op, args, timeout_s}` | the agent's `result` (`ok`, `data`/`error`); 504 on timeout; 404 when the agent is not connected |
| `POST /api/v1/dynamic/bridge/agents/{agent_id}/install` | `{apk_path, package, session_id, reinstall?}` | resolves `apk_path` (the path from the start command) to the scan's file, creates a one-time download URL valid for 10 minutes, sends `install`, returns the result. With `reinstall: true` (403 unless the session was started with `options.reinstall`) it first sends `uninstall` for the session's package; when that fails the answer is `{ok: false, error: "uninstall before install: <agent error>"}` and nothing is installed |
| `POST /api/v1/dynamic/bridge/agents/{agent_id}/tunnels` | `{port, session_id}` | `{local_port}`: a listener on `127.0.0.1` only; each accepted connection becomes a stream (`tcp_open`) |
| `DELETE /api/v1/dynamic/bridge/agents/{agent_id}/tunnels/{local_port}` | | closes the listener and its streams |

One-time APK download: `GET /api/v1/dynamic/agents/apk/{one_time_code}` with the agent's Bearer token. The code is
bound to that agent and spent on use.

### 2.1 The stream socket

The agent may hold two sockets to `/api/v1/dynamic/agents/ws`. The first is the control socket: `hello`, `status`,
`ping`/`pong`, commands and their results. Right after `hello` the web answers `{"type": "welcome",
"stream_socket": true}`; an agent that understands it opens a second socket to the same URL with `?role=stream`
and the same token. That one carries the relay (section 3): the binary frames and the messages that must stay in
order with them, `tcp_connect`, `tcp_connected` and `tcp_close`. `tcp_open` stays on the control socket, since the
web waits for its result before it relays a byte.

Why: the tested app's traffic is the only thing here that can be megabytes long. On one socket a command, a ping or
a session's teardown queues behind it, so a busy app can make a healthy phone look dead. Each socket also gets its
own send lock on the web and its own reader thread on the phone.

The two live and die together: losing either ends the connection, so no stream outlives the socket that carried it.
The web refuses `?role=stream` with 4412 when there is no control connection to join or one is already attached. An
agent that never opens the second socket (before 0.3.4), or a server that never sends the welcome, keeps everything
on the one socket.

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
| `DYNAMIC_AGENT_BRIDGE_PYTHON` | the interpreter | The Python that runs the runner. It needs no `frida` module (each session uses a client from the pool); one that has it still works, and its version may serve as a pool entry |
| `DYNAMIC_FRIDA_CLIENTS` | `MALIMITE_FRIDA_CLIENTS` | Frida client pool, one venv per version `<dir>/<version>/`. Default `~/.cache/malimite/frida-clients` |
| `DYNAMIC_FRIDA_AUTO_INSTALL` | `MALIMITE_FRIDA_AUTO_INSTALL` | `true` (default): install a missing client version from PyPI on first use. `false`: such a device reports `frida_client_status: "missing"` and cannot start a session |
| `DYNAMIC_FRIDA_MATCH` | `MALIMITE_FRIDA_MATCH` | `exact` (default) or `major` |
| `DYNAMIC_AGENT_BRIDGE_JAVA_BRIDGE` | `MALIMITE_JAVA_BRIDGE` | Frida 17 Java bridge bundle (one serves every 17.x client) |
| `DYNAMIC_AGENT_BRIDGE_WEB_URL` | `MALIMITE_WEB_URL` | Optional. Default `http://127.0.0.1:<PORT>`, with `PORT` the same setting `web/run.sh` and the Dockerfile pass to uvicorn; set it when the server does not listen on loopback |

**Getting the app.** `DYNAMIC_AGENT_APK` (web/.env) names a Malimite Agent APK file. When set, `GET /agent/download`
serves it and `GET /agent/download/info` returns `{available, name, size, sha256}`, both without the API key (a phone
without the app has no key; the APK is the open-source agent and says nothing about this server), at most 10 downloads
per IP in 10 minutes. **Pair a device** shows the link and SHA-256, and the phone's pairing page offers
**Download Malimite Agent**. Name the file with its version (e.g. `malimite-agent-0.3.0.apk`): the name is shown as is.

The web restarts the child if it exits (at most once a minute) and stops it on shutdown. Its log goes to
`<scan_dir>/../agent-bridge.log`.

## 5. Bridge runner backend (`MALIMITE_BACKEND=agent`)

`AgentBridgeBackend` (runner/malimite_runner/backends/agent.py):

- `list_devices` / `device_info`: one device per connected agent: serial `agent:<agent_id>`, label = model, platform
  android, preflight from the agent's status (`abi`, Android version, `root` = `su` when the agent reports root,
  `frida_server` = running version or `none`, `frida_client`, `frida_match` and `frida_client_status` for the
  version of the agent's frida-server (`no_server` when its status has no `frida`), `agent_version`, `agent_modes`, `agent_status_verified: true`, since the paired agent sends it itself).
- `prepare(serial, apk, package)`: `consent` (summary: package, probes, server; with `reinstall` it also says the
  app is uninstalled first and its data deleted) → `force_stop` → `install` (with `reinstall: true` when the start
  command has it) → `frida_start`. An install refused with `INSTALL_FAILED_UPDATE_INCOMPATIBLE` (the phone has the
  package signed with another key) fails with what happened and what to do; an agent without `uninstall` ("Unknown
  op: uninstall") fails with "This Malimite Agent cannot uninstall apps yet…".

### Needed in Malimite Agent: `uninstall`

"Replace an install signed with another key" (`options.reinstall`) needs a session command the agent does not have
yet (BridgeService.kt has no `uninstall` op; until it does, such a session fails before anything is installed and
asks the tester to uninstall the app by hand). The op: `"uninstall" -> { val pkg = packageArg(args); su("pm
uninstall $pkg", "pm uninstall"); JSONObject() }`, listed in `SESSION_OPS` so `session_id` must be the last allowed
session, and refused when `package` is not that session's package. "Unknown package" / not installed is not an
error. The consent prompt already carries the warning in its summary.
- `open_run`: the pool client for the version `frida_start` returned (installed when allowed; a
  `runner.frida_client` event says which) → `tunnels` to the agent's frida port → the Frida worker connects to
  `127.0.0.1:<local>` with `frida_start`'s token and does spawn/attach/script exactly as for `AndroidBackend.open_run`
  (shared code, not a copy; attach on Android 15+ by `MALIMITE_FRIDA_SPAWN`, from the listing's `sdk`).
  No frida-server: the session fails with "This device has no frida-server. Install one in Malimite Agent › Frida
  server." A `frida` module in the runner's own Python, if any, is not used.
- `setup_traffic` / `teardown_traffic`: section 7.
- `app_uid`: `app_uid` command. Teardown: close tunnels, `force_stop`.

## 6. Security

- The phone owner decides: sessions are off with one switch, and each session needs a tap on the phone.
- The relay reaches only the agent's frida-server port, never other localhost services on the phone.
- frida-server runs as root on 127.0.0.1, which every app on the phone can reach: it runs with a per-start token, and
  during a session an iptables owner guard lets only root, adb and the agent connect (section 1, `frida_start`).
- Tunnel listeners bind to 127.0.0.1 on the server; bridge calls need the bridge runner's token.
- The APK URL is one-time, agent-bound and short-lived; the agent verifies size and SHA-256 before installing.
- Root actions (install, frida, force-stop) use su and fail clearly without it.
- Rate limits (`web/app/dynamic/ratelimit.py`, in memory, per process; HTTP 429 with `Retry-After`):

  | Endpoint | Limit |
  |---|---|
  | `POST /agents/pair` | 10 attempts/min per IP; 20 wrong codes/10 min per IP; 60 wrong codes/min from all IPs |
  | heartbeat, unpair, APK download | 120/min per IP, 30/min per agent (heartbeat is 2/min) |
  | any agent token route or the WebSocket | 20 unknown tokens/10 min per IP locks the IP out |
  | WebSocket connect | 60/min per IP, 20/min per agent (close 4429 before accept) |

  A pairing code is `secrets.token_urlsafe(16)` (128 bits) and lives 10 minutes, so the global cap allows at most
  600 guesses per code: a success chance of 600 / 2^128 (about 2e-36) per live code. The global cap lets anyone
  delay pairing by up to a minute; the code's entropy alone would suffice, the cap only keeps the noise down.
  Client IP is the socket peer as uvicorn reports it: uvicorn takes X-Forwarded-For only from `--forwarded-allow-ips`
  (default 127.0.0.1). Behind a proxy on another host, set that to the proxy's address, or every client shares the
  proxy's limits. Several web workers would each keep their own counts.

## 7. Traffic capture through the bridge (phase 2)

A phone that reaches the server through a VPN (Tailscale, WireGuard, a corporate VPN) cannot also run Malimite
Agent's capture VPN: Android allows one VPN at a time, and starting ours would cut the bridge. So the bridge
captures with root instead, and leaves any VPN alone:

```
target app ──TCP──▶ iptables (nat OUTPUT, -m owner --uid-owner <app uid>) REDIRECT ──▶ agent listener 127.0.0.1:<L>
agent: getsockopt SO_ORIGINAL_DST ──▶ new relay stream to the web target "socks" ──▶ SOCKS5 CONNECT <orig ip:port>
web: 127.0.0.1:<runner mitmdump socks5 port>  ──▶ mitmproxy sees the flow; it is the target app's (only its uid is redirected)
```

Root is required. Without it `redirect_start` fails with "Traffic capture over the bridge needs root on the
phone"; the session fails at start with that reason.

### 7.1 Agent-initiated streams

Section 3 streams are opened by the web (odd ids). For traffic the agent opens them (**even** ids, increasing):

| Direction | `type` | Fields |
|---|---|---|
| agent → web | `tcp_connect` | `stream`, `target` (a name the web registered for this agent, e.g. `"socks"`) |
| web → agent | `tcp_connected` | `stream`, `ok`, `error` (when not ok) |

Bytes then flow as binary frames exactly as in section 3, ended by `tcp_close` from either side. The web connects
only to targets the bridge runner registered (7.2), and only to `127.0.0.1`, with a 5 s timeout. It refuses
(`ok: false`) an id in use, an unknown target and more than 64 open agent-initiated streams per connection; an id
that is not an even uint32 above 0 is refused with `stream: null`.

### 7.2 Bridge API additions (runner token)

| Call | Body | Answer |
|---|---|---|
| `POST /api/v1/dynamic/bridge/agents/{agent_id}/targets` | `{name, port, session_id}` (`name`: `[a-z]{1,16}`) | `{}`; the agent may now `tcp_connect` to `name`, which the web maps to `127.0.0.1:port` |
| `DELETE /api/v1/dynamic/bridge/agents/{agent_id}/targets/{name}` | | removes it and closes its streams |

Targets end with the agent's connection.

### 7.3 Agent commands

| `op` | `args` | `data` | Notes |
|---|---|---|---|
| `redirect_start` | `session_id`, `package`, `target` (the 7.2 name, `"socks"`), `block_quic` (bool, default true) | `{port, uid}` | Needs root and the allowed session. Resolves the package's uid, starts a listener on `127.0.0.1:<ephemeral>`, and adds a chain `MALIMITE` (iptables and ip6tables, nat OUTPUT) that REDIRECTs that uid's TCP (except to 127.0.0.0/8 and ::1) to the listener, plus a filter-table rule that REJECTs that uid's UDP 443 so QUIC falls back to TCP. Each accepted connection: read `SO_ORIGINAL_DST` (IPv4) / `IP6T_SO_ORIGINAL_DST` (IPv6) with a small JNI helper; a connection whose original destination is the listener itself is closed (another app connecting directly). Then `tcp_connect` to the target, a SOCKS5 no-auth handshake with CONNECT to the original address (IPv4/IPv6 literal), and relay. |
| `redirect_stop` | `session_id` | `{}` | Removes the chain and its jumps, closes the listener and streams. |
| `system_ca_install` | `session_id`, `cert` (base64 DER, one X.509 certificate, ≤ 8 KiB) | `{name}` | Needs root. The agent writes it as `<subject_hash_old>.0` and runs a **fixed** script equivalent to the runner's `system_ca_script` (bind mounts over `/system/etc/security/cacerts` and the conscrypt APEX store, also inside zygote namespaces). No script text comes from the server. |
| `system_ca_remove` | `session_id` | `{}` | The fixed teardown script. |

The agent removes the `MALIMITE` chain, the reject rule and its CA mounts: on `redirect_stop`/`system_ca_remove`,
when the bridge connection drops, when sessions are switched off, and when the service starts (leftovers from a
crash). A target app must never be left without network.

### 7.4 Bridge runner

`AgentBridgeBackend.traffic_needs_socks = True`, so the session manager starts mitmdump with its SOCKS5 listener
for every bridge capture (whatever `traffic_mode` says: the redirect captures all of the app's TCP).
`setup_traffic`: `targets(name="socks", port=socks_port)` → `redirect_start` → `system_ca_install` when the session
asked for a system CA → notes ("all of <package>'s TCP is redirected to the proxy by Malimite Agent (root); other
apps and VPNs are untouched"). `teardown_traffic`: `redirect_stop`, `system_ca_remove`, delete the target; every
step is tried. Flows from the SOCKS5 listener are tagged `app_owned` as today. The consent summary says that the
app's traffic will be captured.
