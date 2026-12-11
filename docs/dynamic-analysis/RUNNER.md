# Running the Dynamic Analysis runner (Android)

The runner runs on the machine that has the device, next to adb. It connects out to the web
service, so no port on the device machine is opened (ADR-001). Status: D1, tested on an Android
emulator (Pixel 7 image, Android 13, google_apis x86_64) with frida-server 16.5.1 (Frida 17 also works, see the Java bridge note below).

## Requirements

- Python 3.10 or newer, with `websockets` (see `runner/requirements.txt`). The runner process does not import
  `frida`: each session runs Frida in a worker process with a client from the Frida client pool (below).
- adb on the PATH, or `MALIMITE_ADB` pointing at it.
- A frida-server for the device architecture, running on the device as root. Any version: official 16.x/17.x,
  Florida, strongR and other builds that report a release version (`frida-server --version`, for example `17.5.2`).

### Frida client pool

The Frida client must be the same version as the device's frida-server, and each device may run another version.
So the runner keeps one virtualenv per Frida version under `MALIMITE_FRIDA_CLIENTS` (default
`~/.cache/malimite/frida-clients`):

    ~/.cache/malimite/frida-clients/16.5.1/bin/python    # a venv with frida==16.5.1
    ~/.cache/malimite/frida-clients/17.28.0 -> /opt/venvs/frida17   # a symlink to an existing venv works too

An entry counts only when `<entry>/bin/python -I -c "import frida"` reports the entry's version (checked once per
runner process). For each session the runner reads the version of the frida-server it will use, picks the client of
that version, and runs `runner/malimite_runner/frida_worker.py` with it (`python -I`, so only the venv's packages are
seen). The worker does the spawn or attach, loads the probes (it checks their hashes again) and relays events as JSON
lines; its stderr goes to the runner log. On stop the runner asks it to detach; the worker gives unload + detach 2 s
(unloading the Java hooks from a live, attached app can block) and exits, and the runner terminates it by its own pid
if it has not exited after 3 s. The run's cleanup (forward and port guard, or the bridge tunnel and `force_stop`) and
the traffic teardown run at the same time, so a stop ends within the session manager's 8 s.

A stop while the session is still `preparing` (the consent prompt, the install, or waiting for the app in attach mode)
does not wait for that step: the wait for the app and for the worker are cancelled, a step that cannot be interrupted
is left to finish on its own (a run it starts anyway is stopped), the capture is torn down, and the session ends
`aborted` with `stopped before the probes were loaded`. Each command from the web runs as its own task, so the stop
is read while a start is still waiting.

- `MALIMITE_FRIDA_MATCH=exact` (default) needs the exact version. `major` uses the newest pool client with the same
  major version when there is no exact one (the `runner.frida_client` event then says `match: "major"`).
- `MALIMITE_FRIDA_AUTO_INSTALL=1` (default) installs a missing exact version: a new venv (`uv venv` when `uv` is on
  the PATH, else `python -m venv`) with `frida==<version>` from PyPI, wheels only (`--only-binary=:all:`). The version
  must look like `17.5.2`. Two sessions never install the same version at once (a file lock), the venv is built in a
  temporary directory and renamed into place, and a failed install leaves nothing behind. Each install, and each
  failure, is one JSON line in `<pool>/install.log` (time, version, wheel file names and the SHA-256 of each
  installed dist's `RECORD`). Set `0` to use only what is already in the pool.

A session emits `runner.frida_client` (`state`: `installing`, `ready` or `failed`, `version`, `match`, `error`)
before the worker starts. Without a usable client the session ends with what to do, for example "No Frida client
17.28.0 and automatic install is off; set MALIMITE_FRIDA_AUTO_INSTALL=1 or add a venv under
~/.cache/malimite/frida-clients/17.28.0".

Two ways to provide frida-server:

- **External (recommended for real devices):** you start frida-server yourself on a port of your
  choice and forward it: `adb forward tcp:4321 tcp:4321`. Set `MALIMITE_FRIDA_PORT=4321`. The
  runner does not push, start, forward, or remove anything. It also does not need `adb root`.
- **Managed (emulators, userdebug builds):** set `MALIMITE_FRIDA_SERVER` to a frida-server binary,
  or to a directory of frida-server release files (see below). The runner runs `adb root`, pushes the
  binary, starts it on device port 27042, and manages the forward. This needs adbd running as root.
- **Managed, from Malimite Agent:** leave both variables unset and use the frida-server Malimite Agent bundles or
  downloaded (see [Malimite Agent](#malimite-agent-per-app-traffic-no-root)), whatever its version. The runner uses
  it as in managed mode, with the pool client of its version.

### A directory of frida-server binaries

`MALIMITE_FRIDA_SERVER` may point to a directory instead of one file. Name the files as on the Frida
releases page, extracted with `xz -d`:

    ~/frida-servers/frida-server-16.5.1-android-x86_64
    ~/frida-servers/frida-server-17.5.2-android-arm64

For each device the runner picks a `frida-server-<version>-android-<arch>` file, `<arch>` from the device ABI
(`arm64-v8a` → `arm64`, `armeabi-v7a` → `arm`, `x86_64`, `x86`), and `<version>`: the version the device
already runs, when the directory has it; else the newest version that has a client in the pool; else the newest
version (its client is then installed, see above). When no file fits the ABI, the session fails with an error that
lists what the directory has. A single file is used as is; its version comes from its name when it follows the
pattern, else from the running server.

In external mode, use one device per runner: the forward is for one port.

## Environment

| Variable | Required | Meaning |
|---|---|---|
| `MALIMITE_RUNNER_TOKEN` | yes | From `POST /api/v1/dynamic/runners/token`. Shown once. |
| `MALIMITE_WEB_URL` | no | Default `http://127.0.0.1:7070`. The runner joins it with the WebSocket path. |
| `MALIMITE_FRIDA_PORT` | external mode | Local port where you forwarded your frida-server (`adb forward tcp:<port> tcp:<port>`). |
| `MALIMITE_FRIDA_SERVER` | managed mode | Path to a frida-server binary for the device architecture, or a directory of them (see above). Unset: the frida-server of Malimite Agent. |
| `MALIMITE_FRIDA_CLIENTS` | no | The Frida client pool, default `~/.cache/malimite/frida-clients` (see above). |
| `MALIMITE_FRIDA_MATCH` | no | `exact` (default) or `major`. |
| `MALIMITE_FRIDA_AUTO_INSTALL` | no | `1` (default): install a missing client from PyPI. `0`: never. |
| `MALIMITE_FRIDA_SERVER_PORT` | no | Managed mode: device port the managed frida-server listens on. Default 27042; set another port when a frida-server someone else runs already holds 27042. The binary is then pushed as `malimite-frida-server-<port>`, so a `malimite-frida-server` Malimite Agent started is neither replaced nor killed. |
| `MALIMITE_FRIDA_SPAWN` | no | `auto` (default): attach on Android 15+ (SDK 35), spawn below. `never`: always attach. `always`: always spawn. See [frida-server port guard and attach mode](#frida-server-port-guard-and-attach-mode). |
| `MALIMITE_JAVA_BRIDGE` | yes, with Frida 17 | Path to the Java bridge bundle (see below). |

### Java bridge (Frida 17)

Frida 16 provides `Java` to every script. Frida 17 does not, so the probes fail with
`ReferenceError: 'Java' is not defined` unless a bridge bundle is part of the script. Build it once
with Node and npm installed:

    runner/tools/build-java-bridge.sh ~/malimite/java-bridge.js

The versions are pinned in the script (`frida-java-bridge` 7.1.0, `frida-compile` 19.1.0). The
bundle is not committed to the repository, because `frida-java-bridge` is LGPL-2.0 with the
WxWindows exception, and that choice belongs to the maintainers. The runner refuses to start a
Frida 17 session without the bundle, and says so in the session error. One bundle serves every 17.x client
(one built with 17.5.2 runs on 17.28.0); the worker prepends it only when its client is 17 or newer.
| `MALIMITE_API_KEY` | if the server has `API_KEY` | Used to download the APK. |
| `MALIMITE_ADB_CONNECT` | no | Comma-separated `host:port` targets to `adb connect` before listing devices, for example `192.168.0.111:5555`. |
| `MALIMITE_SERIALS` | no | Comma-separated adb serials this runner may use, for example `emulator-5554,R58M123`. Other devices are never probed, listed (also in later `devices` updates), or prepared; a start for one fails. The runner logs each skipped serial once. Empty or unset: every device `adb devices` shows. Only the `android` backend. |
| `MALIMITE_RUNNER_LABEL` | no | Shown in the UI. |
| `MALIMITE_ADB` | no | adb binary, default `adb`. |
| `MALIMITE_RUNNER_WORKDIR` | no | Where downloaded APKs go while a session runs. Each APK is deleted when its session ends. |

## Start

    cd runner
    PYTHONPATH=$PWD MALIMITE_RUNNER_TOKEN=... MALIMITE_WEB_URL=http://127.0.0.1:7070 \
      MALIMITE_FRIDA_SERVER=/path/to/frida-server-16.5.1-android-x86_64 python3 -m malimite_runner -v

Or, after `pip install './runner[android]'`, the one line that **Create runner token** prints on the
Dynamic › Devices page (it fills in the URL and the token; set the frida-server path, and replace
`YOUR_API_KEY` when the server has an API key):

    MALIMITE_WEB_URL=http://127.0.0.1:7070 MALIMITE_RUNNER_TOKEN=... MALIMITE_FRIDA_SERVER=/path/to/frida-servers malimite-runner

Add `--fake FIXTURE` to replay a recorded event file instead of driving a device. That mode needs
no Frida and no device, and is what the contract tests use.

The web service must run with `DYNAMIC_ENABLED=true`. Without it, the runner's connection is
refused.

## Emulator profile (Frida 16.5.1)

On the Android 13 (SDK 33) x86_64 emulator used for
testing, Frida 17.5.2 attaches but cannot spawn: `device.spawn()` times out with
`unexpectedly timed out while waiting for app to launch`, for the test app and for system apps alike.
Frida 16.5.1 spawns normally on the same emulator, so use that profile there:

- The 16.5.1 client in the pool: installed on the first session (`MALIMITE_FRIDA_AUTO_INSTALL=1`), or a venv
  linked in by hand (`ln -s /path/to/venv-emu16 ~/.cache/malimite/frida-clients/16.5.1`).
- frida-server 16.5.1 for `x86_64`, from the Frida releases page, extracted with `xz -d`. Point
  `MALIMITE_FRIDA_SERVER` at it. The runner pushes it and starts it in managed mode (root is needed).
- No Java bridge: Frida 16 provides `Java` itself, so leave `MALIMITE_JAVA_BRIDGE` unset.

Checked on this profile: the device runs 16.5.1 after the runner's push, a session goes
`preparing → running → done`, `detect.root` events reach the web service, and five sessions in a row
finish with no rejected state change. Traffic capture was checked on the 17.5.2 profile only.

When the binary changes, the runner stops every running `malimite-frida-server` with SIGKILL and waits
for them to exit before it pushes and starts the new one. A copy from another version ignored SIGTERM
on the emulator and kept running next to the new one, so a plain `kill` of the first pid was not enough.

## Device preflight

When the runner lists devices it gathers, with short read-only adb calls (5 s each, 20 s per device
in total, up to four devices in parallel): Android version and SDK (`getprop`), ABI
(`ro.product.cpu.abi`), root (`adb shell id` or `su -c id` giving uid 0; `adb-available` when neither
does but the build is debuggable and not a `user` build), the version of a running frida-server
(`/proc/<pid>/exe --version`, which needs root), and the Frida client for the frida-server a session would use (the
managed binary or Malimite Agent's when there is one, else the running one): `frida_client_status` is `available`
(in the pool), `installable` (auto install is on), `missing`, or `no_server`. In
managed mode it also reports which frida-server file it would push, or why none fits; without
`MALIMITE_FRIDA_SERVER` that is "frida-server 16.5.1 from Malimite Agent", or why the agent's copy cannot be used
(no frida-server in the app yet). Listing never
runs `adb root`, since restarting adbd drops every adb forward and reverse on the device; a managed
session still runs it in its prepare step, as before. The result is reused for 30 seconds and sent in
`hello` (PROTOCOL.md section 4), so it reflects the moment the runner connected; restart the runner to
check again. A check that fails or times out is reported as `unknown`, and the remaining checks on that
device are skipped. `su -c id` is asked once per device and its answer kept until the next session starts,
since a root manager without a shell grant may prompt on every call. In external mode the runner never
runs `adb root`, also not for traffic capture: root steps there use adbd's own root or `su`.

The Dynamic › Devices page shows these as columns, and a preflight list for the selected device with
a mark per check (ok, warning, or unknown). The fake backend (`--fake`) reports the values of the
emulator profile above, so the page can be tried without a device.

## What the runner does for a session

1. Downloads the scan's APK from the web service and checks its SHA-256.
2. Runs `adb root`, picks the frida-server for the device (see above), makes sure it runs on the device (pushes it to
   `/data/local/tmp/malimite-frida-server` and starts it on port 27042, replacing an old copy when
   the SHA-256 differs), forwards a local port, and installs the APK with `adb install -r -t` (after
   `adb uninstall <package>` when the start command has `reinstall`). An install refused with
   `INSTALL_FAILED_UPDATE_INCOMPATIBLE` fails with what happened and what to do.
3. Verifies every probe's pinned hash (and refuses a `bypass`-intrusiveness probe unless the start
   command's `bypass_confirmed` is set), picks (or installs) the Frida client of the frida-server's version, then,
   in the Frida worker, spawns the app, attaches, loads one combined script, and resumes the app.
4. Streams numbered events to the web service and keeps each one until it is acked, so a dropped
   connection does not lose events.
5. On stop, unloads the script, detaches, and removes the forward and the port guard. The app keeps running. The
   APK file is deleted.

## frida-server port guard and attach mode

frida-server listens on `127.0.0.1:<port>` on the device and runs as root, so without protection any app on the
device can connect to it and instrument any process. Two layers:

- **Token.** A frida-server the runner starts (managed mode, or Malimite Agent's binary copied over adb) gets a new
  random `--token` per start, when its `--help` offers that option (official 16.x and 17.x do; a fork that does not
  starts without one). The token is fed to the device shell on stdin, so it is on no command line of the runner host
  (`ps` on a shared machine), of adb or of su (Magisk logs su commands). frida-server's own argv holds it, but that
  process is root's and `/proc` is mounted `hidepid=2` (Android 7+), so apps cannot read it; only root and the
  `readproc` group (shell, i.e. adb) can. It stays in the runner's memory and the Frida worker's stdin. A running copy
  this runner process did not start (its token is unknown) is replaced.
- **iptables owner guard.** While a session runs, a filter `OUTPUT` chain `MALIMITE_FRIDA_ADB` resets TCP to the
  frida-server port over `lo` (127.0.0.1, ::1 and the device's own addresses; IPv6 best effort) unless the socket's
  owner is root (0), shell (2000: `adb forward` goes through adbd) or Malimite Agent's uid. This also protects a
  frida-server the operator started (external mode, or one Malimite does not manage), which has no token. It needs
  root; it is removed when the run ends, is stopped or fails to start, and on runner start (reconcile) for a chain an
  earlier runner left behind. Malimite Agent's own chain is `MALIMITE_FRIDA`; neither removes the other.

Preflight reports the result as `frida_guard` (`token+iptables`, `token`, `iptables`, `none`) and
`frida_guard_reason`: before a session what one would get, afterwards what the last one got. A session with less
than `token+iptables` says so in its `runner.launch` event.

**Attach on Android 15+.** Spawning makes frida-server inject into zygote and system_server; on a Xiaomi with Android
16 (HyperOS, KernelSU, arm64) system_server crashed during a session. With `MALIMITE_FRIDA_SPAWN=auto` (default) the
runner attaches on SDK 35 and later: the session shows a `runner.launch` event (`state: attaching`, then `waiting`)
asking you to open the app on the phone, and the probes attach once it runs, so its start-up is not observed. When the
probes are loaded the runner sends `runner.launch` with `state: attached` ("Probes are active: exercise the app now");
the live console shows a banner until then, since anything done in the app before it is missed. A
frida-server the runner starts for attach mode also gets `-C` (no crash reporter integration in system_server) and
`-P` (no preload into zygote) when it offers them. `MALIMITE_FRIDA_SPAWN=always` restores spawning.

In attach mode Frida touches the app alone: the runner finds its pid without Frida (`adb shell pidof`, or the agent's
`app_pid` over the bridge) and the worker attaches to that pid. Frida's application list (`enumerate_applications`)
injects an agent into system_server; on the same Xiaomi, after that frida-server was later stopped with `kill -9`,
system_server crashed in a leftover Frida hook (SIGSEGV in `OomAdjuster.setAppAndChildProcessGroup`) when the next
session reinstalled the app. Malimite Agent 0.3.0 also stops frida-server with SIGTERM first (it then unloads its
agents) and keeps a server it started instead of restarting it for every session.

## Known limits (D1)

- The device must be rooted, as above. Root detection inside the app is observed, not bypassed.
  Apps that check for root and exit will end their session with `error: detached: process-terminated`.
  The events before the exit are kept.
- The frida-server binary is not downloaded automatically. Put the right version on disk yourself, or use a
  Malimite Agent build that bundles it.
- Pause drops events on the runner and reports the count when the session resumes
  (`runner.dropped`, reason `paused`). The app itself keeps running.
- Only `.apk` scans. XAPK bundles and iOS are not supported yet.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Session goes to `error` with "frida-server did not start" | adbd is not root, or port 27042 on the device is taken. Run `adb root` and check `adb shell pidof malimite-frida-server`. |
| `error: detached: process-terminated` right after start | Often the app's own root or Frida check. Check the app's own log (`adb logcat`) for the reason. |
| "probe ... does not match its pinned hash" | The probe files changed after the session was created. Create a new session. |
| Device list is empty | `adb devices` must show `device` (not `unauthorized`). Use `MALIMITE_ADB_CONNECT` for network devices. |

## Traffic capture (D2)

Needs `mitmdump` (mitmproxy) on the runner host, on `PATH` or named by `MALIMITE_MITMDUMP`, and `openssl` for
the system-CA mode. Neither is bundled or installed for you.

- Turn on "Capture HTTP(S) traffic" in the session launcher. This routes **all** of the device's HTTP(S)
  traffic through the proxy, not only the app's, until the session ends.
- System CA mode needs root: `adb root` (emulator or userdebug build) or a working `su` (the runner then runs the system-CA steps through `su -c`). It bind-mounts a copy of the CA store over the
  system store (and, on Android 14+, over the conscrypt APEX store, including the zygote mount namespaces). The
  system partition is not modified, and the overlay is removed at the end of the session or on reboot.
  The Android 14+ path is written from the documented technique and is not verified on hardware.
- Without system CA mode the CA is copied to `Downloads/malimite-mitm-ca.crt` and you install it by hand. Apps
  that only trust system CAs will still reject it.
- A client that refuses the proxy certificate is reported as `net.tls.pin`. Nothing is bypassed, unless the
  session deliberately loads the `net-pinning-bypass` probe (intrusiveness `bypass`, double-confirmed), which
  defeats pinning so the pinned app's traffic can be captured and emits `net.tls.pin` with `action: "bypassed"`.

| Symptom | Cause and fix |
|---|---|
| "mitmdump was not found" | Install mitmproxy or set `MALIMITE_MITMDUMP`. |
| "system CA install failed" | neither `adb root` nor `su` gives uid 0, or the device image blocks bind mounts. Use a Google APIs (not Play) emulator image. |
| A `runner.cleanup` event with `clean: false` | The device may still send traffic through the proxy. Run `adb shell settings put global http_proxy :0` and `adb reverse --remove-all`. The next runner start also tries this. |
| No traffic from one app | It probably pins certificates. Look for `net.tls.pin` events. Absence of findings for its hosts is not evidence of safety. |

## Malimite Agent (per-app traffic, no root)

When the [Malimite Agent](https://github.com/insomn14/malimite-android) app (`io.malimite.agent`) is installed on
the device, a session with traffic capture routes **only the app under test** to the proxy, through the agent's
per-app VPN. The device-wide `http_proxy` setting is not touched. The runner sets the `ACTIVATE_VPN` app-op so no
consent dialog blocks the session, starts the VPN with `am start` (the agent's control activity requires
`android.permission.DUMP`, which only the adb shell holds), hands it the session's proxy CA, and waits for the agent
to confirm. Teardown stops the VPN. On reconnect, a VPN an earlier runner left pointing at `127.0.0.1` is stopped.
The `runner.traffic` event says which path was used.

**Agent status.** The runner reads the agent's state (VPN, CA, frida-server, capture modes) from its content
provider: `adb shell content query --uri content://io.malimite.agent.status/status` returns one row,
`Row: 0 json={...}`. The provider requires `android.permission.DUMP` (only the adb shell holds it) and only the app
that owns the authority can answer; the runner checks in `dumpsys package io.malimite.agent` that the agent's
`StatusProvider` owns `io.malimite.agent.status` before reading it. When it does, a failed read gives no status and
logcat is never read. Only an agent without the provider falls back to the older `MALIMITE_AGENT {json}` logcat
line (with a nonce); any app can write such a line, so that device reports `agent_status_verified: false` and the
web preflight shows a warning. Either way the frida-server path is never taken from the status.

Pairing (Dynamic › Devices › Pair a device) shows a one-time QR code. The phone's camera opens
`<server>/agent/pair#<code>`, a page with an **Open in Malimite Agent** button that hands the `malimite://pair`
link to the app; the code stays in the URL fragment, out of server logs. A paired agent reports its VPN and CA
state, every 30 seconds while a capture runs, listed under **Paired agents**. Unpairing in the app removes it there
too.

**Tunnel mode.** By default the agent only sets the system proxy for the app, so apps that ignore it (Flutter, some
native stacks) are not captured. Tick **Capture all of the app's traffic** in the session launcher (offered when the
device's agent reports tunnel support), or set `MALIMITE_TRAFFIC_MODE=tunnel` on the runner as the default for
sessions that do not choose, to capture them too: mitmdump then
also listens as a SOCKS5 proxy (a second port, also `adb reverse`d), and the agent (0.2.0+) routes all of the app's
IPv4 and IPv6 traffic into a packet tunnel that hands each TCP connection to that SOCKS5 port. DNS is answered
inside the tunnel with placeholder addresses, so the proxy receives the host name and resolves it on the runner
host. Other UDP (QUIC) is dropped, so apps fall back to TCP. Proxy-aware stacks keep using the HTTP proxy listener.
An agent that cannot tunnel (older than 0.2.0) falls back to proxy mode and the `runner.traffic` notes say so.
Flows from the SOCKS5 listener are marked `app_owned: true`: only the app under test is on the agent's VPN.

### frida-server from the agent

A Malimite Agent build made with `-PfridaServerDir=<dir>` carries frida-server for each ABI in `<dir>` and reports
it in its status line as `frida: {abi, version, path}`. When `MALIMITE_FRIDA_SERVER` and `MALIMITE_FRIDA_PORT` are
unset, prepare copies the binary (whatever its version; the session uses the pool client of that version; a
downloaded binary must report the version the status line names) from the agent's install
directory (`<dir of pm path>/lib/<arch>/libfrida-server.so`; the path in the status line is not used, since any app
can write to logcat) to `/data/local/tmp/malimite-frida-server` as root and starts it there, with the same SHA-256
check and replacement as a pushed binary. It is copied rather than run in place so the process keeps the name the
runner looks for and kills. Otherwise the runner logs why and behaves as before: it expects a frida-server already
listening on device port 27042.

On a rooted phone the agent can also start that copy itself with `su` (a Start button on its screen, or
`am start -n io.malimite.agent/.ControlActivity --es cmd frida-start`). It uses the same file and port, so the runner
keeps a copy the app started.

## Which traffic belongs to the app

With capture on, all of the device's HTTP(S) traffic goes through the proxy, so system services and the browser
show up next to the app. The proxy only sees adb's side of each connection, so the runner reads
`/proc/net/tcp` and `/proc/net/tcp6` on the device (about four times a second, through `adb root` or `su`) and
matches the owning uid of each connection to the proxy against the app's uid (`pm list packages -U`). Each
`net.http` and `net.tls.pin` event then carries `app_owned`: `true` (only the app's uid), `false` (another uid),
or no flag (unknown: no root, uid not found, or the app and another uid were active at the same moment).
This is a heuristic. The web side shows `false` traffic with a "system" badge and never builds findings from it.

## End-to-end check

`tools/dast-e2e/run.py --repo <checkout> --frida-server <frida-server-16.5.1-android-x86_64>` runs the web
service, the runner (emulator profile above), a static scan of the lab app and two sessions against
`emulator-5554`, then checks the verdicts, report, SARIF and device teardown. See `tools/dast-e2e/README.md`.
