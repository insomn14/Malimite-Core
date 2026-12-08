# DAST end-to-end harness

Runs real Malimite (web service, runner, static scan, Frida probes) against an Android emulator and checks the
results. Python 3 stdlib only.

    python3 tools/dast-e2e/run.py --repo <checkout or worktree> \
      --frida-server /path/to/frida-server-16.5.1-android-x86_64 [--port 7185] [--keep]

What it does:

1. Checks that `emulator-5554` is connected (`--boot-emulator Pixel_7` starts it, and kills it at the end) and
   that device port 27042 is not held by a frida-server Malimite did not start.
2. Builds `cli/target/malimite-cli.jar` in `--repo` if it is missing (`--build-cli` forces it) and the lab APK
   from a copy of `tools/dast-lab-app`.
3. Starts `<repo>/web` on `--port` with `DYNAMIC_ENABLED=true`, an empty `API_KEY`, and `SCAN_DIR`,
   `DYNAMIC_RUNNERS_PATH` and the runner workdir in a fresh temp dir. Never port 7070, never `~/.malimite`.
4. Creates a runner token and starts `<repo>/runner` with the emulator profile: `--runner-python` (default
   `$E2E_RUNNER_PYTHON` or `python3`; it must have `frida==16.5.1` and `websockets`, checked first), managed
   frida-server, no Java bridge. A venv for it: `uv venv venv-emu16 && uv pip install -p venv-emu16/bin/python
   "frida==16.5.1" "websockets>=13,<14"`.
5. Uploads the APK, waits for the static scan, runs one session with five probes (consent scope note `E2E`),
   launches the app, stops, finalizes, and checks verdicts, findings, `report.html` and `findings.sarif`.
6. Runs a short session with `capture_traffic` and `system_ca`, and checks the device teardown (proxy, reverse,
   CA directory, `runner.cleanup`).
7. Stops every process it started (by recorded pid, plus the malimite-frida-server the runner left on the
   device), uninstalls the lab app (unless `--keep`), and checks the
   device is clean.

Output: one `PASS`/`FAIL` line per check with the elapsed time, and the evidence for each failure (verdict
reasons, event kinds, log tails). `result.json` is written to the temp dir (and `--json-out`). The exit code is
non-zero on any failure. No `.pyc` files are written into `--repo`. The temp dir, with `web.log` and `runner.log`, is kept on failure or with `--keep`.

A lab app already on the device is uninstalled first: every build signs it with a new throwaway key, so
`adb install -r` would fail.

Branch checks, added on top of the baseline (which always runs in full):

| Flag | Branch | Adds |
|---|---|---|
| `--probe-coverage` | feat/dast-probe-coverage | probe versions 1.1.0, no 0212 verdict, one `storage.file.write` per lab file with the right `append`, the app's own text reports no failed write |
| `--guided` | feat/dast-guided-mode before the merge | a guided session: tick before running and after the end get 409, tick 0202 while running, 65 s, 0202 CONFIRMED, no NOT_REPRODUCED |
| `--guided-merged` | feat/dynamic-d2 after the merge | the same session, ticking 0221 and 0232: 0232 and 0202 CONFIRMED, 0221 NOT_REPRODUCED, NOT_REPRODUCED only on ticked rules, other unconfirmed rules INCONCLUSIVE |
| `--onboarding` | feat/dast-device-onboarding | `MALIMITE_FRIDA_SERVER` as a directory, device info (abi, sdk, root, frida_client), a foreign `adb reverse` survives the runner's hello |
| `--ci-client PATH` | feat/dast-ci-gate | runs that `malimite_ci.py --dynamic` against the harness, launches the app, expects exit 1 and 0232 CONFIRMED |
| `--agent` | D4a–D4d (AI Assistant on dynamic analysis, agent definitions, sub-agents, presets/Bypass/usage) | registers a *custom* provider pointing at a scripted OpenAI-compatible stub the harness runs, then drives the assistant's dynamic tools through the real `/chat`: the deterministic plan, a start that pauses and starts nothing until `/confirm-tool` approves it (consent recorded from the chat), reading the session's events back, an approved stop, the audit log (approver, hashed arguments, per-chat and scan-wide budget), Plan mode refusing a start on the server, and a probe draft that is stored, read, approved into `DYNAMIC_PROBES_USER_DIR` and then actually loaded in a session on the device. Then D4b: every provider's `caps.tool_use`, an agent definition whose `permission_cap` and `tools_allowlist` refuse a start the session's own mode would have asked about (audited with its `agent_id`, provider and model), a role prompt that reaches the model, `data_policy: local_only` refusing a remote vendor, and an agent whose primary provider answers 400 falling back to the next entry in its chain (a second stub). Then D4c: `spawn_agent` starting a sub-agent that runs its own transcript on its own vendor (a third stub, so parent and child queues stay ordered), the child listed under its parent with only its own role prompt and tools, the spawn tools never offered to it, `await_agents` handing the summary back, a child's own spawn attempt refused by the server, and a child whose parent is capped at Plan being denied a device action its own definition would have allowed (audited with `root_session_id` so the family shares one budget). Then D4d: the five built-in presets listed and refused for edit or delete, Bypass refused without the analyst's acknowledgement and then running a device action with no confirmation card at all (audited as `bypass_mode`) before dropping back to Plan the moment the session ends, the token counts the stub reported stored per chat, and `dynamic_summary.json` plus report.html carrying the agent appendix at template version 16. Runs last: it starts its own sessions. No LLM quota is spent |

| `--sample-app` | D2/D3 (feat/d2d3-finish) | replaces the lab baseline: `tools/dast-sample-app` against its `expected.json`. A1 static rules and assessment controls; A2 the seven passive probes with `--es scenario all` (verdicts, static rows, occurrences, report.html, SARIF); A3 capture with the system CA (DYN-NET-* findings, PIN FAIL, `pinning_observed`, teardown incl. iptables, CA mounts, VPN); A4 `net-pinning-bypass` refused without `confirm_bypass`, then PIN PASS and the pinned flow; A5 override set/clear (actor, history, report) and evidence mark/unmark. The web runs with a throwaway `API_KEY` |

Frida client pool: the run uses its own pool in the temp dir (`MALIMITE_FRIDA_CLIENTS`, never
`~/.cache/malimite/frida-clients`), with a symlink per `--frida-client VERSION=VENV`. Automatic install is off unless
`--frida-auto-install`. The runner Python only needs `websockets`. Each session's `runner.frida_client` events are
printed and kept in `result.json` (`frida_clients`); `--expect-frida-client 16.5.1` checks every session used that client.

    # managed 16.5.1 on device port 27052, next to Malimite Agent's frida-server on 27042
    run.py --repo . --sample-app --frida-port 27052 --frida-server frida-server-16.5.1-android-x86_64 \
      --frida-client 16.5.1=venv-emu16 --frida-client 17.28.0=venv-17.28 --expect-frida-client 16.5.1
    # external mode: the frida-server already on device port 27042 (17.28.0), forwarded by the harness
    run.py --repo . --sample-app --frida-external 27042 --java-bridge java-bridge.js \
      --frida-client 17.28.0=venv-17.28 --expect-frida-client 17.28.0

When frida-server cannot spawn (17.28.0 on the Android 13 emulator), the harness opens the app as soon as the
session's `runner.launch` `waiting` event appears, and the probes attach.

`--frida-port 27052` runs the managed frida-server on another device port (`MALIMITE_FRIDA_SERVER_PORT`), so a
frida-server someone else runs on 27042 (for example the one Malimite Agent starts) is left alone.

Expected results live in `EXPECTED_VERDICTS` and `EXPECTED_DYN_FINDINGS` at the top of `run.py`. Extend them
when a branch adds probes or rules.

Do not `am force-stop` the lab app while the harness runs: that ends the session with
`detached: process-terminated`.
