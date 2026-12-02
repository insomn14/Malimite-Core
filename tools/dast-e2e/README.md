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
   `/home/insomn14/anaconda3/bin/python`, needs `frida==16.5.1` and `websockets`), managed frida-server, no Java
   bridge.
5. Uploads the APK, waits for the static scan, runs one session with five probes (consent scope note `E2E`),
   launches the app, stops, finalizes, and checks verdicts, findings, `report.html` and `findings.sarif`.
6. Runs a short session with `capture_traffic` and `system_ca`, and checks the device teardown (proxy, reverse,
   CA directory, `runner.cleanup`).
7. Stops every process it started (by recorded pid), uninstalls the lab app (unless `--keep`), and checks the
   device is clean.

Output: one `PASS`/`FAIL` line per check with the elapsed time, and the evidence for each failure (verdict
reasons, event kinds, log tails). `result.json` is written to the temp dir (and `--json-out`). The exit code is
non-zero on any failure. The temp dir, with `web.log` and `runner.log`, is kept on failure or with `--keep`.

Expected results live in `EXPECTED_VERDICTS` and `EXPECTED_DYN_FINDINGS` at the top of `run.py`. Extend them
when a branch adds probes or rules.

Do not `am force-stop` the lab app while the harness runs: that ends the session with
`detached: process-terminated`.
