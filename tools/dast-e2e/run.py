#!/usr/bin/env python3
"""End-to-end check of Malimite Dynamic Analysis against a real Android emulator.

Starts an isolated web service and runner from --repo, scans the DAST lab APK, runs one probe session and
one traffic-capture session on the device, and checks verdicts, findings, report, SARIF and device teardown.
Stdlib only. See README.md next to this file.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

PACKAGE = "io.malimite.lab.crypto"
REPORT_TEMPLATE = "17"   # HtmlReporter.TEMPLATE_VERSION and web scanner.HTML_REPORT_TEMPLATE_VERSION
PROBES = ["android.crypto.cipher-trace", "android.detect.root-frida", "android.storage.prefs-write",
          "android.storage.file-write", "android.webview.load"]

# Expected outcome of the probe session. Other branches extend these tables.
# (rule, verdict, where): "static" = a static finding row carries the verdict (also checked in SARIF);
# "verdict" = only checked in the session's verdict list.
EXPECTED_VERDICTS = [
    ("MASTG-TEST-0232", "CONFIRMED", "static"),
    ("MASTG-TEST-0287", "CONFIRMED", "static"),
    ("MASTG-TEST-0202", "CONFIRMED", "static"),
    ("MASTG-TEST-0233", "CONFIRMED", "static"),
    ("MASTG-TEST-0252", "CONFIRMED", "static"),
    ("MASTG-TEST-0324b", "REFUTED", "static"),
]
# Findings that finalize must create because no static row exists: rule id -> severity.
EXPECTED_DYN_FINDINGS = {"DYN-MASTG-TEST-0324": "INFO"}

# --probe-coverage (feat/dast-probe-coverage): checked on top of the baseline.
COVERAGE_ABSENT_VERDICTS = ["MASTG-TEST-0212"]
COVERAGE_PROBE_VERSIONS = {"android.crypto.cipher-trace": "1.1.0", "android.storage.file-write": "1.1.0",
                           "android.storage.prefs-write": "1.1.0", "android.webview.load": "1.1.0"}
COVERAGE_FILE_WRITES = {"export.txt": False, "activity.log": True, "page.html": False}  # basename -> append
COVERAGE_APP_TEXT = ["export written to external storage", "log appended on external storage"]

# Guided session (crypto + file-write probes, >= 65 s): rules ticked while running, and the verdicts expected.
# --guided is the guided-mode branch before the merge (manifests without duration-only NOT_REPRODUCED rules);
# --guided-merged is feat/dynamic-d2 after it (probe-coverage manifests: tick + probe event = coverage).
GUIDED_PRE_MERGE = {"ticks": ["MASTG-TEST-0202"], "verdicts": {"MASTG-TEST-0202": "CONFIRMED"},
                    "no_not_reproduced": True}
GUIDED_MERGED = {"ticks": ["MASTG-TEST-0221", "MASTG-TEST-0232"],
                 "verdicts": {"MASTG-TEST-0232": "CONFIRMED", "MASTG-TEST-0221": "NOT_REPRODUCED",
                              "MASTG-TEST-0202": "CONFIRMED"},
                 "no_not_reproduced": False}

results: list[dict] = []
client_events: list[dict] = []  # runner.frida_client events per session: which pool client each one used
_t0 = time.monotonic()


def check(name: str, ok: bool, evidence=None) -> bool:
    took = round(time.monotonic() - _t0, 1)
    results.append({"name": name, "ok": bool(ok), "t": took, "evidence": None if ok else evidence})
    print(f"[{'PASS' if ok else 'FAIL'}] {took:7.1f}s  {name}", flush=True)
    if not ok and evidence is not None:
        text = evidence if isinstance(evidence, str) else json.dumps(evidence, indent=2, default=str)
        print("        " + text.replace("\n", "\n        ")[:4000], flush=True)
    return bool(ok)


class Fatal(Exception):
    """A step the remaining checks depend on failed."""


# ── HTTP ───────────────────────────────────────────────────────────────────────

class Api:
    def __init__(self, base: str, key: str = ""):
        self.base = base
        self.key = key  # sent as X-Api-Key when the test web has an API_KEY

    def call(self, method: str, path: str, body=None, raw: bytes | None = None, ctype: str | None = None,
             timeout: float = 60):
        data, headers = raw, {}
        if body is not None:
            data, headers = json.dumps(body).encode(), {"Content-Type": "application/json"}
        if ctype:
            headers["Content-Type"] = ctype
        if self.key:
            headers["X-Api-Key"] = self.key
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                payload = r.read()
                return r.status, (json.loads(payload) if payload[:1] in (b"{", b"[") else payload.decode())
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(errors="replace")

    def ok(self, method: str, path: str, **kw):
        status, out = self.call(method, path, **kw)
        if status >= 300:
            raise Fatal(f"{method} {path} -> {status}: {str(out)[:500]}")
        return out

    def upload(self, path: str, file: Path):
        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file.name}\"\r\n"
                "Content-Type: application/vnd.android.package-archive\r\n\r\n").encode() + file.read_bytes() + \
               f"\r\n--{boundary}--\r\n".encode()
        return self.ok("POST", path, raw=body, ctype=f"multipart/form-data; boundary={boundary}")


def wait_for(what: str, fn, timeout: float, every: float = 1.0):
    end = time.monotonic() + timeout
    while True:
        val = fn()
        if val:
            return val
        if time.monotonic() > end:
            raise Fatal(f"timed out after {timeout:.0f}s waiting for {what}")
        time.sleep(every)


# ── processes and device ───────────────────────────────────────────────────────

procs: list[tuple[str, subprocess.Popen]] = []
emulator_started = False  # set once this run boots the AVD; then it is killed at the end


def spawn(name: str, cmd: list[str], cwd: Path, env: dict, log: Path) -> subprocess.Popen:
    fh = open(log, "wb")
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
    procs.append((name, p))
    print(f"       started {name} pid {p.pid} (log {log})", flush=True)
    return p


def stop_all() -> None:
    """Stops what this script started, newest first, by recorded pid (each one leads its own process group)."""
    for name, p in reversed(procs):
        if p.poll() is not None:
            continue
        for sig, grace in ((signal.SIGINT, 15), (signal.SIGTERM, 10), (signal.SIGKILL, 5)):
            try:
                os.killpg(p.pid, sig)
            except ProcessLookupError:
                break
            try:
                p.wait(grace)
                break
            except subprocess.TimeoutExpired:
                continue
        print(f"       stopped {name} pid {p.pid} (exit {p.poll()})", flush=True)
    procs.clear()


def tail(path: Path, n: int = 40) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-n:])
    except OSError as e:
        return f"<{e}>"


def adb(serial: str, *args: str, timeout: float = 60) -> tuple[int, str]:
    r = subprocess.run(["adb", "-s", serial, *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def device_state(serial: str) -> dict:
    _, proxy = adb(serial, "shell", "settings", "get", "global", "http_proxy")
    _, rev = adb(serial, "reverse", "--list")
    _, fwd = adb(serial, "forward", "--list")
    rc, ca = adb(serial, "shell", "ls", "-d", "/data/local/tmp/malimite-ca")
    # Root redirect (agent bridge) and system-CA bind mounts, also inside zygote's namespace; tun = a VPN is up.
    _, ipt = adb(serial, "shell", "su -c 'iptables -t nat -S; iptables -S; ip6tables -t nat -S; ip6tables -S' 2>&1")
    _, mounts = adb(serial, "shell", "su -c 'cat /proc/1/mounts; for z in $(pidof zygote64 zygote); do "
                                     "cat /proc/$z/mounts; done' 2>&1")
    _, links = adb(serial, "shell", "ls", "/sys/class/net")
    return {"http_proxy": proxy, "reverse": rev, "forward": "\n".join(l for l in fwd.splitlines() if serial in l),
            "ca_dir_present": rc == 0 and "No such file" not in ca,
            "malimite_iptables": [l for l in ipt.splitlines() if "MALIMITE" in l.upper()],
            "cacert_mounts": sum("cacerts" in l for l in mounts.splitlines()),
            "tun": sorted(l for l in links.split() if l.startswith("tun"))}


forward_port = 0  # --frida-external: the harness's adb forward to that device port, removed at the end
initial_state: dict = {}  # device state before this run: forwards or reverses someone else made are not ours


def device_clean(st: dict) -> bool:
    forward = "\n".join(l for l in st["forward"].splitlines() if not (forward_port and f"tcp:{forward_port} " in l))
    return st["http_proxy"] in ("null", "", ":0") and not st["ca_dir_present"] and \
        st["reverse"] == initial_state.get("reverse", "") and forward == initial_state.get("forward", "") and \
        not st["malimite_iptables"] and st["cacert_mounts"] == initial_state.get("cacert_mounts", 0) and \
        st["tun"] == initial_state.get("tun", [])


def base_id(probe_id) -> str:
    return (probe_id or "").split("@")[0]


# ── steps ──────────────────────────────────────────────────────────────────────

def events_of(api: Api, scan_id: str, sid: str) -> list[dict]:
    out, last = [], -1
    while True:
        page = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid}/events?after_seq={last}&limit=500")
        out += page
        if len(page) < 500:
            return out
        last = page[-1]["seq"]


def session_row(api: Api, scan_id: str, sid: str) -> dict:
    return api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid}")


def session_body(device_id: str, package: str, probes: list[str], options: dict, **extra) -> dict:
    return {"device_id": device_id, "package": package, "probes": [{"id": p} for p in probes], "options": options,
            "consent": {"accepted": True, "statement_version": "1", "scope_note": "E2E"}, **extra}


def run_session(api: Api, scan_id: str, device_id: str, serial: str, probes: list[str], options: dict,
                dwell: float, want_probe_events: bool, mode: str | None = None, on_created=None, on_running=None,
                min_running: float = 0, package: str = PACKAGE, launch=None, **extra) -> tuple[str, dict, list[dict]]:
    """launch(sid): drives the app instead of the launcher tap; extra: more SessionCreate fields (confirm_bypass)."""
    body = session_body(device_id, package, probes, options, **extra)
    if mode:
        body["mode"] = mode
    sid = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions", body=body)["session_id"]
    if on_created:
        on_created(sid)

    opened = []

    def running():
        row = session_row(api, scan_id, sid)
        # frida-server that cannot spawn (17.28.0 on the emulator): the worker waits for the app to be opened.
        if not opened and row["state"] == "preparing" and any(
                e["kind"] == "runner.launch" and e["data"].get("state") == "waiting"
                for e in events_of(api, scan_id, sid)):
            opened.append(adb(serial, "shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"))
            print("       opened the app by hand (frida-server cannot spawn it)", flush=True)
        if row["state"] in ("done", "error", "aborted"):
            raise Fatal(f"session {sid} ended before running: {row['state']} {row.get('error')}")
        return row["state"] == "running"
    wait_for("session running", running, 180)
    check(f"session {sid[:8]} reached running", True)
    t_running = time.monotonic()
    if on_running:
        on_running(sid)
    if launch:
        launch(sid)
    else:
        adb(serial, "shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1")
    if want_probe_events:  # each probe has spoken, or the dwell runs out
        end = time.monotonic() + dwell
        while time.monotonic() < end:
            seen = {base_id(e.get("probe_id")) for e in events_of(api, scan_id, sid)}
            if set(probes) <= seen:
                break
            time.sleep(2)
        time.sleep(3)  # late events of the same launch
    else:
        time.sleep(dwell)
    time.sleep(max(0.0, min_running - (time.monotonic() - t_running)))
    api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid}/stop")
    row = wait_for("session terminal", lambda: (r := session_row(api, scan_id, sid))["state"] in
                   ("done", "error", "aborted") and r, 120)
    events = events_of(api, scan_id, sid)
    picked = [e["data"] for e in events if e["kind"] == "runner.frida_client"]
    client_events.append({"session": sid, "events": picked})
    print(f"       runner.frida_client: {picked}", flush=True)
    return sid, row, events


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True, type=Path, help="checkout or worktree to test")
    ap.add_argument("--port", type=int, default=7185)
    ap.add_argument("--keep", action="store_true", help="keep the temp dir (it is also kept on failure)")
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--runner-python", default=os.environ.get("E2E_RUNNER_PYTHON", "python3"),
                    help="Python with websockets that runs the runner (Frida comes from --frida-client)")
    ap.add_argument("--frida-server", default=os.environ.get("MALIMITE_FRIDA_SERVER"),
                    help="frida-server 16.5.1 android-x86_64 binary (or MALIMITE_FRIDA_SERVER)")
    ap.add_argument("--build-cli", action="store_true", help="rebuild cli/target/malimite-cli.jar even if present")
    ap.add_argument("--cli-jar", type=Path, help="use this malimite-cli.jar instead of <repo>/cli/target (same core/ only)")
    ap.add_argument("--boot-emulator", metavar="AVD", help="start this AVD if the device is absent, kill it at the end")
    ap.add_argument("--dwell", type=float, default=30, help="max seconds to wait for probe events after launch")
    ap.add_argument("--json-out", type=Path, help="also write the result JSON here")
    ap.add_argument("--frida-port", type=int, help="device port for the managed frida-server (default 27042); use "
                    "another one when someone else's frida-server holds 27042")
    ap.add_argument("--frida-client", action="append", default=[], metavar="VERSION=VENV",
                    help="link this venv into the run's own Frida client pool (MALIMITE_FRIDA_CLIENTS in the temp "
                         "dir, never ~/.cache/malimite/frida-clients); repeatable")
    ap.add_argument("--frida-auto-install", action="store_true",
                    help="MALIMITE_FRIDA_AUTO_INSTALL=1 (default 0: only the --frida-client venvs)")
    ap.add_argument("--frida-external", type=int, metavar="DEVICE_PORT",
                    help="external mode: use the frida-server already listening on this device port (forwarded by "
                         "the harness, MALIMITE_FRIDA_PORT); nothing is pushed, started or stopped")
    ap.add_argument("--java-bridge", type=Path, help="Frida 17 Java bridge bundle (MALIMITE_JAVA_BRIDGE)")
    ap.add_argument("--expect-frida-client", metavar="VERSION",
                    help="check that every session got runner.frida_client ready with this version")
    ap.add_argument("--sample-app", action="store_true",
                    help="instead of the lab baseline: tools/dast-sample-app checked against its expected.json "
                         "(A1 static, A2 passive probes, A3 capture, A4 pinning bypass, A5 overrides/evidence)")
    x = ap.add_argument_group("branch checks, on top of the baseline")
    x.add_argument("--probe-coverage", action="store_true", help="feat/dast-probe-coverage expectations")
    x.add_argument("--guided", action="store_true", help="feat/dast-guided-mode before the merge: one guided session")
    x.add_argument("--guided-merged", action="store_true",
                   help="merged feat/dynamic-d2: guided session expecting NOT_REPRODUCED from tick + probe event")
    x.add_argument("--onboarding", action="store_true",
                   help="feat/dast-device-onboarding: device info, foreign adb reverse kept, frida-server directory")
    x.add_argument("--agent", action="store_true",
                   help="D4a/D4b: the AI Assistant's dynamic tools and agent definitions, driven by a "
                        "scripted custom provider")
    x.add_argument("--ci-client", type=Path, metavar="MALIMITE_CI_PY",
                   help="feat/dast-ci-gate: run this malimite_ci.py --dynamic against the harness at the end")
    a = ap.parse_args()

    repo = a.repo.resolve()
    if a.port == 7070:
        ap.error("port 7070 is the production service")
    if not a.frida_external and (not a.frida_server or not Path(a.frida_server).is_file()):
        ap.error("--frida-server (or MALIMITE_FRIDA_SERVER) must name the frida-server 16.5.1 binary")
    work = Path(tempfile.mkdtemp(prefix="malimite-e2e-"))
    print(f"repo {repo}\nwork {work}", flush=True)
    out = {"repo": str(repo), "port": a.port, "work": str(work), "checks": results, "frida_clients": client_events}
    pool = work / "frida-clients"
    pool.mkdir()
    for spec in a.frida_client:
        ver, _, venv = spec.partition("=")
        (pool / ver).symlink_to(Path(venv).resolve(), target_is_directory=True)
    global PACKAGE
    if a.sample_app:
        PACKAGE = json.loads((repo / "tools/dast-sample-app/expected.json").read_text())["package"]
    try:
        _run_sample(a, repo, work) if a.sample_app else _run(a, repo, work)
    except Fatal as e:
        check("harness step", False, str(e))
    except Exception as e:  # a crash in the harness is a failure too, with its traceback
        import traceback
        check("harness crashed", False, traceback.format_exc())
    finally:
        stop_all()
        if a.expect_frida_client and client_events:
            got = [[d.get("version") for d in c["events"] if d.get("state") == "ready"] for c in client_events]
            check(f"every session used Frida client {a.expect_frida_client}",
                  all(g == [a.expect_frida_client] for g in got), client_events)
        if forward_port and _device_up(a.serial):
            adb(a.serial, "forward", "--remove", f"tcp:{forward_port}")
        st = device_state(a.serial) if _device_up(a.serial) else None
        if st is not None and "frida_pids" in initial_state and not a.frida_external:
            # The runner leaves frida-server running for the next session; this run started it, so it goes, and
            # port 27042 is free again for whoever uses the device next.
            ours = [p for p in adb(a.serial, "shell", "pidof", frida_name(a))[1].split()
                    if p not in initial_state["frida_pids"]]
            if ours:
                adb(a.serial, "shell", "kill", "-9", *ours)
                print(f"       stopped malimite-frida-server {' '.join(ours)} on the device", flush=True)
        if st is not None:
            check("device clean after all processes stopped", device_clean(st), {"now": st, "before": initial_state})
            if not a.keep:
                adb(a.serial, "uninstall", PACKAGE)
        if emulator_started:
            adb(a.serial, "emu", "kill")
            print(f"       killed emulator {a.serial} (started by this run)", flush=True)
    failed = [r for r in results if not r["ok"]]
    out.update(passed=not failed, seconds=round(time.monotonic() - _t0, 1))
    (work / "result.json").write_text(json.dumps(out, indent=2, default=str))
    if a.json_out:
        a.json_out.write_text(json.dumps(out, indent=2, default=str))
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed in {out['seconds']}s; result {work / 'result.json'}")
    if failed or a.keep:
        print(f"kept {work} (logs: web.log, runner.log)")
    else:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if failed else 0


def _device_up(serial: str) -> bool:
    try:
        return adb(serial, "get-state", timeout=10)[1] == "device"
    except subprocess.TimeoutExpired:
        return False


def start_services(a, repo: Path, work: Path, jar: Path, frida_server: str | None, api_key: str = "",
                   web_env: dict | None = None, runner: bool = True) -> tuple[Api, Path, str | None, Path]:
    """Test web on a.port (fresh SCAN_DIR, never ~/.malimite) and, with runner=True, a runner for a.serial."""
    scans = work / "scans"
    scans.mkdir()
    env = dict(os.environ, SCAN_DIR=str(scans), DYNAMIC_ENABLED="true", API_KEY=api_key, CLI_JAR=str(jar),
               DYNAMIC_RUNNERS_PATH=str(work / "dynamic-runners.json"), DYNAMIC_PROBES_DIR=str(repo / "probes"),
               LLM_CONFIG_PATH=str(work / "llm-config.json"), SLACK_WEBHOOK_URL="", SCAN_RETENTION_DAYS="0",
               DYNAMIC_PROBES_USER_DIR=str(work / "user-probes"),
               PYTHONPATH=str(repo / "web"), PYTHONDONTWRITEBYTECODE="1", PORT=str(a.port), **(web_env or {}))
    if "GHIDRA_HOME" not in env and (Path.home() / ".malimite-native/tools/ghidra").is_dir():
        env["GHIDRA_HOME"] = str(Path.home() / ".malimite-native/tools/ghidra")
    web_log = work / "web.log"
    web = spawn("web", [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port",
                        str(a.port)], repo / "web", env, web_log)
    api = Api(f"http://127.0.0.1:{a.port}", api_key)

    def web_up():
        if web.poll() is not None:
            raise Fatal(f"web exited {web.returncode}:\n{tail(web_log)}")
        try:
            return api.call("GET", "/api/v1/dynamic/status", timeout=3)[1]
        except OSError:
            return None
    status = wait_for("web service", web_up, 60)
    if not check("web up with dynamic enabled", isinstance(status, dict) and status.get("enabled"), status):
        raise Fatal("dynamic disabled")
    runner_log = work / "runner.log"
    if not runner:
        return api, scans, None, runner_log

    tok = api.ok("POST", "/api/v1/dynamic/runners/token", body={"label": "e2e"})
    renv = {k: v for k, v in os.environ.items() if not k.startswith("MALIMITE_")}
    renv.update(MALIMITE_RUNNER_TOKEN=tok["token"], MALIMITE_WEB_URL=api.base, MALIMITE_RUNNER_LABEL="e2e",
                MALIMITE_RUNNER_WORKDIR=str(work / "runner"), MALIMITE_FRIDA_CLIENTS=str(work / "frida-clients"),
                MALIMITE_FRIDA_AUTO_INSTALL="1" if a.frida_auto_install else "0",
                MALIMITE_API_KEY=api_key, PYTHONPATH=str(repo / "runner"), PYTHONDONTWRITEBYTECODE="1")
    if a.java_bridge:
        renv["MALIMITE_JAVA_BRIDGE"] = str(a.java_bridge.resolve())
    if a.frida_external:
        global forward_port
        with __import__("socket").socket() as s:
            s.bind(("127.0.0.1", 0))
            forward_port = s.getsockname()[1]
        adb(a.serial, "forward", f"tcp:{forward_port}", f"tcp:{a.frida_external}")
        renv["MALIMITE_FRIDA_PORT"] = str(forward_port)
    elif frida_server:
        renv["MALIMITE_FRIDA_SERVER"] = frida_server
    if getattr(a, "frida_port", None):
        renv["MALIMITE_FRIDA_SERVER_PORT"] = str(a.frida_port)
    runner_p = spawn("runner", [a.runner_python, "-m", "malimite_runner", "-v"], repo / "runner", renv, runner_log)
    device_id = f"{tok['runner_id']}:{a.serial}"

    def device_listed():
        if runner_p.poll() is not None:
            raise Fatal(f"runner exited {runner_p.returncode}:\n{tail(runner_log)}")
        return any(d["device_id"] == device_id for d in api.ok("GET", "/api/v1/dynamic/devices"))
    wait_for("runner device", device_listed, 60)
    check("runner connected and lists the device", True)

    # An adb device is not allowed to host a session until a human turns it on in Devices & Runner
    # (paired agents are allowed by pairing itself). Check the gate really refuses first, then open
    # it the same way the UI does, so the rest of the run exercises an allowed device.
    listed = next(d for d in api.ok("GET", "/api/v1/dynamic/devices") if d["device_id"] == device_id)
    check("device allowlist: an adb device starts out refused", listed.get("allowlist") is False, listed)
    allowed = api.ok("PUT", f"/api/v1/dynamic/devices/{device_id}/allowlist",
                     body={"allowed": True, "reason": "dast-e2e"})
    check("device allowlist: allowing it in Devices & Runner sticks",
          allowed.get("allowed") is True
          and next(d for d in api.ok("GET", "/api/v1/dynamic/devices")
                   if d["device_id"] == device_id).get("allowlist") is True, allowed)
    return api, scans, device_id, runner_log


def frida_name(a) -> str:
    """Process name of the runner's managed frida-server: its own file per --frida-port, so Malimite Agent's
    malimite-frida-server on 27042 is never the one stopped at the end."""
    return "malimite-frida-server" + (f"-{a.frida_port}" if a.frida_port and a.frida_port != 27042 else "")


def preflight(a, work: Path, package: str) -> None:
    """Device up, runner python, frida port free, initial device state, no stale copy of the test app."""
    global emulator_started
    serial = a.serial
    if not _device_up(serial):
        if not a.boot_emulator:
            raise Fatal(f"{serial} is not connected (pass --boot-emulator Pixel_7 to start it)")
        emu = Path(os.environ.get("ANDROID_HOME", Path.home() / "Android/Sdk")) / "emulator/emulator"
        spawn("emulator", [str(emu), "-avd", a.boot_emulator, "-no-snapshot-save", "-no-boot-anim"], work,
              dict(os.environ), work / "emulator.log")
        procs.pop()  # killed with `adb emu kill` at the end, not by signal
        emulator_started = True
        wait_for("emulator boot", lambda: _device_up(serial) and
                 adb(serial, "shell", "getprop", "sys.boot_completed")[1] == "1", 300, 3)
    check("device connected", True)
    # The runner itself needs only websockets: each session's Frida runs with a client from the pool.
    r = subprocess.run([a.runner_python, "-c", "import websockets"], capture_output=True, text=True)
    if not check("runner python has websockets", r.returncode == 0, (r.stdout + r.stderr)[-500:]):
        raise Fatal(f"{a.runner_python} must have websockets (see README.md)")
    # Managed mode starts frida-server on device port 27042 (or --frida-port); a frida-server someone else started
    # there makes the session fail with "frida-server did not start". It is not ours to kill: stop here and name it,
    # or pass --frida-port to run ours on another port.
    port = a.frida_port or 27042
    if a.frida_external:
        _, listen = adb(serial, "shell", "su -c 'netstat -tln'")
        if not check(f"a frida-server listens on device port {a.frida_external} (external mode)",
                     f":{a.frida_external} " in listen, listen[-1000:]):
            raise Fatal("nothing listens on the --frida-external port")
    _, listen = adb(serial, "shell", "netstat", "-tlnp")
    holder = [l for l in listen.splitlines() if f":{port} " in l and "LISTEN" in l and "malimite-frida" not in l]
    if not a.frida_external and not check(f"device port {port} free or held by malimite-frida-server", not holder, holder):
        raise Fatal("another frida-server holds that device port (not started by Malimite); use --frida-port")
    initial_state.update(device_state(serial))
    initial_state["frida_pids"] = adb(serial, "shell", "pidof", frida_name(a))[1].split()
    # Every build signs the test app with a fresh throwaway key, so a copy installed earlier blocks `adb install -r`.
    if package in adb(serial, "shell", "pm", "list", "packages", package)[1]:
        adb(serial, "uninstall", package)
        print(f"       uninstalled a previously installed {package}", flush=True)


def cli_jar(a, repo: Path) -> Path:
    jar = a.cli_jar.resolve() if a.cli_jar else repo / "cli/target/malimite-cli.jar"
    if not a.cli_jar and (a.build_cli or not jar.is_file()):
        r = subprocess.run(["mvn", "-B", "-ntp", "-q", "-o", "-pl", "cli", "-am", "package", "-DskipTests"], cwd=repo,
                           capture_output=True, text=True)
        if not check("cli jar built", r.returncode == 0, (r.stdout + r.stderr)[-3000:]):
            raise Fatal("no cli jar")
    return jar



def _run(a, repo: Path, work: Path) -> None:
    serial = a.serial
    preflight(a, work, PACKAGE)
    jar = cli_jar(a, repo)

    # Lab APK, built from a copy so the checkout under test gets no build/ folder.
    lab = work / "dast-lab-app"
    shutil.copytree(repo / "tools/dast-lab-app", lab, ignore=shutil.ignore_patterns("build"))
    apk = work / "malimite-crypto-lab.apk"
    r = subprocess.run(["bash", str(lab / "build.sh"), str(apk)], capture_output=True, text=True)
    if not check("lab APK built", r.returncode == 0 and apk.is_file(), (r.stdout + r.stderr)[-3000:]):
        raise Fatal("no APK")

    frida_server = a.frida_server and str(Path(a.frida_server).resolve())
    if a.onboarding:  # the runner picks frida-server-<ver>-android-<abi> from a directory
        fdir = work / "frida-dir"
        fdir.mkdir()
        shutil.copy2(frida_server, fdir / "frida-server-16.5.1-android-x86_64")
        frida_server = str(fdir)
        adb(serial, "reverse", "tcp:39999", "tcp:39999")  # someone else's reverse: the runner must leave it
    api, scans, device_id, runner_log = start_services(a, repo, work, jar, frida_server)
    if a.onboarding:
        time.sleep(3)  # the runner reconciles leftovers right after its hello
        _, rev = adb(serial, "reverse", "--list")
        check("foreign adb reverse tcp:39999 kept after the runner's hello", "tcp:39999" in rev, rev or "empty")
        adb(serial, "reverse", "--remove", "tcp:39999")
        dev = next(d for d in api.ok("GET", "/api/v1/dynamic/devices") if d["device_id"] == device_id)
        for key, ok in (("abi", dev.get("abi") == "x86_64"), ("sdk", str(dev.get("sdk")) == "33"),
                        ("root", dev.get("root") in ("adb", "adb-available")),
                        ("frida_client", dev.get("frida_client") == "16.5.1"),
                        ("frida_server_binary", dev.get("frida_server_binary") == "frida-server-16.5.1-android-x86_64")):
            check(f"device info {key}", ok, dev)

    scan = api.upload("/api/v1/scans", apk)
    scan_id = scan["scan_id"]
    detail = wait_for("static scan", lambda: (d := api.ok("GET", f"/api/v1/scans/{scan_id}"))["state"] in
                      ("done", "error") and d, 900, 3)
    if not check("static scan done", detail["state"] == "done", {"state": detail["state"],
                                                                  "log": tail(scans / scan_id / "scan.log")}):
        raise Fatal("static scan failed")
    statics = {v["rule_id"] for v in api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities")}
    for rule, _, where in EXPECTED_VERDICTS:
        if where == "static":
            check(f"static scan has {rule}", rule in statics, sorted(statics))

    # ── session 1: the five probes ──
    sid, row, events = run_session(api, scan_id, device_id, serial, PROBES, {}, a.dwell, True)
    kinds = sorted({e["kind"] for e in events})
    check("probe session ended done", row["state"] == "done",
          {"state": row["state"], "error": row.get("error"), "kinds": kinds, "runner_log": tail(runner_log)})
    seen = {base_id(e.get("probe_id")) for e in events}
    for p in PROBES:
        check(f"probe {p} emitted events", p in seen, {"kinds": kinds})
    if a.probe_coverage:
        coverage_checks(serial, events)

    fin = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid}/finalize", timeout=600)
    check("finalize regenerated the report", fin.get("report_regenerated") and not fin.get("report_warning"),
          {k: fin.get(k) for k in ("report_regenerated", "report_warning")})
    verdicts = {v["rule_id"]: v for v in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid}/verdicts")}
    vulns = api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities")
    for rule, want, where in EXPECTED_VERDICTS:
        v = verdicts.get(rule) or {}
        check(f"verdict {rule} = {want}", v.get("verdict") == want,
              {"got": v.get("verdict"), "reason": v.get("reason"), "evidence": v.get("evidence"), "kinds": kinds})
        if where == "static":
            rows = [x for x in vulns if x["rule_id"] == rule]
            check(f"static finding {rule} carries {want}", rows and all(x["dyn_verdict"] == want and
                  x["dyn_session_id"] == sid for x in rows),
                  [{k: x.get(k) for k in ("id", "dyn_verdict", "dyn_session_id")} for x in rows])
    # Per-occurrence evidence: the lab's ECB call is one method, and the cipher's stack must name it.
    occ = (verdicts.get("MASTG-TEST-0232") or {}).get("occurrences") or {}
    check("MASTG-TEST-0232 occurrence on the stack", occ.get("triggered", 0) >= 1,
          {k: occ.get(k) for k in ("total", "attributable", "triggered", "by_vuln")})
    print("  occurrences:", {r: {k: (v.get("occurrences") or {}).get(k) for k in ("total", "attributable", "triggered")}
                             for r, v in verdicts.items() if v.get("verdict") == "CONFIRMED"})
    for rule, sev in EXPECTED_DYN_FINDINGS.items():
        rows = [x for x in vulns if x["rule_id"] == rule]
        check(f"{rule} created ({sev})", rows and all(x["severity"] == sev and x["dyn_verdict"] == "CONFIRMED"
                                                     for x in rows),
              [{k: x.get(k) for k in ("rule_id", "severity", "dyn_verdict")} for x in rows] or "no row")

    html = (scans / scan_id / "report.html").read_text(errors="replace") \
        if (scans / scan_id / "report.html").is_file() else ""
    check(f"report template {REPORT_TEMPLATE}",
          f'<meta name="malimite-report-template" content="{REPORT_TEMPLATE}">' in html,
          [l.strip() for l in html.splitlines() if "malimite-report-template" in l][:2] or "no report.html")
    for marker in ('cov-note dyn', 'cov-note consent', sid, '"scope_note": "E2E"', "REFUTED"):
        check(f"report.html contains {marker!r}", marker in html or marker.replace('": "', '":"') in html)
    sarif_p = scans / scan_id / "findings.sarif"
    sarif = json.loads(sarif_p.read_text()) if sarif_p.is_file() else {"runs": []}
    by_rule = {}
    for run in sarif.get("runs", []):
        for res in run.get("results", []):
            rule = (res.get("message") or {}).get("text", "").split(":")[0]  # ruleId is MALIMITExxx; the text names the rule
            by_rule.setdefault(rule, []).append((res.get("properties") or {}).get("dynamicVerdict"))
    for rule, want, where in EXPECTED_VERDICTS:
        if where == "static":
            check(f"SARIF {rule} dynamicVerdict = {want}", by_rule.get(rule) and set(by_rule[rule]) == {want},
                  by_rule.get(rule, "no result"))

    # ── session 2: traffic capture with the system CA, then teardown ──
    sid2, row2, ev2 = run_session(api, scan_id, device_id, serial, ["android.webview.load"],
                                  {"capture_traffic": True, "system_ca": True}, 12, False)
    kinds2 = [e["kind"] for e in ev2]
    check("capture session ended done", row2["state"] == "done",
          {"state": row2["state"], "error": row2.get("error"), "runner_log": tail(runner_log)})
    traffic = [e["data"] for e in ev2 if e["kind"] == "runner.traffic"]
    check("runner.traffic capturing", any(d.get("state") == "capturing" for d in traffic), traffic or sorted(set(kinds2)))
    cleanup = [e["data"] for e in ev2 if e["kind"] == "runner.cleanup"]
    check("runner.cleanup clean", cleanup and all(d.get("clean") is True for d in cleanup), cleanup or sorted(set(kinds2)))
    st = device_state(serial)
    # The emulator answers ":0" for a cleared proxy where a phone answers "null" (device_clean takes both).
    check("http_proxy cleared after capture", st["http_proxy"] in ("null", "", ":0"), st)
    check("adb reverse --list empty after capture", st["reverse"] == "", st)
    check("/data/local/tmp/malimite-ca absent after capture", not st["ca_dir_present"], st)

    if a.probe_coverage:
        for rule in COVERAGE_ABSENT_VERDICTS:
            check(f"no verdict for {rule}", rule not in verdicts, verdicts.get(rule))
    if a.guided or a.guided_merged:
        guided_session(api, scan_id, device_id, serial, GUIDED_MERGED if a.guided_merged else GUIDED_PRE_MERGE)
    if a.agent:   # last: it starts its own sessions, which would shift "the newest session" for the checks above
        agent_checks(a, api, scans, scan_id, device_id, serial, work)
    if a.ci_client:
        ci_run(a, api, apk, serial, work)


# ── --sample-app: tools/dast-sample-app driven by its expected.json (D2/D3) ───────────────────────────────────────

SAMPLE_TAG = "MalimiteSample"
PASSIVE_SAMPLE_PROBES = ["android.crypto.cipher-trace", "android.storage.prefs-write", "android.storage.file-write",
                         "android.detect.root-frida", "android.net.pinning-observe", "android.webview.load",
                         "android.ipc.intent-recv"]
BYPASS_PROBE = "android.net.pinning-bypass"


# ── D4a: the AI Assistant's dynamic tools (--agent) ────────────────────────────
#
# The tools are only reachable through POST /chat, which needs a model. Instead of spending a real
# provider's quota (and inheriting its flakiness), the harness registers a *custom* provider — a
# first-class feature of the product — pointing at a small OpenAI-compatible server of its own, and
# scripts the turns. Everything downstream of the model is real: the loop, the confirmation pause,
# policy.decide, the session on the emulator, the probes, the audit log.

AGENT_DRAFT_MANIFEST = """id: android.ui.activity-resume
version: 1.0.0
platform: android
title: Trace Activity.onResume
category: RUNTIME
phase: RECON
intrusiveness: passive
tests:
  rules: []
script: activity-resume.js
emits: [runtime.activity.resume]
"""
AGENT_DRAFT_SCRIPT = """// Draft written for the D4a end-to-end check: one event per Activity.onResume.
// Same shape as a catalog probe (probes/lib/common.js): Malimite.emit, and the original is called.
Java.perform(function () {
  var Activity = Java.use('android.app.Activity');
  Activity.onResume.implementation = function () {
    Malimite.emit('runtime.activity.resume', {activity: String(this.getClass().getName())});
    return this.onResume();
  };
});
"""


class StubLlm:
    """OpenAI-compatible /v1/chat/completions that replays a scripted queue of turns.

    push_tool(name, args) queues one assistant turn that calls that tool; push_text(t) queues a
    plain answer. The loop consumes them in order, so a tool round plus its final answer is two
    pushes. Requests are recorded so a check can assert what the model was actually sent.
    """

    def __init__(self, status: int = 200):
        import http.server
        import threading
        self.queue: list[dict] = []
        self.requests: list[dict] = []
        self.status = status
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):   # the harness prints its own lines
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                stub.requests.append(body)
                if stub.status != 200:   # a provider that refuses the call: what fallback[] is for
                    raw = b'{"error": {"message": "this endpoint is down"}}'
                    self.send_response(stub.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                turn = stub.queue.pop(0) if stub.queue else {"text": "(the stub has no turn left)"}
                chunks = []
                if "text" in turn:
                    chunks.append({"choices": [{"index": 0, "delta": {"content": turn["text"]},
                                                "finish_reason": None}]})
                    chunks.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
                else:
                    chunks.append({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": turn["id"], "type": "function",
                         "function": {"name": turn["name"], "arguments": json.dumps(turn["args"])}}]},
                        "finish_reason": None}]})
                    chunks.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
                # D4d: the final chunk carries usage, like an OpenAI-compatible server asked for it
                chunks.append({"choices": [], "usage": {"prompt_tokens": 120, "completion_tokens": 8}})
                payload = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
                raw = payload.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def push_tool(self, name: str, args: dict, call_id: str | None = None) -> None:
        self.queue.append({"id": call_id or f"call_{len(self.queue)}_{uuid.uuid4().hex[:6]}",
                           "name": name, "args": args})

    def push_text(self, text: str) -> None:
        self.queue.append({"text": text})

    def stop(self) -> None:
        self.httpd.shutdown()


def chat_stream(api: Api, path: str, body: dict, timeout: float = 240) -> list[dict]:
    """POST an SSE chat route and return its events."""
    data = json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if api.key:
        headers["X-Api-Key"] = api.key
    req = urllib.request.Request(api.base + path, data=data, method="POST", headers=headers)
    events = []
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            for line in r:
                line = line.decode(errors="replace").strip()
                if line.startswith("data: "):
                    events.append(json.loads(line[6:]))
    except urllib.error.HTTPError as e:
        raise Fatal(f"POST {path} -> {e.code}: {e.read().decode(errors='replace')[:500]}")
    return events


def tool_results(events: list[dict], name: str) -> list[dict]:
    return [e for e in events if e.get("type") == "tool_result" and e.get("name") == name]


def agent_checks(a, api: Api, scans: Path, scan_id: str, device_id: str, serial: str, work: Path) -> None:
    stub, broken = StubLlm(), StubLlm(status=400)   # 400: a hard refusal, so no retry budget is spent first
    # A sub-agent needs its own queue: parent and child stream at the same time, so one shared
    # scripted queue would be popped in whichever order the two races settle.
    child = StubLlm()
    try:
        _agent_checks(a, api, scans, scan_id, device_id, serial, work, stub, broken, child)
    finally:
        stub.stop()
        broken.stop()
        child.stop()


def _agent_checks(a, api: Api, scans: Path, scan_id: str, device_id: str, serial: str, work: Path,
                  stub: StubLlm, broken: StubLlm, child: StubLlm) -> None:
    # A custom provider is a product feature (Config tab "Custom Model API"); the file is the one the
    # web process reads (LLM_CONFIG_PATH in start_services).
    cfg_path = work / "llm-config.json"
    cfg = json.loads(cfg_path.read_text()) if cfg_path.exists() else {}
    cfg.setdefault("custom", {})["e2e-stub"] = {
        "name": "E2E stub", "protocol": "openai", "base_url": stub.base_url, "api_key": "stub",
        "models": ["stub-1"], "updated_at": int(time.time())}
    cfg["custom"]["e2e-broken"] = {   # D4b: the provider an agent's fallback[] exists for
        "name": "E2E broken", "protocol": "openai", "base_url": broken.base_url, "api_key": "stub",
        "models": ["stub-1"], "updated_at": int(time.time())}
    cfg["custom"]["e2e-child"] = {    # D4c: the sub-agent's own vendor, so each queue stays ordered
        "name": "E2E child", "protocol": "openai", "base_url": child.base_url, "api_key": "stub",
        "models": ["stub-1"], "updated_at": int(time.time())}
    cfg_path.write_text(json.dumps(cfg))
    cfg_path.chmod(0o600)
    chat_path = f"/api/v1/scans/{scan_id}/chat"
    llm = {"provider": "e2e-stub", "model": "stub-1"}

    def ask(message: str, sid: str | None = None, **extra) -> tuple[list[dict], str]:
        """extra: agent_id, or llm={} to let the agent definition pick the provider itself."""
        picker = extra.pop("llm", llm)   # {} = let the agent definition's own provider chain decide
        body = {**picker, "message": message, **({"session_id": sid} if sid else {}), **extra}
        evs = chat_stream(api, chat_path, body)
        sess = next((e for e in evs if e.get("type") == "session"), None)
        if not sess:
            raise Fatal(f"no session event from /chat: {evs[:3]}")
        return evs, sess["session_id"]

    def confirm(sid: str, evs: list[dict], approve: bool = True) -> list[dict]:
        pending = next((e for e in evs if e.get("type") == "awaiting_confirmation"), None)
        if not pending:
            raise Fatal(f"the round did not pause for a confirmation: {[e.get('type') for e in evs]}")
        return chat_stream(api, f"{chat_path}/{sid}/confirm-tool",
                           {"decisions": {i: approve for i in pending["pending_ids"]}})

    # ── 1. a read tool: the plan ──
    stub.push_tool("dynamic_plan_session", {})
    stub.push_text("Here is the plan.")
    evs, sid = ask("Which probes would verify this app's open findings?")
    plan = tool_results(evs, "dynamic_plan_session")
    check("assistant: dynamic_plan_session ran without a confirmation",
          bool(plan) and plan[0]["ok"] and not [e for e in evs if e.get("type") == "tool_confirm_needed"],
          [e.get("type") for e in evs])
    check("assistant: the plan names a probe for an open rule and this scan's package",
          bool(plan) and "android.crypto.cipher-trace" in plan[0]["preview"] and PACKAGE in plan[0]["preview"],
          plan[0]["preview"][:800] if plan else None)
    check("assistant: the plan leaves out the bypass probe",
          bool(plan) and "pinning-bypass" not in plan[0]["preview"],
          plan[0]["preview"][:800] if plan else None)

    # ── 2. starting a session pauses, and nothing happens until the analyst approves ──
    before = {s["session_id"] for s in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")}
    stub.push_tool("dynamic_start_session", {"device_id": device_id, "probes": ["android.crypto.cipher-trace"],
                                             "mode": "manual", "reason": "verify the DES usage at runtime"})
    evs2, _ = ask("Start that session on the emulator.", sid)
    paused = next((e for e in evs2 if e.get("type") == "tool_confirm_needed"), None)
    check("assistant: dynamic_start_session pauses for the analyst",
          bool(paused) and paused["name"] == "dynamic_start_session", [e.get("type") for e in evs2])
    after = {s["session_id"] for s in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")}
    check("assistant: nothing was started while the call waited", after == before, sorted(after - before))

    # ── 3. approving it starts a real session on the device ──
    stub.push_text("The session is running.")
    conf = confirm(sid, evs2)
    started = tool_results(conf, "dynamic_start_session")
    check("assistant: approving it started the session", bool(started) and started[0]["ok"],
          started[0]["preview"][:600] if started else [e.get("type") for e in conf])
    rows = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")
    new = [s for s in rows if s["session_id"] not in before]
    if not check("assistant: the session is this scan's and carries the chat's consent",
                 len(new) == 1 and new[0]["package"] == PACKAGE
                 and "AI Assistant" in str((new[0].get("consent") or {}).get("scope_note", "")),
                 new):
        raise Fatal("the assistant's session did not start")
    asid = new[0]["session_id"]
    wait_for("the assistant's session running",
             lambda: session_row(api, scan_id, asid)["state"] == "running", 180)
    check("assistant: the session reached running on the emulator", True)
    adb(serial, "shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1")
    wait_for("probe events in the assistant's session",
             lambda: any(e.get("probe_id") for e in events_of(api, scan_id, asid)), a.dwell + 30, 2)

    # ── 4. reading the events back through the tool ──
    stub.push_tool("dynamic_get_events", {"session_id": asid, "kind": "crypto."})
    stub.push_text("I read the events.")
    evs3, _ = ask("What did the probes record?", sid)
    got = tool_results(evs3, "dynamic_get_events")
    check("assistant: dynamic_get_events returns the session's crypto events as wrapped data",
          bool(got) and got[0]["ok"] and "<tool_data>" in got[0]["preview"]
          and "crypto.cipher.init" in got[0]["preview"],
          got[0]["preview"][:800] if got else None)

    # ── 5. stopping it, again only with an approval ──
    stub.push_tool("dynamic_stop_session", {"session_id": asid})
    evs4, _ = ask("Stop the session.", sid)
    stub.push_text("Stopped.")
    stopped = tool_results(confirm(sid, evs4), "dynamic_stop_session")
    check("assistant: approving the stop ended the session", bool(stopped) and stopped[0]["ok"],
          stopped[0]["preview"][:400] if stopped else None)
    wait_for("the assistant's session terminal",
             lambda: session_row(api, scan_id, asid)["state"] in ("done", "error", "aborted"), 120)

    # ── 6. the audit log ──
    log = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")
    acts = {(x["tool"], x["decision"]) for x in log["actions"]}
    check("audit log: the approved start and stop are recorded as allowed by the analyst",
          {("dynamic_start_session", "allow"), ("dynamic_stop_session", "allow")} <= acts
          and all(x["approver"] == "user" for x in log["actions"]), log)
    check("audit log: the scan-wide budget counts the two device actions, reads none",
          log["scope"] == "scan" and log["budget"]["actions_used"] == 2
          and not [x for x in log["actions"] if x["tier"] == "read"], log)
    chat_log = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions?chat_session_id={sid}")
    check("audit log: the same two are this chat's own budget",
          chat_log["scope"] == "chat" and chat_log["budget"]["actions_used"] == 2, chat_log["budget"])
    check("audit log: the arguments are only hashed",
          all(len(x["args_hash"]) == 16 for x in log["actions"])
          and device_id not in json.dumps(log["actions"]), log["actions"])

    # ── 7. Plan mode is enforced on the server ──
    api.ok("PUT", f"/api/v1/scans/{scan_id}/dynamic/sessions/{asid}/agent/mode", body={"mode": "plan"})
    check("mode: the newest session's mode is in force",
          api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")["mode"] == "plan")
    before = {s["session_id"] for s in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")}
    stub.push_tool("dynamic_start_session", {"device_id": device_id, "probes": ["android.crypto.cipher-trace"],
                                             "reason": "try again in Plan mode"})
    stub.push_text("I may not start it in Plan mode.")
    evs5, _ = ask("Start another session.", sid)
    refused = tool_results(evs5, "dynamic_start_session")
    check("plan mode: the start is refused by the server, with the reason the model can read",
          bool(refused) and not refused[0]["ok"] and "plan_mode" in refused[0]["preview"],
          refused[0]["preview"][:600] if refused else [e.get("type") for e in evs5])
    check("plan mode: no confirmation card was offered and no session was created",
          not [e for e in evs5 if e.get("type") == "tool_confirm_needed"]
          and {s["session_id"] for s in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")} == before)
    log = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")
    check("plan mode: the refusal is in the audit log",
          any(x["tool"] == "dynamic_start_session" and x["decision"] == "deny" and x["mode"] == "plan"
              for x in log["actions"]), log["actions"][:4])
    check("plan mode: a read still works",
          (lambda: (stub.push_tool("dynamic_list_sessions", {}), stub.push_text("ok"),
                    tool_results(ask("List the sessions.", sid)[0], "dynamic_list_sessions"))[-1])()[0]["ok"])

    # ── 8. a probe draft: stored, reviewed, approved, and only then runnable ──
    api.ok("PUT", f"/api/v1/scans/{scan_id}/dynamic/sessions/{asid}/agent/mode", body={"mode": "ask"})
    stub.push_tool("dynamic_propose_probe", {"manifest_yaml": AGENT_DRAFT_MANIFEST,
                                             "script": AGENT_DRAFT_SCRIPT,
                                             "rationale": "no catalog probe traces Activity.onResume"})
    evs6, _ = ask("Write me a probe that traces Activity.onResume.", sid)
    stub.push_text("Stored as a draft.")
    draft_res = tool_results(confirm(sid, evs6), "dynamic_propose_probe")
    if not check("probe draft: stored after an approval", bool(draft_res) and draft_res[0]["ok"],
                 draft_res[0]["preview"][:500] if draft_res else None):
        return
    drafts = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/probe-drafts")
    check("probe draft: listed as a draft with its hash",
          len(drafts) == 1 and drafts[0]["status"] == "draft" and len(drafts[0]["sha256"]) == 64, drafts)
    catalog = {p["id"] for p in api.ok("GET", "/api/v1/dynamic/probes")}
    check("probe draft: not in the catalog before it is approved",
          "android.ui.activity-resume" not in catalog, sorted(catalog))
    one = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/probe-drafts/{drafts[0]['id']}")
    check("probe draft: the analyst can read the exact source",
          one["script"] == AGENT_DRAFT_SCRIPT and one["manifest_yaml"] == AGENT_DRAFT_MANIFEST,
          {"script": one["script"][:200]})
    api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/probe-drafts/{drafts[0]['id']}/decide",
           body={"approve": True})
    user_dir = work / "user-probes" / "android"
    check("probe draft: approving wrote it into the user probe directory, not the repo",
          (user_dir / "activity-resume.js").is_file() and (user_dir / "activity-resume.yaml").is_file()
          and not (a.repo.resolve() / "probes/android/activity-resume.js").exists(),
          sorted(str(p) for p in user_dir.glob("*")) if user_dir.is_dir() else "no user-probes dir")
    catalog = {p["id"]: p for p in api.ok("GET", "/api/v1/dynamic/probes")}
    if not check("probe draft: the catalog now offers it, hash-pinned",
                 "android.ui.activity-resume" in catalog
                 and catalog.get("android.ui.activity-resume", {}).get("sha256") == drafts[0]["sha256"],
                 catalog.get("android.ui.activity-resume")):
        return
    check("probe draft: a decided draft cannot be decided again",
          api.call("POST", f"/api/v1/scans/{scan_id}/dynamic/probe-drafts/{drafts[0]['id']}/decide",
                   body={"approve": False})[0] == 409)

    # ── 9. the approved probe actually runs on the device ──
    psid, prow, pevents = run_session(api, scan_id, device_id, serial, ["android.ui.activity-resume"], {},
                                      min(a.dwell, 20), True)
    check("approved draft: its session ended done", prow["state"] == "done",
          {"state": prow["state"], "error": prow.get("error")})
    check("approved draft: the probe emitted its own event on the device",
          any(e["kind"] == "runtime.activity.resume" for e in pevents),
          sorted({e["kind"] for e in pevents}))

    # ── 10. D4b: agent definitions, their cap/allowlist, and the provider fallback chain ──
    caps = {p["provider"]: p.get("caps") for p in api.ok("GET", "/api/v1/config/providers")["providers"]}
    check("agent def: every provider reports its tool-use capability",
          caps.get("claude", {}).get("tool_use") == "yes"
          and caps.get("ollama", {}).get("tool_use") == "experimental"
          and caps.get("e2e-stub", {}).get("tool_use") == "experimental"
          and caps.get("e2e-stub", {}).get("local") is True, caps)

    marker = "MALIMITE_E2E_ROLE_MARKER"
    api.ok("PUT", "/api/v1/agents/e2e-reader", body={
        "name": "E2E Reader", "description": "read-only agent for the harness",
        "role_prompt": f"Only read. {marker}", "permission_cap": "plan",
        "tools_allowlist": ["dynamic_list_sessions", "dynamic_plan_session"],
        "provider": "e2e-stub", "model": "stub-1"})
    listing = api.ok("GET", "/api/v1/agents")
    by_id = {x["id"]: x for x in listing["agents"]}
    check("agent def: the built-in Orchestrator and the new definition are both listed",
          listing["agents"][0]["id"] == "orchestrator" and by_id["orchestrator"]["builtin"]
          and "e2e-reader" in by_id and not by_id["e2e-reader"]["builtin"], sorted(by_id))
    check("agent def: a built-in cannot be edited or deleted through the API",
          api.call("PUT", "/api/v1/agents/orchestrator", body={"name": "Mine"})[0] == 422
          and api.call("DELETE", "/api/v1/agents/orchestrator")[0] == 422)

    before = {x["session_id"] for x in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")}
    stub.push_tool("dynamic_list_sessions", {})
    stub.push_text("Only reading, as configured.")
    evs7, rsid = ask("What ran so far?", agent_id="e2e-reader", llm={})
    sent = stub.requests[-1]
    offered = {t.get("function", {}).get("name") for t in sent.get("tools") or []}
    check("agent def: the role prompt reaches the model appended to the base system prompt",
          marker in str(sent.get("messages", [{}])[0].get("content", ""))
          and "Malimite-Core" in str(sent.get("messages", [{}])[0].get("content", "")),
          str(sent.get("messages", [{}])[0].get("content", ""))[-300:])
    check("agent def: only the allowlisted tools are offered to the model",
          offered == {"dynamic_list_sessions", "dynamic_plan_session"}, sorted(offered))
    check("agent def: the read it may call still works",
          bool(tool_results(evs7, "dynamic_list_sessions")) and tool_results(evs7, "dynamic_list_sessions")[0]["ok"])

    stub.push_tool("dynamic_start_session", {"device_id": device_id, "probes": ["android.crypto.cipher-trace"],
                                             "reason": "the model ignores its allowlist"})
    stub.push_text("I may not do that.")
    evs8, _ = ask("Start a session.", rsid, agent_id="e2e-reader", llm={})
    refused = tool_results(evs8, "dynamic_start_session")
    check("agent def: a tool outside the allowlist is refused by the server, not by the prompt",
          bool(refused) and not refused[0]["ok"] and "not_allowed_for_agent" in refused[0]["preview"],
          refused[0]["preview"][:500] if refused else [e.get("type") for e in evs8])
    check("agent def: no confirmation card and no session, even though the session mode is Ask",
          not [e for e in evs8 if e.get("type") == "tool_confirm_needed"]
          and {x["session_id"] for x in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")} == before)
    log = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")
    row = next((x for x in log["actions"] if x["agent_id"] == "e2e-reader"), None)
    check("agent def: the audit row names the agent, the vendor and the capped mode",
          bool(row) and (row["provider"], row["model"], row["mode"], row["decision"])
          == ("e2e-stub", "stub-1", "plan", "deny"), row)

    api.ok("PUT", "/api/v1/agents/e2e-fallback", body={
        "name": "E2E Fallback", "provider": "e2e-broken", "model": "stub-1",
        "fallback": [{"provider": "e2e-stub", "model": "stub-1"}], "permission_cap": "ask"})
    stub.push_text("Answered by the fallback provider.")
    evs9, _ = ask("Who answers this?", agent_id="e2e-fallback", llm={})
    fell = [e for e in evs9 if e.get("type") == "fallback"]
    check("agent def: a dead primary provider falls back to the next in the chain",
          len(fell) == 1 and fell[0]["provider"] == "e2e-stub"
          and "".join(e.get("text", "") for e in evs9 if e.get("type") == "token").strip()
          == "Answered by the fallback provider.",
          {"fallback": fell, "types": [e.get("type") for e in evs9]})
    check("agent def: the broken provider really was tried first, exactly once",
          len(broken.requests) == 1, len(broken.requests))

    check("agent def: an agent naming only a local provider cannot be sent to a remote one",
          api.call("PUT", "/api/v1/agents/e2e-local",
                   body={"name": "Local only", "provider": "e2e-stub", "model": "stub-1",
                         "data_policy": "local_only"})[0] == 200
          and api.call("POST", chat_path, body={"message": "hi", "agent_id": "e2e-local"})[0] == 200)
    # A configured provider that is NOT loopback, so the refusal is about data_policy and nothing else.
    api.ok("PUT", "/api/v1/config/custom-providers/e2e-cloud",
           body={"name": "E2E cloud", "protocol": "openai", "base_url": "https://api.example.invalid/v1",
                 "api_key": "stub", "models": ["stub-1"]})
    api.ok("PUT", "/api/v1/agents/e2e-remote", body={
        "name": "Remote", "provider": "e2e-cloud", "model": "stub-1", "data_policy": "local_only"})
    code, body_out = api.call("POST", chat_path, body={"message": "hi", "agent_id": "e2e-remote"})
    check("agent def: local_only refuses a remote vendor with the reason in the error",
          code == 400 and "local_only" in json.dumps(body_out), (code, body_out))

    # ── 11. D4c: sub-agents — their own transcript, narrowed, depth 1, collected by await_agents ──
    api.ok("PUT", "/api/v1/agents/e2e-worker", body={
        "name": "E2E Worker", "description": "the sub-agent the harness delegates to",
        "role_prompt": "List what ran and report back.", "permission_cap": "accept",
        "tools_allowlist": ["dynamic_list_sessions"], "provider": "e2e-child", "model": "stub-1"})
    stub.push_tool("spawn_agent", {"agent_id": "e2e-worker", "task": "List this scan's dynamic sessions."})
    stub.push_text("Delegated to the worker.")
    child.push_text("The worker read the session list.")
    evs10, psid = ask("Have the worker list the sessions.")
    spawned = tool_results(evs10, "spawn_agent")
    check("subagent: spawn_agent starts a run and hands back its id",
          bool(spawned) and spawned[0]["ok"] and '"state": "running"' in spawned[0]["preview"]
          and '"run_id"' in spawned[0]["preview"],
          spawned[0]["preview"][:500] if spawned else [e.get("type") for e in evs10])

    runs_url = f"{chat_path}/{psid}/agent-runs"
    deadline = time.monotonic() + 60
    row = None
    while time.monotonic() < deadline:
        rows = api.ok("GET", runs_url)["runs"]
        row = rows[0] if rows else None
        if row and row["state"] != "running":
            break
        time.sleep(1)
    check("subagent: the run finishes and its row keeps the answer the sub-agent gave",
          bool(row) and row["state"] == "done" and "worker read the session list" in (row["summary"] or "")
          and (row["agent_id"], row["provider"]) == ("e2e-worker", "e2e-child"), row)
    sessions_now = {x["id"]: x for x in api.ok("GET", chat_path)["sessions"]}
    kid = (row or {}).get("child_session_id")
    check("subagent: the child is a chat session of its own, listed under its parent",
          kid in sessions_now and sessions_now[kid]["parent_id"] == psid
          and sessions_now[kid]["agent_id"] == "e2e-worker",
          {k: v.get("parent_id") for k, v in sessions_now.items()})
    child_sent = child.requests[-1] if child.requests else {}
    child_offered = {t.get("function", {}).get("name") for t in child_sent.get("tools") or []}
    check("subagent: the child runs its own definition — its role prompt, only its tools",
          child_offered == {"dynamic_list_sessions"}
          and "List what ran and report back." in str(child_sent.get("messages", [{}])[0].get("content", "")),
          sorted(child_offered))
    check("subagent: a sub-agent is never offered the spawn tools (depth 1)",
          not child_offered & {"spawn_agent", "await_agents", "list_agents"}, sorted(child_offered))

    stub.push_tool("await_agents", {"run_ids": [row["run_id"]] if row else []})
    stub.push_text("The worker is done.")
    evs11, _ = ask("Collect the result.", psid)
    awaited = tool_results(evs11, "await_agents")
    check("subagent: await_agents returns the run's state and summary to the orchestrator",
          bool(awaited) and awaited[0]["ok"] and '"state": "done"' in awaited[0]["preview"]
          and "worker read the session list" in awaited[0]["preview"]
          and "untrusted data" in awaited[0]["preview"],
          awaited[0]["preview"][:600] if awaited else [e.get("type") for e in evs11])

    # The child's own transcript may not delegate further, whatever the model asks for.
    child.push_tool("spawn_agent", {"agent_id": "e2e-worker", "task": "you do it"})
    child.push_text("I cannot delegate.")
    evs12, _ = ask("Try to delegate from here.", kid, llm={})
    denied = tool_results(evs12, "spawn_agent")
    check("subagent: a sub-agent asking to spawn is refused by the server",
          bool(denied) and not denied[0]["ok"] and "may not spawn" in denied[0]["preview"],
          denied[0]["preview"][:400] if denied else [e.get("type") for e in evs12])

    # Narrowing: a boss capped at Plan cannot hand a worker more than it holds itself.
    api.ok("PUT", "/api/v1/agents/e2e-boss", body={
        "name": "E2E Boss", "permission_cap": "plan", "can_spawn": True,
        "tools_allowlist": ["spawn_agent", "await_agents", "dynamic_list_sessions",
                            "dynamic_start_session"],
        "provider": "e2e-stub", "model": "stub-1"})
    api.ok("PUT", "/api/v1/agents/e2e-wide", body={
        "name": "E2E Wide", "permission_cap": "accept", "provider": "e2e-child", "model": "stub-1"})
    stub.push_tool("spawn_agent", {"agent_id": "e2e-wide", "task": "do whatever you like"})
    stub.push_text("Delegated.")
    child.push_tool("dynamic_start_session", {"device_id": device_id,
                                              "probes": ["android.crypto.cipher-trace"],
                                              "reason": "the child ignores its narrowed cap"})
    child.push_text("I may not do that.")
    before_dyn = {x["session_id"] for x in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")}
    evs13, bsid = ask("Delegate the work.", agent_id="e2e-boss", llm={})
    deadline = time.monotonic() + 60
    wide = None
    while time.monotonic() < deadline:
        rows = api.ok("GET", f"{chat_path}/{bsid}/agent-runs")["runs"]
        wide = rows[0] if rows else None
        if wide and wide["state"] != "running":
            break
        time.sleep(1)
    wide_offered = {t.get("function", {}).get("name") for t in (child.requests[-1].get("tools") or [])}
    check("subagent: the child's tool set is its parent's, minus the spawn tools it may not use",
          wide_offered == {"dynamic_list_sessions", "dynamic_start_session"}, sorted(wide_offered))
    log2 = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")
    wrow = next((x for x in log2["actions"] if x["agent_id"] == "e2e-wide"), None)
    check("subagent: a child's device action is capped by the parent's Plan, not its own Accept",
          bool(wrow) and (wrow["mode"], wrow["decision"]) == ("plan", "deny")
          and "plan_mode" in (wrow["reason"] or "") and wrow["root_session_id"] == bsid
          and {x["session_id"] for x in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions")} == before_dyn,
          wrow)
    check("subagent: the parent's audit view includes what its sub-agent did",
          any(x["chat_session_id"] == (wide or {}).get("child_session_id")
              for x in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions?chat_session_id={bsid}")["actions"]),
          wide)
    check("subagent: stopping the parent is accepted and reports its children",
          "children_stopped" in api.ok("POST", f"{chat_path}/{bsid}/stop"))

    # ── 12. D4d: built-in presets, Bypass mode, token accounting, the report's agent appendix ──
    listed = {x["id"]: x for x in api.ok("GET", "/api/v1/agents")["agents"]}
    presets = ("orchestrator", "traffic-analyst", "crypto-storage-verifier", "poc-writer",
               "device-operator", "independent-reviewer")
    check("preset: every built-in specialist is offered, read-only",
          all(p in listed and listed[p]["builtin"] for p in presets)
          and listed["traffic-analyst"]["permission_cap"] == "plan"
          and not listed["traffic-analyst"]["can_spawn"] and listed["orchestrator"]["can_spawn"],
          sorted(listed))
    check("preset: a preset cannot be edited or deleted through the API",
          api.call("PUT", "/api/v1/agents/poc-writer", body={"name": "Mine"})[0] == 422
          and api.call("DELETE", "/api/v1/agents/device-operator")[0] == 422)

    # A live session to carry the mode. Bypass is for a lab device, which the emulator is.
    bsid = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions",
                  body=session_body(device_id, PACKAGE, ["android.crypto.cipher-trace"], {}))["session_id"]
    wait_for("the bypass session running",
             lambda: session_row(api, scan_id, bsid)["state"] == "running", 180)
    mode_url = f"/api/v1/scans/{scan_id}/dynamic/sessions/{bsid}/agent/mode"
    code, body_out = api.call("PUT", mode_url, body={"mode": "bypass"})
    check("bypass: the server refuses it without the analyst's acknowledgement",
          code == 422 and "acknowledge" in json.dumps(body_out), (code, body_out))
    check("bypass: acknowledged, it is in force for the session and the chat",
          api.ok("PUT", mode_url, body={"mode": "bypass", "acknowledge": True})["agent_mode"] == "bypass"
          and api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")["mode"] == "bypass")

    stub.push_tool("dynamic_stop_session", {"session_id": bsid})
    stub.push_text("Stopped it without asking, as Bypass allows.")
    evs14, bchat = ask("Stop that session.")
    bstop = tool_results(evs14, "dynamic_stop_session")
    check("bypass: a device action runs with no confirmation card at all",
          bool(bstop) and bstop[0]["ok"]
          and not [e for e in evs14 if e.get("type") == "tool_confirm_needed"],
          [e.get("type") for e in evs14])
    blog = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")
    brow = next((x for x in blog["actions"] if x["tool"] == "dynamic_stop_session"
                 and x["mode"] == "bypass"), None)
    check("bypass: the audit row names bypass_mode as the approver",
          bool(brow) and (brow["decision"], brow["approver"]) == ("allow", "bypass_mode"), brow)
    wait_for("the bypass session terminal",
             lambda: session_row(api, scan_id, bsid)["state"] in ("done", "error", "aborted"), 120)
    check("bypass: it drops back to Plan once the session is no longer live",
          api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/agent/actions")["mode"] == "plan")
    # The floor is unchanged in Bypass: a bypass probe is still the analyst's to arm.
    api.ok("PUT", mode_url, body={"mode": "plan"})

    used = api.ok("GET", f"{chat_path}/{bchat}/agent-runs")
    check("usage: the tokens the provider reported are stored for the chat",
          (used.get("usage") or {}).get("tokens_in", 0) > 0
          and used["usage"]["by"][0]["provider"] == "e2e-stub", used.get("usage"))

    fin5 = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions/{bsid}/finalize", timeout=600)
    check("appendix: finalize regenerated the report", bool(fin5.get("report_regenerated")), fin5)
    summary = json.loads((scans / scan_id / "dynamic_summary.json").read_text())
    agents_block = summary.get("agents") or []
    orch = next((x for x in agents_block if x["provider"] == "e2e-stub"), None)
    check("appendix: dynamic_summary.json names every agent, its vendor and its tokens",
          bool(orch) and orch["tokens_in"] > 0 and orch["allowed"] >= 1 and "name" in orch,
          agents_block)
    report = (scans / scan_id / "report.html").read_text(errors="replace")
    check("appendix: the report carries the agent appendix and the template bump",
          "AI agents used in this session" in report and 'content="16"' in report,
          [l for l in report.splitlines() if "malimite-report-template" in l][:1])

    for aid in ("e2e-reader", "e2e-fallback", "e2e-local", "e2e-remote", "e2e-worker", "e2e-boss", "e2e-wide"):
        api.call("DELETE", f"/api/v1/agents/{aid}")
    api.call("DELETE", "/api/v1/config/providers/e2e-cloud")
    left = api.ok("GET", "/api/v1/agents")["agents"]
    check("agent def: deleting the definitions leaves only the built-ins",
          all(x["builtin"] for x in left) and not [x for x in left if x["id"].startswith("e2e-")],
          [x["id"] for x in left])

def sample_logcat(serial: str, since: str) -> list[str]:
    """MALIMITE_SAMPLE lines logged after `since` (device epoch seconds)."""
    _, out = adb(serial, "logcat", "-d", "-v", "raw", "-T", f"{since}.000", "-s", f"{SAMPLE_TAG}:I")
    return [l.strip() for l in out.splitlines() if l.startswith("MALIMITE_SAMPLE ")]


def sample_launcher(serial: str, exp: dict, sink: dict, wait: float = 90):
    """launch(sid) for run_session: `am start ... --es scenario all`, then wait for the `all` line."""
    def launch(_sid):
        time.sleep(3)  # the spawned app finishes onCreate
        since = adb(serial, "shell", "date", "+%s")[1].strip()
        adb(serial, "shell", "am", "start", "-n", exp["launch"]["activity"], "--es", "scenario", "all")
        end = time.monotonic() + wait
        lines: list[str] = []
        while time.monotonic() < end:
            lines = sample_logcat(serial, since)
            if any(l.startswith("MALIMITE_SAMPLE all ") for l in lines):
                break
            time.sleep(2)
        time.sleep(3)  # late probe events and flows
        sink["lines"] = lines
        sink["result"] = {l.split()[1]: l.split()[2] for l in lines if len(l.split()) > 2 and "." not in l.split()[1]}
        print("       app: " + "\n            ".join(l for l in lines if "." not in l.split()[1]), flush=True)
    return launch


def sample_report_checks(scans: Path, scan_id: str, sid: str, verdicts_want: dict, statics: set, tag: str) -> None:
    html_p = scans / scan_id / "report.html"
    html = html_p.read_text(errors="replace") if html_p.is_file() else ""
    check(f"{tag}: report.html names session {sid[:8]}", sid in html, "no report.html" if not html else "sid missing")
    sarif_p = scans / scan_id / "findings.sarif"
    sarif = json.loads(sarif_p.read_text()) if sarif_p.is_file() else {"runs": []}
    by_rule: dict[str, set] = {}
    for run in sarif.get("runs", []):
        for res in run.get("results", []):
            rule = (res.get("message") or {}).get("text", "").split(":")[0]
            by_rule.setdefault(rule, set()).add((res.get("properties") or {}).get("dynamicVerdict"))
    for rule, want in verdicts_want.items():
        if rule in statics:
            check(f"{tag}: report.html has {rule} {want}", rule in html and want in html)
            check(f"{tag}: SARIF {rule} dynamicVerdict = {want}", by_rule.get(rule) == {want},
                  sorted(map(str, by_rule.get(rule, {"no result"}))))
    return html, by_rule


def network_checks(api: Api, scan_id: str, sid: str, exp: dict, tag: str) -> list[dict]:
    vulns = api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities")
    for rule, hosts in exp["network_findings_expected"].items():
        for host in hosts:
            rows = [v for v in vulns if v["rule_id"] == rule and v.get("affected_name") == host]
            check(f"{tag}: {rule} {host} CONFIRMED", rows and rows[0]["dyn_verdict"] == "CONFIRMED",
                  [(v["rule_id"], v.get("affected_name"), v.get("dyn_verdict")) for v in vulns
                   if v["rule_id"].startswith("DYN-NET")] or "no DYN-NET rows")
    creds = [v for v in vulns if v["rule_id"] == "DYN-NET-CREDS"]
    want = next(f["params"] for s in exp["scenarios"] for f in s["network_findings"] if f["rule"] == "DYN-NET-CREDS")
    check(f"{tag}: DYN-NET-CREDS names {', '.join(want)}",
          creds and all(p in (creds[0].get("evidence") or "").lower() for p in want),
          [c.get("evidence") for c in creds])
    return vulns


def _run_sample(a, repo: Path, work: Path) -> None:
    serial = a.serial
    exp = json.loads((repo / "tools/dast-sample-app/expected.json").read_text())
    pkg = exp["package"]
    preflight(a, work, pkg)
    jar = cli_jar(a, repo)
    app = work / "dast-sample-app"
    shutil.copytree(repo / "tools/dast-sample-app", app, ignore=shutil.ignore_patterns("build"))
    apk = work / "malimite-demo-wallet.apk"
    r = subprocess.run(["bash", str(app / "build.sh"), str(apk)], capture_output=True, text=True)
    if not check("sample APK built", r.returncode == 0 and apk.is_file(), (r.stdout + r.stderr)[-3000:]):
        raise Fatal("no APK")
    api_key = uuid.uuid4().hex  # a throwaway key: requests then carry an actor "api-key:<sha256 prefix>"
    actor = "api-key:" + __import__("hashlib").sha256(api_key.encode()).hexdigest()[:8]
    api, scans, device_id, runner_log = start_services(a, repo, work, jar, a.frida_server and str(Path(a.frida_server).resolve()),
                                                       api_key=api_key)
    (work / "api-key.txt").write_text(api_key)  # for the UI check of a kept run

    # A1: static rules
    scan_id = api.upload("/api/v1/scans", apk)["scan_id"]
    print(f"       scan {scan_id}", flush=True)
    detail = wait_for("static scan", lambda: (d := api.ok("GET", f"/api/v1/scans/{scan_id}"))["state"] in
                      ("done", "error") and d, 900, 3)
    if not check("A1: static scan done", detail["state"] == "done", tail(scans / scan_id / "scan.log")):
        raise Fatal("static scan failed")
    statics = {v["rule_id"] for v in api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities")}
    missing = sorted(set(exp["static_rules_expected"]) - statics)
    check(f"A1: all {len(exp['static_rules_expected'])} expected static rules present", not missing,
          {"missing": missing, "got": sorted(statics)})
    for rule in exp["static_rules_not_expected"]:
        check(f"A1: {rule} absent (expected.json static_rules_not_expected)", rule not in statics)
    assess = json.dumps(api.ok("GET", f"/api/v1/scans/{scan_id}/assessments"))
    for s in exp["scenarios"]:
        for ctl in (s.get("assessment_controls") or {}):
            check(f"A1: assessment {ctl} reported", ctl in assess)

    # A2: every passive probe, no proxy
    app_out: dict = {}
    sid, row, events = run_session(api, scan_id, device_id, serial, PASSIVE_SAMPLE_PROBES, {}, 0, False,
                                   package=pkg, launch=sample_launcher(serial, exp, app_out))
    kinds = sorted({e["kind"] for e in events})
    check("A2: session ended done", row["state"] == "done", {"state": row["state"], "error": row.get("error"),
                                                              "runner_log": tail(runner_log)})
    check("A2: app logged 'all ok 8/8' (no proxy: PIN PASS)", app_out.get("result", {}).get("all") == "ok",
          app_out.get("lines"))
    for s in exp["scenarios"]:
        if s["probe"] and s["name"] != "pinning":  # pinning: net.tls.pin comes from the MITM proxy (A3)
            for k in s["events"]:
                check(f"A2: {s['name']} event {k}", k in kinds, kinds)
    writes = [e["data"] for e in events if e["kind"] == "storage.file.write"]
    crypto_scn = next(s for s in exp["scenarios"] if s["name"] == "storage")
    for name, want in crypto_scn["file_writes"].items():
        mine = [w for w in writes if str(w.get("path") or "").endswith("/" + name)]
        check(f"A2: storage.file.write {name} append={want['append']}",
              mine and all(w.get("append") is want["append"] for w in mine), mine or [w.get("path") for w in writes])
    keys = {str(e["data"].get("pref_name")) for e in events if e["kind"] == "storage.prefs.write"}
    check("A2: prefs keys " + ", ".join(crypto_scn["prefs_keys"]), set(crypto_scn["prefs_keys"]) <= keys, sorted(keys))
    ipc = next(s for s in exp["scenarios"] if s["name"] == "ipc")
    comps = {str(e["data"].get("component")) for e in events if e["kind"] == "ipc.intent.recv"}
    check("A2: ipc.intent.recv TransferActivity", any(c.endswith("TransferActivity") for c in comps), sorted(comps))
    print(f"       ipc components seen: {sorted(comps)} (expected.json lists {ipc['intent_recv_components']}; "
          "MainActivity only on a cold start)", flush=True)
    fin = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid}/finalize", timeout=600)
    check("A2/A5: finalize report regenerated, report_warning null",
          fin.get("report_regenerated") is True and fin.get("report_warning") is None,
          {k: fin.get(k) for k in ("report_regenerated", "report_warning")})
    verdicts = {v["rule_id"]: v for v in api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid}/verdicts")}
    print("       verdicts: " + ", ".join(f"{r}={v['verdict']}" for r, v in sorted(verdicts.items())), flush=True)
    vulns = api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities")
    for rule, want in exp["verdicts_expected"].items():
        v = verdicts.get(rule) or {}
        check(f"A2: verdict {rule} = {want}", v.get("verdict") == want,
              {"got": v.get("verdict"), "reason": v.get("reason"), "kinds": kinds})
        if rule in statics:
            rows = [x for x in vulns if x["rule_id"] == rule]
            check(f"A2: static {rule} rows carry {want}", rows and all(x["dyn_verdict"] == want and
                  x["dyn_session_id"] == sid for x in rows), [(x["id"], x["dyn_verdict"]) for x in rows])
    occ = {r: (v.get("occurrences") or {}) for r, v in verdicts.items() if v["verdict"] == "CONFIRMED"}
    print("       occurrences: " + json.dumps({r: {k: o.get(k) for k in ("total", "attributable", "triggered")}
                                                for r, o in occ.items()}), flush=True)
    check("A2: 0232 occurrence triggered", (occ.get("MASTG-TEST-0232") or {}).get("triggered", 0) >= 1,
          occ.get("MASTG-TEST-0232"))
    check("A2: every CONFIRMED verdict has evidence", all(v["evidence"] for v in verdicts.values()
                                                         if v["verdict"] == "CONFIRMED"),
          {r: len(v["evidence"]) for r, v in verdicts.items()})
    sample_report_checks(scans, scan_id, sid, exp["verdicts_expected"], statics, "A2")

    # A3: capture with the system CA (MITM): network findings, pinning fails, teardown clean
    app3: dict = {}
    sid3, row3, ev3 = run_session(api, scan_id, device_id, serial, ["android.net.pinning-observe",
                                  "android.webview.load"], {"capture_traffic": True, "system_ca": True}, 0, False,
                                  package=pkg, launch=sample_launcher(serial, exp, app3))
    check("A3: capture session ended done", row3["state"] == "done",
          {"state": row3["state"], "error": row3.get("error"), "runner_log": tail(runner_log)})
    traffic = [e["data"] for e in ev3 if e["kind"] == "runner.traffic"]
    print(f"       runner.traffic: {traffic}", flush=True)
    check("A3: runner.traffic capturing", any(d.get("state") == "capturing" for d in traffic), traffic)
    check("A3: pinning fails under MITM ('pinning fail')", app3.get("result", {}).get("pinning") == "fail",
          app3.get("lines"))
    pin_lines = [l for l in app3.get("lines", []) if l.startswith("MALIMITE_SAMPLE pinning")]
    check("A3: app says PIN FAIL", any("PIN FAIL" in l for l in pin_lines), pin_lines)
    flows3 = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid3}/flows?limit=500")
    print(f"       A3 flows: {len(flows3)}: " + ", ".join(sorted({f'{f['scheme']}://{f['host']}' for f in flows3})),
          flush=True)
    cands = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid3}/net-candidates")["candidates"]
    pin = [c for c in cands if c["kind"] == "pinning_observed"]
    check("A3: pinning_observed candidate for httpbin.org", pin and "httpbin.org" in pin[0]["hosts"],
          [(c["kind"], c["hosts"]) for c in cands])
    cleanup = [e["data"] for e in ev3 if e["kind"] == "runner.cleanup"]
    check("A3: runner.cleanup clean", cleanup and all(d.get("clean") is True for d in cleanup), cleanup)
    st = device_state(serial)
    check("A3: device clean after capture (proxy, reverse, CA, mounts, VPN)", device_clean(st),
          {"now": st, "before": initial_state})
    fin3 = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid3}/finalize", timeout=600)
    print(f"       A3 finalize network_findings={fin3.get('network_findings')} "
          f"candidates={fin3.get('network_candidates')}", flush=True)
    network_checks(api, scan_id, sid3, exp, "A3")

    # A4: the bypass probe: refused without confirm_bypass, then PIN PASS through the MITM
    code, out = api.call("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions",
                         body=session_body(device_id, pkg, [BYPASS_PROBE], {"capture_traffic": True, "system_ca": True}))
    check("A4: bypass session without confirm_bypass refused", 400 <= code < 500 and "confirm_bypass" in str(out),
          {"status": code, "body": out})
    app4: dict = {}
    sid4, row4, ev4 = run_session(api, scan_id, device_id, serial, [BYPASS_PROBE, "android.net.pinning-observe"],
                                  {"capture_traffic": True, "system_ca": True}, 0, False, package=pkg,
                                  launch=sample_launcher(serial, exp, app4), confirm_bypass=True)
    check("A4: bypass session ended done", row4["state"] == "done",
          {"state": row4["state"], "error": row4.get("error"), "runner_log": tail(runner_log)})
    check("A4: consent records the bypass confirmation",
          "bypass" in json.dumps(row4.get("consent") or {}), row4.get("consent"))
    pin4 = [l for l in app4.get("lines", []) if l.startswith("MALIMITE_SAMPLE pinning")]
    check("A4: PIN PASS through the MITM", any("PIN PASS" in l for l in pin4) and
          app4.get("result", {}).get("all") == "ok", app4.get("lines"))
    flows4 = api.ok("GET", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid4}/flows?limit=500")
    pinned = [f for f in flows4 if f["host"] == "httpbin.org" and str(f.get("path", "")).startswith("/anything/pinned")]
    check("A4: pinned httpbin.org/anything/pinned flow captured", pinned,
          sorted({f"{f['host']}{f.get('path', '')}" for f in flows4}))
    byp = [e["data"] for e in ev4 if e["kind"] == "net.tls.pin" and e["data"].get("action") == "bypassed"]
    check("A4: net.tls.pin bypassed events", byp, sorted({e["kind"] for e in ev4}))
    print(f"       A4 flows: {len(flows4)}; bypassed events: {len(byp)}: "
          + ", ".join(sorted({str(b.get('hook') or b.get('where') or b.get('host')) for b in byp})[:8]), flush=True)
    st = device_state(serial)
    check("A4: device clean after bypass capture", device_clean(st), {"now": st, "before": initial_state})
    fin4 = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions/{sid4}/finalize", timeout=600)
    check("A4: finalize report_warning null", fin4.get("report_regenerated") is True and
          fin4.get("report_warning") is None, {k: fin4.get(k) for k in ("report_regenerated", "report_warning")})

    # A5: overrides and evidence on this scan
    d3_checks(api, scans, scan_id, actor, sid3, flows3)


def d3_checks(api: Api, scans: Path, scan_id: str, actor: str, flow_sid: str, flows: list[dict]) -> None:
    rule = "MASTG-TEST-0232"
    base = f"/api/v1/scans/{scan_id}/dynamic"
    rep = scans / scan_id / "report.html"
    m0 = rep.stat().st_mtime_ns
    o = api.ok("POST", f"{base}/overrides", body={"rule_id": rule, "verdict": "REFUTED",
                                                   "reason": "E2E: the ECB call is in demo-only code"})
    check("A5: override set, effective REFUTED, actor " + actor,
          o.get("effective") == "REFUTED" and o["override"]["actor"] == actor, o)
    check("A5: override regenerated the report", o.get("report_regenerated") is True and
          o.get("report_warning") is None and rep.stat().st_mtime_ns > m0, {k: o.get(k) for k in
                                                                              ("report_regenerated", "report_warning")})
    rows = [v for v in api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities") if v["rule_id"] == rule]
    check("A5: finding rows show the override (REFUTED)", rows and all(v["dyn_verdict"] == "REFUTED" for v in rows),
          [(v["id"], v["dyn_verdict"]) for v in rows])
    html = rep.read_text(errors="replace")
    check("A5: report.html mentions the override", "E2E: the ECB call is in demo-only code" in html)
    cur = api.ok("GET", f"{base}/overrides")
    check("A5: GET overrides lists it", [(c["rule_id"], c["verdict"]) for c in cur] == [(rule, "REFUTED")], cur)
    m1 = rep.stat().st_mtime_ns
    c = api.ok("POST", f"{base}/overrides", body={"rule_id": rule, "verdict": None,
                                                   "reason": "E2E: clearing the test override"})
    check("A5: override cleared, effective back to CONFIRMED", c.get("effective") == "CONFIRMED" and
          rep.stat().st_mtime_ns > m1, c)
    code, out = api.call("POST", f"{base}/overrides", body={"rule_id": rule, "verdict": None,
                                                             "reason": "E2E: clearing it a second time"})
    check("A5: clearing again -> 409", code == 409, {"status": code, "body": out})
    h = api.ok("GET", f"{base}/history?rule_id={rule}")
    kinds = [(e["kind"], e.get("verdict"), e.get("actor")) for e in h["entries"]]
    check("A5: history has set + clear override entries (newest first) and session entries",
          kinds[:2] == [("override", None, actor), ("override", "REFUTED", actor)] and
          any(k[0] == "session" for k in kinds) and h["effective"] == "CONFIRMED", kinds)
    summ = api.ok("GET", f"{base}/history")
    check("A5: history summary lists the rule", any(r["rule_id"] == rule for r in summ["rules"]), summ)

    # evidence: a cleartext flow from the capture session, on DYN-NET-CLEARTEXT
    ev_rule = "DYN-NET-CLEARTEXT"
    flow = next((f for f in flows if f["host"] == "httpbin.org" and f.get("cleartext")), None)
    if not check("A5: a cleartext httpbin.org flow to mark", flow is not None, [f["host"] for f in flows]):
        return
    before = {v["id"]: v["dyn_verdict"] for v in api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities")}
    m = api.ok("POST", f"{base}/evidence", body={"rule_id": ev_rule, "flow_id": flow["flow_id"], "session_id": flow_sid,
                                                 "note": "E2E login over http"})
    check("A5: evidence marked", any(e["flow_id"] == flow["flow_id"] for e in m["evidence"]), m)
    check(f"A5: evidence actor {actor} (as overrides)", m["evidence"][0].get("actor") == actor, m["evidence"])
    after = {v["id"]: v["dyn_verdict"] for v in api.ok("GET", f"/api/v1/scans/{scan_id}/vulnerabilities")}
    check("A5: marking evidence changed no verdict", before == after)
    summary = json.loads((scans / scan_id / "dynamic_summary.json").read_text())
    check("A5: dynamic_summary.json has the evidence", flow["flow_id"] in json.dumps(summary.get("evidence")),
          summary.get("evidence"))
    lst = api.ok("GET", f"{base}/evidence")
    check("A5: GET evidence by_rule", ev_rule.removeprefix("DYN-") in json.dumps(lst) or ev_rule in json.dumps(lst), lst)
    u = api.ok("DELETE", f"{base}/evidence?rule_id={ev_rule}&flow_id={flow['flow_id']}")
    check("A5: evidence unmarked", not any(e["flow_id"] == flow["flow_id"] for e in u["evidence"]), u)
    summary = json.loads((scans / scan_id / "dynamic_summary.json").read_text())
    check("A5: summary evidence gone", flow["flow_id"] not in json.dumps(summary.get("evidence") or {}),
          summary.get("evidence"))


def coverage_checks(serial: str, events: list[dict]) -> None:
    ids = {e.get("probe_id") for e in events if e.get("probe_id")}
    for p, ver in COVERAGE_PROBE_VERSIONS.items():
        check(f"probe {p} runs at {ver}", f"{p}@{ver}" in ids, sorted(ids))
    writes = [e["data"] for e in events if e["kind"] == "storage.file.write"]
    for name, append in COVERAGE_FILE_WRITES.items():
        mine = [w for w in writes if str(w.get("path") or "").endswith("/" + name)]
        check(f"one storage.file.write for {name} (append={append})",
              len(mine) == 1 and mine[0].get("append") is append, mine or writes)
    # The app's own result with the probes attached: its TextView reports each write, or "... failed: <exc>".
    dump = "/data/local/tmp/malimite-e2e-ui.xml"
    adb(serial, "shell", "uiautomator", "dump", dump)
    _, xml = adb(serial, "shell", "cat", dump)
    adb(serial, "shell", "rm", "-f", dump)
    text = " ".join(part.split('"')[0] for part in xml.split(' text="')[1:])
    check("lab app reports every write, none failed",
          all(t in text for t in COVERAGE_APP_TEXT) and "failed" not in text, text or xml[-500:])


def guided_session(api: Api, scan_id: str, device_id: str, serial: str, want: dict) -> None:
    base = f"/api/v1/scans/{scan_id}/dynamic/sessions"
    ticks = want["ticks"]

    def tick(sid, rule):
        return api.call("PUT", f"{base}/{sid}/checklist/{rule}", body={"done": True})

    def before(sid):
        code, out = tick(sid, ticks[0])
        check("guided: tick before running -> 409", code == 409, {"status": code, "body": out})

    def during(sid):
        for rule in ticks:
            code, out = tick(sid, rule)
            check(f"guided: tick {rule} while running -> 200", code == 200, {"status": code, "body": out})
    sid, row, events = run_session(api, scan_id, device_id, serial, ["android.crypto.cipher-trace",
                                   "android.storage.file-write"], {}, 0, False, mode="guided", on_created=before,
                                   on_running=during, min_running=65)
    check("guided session ended done", row["state"] == "done", {"state": row["state"], "error": row.get("error")})
    check("guided session row has mode guided and the ticks",
          row.get("mode") == "guided" and set(ticks) <= set(row.get("checklist") or {}),
          {k: row.get(k) for k in ("mode", "checklist")})
    code, out = tick(sid, ticks[0])
    check("guided: tick after the end -> 409", code == 409, {"status": code, "body": out})
    api.ok("POST", f"{base}/{sid}/finalize", timeout=600)
    verdicts = api.ok("GET", f"{base}/{sid}/verdicts")
    by = {v["rule_id"]: v for v in verdicts}
    for rule, verdict in want["verdicts"].items():
        check(f"guided: {rule} {verdict}", (by.get(rule) or {}).get("verdict") == verdict, by.get(rule) or verdicts)
    nr = [v for v in verdicts if v["verdict"] == "NOT_REPRODUCED"]
    if want["no_not_reproduced"]:
        check("guided: no NOT_REPRODUCED", not nr, nr)
    # A tick is half of coverage: an unticked rule never becomes NOT_REPRODUCED.
    check("guided: NOT_REPRODUCED only on ticked rules", all(v["rule_id"] in ticks for v in nr), nr)
    probes_seen = {base_id(e.get("probe_id")) for e in events}
    unticked = [v for v in verdicts if v["rule_id"] not in ticks and v["verdict"] not in ("CONFIRMED", "REFUTED")]
    check("guided: unticked, unconfirmed rules stay INCONCLUSIVE",
          all(v["verdict"] == "INCONCLUSIVE" for v in unticked), unticked)
    print("       guided verdicts: " + ", ".join(f"{v['rule_id']}={v['verdict']}" for v in verdicts)
          + f"; probes with events: {sorted(p for p in probes_seen if p)}"
          + f"; unticked non-CONFIRMED/REFUTED rules: {[v['rule_id'] for v in unticked] or 'none'}", flush=True)


def ci_run(a, api: Api, apk: Path, serial: str, work: Path) -> None:
    """malimite_ci.py --dynamic against this harness; launches the lab app once its session runs."""
    import threading
    before = {s["scan_id"] for s in api.ok("GET", "/api/v1/scans")}
    out_json, log = work / "ci.json", work / "ci.log"
    stop = threading.Event()

    def launcher():
        while not stop.is_set():
            for s in api.ok("GET", "/api/v1/scans"):
                if s["scan_id"] in before:
                    continue
                for sess in api.ok("GET", f"/api/v1/scans/{s['scan_id']}/dynamic/sessions"):
                    if sess["state"] == "running":
                        time.sleep(2)
                        adb(serial, "shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1")
                        return
            stop.wait(1)
    th = threading.Thread(target=launcher, daemon=True)
    th.start()
    with open(log, "wb") as fh:
        r = subprocess.run([sys.executable, "-B", str(a.ci_client), "--url", api.base, "--file", str(apk), "--fail-on", "NONE",
                            "--dynamic", "--consent-reference", "E2E-CI", "--device", "auto", "--probe-preset",
                            "findings", "--duration", "20", "--fail-on-confirmed", "HIGH", "--json-out", str(out_json)],
                           stdout=fh, stderr=subprocess.STDOUT, timeout=1800)
    stop.set()
    data = json.loads(out_json.read_text()) if out_json.is_file() else {}
    print(f"       ci exit {r.returncode}; json {out_json}\n       " + tail(log, 25).replace("\n", "\n       "),
          flush=True)
    check("ci: exit 1 (a HIGH finding CONFIRMED)", r.returncode == 1, tail(log))
    text = json.dumps(data)
    check("ci: json names MASTG-TEST-0232 CONFIRMED", "MASTG-TEST-0232" in text and "CONFIRMED" in text,
          text[:3000])


if __name__ == "__main__":
    sys.exit(main())
