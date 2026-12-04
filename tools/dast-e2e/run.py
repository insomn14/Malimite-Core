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
REPORT_TEMPLATE = "14"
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
    check("http_proxy is null after capture", st["http_proxy"] == "null", st)
    check("adb reverse --list empty after capture", st["reverse"] == "", st)
    check("/data/local/tmp/malimite-ca absent after capture", not st["ca_dir_present"], st)

    if a.probe_coverage:
        for rule in COVERAGE_ABSENT_VERDICTS:
            check(f"no verdict for {rule}", rule not in verdicts, verdicts.get(rule))
    if a.guided or a.guided_merged:
        guided_session(api, scan_id, device_id, serial, GUIDED_MERGED if a.guided_merged else GUIDED_PRE_MERGE)
    if a.ci_client:
        ci_run(a, api, apk, serial, work)


# ── --sample-app: tools/dast-sample-app driven by its expected.json (D2/D3) ───────────────────────────────────────

SAMPLE_TAG = "MalimiteSample"
PASSIVE_SAMPLE_PROBES = ["android.crypto.cipher-trace", "android.storage.prefs-write", "android.storage.file-write",
                         "android.detect.root-frida", "android.net.pinning-observe", "android.webview.load",
                         "android.ipc.intent-recv"]
BYPASS_PROBE = "android.net.pinning-bypass"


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
