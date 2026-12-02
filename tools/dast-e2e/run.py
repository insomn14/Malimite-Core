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
REPORT_TEMPLATE = "13"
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
    def __init__(self, base: str):
        self.base = base

    def call(self, method: str, path: str, body=None, raw: bytes | None = None, ctype: str | None = None,
             timeout: float = 60):
        data, headers = raw, {}
        if body is not None:
            data, headers = json.dumps(body).encode(), {"Content-Type": "application/json"}
        if ctype:
            headers["Content-Type"] = ctype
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
    return {"http_proxy": proxy, "reverse": rev, "forward": "\n".join(l for l in fwd.splitlines() if serial in l),
            "ca_dir_present": rc == 0 and "No such file" not in ca}


initial_state: dict = {}  # device state before this run: forwards or reverses someone else made are not ours


def device_clean(st: dict) -> bool:
    return st["http_proxy"] in ("null", "", ":0") and not st["ca_dir_present"] and \
        st["reverse"] == initial_state.get("reverse", "") and st["forward"] == initial_state.get("forward", "")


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


def run_session(api: Api, scan_id: str, device_id: str, serial: str, probes: list[str], options: dict,
                dwell: float, want_probe_events: bool, mode: str | None = None, on_created=None, on_running=None,
                min_running: float = 0) -> tuple[str, dict, list[dict]]:
    body = {"device_id": device_id, "package": PACKAGE, "probes": [{"id": p} for p in probes], "options": options,
            "consent": {"accepted": True, "statement_version": "1", "scope_note": "E2E"}}
    if mode:
        body["mode"] = mode
    sid = api.ok("POST", f"/api/v1/scans/{scan_id}/dynamic/sessions", body=body)["session_id"]
    if on_created:
        on_created(sid)

    def running():
        row = session_row(api, scan_id, sid)
        if row["state"] in ("done", "error", "aborted"):
            raise Fatal(f"session {sid} ended before running: {row['state']} {row.get('error')}")
        return row["state"] == "running"
    wait_for("session running", running, 180)
    check(f"session {sid[:8]} reached running", True)
    t_running = time.monotonic()
    if on_running:
        on_running(sid)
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
    return sid, row, events_of(api, scan_id, sid)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True, type=Path, help="checkout or worktree to test")
    ap.add_argument("--port", type=int, default=7185)
    ap.add_argument("--keep", action="store_true", help="keep the temp dir (it is also kept on failure)")
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--runner-python", default=os.environ.get("E2E_RUNNER_PYTHON", "python3"),
                    help="Python with frida==16.5.1 and websockets")
    ap.add_argument("--frida-server", default=os.environ.get("MALIMITE_FRIDA_SERVER"),
                    help="frida-server 16.5.1 android-x86_64 binary (or MALIMITE_FRIDA_SERVER)")
    ap.add_argument("--build-cli", action="store_true", help="rebuild cli/target/malimite-cli.jar even if present")
    ap.add_argument("--cli-jar", type=Path, help="use this malimite-cli.jar instead of <repo>/cli/target (same core/ only)")
    ap.add_argument("--boot-emulator", metavar="AVD", help="start this AVD if the device is absent, kill it at the end")
    ap.add_argument("--dwell", type=float, default=30, help="max seconds to wait for probe events after launch")
    ap.add_argument("--json-out", type=Path, help="also write the result JSON here")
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
    if not a.frida_server or not Path(a.frida_server).is_file():
        ap.error("--frida-server (or MALIMITE_FRIDA_SERVER) must name the frida-server 16.5.1 binary")
    work = Path(tempfile.mkdtemp(prefix="malimite-e2e-"))
    print(f"repo {repo}\nwork {work}", flush=True)
    out = {"repo": str(repo), "port": a.port, "work": str(work), "checks": results}
    try:
        _run(a, repo, work)
    except Fatal as e:
        check("harness step", False, str(e))
    except Exception as e:  # a crash in the harness is a failure too, with its traceback
        import traceback
        check("harness crashed", False, traceback.format_exc())
    finally:
        stop_all()
        st = device_state(a.serial) if _device_up(a.serial) else None
        if st is not None and "frida_pids" in initial_state:
            # The runner leaves frida-server running for the next session; this run started it, so it goes, and
            # port 27042 is free again for whoever uses the device next.
            ours = [p for p in adb(a.serial, "shell", "pidof", "malimite-frida-server")[1].split()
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


def _run(a, repo: Path, work: Path) -> None:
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
    r = subprocess.run([a.runner_python, "-c", "import frida, websockets; print(frida.__version__)"],
                       capture_output=True, text=True)
    if not check("runner python has frida 16.5.1", r.stdout.strip() == "16.5.1", (r.stdout + r.stderr)[-500:]):
        raise Fatal(f"{a.runner_python} must have frida==16.5.1 and websockets (see README.md)")
    # Managed mode starts frida-server on device port 27042; a frida-server someone else started there makes the
    # session fail with "frida-server did not start". It is not ours to kill, so stop here and name it.
    _, listen = adb(serial, "shell", "netstat", "-tlnp")
    holder = [l for l in listen.splitlines() if ":27042 " in l and "LISTEN" in l and "malimite-frida" not in l]
    if not check("device port 27042 free or held by malimite-frida-server", not holder, holder):
        raise Fatal("stop the other frida-server on the device first (it is not started by Malimite)")
    initial_state.update(device_state(serial))
    initial_state["frida_pids"] = adb(serial, "shell", "pidof", "malimite-frida-server")[1].split()
    # Every build signs the lab app with a fresh throwaway key, so a copy installed earlier blocks `adb install -r`.
    if PACKAGE in adb(serial, "shell", "pm", "list", "packages", PACKAGE)[1]:
        adb(serial, "uninstall", PACKAGE)
        print(f"       uninstalled a previously installed {PACKAGE}", flush=True)

    jar = a.cli_jar.resolve() if a.cli_jar else repo / "cli/target/malimite-cli.jar"
    if not a.cli_jar and (a.build_cli or not jar.is_file()):
        r = subprocess.run(["mvn", "-B", "-ntp", "-q", "-pl", "cli", "-am", "package", "-DskipTests"], cwd=repo,
                           capture_output=True, text=True)
        if not check("cli jar built", r.returncode == 0, (r.stdout + r.stderr)[-3000:]):
            raise Fatal("no cli jar")

    # Lab APK, built from a copy so the checkout under test gets no build/ folder.
    lab = work / "dast-lab-app"
    shutil.copytree(repo / "tools/dast-lab-app", lab, ignore=shutil.ignore_patterns("build"))
    apk = work / "malimite-crypto-lab.apk"
    r = subprocess.run(["bash", str(lab / "build.sh"), str(apk)], capture_output=True, text=True)
    if not check("lab APK built", r.returncode == 0 and apk.is_file(), (r.stdout + r.stderr)[-3000:]):
        raise Fatal("no APK")

    scans = work / "scans"
    scans.mkdir()
    env = dict(os.environ, SCAN_DIR=str(scans), DYNAMIC_ENABLED="true", API_KEY="", CLI_JAR=str(jar),
               DYNAMIC_RUNNERS_PATH=str(work / "dynamic-runners.json"), DYNAMIC_PROBES_DIR=str(repo / "probes"),
               LLM_CONFIG_PATH=str(work / "llm-config.json"), SLACK_WEBHOOK_URL="", SCAN_RETENTION_DAYS="0",
               PYTHONPATH=str(repo / "web"), PYTHONDONTWRITEBYTECODE="1")
    if "GHIDRA_HOME" not in env and (Path.home() / ".malimite-native/tools/ghidra").is_dir():
        env["GHIDRA_HOME"] = str(Path.home() / ".malimite-native/tools/ghidra")
    web_log = work / "web.log"
    web = spawn("web", [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port",
                        str(a.port)], repo / "web", env, web_log)
    api = Api(f"http://127.0.0.1:{a.port}")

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

    tok = api.ok("POST", "/api/v1/dynamic/runners/token", body={"label": "e2e"})
    frida_server = str(Path(a.frida_server).resolve())
    if a.onboarding:  # the runner picks frida-server-<ver>-android-<abi> from a directory
        fdir = work / "frida-dir"
        fdir.mkdir()
        shutil.copy2(frida_server, fdir / "frida-server-16.5.1-android-x86_64")
        frida_server = str(fdir)
        adb(serial, "reverse", "tcp:39999", "tcp:39999")  # someone else's reverse: the runner must leave it
    renv = {k: v for k, v in os.environ.items() if not k.startswith("MALIMITE_")}
    renv.update(MALIMITE_RUNNER_TOKEN=tok["token"], MALIMITE_WEB_URL=api.base, MALIMITE_RUNNER_LABEL="e2e",
                MALIMITE_FRIDA_SERVER=frida_server, MALIMITE_RUNNER_WORKDIR=str(work / "runner"),
                PYTHONPATH=str(repo / "runner"), PYTHONDONTWRITEBYTECODE="1")
    runner_log = work / "runner.log"
    runner = spawn("runner", [a.runner_python, "-m", "malimite_runner", "-v"], repo / "runner", renv, runner_log)
    device_id = f"{tok['runner_id']}:{serial}"

    def device_listed():
        if runner.poll() is not None:
            raise Fatal(f"runner exited {runner.returncode}:\n{tail(runner_log)}")
        return any(d["device_id"] == device_id for d in api.ok("GET", "/api/v1/dynamic/devices"))
    wait_for("runner device", device_listed, 60)
    check("runner connected and lists the device", True)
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
