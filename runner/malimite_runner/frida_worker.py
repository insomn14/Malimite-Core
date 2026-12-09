"""Frida worker: one session's Frida client, run as a child process with the Python of the Frida client pool entry
whose version matches the device's frida-server (frida_pool.py). Standalone on purpose: it runs as
`<pool python> -I frida_worker.py` in a venv that has only frida, so it imports nothing but the stdlib and frida.

JSON lines. stdin (runner -> worker):
  {"op": "start", "address": "127.0.0.1:<port>", "package": ..., "java_bridge": <path or null>,
   "token": <frida-server token or null>, "spawn": <false: wait for the app to be opened, then attach>,
   "probes": [{"id", "version", "sha256", "lib", "body", "params"}]}      first line, exactly once
  {"op": "stop"}                                                           unload, detach (DETACH_WAIT at most), exit (EOF too)
stdout (worker -> runner):
  {"type": "event", "event": {...}}   what the runner's emit() receives
  {"type": "ready"}                   the script is loaded and the app resumed
  {"type": "ended", "reason": null | "detached: <reason>"}
  {"type": "error", "message": ...}   the start failed, or the run broke; the worker then exits
Anything else the worker prints goes to stderr, which the runner logs.
"""
import hashlib
import json
import os
import sys
import threading
import time

SPAWN_FALLBACK_WAIT = 90.0  # seconds to open the app by hand when frida-server cannot spawn it
# Seconds a stop gives unload + detach. Unloading reverts the Java hooks inside a live (attached) app and can block
# there; past this the worker exits anyway, and frida-server drops the session when the connection closes.
DETACH_WAIT = 2.0


def probe_verified(p: dict) -> bool:
    src = str(p.get("lib", "")) + "\n" + str(p.get("body", ""))
    return hashlib.sha256(src.encode("utf-8")).hexdigest() == p.get("sha256")


def bridge_source(frida_version: str, path) -> str:
    """The Java bridge bundle to prepend. Frida 16 provides `Java` itself, so none is needed there.
    Frida 17 does not, so a bundle is required."""
    if int(frida_version.split(".")[0]) < 17:
        return ""
    if not path or not os.path.exists(str(path)):
        raise RuntimeError("Frida 17 has no built-in Java bridge: set MALIMITE_JAVA_BRIDGE to the bundle built by "
                           "runner/tools/build-java-bridge.sh (see docs/dynamic-analysis/RUNNER.md)")
    with open(str(path), encoding="utf-8") as fh:
        return fh.read()


# Rate-limited Android Log + liblog hook injected ONLY when capture_logcat is enabled without adb logcat.
_LOGCAT_SCRIPT = r"""(function () {
  var _maxPerSec = 50;
  var _win = Date.now();
  var _sent = 0;
  var _LEVELS = {2: 'V', 3: 'D', 4: 'I', 5: 'W', 6: 'E', 7: 'A'};
  function emitLog(prio, tag, msg) {
    if (msg === null || msg === undefined) return;
    var now = Date.now();
    if (now - _win >= 1000) { _win = now; _sent = 0; }
    if (_sent >= _maxPerSec) return;
    _sent += 1;
    var lv = _LEVELS[prio] || 'I';
    var tid = 0;
    try { tid = Process.getCurrentThreadId(); } catch (_) {}
    send({
      type: 'logcat',
      data: {
        level: lv,
        tag: String(tag || 'App').slice(0, 120),
        pid: Process.id,
        tid: tid,
        message: String(msg).slice(0, 1500)
      }
    });
  }
  if (typeof Java !== 'undefined' && Java.available) {
    Java.perform(function () {
      var hookedNative = false;
      try {
        var Log = Java.use('android.util.Log');
        if (Log.println_native) {
          var ov = Log.println_native.overload('int', 'int', 'java.lang.String', 'java.lang.String');
          ov.implementation = function (bufID, prio, tag, msg) {
            try { emitLog(prio, tag, msg); } catch (_) {}
            return ov.call(this, bufID, prio, tag, msg);
          };
          hookedNative = true;
        }
      } catch (_) {}
      if (!hookedNative) {
        try {
          var Log2 = Java.use('android.util.Log');
          [['v', 2], ['d', 3], ['i', 4], ['w', 5], ['e', 6], ['wtf', 7]].forEach(function (pair) {
            var fn = pair[0], prio = pair[1];
            try {
              var m = Log2[fn].overload('java.lang.String', 'java.lang.String');
              m.implementation = function (tag, msg) {
                try { emitLog(prio, tag, msg); } catch (_) {}
                return m.call(this, tag, msg);
              };
            } catch (_) {}
          });
        } catch (_) {}
      }
    });
  }
  try {
    var fnPtr = Module.findExportByName('liblog.so', '__android_log_write');
    if (fnPtr) {
      Interceptor.attach(fnPtr, {
        onEnter: function (args) {
          try {
            var prio = args[0].toInt32();
            var tag = args[1].isNull() ? 'native' : args[1].readUtf8String();
            var msg = args[2].isNull() ? '' : args[2].readUtf8String();
            emitLog(prio, tag, msg);
          } catch (_) {}
        }
      });
    }
  } catch (_) {}
})();"""


def combined_script(probes: list, bridge: str = "", capture_logcat: bool = False) -> str:
    """One script for the whole session. Loading several scripts into one Android process crashed the app in
    testing, while one script with several probe bodies (each wrapped) ran cleanly."""
    libs = {p["lib"] for p in probes}
    if len(libs) != 1:
        raise RuntimeError("all probes in a session must share the same helper library")
    parts = ([bridge] if bridge else []) + [libs.pop()]
    for p in probes:
        opts = {"maxPerSec": int((p.get("params") or {}).get("max_events_per_sec", 50))}
        pinned = f"{p['id']}@{p['version']}"
        parts.append("(function () {\nvar Malimite = makeMalimite(" + json.dumps(pinned) + ", "
                     + json.dumps(opts) + ");\n" + p["body"] + "\n})();")
    if capture_logcat:
        parts.append(_LOGCAT_SCRIPT)
    return "\n".join(parts)


def wait_for_app(device, package: str, emit, why: str, wait=None, note: str | None = None) -> int:
    """The pid of `package` once it runs. Events before the attach (cold start) are missed: the event says so."""
    wait = SPAWN_FALLBACK_WAIT if wait is None else wait
    text = note or f"frida-server cannot start {package} on this device; open the app on the phone now."
    emit({"kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
          "data": {"state": "waiting", "package": package, "timeout_s": int(wait), "reason": why[:200],
                   "notes": [text + " The probes attach once it runs, so its start-up is not observed."]}})
    end = time.monotonic() + wait
    while True:
        pid = next((a.pid for a in device.enumerate_applications() if a.identifier == package and a.pid), 0)
        if pid:
            return pid
        if time.monotonic() > end:
            if note:  # attach mode
                raise RuntimeError(f"{package} was not opened within {int(wait)} s to attach to it")
            raise RuntimeError(f"frida-server cannot spawn apps on this device ({why}), and {package} was not "
                               f"opened within {int(wait)} s to attach instead")
        time.sleep(1.0)


def message_handler(emit):
    def handle(message, _data) -> None:
        if message.get("type") == "send":
            payload = message.get("payload") or {}
            if payload.get("type") == "event" and isinstance(payload.get("event"), dict):
                ev = dict(payload["event"])  # probe_id was set by the helper inside the script
                ev["source"] = "frida"
                emit(ev)
            elif payload.get("type") == "logcat" and isinstance(payload.get("data"), dict):
                d = payload["data"]
                lv = str(d.get("level") or "I").upper()[:1]
                emit({
                    "source": "logcat",
                    "kind": "log.line",
                    "probe_id": None,
                    "thread": f"{d.get('pid')}/{d.get('tid')}" if d.get("pid") and d.get("tid") else None,
                    "stack": [],
                    "severity_hint": "LOW" if lv in ("E", "F", "A") else None,
                    "data": {
                        "level": lv,
                        "tag": str(d.get("tag") or "App")[:120],
                        "pid": d.get("pid"),
                        "tid": d.get("tid"),
                        "message": str(d.get("message") or ""),
                    },
                })
        elif message.get("type") == "error":
            emit({"kind": "runtime.error", "source": "frida", "probe_id": None,
                  "data": {"description": str(message.get("description", ""))[:300]},
                  "stack": [], "thread": None})
    return handle


def start(frida, req: dict, emit):
    """Spawn (or attach to) the app, load the probes, resume it. Returns (session, script)."""
    probes = req.get("probes") or []
    for p in probes:
        if not probe_verified(p):
            raise RuntimeError(f"probe {p.get('id')}@{p.get('version')} does not match its pinned hash; "
                               "refusing to load it")
    bridge = bridge_source(frida.__version__, req.get("java_bridge"))
    package = str(req["package"])
    token = req.get("token")
    manager = frida.get_device_manager()
    device = manager.add_remote_device(str(req["address"]), token=str(token)) if token else \
        manager.add_remote_device(str(req["address"]))
    if isinstance(req.get("pid"), int) and req["pid"] > 0:
        # Attach mode: the runner found the pid without Frida (pidof). Frida's enumerate_applications injects an
        # agent into system_server, and a frida-server stopped later left its hooks there: system_server crashed
        # (SIGSEGV in OomAdjuster) on an Android 16 phone. So in attach mode Frida touches the app alone.
        pid, spawned = req["pid"], False
    elif req.get("spawn") is False:
        # An older runner without a pid finder.
        pid, spawned = wait_for_app(device, package, emit, "attach mode", note=f"Open {package} on the phone now."), \
            False
    else:
        try:
            pid, spawned = device.spawn([package]), True
        except frida.NotSupportedError as exc:
            # frida-server 17.28.0 on an Android 13 x86_64 emulator cannot spawn ("unable to locate
            # android.os.Process.setArgV0() slot") but attaches fine: wait for the app to be opened, then attach.
            pid, spawned = wait_for_app(device, package, emit, str(exc)), False
    for attempt in range(3):
        try:
            session = device.attach(pid)
            break
        except frida.TimedOutError:  # the app was still starting: Frida could not sync with its agent yet
            if spawned or attempt == 2:
                raise
            time.sleep(2.0)
    script = session.create_script(combined_script(probes, bridge, capture_logcat=bool(req.get("capture_logcat"))))
    script.on("message", message_handler(emit))
    script.load()
    return session, script, (lambda: device.resume(pid)) if spawned else None


def main() -> int:
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")  # the protocol channel; stray prints go to stderr
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    lock = threading.Lock()
    done = threading.Event()

    def send(msg: dict) -> None:
        with lock:
            out.write(json.dumps(msg) + "\n")
            out.flush()

    def end(msg: dict) -> None:
        if not done.is_set():
            done.set()
            send(msg)

    line = sys.stdin.readline()
    try:
        req = json.loads(line)
        if req.get("op") != "start":
            raise RuntimeError("the first message must be start")
        import frida
        session, script, resume = start(frida, req, lambda ev: send({"type": "event", "event": ev}))
    except Exception as exc:
        end({"type": "error", "message": str(exc) or exc.__class__.__name__})
        return 1
    session.on("detached", lambda reason, *_: end(
        {"type": "ended", "reason": None if reason == "application-requested" else f"detached: {reason}"}))
    if resume:
        resume()
    send({"type": "ready"})

    def read_stdin() -> None:
        for raw in sys.stdin:  # anything but stop is ignored; EOF means the runner is gone: stop too
            try:
                if json.loads(raw).get("op") == "stop":
                    break
            except ValueError:
                continue
        def detach() -> None:
            for step in (script.unload, session.detach):
                try:
                    step()
                except Exception:  # the process may already be gone
                    pass
        t = threading.Thread(target=detach, daemon=True)
        t.start()
        t.join(DETACH_WAIT)
        end({"type": "ended", "reason": None})

    threading.Thread(target=read_stdin, daemon=True).start()
    done.wait()
    return 0


if __name__ == "__main__":
    code = main()
    sys.stderr.flush()
    os._exit(code)  # not sys.exit: interpreter shutdown can wait on Frida's own threads
