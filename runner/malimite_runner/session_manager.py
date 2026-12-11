"""Runner-side sessions: state machine, sequence numbers, pause, and the unacknowledged-event buffer.

The web service owns the session's truth. This side reports what it did (session_state messages) and
numbers every event. An event stays in `pending` until the web acks its seq. After a reconnect the
client resends everything still pending and the current state of each session; the web de-duplicates
by (session_id, seq), so resending is always safe.
"""
import asyncio
import base64
import hashlib
import inspect
import json
import logging
import threading
import time
import urllib.request
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import logcat, traffic
from .backends.android import diff_fs_snapshots
from .backends.base import Backend, ProbeSpec, RunHandle
from .config import Config
from .events import InvalidEvent, validate_event
from .mitm import MitmProxy

log = logging.getLogger("malimite_runner")
MAX_PENDING = 10_000
STOP_TIMEOUT_S = 8.0
FINAL = ("done", "error", "aborted")
STOPPED_WHILE_PREPARING = "stopped before the probes were loaded"


class _Stopped(Exception):
    """The session was stopped while _start was waiting on a step."""


@dataclass
class _Session:
    session_id: str
    state: str = "created"
    error: str | None = None
    seq: int = 0
    paused: bool = False
    paused_dropped: int = 0
    handle: RunHandle | None = None
    stopping: bool = False
    reattaching: bool = False
    serial: str = ""
    package: str = ""
    probes: list[ProbeSpec] = field(default_factory=list)
    workdir: Path | None = None
    proxy: Any = None
    traffic_serial: str | None = None
    tracker: Any = None
    sampler: Any = None
    logcat: Any = None
    logcat_via_frida: bool = False
    fsdiff_enabled: bool = False
    fs_before: dict[str, tuple[int, int]] = field(default_factory=dict)
    screenshots_enabled: bool = False
    screenshot_stop: threading.Event = field(default_factory=threading.Event)
    screenshot_thread: threading.Thread | None = None
    starting: bool = False   # while True, _start owns the session's end (until it publishes the handle)
    ended: bool = False
    cancel: threading.Event = field(default_factory=threading.Event)  # for the backend's waits
    stopped: asyncio.Event = field(default_factory=asyncio.Event)     # the same, for _start's awaits


class SessionManager:
    def __init__(self, backend: Backend, cfg: Config, outbox: Callable[[dict[str, Any]], None],
                 loop: asyncio.AbstractEventLoop, proxy_factory: Callable[[Path], Any] | None = None):
        self._proxy_factory = proxy_factory or (lambda confdir, socks=cfg.traffic_mode == "tunnel": MitmProxy(
            confdir, mitmdump=cfg.mitmdump, socks=socks))
        self._backend = backend
        self._cfg = cfg
        self._outbox = outbox   # thread-safe enqueue of an outgoing message
        self._loop = loop
        self._sessions: dict[str, _Session] = {}
        self._pending: OrderedDict[tuple[str, int], dict[str, Any]] = OrderedDict()
        self._dropped_overflow = 0
        self._lock = threading.Lock()  # who ends a session: stop(), or _start when stopped while preparing

    # ── what the client needs ──────────────────────────────────────────────────

    def devices(self) -> list[dict[str, Any]]:
        return self._backend.list_devices()

    def active_session_ids(self) -> list[str]:
        return [s.session_id for s in self._sessions.values() if s.state not in FINAL]

    def replay_messages(self) -> list[dict[str, Any]]:
        """Everything the web may not have seen: the current state of each session, then unacked events."""
        out: list[dict[str, Any]] = [self._state_msg(s) for s in self._sessions.values()]
        out.extend({"type": "event", "event": ev} for ev in self._pending.values())
        return out

    def ack(self, session_id: str, seq: int) -> None:
        self._pending.pop((session_id, seq), None)

    def stop_all_unknown(self, stop_sessions: list[str]) -> None:
        for sid in stop_sessions:
            self.stop(sid)

    # ── commands from the web ─────────────────────────────────────────────────

    async def handle_command(self, cmd: dict[str, Any]) -> None:
        op = cmd.get("op")
        sid = str(cmd.get("session_id") or "")
        if op == "start":
            await self._start(sid, cmd)
        elif op == "stop":
            await asyncio.to_thread(self.stop, sid)  # never block the loop that answers websocket pings
        elif op == "pause":
            self._set_paused(sid, True)
        elif op == "resume":
            self._set_paused(sid, False)
        elif op == "reattach":
            await self._reattach(sid)
        elif op == "reload_probes":
            await self._reload_probes(sid, cmd)
        elif op == "ui_rpc":
            req_id = str(cmd.get("request_id") or "")
            try:
                data = await asyncio.to_thread(
                    self._run_ui_rpc, sid, str(cmd.get("method") or ""),
                    dict(cmd.get("params") or {}), cmd.get("package"))
                self._outbox({"type": "rpc_result", "request_id": req_id, "ok": True, "data": data})
            except Exception as exc:
                self._outbox({"type": "rpc_result", "request_id": req_id, "ok": False, "error": str(exc)})
        else:
            log.warning("unknown command %r", op)

    def _run_ui_rpc(self, sid: str, method: str, params: dict[str, Any],
                    expected_package: str | None = None) -> dict[str, Any]:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in FINAL:
            raise RuntimeError(f"session {sid!r} is not active on this runner")
        pkg = sess.package or expected_package
        if method == "ui_dump":
            return self._backend.ui_dump(sess.serial, pkg)
        if method == "ui_act":
            return self._backend.ui_act(sess.serial, str(params.get("action") or ""), params, pkg)
        raise ValueError(f"unknown ui_rpc method {method!r}")

    @staticmethod
    def _parse_probes(cmd: dict[str, Any]) -> list[ProbeSpec]:
        probes = [ProbeSpec(id=p["id"], version=p["version"], sha256=p["sha256"], lib=p["lib"], body=p["body"],
                            params=dict(p.get("params") or {}),
                            intrusiveness=str(p.get("intrusiveness") or "passive"))
                  for p in cmd.get("probes") or []]
        if not probes:
            raise RuntimeError("the command carried no probes")
        bypass_confirmed = bool(cmd.get("bypass_confirmed"))
        for spec in probes:
            if not spec.verified():
                raise RuntimeError(f"probe {spec.pinned_id} does not match its pinned hash; refusing to load it")
            if spec.intrusiveness == "bypass" and not bypass_confirmed:
                raise RuntimeError(f"probe {spec.pinned_id} is a bypass probe; refusing to load it without "
                                   "the human confirmation (bypass_confirmed)")
        return probes

    async def _start(self, sid: str, cmd: dict[str, Any]) -> None:
        if sid in self._sessions and self._sessions[sid].state not in FINAL:
            return  # a duplicate start for a live session is ignored
        sess = _Session(session_id=sid, starting=True)
        self._sessions[sid] = sess
        self._state(sess, "preparing")
        handle = None
        try:
            probes = self._parse_probes(cmd)
            apk = await asyncio.to_thread(self._fetch_apk, sess, cmd)
            serial, package = str(cmd["serial"]), str(cmd["package"])
            sess.serial, sess.package, sess.probes = serial, package, probes
            await self._step(sess, self._backend.prepare, serial, str(apk), package, start=cmd, cancel=sess.cancel)
            traffic = cmd.get("traffic") or {}
            if traffic.get("enabled"):
                # Not abandoned on stop like the other steps: it is bounded by its device timeouts, and a setup
                # finishing after the teardown would leave the redirect and the CA behind.
                await asyncio.to_thread(self._start_traffic, sess, serial, package,
                                       bool(traffic.get("system_ca")), traffic.get("mode"),
                                       bool(traffic.get("raw_secrets")))
                if sess.stopping:
                    raise _Stopped()
            if (cmd.get("fsdiff") or {}).get("enabled"):
                sess.fsdiff_enabled = True
                sess.fs_before = await asyncio.to_thread(self._backend.fs_snapshot, serial, package)
            sess.screenshots_enabled = bool((cmd.get("screenshots") or {}).get("enabled"))
            if (cmd.get("logcat") or {}).get("enabled"):
                lc = await asyncio.to_thread(
                    self._backend.open_logcat, serial, package,
                    lambda raw: self._loop.call_soon_threadsafe(self._on_raw_event, sid, raw))
                sess.logcat = lc
                sess.logcat_via_frida = lc is None and bool(getattr(self._backend, "supports_frida_logcat", False))
                self._loop.call_soon_threadsafe(self._emit_raw, sess, {
                    "kind": "runner.progress", "source": "runner", "probe_id": None, "stack": [], "thread": None,
                    "data": {"step": "logcat",
                             "state": "recording" if (lc is not None or sess.logcat_via_frida) else "unavailable",
                             **({"via": "frida"} if sess.logcat_via_frida else {})}})
                if sess.stopping:
                    raise _Stopped()
            handle = await self._step(
                sess, self._backend.open_run, serial, package, probes,
                lambda raw: self._loop.call_soon_threadsafe(self._on_raw_event, sid, raw),
                lambda reason: self._loop.call_soon_threadsafe(self._on_run_end, sid, reason),
                cancel=sess.cancel, **self._open_run_kwargs(sess))
        except Exception as exc:  # any failure, including a refused probe, ends the session as error
            if not sess.stopping:
                log.warning("session %s failed to start: %s", sid, exc)
                with self._lock:
                    sess.starting = False
                self._end(sess, "error", str(exc) or exc.__class__.__name__)
                return
        with self._lock:
            sess.starting = False
            if not sess.stopping:
                sess.handle = handle
                # The run can finish before this coroutine resumes; never overwrite that state.
                if sess.state == "preparing":
                    self._state(sess, "running")
                self._start_screenshots(sess)
                return
        # Stopped while preparing: stop() left the end to this coroutine.
        log.info("session %s was stopped while preparing", sid)
        await asyncio.to_thread(self._finish_stop, sess, handle, *(
            ("done", None) if handle is not None else ("aborted", STOPPED_WHILE_PREPARING)))

    async def _step(self, sess: _Session, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run a blocking backend step in a thread, but stop waiting for it when the session is stopped: the
        consent prompt, an install, or the wait for the app to be opened can take minutes. The backend also gets
        sess.cancel and returns early where it can; a run that an abandoned step starts anyway is stopped."""
        work = asyncio.ensure_future(asyncio.to_thread(fn, *args, **kwargs))
        stop = asyncio.ensure_future(sess.stopped.wait())
        try:
            await asyncio.wait({work, stop}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stop.cancel()
        if work.done():
            return work.result()
        work.add_done_callback(lambda f: self._abandoned(f, sess.session_id))
        raise _Stopped()

    @classmethod
    def _abandoned(cls, fut: "asyncio.Future[Any]", sid: str) -> None:
        if fut.cancelled() or fut.exception() is not None:
            return  # the expected end: the backend saw sess.cancel and raised
        if isinstance(fut.result(), RunHandle):
            threading.Thread(target=cls._stop_handle, args=(fut.result(), sid), daemon=True).start()

    def _start_traffic(self, sess: _Session, serial: str, package: str, system_ca: bool,
                       mode: str | None = None, raw_secrets: bool = False) -> None:
        """Start the proxy first, then point the device at it, so the app's first request is captured.
        Anything that fails here leaves cleanup to _end (it also runs for sessions that never got further)."""
        sid = sess.session_id
        confdir = (sess.workdir or self._cfg.workdir / sid) / "mitm"
        # The session's choice wins; without one (an older web service), MALIMITE_TRAFFIC_MODE decides.
        if self._backend.traffic_needs_socks:
            proxy = self._proxy_factory(confdir, socks=True)
        elif mode in ("proxy", "tunnel"):
            proxy = self._proxy_factory(confdir, socks=mode == "tunnel")
        else:
            proxy = self._proxy_factory(confdir)
        if raw_secrets and hasattr(proxy, "_raw_secrets"):
            proxy._raw_secrets = True
        sess.proxy = proxy
        sess.traffic_serial = serial  # set before setup, so a half-done setup is still torn down
        proxy.start(lambda raw: self._loop.call_soon_threadsafe(self._on_raw_event, sid, raw))
        notes = self._backend.setup_traffic(serial, proxy.port, proxy.ca_pem, system_ca, package,
                                            socks_port=proxy.socks_port)
        try:
            app_uid = self._backend.app_uid(serial, package)
        except Exception:
            app_uid = None
        if app_uid is not None:  # without the uid nothing can be attributed, so flows stay "unknown"
            sess.tracker = traffic.OwnerTracker(app_uid)
            sess.sampler = traffic.OwnerSampler(
                sess.tracker, lambda: self._backend.proxy_connections(serial, proxy.port))
            sess.sampler.start()
        self._loop.call_soon_threadsafe(self._emit_raw, sess, {
            "kind": "runner.traffic", "source": "runner", "probe_id": None, "stack": [], "thread": None,
            "data": {"state": "capturing", "system_ca": system_ca, "notes": notes}})

    def _stop_logcat(self, sess: _Session) -> None:
        lc, sess.logcat = sess.logcat, None
        if lc is not None:
            try:
                lc.stop()
            except Exception as exc:
                log.warning("stopping logcat for %s raised: %s", sess.session_id, exc)

    def _start_screenshots(self, sess: _Session) -> None:
        if not sess.screenshots_enabled or sess.screenshot_thread is not None:
            return
        sess.screenshot_stop.clear()
        t = threading.Thread(target=self._screenshot_loop, args=(sess,), daemon=True)
        sess.screenshot_thread = t
        t.start()

    def _screenshot_loop(self, sess: _Session) -> None:
        # Take an initial screenshot shortly after attach, then every 5s while running.
        delay = 1.0
        while not sess.screenshot_stop.wait(delay):
            delay = 5.0
            if sess.state != "running" or sess.paused or sess.stopping or sess.ended:
                continue
            try:
                png = self._backend.capture_screenshot(sess.serial, sess.package)
            except Exception:
                png = None
            if not png:
                continue
            aid = uuid.uuid4().hex[:16]
            ts_ms = int(time.time() * 1000)
            self._outbox({
                "type": "artifact", "session_id": sess.session_id, "artifact_id": aid,
                "kind": "screenshot", "ts_ms": ts_ms, "data_b64": base64.b64encode(png).decode(),
            })
            self._emit_raw(sess, {
                "kind": "runtime.screenshot", "source": "ui", "probe_id": None, "stack": [], "thread": None,
                "data": {"artifact_id": aid, "size": len(png)},
            })

    def _stop_screenshots(self, sess: _Session) -> None:
        sess.screenshot_stop.set()
        t, sess.screenshot_thread = sess.screenshot_thread, None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)

    def _finish_fsdiff(self, sess: _Session) -> None:
        if not sess.fsdiff_enabled or not sess.serial or not sess.package:
            return
        sess.fsdiff_enabled = False
        try:
            after = self._backend.fs_snapshot(sess.serial, sess.package)
            diff = diff_fs_snapshots(sess.fs_before, after)
            aid = uuid.uuid4().hex[:16]
            blob = json.dumps(diff, ensure_ascii=False).encode("utf-8")
            self._outbox({
                "type": "artifact", "session_id": sess.session_id, "artifact_id": aid,
                "kind": "fsdiff", "ts_ms": int(time.time() * 1000),
                "data_b64": base64.b64encode(blob).decode(),
            })
            self._emit_raw(sess, {
                "kind": "storage.fsdiff.summary", "source": "fsdiff", "probe_id": None, "stack": [], "thread": None,
                "data": {"artifact_id": aid, "created_count": len(diff["created"]),
                         "modified_count": len(diff["modified"]), "deleted_count": len(diff["deleted"]),
                         "created": [c["path"] for c in diff["created"][:20]]},
            })
        except Exception as exc:
            log.warning("fsdiff for %s failed: %s", sess.session_id, exc)

    def _teardown_traffic(self, sess: _Session) -> None:
        """Always runs when a session ends, whatever the reason."""
        proxy, serial = sess.proxy, sess.traffic_serial
        if sess.sampler is not None:
            sess.sampler.stop()
            sess.sampler = None
        sess.proxy = None
        sess.traffic_serial = None
        if proxy is not None:
            try:
                proxy.stop()
            except Exception as exc:
                log.warning("stopping the proxy of %s raised: %s", sess.session_id, exc)
        if serial is None:
            return
        try:
            failed = self._backend.teardown_traffic(serial)
        except Exception as exc:
            failed = [str(exc) or exc.__class__.__name__]
        if failed:
            log.warning("traffic cleanup for %s left problems: %s", sess.session_id, failed)
        self._emit_raw(sess, {"kind": "runner.cleanup", "source": "runner", "probe_id": None, "stack": [],
                              "thread": None, "data": {"clean": not failed, "failed": failed},
                              "severity_hint": "HIGH" if failed else None})

    def reconcile(self) -> list[str]:
        """On connect: remove a proxy or CA left behind by an earlier runner process. Devices with a live
        session of ours are skipped."""
        busy = {s.traffic_serial for s in self._sessions.values() if s.traffic_serial}
        cleaned = []
        for dev in self._backend.list_devices():
            serial = dev["serial"]
            if serial in busy:
                continue
            try:
                if self._backend.reconcile_traffic(serial):
                    cleaned.append(serial)
            except Exception as exc:
                log.warning("reconcile of %s failed: %s", serial, exc)
        return cleaned

    def _fetch_apk(self, sess: _Session, cmd: dict[str, Any]) -> Path:
        url = self._cfg.web_url.rstrip("/") + str(cmd["apk_path"])
        root = self._cfg.workdir / sess.session_id
        root.mkdir(parents=True, exist_ok=True)
        sess.workdir = root
        dest = root / "app.apk"
        req = urllib.request.Request(url)
        if self._cfg.api_key:
            req.add_header("X-Api-Key", self._cfg.api_key)
        h = hashlib.sha256()
        with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as fh:
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                h.update(chunk)
                fh.write(chunk)
        if h.hexdigest() != cmd.get("apk_sha256"):
            dest.unlink(missing_ok=True)
            raise RuntimeError("the downloaded APK does not match the scan's hash")
        return dest

    def stop(self, sid: str) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in FINAL:
            return  # idempotent
        with self._lock:
            if sess.stopping:
                return  # a second stop while the first one runs
            sess.stopping = True
            starting, handle = sess.starting, sess.handle
        sess.cancel.set()
        self._loop.call_soon_threadsafe(sess.stopped.set)
        self._state(sess, "stopping")
        if starting:
            return  # _start ends the session as soon as its current step returns, or stops waiting for it
        self._finish_stop(sess, handle)

    def _finish_stop(self, sess: _Session, handle: RunHandle | None, state: str = "done",
                     error: str | None = None) -> None:
        """Stop the run and undo the traffic capture at the same time: they touch different things, and both wait
        on the device. A hung Frida call (unload/detach on a wedged app) must not keep the proxy and the device CA
        alive, so the run gets STOP_TIMEOUT_S, then the session ends anyway."""
        sid = sess.session_id
        t = None
        if handle is not None:
            t = threading.Thread(target=self._stop_handle, args=(handle, sid), daemon=True)
            t.start()
        deadline = time.monotonic() + STOP_TIMEOUT_S
        self._stop_logcat(sess)
        self._teardown_traffic(sess)
        if t is not None:
            t.join(max(0.0, deadline - time.monotonic()))
            if t.is_alive():
                log.warning("stopping the run of %s took longer than %ss; continuing with cleanup", sid, STOP_TIMEOUT_S)
        self._end(sess, state, error)

    @staticmethod
    def _stop_handle(handle, sid: str) -> None:
        try:
            handle.stop()
        except Exception as exc:
            log.warning("stop of %s raised: %s", sid, exc)

    def _set_paused(self, sid: str, paused: bool) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state not in ("running", "paused"):
            return
        sess.paused = paused
        if not paused and sess.paused_dropped:
            self._emit_raw(sess, {"kind": "runner.dropped", "source": "runner", "probe_id": None,
                                  "data": {"count": sess.paused_dropped, "reason": "paused"},
                                  "stack": [], "thread": None})
            sess.paused_dropped = 0
        self._state(sess, "paused" if paused else "running")

    # ── events ────────────────────────────────────────────────────────────────

    def _on_raw_event(self, sid: str, raw: dict[str, Any]) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in (*FINAL, "stopping"):
            return
        if sess.paused:
            sess.paused_dropped += 1
            return
        if sess.tracker is not None and raw.get("source") == "mitm" and raw.get("kind") in ("net.http", "net.tls.pin"):
            owner = sess.tracker.owner()
            # A flow from the tunnel already says it is the app's (only the app is on the agent's VPN).
            if owner is not None and "app_owned" not in raw.get("data", {}):
                raw.setdefault("data", {})["app_owned"] = owner
        if raw.get("source") == "logcat" and isinstance(raw.get("data"), dict):
            raw["data"]["message"] = logcat.redact_log_message(str(raw["data"].get("message") or ""))
        dropped = int(raw.pop("dropped_before", 0) or 0)
        if dropped:
            self._emit_raw(sess, {"kind": "runner.dropped", "source": "runner", "probe_id": None,
                                  "data": {"count": dropped, "reason": "rate_limit"},
                                  "stack": [], "thread": None})
        self._emit_raw(sess, raw)

    def _emit_raw(self, sess: _Session, raw: dict[str, Any]) -> None:
        sess.seq += 1
        env = {
            "schema_version": 1, "session_id": sess.session_id, "seq": sess.seq,
            "ts_ms": int(time.time() * 1000), "source": raw.get("source", "frida"),
            "kind": raw.get("kind"), "probe_id": raw.get("probe_id"), "thread": raw.get("thread"),
            "stack": raw.get("stack") or [], "data": raw.get("data") or {},
            "severity_hint": raw.get("severity_hint"), "redacted": True,
        }
        try:
            validate_event(env)
        except InvalidEvent as exc:
            log.warning("dropping an invalid event from session %s: %s", sess.session_id, exc)
            return
        if len(self._pending) >= MAX_PENDING:
            self._pending.popitem(last=False)
            self._dropped_overflow += 1
        self._pending[(sess.session_id, env["seq"])] = env
        self._outbox({"type": "event", "event": env})

    # ── run end and state ─────────────────────────────────────────────────────

    def _finish_attach_handle(self, sess: _Session, handle: RunHandle | None, is_reattach: bool = False) -> None:
        with self._lock:
            if is_reattach:
                sess.reattaching = False
            else:
                sess.starting = False
            if not sess.stopping:
                sess.handle = handle
                sess.paused = False
                if sess.state in ("preparing", "paused"):
                    self._state(sess, "running")
                return

    def _open_run_kwargs(self, sess: _Session) -> dict[str, Any]:
        if not sess.logcat_via_frida:
            return {}
        try:
            if "capture_logcat" in inspect.signature(self._backend.open_run).parameters:
                return {"capture_logcat": True}
        except (TypeError, ValueError):
            pass
        return {}

    async def _swap_run_handle(self, sess: _Session, probes: list[ProbeSpec], attach_note: str) -> None:
        sid = sess.session_id
        with self._lock:
            sess.reattaching = True
            old_handle, sess.handle = sess.handle, None
            sess.paused = False
            sess.probes = probes
        if old_handle is not None:
            def _close_old() -> None:
                if hasattr(old_handle, "send"):
                    try:
                        old_handle.send({"op": "stop"})
                    except Exception:
                        pass
                if hasattr(old_handle, "kill"):
                    old_handle.kill()
            try:
                await asyncio.to_thread(_close_old)
            except Exception as exc:
                log.warning("closing prior run of %s raised: %s", sid, exc)
        self._emit_raw(sess, {
            "kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
            "data": {"state": "attaching", "package": sess.package, "notes": [attach_note]}})
        handle = None
        try:
            handle = await self._step(
                sess, self._backend.open_run, sess.serial, sess.package, probes,
                lambda raw: self._loop.call_soon_threadsafe(self._on_raw_event, sid, raw),
                lambda reason: self._loop.call_soon_threadsafe(self._on_run_end, sid, reason),
                cancel=sess.cancel, **self._open_run_kwargs(sess))
        except Exception as exc:
            with self._lock:
                sess.reattaching = False
            if not sess.stopping:
                err = str(exc) or exc.__class__.__name__
                log.warning("probe attach/reload of %s failed: %s", sid, err)
                self._state(sess, "paused")
                self._emit_raw(sess, {
                    "kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
                    "data": {"state": "detached", "package": sess.package, "reason": err,
                             "notes": [f"Could not attach to {sess.package}: {err}. Open the app and click Reattach again, or Stop & detach."]}})
                return
        if not sess.stopping:
            self._finish_attach_handle(sess, handle, is_reattach=True)
            return
        await asyncio.to_thread(self._finish_stop, sess, handle, *(
            ("done", None) if handle is not None else ("aborted", STOPPED_WHILE_PREPARING)))

    async def _reattach(self, sid: str) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in FINAL or sess.stopping or sess.reattaching or not sess.probes:
            return
        await self._swap_run_handle(
            sess, sess.probes,
            f"Reattaching probes to {sess.package}. Open or restart the app on the phone now.")

    async def _reload_probes(self, sid: str, cmd: dict[str, Any]) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in FINAL or sess.stopping or sess.reattaching:
            return
        try:
            new_probes = self._parse_probes(cmd)
        except Exception as exc:
            err = str(exc) or exc.__class__.__name__
            log.warning("refusing reload_probes for %s: %s", sid, err)
            self._emit_raw(sess, {
                "kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
                "data": {"state": "reload_refused", "package": sess.package, "reason": err, "notes": [err]}})
            return
        await self._swap_run_handle(
            sess, new_probes,
            f"Reloading {len(new_probes)} Frida probe(s) on {sess.package}.")

    def _on_run_end(self, sid: str, reason: str | None) -> None:
        sess = self._sessions.get(sid)
        if sess is None or sess.state in FINAL or sess.stopping or sess.reattaching:
            return  # a stop or deliberate reattach handles the transition itself
        if reason is None:
            self._end(sess, "done")
        elif sess.probes and sess.state in ("running", "paused"):
            sess.handle = None
            sess.paused = False  # keep traffic proxy and logcat recording while waiting for reattach
            self._state(sess, "paused")
            self._emit_raw(sess, {
                "kind": "runner.launch", "source": "runner", "probe_id": None, "stack": [], "thread": None,
                "data": {"state": "detached", "package": sess.package, "reason": reason,
                         "notes": [f"{sess.package or 'Target app'} closed or detached ({reason}). Open the app again on the device and click Reattach probes, or Stop & detach to end the session."]}})
        else:
            self._end(sess, "error", reason)

    def _end(self, sess: _Session, state: str, error: str | None = None) -> None:
        with self._lock:
            if sess.ended:
                return
            sess.ended = True
        sess.handle = None
        self._stop_screenshots(sess)
        self._stop_logcat(sess)
        self._finish_fsdiff(sess)
        self._teardown_traffic(sess)
        sess.error = error
        if sess.workdir is not None:
            (sess.workdir / "app.apk").unlink(missing_ok=True)
        self._state(sess, state)

    def _state(self, sess: _Session, state: str) -> None:
        sess.state = state
        self._outbox(self._state_msg(sess))

    @staticmethod
    def _state_msg(sess: _Session) -> dict[str, Any]:
        return {"type": "session_state", "session_id": sess.session_id, "state": sess.state,
                "error": sess.error}
