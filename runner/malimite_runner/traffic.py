"""Turn a captured HTTP flow into an event envelope body (stdlib only).

Redaction happens here, in the runner, before anything leaves the machine (PLAN.md 9). Sensitive
header values and sensitive query values become {len, sha256_8, preview_masked}; bodies are never
sent, only their size and a digest summary. The same function is used by the mitmproxy addon and by
the tests, so what the tests check is what the addon sends.
"""
import hashlib
import ipaddress
import json
import re
import threading
import time
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlsplit

SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "x-access-token", "x-csrf-token", "x-xsrf-token", "x-session-id", "x-amz-security-token",
})
SENSITIVE_QUERY = frozenset({
    "token", "access_token", "refresh_token", "id_token", "auth", "authorization", "api_key", "apikey",
    "key", "secret", "client_secret", "password", "passwd", "pwd", "sid", "session", "sessionid",
    "session_id", "jwt", "code", "otp", "pin",
})
MAX_HEADER_VALUE = 512
MAX_RAW_HEADER_VALUE = 4096
MAX_RAW_QUERY = 2048
MAX_HEADERS = 64
MAX_BODY_PREVIEW = 8192
SENSITIVE_BODY_KEYS = SENSITIVE_QUERY | frozenset({
    "pass", "secret_key", "private_key", "refresh", "access", "bearer", "credential", "credentials",
    "ssn", "cvv", "card_number", "pin_code",
})
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_KV_SECRET_RE = re.compile(
    r"""(["']?(?:password|passwd|pwd|pass|secret|secret_key|private_key|token|access_token|refresh_token|id_token|api_key|apikey|authorization|jwt|otp|pin|pin_code|cvv)["']?\s*[:=]\s*["']?)([^"'\s,&}\]]+)""",
    re.IGNORECASE,
)
_BINARY_PREFIXES = ("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf", "application/zip")


def redact_value(value: Any, raw_secrets: bool = False) -> dict[str, Any]:
    s = "" if value is None else str(value)
    out: dict[str, Any] = {
        "len": len(s),
        "sha256_8": hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:8],
        "preview_masked": "*" * min(len(s), 8),
    }
    if raw_secrets:
        out["raw"] = s[:MAX_RAW_HEADER_VALUE]
    return out


def _headers(raw: Any, raw_secrets: bool = False) -> tuple[dict[str, Any], list[str]]:
    """Return (headers with sensitive values redacted, names of the sensitive headers that were present)."""
    out: dict[str, Any] = {}
    sensitive: list[str] = []
    items = raw.items() if isinstance(raw, dict) else (raw or [])
    for name, value in list(items)[:MAX_HEADERS]:
        lname = str(name).lower()
        if lname in SENSITIVE_HEADERS:
            out[lname] = redact_value(value, raw_secrets=raw_secrets)
            sensitive.append(lname)
        else:
            out[lname] = str(value)[:MAX_HEADER_VALUE]
    return out, sensitive


def is_loopback_or_private(host: str) -> bool:
    if host in ("localhost", "") or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_link_local


def _query(query: str) -> tuple[str, list[str]]:
    """Return (query with sensitive values replaced by '<redacted>', sensitive parameter names)."""
    pairs = parse_qsl(query, keep_blank_values=True)
    shown, hits = [], []
    for name, value in pairs[:64]:
        if name.lower() in SENSITIVE_QUERY and value:
            hits.append(name.lower())
            shown.append(f"{name}=<redacted>")
        else:
            shown.append(f"{name}={value[:128]}")
    return "&".join(shown), hits


def _redact_json_value(obj: Any) -> tuple[Any, bool]:
    changed = False
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            norm = str(k).lower().replace("-", "_")
            if norm in SENSITIVE_BODY_KEYS and v not in (None, "", []):
                out[k] = "<redacted>"
                changed = True
            else:
                rv, c = _redact_json_value(v)
                out[k] = rv
                changed = changed or c
        return out, changed
    if isinstance(obj, list):
        out_list = []
        for item in obj:
            rv, c = _redact_json_value(item)
            out_list.append(rv)
            changed = changed or c
        return out_list, changed
    if isinstance(obj, str):
        red, c = _redact_free_text(obj)
        return red, c
    return obj, False


def _redact_free_text(text: str) -> tuple[str, bool]:
    changed = False

    def _sub(pat, repl, s):
        nonlocal changed
        out, n = pat.subn(repl, s)
        if n:
            changed = True
        return out

    s = _sub(_BEARER_RE, r"\1<redacted>", text)
    s = _sub(_JWT_RE, "<jwt:redacted>", s)
    s = _sub(_KV_SECRET_RE, r"\1<redacted>", s)
    return s, changed


def _redact_body_text(text: str, ctype: str) -> tuple[str, bool]:
    ct = (ctype or "").lower()
    stripped = text.lstrip()
    if "json" in ct or stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            red_obj, changed = _redact_json_value(parsed)
            return json.dumps(red_obj, ensure_ascii=False), changed
        except ValueError:
            pass
    if "x-www-form-urlencoded" in ct or ("=" in text and "\n" not in text and "<" not in text and " " not in stripped):
        pairs = parse_qsl(text, keep_blank_values=True)
        if pairs:
            changed = False
            out = []
            for name, value in pairs[:128]:
                if name.lower().replace("-", "_") in SENSITIVE_BODY_KEYS and value:
                    out.append(f"{name}=<redacted>")
                    changed = True
                else:
                    rv, c = _redact_free_text(value)
                    out.append(f"{name}={rv}")
                    changed = changed or c
            return "&".join(out), changed
    return _redact_free_text(text)


def _decode_text_body(content: bytes, content_type: str) -> str | None:
    ct = (content_type or "").lower()
    if any(ct.startswith(p) for p in _BINARY_PREFIXES) or b"\x00" in content[:4096]:
        return None
    try:
        text = content[:MAX_BODY_PREVIEW * 2].decode("utf-8")
    except UnicodeDecodeError:
        return None
    ctrl = sum(1 for ch in text[:1024] if ord(ch) < 32 and ch not in "\t\r\n")
    if text and ctrl / min(len(text), 1024) > 0.05:
        return None
    return text


def _body(size: int | None, content: bytes | None, content_type: str = "",
          raw_secrets: bool = False) -> dict[str, Any] | None:
    if content is None and not size:
        return None
    info: dict[str, Any] = {"size": int(size if size is not None else len(content or b""))}
    if content_type:
        info["content_type"] = content_type.split(";", 1)[0].strip()[:128]
    if content:
        info["sha256_8"] = hashlib.sha256(content).hexdigest()[:8]
        text = _decode_text_body(content, content_type)
        if text is None:
            info["binary"] = True
        else:
            red, redacted = _redact_body_text(text, content_type)
            info["preview"] = red[:MAX_BODY_PREVIEW]
            info["redacted"] = redacted
            if raw_secrets and redacted:
                info["raw_preview"] = text[:MAX_BODY_PREVIEW]
            if len(content) > MAX_BODY_PREVIEW * 2 or len(red) > MAX_BODY_PREVIEW:
                info["truncated"] = True
    return info


def flow_to_data(flow: dict[str, Any], raw_secrets: bool = False) -> dict[str, Any]:
    """`flow` is the addon's neutral view of a finished flow:
    {flow_id?, method, scheme, host, port, path, query, status, req_headers, resp_headers,
     req_content?, resp_content?, size_req?, size_resp?}. Returns the `data` of a net.http event."""
    scheme = str(flow.get("scheme") or "").lower()
    host = str(flow.get("host") or "")
    req_headers, req_sensitive = _headers(flow.get("req_headers"), raw_secrets=raw_secrets)
    resp_headers, _ = _headers(flow.get("resp_headers"), raw_secrets=raw_secrets)
    query_raw = str(flow.get("query") or "")
    query_shown, query_hits = _query(query_raw)
    cleartext = scheme == "http" and not is_loopback_or_private(host)
    return {
        "flow_id": flow.get("flow_id") or uuid.uuid4().hex[:16],
        "method": str(flow.get("method") or "GET").upper(),
        "scheme": scheme,
        "host": host,
        "port": int(flow["port"]) if flow.get("port") is not None else (443 if scheme == "https" else 80),
        "path": str(flow.get("path") or "/")[:512],
        "query": query_shown,
        "status": flow.get("status"),
        "req_headers": req_headers,
        "resp_headers": resp_headers,
        "cleartext": cleartext,
        "token_in_url": query_hits,
        "sensitive_req_headers": req_sensitive,
        "req_body": _body(flow.get("size_req"), flow.get("req_content"), str(req_headers.get("content-type") or ""), raw_secrets=raw_secrets),
        "resp_body": _body(flow.get("size_resp"), flow.get("resp_content"), str(resp_headers.get("content-type") or ""), raw_secrets=raw_secrets),
        **({"query_raw": query_raw[:MAX_RAW_QUERY]} if raw_secrets and query_hits else {}),
    }


def flow_to_event(flow: dict[str, Any], raw_secrets: bool = False) -> dict[str, Any]:
    """A raw runner event (no session_id, seq or ts: the session manager adds them)."""
    data = flow_to_data(flow, raw_secrets=raw_secrets)
    severity = "MEDIUM" if data["cleartext"] or data["token_in_url"] else "INFO"
    return {"kind": "net.http", "source": "mitm", "probe_id": None, "thread": None, "stack": [],
            "data": data, "severity_hint": severity}


def tls_failure_event(host: str, port: int, error: str, side: str) -> dict[str, Any]:
    """The client (or upstream server) refused the proxy's certificate: a sign of pinning when it
    is the client side. Observe-only; nothing is bypassed here."""
    return {"kind": "net.tls.pin", "source": "mitm", "probe_id": None, "thread": None, "stack": [],
            "data": {"host": host, "port": port, "side": side, "error": str(error)[:200],
                     "likely_pinning": side == "client"},
            "severity_hint": "INFO"}


def encode_line(event: dict[str, Any]) -> str:
    """The addon writes one of these per event to its stdout; the runner reads them."""
    return "MALIMITE_EVENT " + json.dumps(event, ensure_ascii=False, separators=(",", ":"))


def decode_line(line: str) -> dict[str, Any] | None:
    if not line.startswith("MALIMITE_EVENT "):
        return None
    try:
        obj = json.loads(line[len("MALIMITE_EVENT "):])
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


# ── who sent it: attribute traffic to the app under test (heuristic) ─────────────

def classify_owner(uids: set[int], app_uid: int | None) -> bool | None:
    """True: only the app's uid. False: the app's uid is not among them (system service, browser, another
    app). None: unknown, because the app is unidentified, nothing was seen, or app and others overlap."""
    if app_uid is None or not uids:
        return None
    if uids == {app_uid}:
        return True
    return None if app_uid in uids else False


class OwnerTracker:
    """The proxy only sees adb's side of each connection, so the uid is read on the device instead: the
    connections to the proxy port, with the uid that owns each, are sampled about four times a second.
    A flow is attributed to the uid of the connection(s) that just opened; failing that, to the uid of the
    live connections. When several uids overlap the answer is unknown, never a guess."""

    def __init__(self, app_uid: int | None, clock=time.monotonic, window_s: float = 3.0):
        self.app_uid, self._clock, self._window = app_uid, clock, window_s
        self._first: dict[int, tuple[float, int]] = {}
        self._last: dict[int, float] = {}
        self._lock = threading.Lock()

    def observe(self, conns: dict[int, int]) -> None:
        """conns: client port on the device -> owning uid, for connections to the proxy port."""
        now = self._clock()
        with self._lock:
            for port, uid in conns.items():
                if port not in self._first or self._first[port][1] != uid:
                    self._first[port] = (now, uid)
                self._last[port] = now
            for port in [p for p, t in self._last.items() if now - t > 30]:
                self._last.pop(port, None)
                self._first.pop(port, None)

    def owner(self) -> bool | None:
        now = self._clock()
        with self._lock:
            fresh = {u for p, (t, u) in self._first.items() if now - t <= self._window}
            live = {self._first[p][1] for p, t in self._last.items() if now - t <= self._window}
        return classify_owner(fresh, self.app_uid) if len(fresh) == 1 else classify_owner(live, self.app_uid)


def parse_proxy_connections(proc_net_tcp: str, proxy_port: int) -> dict[int, int]:
    """From the text of /proc/net/tcp and /proc/net/tcp6: {local port: uid} for connections whose remote end
    is 127.0.0.1:proxy_port. Server-side entries (local port == proxy_port) are skipped."""
    out: dict[int, int] = {}
    for line in proc_net_tcp.splitlines():
        f = line.split()
        if len(f) < 8 or ":" not in f[1] or ":" not in f[2] or not f[7].isdigit():
            continue
        rem_addr, _, rem_port = f[2].partition(":")
        loc_port = f[1].rpartition(":")[2]
        try:
            if int(rem_port, 16) != proxy_port or not rem_addr.endswith("0100007F"):
                continue
            out[int(loc_port, 16)] = int(f[7])
        except ValueError:
            continue
    return out


class OwnerSampler:
    """Calls `read()` (-> {client port: uid}) in a background thread and feeds the tracker."""

    def __init__(self, tracker: OwnerTracker, read, interval_s: float = 0.25):
        self.tracker, self._read, self._interval = tracker, read, interval_s
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tracker.observe(self._read())
            except Exception:  # a failed read leaves the owner unknown, nothing more
                pass
            self._stop.wait(self._interval)
