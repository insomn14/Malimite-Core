"""Turn a captured HTTP flow into an event envelope body (stdlib only).

Redaction happens here, in the runner, before anything leaves the machine (PLAN.md 9). Sensitive
header values and sensitive query values become {len, sha256_8, preview_masked}; bodies are never
sent, only their size and a digest summary. The same function is used by the mitmproxy addon and by
the tests, so what the tests check is what the addon sends.
"""
import hashlib
import ipaddress
import json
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
MAX_HEADERS = 64


def redact_value(value: Any) -> dict[str, Any]:
    s = "" if value is None else str(value)
    return {"len": len(s), "sha256_8": hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:8],
            "preview_masked": "*" * min(len(s), 8)}


def _headers(raw: Any) -> tuple[dict[str, Any], list[str]]:
    """Return (headers with sensitive values redacted, names of the sensitive headers that were present)."""
    out: dict[str, Any] = {}
    sensitive: list[str] = []
    items = raw.items() if isinstance(raw, dict) else (raw or [])
    for name, value in list(items)[:MAX_HEADERS]:
        lname = str(name).lower()
        if lname in SENSITIVE_HEADERS:
            out[lname] = redact_value(value)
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


def _body(size: int | None, content: bytes | None) -> dict[str, Any] | None:
    if content is None and not size:
        return None
    info: dict[str, Any] = {"size": int(size if size is not None else len(content or b""))}
    if content:
        info["sha256_8"] = hashlib.sha256(content).hexdigest()[:8]
    return info


def flow_to_data(flow: dict[str, Any]) -> dict[str, Any]:
    """`flow` is the addon's neutral view of a finished flow:
    {flow_id?, method, scheme, host, port, path, query, status, req_headers, resp_headers,
     req_content?, resp_content?, size_req?, size_resp?}. Returns the `data` of a net.http event."""
    scheme = str(flow.get("scheme") or "").lower()
    host = str(flow.get("host") or "")
    req_headers, req_sensitive = _headers(flow.get("req_headers"))
    resp_headers, _ = _headers(flow.get("resp_headers"))
    query_shown, query_hits = _query(str(flow.get("query") or ""))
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
        "req_body": _body(flow.get("size_req"), flow.get("req_content")),
        "resp_body": _body(flow.get("size_resp"), flow.get("resp_content")),
    }


def flow_to_event(flow: dict[str, Any]) -> dict[str, Any]:
    """A raw runner event (no session_id, seq or ts: the session manager adds them)."""
    data = flow_to_data(flow)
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
