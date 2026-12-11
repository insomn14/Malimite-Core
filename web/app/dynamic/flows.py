"""HTTP flows captured by the runner's proxy (D2): storage, queries, and the network checks.

A flow arrives as a `net.http` event; ingest stores the event as usual and mirrors it into dyn_flows so
the Traffic inspector can page and filter without scanning event JSON. The runner already redacted
everything sensitive, so nothing here sees a raw secret.

analyze() turns flows into *candidate* findings (cleartext HTTP, credentials over cleartext, secrets in
URLs, pinning observed). Candidates are data only. D3 decides which of them become DYN- rows in the
scan's Vulnerabilities table.
"""
import ipaddress
import json
import socket
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

import aiosqlite
import httpx

MAX_PAGE = 500
MAX_REPEATER_BODY = 128_000
_HOP_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection",
    "keep-alive", "proxy-connection", "upgrade", "accept-encoding",
})
_BINARY_PREFIXES = (
    "image/", "audio/", "video/", "font/",
    "application/octet-stream", "application/pdf", "application/zip",
)


class RepeaterError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _strip_headers_raw(headers: dict[str, Any]) -> dict[str, Any]:
    return {
        k: ({hk: hv for hk, hv in v.items() if hk != "raw"} if isinstance(v, dict) else v)
        for k, v in (headers or {}).items()
    }


def _strip_body_raw(body: Any) -> Any:
    if not isinstance(body, dict) or "raw_preview" not in body:
        return body
    return {k: v for k, v in body.items() if k != "raw_preview"}


def strip_raw_secrets(d: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of net.http event data without opt-in unmasked secrets so dyn_events stays redacted_only."""
    out = {k: v for k, v in (d or {}).items() if k != "query_raw"}
    if isinstance(out.get("req_headers"), dict):
        out["req_headers"] = _strip_headers_raw(out["req_headers"])
    if isinstance(out.get("resp_headers"), dict):
        out["resp_headers"] = _strip_headers_raw(out["resp_headers"])
    if isinstance(out.get("req_body"), dict):
        out["req_body"] = _strip_body_raw(out["req_body"])
    if isinstance(out.get("resp_body"), dict):
        out["resp_body"] = _strip_body_raw(out["resp_body"])
    return out


def _has_raw_secrets(req_h: dict[str, Any], resp_h: dict[str, Any], flags: dict[str, Any]) -> bool:
    for h in (req_h or {}, resp_h or {}):
        if any(isinstance(v, dict) and "raw" in v for v in h.values()):
            return True
    for key in ("req_body", "resp_body"):
        b = flags.get(key)
        if isinstance(b, dict) and "raw_preview" in b:
            return True
    return bool(flags.get("query_raw"))


async def insert_flow(db: aiosqlite.Connection, session_id: str, seq: int, ts_ms: int, d: dict[str, Any]) -> None:
    flow_id = str(d.get("flow_id") or "")
    if not flow_id:
        return
    flags = {"token_in_url": d.get("token_in_url") or [], "sensitive_req_headers": d.get("sensitive_req_headers") or [],
             "app_owned": d.get("app_owned"), "req_body": d.get("req_body"), "resp_body": d.get("resp_body"),
             **({"query_raw": d["query_raw"]} if d.get("query_raw") else {})}
    await db.execute(
        """INSERT OR IGNORE INTO dyn_flows (flow_id, session_id, seq, ts_ms, method, scheme, host, port, path,
             status, req_headers_json, resp_headers_json, cleartext, query, flags_json, size_req, size_resp, redacted)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
        (flow_id, session_id, seq, ts_ms, d.get("method"), d.get("scheme"), d.get("host"), d.get("port"),
         d.get("path"), d.get("status"), json.dumps(d.get("req_headers") or {}), json.dumps(d.get("resp_headers") or {}),
         1 if d.get("cleartext") else 0, d.get("query") or "", json.dumps(flags),
         (d.get("req_body") or {}).get("size"), (d.get("resp_body") or {}).get("size")))


def _out(r: aiosqlite.Row, detail: bool, reveal: bool = False) -> dict[str, Any]:
    flags = json.loads(r["flags_json"] or "{}")
    out = {"flow_id": r["flow_id"], "seq": r["seq"], "ts_ms": r["ts_ms"], "method": r["method"],
           "scheme": r["scheme"], "host": r["host"], "port": r["port"], "path": r["path"], "query": r["query"] or "",
           "status": r["status"], "cleartext": bool(r["cleartext"]), "size_req": r["size_req"],
           "size_resp": r["size_resp"], "token_in_url": flags.get("token_in_url", []),
           "sensitive_req_headers": flags.get("sensitive_req_headers", []),
           "app_owned": flags.get("app_owned")}  # True / False (system or another app) / None (unknown)
    if detail:
        req_h = json.loads(r["req_headers_json"] or "{}")
        resp_h = json.loads(r["resp_headers_json"] or "{}")
        can_reveal = _has_raw_secrets(req_h, resp_h, flags)
        out["can_reveal"] = can_reveal
        if reveal:
            out["req_headers"] = req_h
            out["resp_headers"] = resp_h
            out["req_body"] = flags.get("req_body")
            out["resp_body"] = flags.get("resp_body")
            if flags.get("query_raw"):
                out["query_raw"] = flags["query_raw"]
        else:
            out["req_headers"] = _strip_headers_raw(req_h)
            out["resp_headers"] = _strip_headers_raw(resp_h)
            out["req_body"] = _strip_body_raw(flags.get("req_body"))
            out["resp_body"] = _strip_body_raw(flags.get("resp_body"))
    return out


async def list_flows(scan_dir, session_id: str, after_seq: int = -1, limit: int = 200, host: str | None = None,
                     q: str | None = None, cleartext: bool | None = None) -> list[dict[str, Any]]:
    from .sessions import _connect
    sql = "SELECT * FROM dyn_flows WHERE session_id = ? AND seq > ?"
    args: list[Any] = [session_id, after_seq]
    if host:
        sql += " AND host = ?"
        args.append(host)
    if q:
        sql += " AND (host LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR method = ?)"
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        args += [like, like, q.upper()]
    if cleartext is not None:
        sql += " AND cleartext = ?"
        args.append(1 if cleartext else 0)
    sql += " ORDER BY seq LIMIT ?"
    args.append(max(1, min(limit, MAX_PAGE)))
    async with _connect(scan_dir) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, args) as cur:
            return [_out(r, False) for r in await cur.fetchall()]


async def get_flow(scan_dir, session_id: str, flow_id: str, reveal: bool = False) -> dict[str, Any] | None:
    from .sessions import _connect
    async with _connect(scan_dir) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM dyn_flows WHERE session_id = ? AND flow_id = ?",
                              (session_id, flow_id)) as cur:
            row = await cur.fetchone()
    return _out(row, True, reveal=reveal) if row else None


async def pin_events(scan_dir, session_id: str) -> list[dict[str, Any]]:
    from .sessions import _connect
    async with _connect(scan_dir) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT seq, data_json FROM dyn_events WHERE session_id = ? AND kind = 'net.tls.pin' "
                              "ORDER BY seq LIMIT 500", (session_id,)) as cur:
            return [{"seq": r["seq"], "data": json.loads(r["data_json"] or "{}")} for r in await cur.fetchall()]


# ── network checks ─────────────────────────────────────────────────────────────

def analyze(flows: list[dict[str, Any]], pins: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Candidate findings from a session's flows. Pure: no I/O, same input gives the same output.
    Each candidate: {key, kind, title, severity, cwe, hosts, params, evidence_flow_ids, flow_count, summary}."""
    # Traffic the runner attributed to another uid (system services, the browser) is shown but never judged.
    flows = [f for f in flows if f.get("app_owned") is not False]
    pins = [p for p in pins or [] if p["data"].get("app_owned") is not False]
    out: list[dict[str, Any]] = []

    clear_by_host: dict[str, list[dict[str, Any]]] = {}
    for f in flows:
        if f.get("cleartext"):
            clear_by_host.setdefault(f["host"], []).append(f)
    for host, items in sorted(clear_by_host.items()):
        out.append({"key": f"cleartext:{host}", "kind": "cleartext_http", "severity": "MEDIUM", "cwe": "CWE-319",
                    "title": f"Cleartext HTTP traffic to {host}", "hosts": [host], "params": [],
                    "evidence_flow_ids": [f["flow_id"] for f in items[:20]], "flow_count": len(items),
                    "summary": f"{len(items)} request(s) to {host} used http:// instead of https://."})
        leaked = sorted({h for f in items for h in f.get("sensitive_req_headers", [])})
        if leaked:
            out.append({"key": f"cleartext-credentials:{host}", "kind": "credentials_cleartext", "severity": "HIGH",
                        "cwe": "CWE-319", "title": f"Credentials sent in cleartext to {host}", "hosts": [host],
                        "params": leaked,
                        "evidence_flow_ids": [f["flow_id"] for f in items if f.get("sensitive_req_headers")][:20],
                        "flow_count": sum(1 for f in items if f.get("sensitive_req_headers")),
                        "summary": f"Requests to {host} over http:// carried: {', '.join(leaked)}."})

    token_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in flows:
        if f.get("token_in_url"):
            token_groups.setdefault((f["host"], f["path"]), []).append(f)
    for (host, path), items in sorted(token_groups.items()):
        names = sorted({n for f in items for n in f["token_in_url"]})
        out.append({"key": f"token-url:{host}{path}", "kind": "secret_in_url", "severity": "MEDIUM", "cwe": "CWE-598",
                    "title": f"Secret passed in the URL query to {host}{path}", "hosts": [host], "params": names,
                    "evidence_flow_ids": [f["flow_id"] for f in items[:20]], "flow_count": len(items),
                    "summary": f"Query parameter(s) {', '.join(names)} carry secrets. URLs end up in logs, "
                               "proxies and browser history."})

    pinned = sorted({p["data"].get("host", "") for p in pins if p["data"].get("likely_pinning")})
    if pinned:
        out.append({"key": "pinning-observed", "kind": "pinning_observed", "severity": "INFO", "cwe": None,
                    "title": "TLS pinning observed", "hosts": pinned, "params": [], "evidence_flow_ids": [], "flow_count": 0,
                    "summary": "The app refused the proxy certificate for: " + ", ".join(pinned)
                               + ". Traffic to these hosts was not captured, so absence of findings there is "
                               "not evidence of safety."})
    return out


# ── traffic repeater (manual replay within observed scan scope) ───────────────

def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private_literal: bool = False) -> bool:
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True
    if not allow_private_literal and ip_obj.is_private:
        return True
    return False


def _resolve_ips(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    ips = []
    for _fam, _kind, _proto, _canon, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ips.append(ipaddress.ip_address(sockaddr[0]))
    return ips


def _validate_repeater_url(raw_url: str, observed_hosts: set[str]) -> str:
    parsed = urlsplit((raw_url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise RepeaterError("Only http:// and https:// URLs are supported.", status=422)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise RepeaterError("Target URL must include a host name.", status=422)
    if host == "localhost" or host.endswith(".localhost"):
        raise RepeaterError("Loopback hosts cannot be targeted from Repeater.", status=403)
    if host not in observed_hosts:
        raise RepeaterError(
            f"Repeater scope lock: host '{host}' was not observed in this scan's captured traffic.",
            status=403,
        )
    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_forbidden_ip(literal, allow_private_literal=True):
            raise RepeaterError("Loopback, link-local, or reserved IP addresses cannot be targeted.", status=403)
    else:
        try:
            resolved = _resolve_ips(host, port)
        except OSError as exc:
            raise RepeaterError(f"Could not resolve '{host}': {exc}", status=400) from exc
        if any(_is_forbidden_ip(ip_obj, allow_private_literal=False) for ip_obj in resolved):
            raise RepeaterError(f"Target host '{host}' resolved to a restricted internal/loopback IP.", status=403)
    return parsed.geturl()


def _clean_repeater_headers(headers: dict[str, str] | None) -> dict[str, str]:
    clean: dict[str, str] = {}
    for k, v in (headers or {}).items():
        name = str(k or "").strip()
        val = "" if v is None else str(v)
        if not name or "\r" in name or "\n" in name or "\r" in val or "\n" in val:
            continue
        if name.lower() in _HOP_HEADERS:
            continue
        clean[name] = val[:4096]
    return clean


def _decode_repeater_body(raw: bytes, ctype: str) -> tuple[str | None, bool, bool]:
    ct = (ctype or "").lower()
    if any(ct.startswith(p) for p in _BINARY_PREFIXES) or b"\x00" in raw[:4096]:
        return None, True, False
    truncated = len(raw) > MAX_REPEATER_BODY
    chunk = raw[:MAX_REPEATER_BODY]
    try:
        text = chunk.decode("utf-8")
    except UnicodeDecodeError:
        return None, True, False
    ctrl = sum(1 for ch in text[:1024] if ord(ch) < 32 and ch not in "\t\r\n")
    if text and ctrl / min(len(text), 1024) > 0.05:
        return None, True, False
    return text, False, truncated


async def replay_request(
    scan_dir,
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    follow_redirects: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Replay an edited HTTP(S) request restricted to hosts observed in this scan's dyn_flows."""
    from .sessions import _connect
    async with _connect(scan_dir) as db:
        async with db.execute(
            "SELECT DISTINCT LOWER(host) FROM dyn_flows WHERE host IS NOT NULL AND host != ''"
        ) as cur:
            observed = {str(r[0]).lower() for r in await cur.fetchall() if r[0]}
    target_url = _validate_repeater_url(url, observed)
    req_headers = _clean_repeater_headers(headers)
    req_body = body.encode("utf-8") if (body is not None and method.upper() not in ("GET", "HEAD")) else None
    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=float(timeout_s), verify=True) as client:
            cur_url = target_url
            cur_method = method.upper()
            cur_body = req_body
            resp = None
            for _ in range(6):
                resp = await client.request(cur_method, cur_url, headers=req_headers, content=cur_body)
                if not follow_redirects or resp.status_code not in (301, 302, 303, 307, 308):
                    break
                loc = resp.headers.get("location")
                if not loc:
                    break
                nxt = urljoin(cur_url, loc)
                cur_url = _validate_repeater_url(nxt, observed)
                if resp.status_code in (301, 302, 303) and cur_method != "HEAD":
                    cur_method = "GET"
                    cur_body = None
            assert resp is not None
    except RepeaterError:
        raise
    except httpx.HTTPError as exc:
        return {
            "ok": False,
            "method": method.upper(),
            "url": target_url,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "error": str(exc) or exc.__class__.__name__,
        }
    elapsed = int((time.monotonic() - t0) * 1000)
    resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
    raw_bytes = resp.content or b""
    text, binary, truncated = _decode_repeater_body(raw_bytes, resp_headers.get("content-type", ""))
    return {
        "ok": True,
        "method": cur_method,
        "url": str(resp.url),
        "status": resp.status_code,
        "reason": resp.reason_phrase,
        "elapsed_ms": elapsed,
        "headers": resp_headers,
        "body": text,
        "binary": binary,
        "size": len(raw_bytes),
        "truncated": truncated,
    }
