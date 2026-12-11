"""mitmproxy addon, loaded with `mitmdump -s mitm_addon.py`. It converts each finished flow into one
event (traffic.flow_to_event) and prints it as a single line on stdout; the runner reads those lines.

It never modifies a request or a response: the proxy is observe-only. A TLS handshake that the
client aborts is reported as net.tls.pin (a sign of certificate pinning), nothing more.
mitmproxy is imported by mitmdump itself, so this file has no mitmproxy import and can be unit tested.
"""
import os
import sys

from malimite_runner import traffic


def _emit(event: dict, client=None) -> None:
    # The SOCKS5 listener only serves Malimite Agent's tunnel, and only the app under test is on that VPN.
    if getattr(getattr(client, "proxy_mode", None), "type_name", None) == "socks5":
        event.setdefault("data", {})["app_owned"] = True
    sys.stdout.write(traffic.encode_line(event) + "\n")
    sys.stdout.flush()


class MalimiteAddon:
    def response(self, flow) -> None:
        req, resp = flow.request, flow.response
        req_content = getattr(req, "content", None)
        if req_content is None:
            req_content = getattr(req, "raw_content", None)
        resp_content = None
        if resp is not None:
            resp_content = getattr(resp, "content", None)
            if resp_content is None:
                resp_content = getattr(resp, "raw_content", None)
        _emit(traffic.flow_to_event({
            "flow_id": flow.id[:16], "method": req.method, "scheme": req.scheme, "host": req.pretty_host,
            "port": req.port, "path": req.path.split("?", 1)[0], "query": req.path.partition("?")[2],
            "status": resp.status_code if resp is not None else None,
            "req_headers": list(req.headers.items()),
            "resp_headers": list(resp.headers.items()) if resp is not None else [],
            "req_content": req_content, "resp_content": resp_content,
        }, raw_secrets=os.environ.get("MALIMITE_RAW_SECRETS") == "1"), getattr(flow, "client_conn", None))

    def tls_failed_client(self, data) -> None:
        server = getattr(data.context, "server", None)
        address = getattr(server, "address", None) or ("unknown", 0)
        # The SNI the app sent names the host; the address is only an IP when the flow came in through SOCKS5 (the
        # agent bridge redirect and tunnel mode CONNECT to the original IP).
        host = getattr(data.conn, "sni", None) or address[0]
        _emit(traffic.tls_failure_event(str(host), int(address[1]), getattr(data.conn, "error", "") or "tls failed",
                                        "client"), data.conn)

    def tls_failed_server(self, data) -> None:
        address = getattr(data.conn, "address", None) or ("unknown", 0)
        _emit(traffic.tls_failure_event(str(address[0]), int(address[1]), getattr(data.conn, "error", "") or "tls failed",
                                        "server"), getattr(getattr(data, "context", None), "client", None))


addons = [MalimiteAddon()]
