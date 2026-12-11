"""Agent bridge, web side: the agent socket, commands, the TCP relay, the bridge API and the built-in bridge runner.
A fake agent runs in a thread on a TestClient WebSocket, so the relay is exercised end to end with real sockets."""
import asyncio
import json
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from web.app import main
from web.app.config import settings
from web.app.dynamic import agent_hub, agents, runners, sessions

DEVICE = {"model": "Pixel 7", "android": "14", "sdk": 34, "abi": "arm64-v8a", "agent_version": "0.3.0"}
STATUS = {"vpn": {"active": False}, "ca": {"present": False}, "agent_version": "0.3.0",
          "frida": {"version": "17.2.1", "port": 27042, "running": False}, "root": True, "sessions_enabled": True}


class FakeAgent:
    """Answers commands with `reply(cmd) -> result dict or None` and echoes relayed bytes back on the same stream."""

    def __init__(self, ws, reply):
        self.ws, self.reply = ws, reply
        self.cmds: list[dict] = []
        self.closed_code = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while True:
            try:
                msg = self.ws.receive()
            except Exception:  # the test ended and tore the socket down under this thread
                return
            if msg["type"] == "websocket.close":
                self.closed_code = msg.get("code")
                return
            if msg.get("bytes") is not None:
                self.ws.send_bytes(msg["bytes"])
                continue
            obj = json.loads(msg["text"])
            if obj.get("type") != "cmd":
                continue
            self.cmds.append(obj)
            out = self.reply(obj)
            if out is not None:
                self.ws.send_json(dict(out, type="result", id=obj["id"]))

    def ops(self):
        return [c["op"] for c in self.cmds]


def _ok(cmd):
    return {"ok": True, "data": {"echo": cmd["op"]}}


class BridgeTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for p in (patch.object(settings, "api_key", "s3cret"), patch.object(settings, "dynamic_enabled", True),
                  patch.object(settings, "scan_dir", self.root / "scans"),
                  patch.object(settings, "dynamic_runners_path", str(self.root / "runners.json"))):
            p.start()
            self.addCleanup(p.stop)
        agents.reset()
        agent_hub.reset()
        runners.reset_live()
        self.client = TestClient(main.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.agent_id, self.agent_token = self._pair()
        bridge_id, self.bridge_token = runners.create_runner_token(agent_hub.BRIDGE_LABEL, bridge=True)
        agent_hub._bridge_runner = bridge_id
        self.bridge_id = bridge_id

    def _pair(self):
        code = self.client.post("/api/v1/dynamic/agents/pairing", json={"urls": ["http://127.0.0.1:7070"]},
                                headers={"X-Api-Key": "s3cret"}).json()["code"]
        r = self.client.post("/api/v1/dynamic/agents/pair", json={"code": code, "device": DEVICE}).json()
        return r["agent_id"], r["token"]

    def _connect(self, token=None, hello=True):
        cm = self.client.websocket_connect("/api/v1/dynamic/agents/ws",
                                           headers={"Authorization": f"Bearer {token or self.agent_token}"})
        ws = cm.__enter__()
        self.addCleanup(lambda: cm.__exit__(None, None, None))
        if hello:
            ws.send_json({"type": "hello", "status": STATUS})
            self._until(lambda: (agent_hub.get(self.agent_id) or None) and agent_hub.get(self.agent_id).status)
            self.assertEqual(ws.receive_json(), {"type": "welcome", "stream_socket": True})
        return ws

    def _stream(self, token=None):
        """The agent's second socket (section 2.1); as a context manager, like websocket_connect."""
        return self.client.websocket_connect("/api/v1/dynamic/agents/ws?role=stream",
                                             headers={"Authorization": f"Bearer {token or self.agent_token}"})

    def _until(self, cond, timeout=3.0):
        deadline = time.time() + timeout
        while not cond():
            if time.time() > deadline:
                self.fail("condition not met in time")
            time.sleep(0.01)

    def _bridge(self, method, path, token=None, **kw):
        return self.client.request(method, f"/api/v1/dynamic/bridge{path}",
                                   headers={"Authorization": f"Bearer {token or self.bridge_token}"}, **kw)


class AgentSocketTests(BridgeTestCase):
    def test_bad_token_is_4401_and_disabled_is_4404(self):
        with self.assertRaises(WebSocketDisconnect) as bad:
            with self.client.websocket_connect("/api/v1/dynamic/agents/ws", headers={"Authorization": "Bearer no"}):
                pass
        self.assertEqual(bad.exception.code, 4401)
        with patch.object(settings, "dynamic_enabled", False), self.assertRaises(WebSocketDisconnect) as off:
            with self.client.websocket_connect("/api/v1/dynamic/agents/ws",
                                               headers={"Authorization": f"Bearer {self.agent_token}"}):
                pass
        self.assertEqual(off.exception.code, 4404)

    def test_hello_shows_in_paired_agents_and_the_bridge_list(self):
        self._connect()
        [a] = self.client.get("/api/v1/dynamic/agents", headers={"X-Api-Key": "s3cret"}).json()
        self.assertEqual(a["status"]["frida"]["version"], "17.2.1")
        self.assertIsNotNone(a["last_seen"])
        self.assertEqual((a["bridge"]["connected"], a["bridge"]["sessions_enabled"], a["bridge"]["root"]),
                         (True, True, True))
        [b] = self._bridge("GET", "/agents").json()
        self.assertEqual((b["agent_id"], b["device"]["model"], b["status"]["root"]), (self.agent_id, "Pixel 7", True))

    def test_reconnect_replaces_the_previous_socket(self):
        first = self._connect()
        self._connect()
        self.assertEqual(first.receive()["code"], 4409)
        self.assertEqual(len(self._bridge("GET", "/agents").json()), 1)

    def test_three_missed_pongs_close_the_socket(self):
        with patch.object(agent_hub, "PING_S", 0.05):
            ws = self._connect()
            types = [ws.receive_json()["type"] for _ in range(3)]
            self.assertEqual(types, ["ping"] * 3)
            self.assertEqual(ws.receive()["code"], 4408)
        self._until(lambda: agent_hub.get(self.agent_id) is None)

    def test_a_socket_that_stops_answering_is_told_apart_from_one_that_closed(self):
        with patch.object(agent_hub, "PING_S", 0.05):
            ws = self._connect()
            for _ in range(3):
                ws.receive_json()
            ws.receive()
        self._until(lambda: agent_hub.get(self.agent_id) is None)
        drop = self._bridge("GET", f"/agents/{self.agent_id}/drop").json()
        self.assertEqual(drop["reason"], agent_hub.DROP_UNANSWERED)
        self.assertIn("adb usb", drop["hint"])

    def test_a_clean_close_asks_about_the_switch_not_the_link(self):
        cm = self.client.websocket_connect("/api/v1/dynamic/agents/ws",
                                           headers={"Authorization": f"Bearer {self.agent_token}"})
        ws = cm.__enter__()
        ws.send_json({"type": "hello", "status": STATUS})
        self._until(lambda: agent_hub.get(self.agent_id) is not None)
        cm.__exit__(None, None, None)
        self._until(lambda: agent_hub.get(self.agent_id) is None)
        drop = self._bridge("GET", f"/agents/{self.agent_id}/drop").json()
        self.assertEqual(drop["reason"], agent_hub.DROP_CLOSED)
        self.assertIn("Sessions from this server", drop["hint"])
        self.assertNotIn("adb usb", drop["hint"])

    def test_a_second_stream_socket_is_refused(self):
        self._connect()
        with self._stream():
            self._until(lambda: agent_hub.get(self.agent_id).data_ws is not None)
            with self.assertRaises(WebSocketDisconnect) as second:
                with self._stream():
                    pass
            self.assertEqual(second.exception.code, 4412)

    def test_a_stream_socket_without_a_control_connection_is_refused(self):
        with self.assertRaises(WebSocketDisconnect) as alone:
            with self._stream():
                pass
        self.assertEqual(alone.exception.code, 4412)

    def test_losing_the_stream_socket_ends_the_connection(self):
        ws = self._connect()
        cm = self.client.websocket_connect(
            f"/api/v1/dynamic/agents/ws?role=stream", headers={"Authorization": f"Bearer {self.agent_token}"})
        cm.__enter__()
        self._until(lambda: agent_hub.get(self.agent_id).data_ws is not None)
        cm.__exit__(None, None, None)
        self.assertEqual(ws.receive()["code"], 4408)
        self._until(lambda: agent_hub.get(self.agent_id) is None)

    def test_an_agent_that_never_connected_has_no_reason(self):
        drop = self._bridge("GET", f"/agents/{self.agent_id}/drop").json()
        self.assertEqual((drop["reason"], drop["hint"]), (None, None))

    def test_unpair_drops_the_socket(self):
        ws = self._connect()
        self.client.delete(f"/api/v1/dynamic/agents/{self.agent_id}", headers={"X-Api-Key": "s3cret"})
        self.assertEqual(ws.receive()["code"], 4401)


class CommandTests(BridgeTestCase):
    def test_cmd_round_trip_and_refusal(self):
        agent = FakeAgent(self._connect(), lambda c: _ok(c) if c["op"] == "app_uid"
                          else {"ok": False, "error": "Root is not granted to Malimite Agent"})
        r = self._bridge("POST", f"/agents/{self.agent_id}/cmd", json={"op": "app_uid", "args": {"package": "a.b"}})
        self.assertEqual(r.json(), {"ok": True, "data": {"echo": "app_uid"}})
        r = self._bridge("POST", f"/agents/{self.agent_id}/cmd", json={"op": "force_stop", "args": {"package": "a.b"}})
        self.assertEqual(r.json(), {"ok": False, "error": "Root is not granted to Malimite Agent"})
        self.assertEqual(agent.cmds[0]["args"], {"package": "a.b"})

    def test_cmd_timeout_is_504_and_unknown_agent_404(self):
        FakeAgent(self._connect(), lambda c: None)
        r = self._bridge("POST", f"/agents/{self.agent_id}/cmd", json={"op": "status", "timeout_s": 0.2})
        self.assertEqual(r.status_code, 504)
        self.assertEqual(self._bridge("POST", "/agents/a-nope/cmd", json={"op": "status"}).status_code, 404)

    def test_cmd_input_is_validated(self):
        FakeAgent(self._connect(), _ok)
        for body in ({"op": "tcp_open", "args": {"stream": 1, "port": 22}}, {"op": "install"},
                     {"op": "consent", "args": {"summary": "x" * 501}},
                     {"op": "consent", "args": {"summary": "ok", "timeout_s": 600}}):
            self.assertEqual(self._bridge("POST", f"/agents/{self.agent_id}/cmd", json=body).status_code, 422, body)

    def test_bridge_api_refuses_other_runner_tokens(self):
        self._connect()
        _, other = runners.create_runner_token("lab")
        self.assertEqual(self._bridge("GET", "/agents", token=other).status_code, 403)
        self.assertEqual(self._bridge("GET", "/agents", token="nope").status_code, 401)
        self.assertEqual(self._bridge("GET", "/agents", token=self.agent_token).status_code, 401)
        agent_hub._bridge_runner = None  # bridge off: even a token labelled like it is refused
        self.assertEqual(self._bridge("GET", "/agents").status_code, 403)


class RelayTests(BridgeTestCase):
    def _tunnel(self):
        r = self._bridge("POST", f"/agents/{self.agent_id}/tunnels", json={"port": 27042, "session_id": "s1"})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["local_port"]

    def test_bytes_flow_both_ways_and_close_from_either_side(self):
        ws = self._connect()
        agent = FakeAgent(ws, lambda c: {"ok": True, "data": {}})
        port = self._tunnel()
        a = socket.create_connection(("127.0.0.1", port), timeout=3)
        a.sendall(b"hello frida")
        self.assertEqual(a.recv(100), b"hello frida")
        b = socket.create_connection(("127.0.0.1", port), timeout=3)
        b.sendall(b"second")
        self.assertEqual(b.recv(100), b"second")
        opens = [c["args"] for c in agent.cmds if c["op"] == "tcp_open"]
        self.assertEqual(opens, [{"stream": 1, "port": 27042, "session_id": "s1"},
                                 {"stream": 3, "port": 27042, "session_id": "s1"}])
        a.close()  # the local side ends: the web tells the agent
        self._until(lambda: any(c["op"] == "tcp_close" and c["args"] == {"stream": 1} for c in agent.cmds))
        ws.send_json({"type": "tcp_close", "stream": 3})  # the phone side ends: the web closes the local socket
        self.assertEqual(b.recv(100), b"")
        b.close()
        self.assertEqual(self._bridge("DELETE", f"/agents/{self.agent_id}/tunnels/{port}").status_code, 204)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1)

    def test_the_relay_uses_the_stream_socket_while_commands_keep_the_control_one(self):
        ws = self._connect()
        with self._stream() as data:
            self._until(lambda: agent_hub.get(self.agent_id).data_ws is not None)
            control = FakeAgent(ws, lambda c: {"ok": True, "data": {}})   # tcp_open and the other commands
            relay = FakeAgent(data, lambda c: {"ok": True, "data": {}})   # bytes, and tcp_close with them
            port = self._tunnel()
            s = socket.create_connection(("127.0.0.1", port), timeout=3)
            s.sendall(b"hello frida")
            self.assertEqual(s.recv(100), b"hello frida")  # it came back over the stream socket
            s.close()
            # tcp_close rides with the stream's bytes, so it can never overtake them on the other socket.
            self._until(lambda: any(c["op"] == "tcp_close" for c in relay.cmds))
            self.assertEqual([c["op"] for c in control.cmds], ["tcp_open"])
            self.assertEqual(self._bridge("DELETE", f"/agents/{self.agent_id}/tunnels/{port}").status_code, 204)

    def test_refused_tcp_open_closes_the_local_connection(self):
        FakeAgent(self._connect(), lambda c: {"ok": False, "error": "port not allowed"})
        port = self._tunnel()
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        self.assertEqual(s.recv(10), b"")
        s.close()

    def test_bytes_for_a_stream_the_web_did_not_open_are_ignored(self):
        ws = self._connect()
        ws.send_bytes(b"\x00\x00\x00\x07junk")
        ws.send_json({"type": "tcp_close", "stream": 7})
        self.assertEqual(self._bridge("GET", "/agents").status_code, 200)  # still connected and well

    def test_agent_disconnect_closes_tunnels(self):
        cm = self.client.websocket_connect("/api/v1/dynamic/agents/ws",
                                           headers={"Authorization": f"Bearer {self.agent_token}"})
        ws = cm.__enter__()
        ws.send_json({"type": "hello", "status": STATUS})
        self._until(lambda: agent_hub.get(self.agent_id) and agent_hub.get(self.agent_id).status)
        port = self._tunnel()
        cm.__exit__(None, None, None)
        self._until(lambda: agent_hub.get(self.agent_id) is None)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1)


class InstallTests(BridgeTestCase):
    PKG = "owasp.mstg.uncrackable1"

    def setUp(self):
        super().setUp()
        scan_dir = settings.scan_dir / "scan-1"
        scan_dir.mkdir(parents=True)
        (scan_dir / "upload.apk").write_bytes(b"APKBYTES")
        self.apk_path = f"/api/v1/dynamic/apk/{sessions.issue_apk_token(scan_dir)}"
        sessions._scan_of["s1"] = scan_dir
        sessions._active_device["s1"] = f"{self.bridge_id}:agent:{self.agent_id}"
        self.addCleanup(sessions._scan_of.pop, "s1", None)
        self.addCleanup(sessions._active_device.pop, "s1", None)
        p = patch.object(sessions, "_fetch_row", AsyncMock(return_value={"package": self.PKG}))
        p.start()
        self.addCleanup(p.stop)

    def _install(self, **over):
        body = {"apk_path": self.apk_path, "package": self.PKG, "session_id": "s1"}
        return self._bridge("POST", f"/agents/{self.agent_id}/install", json=dict(body, **over))

    def test_install_sends_a_one_time_same_origin_url_that_only_this_agent_can_use_once(self):
        got = {}

        def reply(cmd):
            url = cmd["args"]["url"]
            path = url.split("://", 1)[1].split("/", 1)[1]
            _, other = self._pair()
            got["other"] = self.client.get("/" + path, headers={"Authorization": f"Bearer {other}"}).status_code
            got["first"] = self.client.get("/" + path, headers={"Authorization": f"Bearer {self.agent_token}"})
            got["again"] = self.client.get("/" + path, headers={"Authorization": f"Bearer {self.agent_token}"})
            return {"ok": True, "data": {"version_name": "1.0"}}

        agent = FakeAgent(self._connect(), reply)
        r = self._install()
        self.assertEqual(r.json(), {"ok": True, "data": {"version_name": "1.0"}})
        args = agent.cmds[0]["args"]
        self.assertTrue(args["url"].startswith("http://testserver/api/v1/dynamic/agents/apk/"))
        self.assertEqual((args["size"], args["package"], args["session_id"]), (8, self.PKG, "s1"))
        self.assertEqual(args["sha256"], sessions._sha256_file(settings.scan_dir / "scan-1" / "upload.apk"))
        self.assertEqual(got["other"], 404)          # another agent cannot use (or spend) it
        self.assertEqual(got["first"].content, b"APKBYTES")
        self.assertEqual(got["again"].status_code, 404)  # spent

    def test_install_refuses_anything_but_the_session_apk_and_package(self):
        agent = FakeAgent(self._connect(), _ok)
        for over in ({"apk_path": "/etc/passwd"}, {"apk_path": "/api/v1/dynamic/apk/unknownunknown"},
                     {"package": "com.other"}, {"session_id": "s2"}):
            self.assertEqual(self._install(**over).status_code, 403, over)
        sessions._active_device["s1"] = "r-other:emu-5554"
        self.assertEqual(self._install().status_code, 403)
        self.assertEqual(agent.cmds, [])

    def test_reinstall_uninstalls_the_session_package_first_only_when_the_session_asked_for_it(self):
        agent = FakeAgent(self._connect(), _ok)
        self.assertEqual(self._install(reinstall=True).status_code, 403)   # the session's options do not say so
        self.assertEqual(agent.cmds, [])
        sessions._fetch_row.return_value = {"package": self.PKG, "options_json": '{"reinstall": true}'}
        self.assertEqual(self._install(reinstall=True).status_code, 200)
        self.assertEqual([c["op"] for c in agent.cmds], ["uninstall", "install"])
        self.assertEqual(agent.cmds[0]["args"], {"package": self.PKG, "session_id": "s1"})
        self.assertEqual(self._install(reinstall=True, package="com.other").status_code, 403)
        self.assertEqual(len(agent.cmds), 2)

    def test_skip_if_installed_uses_existing_app_and_falls_back_to_install_when_missing(self):
        def present(cmd):
            if cmd["op"] == "app_uid":
                return {"ok": True, "data": {"uid": 10333}}
            return {"ok": True}

        agent = FakeAgent(self._connect(), present)
        r = self._install(skip_if_installed=True)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json().get("already_installed"))
        self.assertEqual([c["op"] for c in agent.cmds], ["app_uid"])

        def missing(cmd):
            if cmd["op"] == "app_uid":
                return {"ok": False, "error": "NameNotFoundException"}
            return {"ok": True, "data": {"version_name": "1.0"}}

        agent2 = FakeAgent(self._connect(), missing)
        r2 = self._install(skip_if_installed=True)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual([c["op"] for c in agent2.cmds], ["app_uid", "install"])

    def test_an_agent_without_uninstall_fails_the_install_with_its_reason(self):
        sessions._fetch_row.return_value = {"package": self.PKG, "options_json": '{"reinstall": true}'}
        agent = FakeAgent(self._connect(), lambda c: {"ok": False, "error": "Unknown op: uninstall"}
                          if c["op"] == "uninstall" else {"ok": True, "data": {}})
        r = self._install(reinstall=True)
        self.assertEqual(r.json(), {"ok": False, "error": "uninstall before install: Unknown op: uninstall"})
        self.assertEqual([c["op"] for c in agent.cmds], ["uninstall"])   # nothing installed over the old app

    def test_apk_code_expires(self):
        code = agent_hub._issue_apk_code(self.agent_id, settings.scan_dir / "scan-1" / "upload.apk")
        with patch("web.app.dynamic.agent_hub.time.time", return_value=time.time() + agent_hub.APK_TTL_S + 1):
            r = self.client.get(f"/api/v1/dynamic/agents/apk/{code}",
                                headers={"Authorization": f"Bearer {self.agent_token}"})
        self.assertEqual(r.status_code, 404)
        self.assertEqual(self.client.get(f"/api/v1/dynamic/agents/apk/{code}").status_code, 401)


class _Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


class TargetTests(BridgeTestCase):
    """Section 7: the agent opens streams (even ids) to targets the bridge runner registered."""

    def setUp(self):
        super().setUp()
        sessions._active_device["s1"] = f"{self.bridge_id}:agent:{self.agent_id}"
        self.addCleanup(sessions._active_device.pop, "s1", None)
        self.echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Echo)
        self.echo.daemon_threads = True
        threading.Thread(target=self.echo.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.echo.server_close)
        self.addCleanup(self.echo.shutdown)

    def _target(self, **over):
        body = dict({"name": "socks", "port": self.echo.server_address[1], "session_id": "s1"}, **over)
        return self._bridge("POST", f"/agents/{self.agent_id}/targets", json=body)

    @staticmethod
    def _recv(ws, kind):
        while True:
            msg = ws.receive_json()
            if msg["type"] == kind:
                return msg

    def _open(self, ws, sid, target="socks"):
        ws.send_json({"type": "tcp_connect", "stream": sid, "target": target})
        return self._recv(ws, "tcp_connected")

    def test_registration_needs_the_bridge_token_a_valid_body_and_a_session_on_this_agent(self):
        self.assertEqual(self._target().status_code, 404)  # agent not connected
        self._connect()
        _, other = runners.create_runner_token("lab")
        self.assertEqual(self._bridge("POST", f"/agents/{self.agent_id}/targets", token=other,
                                      json={"name": "socks", "port": 1080, "session_id": "s1"}).status_code, 403)
        for over in ({"name": "SOCKS"}, {"name": "a" * 17}, {"name": "so-cks"}, {"name": ""}, {"port": 0},
                     {"port": 65536}, {"session_id": "../x"}, {"host": "10.0.0.1"}):
            self.assertEqual(self._target(**over).status_code, 422, over)
        self.assertEqual(self._target(session_id="s2").status_code, 403)
        sessions._active_device["s3"] = f"{self.bridge_id}:agent:a-other"
        self.addCleanup(sessions._active_device.pop, "s3", None)
        self.assertEqual(self._target(session_id="s3").status_code, 403)
        self.assertEqual(self._target().json(), {})
        self.assertEqual(self._bridge("DELETE", f"/agents/{self.agent_id}/targets/socks", token=other).status_code,
                         403)
        self.assertEqual(self._bridge("DELETE", f"/agents/{self.agent_id}/targets/nope").status_code, 404)
        self.assertEqual(self._bridge("DELETE", f"/agents/{self.agent_id}/targets/socks").status_code, 204)

    def test_a_lost_bridge_runner_releases_the_redirect_and_ca_on_the_phone(self):
        ws = self._connect(hello=False)
        ws.send_json({"type": "hello", "status": STATUS})
        self._until(lambda: (agent_hub.get(self.agent_id) or None) and agent_hub.get(self.agent_id).status)
        agent = FakeAgent(ws, _ok)
        self._target()
        self.client.portal.call(sessions.on_runner_lost, self.bridge_id)
        self.assertEqual([(c["op"], c["args"]) for c in agent.cmds],
                         [("redirect_stop", {"session_id": "s1"}), ("system_ca_remove", {"session_id": "s1"})])
        self.assertNotIn("socks", agent_hub.get(self.agent_id).targets)

    def test_tcp_connect_relays_to_the_target_and_agent_close_ends_it(self):
        ws = self._connect()
        self._target()
        self.assertEqual(self._open(ws, 2), {"type": "tcp_connected", "stream": 2, "ok": True})
        ws.send_bytes(b"\x00\x00\x00\x02CONNECT")
        self.assertEqual(ws.receive_bytes(), b"\x00\x00\x00\x02CONNECT")
        self.assertEqual(self._open(ws, 4)["ok"], True)
        ws.send_json({"type": "tcp_close", "stream": 2})
        conn = agent_hub.get(self.agent_id)
        self._until(lambda: 2 not in conn.streams)
        ws.send_bytes(b"\x00\x00\x00\x04more")
        self.assertEqual(ws.receive_bytes(), b"\x00\x00\x00\x04more")

    def test_tcp_connect_refusals(self):
        ws = self._connect()
        self.assertEqual(self._open(ws, 2), {"type": "tcp_connected", "stream": 2, "ok": False,
                                             "error": "unknown target"})
        self._target()
        for bad in (3, 0, -2, 1 << 32, True, "2"):
            self.assertEqual(self._open(ws, bad)["ok"], False, bad)
        self.assertEqual(self._open(ws, 2)["ok"], True)
        self.assertEqual(self._open(ws, 2), {"type": "tcp_connected", "stream": 2, "ok": False,
                                             "error": "stream id is in use"})
        with patch.object(agent_hub, "MAX_AGENT_STREAMS", 2):
            self.assertEqual(self._open(ws, 4)["ok"], True)
            self.assertIn("too many", self._open(ws, 6)["error"])
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self._target(name="dead", port=port)
        r = self._open(ws, 8, "dead")
        self.assertEqual((r["stream"], r["ok"]), (8, False))
        self.assertNotIn(8, agent_hub.get(self.agent_id).streams)

    def test_deleting_the_target_closes_its_streams(self):
        ws = self._connect()
        self._target()
        self.assertTrue(self._open(ws, 2)["ok"])
        self.assertEqual(self._bridge("DELETE", f"/agents/{self.agent_id}/targets/socks").status_code, 204)
        cmd = self._recv(ws, "cmd")
        self.assertEqual((cmd["op"], cmd["args"]), ("tcp_close", {"stream": 2}))
        ws.send_json({"type": "result", "id": cmd["id"], "ok": True, "data": {}})
        self.assertEqual(agent_hub.get(self.agent_id).streams, {})
        self.assertEqual(self._open(ws, 4)["error"], "unknown target")

    def test_agent_disconnect_drops_targets(self):
        cm = self.client.websocket_connect("/api/v1/dynamic/agents/ws",
                                           headers={"Authorization": f"Bearer {self.agent_token}"})
        ws = cm.__enter__()
        ws.send_json({"type": "hello", "status": STATUS})
        self._until(lambda: agent_hub.get(self.agent_id) and agent_hub.get(self.agent_id).status)
        self._target()
        self.assertTrue(self._open(ws, 2)["ok"])
        first = agent_hub.get(self.agent_id)
        cm.__exit__(None, None, None)
        self._until(lambda: agent_hub.get(self.agent_id) is None)
        self.assertEqual((first.targets, first.streams), ({}, {}))
        ws = self._connect()
        self.assertEqual(self._open(ws, 2)["error"], "unknown target")


class _Proc:
    def __init__(self):
        self.returncode = None
        self.terminated = False
        self._done = asyncio.Event()

    async def wait(self):
        await self._done.wait()
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15
        self._done.set()

    def kill(self):
        self.terminate()


class BridgeRunnerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for p in (patch.object(settings, "dynamic_enabled", True), patch.object(settings, "api_key", ""),
                  patch.object(settings, "scan_dir", self.root / "scans"),
                  patch.object(settings, "dynamic_runners_path", str(self.root / "runners.json"))):
            p.start()
            self.addCleanup(p.stop)
        agent_hub.reset()
        self.addCleanup(agent_hub.reset)

    def test_off_by_default_starts_nothing(self):
        self.assertIs(type(settings).model_fields["dynamic_agent_bridge"].default, False)
        with patch.object(settings, "dynamic_agent_bridge", False), \
                patch("asyncio.create_subprocess_exec", AsyncMock()) as spawn, TestClient(main.app):
            pass
        spawn.assert_not_called()
        self.assertFalse(Path(settings.dynamic_runners_path).exists())

    def test_on_spawns_the_runner_with_a_fresh_token_and_stops_it_on_shutdown(self):
        proc = _Proc()
        old_id, _ = runners.create_runner_token(agent_hub.BRIDGE_LABEL, bridge=True)
        with patch.object(settings, "dynamic_agent_bridge", True), \
                patch.object(settings, "dynamic_agent_bridge_python", "/opt/frida-py/bin/python"), \
                patch.object(settings, "dynamic_agent_bridge_java_bridge", "/opt/java.js"), \
                patch.object(settings, "port", 7171), \
                patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as spawn:
            with TestClient(main.app):
                deadline = time.time() + 3
                while not spawn.called and time.time() < deadline:
                    time.sleep(0.01)
            args, kw = spawn.call_args
        self.assertEqual(args, ("/opt/frida-py/bin/python", "-m", "malimite_runner"))
        self.assertTrue(kw["cwd"].endswith("/runner"))
        env = kw["env"]
        self.assertEqual((env["MALIMITE_BACKEND"], env["MALIMITE_WEB_URL"], env["MALIMITE_RUNNER_LABEL"],
                          env["MALIMITE_JAVA_BRIDGE"]),
                         ("agent", "http://127.0.0.1:7171", agent_hub.BRIDGE_LABEL, "/opt/java.js"))
        self.assertEqual(runners.runner_for_token(env["MALIMITE_RUNNER_TOKEN"]), agent_hub._bridge_runner)
        records = runners.list_runner_records()
        self.assertEqual([r["runner_id"] for r in records], [agent_hub._bridge_runner])  # the old one is revoked
        self.assertNotEqual(old_id, agent_hub._bridge_runner)
        self.assertTrue(proc.terminated)
        self.assertTrue((self.root / "agent-bridge.log").exists())


if __name__ == "__main__":
    unittest.main()


class RunnerWebContractTests(unittest.TestCase):
    """The bridge runner and the web are tested against fakes of each other; this pins the shared vocabulary."""

    def test_every_op_the_runner_sends_over_cmd_is_accepted_by_the_web(self):
        import re
        import typing
        from pathlib import Path
        from web.app.dynamic.agent_hub import CmdIn
        src = (Path(__file__).resolve().parents[2] / "runner/malimite_runner/backends/agent.py").read_text()
        sent = set(re.findall(r'self\._cmd\(serial, "([a-z_]+)"', src))
        self.assertTrue({"consent", "redirect_start", "system_ca_install"} <= sent, sent)
        allowed = set(typing.get_args(CmdIn.model_fields["op"].annotation))
        self.assertEqual(sent - allowed, set())

    def test_a_system_ca_fits_in_the_cmd_args_limit(self):
        import base64
        import json
        cert = base64.b64encode(b"\x30" * 8192).decode()  # the agent's own limit: 8 KiB of DER
        self.assertLessEqual(len(json.dumps({"session_id": "s" * 32, "cert": cert})), 16384)
