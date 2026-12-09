"""The global Dynamic page (#/dynamic/<sub>) and a scan's session launcher, as headless Chrome renders them against
the real web service. Skipped when no Chrome or Chromium is installed (see test_ui_vulnerabilities)."""
import re
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import uvicorn

from web.app import main
from web.app.config import settings
from web.app.dynamic import agent_hub, agents, runners
from web.tests.test_ui_vulnerabilities import (BROWSER, SCAN, _free_port, _scan, install_fake_verdict_api, render,
                                               uninstall_fake_verdict_api)


def _render(port: int, profile: Path, path: str) -> str:
    done = subprocess.run([BROWSER, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
                           f"--user-data-dir={profile}", "--virtual-time-budget=10000", "--dump-dom",
                           f"http://127.0.0.1:{port}/#/{path}"], capture_output=True, text=True, timeout=120)
    return re.sub(r"<script\b.*?</script>", "", done.stdout, flags=re.S)


HEALTHY = {"serial": "fake-0", "label": "Fake device", "platform": "android", "adb_ok": True,
           "android_version": "13", "sdk": "33", "abi": "x86_64", "root": "adb", "frida_server": "16.5.1",
           "frida_client": "16.5.1", "frida_match": True, "frida_server_binary": None, "frida_server_binary_error": None,
           "agent_version": "0.2.0", "agent_modes": ["proxy", "tunnel"]}
TROUBLED = {"serial": "R5CT", "label": "Galaxy S21", "platform": "android", "adb_ok": True, "android_version": "13",
            "sdk": "33", "abi": "arm64-v8a", "root": "none", "frida_server": "unknown", "frida_client": "17.5.2",
            "frida_match": None}


@unittest.skipUnless(BROWSER, "no Chrome or Chromium installed")
class DynamicPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        _scan(root / "scans")   # a finished .apk scan with open findings, for the launcher
        cls.patches = [patch.object(settings, "dynamic_enabled", True),
                       patch.object(settings, "scan_dir", root / "scans"),
                       patch.object(settings, "dynamic_runners_path", str(root / "runners.json")),
                       patch.object(settings, "api_key", "")]
        for p in cls.patches:
            p.start()
        cls.routes = install_fake_verdict_api([])
        port = _free_port()
        cls.server = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="warning",
                                                   lifespan="off"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.time() + 10
        while not cls.server.started and time.time() < deadline:
            time.sleep(0.05)
        cls.probes = _render(port, root / "chrome-probes", "dynamic/probes")
        cls.devices = _render(port, root / "chrome-devices", "dynamic/devices")
        cls.launcher = _render(port, root / "chrome-launcher", f"scan/{SCAN}/dynamic")
        cls.verdicts = render(port, root / "chrome-verdicts", f"scan/{SCAN}/dynamic", "verdicts-history")
        # A connected runner with a healthy allowlisted device and an un-allowlisted/troubled one.
        runners.set_device_allowed("fake-0", True, actor="test", label="Fake device", reason="test")
        conn = runners.RunnerConn(runner_id="r-ui", label="bench", ws=None)
        conn.devices = [dict(HEALTHY, device_id="r-ui:fake-0", runner_id="r-ui"),
                        dict(TROUBLED, device_id="r-ui:R5CT", runner_id="r-ui"),
                        dict(TROUBLED, serial="emu-9", device_id="r-ui:emu-9", runner_id="r-ui", root="adb-available"),
                        dict(TROUBLED, serial="odd", device_id="r-ui:odd", runner_id="r-ui", root="constructor")]
        runners._live["r-ui"] = conn
        try:
            cls.live = _render(port, root / "chrome-live", "dynamic/devices")
        finally:
            runners.reset_live()
        # The bridge runner with one device per Frida client status (no_server first, so its preflight is shown).
        conn = runners.RunnerConn(runner_id="r-br", label=agent_hub.BRIDGE_LABEL, ws=None)
        pool = [dict(HEALTHY, serial="agent:a-1", frida_server="none", frida_client="none", frida_match=False,
                     frida_client_status="no_server"),
                dict(HEALTHY, serial="agent:a-2", frida_server="17.2.1", frida_client="none", frida_match=False,
                     frida_client_status="missing"),
                dict(HEALTHY, serial="agent:a-3", frida_server="17.28.0", frida_client="17.28.0",
                     frida_client_status="installable")]
        conn.devices = [dict(d, device_id="r-br:" + d["serial"], runner_id="r-br") for d in pool]
        runners._live["r-br"] = conn
        try:
            cls.pool_devices = _render(port, root / "chrome-pool-devices", "dynamic/devices")
            cls.pool_launcher = _render(port, root / "chrome-pool-launcher", f"scan/{SCAN}/dynamic")
            conn.devices = conn.devices[:1]
            cls.blocked_launcher = _render(port, root / "chrome-blocked-launcher", f"scan/{SCAN}/dynamic")
        finally:
            runners.reset_live()
        # A paired agent: first with no bridge socket, then connected over the bridge with sessions on.
        agent_id, _ = agents.redeem(agents.create_pairing(["http://x"])["code"], {"model": "Pixel 7"})
        cls.agent_launcher = _render(port, root / "chrome-agent-launcher", f"scan/{SCAN}/dynamic")
        conn = agent_hub.AgentConn(agent_id, None, "http://x")
        conn.status, conn.sessions_enabled, conn.root = {}, True, True
        agent_hub._live[agent_id] = conn
        try:
            cls.agent_devices = _render(port, root / "chrome-agent-devices", "dynamic/devices")
        finally:
            agent_hub.reset()
            agents.reset()

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=10)
        uninstall_fake_verdict_api(cls.routes)
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def test_nav_link_is_shown_when_dynamic_is_enabled(self):
        link = re.search(r'<a [^>]*id="nav-dynamic"[^>]*>', self.probes).group(0)
        self.assertNotIn("hidden", link)

    def test_probes_view_lists_the_catalog_with_rules_and_no_script(self):
        self.assertIn('aria-selected="true"', re.search(r'<button [^>]*id="dyng-tab-probes"[^>]*>', self.probes).group(0))
        rows = re.findall(r'data-probe="([^"]+)"', self.probes)
        self.assertIn("android.storage.prefs-write", rows)
        self.assertIn("MASTG-TEST-0287", self.probes)
        self.assertNotIn("Java.perform", self.probes)  # script bodies are never shown here
        self.assertNotIn('class="dyng-split"', self.probes)
        self.assertRegex(self.probes, r'<div class="ae-overlay" id="dyng-detail-ov" hidden(?:="")?>')
        self.assertRegex(self.probes, r'<aside class="card dyng-detail dyng-detail-modal" id="dyng-detail"')
        self.assertIn('class="btn btn-ghost btn-sm dyng-detail-x"', self.probes)
        html = (Path(__file__).resolve().parents[1] / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("right:16px;bottom:16px", html)
        self.assertRegex(self.probes, r'<div class="ui-sel-wrap is-auto">\s*<select[^>]*id="dyng-platform"[^>]*>.*?</select>\s*<button type="button" class="ui-sel-btn"[^>]*aria-haspopup="listbox"[^>]*><span class="ui-sel-btn-lbl">All platforms</span>')
        self.assertRegex(self.probes, r'<div class="ui-sel-wrap is-auto">\s*<select[^>]*id="dyng-phase"[^>]*>.*?</select>\s*<button type="button" class="ui-sel-btn"[^>]*><span class="ui-sel-btn-lbl">All phases</span>')
        self.assertRegex(self.probes, r'<div class="ui-sel-wrap is-auto">\s*<select[^>]*id="dyng-intr"[^>]*>.*?</select>\s*<button type="button" class="ui-sel-btn"[^>]*><span class="ui-sel-btn-lbl">Any intrusiveness</span>')
        self.assertRegex(self.probes, r'<div class="ui-sel-wrap is-auto">\s*<select[^>]*id="dyng-origin"[^>]*>.*?</select>\s*<button type="button" class="ui-sel-btn"[^>]*><span class="ui-sel-btn-lbl">All sources</span>')

    def test_devices_view_without_a_runner_says_how_to_connect_one(self):
        self.assertIn('aria-selected="true"', re.search(r'<button [^>]*id="dyng-tab-devices"[^>]*>', self.devices).group(0))
        self.assertIn("No device or runner connected", self.devices)
        self.assertIn("Pair a device", self.devices)
        self.assertIn("#/config/advanced", self.devices)
        self.assertNotIn("Create runner token", self.devices)

    def test_paired_agent_without_a_device_explains_the_bridge(self):
        self.assertIn("Sessions from this server", self.agent_launcher)
        self.assertIn("DYNAMIC_AGENT_BRIDGE=1", self.agent_launcher)
        table = re.search(r'<table [^>]*id="dyng-agents".*?</table>', self.agent_devices, re.S).group(0)
        self.assertIn("Connected (sessions on)", table)

    def test_devices_table_shows_reported_preflight_columns(self):
        table = re.search(r'<table [^>]*id="dyng-devices".*?</table>', self.live, re.S).group(0)
        for header in ("Device", "Type", "Root / JB", "frida-server", "Allowlist", "State"):
            self.assertIn(f"<th>{header}</th>", table)
        healthy = re.search(r'<tr [^>]*data-device="r-ui:fake-0".*?</tr>', table, re.S).group(0)
        for text in ("USB device", "Android 13 · SDK 33", "adbd as root", "16.5.1", "(matches)", "Allowed", "Ready"):
            self.assertIn(text, healthy)
        self.assertIn('class="dyng-allow-sw"', healthy)
        troubled = re.search(r'<tr [^>]*data-device="r-ui:R5CT".*?</tr>', table, re.S).group(0)
        self.assertIn("Not rooted", troubled)
        self.assertIn("Not allowed", troubled)
        self.assertIn("Not allowlisted", troubled)
        self.assertIn("unknown", troubled)   # the running server could not be read: shown as such, not guessed
        self.assertNotIn('id="dyng-allow-audit"', self.live)
        emu = re.search(r'<tr [^>]*data-device="r-ui:emu-9".*?</tr>', table, re.S).group(0)
        self.assertIn("adb root available", emu)
        odd = re.search(r'<tr [^>]*data-device="r-ui:odd".*?</tr>', table, re.S).group(0)
        self.assertNotIn("function", odd)   # a root value like "constructor" is not looked up on the prototype
        self.assertIn("unknown", odd)

    def test_devices_page_has_the_mockup_header_stats_and_planned_items(self):
        tabs = re.search(r'<div class="seg" id="dyng-tabs".*?</div>', self.live, re.S).group(0)
        self.assertIsNotNone(re.search(r'<button type="button" role="tab" id="dyng-tab-devices"[^>]*>Devices<span class="n">\d+</span></button>', tabs))
        self.assertIsNotNone(re.search(r'<button type="button" role="tab" id="dyng-tab-probes"[^>]*>Probes<span class="n">\d+</span></button>', tabs))
        self.assertIsNone(re.search(r'id="dyng-tab-agents"', tabs))
        self.assertIn("Devices &amp; Runner", self.live)
        stats = re.search(r'<div class="dyng-stats">.*?<div class="dyng-col">', self.live, re.S).group(0)
        self.assertIn("Connected", stats)
        self.assertIn("bench", stats)
        self.assertIn("Idle", stats)   # no session captures traffic
        self.assertNotIn("Corellium", self.live)
        self.assertNotIn('class="dyng-split"', self.live)
        self.assertRegex(self.live, r'<div class="ae-overlay" id="dyng-preflight-ov" hidden(?:="")?>')

    def test_devices_table_omits_start_session_action_button(self):
        table = re.search(r'<table [^>]*id="dyng-devices".*?</table>', self.pool_devices, re.S).group(0)
        self.assertNotIn("data-start", table)
        self.assertNotIn("Start session", table)
        self.assertIn("Needs attention", table)

    def test_preflight_panel_marks_checks_for_the_selected_device(self):
        panel = re.search(r'<aside [^>]*id="dyng-preflight".*?</aside>', self.live, re.S).group(0)
        self.assertIn("Preflight · Fake device", panel)
        # adb, root, frida, Malimite Agent, ABI
        self.assertEqual(re.findall(r'<li class="(ok|warn|unk)"', panel), ["ok", "ok", "ok", "ok", "ok"])
        self.assertIn("Malimite Agent 0.2.0", panel)
        self.assertIn("frida-server 16.5.1 running", panel)
        self.assertIn("ABI x86_64", panel)

    def test_token_command_is_one_line_with_every_variable_and_no_key_value(self):
        html = (Path(__file__).resolve().parents[1] / "index.html").read_text(encoding="utf-8")
        fn = re.search(r"async function dynNewToken\(\) \{.*?\n\}", html, re.S).group(0)
        cmd = re.search(r"const cmd = (.*?);\n", fn, re.S).group(1)
        for var in ("MALIMITE_WEB_URL=", "MALIMITE_RUNNER_TOKEN=", "MALIMITE_FRIDA_SERVER=",
                    "MALIMITE_API_KEY=YOUR_API_KEY"):
            self.assertIn(var, cmd)
        self.assertNotIn("${apiKey()}", cmd)   # the key's value is never interpolated

    def test_launcher_preselects_the_probes_that_verify_open_findings(self):
        checked = re.search(r'<input type="radio" name="dyn-preset" value="([a-z]+)" checked', self.launcher)
        self.assertEqual(checked.group(1), "findings")
        ticked = set(re.findall(r'<input type="checkbox" name="dyn-probe" value="([^"]+)" checked', self.launcher))
        # The fixture's open rules (0232, 0221, 0212, 0324b, ...) are covered by the crypto and root probes only.
        self.assertEqual(ticked, {"android.crypto.cipher-trace", "android.detect.root-frida"})

    def test_launcher_plan_counts_verifiable_rules_and_waits_for_a_device(self):
        plan = re.search(r'<aside[^>]*id="dyn-plan".*?</aside>', self.launcher, re.S).group(0)
        self.assertIn("Session plan", plan)
        self.assertRegex(plan, r"\d+ of \d+ open rules? can be verified")
        start = re.search(r'<button [^>]*id="dyn-start"[^>]*>', plan).group(0)
        self.assertIn("disabled", start)   # no runner is connected in this test
        self.assertIn("#/config/advanced", self.launcher)
        self.assertNotIn("Create runner token", self.launcher)

    def test_launcher_offers_manual_and_guided_mode_with_manual_first(self):
        modes = re.findall(r'<input type="radio" name="dyn-mode" value="([a-z]+)"( checked)?', self.launcher)
        self.assertEqual(modes, [("manual", " checked"), ("guided", ""), ("automated", "")])
        auto_btn = re.search(r'<input type="radio" name="dyn-mode" value="automated"[^>]*><span>Automated</span>', self.launcher)
        self.assertIsNotNone(auto_btn)
        self.assertNotIn("disabled", auto_btn.group(0))
        self.assertIn('id="dyn-fsdiff"', self.launcher)
        self.assertIn('id="dyn-screenshots"', self.launcher)
        plan = re.search(r'<aside[^>]*id="dyn-plan".*?</aside>', self.launcher, re.S).group(0)
        self.assertIn("<dt>Mode</dt><dd>Manual</dd>", plan)

    def test_dynamic_tab_is_available_for_done_xapk_and_apk_only(self):
        html = (Path(__file__).resolve().parents[1] / "index.html").read_text(encoding="utf-8")
        fn = re.search(r"function dynamicAvailable\(detail\) \{.*?\}", html, re.S).group(0)
        self.assertIn(r"/\.(apk|xapk)$/i", fn)

    def test_launcher_offers_tunnel_capture_only_through_the_agent(self):
        tunnel = re.search(r'<input type="checkbox" id="dyn-tunnel"[^>]*>', self.launcher).group(0)
        self.assertIn("disabled", tunnel)  # the launcher fixture's device has no agent, and capture is off
        self.assertIn("Needs Malimite Agent on this device", self.launcher)
        self.assertIn("Without Malimite Agent this routes all traffic from the device", self.launcher)

    def test_verdicts_card_lists_each_rule_with_its_effective_verdict(self):
        card = re.search(r'<div class="card dyn-verdicts" id="dyn-verdicts">.*?</table>', self.launcher, re.S).group(0)
        rows = dict(re.findall(r'<tr data-rule="([^"]+)">(.*?)</tr>', card, re.S))
        self.assertEqual(set(rows), {"MASTG-TEST-0016", "MASTG-TEST-0232"})
        self.assertIn("REFUTED", rows["MASTG-TEST-0016"])
        self.assertIn("Overridden", rows["MASTG-TEST-0016"])
        self.assertNotIn("Overridden", rows["MASTG-TEST-0232"])
        self.assertIn("<td>2</td>", rows["MASTG-TEST-0232"])   # sessions count
        self.assertIn('aria-expanded="false"', rows["MASTG-TEST-0016"])

    def test_devices_table_shows_the_frida_client_state(self):
        table = re.search(r'<table [^>]*id="dyng-devices".*?</table>', self.pool_devices, re.S).group(0)
        row = lambda s: re.search(rf'<tr [^>]*data-device="r-br:agent:{s}".*?</tr>', table, re.S).group(0)
        self.assertIn("no frida-server", row("a-1"))
        self.assertIn("client missing", row("a-2"))
        self.assertIn("Turn on automatic install or add a venv under", row("a-2"))
        self.assertIn("17.28.0", row("a-3"))
        self.assertIn("client will be installed on first session", row("a-3"))

    def test_no_server_preflight_links_to_the_agent_with_a_qr_code_and_a_prompt_button(self):
        panel = re.search(r'<aside [^>]*id="dyng-preflight".*?</aside>', self.pool_devices, re.S).group(0)
        self.assertIn("it has no frida-server", panel)
        self.assertIn('href="malimite://frida"', panel)
        self.assertRegex(panel, r'<div class="dyn-frida-qr"[^>]*><svg')   # filled from /agents/frida-link
        self.assertIn("Send prompt to phone", panel)

    def test_launcher_blocks_start_without_a_frida_server(self):
        plan = re.search(r'<aside[^>]*id="dyn-plan".*?</aside>', self.blocked_launcher, re.S).group(0)
        self.assertIn("disabled", re.search(r'<button [^>]*id="dyn-start"[^>]*>', plan).group(0))
        self.assertIn("This device has no frida-server", plan)
        self.assertIn('href="malimite://frida"', plan)

    def test_launcher_picks_a_runnable_device_and_says_the_client_installs_first(self):
        checked = re.search(r'<input type="radio" name="dyn-dev" value="([^"]+)"[^>]*checked', self.pool_launcher)
        self.assertEqual(checked.group(1), "r-br:agent:a-3")
        plan = re.search(r'<aside[^>]*id="dyn-plan".*?</aside>', self.pool_launcher, re.S).group(0)
        self.assertIn("Frida client 17.28.0 will be installed first (~1 min)", plan)
        self.assertNotIn("disabled", re.search(r'<button [^>]*id="dyn-start"[^>]*>', plan).group(0))

    def test_a_verdicts_row_expands_to_its_history(self):
        card = re.search(r'<div class="card dyn-verdicts" id="dyn-verdicts">.*?</table>', self.verdicts, re.S).group(0)
        self.assertIn('aria-expanded="true"', card)
        self.assertIn("<strong>Override</strong> by api-key", card)
        self.assertIn("Session <span class=\"mono\">abcd1234</span>", card)


if __name__ == "__main__":
    unittest.main()
