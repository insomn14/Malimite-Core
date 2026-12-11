"""A scan's Dynamic tab with finished sessions, as headless Chrome renders it against the real web service: the
session results (mockup screen 4) and the session console under them. Skipped when no Chrome or Chromium is installed."""
import asyncio
import json
import re
import shutil
import sqlite3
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
from web.app.dynamic import store
from web.tests.test_ui_launcher import INDEX, _function
from web.tests.test_ui_vulnerabilities import BROWSER, SCAN, _free_port, _scan, render

PROBES = [{"id": "android.crypto.cipher-trace", "version": "1.1.0", "sha256": "x"},
          {"id": "android.storage.prefs-write", "version": "1.1.0", "sha256": "x"}]


def _seed(scan_dir: Path) -> None:
    """Session A (done, confirms 0232 with event 2) and session B (error, finalized later, INCONCLUSIVE)."""
    asyncio.run(store.ensure_dynamic_store(scan_dir))
    with sqlite3.connect(store.dynamic_db_path(scan_dir)) as c:
        for sid, state, t, err in (("a" * 32, "done", 1796500000, None), ("b" * 32, "error", 1796500600, "The app exited while starting.")):
            c.execute("INSERT INTO dyn_sessions (session_id, scan_id, device_label, platform, state, mode, package, probes_json, "
                      "options_json, consent_json, created_at, started_at, finished_at, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (sid, SCAN, "Pixel 7", "ANDROID", state, "manual", "io.malimite.lab.crypto", json.dumps(PROBES), "{}",
                       json.dumps({"accepted": True, "actor": "api-key:1234abcd", "ts": t, "scope_note": "ENG-2291"}),
                       t, t + 2, t + 726, err))
        c.execute("INSERT INTO dyn_events (session_id, seq, ts_ms, source, kind, probe_id, data_json) VALUES (?,?,?,?,?,?,?)",
                  ("a" * 32, 2, 1796500010000, "frida", "crypto.cipher.init", "android.crypto.cipher-trace@1.1.0",
                   json.dumps({"algorithm": "AES/ECB/PKCS5Padding"})))
        for sid, rule, verdict, ev in (("a" * 32, "MASTG-TEST-0232", "CONFIRMED", [2]), ("a" * 32, "MASTG-TEST-0221", "INCONCLUSIVE", []),
                                       ("b" * 32, "MASTG-TEST-0232", "INCONCLUSIVE", []), ("b" * 32, "MASTG-TEST-0221", "INCONCLUSIVE", [])):
            c.execute("INSERT INTO dyn_verdicts (session_id, rule_id, verdict, reason, evidence_refs_json, confidence) "
                      "VALUES (?,?,?,?,?,'HIGH')", (sid, rule, verdict, "r", json.dumps(ev)))


@unittest.skipUnless(BROWSER, "no Chrome or Chromium installed")
class DynamicResultsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        _scan(root / "scans")
        _seed(root / "scans" / SCAN)
        cls.patches = [patch.object(settings, "dynamic_enabled", True),
                       patch.object(settings, "scan_dir", root / "scans"),
                       patch.object(settings, "dynamic_runners_path", str(root / "runners.json")),
                       patch.object(settings, "api_key", "")]
        for p in cls.patches:
            p.start()
        port = _free_port()
        cls.server = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.time() + 10
        while not cls.server.started and time.time() < deadline:
            time.sleep(0.05)
        cls.dom = render(port, root / "chrome", f"scan/{SCAN}/dynamic")
        cls.launcher = render(port, root / "chrome-new", f"scan/{SCAN}/dynamic/new")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=10)
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def test_the_tab_opens_on_the_newest_session_with_the_list_on_the_left(self):
        cards = re.findall(r'<button type="button" class="dynr-s" data-sid="([ab]+)" aria-current="(true|false)"', self.dom)
        self.assertEqual(cards, [("b" * 32, "true"), ("a" * 32, "false")])
        self.assertIn("#2 · Pixel 7", self.dom)
        self.assertIn("2 inconclusive", self.dom)
        self.assertIn("1 confirmed · 1 inconclusive", self.dom)
        cmp_btn = re.search(r'<button type="button" class="btn btn-outline" id="dyn-compare-btn"[^>]*>Compare sessions</button>', self.dom)
        self.assertIsNotNone(cmp_btn)
        self.assertNotIn("disabled", cmp_btn.group(0))

    def test_the_error_session_says_so_and_points_at_the_deciding_session(self):
        detail = re.search(r'<div class="card dynr-detail" id="dyn-res-detail">.*?</table>', self.dom, re.S).group(0)
        self.assertIn("Session #2", detail)
        self.assertIn("authorized by api-key:1234abcd (ENG-2291)", detail)
        self.assertIn("This session ended in error: The app exited while starting.", detail)
        row = re.search(r'<tr><td class="mono">MASTG-TEST-0232</td>.*?</tr>', detail, re.S).group(0)
        self.assertIn("INCONCLUSIVE", row)
        self.assertIn("Scan verdict: CONFIRMED, from session #1", row)   # the error session hides nothing
        # A finding no probe of the session covers is NOT_TESTED, and every finding links to its review.
        self.assertRegex(detail, r'(?s)MASTG-TEST-9999</td>.*?NOT TESTED')
        tiles = dict((v, int(n)) for n, v in re.findall(r'<div class="dynr-tile"><b>(\d+)</b><span class="badge badge-dyn [^"]+"[^>]*>[^ ]+ ([A-Z ]+)</span>', detail))
        self.assertEqual((tiles["CONFIRMED"], tiles["INCONCLUSIVE"]), (0, 2))

    def test_the_console_has_planned_items_and_no_toggles(self):
        self.assertRegex(self.dom, r'<button type="button" role="tab" class="dyn-tab" id="dyn-view-logs"[^>]*>Logs <span class="tab-n" id="dyn-n-logs">0</span></button>')
        self.assertRegex(self.dom, r'id="dyn-agent-open"[^>]*onclick="dynConsoleAgent\(')
        self.assertNotIn('AI agent<span class="dyn-planned">', self.dom)
        probes = re.search(r'<div class="dynlc-body" id="dyn-side-probes">.*?</div></aside>', self.dom, re.S).group(0)
        self.assertNotIn('type="checkbox"', probes)
        self.assertIn("2 loaded · fixed", self.dom)

    def test_results_and_launcher_are_separate_views(self):
        self.assertNotIn('id="dyn-launch"', self.dom)
        self.assertIn('onclick="dynNewSession()"', self.dom)
        self.assertIn('id="dyn-launch"', self.launcher)
        self.assertNotIn('id="dyn-results"', self.launcher)
        self.assertNotIn('id="dyn-console"', self.launcher)
        crumb = re.search(r'<div class="dynl-crumb".*?</div>', self.launcher, re.S).group(0)
        self.assertIn(f'href="#/scan/{SCAN}/dynamic"', crumb)
        self.assertIn(">Cancel</a>", crumb)

    def test_a_finalized_error_session_keeps_its_results_and_ended_sessions_have_no_controls(self):
        self.assertNotIn('class="dynr-fail"', self.dom)   # session B recorded nothing, but it was finalized
        self.assertRegex(self.dom, r'<div class="dync-ctl" role="group" aria-label="Session controls" hidden=""')

    def test_scan_dynamic_submenu_separates_sessions_console_verdicts_and_agent(self):
        self.assertIn('id="dyns-tabs"', self.dom)
        for tid in ("dyns-tab-sessions", "dyns-tab-console", "dyns-tab-verdicts", "dyns-tab-agent"):
            self.assertIn(f'id="{tid}"', self.dom)
        self.assertRegex(self.dom, r'<section class="dyn-results" id="dyn-results"(?![^>]*\bhidden\b)')
        for pid in ("dyn-console", "dyn-verdicts", "dyn-agent-card"):
            self.assertRegex(self.dom, rf'id="{pid}"[^>]*\bhidden\b')

    def test_sessions_and_verdicts_render_pagination_containers(self):
        self.assertIn('id="dyn-sess-pager"', self.dom)
        self.assertIn('id="dyn-sess-q"', self.dom)
        self.assertIn('id="dyn-res-pager"', self.dom)
        self.assertIn('id="dyn-res-q"', self.dom)
        self.assertIn('id="dyn-verd-pager"', self.dom)

    def test_timeline_and_traffic_render_sort_controls(self):
        for cid in ("dyn-ev-sort", "dyn-ev-dir", "dyn-flow-sort", "dyn-flow-dir", "dyn-reattach"):
            self.assertIn(f'id="{cid}"', self.dom)

    def test_probes_switches_and_docked_ai_side_panel_dom(self):
        probes = re.search(r'<div class="dynlc-body" id="dyn-side-probes">.*?</div></aside>', self.dom, re.S).group(0)
        self.assertIn("dynp-sw is-on", probes)
        self.assertIn('id="dyn-side-ai"', self.dom)
        self.assertRegex(self.dom, r'id="dyn-side-ai"[^>]*\bhidden\b')


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TrafficInspectorTests(unittest.TestCase):
    def _eval(self, body_js: str) -> dict:
        src = INDEX.read_text(encoding="utf-8")
        def _extract(name: str) -> str:
            code = _function(src, name)
            return f"async {code}" if f"async function {name}(" in src else code
        fns = "\n\n".join(
            _extract(name)
            for name in (
                "esc",
                "escAttr",
                "dynFlowHeaderText",
                "dynIsHdrRevealed",
                "dynHasRawLoaded",
                "dynEnsureFlowSecrets",
                "dynToggleHdrReveal",
                "dynToggleFlowReveal",
                "dynFormatBody",
                "dynFlowRawReq",
                "dynFlowRawResp",
                "dynFlowCurl",
                "dynBurpHeadersTable",
                "dynRenderFlowPane",
                "dynRenderFlowDetail",
                "dynSortDirLabel",
                "dynCompareFlows",
                "dynCompareEvents",
                "dynSessFiltered",
                "dynResFiltered",
            )
        )
        script = f"""
const box = {{ innerHTML: '' }};
const document = {{ getElementById: (id) => (id === 'dyn-flow-detail' ? box : null) }};
const dynView = {{ scanId: 'scan-1', sid: 's1', flowPane: 'split', flowFmt: 'pretty', flowDetail: null, flowReveal: false, revealedHdrs: new Set() }};
const api = async () => ({{}});
const ico = n => `<svg data-ico="${{n}}"></svg>`;
{fns}
{body_js}
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_burp_split_and_raw_render_request_and_response_bodies(self):
        out = self._eval("""
const flow = {
  flow_id: 'f1',
  scheme: 'https',
  host: 'api.example.com',
  port: 443,
  path: '/v1/login',
  query: 'ref=app',
  method: 'POST',
  status: 200,
  size_req: 42,
  size_resp: 55,
  app_owned: true,
  req_headers: {'Content-Type': 'application/json', 'Authorization': {len: 20, sha256_8: 'abcd1234'}},
  resp_headers: {'Content-Type': 'application/json'},
  req_body: {size: 42, sha256_8: '11112222', preview: '{"user":"alice","password":"<redacted>"}', redacted: true, truncated: false, binary: false, content_type: 'application/json'},
  resp_body: {size: 55, sha256_8: '33334444', preview: '{"ok":true,"token":"<redacted>"}', redacted: true, truncated: false, binary: false, content_type: 'application/json'}
};
dynRenderFlowDetail('scan-1', flow);
const splitHtml = box.innerHTML;
dynView.flowPane = 'req';
dynRenderFlowDetail('scan-1', flow);
const reqOnlyHtml = box.innerHTML;
dynView.flowPane = 'resp';
dynView.flowFmt = 'raw';
dynRenderFlowDetail('scan-1', flow);
const respRawHtml = box.innerHTML;
const bin = dynFormatBody({size: 512, sha256_8: 'deadbeef', preview: null, binary: true, content_type: 'image/png'});
const legacy = dynFormatBody({size: 120, sha256_8: 'cafebabe'});
console.log(JSON.stringify({splitHtml, reqOnlyHtml, respRawHtml, bin, legacy}));
""")
        split = out["splitHtml"]
        self.assertIn("dyn-burp-grid is-split", split)
        self.assertIn("Split (Req | Resp)", split)
        self.assertIn("Copy cURL", split)
        self.assertIn("Triage with AI", split)
        self.assertIn('"user": "alice"', split)
        self.assertIn('"ok": true', split)
        self.assertIn(">redacted<", split)
        self.assertIn("sha256:abcd1234", split)

        req_only = out["reqOnlyHtml"]
        self.assertNotIn("dyn-burp-grid is-split", req_only)
        self.assertIn("dyn-flow-body-req", req_only)
        self.assertNotIn("dyn-flow-body-resp", req_only)

        resp_raw = out["respRawHtml"]
        self.assertIn("HTTP/1.1 200", resp_raw)
        self.assertIn("Content-Type: application/json", resp_raw)
        self.assertIn('"token": "&lt;redacted&gt;"', resp_raw)

        self.assertEqual(out["bin"]["kind"], "binary")
        self.assertIn("image/png", out["bin"]["note"])
        self.assertEqual(out["legacy"]["kind"], "legacy")
        self.assertIn("120 B", out["legacy"]["note"])

    def test_timeline_and_traffic_sorting_and_reverse_order(self):
        out = self._eval("""
const flows = [
  {flow_id: 'f1', ts_ms: 1000, seq: 1, method: 'POST', host: 'z.example.com', path: '/b', status: 500, size_resp: 50},
  {flow_id: 'f2', ts_ms: 3000, seq: 2, method: 'GET', host: 'a.example.com', path: '/a', status: 200, size_resp: 900},
  {flow_id: 'f3', ts_ms: 2000, seq: 3, method: 'DELETE', host: 'm.example.com', path: '/c', status: null, size_resp: 10}
];
const events = [
  {seq: 1, ts_ms: 1000, source: 'runner', kind: 'runner.progress'},
  {seq: 2, ts_ms: 3000, source: 'frida', kind: 'crypto.cipher.init'},
  {seq: 3, ts_ms: 2000, source: 'mitm', kind: 'net.http'}
];
const ids = (arr, by, dir, cmp) => [...arr].sort((a, b) => cmp(a, b, by, dir)).map(x => x.flow_id ?? x.seq);
console.log(JSON.stringify({
  fTimeAsc: ids(flows, 'time', 'asc', dynCompareFlows),
  fTimeDesc: ids(flows, 'time', 'desc', dynCompareFlows),
  fStatusAsc: ids(flows, 'status', 'asc', dynCompareFlows),
  fSizeDesc: ids(flows, 'size', 'desc', dynCompareFlows),
  fHostAsc: ids(flows, 'host', 'asc', dynCompareFlows),
  eTimeAsc: ids(events, 'time', 'asc', dynCompareEvents),
  eTimeDesc: ids(events, 'time', 'desc', dynCompareEvents),
  eKindAsc: ids(events, 'kind', 'asc', dynCompareEvents),
  eSrcDesc: ids(events, 'src', 'desc', dynCompareEvents),
  labels: [
    dynSortDirLabel('time', 'asc'),
    dynSortDirLabel('time', 'desc'),
    dynSortDirLabel('size', 'desc'),
    dynSortDirLabel('status', 'asc')
  ]
}));
""")
        self.assertEqual(out["fTimeAsc"], ["f1", "f3", "f2"])
        self.assertEqual(out["fTimeDesc"], ["f2", "f3", "f1"])
        self.assertEqual(out["fStatusAsc"], ["f2", "f1", "f3"])
        self.assertEqual(out["fSizeDesc"], ["f2", "f1", "f3"])
        self.assertEqual(out["fHostAsc"], ["f2", "f3", "f1"])
        self.assertEqual(out["eTimeAsc"], [1, 3, 2])
        self.assertEqual(out["eTimeDesc"], [2, 3, 1])
        self.assertEqual(out["eKindAsc"], [2, 3, 1])
        self.assertEqual(out["eSrcDesc"], [1, 3, 2])
        self.assertEqual(out["labels"], ["↑ Oldest", "↓ Newest", "↓ Largest", "↑ 1xx–5xx"])

    def test_masked_headers_hidden_by_default_and_toggle_reveal(self):
        out = self._eval("""
(async () => {
  const flow = {
    flow_id: 'f_auth',
    scheme: 'https',
    host: 'api.example.com',
    port: 443,
    path: '/me',
    query: '',
    method: 'GET',
    status: 200,
    size_req: 0,
    size_resp: 2,
    can_reveal: true,
    req_headers: {'authorization': {len: 21, sha256_8: 'abcd1234', preview_masked: '********', raw: 'Bearer secret-jwt-123'}},
    resp_headers: {},
    req_body: null,
    resp_body: {size: 2, preview: '{}', sha256_8: '11112222'}
  };
  dynView.flowDetail = flow;
  dynRenderFlowDetail('scan-1', flow);
  const defaultHtml = box.innerHTML;
  await dynToggleHdrReveal('req', 'authorization');
  const unhiddenHtml = box.innerHTML;
  await dynToggleHdrReveal('req', 'authorization');
  const rehiddenHtml = box.innerHTML;
  dynView.flowDetail = {
    ...flow,
    can_reveal: false,
    req_headers: {'authorization': {len: 21, sha256_8: 'abcd1234', preview_masked: '********'}}
  };
  await dynToggleHdrReveal('req', 'authorization');
  const legacyHintHtml = box.innerHTML;
  console.log(JSON.stringify({defaultHtml, unhiddenHtml, rehiddenHtml, legacyHintHtml}));
})();
""")
        self.assertIn("********", out["defaultHtml"])
        self.assertIn(">Unhide<", out["defaultHtml"])
        self.assertIn("Unhide secrets", out["defaultHtml"])
        self.assertNotIn("Bearer secret-jwt-123", out["defaultHtml"])

        self.assertIn("Bearer secret-jwt-123", out["unhiddenHtml"])
        self.assertIn(">Hide<", out["unhiddenHtml"])

        self.assertIn("********", out["rehiddenHtml"])
        self.assertNotIn("Bearer secret-jwt-123", out["rehiddenHtml"])

        self.assertIn("Capture raw secret values", out["legacyHintHtml"])

    def test_session_list_and_results_table_search_filters(self):
        src = INDEX.read_text(encoding="utf-8")
        fns = "\n\n".join(
            _function(src, name)
            for name in ("dynSessFiltered", "dynResFiltered")
        )
        script = f"""
const dynView = {{
  sessQ: '', resQ: '', resF: 'all',
  sessions: [
    {{session_id: 'aaaa1111', device_label: 'Pixel 7', package: 'com.alpha', state: 'done', mode: 'manual', consent: {{scope_note: 'ENG-1'}}}},
    {{session_id: 'bbbb2222', device_label: 'Xiaomi 16', package: 'com.krom.staging', state: 'paused', mode: 'guided', consent: {{scope_note: 'PIN-9'}}}}
  ],
  hist: {{rules: [{{rule_id: 'MASTG-TEST-0232', effective: 'CONFIRMED'}}]}}
}};
const dynLaunch = {{
  titles: new Map([
    ['MASTG-TEST-0221', 'Weak AES ECB cipher'],
    ['MASTG-TEST-0232', 'Cleartext HTTP traffic'],
    ['MASTG-TEST-9999', 'Unencrypted SharedPreferences']
  ]),
  sev: new Map([
    ['MASTG-TEST-0221', 'HIGH'],
    ['MASTG-TEST-0232', 'MEDIUM'],
    ['MASTG-TEST-9999', 'LOW']
  ])
}};
const dynSessNo = sid => (sid === 'aaaa1111' ? 1 : 2);
const dynVerdictName = v => ({{CONFIRMED:'Confirmed', INCONCLUSIVE:'Inconclusive', NOT_TESTED:'Not tested'}}[v] || v);
{fns}
const rows = [
  {{rule: 'MASTG-TEST-0221', verdict: 'CONFIRMED', v: {{evidence: [{{seq:1}}, {{seq:2}}]}}}},
  {{rule: 'MASTG-TEST-0232', verdict: 'INCONCLUSIVE', v: {{evidence: []}}}},
  {{rule: 'MASTG-TEST-9999', verdict: 'NOT_TESTED', v: null}}
];
dynView.sessQ = 'xiaomi';
const sByDev = dynSessFiltered(dynView.sessions).map(s => s.session_id);
dynView.sessQ = '#1';
const sByNum = dynSessFiltered(dynView.sessions).map(s => s.session_id);
dynView.resQ = 'cleartext';
const rByTitle = dynResFiltered(rows).map(r => r.rule);
dynView.resQ = 'HIGH';
const rBySev = dynResFiltered(rows).map(r => r.rule);
dynView.resQ = '2 events';
const rByEv = dynResFiltered(rows).map(r => r.rule);
dynView.resQ = '0232';
const rByRule = dynResFiltered(rows).map(r => r.rule);
console.log(JSON.stringify({{sByDev, sByNum, rByTitle, rBySev, rByEv, rByRule}}));
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["sByDev"], ["bbbb2222"])
        self.assertEqual(out["sByNum"], ["aaaa1111"])
        self.assertEqual(out["rByTitle"], ["MASTG-TEST-0232"])
        self.assertEqual(out["rBySev"], ["MASTG-TEST-0221"])
        self.assertEqual(out["rByEv"], ["MASTG-TEST-0221"])
        self.assertEqual(out["rByRule"], ["MASTG-TEST-0232"])

    def test_docked_ai_side_panel_and_probe_filter_transitions(self):
        src = INDEX.read_text(encoding="utf-8")
        # Extract dynFilterProbe, dynEvMatches, and dynToggleAiSide/dynConsoleAgent to verify JS state transitions in node.
        idx = src.find("function dynAgentModeKey()")
        end = src.find("function dynFlowAskAi(", idx)
        fns = src[idx:end]
        idx_f = src.find("function dynEvMatches(e)")
        end_f = src.find("// One line per event", idx_f)
        match_fn = src[idx_f:end_f]
        script = f"""
const dynView = {{scanId: 's1', sid: 'sess1', aiOpen: false, probeFilter: null, filter: '', src: 'all', only: false, agentInfo: {{mode: 'ask', budget: {{actions_used: 2, max_actions: 40, minutes_used: 1, max_minutes: 15}}}}, session: {{session_id: 'sess1', agent_mode: 'ask'}}, detail: {{id: 's1', state: 'done'}}}};
const dynLaunch = {{package: 'com.alpha', file: 'app.apk', openRules: new Set()}};
const chatState = {{}};
const DYN_AGENT_MODES = [['plan','Plan'],['ask','Ask'],['accept','Accept edits'],['bypass','Bypass']];
const chatSt = id => chatState[id] || (chatState[id] = {{}});
const esc = s => String(s ?? '');
const dynSessNo = () => 1;
let mounted = 0, wentTab = null;
const mkEl = (extra = {{}}) => {{
  const s = new Set();
  return {{hidden: true, innerHTML: '', textContent: '', attrs: {{}}, classes: s, querySelector: () => null, setAttribute(k, v) {{ this.attrs[k] = v; }}, classList: {{toggle(k, v) {{ v ? s.add(k) : s.delete(k); }}, add(k) {{ s.add(k); }}}}, ...extra}};
}};
const els = {{
  'dyn-workbench': mkEl(),
  'dyn-side-ai': mkEl(),
  'dyn-ai-chat-host': mkEl(),
  'dyn-agent-open': mkEl(),
  'dyn-agent-mode-pill': mkEl(),
  'dyn-ai-mode-badge': mkEl(),
  'dyn-ai-meta': mkEl(),
  'app': mkEl(),
}};
const document = {{getElementById: id => els[id] || null}};
const mountAssistantChat = async () => {{ mounted++; }};
const goTab = (id, tab) => {{ wentTab = tab; }};
const dynProbeRules = () => [];
{fns}
{match_fn}
dynConsoleAgent('s1');
const afterOpen = {{aiOpen: dynView.aiOpen, hidden: els['dyn-side-ai'].hidden, mounted, wentTab, hasPrefill: !!chatSt('s1').prefill, pill: els['dyn-agent-mode-pill'].textContent}};
dynConsoleAgent('s1', 'Triage flow #9');
const afterFlowAsk = {{aiOpen: dynView.aiOpen, prefill: chatSt('s1').prefill}};
dynConsoleAgent('s1');
const afterClose = {{aiOpen: dynView.aiOpen, hidden: els['dyn-side-ai'].hidden}};
dynView.probeFilter = 'p.a';
const mA = dynEvMatches({{kind: 'x', source: 'frida', probe_id: 'p.a@1.0.0'}});
const mB = dynEvMatches({{kind: 'x', source: 'frida', probe_id: 'p.b@1.0.0'}});
console.log(JSON.stringify({{afterOpen, afterFlowAsk, afterClose, mA, mB}}));
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["afterOpen"]["aiOpen"])
        self.assertFalse(out["afterOpen"]["hidden"])
        self.assertEqual(out["afterOpen"]["mounted"], 1)
        self.assertIsNone(out["afterOpen"]["wentTab"])
        self.assertTrue(out["afterOpen"]["hasPrefill"])
        self.assertEqual(out["afterOpen"]["pill"], "Ask")
        self.assertTrue(out["afterFlowAsk"]["aiOpen"])
        self.assertEqual(out["afterFlowAsk"]["prefill"], "Triage flow #9")
        self.assertFalse(out["afterClose"]["aiOpen"])
        self.assertTrue(out["afterClose"]["hidden"])
        self.assertTrue(out["mA"])
        self.assertFalse(out["mB"])

    def test_composer_stays_editable_and_queues_followups_while_busy(self):
        src = INDEX.read_text(encoding="utf-8")
        self.assertIn("$in.disabled = false;", src)
        self.assertNotIn("$in.disabled = b;", src)
        mount_fn = _function(src, "mountAssistantChat")
        chat_st_fn = _function(src, "chatSt")
        self.assertIn("enqueuePrompt(", mount_fn)
        self.assertIn("drainQueue(", mount_fn)
        self.assertIn("st.queued", mount_fn)
        script = f"""
{chat_st_fn}
const chatState = {{}};
const st = chatSt('scan-1');
const hasFields = Array.isArray(st.queued) && st.draft === '' && st.stoppedByUser === false;
console.log(JSON.stringify({{hasFields}}));
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["hasFields"])

    def test_frida_probe_draft_shortcuts_and_review_link_exist(self):
        src = INDEX.read_text(encoding="utf-8")
        self.assertIn("cmd: '/probe'", src)
        self.assertIn("Draft Frida probe", src)
        self.assertIn("dynOpenProbeDrafts", src)
        self.assertIn("Review &amp; approve in Probe drafts", src)
        self.assertNotIn('onclick="dyngProposeWithAi()"', src)
        self.assertNotIn("New custom probe", src)
        self.assertIn("dynToggleProbe(", src)
        self.assertIn("dynEnableApprovedInLive(", src)
        self.assertIn("active · live", src)

    def test_session_meta_and_reclick_detail_toggle(self):
        src = INDEX.read_text(encoding="utf-8")
        self.assertIn(".dyn-pane-split:not(.has-det)>.dyn-pane-det{display:none}", src)
        self.assertIn('id="chat-session-btn"', src)
        self.assertIn('id="chat-session-menu"', src)
        for pid in ("chat-provider-btn", "chat-model-select-btn", "chat-agent-def-btn", "chat-agent-mode-btn", "chat-comp-menu"):
            self.assertIn(f'id="{pid}"', src)
        self.assertIn("window.syncChatPickers", src)
        fns = "\n\n".join([
            _function(src, "esc"),
            _function(src, "escAttr"),
            _function(src, "chatSessionMeta"),
            _function(src, "dynSelectEvent"),
            _function(src, "dynSelectLog"),
            f"async {_function(src, 'dynFlowOpen')}",
        ])
        script = f"""
const splitClasses = {{
  ev: new Set(),
  flow: new Set(),
}};
const makeSplit = (key) => ({{
  classList: {{
    toggle(cls, on) {{ on ? splitClasses[key].add(cls) : splitClasses[key].delete(cls); }}
  }}
}});
const evBox = {{ innerHTML: '', closest: () => makeSplit('ev') }};
const flowBox = {{ innerHTML: '', closest: () => makeSplit('flow') }};
const document = {{
  getElementById: (id) => id === 'dyn-ev-detail' ? evBox : id === 'dyn-flow-detail' ? flowBox : null,
  querySelectorAll: () => [],
}};
const dynView = {{
  scanId: 'scan-1', sid: 's1', sel: null, flowSel: null, flowDetail: null,
  flowReveal: false, revealedHdrs: new Set(), logSel: null, follow: false
}};
const dynSetFollow = () => {{}};
let renderedEv = 0, renderedFlow = 0, renderedLogs = 0;
const dynRenderDetail = () => {{ renderedEv++; evBox.closest().classList.toggle('has-det', !!dynView.sel); }};
const dynRenderFlows = () => {{ renderedFlow++; }};
const dynRenderFlowDetail = (id, f) => {{ flowBox.closest().classList.toggle('has-det', !!f); }};
const dynRenderLogs = () => {{ renderedLogs++; }};
const dynFlowEvidence = () => {{}};
const calls = [];
const api = async (p) => {{ calls.push(p); return {{ flow_id: 'f1', scheme: 'https', host: 'api.example.com', port: 443, path: '/', method: 'GET', status: 200 }}; }};
{fns}
(async () => {{
  const m1 = chatSessionMeta('[dynamic session 4b36882b27ca4d9badc97bf840e70b03 · flow 5d0');
  const m2 = chatSessionMeta('[finding #229] MASTG-TEST-0316');
  const ev = {{ seq: 599, kind: 'storage.file.write' }};
  dynSelectEvent(ev);
  const evOpen = dynView.sel === ev && splitClasses.ev.has('has-det');
  dynSelectEvent(ev);
  const evClosed = dynView.sel === null && !splitClasses.ev.has('has-det');
  await dynFlowOpen('scan-1', 'f1');
  const flowOpen = dynView.flowSel === 'f1' && splitClasses.flow.has('has-det') && !dynView.flowReveal;
  await dynFlowOpen('scan-1', 'f1');
  const flowClosed = dynView.flowSel === null && dynView.flowDetail === null && !splitClasses.flow.has('has-det');
  dynView.session = {{ capture_raw_secrets: true }};
  await dynFlowOpen('scan-1', 'f2');
  const rawAutoReveal = dynView.flowReveal === true && calls[calls.length - 1].endsWith('/flows/f2?reveal=true');
  dynSelectLog(42);
  const logOpen = dynView.logSel === 42;
  dynSelectLog(42);
  const logClosed = dynView.logSel === null;
  console.log(JSON.stringify({{ m1, m2, evOpen, evClosed, flowOpen, flowClosed, rawAutoReveal, logOpen, logClosed }}));
}})();
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["m1"]["tag"], "Dynamic")
        self.assertEqual(out["m1"]["shortId"], "4b36882b")
        self.assertEqual(out["m1"]["label"], "flow 5d0")
        self.assertEqual(out["m2"]["tag"], "Finding #229")
        self.assertTrue(out["evOpen"])
        self.assertTrue(out["evClosed"])
        self.assertTrue(out["flowOpen"])
        self.assertTrue(out["flowClosed"])
        self.assertTrue(out["rawAutoReveal"])
        self.assertTrue(out["logOpen"])
        self.assertTrue(out["logClosed"])

    def test_logs_can_toggle_between_oldest_and_newest_first(self):
        src = INDEX.read_text(encoding="utf-8")
        fns = "\n\n".join([
            _function(src, "esc"),
            _function(src, "escAttr"),
            _function(src, "dynSortDirLabel"),
            _function(src, "dynFlipLogDir"),
            _function(src, "dynRenderLogs"),
        ])
        script = f"""
const els = {{
  'dyn-logs': {{ innerHTML: '', scrollTop: 0, scrollHeight: 500 }},
  'dyn-log-dir': {{ textContent: '' }},
  'dyn-log-count': {{ textContent: '' }},
  'dyn-log-detail': {{ innerHTML: '' }},
}};
const document = {{ getElementById: (id) => els[id] || null }};
const dynTimeMs = ms => String(ms);
const dynTime = ms => String(ms);
const ico = n => '';
const DYN_EV_CAP = 400;
const dynView = {{
  events: [
    {{ seq: 1, ts_ms: 1000, source: 'logcat', kind: 'log.line', data: {{ level: 'I', tag: 'First', message: 'oldest' }} }},
    {{ seq: 2, ts_ms: 2000, source: 'logcat', kind: 'log.line', data: {{ level: 'I', tag: 'Second', message: 'newest' }} }},
  ],
  logQ: '', logLvl: 'all', logSel: null, logDir: 'asc', follow: true, session: {{ capture_logcat: true }},
}};
{fns}
dynRenderLogs();
const ascPos = {{
  firstIdx: els['dyn-logs'].innerHTML.indexOf('First'),
  secondIdx: els['dyn-logs'].innerHTML.indexOf('Second'),
  label: els['dyn-log-dir'].textContent,
  scroll: els['dyn-logs'].scrollTop,
}};
dynFlipLogDir();
const descPos = {{
  firstIdx: els['dyn-logs'].innerHTML.indexOf('First'),
  secondIdx: els['dyn-logs'].innerHTML.indexOf('Second'),
  label: els['dyn-log-dir'].textContent,
  scroll: els['dyn-logs'].scrollTop,
}};
console.log(JSON.stringify({{ ascPos, descPos }}));
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertLess(out["ascPos"]["firstIdx"], out["ascPos"]["secondIdx"])
        self.assertEqual(out["ascPos"]["label"], "↑ Oldest")
        self.assertEqual(out["ascPos"]["scroll"], 500)
        self.assertGreater(out["descPos"]["firstIdx"], out["descPos"]["secondIdx"])
        self.assertEqual(out["descPos"]["label"], "↓ Newest")
        self.assertEqual(out["descPos"]["scroll"], 0)

    def test_repeater_draft_builds_replays_and_updates_history(self):
        src = INDEX.read_text(encoding="utf-8")
        fns = "\n\n".join([
            _function(src, "esc"),
            _function(src, "escAttr"),
            _function(src, "dynHasRawLoaded"),
            f"async {_function(src, 'dynEnsureFlowSecrets')}",
            _function(src, "dynBurpHeadersTable"),
            _function(src, "dynIsHdrRevealed"),
            _function(src, "dynRepBuildDraft"),
            _function(src, "dynRepEnsureDraft"),
            _function(src, "dynRepParseHeaders"),
            _function(src, "dynRepSyncField"),
            _function(src, "dynRepCurl"),
            f"async {_function(src, 'dynOpenRepeater')}",
            _function(src, "dynRepeaterReset"),
            _function(src, "dynRepeaterSelectAttempt"),
            f"async {_function(src, 'dynRepeaterSend')}",
            _function(src, "dynRenderRepeaterPane"),
            _function(src, "dynRenderFlowDetail"),
        ])
        script = f"""
const box = {{ innerHTML: '', closest: () => null }};
const elems = {{ 'dyn-flow-detail': box }};
const document = {{ getElementById: (id) => elems[id] || null }};
const ico = n => '';
const dynFlowCurl = () => 'curl';
const dynRenderFlowPane = () => '';
const dynView = {{ scanId: 'scan-1', sid: 's1', flowPane: 'split', flowFmt: 'pretty', flowDetail: {{
  flow_id: 'f1', scheme: 'https', host: 'api.example.com', port: 443, path: '/v1/login', query: 'v=1',
  method: 'POST', status: 200,
  req_headers: {{ 'authorization': {{ len: 10, sha256_8: '1234', preview_masked: '****', raw: 'Bearer tok' }}, 'content-type': 'application/json' }},
  resp_headers: {{}},
  req_body: {{ size: 12, preview: '{{"a":1}}' }},
  resp_body: {{ size: 2 }},
}}, flowReveal: true, revealedHdrs: new Set(), repDrafts: {{}} }};
const posted = [];
const api = async (path, opts) => {{
  posted.push({{ path, body: JSON.parse(opts.body) }});
  return {{ ok: true, method: 'POST', url: 'https://api.example.com/v1/login?v=2', status: 201, reason: 'Created', elapsed_ms: 42, headers: {{ 'content-type': 'application/json' }}, body: '{{"replayed":true}}', binary: false, size: 17, truncated: false }};
}};
{fns}
(async () => {{
  await dynOpenRepeater('scan-1');
  const openPane = dynView.flowPane;
  const initHtml = box.innerHTML;
  dynRepSyncField('f1', 'url', 'https://api.example.com/v1/login?v=2');
  await dynRepeaterSend('scan-1', 'f1');
  const afterHtml = box.innerHTML;
  console.log(JSON.stringify({{ openPane, initHasTok: initHtml.includes('Bearer tok'), posted, afterHasResp: afterHtml.includes('replayed') && afterHtml.includes('42 ms'), histLen: dynView.repDrafts.f1.history.length }}));
}})();
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["openPane"], "repeater")
        self.assertTrue(out["initHasTok"])
        self.assertTrue(out["posted"][0]["path"].endswith("/sessions/s1/repeater"))
        self.assertEqual(out["posted"][0]["body"]["headers"]["authorization"], "Bearer tok")
        self.assertTrue(out["afterHasResp"])
        self.assertEqual(out["histLen"], 1)

    def test_compare_sessions_modal_invokes_onOpen_and_fetches_diff(self):
        src = INDEX.read_text(encoding="utf-8")
        self.assertIn("if (typeof o.onOpen === 'function') o.onOpen(ov);", src)
        fns = "\n\n".join([
            _function(src, "esc"),
            _function(src, "escAttr"),
            _function(src, "dynSessNo"),
            f"async {_function(src, 'dynOpenCompare')}",
        ])
        script = f"""
let opened = false;
const els = {{
  '#dyn-cmp-a': {{ value: 's1', addEventListener() {{}} }},
  '#dyn-cmp-b': {{ value: 's2', addEventListener() {{}} }},
  '#dyn-cmp-body': {{ innerHTML: '' }},
}};
const ov = {{
  querySelector: s => els[s] || null,
  querySelectorAll: () => [els['#dyn-cmp-a'], els['#dyn-cmp-b']],
}};
const uiDialog = async (o) => {{
  if (typeof o.onOpen === 'function') {{ opened = true; await o.onOpen(ov); }}
}};
const dynView = {{
  scanId: 'scan-1',
  sessions: [
    {{ session_id: 's2', mode: 'manual', device_label: 'Phone', state: 'done' }},
    {{ session_id: 's1', mode: 'manual', device_label: 'Phone', state: 'aborted' }},
  ],
}};
const apiCalls = [];
const api = async (u) => {{
  apiCalls.push(u);
  return {{
    summary: {{ total_rules: 2, confirmed_new: 1, resolved: 0 }},
    verdict_diff: [{{ rule_id: 'MASTG-TEST-0232', verdict_a: null, verdict_b: 'CONFIRMED', change: 'confirmed_new' }}],
    endpoints: {{ added_in_b: ['GET https://api.example.com/v1/me'], removed_from_a: [] }},
  }};
}};
{fns}
(async () => {{
  await dynOpenCompare('scan-1');
  await new Promise(r => setTimeout(r, 10));
  console.log(JSON.stringify({{ opened, apiCalls, body: els['#dyn-cmp-body'].innerHTML }}));
}})();
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["opened"])
        self.assertEqual(out["apiCalls"], ["/scans/scan-1/dynamic/compare?a=s1&b=s2"])
        self.assertIn("MASTG-TEST-0232", out["body"])
        self.assertIn("CONFIRMED", out["body"])
        self.assertIn("api.example.com/v1/me", out["body"])

    def test_live_console_keeps_ai_panel_docked_on_right_down_to_780px(self):
        src = INDEX.read_text(encoding="utf-8")
        self.assertIn(".dynlc.has-ai>.dynlc-ai{grid-column:2;grid-row:1 / span 2}", src)
        self.assertNotIn("@container (max-width:1240px){.dynlc.has-ai{grid-template-columns:240px minmax(0,1fr)}.dynlc.has-ai>.dynlc-ai{grid-column:1/-1", src)

    def test_wide_view_keeps_full_width_under_1150px_container(self):
        src = INDEX.read_text(encoding="utf-8")
        self.assertIn(".dynlc.is-wide,.dynlc.is-wide:not(.has-ai){grid-template-columns:minmax(0,1fr)}", src)
        self.assertIn("@container (max-width:1150px){.dynlc:not(.has-ai):not(.is-wide){grid-template-columns:230px minmax(0,1fr)}.dynlc:not(.has-ai):not(.is-wide)>.dynlc-rules{grid-column:1/-1}}", src)
        self.assertNotIn("@container (max-width:1150px){.dynlc:not(.has-ai){", src)

    def test_human_readable_audit_log_helpers_filter_and_pagination(self):
        src = INDEX.read_text(encoding="utf-8")
        fns = "\n\n".join([
            _function(src, "esc"),
            _function(src, "escAttr"),
            src[src.index("const DYN_AGENT_MODES ="):src.index("function dynAgentCard")],
            src[src.index("const DYN_TOOL_TITLES ="):src.index("async function dynAgentLoad")],
        ])
        script = f"""
const wrapChips = [];
const countEl = {{ textContent: '' }};
const bodyEl = {{ innerHTML: '' }};
const wrapEl = {{ querySelectorAll: () => [] }};
const document = {{
  getElementById: (id) => id === 'dyn-audit-wrap' ? wrapEl : id === 'dyn-audit-count' ? countEl : id === 'dyn-audit-body' ? bodyEl : null,
}};
const dynView = {{
  auditState: {{
    filter: 'all', q: '', page: 1,
    actions: [
      {{ ts_ms: 1796846052731, tool: 'dynamic_propose_probe', tier: 'observe', mode: 'accept', decision: 'allow', approver: 'auto_accept', reason: null }},
      {{ ts_ms: 1796822709810, tool: 'dynamic_start_session', tier: 'modify_device', mode: 'plan', decision: 'deny', approver: null, reason: 'plan_mode: Plan mode denies device control.' }},
    ]
  }}
}};
{fns}
dynRenderAuditTable();
const allHtml = bodyEl.innerHTML;
dynSetAuditFilter('deny');
const denyHtml = bodyEl.innerHTML;
console.log(JSON.stringify({{ allHtml, denyHtml, count: countEl.textContent }}));
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertIn("Draft custom Frida probe", out["allHtml"])
        self.assertIn("Allowed", out["allHtml"])
        self.assertIn("Auto (Accept edits)", out["allHtml"])
        self.assertIn("Blocked", out["denyHtml"])
        self.assertIn("Plan mode", out["denyHtml"])
        self.assertNotIn("Draft custom Frida probe", out["denyHtml"])
        self.assertIn("1", out["count"])
        for marker in ("dynSetAgentSub(", "dyn-ag-tab-drafts", "dyn-ag-tab-audit", "dyn-draft-modal", "dynCloseDraftModal"):
            self.assertIn(marker, src)
        ag_fns = "\n\n".join([
            _function(src, "esc"),
            _function(src, "escAttr"),
            _function(src, "dyngBridgeCell"),
            _function(src, "dyngAgentForDevice"),
            _function(src, "dyngAgentsHtml"),
        ])
        ag_script = f"""
const dyngVal = () => 'unknown';
const dyngAgo = () => '2 s ago';
{ag_fns}
const agents = [{{ agent_id: 'a1', device: {{ model: 'Xiaomi' }}, status: {{}}, bridge: {{ connected: true, sessions_enabled: true }} }}];
const deduped = dyngAgentsHtml(agents, [{{ serial: 'agent:a1' }}]);
const offline = dyngAgentsHtml(agents, [{{ serial: 'emulator-5554' }}]);
console.log(JSON.stringify({{ deduped, offline }}));
"""
        ag_proc = subprocess.run(["node", "-e", ag_script], capture_output=True, text=True, check=True)
        ag_out = json.loads(ag_proc.stdout)
        self.assertEqual(ag_out["deduped"], "")
        self.assertIn("dyng-agents", ag_out["offline"])

    def test_chat_composer_supports_clipboard_screenshot_paste_and_drop(self):
        src = INDEX.read_text(encoding="utf-8")
        for marker in (
            ".chat-input.is-drag",
            ".chat-input:has(textarea:placeholder-shown):not(:has(.chat-attach-chip)) #chat-send{opacity:.45}",
            "$in.addEventListener('paste', async e =>",
            "clipboardImageFiles(e.clipboardData)",
            "$chatBox.addEventListener('drop', async e =>",
        ):
            self.assertIn(marker, src)

        block = src[src.index("  function renderAttachment() {"):src.index("  document.getElementById('chat-attach').onclick =")]
        script = f"""
const box = {{ hidden: true, innerHTML: '', querySelectorAll: () => [] }};
const errors = [];
let sendSyncs = [];
const st = {{ busy: false, attachedFiles: [] }};
const esc = s => String(s);
const showErr = msg => errors.push(msg);
const syncSendBtn = b => sendSyncs.push({{ busy: b, count: st.attachedFiles.length }});
const document = {{ getElementById: id => id === 'chat-attachment' ? box : null }};
class FileReader {{
  readAsDataURL(blob) {{
    const raw = blob._bytes || 'PNG';
    this.result = 'data:' + (blob.type || 'image/png') + ';base64,' + Buffer.from(raw).toString('base64');
    queueMicrotask(() => this.onload && this.onload());
  }}
}}
{block}
(async () => {{
  const textOnly = clipboardImageFiles({{ items: [{{ kind: 'string', type: 'text/plain', getAsFile: () => null }}], files: [] }});
  const blankPng = {{ name: '', type: 'image/png', size: 12, _bytes: 'png1' }};
  const genericPng = {{ name: 'image.png', type: 'image/png;charset=utf-8', size: 12, _bytes: 'png2' }};
  const pasted = clipboardImageFiles({{
    items: [
      {{ kind: 'string', type: 'text/plain', getAsFile: () => null }},
      {{ kind: 'file', type: 'image/png', getAsFile: () => blankPng }},
      {{ kind: 'file', type: 'image/png', getAsFile: () => genericPng }},
    ],
    files: [blankPng, genericPng],
  }});
  await attachFiles(pasted, {{ fromClipboard: true }});
  await attachFiles([{{ name: 'capture.webp', type: 'image/webp', size: 10, _bytes: 'webp1' }}]);
  console.log(JSON.stringify({{
    textOnlyCount: textOnly.length,
    pastedCount: pasted.length,
    attached: st.attachedFiles.map(f => ({{ kind: f.kind, name: f.name, mediaType: f.mediaType }})),
    boxHidden: box.hidden,
    sendSyncs,
    errors,
  }}));
}})();
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["textOnlyCount"], 0)
        self.assertEqual(out["pastedCount"], 2)
        self.assertFalse(out["boxHidden"])
        self.assertEqual(out["errors"], ["", ""])
        self.assertEqual(out["attached"], [
            {"kind": "image", "name": "screenshot-1.png", "mediaType": "image/png"},
            {"kind": "image", "name": "screenshot-2.png", "mediaType": "image/png"},
            {"kind": "image", "name": "capture.webp", "mediaType": "image/webp"},
        ])
        self.assertGreaterEqual(len(out["sendSyncs"]), 3)

    def test_api_handles_204_no_content_without_json_error(self):
        src = INDEX.read_text(encoding="utf-8")
        fn = src[src.index("async function api("):src.index("/* Plain <a href=")]
        script = f"""
const headers = h => h;
const apiKey = () => '';
const keyEl = () => null;
const formatApiErrorDetail = d => String(d);
const responses = [
  {{ ok: true, status: 204, text: async () => '', json: async () => {{ throw new SyntaxError('Unexpected end of JSON input'); }} }},
  {{ ok: true, status: 200, text: async () => '' }},
  {{ ok: true, status: 200, text: async () => '{{"ok":true}}' }},
];
const fetch = async () => responses.shift();
{fn}
(async () => {{
  const r204 = await api('/dynamic/probes/x', {{ method: 'DELETE' }});
  const rEmpty = await api('/empty');
  const rJson = await api('/ok');
  console.log(JSON.stringify({{ r204, rEmpty, rJson }}));
}})();
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertIsNone(out["r204"])
        self.assertIsNone(out["rEmpty"])
        self.assertEqual(out["rJson"], {"ok": True})

    def test_draft_approve_uses_styled_ui_confirm_instead_of_browser_confirm(self):
        src = INDEX.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r'(?<![A-Za-z_])confirm\(', "\n".join(
            l for l in src.splitlines() if not l.lstrip().startswith("//")
        )))
        fn = _function(src, "dynDraftDecide")
        self.assertIn("await uiConfirm(", fn)
        self.assertIn("Approve AI probe?", fn)


if __name__ == "__main__":
    unittest.main()
