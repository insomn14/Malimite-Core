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
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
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
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        out = json.loads(proc.stdout)
        self.assertEqual(out["sByDev"], ["bbbb2222"])
        self.assertEqual(out["sByNum"], ["aaaa1111"])
        self.assertEqual(out["rByTitle"], ["MASTG-TEST-0232"])
        self.assertEqual(out["rBySev"], ["MASTG-TEST-0221"])
        self.assertEqual(out["rByEv"], ["MASTG-TEST-0221"])
        self.assertEqual(out["rByRule"], ["MASTG-TEST-0232"])


if __name__ == "__main__":
    unittest.main()
