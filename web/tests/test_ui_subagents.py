"""The D4c sub-agent surface in index.html, run in node: the strip that shows a run waiting for an
Approve, and the session list that puts a sub-agent's transcript under the chat that spawned it."""
import json
import shutil
import subprocess
import unittest

from web.tests.test_ui_launcher import INDEX, _function

RUNS = [
    {"child_session_id": "kid1", "agent_name": "Traffic Analyst", "agent_id": "traffic",
     "state": "parked", "provider": "ollama", "model": "llama3.1", "task": "read the flows",
     "summary": "", "reason": "waiting for the analyst to approve a device action",
     "usage": {"tokens_in": 18400, "tokens_out": 2200}},
    {"child_session_id": "kid2", "agent_name": "PoC Writer", "agent_id": "poc", "state": "done",
     "provider": "claude", "model": "claude-sonnet-5", "task": "draft the PoC", "summary": "wrote it",
     "reason": ""},
]
SESSIONS = [
    {"id": "p1", "title": "Parent chat", "created": 1700000000, "parent_id": ""},
    {"id": "kid1", "title": "Traffic Analyst: read the flows", "created": 1700000100, "parent_id": "p1"},
    {"id": "orphan", "title": "Lost child", "created": 1700000200, "parent_id": "gone"},
]


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class SubagentUiTests(unittest.TestCase):
    def _run(self, call: str) -> str:
        src = INDEX.read_text(encoding="utf-8")
        script = "\n".join([
            "const esc = s => String(s === undefined || s === null ? '' : s)"
            ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');",
            "const escAttr = esc;",
            "const when = c => 'when' + c;",
            # CHAT_RUN_STATE and chatTok, which the renderer reads
            src[src.index("const CHAT_RUN_STATE"):src.index("\n\nfunction chatSubagentsHtml")],
            _function(src, "chatSubagentsHtml"),
            _function(src, "chatSessionOptionsHtml"),
            f"const RUNS = {json.dumps(RUNS)}; const SESSIONS = {json.dumps(SESSIONS)};",
            f"console.log(JSON.stringify({call}));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_the_strip_names_each_run_its_state_and_the_vendor_it_ran_on(self):
        html = self._run("chatSubagentsHtml(RUNS)")
        for text in ("Traffic Analyst", "Needs your approval", "ollama", "llama3.1", "read the flows",
                     "PoC Writer", "Done", "claude"):
            self.assertIn(text, html)
        # Opening a run means opening its own transcript, which is where its Approve card is.
        self.assertIn('data-sub-sid="kid1"', html)
        self.assertIn('data-sub-sid="kid2"', html)

    def test_tokens_are_shown_only_when_the_provider_reported_them(self):
        html = self._run("chatSubagentsHtml(RUNS, {'tokens_in': 20600, 'tokens_out': 2500})")
        self.assertIn("20.6K in / 2.5K out", html)
        self.assertIn("18.4K/2.2K tok", html)          # the run that has counts
        self.assertEqual(html.count("tok</span>"), 1)  # the one that has none shows nothing
        self.assertNotIn("in /", self._run("chatSubagentsHtml(RUNS)"))

    def test_no_runs_means_no_strip(self):
        self.assertEqual(self._run("chatSubagentsHtml([])"), "")
        self.assertEqual(self._run("chatSubagentsHtml(null)"), "")

    def test_a_sub_agent_transcript_is_listed_under_the_chat_that_spawned_it(self):
        html = self._run("chatSessionOptionsHtml(SESSIONS, 'kid1', when)")
        self.assertLess(html.index('value="p1"'), html.index('value="kid1"'))
        self.assertIn("↳ Traffic Analyst", html)      # indented as a child
        self.assertNotIn("↳ Parent chat", html)
        self.assertIn('value="kid1" selected', html)
        self.assertIn("New chat", html)

    def test_a_child_whose_parent_is_gone_is_still_listed(self):
        html = self._run("chatSessionOptionsHtml(SESSIONS, '', when)")
        self.assertIn('value="orphan"', html)
        self.assertEqual(html.count('value="orphan"'), 1)
        self.assertIn('value="" selected', html)


if __name__ == "__main__":
    unittest.main()
