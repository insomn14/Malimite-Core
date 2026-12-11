"""The D4b agent editor in index.html, run in node: the table an analyst reads before picking an
agent, and the warning an experimental tool-use provider has to carry."""
import json
import shutil
import subprocess
import unittest

from web.tests.test_ui_launcher import INDEX, _function

AGENTS = {
    "agents": [
        {"id": "orchestrator", "name": "Orchestrator", "description": "The default assistant",
         "provider": "", "model": "", "fallback": [], "permission_cap": "accept",
         "tools_allowlist": [], "data_policy": "redacted_only", "role_prompt": "", "role_hash": "e3b0c44298fc1c14", "builtin": True},
        {"id": "traffic", "name": "Traffic Analyst", "description": "Reads flows only",
         "provider": "ollama", "model": "llama3.1",
         "fallback": [{"provider": "claude", "model": "claude-sonnet-5"}], "permission_cap": "plan",
         "tools_allowlist": ["dynamic_get_events", "dynamic_list_sessions"],
         "data_policy": "local_only", "role_prompt": "Focus on traffic.", "role_hash": "1234567890abcdef",
         "can_spawn": True, "builtin": False},
    ],
    "caps": ["plan", "ask", "accept"],
    "data_policies": ["redacted_only", "local_only"],
    "tools": ["scan_overview", "dynamic_get_events", "dynamic_start_session"],
}
PROVIDERS = {"providers": [
    {"provider": "claude", "configured": True, "caps": {"tool_use": "yes", "vision": True, "local": False}},
    {"provider": "ollama", "configured": True, "caps": {"tool_use": "experimental", "vision": True, "local": True}},
]}


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class AgentSectionTests(unittest.TestCase):
    def _run(self, call: str, open_form=None) -> str:
        src = INDEX.read_text(encoding="utf-8")
        script = "\n".join([
            "const esc = s => String(s === undefined || s === null ? '' : s)"
            ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');",
            "const escAttr = esc;",
            "const ico = () => '';",
            "const providerLabel = p => p;",
            "const providerDropdownOptionsHtml = (c, selected, dflt) => "
            "`<option value=''>${dflt}</option><option value='claude'>claude</option>"
            "<option value='ollama'>ollama</option>`;",
            "const customProviders = () => [];",
            "const LLM_MODEL_CATALOG = {claude: [{value: 'claude-sonnet-5', label: 'claude-sonnet-5'}, {value: 'claude-opus-5', label: 'claude-opus-5'}], opencode: [{value: 'deepseek-v4.1-flash', label: 'deepseek-v4.1-flash'}]};",
            f"const _agentsCache = {json.dumps(AGENTS)};",
            f"const _configCache = {json.dumps(PROVIDERS)};",
            f"const _agentOpenForm = {json.dumps(open_form)};",
            "const _agentDraft = {};",
            _function(src, "modelCatalog"),
            _function(src, "agentCapsOf"),
            _function(src, "agentToolWarning"),
            _function(src, "agentModelControlHtml"),
            _function(src, "renderAgentsSection"),
            _function(src, "renderAgentForm"),
            f"console.log(JSON.stringify({call}));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_the_table_names_each_agent_its_vendor_cap_and_scope(self):
        html = self._run("renderAgentsSection()")
        for text in ("Orchestrator", "built-in", "Traffic Analyst", "ollama", "llama3.1",
                     "fallback: claude", "plan", "2 tools", "local only", "all tools",
                     "role 1234567890abcdef"):
            self.assertIn(text, html)

    def test_a_builtin_is_read_only_gray_box_without_table_copy_button(self):
        html = self._run("renderAgentsSection()")
        self.assertIn("editAgent('orchestrator')", html)
        self.assertNotIn("copyAgent('orchestrator')", html)
        self.assertNotIn("deleteAgent('orchestrator')", html)
        self.assertIn("editAgent('traffic')", html)
        self.assertNotIn("copyAgent('traffic')", html)
        self.assertIn("deleteAgent('traffic')", html)
        form = self._run("renderAgentForm()", open_form="orchestrator")
        self.assertIn("built-in · read-only", form)
        self.assertIn("is-locked", form)
        self.assertNotIn("saveAgent()", form)
        self.assertNotIn("agAllowAllTools()", form)
        self.assertIn('value="scan_overview" checked disabled', form)
        self.assertIn("copyAgent('orchestrator')", form)
        self.assertIn('<select class="ctl" id="ag-model" disabled', form)
        edit_traffic = self._run("renderAgentForm()", open_form="traffic")
        self.assertNotIn("is-locked", edit_traffic)
        self.assertIn("agAllowAllTools()", edit_traffic)
        self.assertIn("agClearTools()", edit_traffic)
        self.assertIn("saveAgent()", edit_traffic)
        self.assertIn('<select class="ctl" id="ag-fb-model">', edit_traffic)
        self.assertIn('<option value="claude-sonnet-5" selected>', edit_traffic)
        self.assertIn("agentFallbackProviderChanged()", edit_traffic)
        self.assertIn("Copy as new", form)
        self.assertNotIn("Save changes", form)
        self.assertIn("Save changes", edit_traffic)

    def test_an_experimental_provider_is_flagged_in_the_table_and_the_form(self):
        self.assertIn("experimental tools", self._run("renderAgentsSection()"))
        warn = self._run("agentToolWarning('ollama')")
        self.assertIn("experimental", warn)
        self.assertIn("fallback provider", warn)
        self.assertEqual(self._run("agentToolWarning('claude')"), "")
        self.assertEqual(self._run("agentToolWarning('')"), "")

    def test_the_form_prefills_the_definition_being_edited(self):
        html = self._run("renderAgentForm()", open_form="traffic")
        self.assertIn('value="traffic"', html)
        self.assertIn("Focus on traffic.", html)
        self.assertIn('<option value="plan" selected>', html)
        self.assertIn('<option value="local_only" selected>', html)
        self.assertIn('value="dynamic_get_events" checked', html)
        self.assertNotIn('value="dynamic_start_session" checked', html)
        self.assertIn("disabled", html)   # the id of an existing definition is not editable

    def test_delegation_is_shown_in_the_table_and_offered_in_the_form(self):
        """D4c: can_spawn is a real setting the analyst makes, and a sub-agent never inherits it."""
        self.assertIn("may delegate", self._run("renderAgentsSection()"))
        form = self._run("renderAgentForm()", open_form="traffic")
        self.assertIn('id="ag-spawn" checked', form)
        self.assertNotIn('id="ag-spawn" checked', self._run("renderAgentForm()", open_form="__new__"))

    def test_the_new_form_offers_every_cap_and_tool_without_preselecting_one(self):
        html = self._run("renderAgentForm()", open_form="__new__")
        self.assertIn("Create AI Agent", html)
        self.assertNotIn("New agent", html)
        self.assertIn("Start from:", html)
        self.assertIn('<option value="ask" selected>', html)     # the safe default
        for tool in AGENTS["tools"]:
            self.assertIn(tool, html)

    def test_copy_mode_renders_duplicate_dialog_and_source_badge(self):
        src = INDEX.read_text(encoding="utf-8")
        script = "\n".join([
            "const esc = s => String(s === undefined || s === null ? '' : s)"
            ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');",
            "const escAttr = esc;",
            "const ico = () => '';",
            "const providerLabel = p => p;",
            "const providerDropdownOptionsHtml = () => '';",
            f"const _agentsCache = {json.dumps(AGENTS)};",
            f"const _configCache = {json.dumps(PROVIDERS)};",
            "const _agentOpenForm = '__new__';",
            "const _agentDraft = {id: 'traffic-copy', name: 'Traffic Analyst Copy', _copyFrom: 'Traffic Analyst'};",
            _function(src, "agentCapsOf"),
            _function(src, "agentToolWarning"),
            _function(src, "renderAgentForm"),
            "console.log(JSON.stringify(renderAgentForm()));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        html = json.loads(done.stdout)
        self.assertIn("Duplicate AI Agent", html)
        self.assertIn("from Traffic Analyst", html)
        self.assertIn("Create copy", html)

    def test_config_submenu_separates_providers_and_agents(self):
        src = INDEX.read_text(encoding="utf-8")
        script = "\n".join([
            "const esc = s => String(s === undefined || s === null ? '' : s)"
            ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');",
            "const escAttr = esc;",
            "const ico = () => '';",
            "const providerLabel = p => p;",
            "const providerDropdownOptionsHtml = (c, selected, dflt) => `<option value=''>${dflt}</option>`;",
            "const CONFIG_PROVIDER_ORDER = ['claude-oauth', 'claude', 'ollama'];",
            "const cfgpAdded = (d, p) => p === 'claude';",
            "const renderConfigProviderCard = (d, p) => `<div class='cfgp-card' data-p='${p}'>${p}</div>`;",
            "const renderCustomProviderCard = (d, p) => '';",
            "const CFG_SUBS = [['providers', 'LLM Providers'], ['agents', 'AI Agents'], ['advanced', 'Advanced']];",
            "let _configSub = 'providers', _dynBudgetCache = {max_actions: 220, max_minutes: 300, default_actions: 150, default_minutes: 240, source: 'ui'};",
            f"const _agentsCache = {json.dumps(AGENTS)};",
            f"const _configCache = {json.dumps(PROVIDERS)};",
            "const _agentOpenForm = null;",
            "const _agentDraft = {};",
            _function(src, "agentCapsOf"),
            _function(src, "agentToolWarning"),
            _function(src, "renderAgentsSection"),
            _function(src, "renderAgentForm"),
            _function(src, "renderAdvancedSection"),
            _function(src, "renderConfigPage"),
            "console.log(JSON.stringify({providers: renderConfigPage(_configCache, 'providers'), agents: renderConfigPage(_configCache, 'agents'), advanced: renderConfigPage(_configCache, 'advanced')}));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        res = json.loads(done.stdout)
        self.assertIn('id="cfg-tabs"', res["providers"])
        self.assertIn("Your LLM Providers", res["providers"])
        self.assertNotIn('id="agents-table"', res["providers"])
        self.assertIn('id="cfg-tab-providers"', res["providers"])
        self.assertIn('aria-selected="true"', res["providers"].split('id="cfg-tab-agents"')[0])
        self.assertIn('id="agents-table"', res["agents"])
        self.assertNotIn("Your LLM Providers", res["agents"])
        self.assertIn('aria-labelledby="cfg-tab-agents"', res["agents"])
        self.assertIn('id="cfg-tab-advanced"', res["advanced"])
        self.assertIn('aria-labelledby="cfg-tab-advanced"', res["advanced"])
        self.assertIn("Create runner token", res["advanced"])
        self.assertIn('id="dyn-token"', res["advanced"])
        self.assertIn('id="cfg-dyn-actions"', res["advanced"])
        self.assertIn('value="220"', res["advanced"])
        self.assertIn('id="cfg-dyn-minutes"', res["advanced"])
        self.assertIn('value="300"', res["advanced"])
        self.assertIn("saveDynamicBudget()", res["advanced"])
        self.assertIn("resetDynamicBudget()", res["advanced"])

    def test_ollama_and_claude_oauth_removal_and_add_modal(self):
        src = INDEX.read_text(encoding="utf-8")
        providers = {
            "providers": [
                {"provider": "claude-oauth", "configured": False, "source": "none", "masked": {}, "fields": {}},
                {"provider": "ollama", "configured": True, "source": "env", "masked": {}, "fields": {"base_url": "http://localhost:11434"}},
            ],
            "default_provider": "",
            "default_model": "",
        }
        providers_added = {
            "providers": [
                {"provider": "claude-oauth", "configured": True, "source": "ui", "masked": {}, "fields": {}},
                {"provider": "ollama", "configured": True, "source": "ui", "masked": {}, "fields": {"base_url": "http://localhost:11434"}, "models": ["llama3"]},
            ],
            "default_provider": "",
            "default_model": "",
        }
        script = "\n".join([
            "const esc = s => String(s === undefined || s === null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');",
            "const escAttr = esc; const ico = () => '';",
            "const document = { getElementById: () => null };",
            "const CONFIG_PROVIDER_META = {'claude-oauth': {name:'Claude (Pro/Max OAuth)', textIcon:'CC', desc:'d', fields:[]}, ollama: {name:'Ollama', textIcon:'OL', desc:'d', fields:[{key:'base_url', label:'Base URL', type:'text', placeholder:''}]}, openai:{name:'OpenAI', textIcon:'OA', desc:'d', fields:[]}, claude:{name:'Anthropic', textIcon:'CL', desc:'d', fields:[]}, deepseek:{name:'DeepSeek', textIcon:'DS', desc:'d', fields:[]}, glm:{name:'Zai', textIcon:'GL', desc:'d', fields:[]}, bedrock:{name:'Bedrock', textIcon:'BR', desc:'d', fields:[]}};",
            "const CONFIG_PROVIDER_ORDER = ['openai','claude','claude-oauth','deepseek','ollama','bedrock','glm'];",
            "const CM_BUILTIN = ['openai','claude','claude-oauth','deepseek','glm','bedrock','ollama'];",
            "const CM_PRESETS = []; const CM_TOP_FIELDS = ['api_key']; const LLM_KEY_NOTE = '';",
            "const OLLAMA_PRESETS = {balanced:{num_ctx:16384}}; const OLLAMA_OPTS = [];",
            "const cfgpBadgeHtml = st => ''; const cfgpFieldsSummaryHtml = () => ''; const cfgpSourceLabel = () => ''; const renderConfigProviderForm = () => ''; const renderCustomProviderCard = () => '';",
            "const renderAgentsSection = () => ''; const renderAdvancedSection = () => ''; const agentCapsOf = () => ({}); const cmModelsHtml = () => ''; const cmModelsHeadersHtml = () => ''; const cmEndpointHtml = () => ''; const cmKeyHtml = () => ''; const cmOllamaOptsHtml = () => ''; const cmAdv = () => '';",
            "const CFG_SUBS = [['providers', 'LLM Providers'], ['agents', 'AI Agents'], ['advanced', 'Advanced']];",
            "let _configSub = 'providers', _configOpenForm = null, _agentsCache = {agents:[]}, _claudeOauthPasteOpen = false;",
            "let _configCache = " + json.dumps(providers) + ";",
            "let _cm = {tab:'third', sel:'claude-oauth', bf:{}, opts:{}, models:[''], headers:''};",
            _function(src, "configProviderStatus"),
            _function(src, "cfgpAdded"),
            _function(src, "renderClaudeOauthAuthBody"),
            _function(src, "renderConfigOauthCard"),
            _function(src, "renderConfigProviderCard"),
            _function(src, "renderConfigPage"),
            _function(src, "cmBodyHtml"),
            "const cmIsBuiltin = () => _cm.tab === 'third' && !_cm.sel.startsWith('p:');",
            "const cmIsOauth = () => !!(_cm && _cm.tab === 'third' && _cm.sel === 'claude-oauth');",
            "const unaddedPage = renderConfigPage(_configCache, 'providers');",
            "const modalOauthUnadded = cmBodyHtml(_cm);",
            "_configCache = " + json.dumps(providers_added) + ";",
            "const addedPage = renderConfigPage(_configCache, 'providers');",
            "const modalOauthAdded = cmBodyHtml(_cm);",
            "console.log(JSON.stringify({unaddedPage, addedPage, modalOauthUnadded, modalOauthAdded}));",
        ])
        done = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        res = json.loads(done.stdout)
        self.assertNotIn("cfgp-card-claude-oauth", res["unaddedPage"])
        self.assertNotIn("cfgp-card-ollama", res["unaddedPage"])
        self.assertIn("deleteConfigProvider('claude-oauth')", res["addedPage"])
        self.assertIn("deleteConfigProvider('ollama')", res["addedPage"])
        self.assertIn("Login with Claude", res["modalOauthUnadded"])
        self.assertIn("Re-login with Claude", res["modalOauthAdded"])
        self.assertIn("Import from Claude Code CLI", res["modalOauthUnadded"])


if __name__ == "__main__":
    unittest.main()
