from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings

_WEB = Path(__file__).parent.parent
_ROOT = _WEB.parent


class Settings(BaseSettings):
    # Ghidra 12.0.4 (apt-managed) is the tested default. 12.1.4 ran UnCrackable-Level1 headless with the current
    # flags and DumpClassData.java (identical findings; it adds empty external-class stubs and "improperly aligned"
    # pcode warnings) but has not been run on a large app. Older notes about a 12.1 class-loader regression with
    # DumpClassData.java did not reproduce on 12.1.4 with JDK 22. Some dyld chained-fixups-with-null-import IPAs
    # fail on both 12.0.4 and 12.1 (an upstream Mach-O parser bug).
    ghidra_home: str = "/usr/share/ghidra"
    cli_jar: str = str(_ROOT / "cli/target/malimite-cli.jar")
    scan_dir: Path = Path("/tmp/malimite-scans")
    host: str = "0.0.0.0"
    port: int = 7070

    # optional auth — empty means no auth
    api_key: str = ""

    # LLM defaults (can be overridden per request)
    llm_provider: str = "none"
    llm_mode: str = "summarize"
    llm_model: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    deepseek_api_key: str = ""
    deepseek_base_url: str = "https://api.deepseek.com"
    ollama_base_url: str = "http://localhost:11434"
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_region: str = "us-east-1"
    bedrock_model_id: str = ""
    glm_api_key: str = ""
    glm_base_url: str = "https://open.bigmodel.cn/api/paas/v4"

    # Config tab: where the "Your LLM Providers" page persists API keys/settings entered
    # through the UI (POST /api/v1/config/providers), so a user never has to re-paste a
    # key into the upload form again. Same mount/ownership story as anthropic_oauth_path
    # (shared ~/.malimite-docker volume, 0600, atomic write) — see agent/llm_config.py.
    # Values stored here take priority over the *_API_KEY env vars above, which remain a
    # valid bootstrap/CI path (operator-managed, no UI interaction needed).
    llm_config_path: str = str(Path.home() / ".malimite" / "llm-config.json")

    # Anthropic OAuth (Claude Pro/Max subscription usage, no ANTHROPIC_API_KEY needed).
    # Written by `java -jar cli/target/malimite-cli.jar claude-login` (run wherever a
    # browser is available — see AnthropicOAuthCredentials.java for the same path
    # convention on the Java side). In the shipped web-compose.yml this resolves to the
    # shared ~/.malimite-docker mount at /home/malimite/.malimite/anthropic-oauth.json.
    anthropic_oauth_path: str = str(Path.home() / ".malimite" / "anthropic-oauth.json")

    # Where to auto-detect an already-completed `claude /login` session for the
    # "Import from Claude Code CLI" button / `malimite claude-login --import`.
    # Defaults to the official claude CLI's own file; web-compose.yml overrides
    # this to a synced copy (see sync-claude-oauth.sh) because the real file is
    # 0600 and owned by the host uid, unreadable by the container's own uid.
    claude_code_credentials_path: str = str(Path.home() / ".claude" / ".credentials.json")

    # Dynamic Analysis (docs/dynamic-analysis). Off by default: with it off no dynamic route does
    # anything, no dynamic.sqlite is created, and the UI shows no Dynamic tab.
    dynamic_enabled: bool = False
    # Repo directory with probes/<platform>/*.yaml + scripts (D1 loads them from the checkout).
    dynamic_probes_dir: str = str(_ROOT / "probes")
    # Runner tokens (hashed) and their labels. Created by POST /api/v1/dynamic/runners/token.
    dynamic_runners_path: str = str(Path.home() / ".malimite" / "dynamic-runners.json")
    # How long the runner may fetch a scan's APK after a session start is sent.
    dynamic_apk_token_ttl_s: int = 600
    # Agent bridge (docs/dynamic-analysis/AGENT_BRIDGE.md): sessions on a paired Malimite Agent without a runner next
    # to the phone. On, the web starts `<python> -m malimite_runner` (MALIMITE_BACKEND=agent) from the repo's runner/
    # directory and restarts it if it exits. Off by default.
    dynamic_agent_bridge: bool = False
    # The Python that runs the bridge runner. It needs no `frida` module: each session uses a client from the Frida
    # client pool below. Empty: the web's own Python.
    dynamic_agent_bridge_python: str = ""
    # Frida client pool of the bridge runner (MALIMITE_FRIDA_CLIENTS): one venv per Frida version, <dir>/<version>/.
    # The runner picks the client that matches each device's frida-server.
    dynamic_frida_clients: str = str(Path.home() / ".cache" / "malimite" / "frida-clients")
    # Install a missing client version from PyPI into the pool on first use (MALIMITE_FRIDA_AUTO_INSTALL).
    dynamic_frida_auto_install: bool = True
    # exact: the client version must equal the frida-server's. major: a pool client of the same major version will do.
    dynamic_frida_match: Literal["exact", "major"] = "exact"
    # Frida 17 Java bridge bundle, passed to the bridge runner as MALIMITE_JAVA_BRIDGE.
    dynamic_agent_bridge_java_bridge: str = ""
    # Where the bridge runner reaches this server. Empty: http://127.0.0.1:<PORT>, which assumes uvicorn listens on
    # loopback (HOST 127.0.0.1 or 0.0.0.0) at the same PORT this file sets (web/run.sh and the Dockerfile read it).
    dynamic_agent_bridge_web_url: str = ""
    # The Malimite Agent APK offered for download at /agent/download (Pair a device and the phone's pairing page).
    # Empty: no download is offered. The file name is shown as is, so name it with its version.
    dynamic_agent_apk: str = ""
    # AI Assistant on dynamic analysis (PLAN.md 7.1, D4a). The budget is per chat session and counts only
    # tool calls that actually touched the device (tier != read); spending it drops the assistant back to
    # reading and proposing. Probe drafts the assistant writes are approved into this directory, never into
    # the repo's own probes/ tree, and are loaded alongside it (hash-pinned the same way).
    dynamic_agent_max_actions: int = 150
    dynamic_agent_max_minutes: float = 240.0
    dynamic_budget_config_path: str = str(Path.home() / ".malimite" / "dynamic-budget.json")
    # Bypass mode (PLAN.md 7.1): the assistant runs device actions inside the scope lock without
    # asking each time. Offered only on a device that looks like an emulator or lab device; set this
    # to allow it on a physical phone too. It never relaxes the safety floor — a bypass probe, the
    # package lock, consent and the budget are unchanged in every mode.
    dynamic_agent_bypass_physical: bool = False
    dynamic_probes_user_dir: str = str(Path.home() / ".malimite" / "probes")

    # Agent definitions the user creates in the Config tab (PLAN.md 7.2, D4b): same file pattern as
    # llm_config_path (0600, atomic write). Built-in definitions live in code and are never written here.
    agents_config_path: str = str(Path.home() / ".malimite" / "agents.json")

    # Sub-agents (PLAN.md 7.3, D4c). Depth is fixed at 1: only an agent with can_spawn may spawn, and a
    # sub-agent never can. The action/time budget above is shared by every agent of one chat session, so
    # these only cap how many child runs may exist, not what they are allowed to do.
    agent_max_subagents: int = 10       # spawns per parent chat session
    agent_max_concurrent: int = 3       # child runs of one parent running at the same time
    agent_await_timeout: float = 900.0  # seconds await_agents may block before reporting still-running children
    agent_summary_chars: int = 4000     # of a child's final answer handed back to the orchestrator
    # Concurrent in-flight LLM calls per provider, across every agent (PLAN.md 7.4). claude-oauth gets 1:
    # the subscription burst limit is tighter than the API's.
    llm_provider_concurrency: int = 2

    # AI Assistant (chat agent)
    chat_max_turns: int = 20
    chat_max_output_tokens: int = 8192  # per LLM call; on deepseek this also covers hidden reasoning tokens
    chat_max_continuations: int = 8     # auto-continue an answer cut off by the output limit
    chat_tool_cap: int = 12000          # max chars returned to the model per tool call
    chat_rate_per_min: int = 30         # global cap on chat requests/min: each one spends the server's LLM quota
    chat_message_max_chars: int = 50000     # per-field cap on the user's own typed text (DeepSeek-Harness-sized)
    chat_attachment_max_chars: int = 50000  # per text/code file attachment
    chat_attachment_max_image_bytes: int = 5 * 1024 * 1024  # per image attachment, pre-base64 (5 MiB)
    chat_attachment_max_count: int = 5      # max attachments (text + image combined) per message
    heavy_concurrency: int = 1          # concurrent on-demand decompile subprocesses
    auto_enhance_concurrency: int = 2   # parallel LLM calls inside one Auto Enhance (bulk AI Fix) job
    ghidra_ondemand_timeout: int = 5400  # > Java import cap (60 min) so a big first import can finish

    # Full scans (POST /scans): each one spawns its own Ghidra/JADX subprocess with its own JVM
    # heap, so unbounded concurrency here is the single biggest way to OOM the host — unlike
    # heavy_concurrency above (cheap on-demand single-function decompiles), a full scan can run
    # for minutes and use several GB. Requests beyond this limit queue (state stays "queued")
    # rather than being rejected, so a burst of CI uploads doesn't need its own retry logic.
    max_concurrent_scans: int = 3
    # Separate from chat_rate_per_min (LLM quota): this caps raw scan *starts* regardless of LLM
    # usage, so one team/pipeline can't flood the queue with uploads. 0 disables the limit.
    scan_rate_per_min: int = 30

    # Scans accumulate on disk with no automatic cleanup otherwise — a single scan can be well
    # over 1GB (Ghidra project + decompiled source + sqlite), so a server fed continuously by CI
    # pipelines will eventually fill its disk without this. 0 disables retention entirely (keep
    # every scan forever — the previous, and still-default-safe, behavior). Checked once at
    # startup and then on a daily timer (see main.py's lifespan) — not aggressive enough to need
    # finer-grained scheduling.
    scan_retention_days: int = 0

    # Outbound Slack notification when a scan finishes (see web/app/notify.py). Empty webhook =
    # notifications are off entirely (the default: a fresh install must not try to reach Slack).
    # One-way only — a text summary, no file uploads — and deliberately not tied to how the scan
    # was started, so a scan uploaded from the Web UI or picked up by the watcher alerts exactly
    # like one that came from tools/malimite-ci.
    slack_webhook_url: str = ""
    # Only alert when the scan's unique-issue counts reach this severity. Uses the SAME semantics
    # as --fail-on (HIGH = critical/high only, MEDIUM = adds medium, LOW = any finding at all,
    # NONE = alert on nothing except failed scans) so operators only have to learn one vocabulary.
    slack_notify_min_severity: str = "HIGH"
    # Optional externally reachable base URL (e.g. https://malimite.internal) used to build the
    # "view report" link in the Slack message. The server cannot reliably infer this behind a
    # reverse proxy, so it is explicit; blank = the message omits the link rather than guessing.
    public_base_url: str = ""

    model_config = {"env_file": str(_WEB / ".env"), "env_file_encoding": "utf-8"}


settings = Settings()
