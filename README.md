# Malimite-Core

Malimite-Core analyzes iOS (`.ipa`) and Android (`.apk`, `.xapk`) apps without a desktop session. It decompiles the app, runs rule catalogs based on OWASP MASTG and MSTG, inventories the security controls the app implements, and can ask an LLM to review decompiled code. Results are written to a SQLite database, an HTML report and a SARIF file, and can be read through a web UI, a REST API, a Slack bot or a CI client.

It is meant for security teams that scan builds repeatedly: upload an app, triage the findings, push the results to a code scanning tool, and gate a pipeline on severity.

Use it only on software you are authorized to analyze.

## Origin

Malimite-Core is a headless reimplementation inspired by [Malimite](https://github.com/LaurieWired/Malimite) by LaurieWired, an interactive iOS and macOS decompiler built on Ghidra. Malimite is a desktop tool for reading decompiled Swift and Objective-C by hand. Malimite-Core keeps the Ghidra-backed approach and changes how it is deployed: it runs without a desktop session, stores results in SQLite, writes SARIF and HTML reports, supports triage, and can be driven from CI. It also adds Android analysis (JADX or Droid ASC, plus Ghidra for native libraries) and a native iOS engine that does not need Ghidra.

Several classes are ports of Malimite code with the Swing interface removed. See [Acknowledgements](#acknowledgements). If you want an interactive desktop tool, start with Malimite.

## What it does

- **Decompilation.** iOS: Ghidra in headless mode, or a built-in native engine that needs no Ghidra. Android: JADX or Droid ASC for DEX, plus Ghidra for `lib/arm64-v8a/*.so` when Ghidra is configured.
- **Rule scanning.** Separate iOS and Android catalogs in the categories STORAGE, CRYPTO, NETWORK, PLATFORM, AUTH, CODE and RESILIENCE. A finding carries a rule ID, severity, CVSS score, CWE, evidence, proof-of-concept steps, remediation and a MASTG reference.
- **Security Assessment.** An inventory of protections such as obfuscation, SSL pinning, root and jailbreak detection, Frida detection, `FLAG_SECURE` and native hardening. Each control is `PRESENT`, `PARTIAL`, `ABSENT` or `UNKNOWN`. It is kept apart from vulnerability counts.
- **LLM review.** Optional. Per-function analysis with OpenAI, Anthropic, Claude Pro/Max through OAuth, DeepSeek, Ollama, AWS Bedrock, Zai GLM, or a custom OpenAI-compatible or Anthropic-compatible endpoint. Rules an LLM proposes are validated and saved so later scans can reuse them without another LLM call.
- **Review workflow.** Triage (status, severity and CVSS override, note), AI Fix (an LLM rewrites a finding's text, reversible), and Auto Enhance (AI Fix over many findings as a background job).
- **Outputs.** `report.html`, `findings.sarif` (SARIF 2.1), a SQLite database, `scan.json` and `analysis.log` in one directory per scan.
- **Ways to run it.** CLI, web UI with a REST API, Slack bot, folder watcher, and a CI client.

## Requirements

| Component | Needed for | Notes |
|---|---|---|
| Java 17 or newer | CLI | Maven 3.8 or newer to build |
| Ghidra 12.0.x | `.ipa` with the Ghidra engine, Android native libraries | The web Docker image uses 12.0.4. Ghidra 11.1.2 rejects the headless arguments the scan passes. 12.1.4 ran one small app with identical findings but has not been run on a large app. Headless mode needs `libharfbuzz0b`, `libfontconfig1` and `libfreetype6` on Debian |
| JADX 1.5 or newer | `.apk` and `.xapk` | Set `JADX_HOME` to the directory that contains `bin/jadx` |
| Droid ASC | Optional Android backend | `pip install droidasc`. If it cannot launch, the scan falls back to JADX and says so in its log |
| Python 3.10 or newer | Web service, Slack bot | CI runs 3.12 |
| LLM API key | `--llm` only | Not needed for rule scanning |

Ghidra is not needed for iOS when you use `--ios-engine native`. That engine reads arm64 Mach-O binaries only, and the binary must be decrypted.

## Pre-built CLI

Each pushed version tag such as `v0.3.0` is built and tested by GitHub Actions, and the JAR and its SHA-256 checksum are attached to the release. Java 17 or newer is enough to start it. Ghidra and JADX are still needed for the package types described above.

```bash
VERSION=0.3.0   # replace with the latest release: https://github.com/insomn14/Malimite-Core/releases
curl -fLO "https://github.com/insomn14/Malimite-Core/releases/download/v${VERSION}/malimite-cli-${VERSION}.jar"
curl -fLO "https://github.com/insomn14/Malimite-Core/releases/download/v${VERSION}/malimite-cli-${VERSION}.jar.sha256"
sha256sum --check "malimite-cli-${VERSION}.jar.sha256"
java -jar "malimite-cli-${VERSION}.jar" --version
```

## Build

To build from source instead:

```bash
mvn -DskipTests package -pl core,cli
# writes cli/target/malimite-cli.jar
```

## Scan from the command line

```bash
export GHIDRA_HOME=/usr/share/ghidra
export JADX_HOME=/opt/jadx

# iOS with Ghidra
java -jar cli/target/malimite-cli.jar MyApp.ipa \
     --ghidra "$GHIDRA_HOME" --out /tmp/scan --sarif --html

# iOS with the native engine (no Ghidra)
java -jar cli/target/malimite-cli.jar MyApp.ipa \
     --ios-engine native --out /tmp/scan --sarif --html

# Android: JADX for DEX, Ghidra for arm64 .so files if present
java -jar cli/target/malimite-cli.jar MyApp.apk \
     --jadx "$JADX_HOME" --ghidra "$GHIDRA_HOME" --out /tmp/apk-scan --sarif --html
```

A `.xapk` is passed like any other package. The base APK and the split APKs are merged into one `<name>.merged.apk` next to the other outputs, so DEX, manifest and native libraries are analyzed together. The merged file cannot be installed. The bundle is treated as untrusted input: entry names are validated and the data read is capped at 2 GiB.

To add LLM review and fail the build on high-severity findings:

```bash
DEEPSEEK_API_KEY=... java -jar cli/target/malimite-cli.jar MyApp.ipa \
     --ghidra "$GHIDRA_HOME" --out /tmp/scan --sarif --html \
     --llm --llm-provider deepseek --llm-mode find_vulns --fail-on HIGH
```

### LLM modes

| Mode | Aliases | Scope |
|---|---|---|
| Fast Scan | `summarize`, `fast`, `fast_scan` | First-party packages and first-party native libraries |
| Full Scan | `find_vulns`, `vulns`, `full`, `full_scan` | Everything ingested, including third-party code. Returns structured vulnerabilities |
| Auto Fix | `auto_fix`, `autofix`, `fix` | First-party code. Rewrites decompiled code into something more readable |
| Offensive | `offensive`, `frida`, `bypass` | First-party code plus a short list of security SDKs. Requires `--llm` |

First-party Java prefixes come from each app's own application ID or bundle ID, not from a fixed list. `--include-package` adds more. Out-of-scope `.so` files are skipped before Ghidra runs. Manifest, Network Security Config and `Info.plist` checks run in every mode.

Offensive mode is for authorized penetration testing. It stores structured targets with Frida script suggestions and shows them in an Offensive tab, with an export of the scripts as a kit.

## Web service

```bash
cd web
cp .env.example .env     # optional: GHIDRA_HOME, API_KEY, LLM defaults
./run.sh
# http://localhost:7070, OpenAPI docs at /docs
```

Or with Docker:

```bash
docker compose -f deploy/web-compose.yml up --build
```

Upload an `.ipa`, `.apk` or `.xapk`. The service runs the CLI in the background and exposes everything under `/api/v1/`. The port is bound to `127.0.0.1` in the compose file. To expose it on a network, set `MALIMITE_BIND=0.0.0.0` and set `API_KEY` (sent as the `X-Api-Key` header). The server logs a warning at startup when `API_KEY` is empty.

A scan page has these tabs: Summary, Vulnerabilities, Assessment, Decompiled, LLM Findings, AI Assistant, Log and Downloads. An Offensive tab appears when the scan used an offensive mode, and the AI Assistant tab appears once the scan is done.

- **Vulnerabilities** shows one card per rule, with the number of locations and occurrences. Counts of unique issues are by rule ID.
- **Decompiled** combines Functions, Strings, Resources and Entry Points. Functions is a class browser with a source viewer, findings marked in the gutter and a cross-reference panel. Strings has quick filters for URLs, secrets, paths and emails; these are heuristics, so expect misses and false positives. `Ctrl+K` or `Cmd+K` opens a "Go to" palette. Every view has its own URL.
- **Assessment** lists the security controls and how to verify each one.

### REST API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/v1/scans` | Upload a package |
| `GET` | `/api/v1/scans/{id}` | Scan status and summary |
| `GET` | `/api/v1/scans/{id}/vulnerabilities` | Findings |
| `GET` | `/api/v1/scans/{id}/assessments` | Security Assessment controls |
| `PATCH` | `/api/v1/scans/{id}/vulnerabilities/{vuln_id}` | Triage |
| `POST` | `/api/v1/scans/{id}/vulnerabilities/{vuln_id}/ai-fix` | AI Fix. Add `/revert` to undo |
| `POST` | `/api/v1/scans/{id}/auto-enhance` | Start an Auto Enhance job |
| `GET` | `/api/v1/scans/{id}/report` | HTML report |
| `GET` | `/api/v1/scans/{id}/sarif` | SARIF |
| `POST` | `/api/v1/scans/{id}/chat` | AI Assistant, as a server-sent event stream |
| `GET` | `/api/v1/config/providers` | Status of every LLM provider, with secrets masked |

The full list is in the OpenAPI document at `/docs`.

## AI Assistant

When a scan finishes, the AI Assistant tab opens a chat with an LLM that can query the scan through tools:

| Tool | Purpose |
|---|---|
| `scan_overview`, `list_classes`, `search_code`, `get_source`, `search_strings`, `get_vulnerabilities`, `get_references` | Read-only queries over the scan database |
| `get_assessments` | The control inventory. `UNKNOWN` is reported as unknown, and a warning is added when a bytecode VM could hide checks |
| `get_manifest` | Package, SDK levels, permissions, components and deep links on Android. Bundle, team, provisioning, entitlements and Mach-O flags on iOS |
| `decompile` | A fresh single-class decompile with `asc`, `jadx` or `ghidra`. Results are cached |
| `recommend_hook_targets` | A deterministic ranking of symbols worth hooking with Frida, built from the scan's findings and Assessment. It makes no LLM call |
| `propose_finding`, `apply_triage` | Write to the scan. Each one stops and waits for you to approve or decline in the chat before anything is saved |

Chat history and the decompile cache are stored in `<scan-dir>/chat.sqlite`; the scan database is opened read-only. A generation keeps running if you refresh the page or switch tabs, and the chat re-attaches to it when you return.

The tools cannot run commands, write files or reach the network. Tool output is passed to the model as untrusted data, because decompiled code can contain prompt injection. The chat spends the server's LLM quota, so chat requests are capped globally by `CHAT_RATE_PER_MIN` (default 30).

The first `ghidra` decompile of a binary re-imports and analyzes it into `<scan-dir>/ghidra-proj/`. That takes minutes for a large Mach-O and about 1.2 times the binary's size on disk. Later requests reopen the project in a few seconds.

## LLM providers

Credentials are entered once in the **Config** tab and stored on the server in `~/.malimite/llm-config.json` (`LLM_CONFIG_PATH`), written atomically with mode `0600`. Secrets are never sent back to the browser. For a built-in provider the lookup order is a per-request key, then the Config tab, then the server `.env`.

The Config tab lists only providers you added. Every provider dropdown elsewhere (upload form, AI Assistant, AI Fix, Auto Enhance) lists only providers that are connected. Built-in providers are OpenAI, Anthropic, DeepSeek, Zai GLM, AWS Bedrock, Ollama and Claude OAuth.

**Custom providers.** Add any OpenAI-compatible or Anthropic-compatible endpoint with an ID, display name, protocol, base URL, API key, model list and extra headers. Presets exist for OpenCode Go, OpenRouter, Groq, Together AI, Mistral, Fireworks, xAI, Google Gemini (through its OpenAI-compatible endpoint), LM Studio and vLLM. The base URL is used as typed. Malimite appends `/chat/completions` for the OpenAI protocol and `/messages` for the Anthropic protocol, so include the version path in the URL. Extra header values can use a `{session}` placeholder, which is replaced by the scan ID.

Tool calling is not checked per model. If a model rejects tools, the AI Assistant shows the provider's HTTP error.

**Claude Pro/Max.** The `claude-oauth` provider sends requests under a Claude subscription instead of a pay-per-token API key. Sign in once:

```bash
java -jar cli/target/malimite-cli.jar claude-login             # browser flow
java -jar cli/target/malimite-cli.jar claude-login --import    # reuse a `claude /login` session
```

The credentials are stored in `~/.malimite/anthropic-oauth.json` and refreshed by whichever process uses them. A Docker container has no browser, so sign in on the host and run `sync-claude-oauth.sh` to copy the session in.

## Triage, AI Fix and Auto Enhance

**Triage.** A finding can be set to `open`, `false_positive`, `accepted_risk` or `fixed`, with an optional severity override, CVSS override and note. Suppressed statuses are excluded from risk counts and SARIF. A triage change applies to every occurrence of the same rule. `report.html` and `findings.sarif` are rebuilt after each change.

**AI Fix.** Asks the configured LLM to rewrite a finding's description, evidence, risk, proof of concept and remediation, using the finding and, for function-level findings, the decompiled source. The rewrite is stored in separate `Override*` columns, so the scanned text is never modified and **Revert** restores it. You choose which fields to rewrite.

**Auto Enhance.** Runs AI Fix over findings you select, as a background job on the server. It keeps running if you close the browser. You can follow progress in an activity log, cancel the batch, and retry a single failed finding. Only one job runs per scan at a time. A whole run counts once against the chat rate limit, and `AUTO_ENHANCE_CONCURRENCY` (default 2) limits parallel LLM calls inside a run.

## HTML report

`report.html` is a single self-contained file, bilingual (Indonesian and English) with a language toggle. It has a cover page, executive summary, risk rating scale, findings grouped by rule, MASVS category mapping, the Security Assessment, an AndroidManifest summary for Android, a glossary and an approval sheet. A Print button prepares A4 pages for PDF. Client name, document number and sign-off fields are left as placeholders for a reviewer to fill in. The fonts load from Google Fonts, so offline rendering falls back to system fonts.

## CI/CD

There are two ways to scan a build from a pipeline.

**Through a running web service (recommended).** [`tools/malimite-ci/malimite_ci.py`](tools/malimite-ci/malimite_ci.py) is a Python client with no dependencies. It uploads a build, waits for the scan, reads the findings and decides whether to fail the pipeline. It computes its own severity gate rather than trusting the exit code of the scan process. It records the pipeline URL, commit SHA and trigger on the scan when it finds them in the CI environment. The scan itself runs on the server, so the CI runner only needs Python 3.9 or newer. Templates are in [`bitbucket-pipelines.yml`](bitbucket-pipelines.yml) and [`Jenkinsfile`](Jenkinsfile), and they default to `--fail-on NONE` so a scan reports findings without failing the build. Both templates download the client from this repository's `raw.githubusercontent.com` URL. You can also copy the script into your own pipeline. [`deploy/EC2_DEPLOYMENT.md`](deploy/EC2_DEPLOYMENT.md) describes standing up the server.

**With a Docker image that runs the CLI.** Useful when you do not want a server dependency. [`deploy/Dockerfile`](deploy/Dockerfile) packages Ghidra 12.0.4, JADX and the CLI. [`.github/workflows/publish-docker.yml`](.github/workflows/publish-docker.yml) publishes it to GHCR on version tags, and [`.github/workflows/ipa-scan.yml`](.github/workflows/ipa-scan.yml) and [`.gitlab/malimite.yml`](.gitlab/malimite.yml) use it. The GitLab template pulls `ghcr.io/insomn14/malimite:latest`. Set `MALIMITE_IMAGE` if you fork the repository, because GHCR images are namespaced by owner.

## Slack bot

A Socket Mode bot, so no public URL is needed.

```bash
cd bot/python
cp .env.example .env     # set SLACK_APP_TOKEN and SLACK_BOT_TOKEN
./run.sh
```

Send the bot an `.ipa`, `.apk` or `.xapk` in a direct message. It replies with a summary sorted by severity and attaches the HTML report and SARIF file. See [`bot/python/README.md`](bot/python/README.md) for the Slack app setup.

## Configuration reference

### Command line

```
malimite [OPTIONS] <ipa|apk|xapk>
  -o, --out=<dir>            Output directory
  -g, --ghidra=<dir>         Ghidra install (env GHIDRA_HOME)
  -j, --jadx=<dir>           JADX install (env JADX_HOME)
      --sarif                Write findings.sarif
      --html                 Write report.html
      --llm                  Enable LLM review
      --llm-provider=<p>     openai | claude | claude-oauth | deepseek | ollama | bedrock | glm | custom
      --llm-model=<m>        Model ID (env LLM_MODEL)
      --llm-mode=<mode>      See the modes table above
      --include-package=<p>  Extra first-party Java package prefix (repeatable)
      --llm-concurrency=<n>  Parallel LLM calls. 0 uses the default: 2 for Claude OAuth, 8 for an API key
      --max-enrich-functions=<n>
                             Cap on functions the LLM reviews (0 means no cap)
      --decompiler=<d>       Android backend: jadx (default) or asc (env MALIMITE_DECOMPILER)
      --asc-home=<dir>       Droid ASC checkout (env ASC_HOME)
      --max-asc-classes=<n>  Cap on classes the ASC backend decompiles
      --decompile-threads=<n>
                             Parallel ASC workers, default 8
      --ios-engine=<e>       ghidra (default) or native (env MALIMITE_IOS_ENGINE)
      --assessment / --no-assessment
                             Security Assessment, on by default
      --fail-on=<severity>   Exit 1 if SARIF results reach HIGH, MEDIUM or LOW

malimite claude-login [--import | --access-token=... --refresh-token=... --expires-at-ms=...]
```

With the native iOS engine, rules that need Ghidra's pseudocode are skipped and listed under `rulesNotEvaluated` in `scan.json`. With `--llm`, the native engine skips unnamed `sub_*` functions and caps review at 1500 functions unless `--max-enrich-functions` is set.

### Environment variables

| Variable | Purpose |
|---|---|
| `GHIDRA_HOME`, `JADX_HOME`, `JADX_PATH` | Tool locations |
| `ASC_HOME`, `MAX_ASC_CLASSES`, `DECOMPILE_THREADS`, `MALIMITE_DECOMPILER` | Same as the matching CLI flags |
| `MALIMITE_IOS_ENGINE` | Same as `--ios-engine`. The old `--ios-light` flag and `light` value still work as aliases of `native` |
| `MALIMITE_LEARNED_RULES`, `MALIMITE_LEARNED_RULES_IOS`, `MALIMITE_LEARNED_RULES_ANDROID` | Learned-rules files. Defaults are under `~/.malimite/` |
| `MALIMITE_LEARNED_MAX_SEVERITY` | Highest severity a learned rule may report. Default `MEDIUM` |
| `LLM_PROVIDER`, `LLM_MODEL`, `LLM_MAX_TOKENS` | LLM defaults |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`, `DEEPSEEK_BASE_URL`, `OLLAMA_BASE_URL` | Provider credentials and endpoints. `OLLAMA_BASE_URL` defaults to `http://localhost:11434` |
| `LLM_ENRICH_CONCURRENCY`, `MAX_ENRICH_FUNCTIONS` | Same as `--llm-concurrency` and `--max-enrich-functions` |
| `LLM_CONFIG_PATH` | Where the Config tab stores providers. Default `~/.malimite/llm-config.json` |
| `CLAUDE_CODE_CREDENTIALS_PATH` | Where `claude-login --import` looks for an existing `claude /login` session |
| `SCAN_DIR` | Web service scan directory. Default `/tmp/malimite-scans` |
| `API_KEY` | Optional `X-Api-Key` for the web API |
| `MAX_CONCURRENT_SCANS`, `SCAN_RATE_PER_MIN`, `SCAN_RETENTION_DAYS` | Scan queue limit, upload rate limit, and how many days to keep scans (0 keeps everything) |
| `CHAT_RATE_PER_MIN`, `AUTO_ENHANCE_CONCURRENCY` | Shared LLM rate limit and Auto Enhance parallelism |
| `SLACK_WEBHOOK_URL`, `SLACK_NOTIFY_MIN_SEVERITY`, `PUBLIC_BASE_URL` | Optional Slack message when a scan finishes |
| `MALIMITE_BIND` | Host address the compose file publishes the web port on. Default `127.0.0.1` |

## Detection

The rule catalogs are derived from [OWASP MASTG](https://mas.owasp.org/MASTG/). iOS rules keep their legacy `MSTG-*` IDs and Android rules use `MASTG-TEST-*` IDs. The iOS catalog is `VulnerabilityCatalog` and the Android catalog is `AndroidVulnerabilityCatalog`; Android rules cover JADX output, the manifest and Network Security Config, and optionally Ghidra output for arm64 libraries.

Rules an LLM proposes must pass quality gates before they are saved. Each alternative in the regex has to name something specific such as an API, class or constant, short generic words need word boundaries, and a new rule may not match more than about 3 percent of the other functions in the same app. At scan time a learned rule that matches more than 20 functions reports nothing, and learned findings are capped at `MEDIUM`.

An absence finding such as "no certificate pinning" is only reported when the app uses the feature in question. When the code contains a bytecode interpreter, a missing root, jailbreak, Frida or anti-debug check is reported as `UNKNOWN`, and the interpreter is listed as its own control.

## Project layout

```
core/       Analysis engine: Ghidra and JADX runners, scanners, Assessment, LLM, SARIF, HTML
cli/        Command line entry point (malimite-cli.jar)
web/        FastAPI service and single-page UI
tools/      malimite-ci, the CI client
bot/python/ Slack bot
deploy/     Dockerfiles, compose files, EC2 guide, seed rules
watcher/    Folder watcher that scans files dropped into a directory
api/        Older Javalin REST API, kept for the original Docker stack
worker/     Older Redis queue consumer, kept for the original Docker stack
bot/        Older Slack, Telegram and Discord bots in Java
.github/    Tests, release and image publishing workflows
PHASES.md   Development history and plan
```

## Testing

```bash
mvn test -pl core,cli                                          # Java
python -m unittest discover web/tests                          # web service, run from the repo root
python -m unittest discover tools/malimite-ci -p "test_*.py"  # CI client
python -m unittest discover bot/python -p "test_*.py"          # Slack bot
```

At commit `9a11f3c` the Java suite ran 319 tests (3 skipped) and passed. The web suite ran 415 tests, of which 2 fail without a server-side DeepSeek key. The CI client ran 43 tests and the bot 23, and both passed. All of these run on every pull request and on `main`.

## Status and known gaps

- No automated test scans a real `.ipa` or `.apk` in CI, because that needs Ghidra and JADX on the runner.
- The Telegram and Discord bots in `bot/` only queue a scan and reply with its ID. The Python Slack bot is the one that returns results.
- `api/` and `worker/` are older components. The web service replaces them.
- Metrics and richer health checks are not implemented yet.

## Acknowledgements

Malimite-Core builds on the work below.

- **[Malimite](https://github.com/LaurieWired/Malimite)** by [LaurieWired](https://github.com/LaurieWired), Apache-2.0. The Ghidra-backed analysis design was ported with the Swing interface removed:
  - `GhidraProject` became `GhidraRunner`
  - `DynamicDecompile` and `FileProcessing` became `MalimiteAnalyzer` and `IpaExtractor`
  - `AIBackend` became `LlmEnricher`
  - `DecompilerBridge/ghidra/DumpClassData.java` became the bundled Ghidra post-script
  - `SQLiteDBHandler` became `SqliteStore`
- **[REipa](https://github.com/JRBusiness/REipa)** by JRBusiness, MIT. Its Rust Mach-O, Objective-C and arm64 pipeline showed that a large IPA can be decompiled in seconds with little memory, which inspired the native iOS engine. The Java engine in `core/` is an independent implementation and contains no REipa code.
- **[Ghidra](https://github.com/NationalSecurityAgency/ghidra)** (NSA) for iOS and native-library decompilation.
- **[JADX](https://github.com/skylot/jadx)** (skylot) for Android DEX to Java.
- **[Droid ASC](https://pypi.org/project/droidasc/)**, an Android decompiler backend released separately, inspired by [MG1937/ASC](https://github.com/MG1937/ASC) and built on [Androguard](https://github.com/androguard/androguard).
- **[OWASP MASTG and MASVS](https://mas.owasp.org/)**, which the rule catalogs derive from (CC BY-SA 4.0).
- **[SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)** from OASIS, used as the result format.

[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) lists every dependency with its license and says whether it is bundled, invoked as an external tool, or derived from.

## License

Apache License 2.0. See [`LICENSE`](LICENSE). Malimite is also Apache-2.0 licensed; its license is at [github.com/LaurieWired/Malimite](https://github.com/LaurieWired/Malimite/blob/main/LICENSE).
