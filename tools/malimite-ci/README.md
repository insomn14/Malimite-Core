# malimite-ci

Thin HTTP client for driving a `malimite-web` server from a CI/CD pipeline. Uploads an
APK/IPA/XAPK, waits for the scan, and fails the build (non-zero exit) if a finding at or above
`--fail-on` is present.

**Zero third-party dependencies** — stdlib only (`urllib`), so it runs on any CI runner with
Python 3.9+ and no `pip install` step.

## Why this exists instead of relying on the scan's own exit code

- `POST /api/v1/scans`'s returned `exit_code` reflects subprocess success/failure only — never a
  severity policy.
- `malimite-cli.jar`'s own `--fail-on` flag **is not passed through** when the web service runs
  the CLI as a subprocess, so it has no effect via the API even though the flag exists on the CLI.

This script is the one place severity-gating policy lives for anything driving Malimite over the
REST API — it fetches `/vulnerabilities` and computes the gate itself, the same way
`Main.computeExitCode()` does on the CLI side (see `should_fail()`'s docstring-equivalent
comment in `malimite_ci.py` for the exact severity-matching semantics, which intentionally mirror
the Java implementation exactly).

## Usage

```bash
python3 malimite_ci.py \
  --url http://malimite.internal:7070 \
  --api-key "$MALIMITE_API_KEY" \
  --file app-release.apk \
  --fail-on HIGH
```

| Flag | Default | Notes |
|---|---|---|
| `--url` | *(required)* | Base URL of the `malimite-web` server |
| `--api-key` | `$MALIMITE_API_KEY` | Sent as `X-Api-Key`. Required if the server has `API_KEY` set |
| `--file` | *(required)* | Path to the `.ipa`/`.apk`/`.xapk` to scan |
| `--fail-on` | `HIGH` (script) / `NONE` (both CI templates) | `NONE`, `LOW`, `MEDIUM`, or `HIGH` — see severity semantics below. The CI templates default to `NONE` (monitoring mode, build never fails); pass this explicitly when invoking the script directly |
| `--llm-enabled` | off | Enables LLM enrichment for this scan (slower, spends API quota) |
| `--no-assessment` | off | Disables the Security Assessment controls inventory |
| `--timeout` | `1800` | Max seconds to wait for the scan to finish |
| `--poll-interval` | `5` | Seconds between status polls |
| `--json-out` | — | Write a machine-readable summary (`scan_id`, severity counts, verdict) for a later pipeline step |
| `--ci-pipeline-url` | auto-detected | Link to this pipeline run, shown in the web UI (see below) |
| `--ci-commit-sha` | auto-detected | Commit SHA this scan was built from |
| `--ci-triggered-by` | auto-detected | Free-form label for what started this scan |
| `--no-ci-autodetect` | off | Disable CI environment detection entirely |
| `--slack-webhook-url` | `$MALIMITE_SLACK_WEBHOOK_URL` | Posts a summary for **every** completed scan, regardless of `--fail-on` verdict — see "Monitoring mode" below |

### Monitoring mode (`--fail-on NONE`) + Slack notifications

This is the **default in both CI templates** ([`bitbucket-pipelines.yml`](../../bitbucket-pipelines.yml)
and [`Jenkinsfile`](../../Jenkinsfile)): developer builds keep shipping, and the scan reports
findings for review rather than blocking the pipeline. Running with `--fail-on NONE` is a
deliberate, supported configuration — not a workaround. The scan still runs, findings are still
recorded and reviewable in the web UI, but the build is never gated on them. This trades
automatic enforcement for avoiding false-positive-driven pipeline friction while a security team
is still triaging a new or historically large finding backlog, or while rolling a scanner out
without risking developer pushback from day one.

(Note: `malimite_ci.py`'s own flag default is still `HIGH` for direct command-line use — the
templates always pass `--fail-on` explicitly, so this only affects someone invoking the script by
hand without the flag.)

The risk this mode introduces on its own: nothing guarantees a human actually looks at the
results before the build (and whatever it deploys) proceeds. `--slack-webhook-url` closes that
gap — a summary (finding counts, severity breakdown, gate verdict, a link to the full report) is
posted to Slack for **every** completed scan, whether or not it would have failed the build. This
makes "scan ran but nobody looked" an explicit choice a team has to not act on, rather than a
silent gap.

```bash
python3 malimite_ci.py \
  --url "$MALIMITE_URL" --api-key "$MALIMITE_API_KEY" \
  --file app-release.apk \
  --fail-on NONE \
  --slack-webhook-url "$MALIMITE_SLACK_WEBHOOK_URL"
```

Create the webhook under your Slack app's **Incoming Webhooks** feature (one URL per channel);
store it as a CI secret (`MALIMITE_SLACK_WEBHOOK_URL`), never in a committed pipeline file.

A Slack delivery failure (bad URL, Slack outage, network blip) is logged to stderr as a warning
and **never changes the process exit code** — a notification side-channel must not become a new
way for an otherwise-clean build to fail. This is independent of `--fail-on`: a Slack delivery
failure doesn't affect the severity gate's own pass/fail verdict either, which is computed purely
from the scan's findings.

### CI metadata auto-detection

A scan started by this script is tagged with an optional `ci_pipeline_url`/`ci_commit_sha`/
`ci_triggered_by` (stored in the scan's `meta.json`, returned by `GET /api/v1/scans/{id}`) so it's
distinguishable in the web UI from a manual upload. These are auto-detected from well-known
environment variables — no configuration needed on Bitbucket Pipelines, Jenkins, or GitHub
Actions:

| CI system | Detected from |
|---|---|
| Bitbucket Pipelines | `BITBUCKET_BUILD_NUMBER`, `BITBUCKET_REPO_FULL_NAME`, `BITBUCKET_COMMIT` |
| Jenkins | `JENKINS_URL`/`BUILD_URL`, `GIT_COMMIT` |
| GitHub Actions | `GITHUB_ACTIONS`, `GITHUB_SERVER_URL`, `GITHUB_REPOSITORY`, `GITHUB_RUN_ID`, `GITHUB_SHA` |

Explicit `--ci-*` flags always override auto-detection. `--no-ci-autodetect` disables it entirely
(the scan is then untagged unless `--ci-*` flags are also passed).

### `--fail-on` severity semantics (matches the CLI's `--fail-on` exactly)

| Value | Trips the gate (exit 1) when... |
|---|---|
| `HIGH` | any active finding is `CRITICAL` or `HIGH` |
| `MEDIUM` | any active finding is `CRITICAL`/`HIGH`/`MEDIUM` |
| `LOW` | **any** active finding at all exists, including `INFO` |
| `NONE` | never — always exits 0 |

"Active" excludes findings with `status` `false_positive` or `fixed` (matches
`VulnerabilityRecord.isSuppressed()` on the Java side and `SarifExporter`'s `MALIMITE004` filter)
— `accepted_risk` findings still count, since they're reviewed but not suppressed. A reviewer's
triage override (`effective_severity`) is honored over the original scanner-assigned severity.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed; no finding met `--fail-on` (or `--fail-on NONE`), and with `--dynamic` no CONFIRMED finding met `--fail-on-confirmed` |
| `1` | A finding at/above `--fail-on` was found, or (with `--dynamic`) a finding this session CONFIRMED is at/above `--fail-on-confirmed` — **fail the build**. `--json-out` says which gate tripped |
| `2` | Usage/configuration error (bad args, file not found, `--dynamic` without `--consent-reference`) |
| `3` | Could not reach the server, or an HTTP/network error (including a read timeout) occurred (static phase) |
| `4` | The scan itself errored server-side, or exceeded `--timeout` while still running |
| `5` | `--dynamic` phase failed: the session API refused (e.g. HTTP 409 device busy or runner offline, 400 unknown probe), `--device auto` found no ready device, no probe was selected or more than 12 were, the session was aborted, the session **ended in state `error`** (e.g. APK install failed; it is still finalized so the record is kept, but it never gives a green gate), it did not reach `running` / finish within `--session-timeout`, or the job got SIGTERM. Any HTTP/network error during the dynamic phase is 5, not 3 |

## Dynamic gate (`--dynamic`)

After the static scan, `--dynamic` runs one Dynamic Analysis session on a device and can fail the
build on findings it **confirms** at runtime. It needs `DYNAMIC_ENABLED=true` on the server and a
connected runner (see `docs/dynamic-analysis/RUNNER.md`). Android (`.apk`) scans only.

```bash
python3 malimite_ci.py \
  --url "$MALIMITE_URL" --api-key "$MALIMITE_API_KEY" \
  --file app-release.apk --fail-on NONE \
  --dynamic --consent-reference "SEC-1234" \
  --device auto --probe-preset findings --duration 120 \
  --fail-on-confirmed HIGH --json-out malimite-result.json
```

Flow: scan → wait done → create session → wait `running` → observe for `--duration` → stop → wait
`done`/`error` → finalize → read verdicts and the scan's findings → print a verdict table
(rule, verdict, confidence) → apply both gates.

| Flag | Default | Notes |
|---|---|---|
| `--dynamic` | off | Enable the dynamic phase |
| `--consent-reference` | *(required with `--dynamic`)* | Reference to the **human** authorization to test this app on this device (ticket, change request). The client refuses to run without it. Sent as `consent.scope_note` (max 500 chars) with `accepted: true`, `statement_version: "2026-11"` and stored with the session |
| `--device` | `auto` | A `device_id` from `GET /api/v1/dynamic/devices`, or `auto` = the first device not busy with another session |
| `--probes` | — | Comma-separated probe ids. Excludes `--probe-preset` |
| `--probe-preset` | `findings` | `findings`: probes whose manifest rules match the rule of an open finding (`DYN-` prefix stripped; a letter suffix such as `MASTG-TEST-0324b` is kept, it is a separate rule), as the web launcher does. `all`: the whole catalog |
| `--duration` | `60` | Seconds the session runs before it is stopped. Nothing drives the app's UI: only code that runs on launch or by itself is observed |
| `--capture-traffic` | off | Route the device's HTTP(S) traffic through the runner's proxy |
| `--fail-on-confirmed` | `NONE` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`: exit 1 when a finding whose `dyn_verdict` is CONFIRMED **by this session** has `effective_severity` ≥ the threshold. Findings marked `false_positive`/`fixed` are ignored |
| `--session-timeout` | `180` | Max seconds to wait for `running`, and again for the session to finish after stop |

**Only CONFIRMED fails the gate.** REFUTED, NOT_REPRODUCED and INCONCLUSIVE never do, and none of them
is proof the app is safe: a session only sees the code paths it exercised. The output and
`--json-out` say this.

With `--json-out`, the summary gets `overall_verdict` (both gates) and a `dynamic` object:
`session_id`, `device_id`, `probes`, `state`, `consent_reference`, `verdicts` (`rule_id`, `verdict`,
`confidence`), `verdict_counts`, `fail_on_confirmed`, `confirmed_failing`, `verdict`, `note`. The
existing top-level `verdict` stays the static gate only. The summary is also written when the
dynamic phase fails (exit 5): `overall_verdict` is then `error`, `dynamic.verdict` is `error`,
`dynamic.error` holds the message, and `verdict` still shows the static gate.

Keeping the device free for the next job:
- If the client fails after creating the session (timeout, abort, session error), it sends a stop,
  retried up to 3 times with backoff.
- SIGTERM (how CI cancels a job) during the dynamic phase is turned into that same clean-up path.
- If the create request itself fails client-side (e.g. a timeout), the server may still have
  created the session: the client lists the scan's sessions and stops any active one on the chosen
  device with the same consent reference, created after the request was sent (300 s clock-skew
  allowance).

While waiting, up to 2 consecutive failed polls are tolerated, and `device_lost` is treated as
transient (the server can move it back to `running`) until `--session-timeout`. A session takes at
most 12 probes; `--probe-preset all` with a larger catalog is refused before the session is created.

## Example: Bitbucket Pipelines step

```yaml
- step:
    name: Malimite Security Scan
    script:
      - python3 tools/malimite-ci/malimite_ci.py
          --url "$MALIMITE_URL"
          --api-key "$MALIMITE_API_KEY"
          --file build/outputs/apk/release/app-release.apk
          --fail-on HIGH
          --json-out malimite-result.json
    artifacts:
      - malimite-result.json
```

`MALIMITE_URL` and `MALIMITE_API_KEY` should be repository/workspace variables (`MALIMITE_API_KEY`
marked **Secured**). See [`deploy/EC2_DEPLOYMENT.md`](../../deploy/EC2_DEPLOYMENT.md) for how to
stand up the server this points at.

### When to trigger the scan

The root [`bitbucket-pipelines.yml`](../../bitbucket-pipelines.yml) and [`Jenkinsfile`](../../Jenkinsfile)
templates default to a **release-tags-only** trigger (a tag matching `v*`, not every commit/PR).
This is deliberate: a full scan can take minutes on a large APK/IPA, and the server has a bounded
concurrency budget (`MAX_CONCURRENT_SCANS`, default 3) — scanning every commit across several
teams' repos would compete for those slots and slow down everyone's build feedback loop. Scanning
only release builds trades fast-per-commit feedback for predictable, low server load.

If your team instead wants fast per-PR feedback and has the server headroom for it, trigger on
every push/PR instead (Bitbucket: `pipelines.pull-requests`/`pipelines.branches`; Jenkins: remove
the `when { tag "v*" }` block) — just size `MAX_CONCURRENT_SCANS` and the EC2 instance for the
resulting load (see `deploy/EC2_DEPLOYMENT.md`'s sizing section).

## Running the tests

```bash
cd tools/malimite-ci
python3 -m unittest test_malimite_ci -v
```

All network calls mocked at `urllib.request.urlopen` — no live server required. The
severity-gating logic (`should_fail`, `active_findings`, `severity_counts`) is tested directly as
pure functions; the upload → poll → fetch flow is tested with mocked HTTP responses, including
error paths (HTTP error, connection error, scan error state, timeout). The `--dynamic` flow is
tested against a fake server routed by path: consent required, preset selection, gate decisions,
409 busy, no ready device, abort, and timeout.

Also runs automatically on every pull request and push to `main` via `.github/workflows/ci.yml`'s
`malimite-ci-client` job.
