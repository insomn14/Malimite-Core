# Security Policy

## Supported Versions

Malimite-Core is pre-1.0 and ships from a single line of development.
Security fixes are applied to the `main` branch and released in the next
patch release. Older releases do not receive backports, so please upgrade to
the latest release before reporting a problem.

| Version          | Supported          |
| ---------------- | ------------------ |
| 0.3.x (latest)   | :white_check_mark: |
| < 0.3.0          | :x:                |

The latest release is listed on the
[Releases page](https://github.com/insomn14/Malimite-Core/releases).

## Reporting a Vulnerability

Please do not report security vulnerabilities in public issues, pull
requests, or discussions.

Report them privately through GitHub's private vulnerability reporting:

1. Open the [Security tab](https://github.com/insomn14/Malimite-Core/security)
   of this repository.
2. Choose **Report a vulnerability**.
3. Describe the issue and include, where you can:
   - the affected component (CLI, web service, REST API, Slack bot, watcher,
     or CI client) and the version or commit,
   - steps to reproduce or a proof of concept,
   - the impact you expect, and any suggested fix.

### What to expect

- **Acknowledgement:** within 7 days of your report.
- **Updates:** at least every 14 days until the report is resolved.
- **Accepted reports:** we will confirm the issue, work on a fix in a private
  advisory, publish a patched release, and credit you in the advisory unless
  you prefer to stay anonymous.
- **Declined reports:** we will explain why, for example when the behavior is
  intended or out of scope. You are welcome to reply with more information.

This is a volunteer-maintained project, so these timelines are targets, not
guarantees. Please allow a reasonable period for a fix before any public
disclosure.

### Scope

In scope: vulnerabilities in Malimite-Core's own code and configuration, such
as authentication or authorization flaws in the web service and REST API,
unsafe handling of uploaded app packages, path traversal, command injection,
or leaked secrets such as LLM API keys.

Out of scope: vulnerabilities in the apps you analyze with the tool,
vulnerabilities in third-party tools it drives (Ghidra, JADX, Droid ASC) or in
LLM providers, which should be reported to those projects, and findings that
require an already compromised host.

Malimite-Core is intended for software you are authorized to analyze. Please
test only against instances and data you own or have permission to use.
