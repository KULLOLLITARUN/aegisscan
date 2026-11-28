# Security Policy

AegisScan analyses untrusted code, so its own security matters. Thank you for helping keep it safe.

## Supported versions

Only the latest release on the `main` branch receives security fixes. The project is at an early
version (0.1.x); there are no long-term-support branches.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

1. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose
   **Report a vulnerability**.
2. If that option is not available, open an issue titled "Security contact request" with **no
   technical details**, and the maintainer will arrange a private channel.

Please include:

- what you found and where (file, endpoint or command),
- steps to reproduce, or a minimal example input,
- the impact you expect (for example "a scanned repository can run script in the web UI").

You can expect an acknowledgement within a few days. Fixes for confirmed issues are prepared in
private and released together with a short description of the problem.

## What is in scope

- The scanner and its CLI (`main.py`, `scanner/`).
- The web server (`scanner/server/`) and the web UI (`ui/`), in local and hosted mode.
- Anything that lets scanned code (a folder, an upload or a Git URL) break out of the scan: run
  commands, read or write files outside the workspace, or inject script into a report or the UI.
- Access-control problems in hosted mode (the shared access token, host and origin checks, upload
  and clone limits).
- Secret handling: keys or tokens leaking into logs, reports, exports or prompts sent to an LLM.

## What is out of scope

- Findings the scanner reports about the code you scan. A wrong or missing finding is an accuracy
  bug, not a vulnerability; please open a normal issue.
- Problems that need an attacker who already holds the hosted access token and only uses the
  documented features within the configured limits.
- Weaknesses in third-party tools the scanner can call (Bandit, Semgrep, Gitleaks, OSV-Scanner).
  Report those to their own projects.

## Running AegisScan safely

- Local mode listens on `127.0.0.1` only. Leave it that way unless you set an access token.
- Hosted mode refuses to start without `AEGISSCAN_ACCESS_TOKEN` (16 or more random characters).
  Keep the token out of the repository; `.env` is git-ignored.
- Treat reports as sensitive: they can quote lines from the code you scanned.
- Use `--privacy redact` or `--privacy strict` before sending code to an LLM provider.
