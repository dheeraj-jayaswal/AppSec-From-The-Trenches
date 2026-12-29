# Security Logging & Alerting Failures — Methodology Note

> **Author:** Dheeraj Kumar Jayaswal — Senior Penetration Tester | 10+ Years Offensive Security
>
> **Category:** OWASP **A09:2025 Security Logging & Alerting Failures** · **CWE:** CWE-778 / CWE-223 *(named; verify before a report)*
>
> **Severity:** Usually Low/Medium on its own, but it is a **force multiplier** — it's why breaches go undetected for months. Assess it as a program gap, not a single exploitable bug.

> This is a **methodology note**, not a runnable lab — logging/alerting maturity is assessed against a
> program and its telemetry, which doesn't drill offline meaningfully. The other labs' "Detection"
> sections are the per-vuln companion to this page.

---

## What It Is

The application (and its stack) fails to **record** security-relevant events, fails to **protect/retain**
those logs, or fails to **alert** on them in time to respond. An attacker's recon, brute force,
access-control failures, and exploitation leave no usable trace — or traces no one is watching.

## What to assess

- **Coverage:** are these logged with enough context (who/what/when/where, correlation id)? —
  authentication (success + failure), access-control failures (403s), input-validation failures,
  high-value actions (money movement, role changes, exports, deletes), and server-side errors.
- **Integrity & retention:** logs centralized (shipped off-host), tamper-resistant, time-synced, and
  retained long enough for IR and compliance.
- **Alerting & response:** thresholds/anomaly rules on the above (e.g. credential-stuffing spikes, a
  low-priv account hitting admin routes), routed to someone who acts, with tested runbooks.
- **Hygiene (don't over-log):** logs must **not** contain secrets, passwords, tokens, full PANs, or
  excessive PII — that turns the log store into a breach target (ties to
  [Sensitive-Data-Exposure.md](Sensitive-Data-Exposure.md)).

## How to test (safely)

Generate benign security events (failed logins, a 403 on an admin route, a blocked injection probe) and
confirm whether they are logged **and** whether an alert fires. Absence of either is the finding. Check
log fields for leaked secrets. Review retention/centralization with the client rather than exfiltrating
logs.

## Remediation (high level)

Define a security-event catalogue and log it consistently with correlation ids; centralize to a
tamper-resistant store (SIEM) with sane retention; build alerts + runbooks for the high-value events;
redact secrets/PII at the logging layer; exercise detection with purple-team drills.

## References (verify before quoting in client work)

- OWASP Top 10 (2025) **A09**; OWASP Logging Cheat Sheet.
- CWE-778 (insufficient logging), CWE-223 (omission of security-relevant information), CWE-532 (info in logs).
- NIST SP 800-92 (log management) — confirm current guidance.
