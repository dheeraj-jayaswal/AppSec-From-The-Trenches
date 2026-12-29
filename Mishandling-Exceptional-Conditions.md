# Mishandling Exceptional Conditions — Methodology Note

> **Author:** Dheeraj Kumar Jayaswal — Senior Penetration Tester | 10+ Years Offensive Security
>
> **Category:** OWASP **A10:2025 Mishandling of Exceptional Conditions** · **CWE:** CWE-755 / CWE-209 / CWE-390 *(named; verify before a report)*
>
> **Severity:** Varies — from information disclosure (verbose errors) to **security-control bypass** when an error path **fails open**.

> This is a **methodology note**, not a runnable lab. The two concrete mechanics it covers already have
> dedicated coverage: verbose errors/stack traces → [Security-Misconfiguration.md](Security-Misconfiguration.md)
> and [Sensitive-Data-Exposure.md](Sensitive-Data-Exposure.md); fail-open auth/validation logic is tested
> inside the relevant control's lab.

---

## What It Is

How the app behaves when something goes wrong — exceptions, timeouts, malformed input, downstream
failures. Two failure modes matter for security:

- **Fail-open:** an error in a security decision defaults to *allow* (an auth check that throws and is
  caught as "proceed", a feature flag that defaults on, a dependency timeout that skips validation). The
  control silently stops protecting.
- **Information leakage:** unhandled exceptions return stack traces, SQL errors, internal paths,
  framework/version detail, or partial data to the user — recon gold and sometimes direct disclosure.

Also in scope: inconsistent error handling that enables enumeration (different responses for
valid vs invalid users), and resource-exhaustion paths (unreleased locks/connections).

## What to assess

- Force errors (malformed input, oversized payloads, broken dependencies, race/timeout conditions) and
  observe: does a **security check fail open**? does the response **leak internals**? is behaviour
  **consistent** (no user/record enumeration via differential errors)?
- Check that exceptions in authn/authz/validation default to **deny**, not allow.
- Confirm generic user-facing errors with a correlation id, full detail **server-side only**.

## Remediation (high level)

Design security-critical paths to **fail closed** (deny by default on error); catch exceptions at a
boundary and return generic errors to users while logging full detail server-side (A09); make error
responses uniform to prevent enumeration; ensure cleanup (locks, connections, temp files) on every path;
don't let a downstream failure skip a security step.

## References (verify before quoting in client work)

- OWASP Top 10 (2025) **A10**; OWASP Error Handling Cheat Sheet.
- CWE-755 (improper handling of exceptional conditions), CWE-209 (error message info exposure), CWE-390
  (detection of error condition without action).
