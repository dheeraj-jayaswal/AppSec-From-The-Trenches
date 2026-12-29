# Server-Side Template Injection (SSTI) — Enterprise Penetration Testing Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Senior Penetration Tester | 10+ Years Offensive Security
>
> **Category:** Injection — OWASP A05:2025 · **CWE:** CWE-1336 / CWE-94 *(named; verify before a report)*
>
> **Severity:** High to Critical — expression evaluation server-side, frequently escalating to RCE.

> 🧪 **Local practice target:** spin up **[`labs/vuln-app/`](labs/vuln-app/)** (`python3 labs/vuln-app/app.py` → http://127.0.0.1:5000/render?tpl=) and practise against it — localhost only, host-safe (confined eval).

---

## What It Is

User input is concatenated into **template source** and the engine evaluates it, so attacker
expressions run server-side. Depending on the engine (Jinja2, Twig, Freemarker, Velocity, ERB,
Handlebars, etc.) this ranges from data disclosure to full RCE via object/gadget traversal.

Common in: emails/notifications with user-controlled templates, "custom report" builders, CMS theme
fields, and anywhere input lands inside a template rather than being passed as a variable.

## Discovery

- The canonical probe is a math expression: inputs like `{{7*7}}` / `${7*7}` / `#{7*7}` returning `49`
  prove server-side evaluation (vs `{{7*7}}` echoed literally = not vulnerable).
- Fingerprint the engine with engine-specific syntax, then map the reachable object graph.

## Exploitation (authorized testing only)

Confirm evaluation with the math probe, then demonstrate impact conservatively (e.g. read a non-
sensitive server-side variable). Escalation to RCE uses engine-specific gadget chains — only pursue
within the rules of engagement, and prefer a proof-of-concept marker over running system commands on a
client host.

## Remediation

1. **Never build template source from user input.** Pass input as **context variables** to the engine,
   not as part of the template string.
2. Use a **sandboxed / logic-less** template engine and keep auto-escaping on.
3. If user-authored templates are a genuine requirement, run them in a strongly sandboxed environment
   with no access to builtins/OS, ideally out-of-process.

## Detection (defender's view)

Alert on template-engine exceptions tied to request parameters, and on the web user spawning child
processes (RCE escalation). Log and review any feature that compiles templates from stored user input.

## 🧑‍💻 Hands-On — Runnable Lab (vulnerable → prove → fixed)

> ▶ **Offline skill drill (pure-Python, no deps):** **[`labs/ssti/`](labs/ssti/)** — input becomes template source and `{{expr}}` is evaluated (`{{7*7}}`→49, server secret disclosed); fixed = input substituted as escaped data, no eval. Non-weaponized (no `os` reachable), dummy `CANARY-7F3A`. Then practise against `labs/vuln-app/`'s `/render`.

## References (verify before quoting in client work)

- OWASP Top 10 (2025) A05 Injection; OWASP Testing Guide — SSTI.
- CWE-1336 (improper neutralization of special elements in a template engine); CWE-94 (code injection).
- PortSwigger Web Security Academy — SSTI labs.
