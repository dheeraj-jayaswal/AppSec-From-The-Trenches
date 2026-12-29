# Broken Access Control — Enterprise Penetration Testing Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Senior Penetration Tester | 10+ Years Offensive Security
>
> **Category:** OWASP **A01:2025 Broken Access Control** · **CWE:** CWE-862 / CWE-285 / CWE-639 *(named; verify before a report)*
>
> **Severity:** High to Critical — unauthorized data access, privilege escalation, and administrative takeover.

> 🧪 **Local practice target:** spin up **[`labs/vuln-app/`](labs/vuln-app/)** (`python3 labs/vuln-app/app.py` → http://127.0.0.1:5000/admin/delete?user=) and practise against it — localhost only, host-safe (simulated).

---

## What It Is

Access control decides *who can do what*. It breaks in two broad ways:

- **Object-level (horizontal)** — a user reaches another user's data by changing an identifier. This is
  **IDOR** — see its dedicated page/lab ([IDOR.md](IDOR.md), [`labs/idor/`](labs/idor/)).
- **Function-level (vertical)** — a lower-privileged user invokes an action or route reserved for a
  higher role (admin functions, management endpoints) because the server doesn't check the role —
  "forced browsing". That's the focus here.

Also in scope: missing authorization on APIs, CORS-enabled trust of arbitrary origins, metadata/field
tampering (role in a JWT/body), and static files that should be protected.

## Discovery

- Enumerate privileged functions/routes (admin, management, bulk, export) and call them as a
  **low-privileged** (and unauthenticated) user. If the UI hides a button, request the endpoint directly.
- Tamper with role/permission signals (JWT claims, hidden form fields, `isAdmin` params).
- Test every method/route — GET vs POST, and "API-only" endpoints behind a SPA.
- Compare behaviour across two accounts of different privilege.

## Exploitation (authorized testing only)

Prove the weakest safe case first (read an admin-only page, or perform a reversible admin action on a
test object). Escalate conservatively; don't delete or modify real client data to "prove" impact when a
read or a reversible action suffices.

## Remediation

1. **Enforce authorization server-side on every request**, deny-by-default; never rely on the UI hiding
   options.
2. Use a **centralized** access-control mechanism (one policy layer), not per-handler ad-hoc checks.
3. Check **both** object ownership (horizontal) and role/permission (vertical) on sensitive operations.
4. Don't trust client-supplied role/identity (JWT must be verified — see [JWT-Attacks.md](JWT-Attacks.md));
   log access-control failures and alert on spikes.

## Detection (defender's view)

Alert on access-control failures (403s) clustering by account, low-privilege accounts hitting admin
routes, and role/permission changes. Centralized authz makes these events loggable in one place.

## 🧑‍💻 Hands-On — Runnable Lab (vulnerable → prove → fixed)

> ▶ **Offline skill drill (pure-Python, no deps):** **[`labs/access-control/`](labs/access-control/)** — a `user` role performs an admin function and forced-browses the admin panel; fixed = centralized per-function RBAC, deny-by-default. Dummy `CANARY-7F3A`. Pairs with [`labs/idor/`](labs/idor/) (object-level). Then practise against `labs/vuln-app/`'s `/admin/delete`.

## References (verify before quoting in client work)

- OWASP Top 10 (2025) **A01 Broken Access Control**; OWASP Authorization Cheat Sheet.
- CWE-862 (missing authorization), CWE-285 (improper authorization), CWE-639 (authorization bypass via key).
- PortSwigger Web Security Academy — access control labs.
