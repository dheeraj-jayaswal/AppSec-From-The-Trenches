# Lab: Cookie Security → Protective-Attributes Fix

Backs **[Cookie-Security.md](../../Cookie-Security.md)**. An auditor over a session cookie's attributes:
the vulnerable version omits HttpOnly/Secure/SameSite, uses a broad Domain, and has no bounded lifetime;
the fix sets them all and uses the `__Host-` prefix.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy session `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_cookies.py` | ❌ no HttpOnly/Secure/SameSite, broad Domain, unbounded lifetime |
| `fixed_cookies.py` | ✅ HttpOnly + Secure + SameSite + `__Host-` (host-only, Path=/) + Max-Age |

```bash
python3 vulnerable_cookies.py   # lists each missing protection → concrete attack
python3 fixed_cookies.py        # audit clean
```

**Then verify for real** against [`../vuln-app/`](../vuln-app/) *(Phase 2)* — inspect `Set-Cookie` in
Burp/DevTools.

- **EVIDENCE:** VERIFIED in the lab (missing flags pre-fix; clean post-fix).
- **FACT:** each flag maps to a distinct attack (HttpOnly↔XSS theft, Secure↔MITM, SameSite↔CSRF).
  `__Host-` forces Secure+Path=/+host-only. SameSite is partial CSRF defense — pair with a token (see
  the csrf lab). CWE-614/1004 by name; verify before a report.
