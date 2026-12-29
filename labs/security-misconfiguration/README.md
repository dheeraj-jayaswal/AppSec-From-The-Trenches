# Lab: Security Misconfiguration → Hardened-Baseline Fix

Backs **[Security-Misconfiguration.md](../../Security-Misconfiguration.md)**. An auditor over a
deployment config flagging the classic gaps — debug on, default creds, stack traces to users, directory
listing, exposed actuator/admin endpoints, CORS `*` with credentials — vs a hardened baseline.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_config.py` | ❌ debug + default creds + stack traces + dir listing + exposed endpoints + CORS `*`+creds |
| `fixed_config.py` | ✅ hardened: debug off, strong creds, generic errors, locked-down endpoints, explicit CORS |

```bash
python3 vulnerable_config.py   # lists each misconfig (e.g. /actuator/env leaks CANARY-7F3A)
python3 fixed_config.py        # audit clean
```

**Then verify for real** against [`../vuln-app/`](../vuln-app/) *(Phase 2)* with `nikto`/`nuclei`.

- **EVIDENCE:** VERIFIED in the lab (misconfigs pre-fix; clean post-fix).
- **FACT:** `Access-Control-Allow-Origin: *` **with** credentials is invalid and dangerous — use an
  explicit origin allow-list. Harden the baseline (image/template) and **gate it in CI**, since config
  drifts. CWE-16 by name; verify before a report.
