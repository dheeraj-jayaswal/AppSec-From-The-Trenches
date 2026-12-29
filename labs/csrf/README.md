# Lab: CSRF → Synchronizer-Token + SameSite Fix

Backs **[CSRF.md](../../CSRF.md)**. The vulnerable transfer endpoint is authorized by the session cookie
alone (no token, non-SameSite), so an attacker page auto-submits a cross-site POST that moves money. The
fix adds a session-bound synchronizer token, a SameSite cookie, and an Origin check.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy session `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_transfer.py` | ❌ cookie-only auth, no CSRF token, non-SameSite → cross-site POST works |
| `fixed_transfer.py` | ✅ synchronizer token + SameSite cookie + Origin/Referer check |

```bash
python3 vulnerable_transfer.py   # forged cross-site transfer succeeds
python3 fixed_transfer.py        # forged rejected; genuine same-site + token succeeds
```

**Then practise** against [`../vuln-app/`](../vuln-app/) *(Phase 2)* with a cross-site auto-submit page.

- **EVIDENCE:** VERIFIED in the lab (forged transfer pre-fix; rejected post-fix).
- **FACT:** `SameSite` reduces but doesn't universally eliminate CSRF (browser defaults vary, GET-based
  state changes, subdomain nuances) — pair it with a token for state-changing requests. CWE-352 by name;
  verify before a report.
