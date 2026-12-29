# Lab: SQL Injection → Auth Bypass + UNION Theft → Parameterized Fix

Backs **[SQL-Injection.md](../../SQL-Injection.md)**. A real, runnable skill drill against an in-memory
SQLite DB: the vulnerable login builds its query by string concatenation (auth bypass + UNION data
theft); the fixed one uses bound parameters so the same payloads match nothing.

> ⚠️ Lab only. Pure Python 3 stdlib (`sqlite3`), offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_login.py` | ❌ string-concatenated SQL — `' OR '1'='1` bypass + `UNION` extraction |
| `fixed_login.py` | ✅ parameterized queries — input is data, not code |

```bash
python3 vulnerable_login.py   # bypasses auth, exfiltrates CANARY-7F3A via UNION
python3 fixed_login.py        # same payloads match no row
```

**Then practise the manual skill** against the live target and the external labs: run `sqlmap` against
[`../vuln-app/`](../vuln-app/) *(added in Phase 2)*, and see the external table in the page's **Practice
Labs** section (PortSwigger, DVWA, SQLi-labs).

- **EVIDENCE:** VERIFIED in the lab (bypass + extraction pre-fix; blocked post-fix).
- **FACT:** parameterization is the fix for *injection*; it does not fix authorization or second-order
  flaws — confirm ORM/driver placeholder syntax per stack. No CVE/CWE asserted here (CWE-89 by name;
  verify before a report).
