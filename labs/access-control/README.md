# Lab: Broken Access Control (function-level) → Deny-by-Default RBAC Fix

Backs **[Access-Control.md](../../Access-Control.md)**. The broader A01 case, distinct from
[`../idor/`](../idor/) (object-level): the vulnerable app authenticates but doesn't check **role** on
sensitive **functions**, so a `user` performs admin actions and forced-browses admin routes. The fix
enforces per-function authorization, deny-by-default, server-side.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_admin.py` | ❌ authenticated but no role check — `user` promotes + reads admin panel |
| `fixed_admin.py` | ✅ centralized per-function RBAC, deny-by-default → `user` 403'd |

```bash
python3 vulnerable_admin.py   # 'alice' (user) performs admin action + reads CANARY-7F3A-env
python3 fixed_admin.py        # 'user' role is 403'd on admin functions/routes
```

**Then practise** against [`../vuln-app/`](../vuln-app/)'s `/admin/delete` endpoint (function-level gap).

- **EVIDENCE:** VERIFIED in the lab (vertical priv-esc + forced browsing pre-fix; 403 post-fix).
- **FACT:** access control is **server-side and deny-by-default** — hiding a button isn't a control.
  IDOR (object-level) and this (function-level) are both **A01 Broken Access Control (2025)**; cover both.
  CWE-862 (missing authorization) / CWE-285 by name; verify before a report.
