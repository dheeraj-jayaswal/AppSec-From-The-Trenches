# Lab: IDOR → Object-Level Authorization Fix

Backs **[IDOR.md](../../IDOR.md)**. The vulnerable endpoint returns an object by id with no ownership
check; the fix enforces per-object authorization. Sequential ids are kept on purpose to prove the
**authz check** — not id unguessability — is what stops the attack.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ returns any object by id — change the id, read another user's data |
| `fixed_api.py` | ✅ owner check → 403 for anything the caller doesn't own |

```bash
python3 vulnerable_api.py   # alice reads bob's doc (CANARY-7F3A) by id change
python3 fixed_api.py        # cross-user read is 403
```

**Then practise** against [`../vuln-app/`](../vuln-app/) *(Phase 2)* by tampering ids in Burp.

- **EVIDENCE:** VERIFIED in the lab (cross-user read pre-fix; 403 post-fix).
- **FACT:** fix is authorization, not obfuscation. Maps to OWASP API1:BOLA / CWE-639 **by name** — confirm
  the current category number before a report.
