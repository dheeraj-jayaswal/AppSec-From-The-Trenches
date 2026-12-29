# Lab: Broken Authentication → Salted-KDF + Random-Session + Lockout Fix

Backs **[Broken-Authentication.md](../../Broken-Authentication.md)**. Four classic session/credential
flaws in one small service — unsalted MD5, sequential session ids, no lockout, session fixation — vs a
hardened version with a salted KDF, random rotating sessions, and lockout.

> ⚠️ Lab only. Pure Python 3 stdlib (`hashlib.scrypt`, `secrets`), offline. Dummy creds only.

| File | Role |
|---|---|
| `vulnerable_auth.py` | ❌ unsalted MD5 + sequential sessions + no lockout + fixation |
| `fixed_auth.py` | ✅ salted scrypt + `secrets` sessions (rotate on login) + lockout |

```bash
python3 vulnerable_auth.py   # predictable sessions, unlimited guesses, crackable hash, fixation
python3 fixed_auth.py        # random rotating sessions, lockout, salted KDF
```

- **EVIDENCE:** VERIFIED in the lab (all four flaws pre-fix; closed post-fix).
- **FACT:** prefer **argon2id** (maintained lib) over scrypt where available; add MFA and server-side
  session invalidation. MD5-for-passwords and predictable session ids are the headline findings. CWE-287 /
  CWE-384 (fixation) by name; verify before a report.
