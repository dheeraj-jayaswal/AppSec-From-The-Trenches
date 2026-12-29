# Lab: JWT alg:none + RS→HS Confusion → Server-Pinned-Alg Fix

Backs **[JWT-Attacks.md](../../JWT-Attacks.md)**. A real, runnable drill: the vulnerable verifier trusts
the token's own `alg` header, so it accepts an **alg:none** forgery and an **RS→HS confusion** token
(HS256 signed with the well-known public key as the HMAC secret). The fix pins the algorithm server-side
and verifies with the correct secret.

> ⚠️ Lab only. Pure Python 3 stdlib (`hmac`/`hashlib`/`base64`), offline. Dummy claim `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_verify.py` | ❌ trusts token `alg` — accepts `none` + public-key-as-HMAC forgeries |
| `fixed_verify.py` | ✅ server-pinned alg + real secret — both forgeries rejected |

```bash
python3 vulnerable_verify.py   # forged admin tokens accepted
python3 fixed_verify.py        # alg:none + confusion rejected; only legit token verifies
```

**Then practise** against [`../vuln-app/`](../vuln-app/) *(Phase 2)*, which issues/accepts JWTs, with
Burp's JWT tooling.

- **EVIDENCE:** VERIFIED in the lab (both forgeries accepted pre-fix; rejected post-fix).
- **FACT:** the control is **server pins the alg + uses the right key** (RS256→verify with the RSA
  *public* key; HS256→a real secret, never the public key). Also validate `exp`/`aud`/`iss`. Use a
  maintained JWT library — don't hand-roll in production. CWE-347 by name; verify before a report.
