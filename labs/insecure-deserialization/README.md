# Lab: Insecure Deserialization → Data-Only Format + Signed Session Fix

Backs **[Insecure-Deserialization.md](../../Insecure-Deserialization.md)**. The vulnerable app
`pickle.loads()` a client-supplied session blob — pickle invokes callables chosen by the blob at load
time (`__reduce__`), i.e. code execution. The fix uses a **data-only** format (JSON) and **verifies an
HMAC signature before parsing**.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, **NON-WEAPONIZED**: the "gadget" is a benign marker that
> records it *would* have run — no shell, no payload. It proves the sink executes attacker-chosen
> callables without doing anything harmful. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_session.py` | ❌ `pickle.loads()` on untrusted input — reduce-time callable fires |
| `fixed_session.py` | ✅ JSON (no object instantiation) + HMAC verify-before-parse |

```bash
python3 vulnerable_session.py   # pickle runs an attacker-chosen (benign) callable at load
python3 fixed_session.py        # genuine parses; tampered/forged rejected; nothing executes
```

- **EVIDENCE:** VERIFIED in the lab (reduce-time execution pre-fix; none post-fix). This is the *mechanism*;
  with a real gadget chain it is RCE — graded **THEORETICAL** for impact here since no exploit is shipped.
- **FACT:** never deserialize untrusted data with pickle/Marshal/PyYAML `load`/native Java/.NET
  serialization. Prefer data-only formats; if state is client-side, sign and verify it. CWE-502 by name;
  verify before a report.
