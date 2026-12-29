# Lab: Sensitive Data Exposure → Minimize/Mask/Redact Fix

Backs **[Sensitive-Data-Exposure.md](../../Sensitive-Data-Exposure.md)**. A scanner over what the app
emits — API response, server log, error page — showing full PAN, password hash, SSN, and API keys in
cleartext; the fix minimizes responses, masks PAN, redacts logs, and returns generic errors.

> ⚠️ Lab only. Pure Python 3 stdlib (`re`), offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_responses.py` | ❌ PAN/hash/SSN/API key in responses; secrets in logs + stack traces |
| `fixed_responses.py` | ✅ masked PAN, no secrets/PII, redacted logs, generic errors |

```bash
python3 vulnerable_responses.py   # flags sensitive data (incl. CANARY-7F3A) across 3 sinks
python3 fixed_responses.py        # scanner finds nothing sensitive
```

**Then verify for real** against [`../vuln-app/`](../vuln-app/) *(Phase 2)* by inspecting responses,
error pages, and logs.

- **EVIDENCE:** VERIFIED in the lab (exposure across response/log/error pre-fix; none post-fix).
- **FACT:** fix is **data minimization + masking + log redaction + generic errors**, plus encryption in
  transit (TLS) and at rest. Don't return more than the client needs; never log secrets. CWE-200/532 by
  name; verify before a report. (Overlaps with Insecure-Communication coverage in the companion repos.)
