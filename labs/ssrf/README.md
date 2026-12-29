# Lab: SSRF → Internal Targets → Allow-List + Range-Block Fix

Backs **[SSRF.md](../../SSRF.md)**. A server-side "fetch this URL" feature with no validation reaches
internal-only targets (cloud metadata, localhost admin); the fix uses a scheme + host allow-list and
blocks private/loopback/link-local ranges. The fetch is simulated against a fake internal map — no real
network.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no real network. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_fetch.py` | ❌ no validation — reaches `169.254.169.254` metadata + `127.0.0.1` admin |
| `fixed_fetch.py` | ✅ scheme + host allow-list + internal-range block |

```bash
python3 vulnerable_fetch.py   # returns cloud credentials (CANARY-7F3A) from metadata
python3 fixed_fetch.py        # internal + non-allow-listed targets refused
```

**Then practise** against [`../vuln-app/`](../vuln-app/) *(Phase 2)*, which exposes a deliberately-
vulnerable URL-fetch endpoint.

- **EVIDENCE:** VERIFIED in the lab (internal reach pre-fix; refused post-fix).
- **FACT:** a blocklist alone is bypassable (DNS rebinding, redirects, alternate IP encodings) — prefer a
  positive allow-list and **re-validate the resolved IP after DNS resolution and every redirect**. CWE-918
  by name; verify before a report.
