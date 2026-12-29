# Lab: Missing Security Headers → Set-and-Suppress Fix

Backs **[Security-Headers.md](../../Security-Headers.md)**. An auditor over response headers: the
vulnerable version is missing CSP/HSTS/nosniff/frame-denial/referrer-policy and leaks `Server`/
`X-Powered-By` versions; the fix sets the protective headers and suppresses disclosure.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps.

| File | Role |
|---|---|
| `vulnerable_headers.py` | ❌ no CSP/HSTS/nosniff/frame/referrer + version disclosure |
| `fixed_headers.py` | ✅ protective headers set; `Server`/`X-Powered-By` suppressed |

```bash
python3 vulnerable_headers.py   # lists each missing header + the disclosure
python3 fixed_headers.py        # audit clean
```

**Then verify for real** against [`../vuln-app/`](../vuln-app/) *(Phase 2)* with `nikto`/`curl -I`/ZAP.

- **EVIDENCE:** VERIFIED in the lab (gaps pre-fix; clean post-fix).
- **FACT:** headers are **defense-in-depth**, not a substitute for fixing the underlying bug (CSP mitigates
  but doesn't cure XSS). **Tune CSP to the app** — a copy-paste policy often breaks functionality or is
  trivially bypassable. Missing-header findings are typically Low on their own. Verify current header
  guidance (OWASP Secure Headers Project) before a report.
