# Lab: XXE (External Entity File Disclosure) → Disable-DTD Fix

Backs **[XXE.md](../../XXE.md)**. A parser configured to process DOCTYPE external entities expands a
`SYSTEM "file://…"` entity with a local file's contents (file disclosure; an SSRF primitive via
`http://`). The fix forbids DTDs/external entities (the stdlib default; what defusedxml enforces).

> ⚠️ Lab only. Pure Python 3 stdlib, offline. **Host-safe:** entity file reads are **jailed to a temp
> sandbox**. Models the vulnerable *configuration* (Python's stdlib parsers are safe by default —
> that's the lesson). Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_parser.py` | ❌ external entities enabled — `&xxe;` reads a server file (sandbox-jailed) |
| `fixed_parser.py` | ✅ DOCTYPE/DTD rejected — entity never expanded |

```bash
python3 vulnerable_parser.py   # external entity leaks CANARY-7F3A-server-secret
python3 fixed_parser.py        # DOCTYPE rejected; no expansion
```

**Then practise** against [`../vuln-app/`](../vuln-app/)'s `/xml` endpoint (confined).

- **EVIDENCE:** VERIFIED in the lab (file read pre-fix; blocked post-fix).
- **FACT:** fix = **disable DTD/external entity processing** — use **defusedxml** (Python) or
  secure-processing + disallow-doctype (Java/.NET); never hand-roll. Also consider billion-laughs/entity
  expansion DoS. CWE-611 by name; verify before a report.
