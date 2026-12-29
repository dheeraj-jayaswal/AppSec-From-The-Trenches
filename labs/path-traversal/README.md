# Lab: Path Traversal → Canonicalize + Confine Fix

Backs **[Path-Traversal.md](../../Path-Traversal.md)**. A real filesystem drill in a throwaway temp dir:
the vulnerable download joins user input onto the docs root with no canonicalization, so `../` escapes
and reads a secret outside the root; the fix resolves the real path and confines it to the root.

> ⚠️ Lab only. Pure Python 3 stdlib (`os`/`tempfile`), offline, self-contained temp sandbox. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_download.py` | ❌ naive `os.path.join` — `../secret.txt` escapes the docs root |
| `fixed_download.py` | ✅ `realpath` + `commonpath` confinement (prefer an id→filename allow-list) |

```bash
python3 vulnerable_download.py   # ../ reads CANARY-7F3A-app-secret
python3 fixed_download.py        # ../ escapes refused
```

**Then practise** against [`../vuln-app/`](../vuln-app/) *(Phase 2)*, which exposes a traversal-prone
file endpoint, with `ffuf`/Burp.

- **EVIDENCE:** VERIFIED in the lab (escape pre-fix; refused post-fix).
- **FACT:** canonicalize **then** confine (resolve symlinks + `..` before the containment check); an
  allow-list/id-map avoids raw paths entirely. Watch encoded traversal (`%2e%2e`, overlong UTF-8) at the
  web layer. CWE-22 by name; verify before a report.
