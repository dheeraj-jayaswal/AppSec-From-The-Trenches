# Lab: SSTI → Input-as-Data (No-Eval) Fix

Backs **[SSTI.md](../../SSTI.md)**. The vulnerable renderer concatenates user input into the template and
evaluates `{{ … }}` expressions server-side, so `{{7*7}}`→49 and a crafted expression reaches a
server-side object. The fix treats input as escaped **data**, never as template source — nothing
evaluates.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, **NON-WEAPONIZED**: no `os`/`import` is reachable; the lab
> proves expression evaluation + server-object disclosure, not a full RCE chain. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_template.py` | ❌ input becomes template source; `{{expr}}` is `eval`'d |
| `fixed_template.py` | ✅ input substituted as escaped data; no expression evaluation |

```bash
python3 vulnerable_template.py   # {{7*7}}->49; {{config['secret']}} leaks CANARY-7F3A
python3 fixed_template.py        # both stay literal, escaped text
```

**Then practise** against [`../vuln-app/`](../vuln-app/)'s `/render` endpoint (confined — no `os`).

- **EVIDENCE:** VERIFIED in the lab (eval + disclosure pre-fix; none post-fix). Full RCE graded
  **THEORETICAL** (no gadget shipped).
- **FACT:** the fix is **never build template source from input** — pass input as context variables to a
  sandboxed/auto-escaping engine; prefer logic-less templates. The `{{7*7}}`→49 probe is the canonical
  detection test. CWE-1336/94 by name; verify before a report.
