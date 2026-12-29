# Lab: OS Command Injection → No-Shell + Allow-List Fix

Backs **[Command-Injection.md](../../Command-Injection.md)**. A real (but benign) demo: the vulnerable
"host lookup" builds a shell command by string concatenation with `shell=True`, so `; echo …` runs a
second command; the fix uses an argument list with `shell=False` plus a hostname allow-list.

> ⚠️ Lab only. Pure Python 3 stdlib (`subprocess`), offline. The injected command is a **benign `echo`
> marker** — non-weaponized. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_ping.py` | ❌ `shell=True` + string concat — `; echo INJECTED-…` runs |
| `fixed_ping.py` | ✅ arg-list + `shell=False` + hostname allow-list — metacharacters inert |

```bash
python3 vulnerable_ping.py   # a second command runs via ';' (benign marker)
python3 fixed_ping.py        # payload rejected; shell=False treats it as one literal arg
```

**Then practise** against [`../vuln-app/`](../vuln-app/)'s `/ping` endpoint (confined).

- **EVIDENCE:** VERIFIED in the lab (second command runs pre-fix; inert post-fix). Full RCE impact graded
  **THEORETICAL** here (benign marker only).
- **FACT:** the real fix is **avoid the shell** (arg list, `shell=False` / `execve`-style APIs); validation
  is secondary. Never build shell strings from input. CWE-78 by name; verify before a report.
