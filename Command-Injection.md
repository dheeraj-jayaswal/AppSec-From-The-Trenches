# OS Command Injection — Enterprise Penetration Testing Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Senior Penetration Tester | 10+ Years Offensive Security
>
> **Category:** Injection — OWASP A05:2025 · **CWE:** CWE-78 *(named; verify before a report)*
>
> **Severity:** High to Critical — arbitrary command execution on the server → full host compromise, lateral movement, data theft.

> 🧪 **Local practice target:** spin up this repo's deliberately-vulnerable app at **[`labs/vuln-app/`](labs/vuln-app/)** (`pip install flask && python3 labs/vuln-app/app.py` → http://127.0.0.1:5000/ping?host=) and practise against it — localhost only, dummy data, host-safe by design.

---

## What It Is

The app builds an OS command from user input and runs it through a shell. A shell metacharacter
(`;`, `|`, `&&`, `$( )`, backticks, newline) lets the attacker append or substitute their own command,
which runs with the privileges of the web process.

Most common in features that shell out: host lookups/ping, PDF/image conversion (ImageMagick, ffmpeg),
archive handling, backup/restore, and "run this utility" admin panels.

## Discovery

- Look for any feature that could shell out; inject a benign separator and an observable command.
- Payload probes (use a canary, not a destructive command): `; echo CANARY`, `| echo CANARY`,
  `$(echo CANARY)`, `` `echo CANARY` ``, and time-based `; sleep 5` for blind cases.
- Out-of-band (blind): trigger a DNS/HTTP callback to a collaborator host you control.

## Exploitation (authorized testing only)

Confirm execution with a harmless marker first, then scope impact conservatively — do **not** run
destructive or noisy commands on a client system. Blind variants use timing or OOB callbacks. Chain to
file read, credential theft, or a reverse shell only when the rules of engagement explicitly allow it.

## Remediation

1. **Avoid the shell entirely** — call the binary with an argument *list* (`execve`-style:
   `subprocess.run([...], shell=False)`, Java `ProcessBuilder` with separate args). This is the fix;
   everything else is secondary.
2. **Prefer a native library** over shelling out (e.g. an image library instead of calling a CLI).
3. **Validate input** against a strict allow-list (e.g. hostname pattern) — defense-in-depth, not the
   primary control.
4. Run the service **least-privilege**; don't pass user input as command arguments that can start with `-`.

## Detection (defender's view)

Alert on the web user spawning unexpected child processes (`sh -c`, `bash -c`, `cmd.exe`), shell
metacharacters in parameters, and outbound connections from the app host. EDR process-lineage is the
reliable signal.

## 🧑‍💻 Hands-On — Runnable Lab (vulnerable → prove → fixed)

> ▶ **Offline skill drill (pure-Python, no deps):** **[`labs/command-injection/`](labs/command-injection/)** — `shell=True` + string concat lets `; echo …` run a second command; fixed = arg-list + `shell=False` + hostname allow-list. Benign `CANARY-7F3A` marker, non-weaponized. Then practise against `labs/vuln-app/`'s `/ping`.

## References (verify before quoting in client work)

- OWASP Top 10 (2025) A05 Injection; OWASP Testing Guide — command injection.
- CWE-78: OS Command Injection.
- PortSwigger Web Security Academy — OS command injection labs.
