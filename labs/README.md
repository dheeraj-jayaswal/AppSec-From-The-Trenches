# 🧪 Labs — AppSec From The Trenches

Short, **runnable skill drills** to go with the vulnerability notes — a *vulnerable* version, how to
*prove it*, and the *fixed* version. These complement (don't replace) the external **Practice Labs**
each page links (PortSwigger, DVWA, etc.) and the deep write-ups in the companion repos. The point here
is to sharpen the **manual skill** and see the fix work.

> ⚠️ **Authorized / lab use only.** Deliberately-insecure samples. Run them only against targets you own
> (these offline stand-ins, or the local [`vuln-app/`](vuln-app/) *(Phase 2)*). Every sample uses
> **dummy data and canaries** (`CANARY-7F3A`) — no real secrets, and nothing is weaponized.

Each offline lab is **pure Python 3 stdlib** — no deps, no network, no external services — so it runs
anywhere and in CI.

## Index

| Lab | Page it backs | Drill |
|---|---|---|
| [`sql-injection/`](sql-injection/) | [SQL-Injection.md](../SQL-Injection.md) | String-concat query (auth bypass + UNION theft) → parameterized |
| [`xss/`](xss/) | [XSS.md](../XSS.md) | Unescaped reflection → context output-encoding + CSP |
| [`idor/`](idor/) | [IDOR.md](../IDOR.md) | Object by id, no ownership → object-level authorization |
| [`ssrf/`](ssrf/) | [SSRF.md](../SSRF.md) | Unvalidated server fetch → scheme/host allow-list + internal-range block |
| [`csrf/`](csrf/) | [CSRF.md](../CSRF.md) | Cookie-only state change → synchronizer token + SameSite |
| [`jwt-attacks/`](jwt-attacks/) | [JWT-Attacks.md](../JWT-Attacks.md) | Trusting the token `alg` (none + RS→HS confusion) → server-pinned alg + correct key |
| [`path-traversal/`](path-traversal/) | [Path-Traversal.md](../Path-Traversal.md) | `../` escapes the docs root → `realpath` + `commonpath` confinement |
| [`insecure-deserialization/`](insecure-deserialization/) | [Insecure-Deserialization.md](../Insecure-Deserialization.md) | `pickle.loads` on untrusted input (non-weaponized) → data-only JSON + HMAC |
| [`broken-authentication/`](broken-authentication/) | [Broken-Authentication.md](../Broken-Authentication.md) | MD5 + sequential sessions + no lockout + fixation → salted KDF + random + lockout |
| [`cookie-security/`](cookie-security/) | [Cookie-Security.md](../Cookie-Security.md) | Missing HttpOnly/Secure/SameSite + broad scope → protective attrs + `__Host-` |
| [`security-headers/`](security-headers/) | [Security-Headers.md](../Security-Headers.md) | Missing CSP/HSTS/nosniff/frame/referrer + version disclosure → set + suppress |
| [`security-misconfiguration/`](security-misconfiguration/) | [Security-Misconfiguration.md](../Security-Misconfiguration.md) | Debug/default-creds/stack-traces/dir-listing/exposed-admin/CORS → hardened baseline |
| [`sensitive-data-exposure/`](sensitive-data-exposure/) | [Sensitive-Data-Exposure.md](../Sensitive-Data-Exposure.md) | PAN/hash/SSN/keys in responses+logs+errors → minimize/mask/redact/generic-errors |

| [`command-injection/`](command-injection/) | [Command-Injection.md](../Command-Injection.md) | `shell=True` + concat → `; echo` runs → arg-list + `shell=False` + allow-list |
| [`xxe/`](xxe/) | [XXE.md](../XXE.md) | External entity reads a server file → DOCTYPE/DTD disabled (defusedxml) |
| [`ssti/`](ssti/) | [SSTI.md](../SSTI.md) | Input becomes template source, `{{expr}}` eval'd → input-as-escaped-data, no eval |
| [`file-upload/`](file-upload/) | [File-Upload.md](../File-Upload.md) | Trusts client type, stores `shell.php` in webroot → allow-list + sniff + rename + no-exec |
| [`access-control/`](access-control/) | [Access-Control.md](../Access-Control.md) | Function-level priv-esc + forced browsing → centralized deny-by-default RBAC |

**✅ All 18 web vuln-class skill drills are in (18/18) — IDOR (object-level) + Access-Control (function-level) together cover A01.**

*(Tool & recon pages — nmap, Burp, sqlmap, ffuf, nikto, zap,
Directory-Enumeration, Bug-Bounty-Recon — practise against the local [`vuln-app/`](vuln-app/) target
added in Phase 2 rather than a per-tool stand-in.)*

## Run every offline lab at once

```bash
bash labs/run_all.sh      # runs all offline vulnerable_* + fixed_* (36 scripts), PASS/FAIL, non-zero exit on any error
```

A GitHub Actions workflow ([`.github/workflows/labs.yml`](../.github/workflows/labs.yml)) runs the same
harness on every push/PR touching `labs/`, so the drills never bit-rot. Pure Python 3 stdlib — no deps,
no network. A lab dir with a `.skip_run_all` marker is skipped.

## Live practice target — [`vuln-app/`](vuln-app/)

A deliberately-vulnerable **local Flask app** (localhost only, dummy data, broken by design) that gives
the **tool & recon** pages a real target — nmap, Burp, sqlmap, ffuf, nikto, nuclei, OWASP ZAP,
curl/Postman, directory enumeration, recon. It mirrors the offline labs' vuln classes.

```bash
pip install flask && python3 labs/vuln-app/app.py      # http://127.0.0.1:5000/
```

**Host-safe:** the SSRF endpoint uses an in-process fake internal map (no real sockets) and the
path-traversal endpoint is jailed to the app's own temp sandbox — running it can't pivot off your
machine or read your real files. It needs Flask + a server, so it's **excluded from `run_all`/CI**
(`.skip_run_all`). Full per-tool guide in its [README](vuln-app/README.md).

## Conventions

- `vulnerable_*` demonstrates the flaw; `fixed_*` is the remediation; both run standalone.
- Offline, deterministic, pure stdlib; dummy canaries; non-weaponized (no exploits vs third-party software).
- Findings graded **EVIDENCE** (VERIFIED/…); factual claims graded **FACT** (Verified/Likely/Unverified).
  CWE/OWASP IDs are named, not asserted — confirm the current number before a report.
