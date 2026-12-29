# 🚨 VulnApp — Deliberately-Vulnerable Local Target (lab only)

A small, intentionally-insecure Flask app that gives the **tool & recon** pages in this repo a **real
local target** to practise against. It mirrors the vuln classes in the offline labs, so you can go from
the skill drill to driving actual tools against a live endpoint.

> ⚠️ **Authorized / lab use only.** Runs on **127.0.0.1 only**, uses **dummy data + canaries**
> (`CANARY-7F3A`), and is broken **by design**. Never expose it to a network, deploy it, or point tools
> at anything but this app on your own machine. **Host-safety:** the SSRF endpoint hits an in-process
> fake internal map (no real sockets) and the path-traversal endpoint is **jailed to the app's own temp
> sandbox**, so running the target can't pivot off your box or read your real files.

Excluded from `run_all.sh` / CI (needs Flask + a running server; marked `.skip_run_all`).

## Run

```bash
pip install flask
python3 app.py           # http://127.0.0.1:5000/
```

## Endpoints & what they're for

| Endpoint | Vuln class | Backs lab |
|---|---|---|
| `/login?user=&pass=` | SQL injection (string-concat) | [`../sql-injection/`](../sql-injection/) |
| `/search?q=` | Reflected XSS | [`../xss/`](../xss/) |
| `/doc?id=` | IDOR (no object authz) | [`../idor/`](../idor/) |
| `/fetch?url=` | SSRF (confined) | [`../ssrf/`](../ssrf/) |
| `/download?file=` | Path traversal (jailed) | [`../path-traversal/`](../path-traversal/) |
| `/api/me` (Bearer JWT) | JWT `alg:none` accepted | [`../jwt-attacks/`](../jwt-attacks/) |
| `/api/users` | Sensitive data exposure | [`../sensitive-data-exposure/`](../sensitive-data-exposure/) |
| `/ping?host=` | OS command injection (confined) | [`../command-injection/`](../command-injection/) |
| `/xml` (POST) | XXE (sandbox-jailed) | [`../xxe/`](../xxe/) |
| `/render?tpl=` | SSTI (confined, no `os`) | [`../ssti/`](../ssti/) |
| `/upload?file=` | Unrestricted file upload (detection-only) | [`../file-upload/`](../file-upload/) |
| `/admin/delete?user=` | Broken access control (no role check) | [`../access-control/`](../access-control/) |
| `/` responses, `/.hidden/config` | Missing headers, misconfig, verbose errors | [`../security-headers/`](../security-headers/), [`../security-misconfiguration/`](../security-misconfiguration/) |
| login `Set-Cookie` | Insecure cookie flags | [`../cookie-security/`](../cookie-security/) |
| `/backup`, `/.hidden/config`, `/api/users` | Hidden paths for enumeration | — |

## Per-tool practice

```bash
# Recon / enumeration
nmap -sV -p 5000 127.0.0.1
ffuf -u http://127.0.0.1:5000/FUZZ -w /path/to/wordlist.txt      # finds /backup, /admin, /.hidden/...
nikto -h http://127.0.0.1:5000                                    # missing headers, version disclosure
nuclei -u http://127.0.0.1:5000                                   # misconfig/exposure templates

# Exploitation practice (manual first, then tools)
sqlmap -u "http://127.0.0.1:5000/login?user=x&pass=x" --batch     # confirm the SQLi
curl "http://127.0.0.1:5000/search?q=<script>alert(1)</script>"   # reflected XSS
curl "http://127.0.0.1:5000/doc?id=2002"                          # IDOR
curl "http://127.0.0.1:5000/download?file=../secret.txt"          # traversal (jailed to sandbox)
# JWT alg:none → forge claims and send as Authorization: Bearer <h>.<p>.
```

Route any of the above through **Burp** or **OWASP ZAP** as the proxy to inspect/modify requests.

> Each finding here is **VERIFIED by design** (you planted it). The point is tool fluency and seeing the
> fixes from the offline labs matter — not novel bugs. Confirm any CWE/OWASP mapping before using it in a
> real report.
