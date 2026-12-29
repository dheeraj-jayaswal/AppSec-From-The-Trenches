#!/usr/bin/env python3
"""
❌ VULNERABLE server-side fetch — LAB ONLY. Pure Python 3 stdlib, offline, no real network.

SSRF. A "fetch this URL for me" feature (webhook tester / link preview / image proxy) passes a
user-supplied URL straight to a server-side request, with no validation. The attacker points it at
internal-only targets — cloud metadata (169.254.169.254) and localhost admin — that the server can
reach but the user cannot. The fetch is SIMULATED against a fake internal map (no real network).

Backs ../../SSRF.md.  Run:  python3 vulnerable_fetch.py
"""
from urllib.parse import urlparse

# fake internal services only the server can reach
INTERNAL = {
    "169.254.169.254": {"/latest/meta-data/iam/security-credentials/role": "CANARY-7F3A-cloud-cred"},
    "127.0.0.1": {"/admin/health": "admin-ok", "/admin/users": "alice,bob,admin"},
}


def server_fetch(url):
    # BUG: no scheme/host validation, no internal-range block — fetch whatever the user asked for
    p = urlparse(url)
    host = p.hostname
    if host in INTERNAL:
        return INTERNAL[host].get(p.path, f"<200 from internal {host}{p.path}>")
    return f"<fetched external {url}>"


if __name__ == "__main__":
    print("[1] intended use (external):", server_fetch("http://example.com/image.png"))
    print("[2] SSRF → cloud metadata:",
          server_fetch("http://169.254.169.254/latest/meta-data/iam/security-credentials/role"))
    print("[3] SSRF → internal admin:", server_fetch("http://127.0.0.1/admin/users"))
    print("\n[=] EVIDENCE: VERIFIED (lab) — the server fetched internal-only targets and returned cloud")
    print("    credentials (CANARY-7F3A). Unvalidated server-side fetch = SSRF.")
