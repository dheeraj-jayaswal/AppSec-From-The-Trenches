#!/usr/bin/env python3
"""
❌ VULNERABLE response headers — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

SECURITY HEADERS. The app returns responses missing the standard protective headers and leaking
server/version info. An evaluator flags each gap and the attack it enables.

Backs ../../Security-Headers.md.  Run:  python3 vulnerable_headers.py
"""

RESPONSE_HEADERS = {
    "Server": "Apache/2.4.29 (Ubuntu)",      # BUG: version disclosure
    "X-Powered-By": "PHP/7.2.1",             # BUG: tech/version disclosure
    "Content-Type": "text/html",
    # missing: CSP, HSTS, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy
}

REQUIRED = {
    "Content-Security-Policy": "mitigates XSS / data injection",
    "Strict-Transport-Security": "forces HTTPS (prevents SSL strip)",
    "X-Content-Type-Options": "stops MIME sniffing",
    "X-Frame-Options": "prevents clickjacking (or CSP frame-ancestors)",
    "Referrer-Policy": "limits referrer leakage",
}


def audit(headers):
    missing = {h: why for h, why in REQUIRED.items() if h not in headers}
    disclosure = [h for h in ("Server", "X-Powered-By") if headers.get(h)]
    return missing, disclosure


if __name__ == "__main__":
    missing, disclosure = audit(RESPONSE_HEADERS)
    print("[*] missing protective headers:")
    for h, why in missing.items():
        print(f"    - {h}: {why}")
    print(f"[*] version/tech disclosure via: {disclosure} -> {[RESPONSE_HEADERS[h] for h in disclosure]}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — {len(missing)} protective headers missing + "
          f"{len(disclosure)} disclosure headers. Each maps to a concrete weakness (XSS, strip, clickjacking).")
