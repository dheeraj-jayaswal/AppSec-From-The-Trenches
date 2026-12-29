#!/usr/bin/env python3
"""
✅ FIXED response headers — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

The app sets the standard protective headers and suppresses server/version disclosure. The same auditor
now reports no gaps.

Run:  python3 fixed_headers.py
See ../../Security-Headers.md.
"""

RESPONSE_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",                 # CSP frame-ancestors 'none' also covers this
    "Referrer-Policy": "strict-origin-when-cross-origin",
    # Server / X-Powered-By intentionally suppressed
}

REQUIRED = {
    "Content-Security-Policy": "", "Strict-Transport-Security": "",
    "X-Content-Type-Options": "", "X-Frame-Options": "", "Referrer-Policy": "",
}


def audit(headers):
    missing = [h for h in REQUIRED if h not in headers]
    disclosure = [h for h in ("Server", "X-Powered-By") if headers.get(h)]
    return missing, disclosure


if __name__ == "__main__":
    missing, disclosure = audit(RESPONSE_HEADERS)
    print(f"[*] missing protective headers: {missing or 'none'}")
    print(f"[*] version/tech disclosure headers: {disclosure or 'none'}")
    print("\n[=] CSP + HSTS + nosniff + frame denial + referrer policy set, and Server/X-Powered-By")
    print("    suppressed → the header-level weaknesses are closed. (Tune CSP to the app.) Closed.")
