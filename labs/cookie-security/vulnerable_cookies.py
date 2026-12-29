#!/usr/bin/env python3
"""
❌ VULNERABLE cookie flags — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

COOKIE SECURITY. The session cookie is issued without the protective attributes, so it is:
  - readable by JavaScript (no HttpOnly → stealable via XSS),
  - sent over plaintext HTTP (no Secure → sniffable / strippable),
  - attached to cross-site requests (no SameSite → CSRF-able), and
  - overly broad in scope (Domain set to the parent, no Path limit, no sane expiry).

Backs ../../Cookie-Security.md.  Run:  python3 vulnerable_cookies.py
"""

# how the app sets its session cookie (attributes it did / didn't include)
SET_COOKIE = {
    "name": "session", "value": "CANARY-7F3A-session",
    "HttpOnly": False, "Secure": False, "SameSite": None,
    "Domain": ".example.com", "Path": "/", "Max-Age": None,
}


def audit(c):
    issues = []
    if not c["HttpOnly"]: issues.append("no HttpOnly → readable by JS (XSS can steal it)")
    if not c["Secure"]:   issues.append("no Secure → sent over HTTP (sniff/strip)")
    if not c["SameSite"]: issues.append("no SameSite → attached cross-site (CSRF)")
    if c["Domain"].startswith("."): issues.append(f"broad Domain {c['Domain']} → shared with all subdomains")
    if c["Max-Age"] is None: issues.append("no Max-Age/Expires → unbounded session lifetime")
    return issues


if __name__ == "__main__":
    print(f"[*] Set-Cookie: {SET_COOKIE['name']}={SET_COOKIE['value']}; Domain={SET_COOKIE['Domain']}; Path={SET_COOKIE['Path']}")
    for i in audit(SET_COOKIE):
        print(f"    - {i}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — {len(audit(SET_COOKIE))} missing protections on the session")
    print(f"    cookie ({SET_COOKIE['value']}). Each maps to a concrete attack (XSS theft, MITM, CSRF).")
