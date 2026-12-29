#!/usr/bin/env python3
"""
✅ FIXED cookie flags — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

The session cookie is issued with the protective attributes:
  HttpOnly (JS can't read it), Secure (HTTPS only), SameSite=Lax/Strict (not sent cross-site),
  a host-scoped Domain + narrow Path, and a bounded Max-Age. The __Host- prefix is used to force
  Secure + Path=/ + host-only scope.

Run:  python3 fixed_cookies.py
See ../../Cookie-Security.md.
"""

SET_COOKIE = {
    "name": "__Host-session", "value": "CANARY-7F3A-session",
    "HttpOnly": True, "Secure": True, "SameSite": "Strict",
    "Domain": None, "Path": "/", "Max-Age": 3600,     # host-only (no Domain), bounded lifetime
}


def audit(c):
    issues = []
    if not c["HttpOnly"]: issues.append("no HttpOnly")
    if not c["Secure"]:   issues.append("no Secure")
    if not c["SameSite"]: issues.append("no SameSite")
    if c["Domain"] and c["Domain"].startswith("."): issues.append("broad Domain")
    if c["Max-Age"] is None: issues.append("no Max-Age")
    # __Host- prefix requires Secure + Path=/ + no Domain
    if c["name"].startswith("__Host-") and (not c["Secure"] or c["Domain"] or c["Path"] != "/"):
        issues.append("__Host- prefix constraints violated")
    return issues


if __name__ == "__main__":
    c = SET_COOKIE
    print(f"[*] Set-Cookie: {c['name']}={c['value']}; HttpOnly; Secure; SameSite={c['SameSite']}; Path={c['Path']}; Max-Age={c['Max-Age']}")
    print(f"[*] audit issues: {audit(c) or 'none'}")
    print("\n[=] HttpOnly + Secure + SameSite + __Host- (host-only, Path=/) + bounded lifetime → the")
    print("    session cookie is not JS-readable, not sent over HTTP, and not attached cross-site. Closed.")
