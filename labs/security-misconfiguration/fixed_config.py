#!/usr/bin/env python3
"""
✅ FIXED app configuration — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Hardened deployment: debug off, unique strong admin credential (secret, not default), generic error
pages (no stack traces to users), directory listing off, admin/actuator endpoints not public, and
strict CORS (explicit origin allow-list; credentials only with a specific origin, never '*').

Run:  python3 fixed_config.py
See ../../Security-Misconfiguration.md.
"""

CONFIG = {
    "debug": False,
    "admin_credentials": ("admin", "<rotated-strong-secret>"),   # not a default
    "stack_traces_to_user": False,
    "directory_listing": False,
    "exposed_endpoints": [],                      # actuator/admin require auth + network restriction
    "cors": {"allow_origin": "https://app.example.com", "allow_credentials": True},  # explicit origin
}


def audit(c):
    f = []
    if c["debug"]: f.append("debug enabled")
    if c["admin_credentials"] in (("admin", "admin"), ("admin", "password")): f.append("default creds")
    if c["stack_traces_to_user"]: f.append("stack traces to user")
    if c["directory_listing"]: f.append("directory listing")
    if c["exposed_endpoints"]: f.append("exposed endpoints")
    if c["cors"]["allow_origin"] == "*" and c["cors"]["allow_credentials"]: f.append("CORS * + creds")
    return f


if __name__ == "__main__":
    print(f"[*] audit issues: {audit(CONFIG) or 'none'}")
    print("\n[=] Debug off, no default creds, generic errors, no dir listing, admin endpoints locked down,")
    print("    explicit CORS origin → the misconfiguration findings are closed. Harden the baseline +")
    print("    verify in CI (config scan). Closed.")
