#!/usr/bin/env python3
"""
❌ VULNERABLE app configuration — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

SECURITY MISCONFIGURATION. An evaluator over a deployment config that flags the classic hardening gaps:
debug mode on in prod, default/weak admin creds, verbose stack traces to users, directory listing on,
an exposed actuator/admin endpoint, and permissive CORS (*) with credentials.

Backs ../../Security-Misconfiguration.md.  Run:  python3 vulnerable_config.py
"""

CONFIG = {
    "debug": True,                        # BUG: debug on in production
    "admin_credentials": ("admin", "admin"),  # BUG: default creds
    "stack_traces_to_user": True,         # BUG: leaks internals
    "directory_listing": True,            # BUG: exposes files
    "exposed_endpoints": ["/actuator/env", "/server-status"],  # BUG: sensitive endpoints public
    "cors": {"allow_origin": "*", "allow_credentials": True},  # BUG: * + credentials
    "canary": "CANARY-7F3A-env-secret",   # what /actuator/env would leak
}


def audit(c):
    f = []
    if c["debug"]: f.append("debug mode enabled in production")
    if c["admin_credentials"] in (("admin", "admin"), ("admin", "password")): f.append("default admin credentials")
    if c["stack_traces_to_user"]: f.append("verbose stack traces returned to users")
    if c["directory_listing"]: f.append("directory listing enabled")
    if c["exposed_endpoints"]: f.append(f"sensitive endpoints exposed: {c['exposed_endpoints']}")
    if c["cors"]["allow_origin"] == "*" and c["cors"]["allow_credentials"]:
        f.append("CORS allow-origin '*' WITH credentials (invalid+dangerous)")
    return f


if __name__ == "__main__":
    for i in audit(CONFIG):
        print(f"    - {i}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — {len(audit(CONFIG))} misconfigurations; e.g. /actuator/env would")
    print(f"    leak {CONFIG['canary']}. Defaults + debug + exposed admin surfaces = easy wins for an attacker.")
