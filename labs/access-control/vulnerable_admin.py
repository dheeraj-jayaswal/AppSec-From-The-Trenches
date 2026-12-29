#!/usr/bin/env python3
"""
❌ VULNERABLE access control — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

BROKEN ACCESS CONTROL (function-level / vertical). Distinct from IDOR (object-level): here the app
authenticates the caller but does NOT check their ROLE/PERMISSION on sensitive FUNCTIONS. A regular
user can invoke admin-only actions (promote, delete) and reach admin-only routes by "forced browsing"
— the UI just hides the button; the endpoint doesn't enforce anything.

Backs ../../Access-Control.md.  Run:  python3 vulnerable_admin.py
"""

SESSIONS = {                       # authenticated users and their roles
    "sess-alice": {"user": "alice", "role": "user"},
    "sess-admin": {"user": "admin", "role": "admin"},
}
CANARY = "CANARY-7F3A"


def promote_user(session, target):
    # BUG: authenticated, but NO role check — any logged-in user can promote
    s = SESSIONS.get(session)
    if not s:
        return {"status": 401}
    SESSIONS.setdefault(target_session(target), {"user": target, "role": "admin"})
    return {"status": 200, "action": f"promoted {target} to admin", "by": s["user"]}


def admin_panel(session):
    # BUG: forced browsing — route reachable by anyone authenticated
    s = SESSIONS.get(session)
    if not s:
        return {"status": 401}
    return {"status": 200, "panel": "admin", "secret_config": f"{CANARY}-env", "viewer": s["user"]}


def target_session(u):
    return f"sess-{u}"


if __name__ == "__main__":
    print("[1] low-priv 'alice' invokes an admin-only function:")
    print("   ", promote_user("sess-alice", "alice"))
    print("[2] low-priv 'alice' forced-browses the admin panel:")
    print("   ", admin_panel("sess-alice"))
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — a 'user' role performed an admin action and read the admin")
    print(f"    panel ({CANARY}-env). Authentication without per-FUNCTION authorization = broken access control.")
