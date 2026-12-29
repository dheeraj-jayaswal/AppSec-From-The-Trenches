#!/usr/bin/env python3
"""
✅ FIXED access control — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Every sensitive function enforces ROLE/PERMISSION server-side, DENY BY DEFAULT. A centralized
authorization check (not scattered per-handler) gates admin functions and admin routes, so a 'user'
role is refused regardless of what the UI shows or which URL is requested.

Run:  python3 fixed_admin.py
See ../../Access-Control.md.
"""

SESSIONS = {
    "sess-alice": {"user": "alice", "role": "user"},
    "sess-admin": {"user": "admin", "role": "admin"},
}
CANARY = "CANARY-7F3A"

# centralized policy: function -> roles permitted (deny by default)
POLICY = {"promote_user": {"admin"}, "admin_panel": {"admin"}}


def _authorize(session, func):
    s = SESSIONS.get(session)
    if not s:
        return None, {"status": 401}
    if s["role"] not in POLICY.get(func, set()):      # FIX: deny by default + role check
        return None, {"status": 403, "reason": f"{s['role']} not permitted for {func}"}
    return s, None


def promote_user(session, target):
    s, err = _authorize(session, "promote_user")
    if err:
        return err
    return {"status": 200, "action": f"promoted {target}", "by": s["user"]}


def admin_panel(session):
    s, err = _authorize(session, "admin_panel")
    if err:
        return err
    return {"status": 200, "panel": "admin", "viewer": s["user"]}


if __name__ == "__main__":
    print(f"[1] 'alice' (user) promote attempt: {promote_user('sess-alice', 'alice')}")
    print(f"[2] 'alice' (user) admin panel:     {admin_panel('sess-alice')}")
    print(f"[3] 'admin' (admin) admin panel:    {admin_panel('sess-admin')}")
    print(f"\n[=] Per-function role checks, deny-by-default → the 'user' role is 403'd on admin functions")
    print(f"    and routes; {CANARY}-env stays admin-only. Enforce authz server-side, centrally. Closed.")
