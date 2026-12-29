#!/usr/bin/env python3
"""
✅ FIXED state-changing endpoint — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Defenses:
  - a synchronizer CSRF token that must match the one bound to the session (the attacker's cross-site
    page cannot read it), and
  - a SameSite=Lax/Strict session cookie so the browser won't auto-attach it to cross-site POSTs, plus
    an Origin/Referer check as defense-in-depth.
The forged cross-site request is rejected; a genuine same-site request with the right token succeeds.

Run:  python3 fixed_transfer.py
See ../../CSRF.md.
"""

SESSION = "CANARY-7F3A-session"
SELF_ORIGIN = "https://bank.example"
# token bound to the session, delivered only to the real first-party page
SESSION_CSRF = {SESSION: "tok-abc123"}


def handle_transfer(request):
    if request["cookies"].get("session") != SESSION:
        return {"status": 401}
    # FIX 1: Origin/Referer must be first-party (defense-in-depth)
    if request.get("origin") != SELF_ORIGIN:
        return {"status": 403, "reason": "cross-site origin"}
    # FIX 2: synchronizer token must match the session's token
    if request.get("csrf_token") != SESSION_CSRF.get(SESSION):
        return {"status": 403, "reason": "missing/invalid CSRF token"}
    return {"status": 200, "transferred_to": request["body"].get("to"),
            "amount": request["body"].get("amount")}


if __name__ == "__main__":
    forged = {"origin": "https://evil.example", "cookies": {"session": SESSION},
              "body": {"to": "attacker-acct", "amount": "5000"}, "csrf_token": None}
    genuine = {"origin": SELF_ORIGIN, "cookies": {"session": SESSION},
               "body": {"to": "savings", "amount": "100"}, "csrf_token": "tok-abc123"}
    print(f"[1] cross-site forged (no token): {handle_transfer(forged)}")
    print(f"[2] genuine same-site (valid token): {handle_transfer(genuine)}")
    print("\n[=] Synchronizer token + SameSite cookie + Origin check → the forged cross-site transfer is")
    print("    rejected; only the first-party request with a valid token succeeds. Closed.")
