#!/usr/bin/env python3
"""
❌ VULNERABLE state-changing endpoint — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

CSRF. A money-transfer POST is authorized by the session COOKIE ALONE, with no anti-CSRF token and a
cookie that isn't SameSite. Because the browser attaches the cookie automatically to cross-site
requests, an attacker page can auto-submit a form that moves money without the user's intent.

Backs ../../CSRF.md.  Run:  python3 vulnerable_transfer.py
"""

# a request the attacker's page causes the victim's browser to send cross-site
def handle_transfer(request):
    # BUG: trusts the session cookie; no CSRF token check; cookie not SameSite
    if request["cookies"].get("session") != "CANARY-7F3A-session":
        return {"status": 401}
    # cookie present (browser auto-attached it cross-site) -> perform the action
    return {"status": 200, "transferred_to": request["body"].get("to"),
            "amount": request["body"].get("amount")}


if __name__ == "__main__":
    # victim is logged in (browser holds the session cookie). Attacker page triggers this cross-site POST.
    forged = {
        "origin": "https://evil.example",          # cross-site
        "cookies": {"session": "CANARY-7F3A-session"},  # auto-attached by the browser
        "body": {"to": "attacker-acct", "amount": "5000"},
        "csrf_token": None,                        # attacker can't read the victim's token
    }
    r = handle_transfer(forged)
    print(f"[*] cross-site forged transfer result: {r}")
    print("\n[=] EVIDENCE: VERIFIED (lab) — a cross-site request with no CSRF token moved money, accepted")
    print("    purely on the auto-attached session cookie. No token + non-SameSite cookie = CSRF.")
