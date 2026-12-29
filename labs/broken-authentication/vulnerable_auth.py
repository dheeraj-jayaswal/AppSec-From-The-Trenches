#!/usr/bin/env python3
"""
❌ VULNERABLE authentication — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

BROKEN AUTHENTICATION. Several classic session/credential flaws in one small service:
  - passwords stored as unsalted MD5 (fast, crackable, no salt),
  - predictable, sequential session ids (guessable → session hijack),
  - no account lockout / rate limit (unlimited credential stuffing), and
  - the session id doesn't rotate on login (session fixation).

Backs ../../Broken-Authentication.md.  Run:  python3 vulnerable_auth.py
"""
import hashlib

# BUG: unsalted MD5 password store
USERS = {"alice": hashlib.md5(b"Password1").hexdigest()}
_session_counter = 1000
_attempts = {}


def _new_session():
    global _session_counter
    _session_counter += 1          # BUG: sequential, predictable
    return f"SESS-{_session_counter}"


def login(username, password, preset_session=None):
    # BUG: no lockout/rate limit
    _attempts[username] = _attempts.get(username, 0) + 1
    stored = USERS.get(username)
    if stored and hashlib.md5(password.encode()).hexdigest() == stored:
        # BUG: session fixation — reuse a caller-supplied session id if given
        return {"ok": True, "session": preset_session or _new_session()}
    return {"ok": False}


if __name__ == "__main__":
    print(f"[1] predictable session ids: {login('alice','Password1')['session']}, "
          f"{login('alice','Password1')['session']}")
    print(f"[2] no lockout — 5 rapid guesses all processed: "
          f"{[login('alice', g)['ok'] for g in ['a','b','c','d','Password1']]}")
    print(f"[3] unsalted MD5 hash is offline-crackable: {USERS['alice']} (= md5('Password1'))")
    fixed_id = "SESS-ATTACKER-FIXED"
    print(f"[4] session fixation — attacker-set id survives login: {login('alice','Password1', fixed_id)['session']}")
    print("\n[=] EVIDENCE: VERIFIED (lab) — guessable sessions, no lockout, weak hashing, and fixation.")
    print("    Any one is a finding; together they're trivial account takeover.")
