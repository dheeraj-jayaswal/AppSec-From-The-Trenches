#!/usr/bin/env python3
"""
✅ FIXED authentication — LAB ONLY. Pure Python 3 stdlib (hashlib.scrypt, secrets, hmac), offline.

Fixes:
  - passwords stored with a slow, salted KDF (scrypt) and compared in constant time,
  - session ids are cryptographically random (secrets.token_urlsafe), not sequential,
  - account lockout after N failed attempts (rate limit), and
  - the session id ROTATES on successful login (defeats fixation).

(In production prefer argon2id via a maintained lib; scrypt here keeps it stdlib-only.)

Run:  python3 fixed_auth.py
See ../../Broken-Authentication.md.
"""
import hashlib, hmac, secrets

LOCK_AFTER = 5
_attempts = {}


def _hash_pw(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


_salt = secrets.token_bytes(16)
USERS = {"alice": (_salt, _hash_pw("Password1", _salt))}


def login(username, password):
    if _attempts.get(username, 0) >= LOCK_AFTER:          # FIX: lockout
        return {"ok": False, "error": "locked"}
    rec = USERS.get(username)
    if rec:
        salt, stored = rec
        if hmac.compare_digest(_hash_pw(password, salt), stored):   # FIX: salted KDF, constant-time
            _attempts[username] = 0
            return {"ok": True, "session": secrets.token_urlsafe(24)}   # FIX: random + rotates on login
    _attempts[username] = _attempts.get(username, 0) + 1
    return {"ok": False}


if __name__ == "__main__":
    s1 = login("alice", "Password1")["session"]; s2 = login("alice", "Password1")["session"]
    print(f"[1] random, unique session ids: {s1[:16]}… / {s2[:16]}…  equal? {s1==s2}")
    results = [login("alice", g) for g in ["a", "b", "c", "d", "e", "Password1"]]
    print(f"[2] lockout after {LOCK_AFTER} fails — last (correct) attempt: {results[-1]}")
    print(f"[3] password at rest: salted scrypt (not reversible like MD5)")
    print("\n[=] Salted KDF + random rotating sessions + lockout → guessing, cracking, and fixation all")
    print("    fail. Note the correct password in [2] is refused because the account is already locked. Closed.")
