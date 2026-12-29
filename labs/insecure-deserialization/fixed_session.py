#!/usr/bin/env python3
"""
✅ FIXED deserialization — LAB ONLY. Pure Python 3 stdlib, offline, NON-WEAPONIZED.

Two fixes:
  - use a DATA-ONLY format (JSON) that cannot instantiate arbitrary objects or invoke callables, and
  - if the session must be client-side, sign it (HMAC) and verify BEFORE parsing, so tampered/forged
    blobs are rejected and only server-issued state is trusted.
The same attacker object can no longer trigger any callable; a tampered token is rejected.

Run:  python3 fixed_session.py
See ../../Insecure-Deserialization.md.
"""
import json, hmac, hashlib, base64

SERVER_KEY = b"server-only-session-signing-key"
_executed = {"ran": False}   # proves nothing runs at parse time


def issue_session(data: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).rstrip(b"=")
    sig = base64.urlsafe_b64encode(hmac.new(SERVER_KEY, body, hashlib.sha256).digest()).rstrip(b"=")
    return (body + b"." + sig).decode()


def load_session(token: str):
    try:
        body, sig = token.encode().split(b".")
    except ValueError:
        return {"error": "malformed"}
    expected = base64.urlsafe_b64encode(hmac.new(SERVER_KEY, body, hashlib.sha256).digest()).rstrip(b"=")
    if not hmac.compare_digest(expected, sig):      # FIX: verify signature before parsing
        return {"error": "bad signature — rejected"}
    pad = b"=" * (-len(body) % 4)
    return json.loads(base64.urlsafe_b64decode(body + pad))   # data-only: no object instantiation


if __name__ == "__main__":
    tok = issue_session({"user": "alice", "role": "user"})
    print(f"[1] genuine server session parsed: {load_session(tok)}  ran_callable={_executed['ran']}")

    tampered = tok[:-4] + "AAAA"                     # attacker flips bytes
    print(f"[2] tampered token: {load_session(tampered)}")

    forged = "eyJyb2xlIjoiYWRtaW4ifQ.deadbeef"       # attacker-crafted, unsigned
    print(f"[3] forged token:   {load_session(forged)}")
    print("\n[=] JSON (data-only, no __reduce__) + HMAC verify-before-parse → no callable ever runs and")
    print("    tampered/forged sessions are rejected. CANARY path is dead. Closed.")
