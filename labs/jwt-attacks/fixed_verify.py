#!/usr/bin/env python3
"""
✅ FIXED JWT verification — LAB ONLY. Pure Python 3 stdlib, offline.

The verifier PINS the expected algorithm (the server decides the alg, never the token) and verifies
with the correct key material:
  - alg:"none" is rejected outright,
  - only the server's configured algorithm is accepted (here HS256 with a real SECRET that is NOT the
    public key),
so both the alg:none forgery and the RS→HS-confusion token fail.

(In production, pin to your actual alg — e.g. RS256 verified with the RSA PUBLIC key via a real JWT lib.
This stdlib model shows the control: server-pinned alg + correct secret.)

Run:  python3 fixed_verify.py
See ../../JWT-Attacks.md.
"""
import base64, hmac, hashlib, json


def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=")
def b64u_dec(s): return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))

EXPECTED_ALG = "HS256"
SERVER_SECRET = b"server-only-hmac-secret-not-public"   # real secret, never the public key
RSA_PUBLIC_KEY = b"-----PUBLIC-KEY-well-known-abcdef-----"


def make_token(header, payload, secret):
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    p = b64u(json.dumps(payload, separators=(",", ":")).encode())
    si = h + b"." + p
    sig = b"" if header.get("alg") == "none" else b64u(hmac.new(secret, si, hashlib.sha256).digest())
    return (h + b"." + p + b"." + sig).decode()


def verify(token):
    h_b, p_b, s_b = token.encode().split(b".")
    header = json.loads(b64u_dec(h_b))
    if header.get("alg") != EXPECTED_ALG:          # FIX: server pins the alg; reject none/other
        return False, f"rejected alg={header.get('alg')!r}"
    expected = b64u(hmac.new(SERVER_SECRET, h_b + b"." + p_b, hashlib.sha256).digest())
    if not hmac.compare_digest(expected, s_b):     # FIX: verify with the real secret
        return False, "bad signature"
    return True, json.loads(b64u_dec(p_b))


if __name__ == "__main__":
    none_tok = make_token({"alg": "none"}, {"user": "attacker", "role": "admin"}, b"")
    conf_tok = make_token({"alg": "HS256"}, {"user": "attacker", "role": "admin"}, RSA_PUBLIC_KEY)
    legit = make_token({"alg": "HS256"}, {"user": "alice", "role": "user"}, SERVER_SECRET)
    print(f"[1] alg:none forgery      -> {verify(none_tok)}")
    print(f"[2] RS→HS confusion token -> {verify(conf_tok)}")
    print(f"[3] legit server token    -> {verify(legit)}")
    print("\n[=] Server-pinned alg + correct secret → both forgeries rejected, only the legit token")
    print("    verifies. Never trust the token's own alg header. Closed.")
