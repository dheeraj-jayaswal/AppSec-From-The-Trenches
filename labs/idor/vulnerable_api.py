#!/usr/bin/env python3
"""
❌ VULNERABLE object lookup — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

IDOR / BROKEN OBJECT-LEVEL AUTHORIZATION. The endpoint returns an object by its id with NO check that
the caller owns it. An authenticated low-priv user simply changes the id and reads another user's data.

Backs ../../IDOR.md.  Run:  python3 vulnerable_api.py
"""

DOCS = {
    "1001": {"owner": "alice",   "body": "alice's own note"},
    "1002": {"owner": "bob",     "body": "bob private note — CANARY-7F3A"},
}


def get_document(doc_id, caller):
    # BUG: authenticated, but no object-level authorization — any id is returned
    return DOCS.get(doc_id, {"error": "not found"})


if __name__ == "__main__":
    print(f"[1] alice reads her own doc 1001: {get_document('1001', caller='alice')}")
    print(f"[2] alice increments the id to 1002 (bob's): {get_document('1002', caller='alice')}")
    print("\n[=] EVIDENCE: VERIFIED (lab) — alice reads bob's document (CANARY-7F3A) by changing the id.")
    print("    Authentication without per-object authorization = IDOR.")
