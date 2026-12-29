#!/usr/bin/env python3
"""
✅ FIXED object lookup — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

The endpoint enforces OBJECT-LEVEL AUTHORIZATION: it checks the object's owner against the authenticated
caller and returns 403 for anything the caller doesn't own. Changing the id no longer leaks data.
(Using unguessable ids is NOT a fix — authorization is. Here we keep the sequential ids to prove the
authz check is what stops the attack.)

Run:  python3 fixed_api.py
See ../../IDOR.md.
"""

DOCS = {
    "1001": {"owner": "alice", "body": "alice's own note"},
    "1002": {"owner": "bob",   "body": "bob private note — CANARY-7F3A"},
}


def get_document(doc_id, caller):
    doc = DOCS.get(doc_id)
    if doc is None:
        return {"error": "404 not found"}
    if doc["owner"] != caller:                 # FIX: per-object authorization
        return {"error": "403 forbidden (not owner)"}
    return doc


if __name__ == "__main__":
    print(f"[1] alice reads her own doc 1001: {get_document('1001', caller='alice')}")
    print(f"[2] alice tries bob's doc 1002:   {get_document('1002', caller='alice')}")
    print(f"[3] bob reads his own doc 1002:   {get_document('1002', caller='bob')}")
    print("\n[=] Object-level authorization blocks the cross-user read; CANARY-7F3A stays bob's. Closed.")
    print("    (Unguessable ids are defense-in-depth, not the control — authz is.)")
