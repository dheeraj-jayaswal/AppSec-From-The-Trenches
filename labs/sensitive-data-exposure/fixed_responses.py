#!/usr/bin/env python3
"""
✅ FIXED data handling — LAB ONLY. Pure Python 3 stdlib (re), offline, no deps.

Fixes:
  - responses return only what the client needs (PAN masked to last-4, no password hash, no raw SSN, no
    secrets),
  - logs redact secrets/credentials (structured logging with a deny-list), and
  - errors are generic to the user (full detail only server-side).
The same scanner now finds no exposed secret.

Run:  python3 fixed_responses.py
See ../../Sensitive-Data-Exposure.md.
"""
import re, json

API_RESPONSE = {
    "user": "alice",
    "card_last4": "1111",          # masked
    # no password_hash, no raw ssn, no api_key in the client response
}
SERVER_LOG = "POST /login user=alice password=*** token=***"      # redacted
ERROR_PAGE = "An unexpected error occurred. Reference ID: 7f3a-2291 (details in server logs only)"  # generic

PATTERNS = {
    "PAN (card)": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "password/secret in text": re.compile(r"(?i)(password|pwd|token|api[_-]?key)\s*=\s*(?!\*{2,})\S+"),
    "canary secret": re.compile(r"CANARY-[0-9A-Fa-f]{4}-[\w-]+"),
}


def scan(label, blob):
    hits = {n: p.findall(blob) for n, p in PATTERNS.items() if p.search(blob)}
    print(f"[{label}] exposes: {hits or 'nothing sensitive'}")
    return hits


if __name__ == "__main__":
    total = 0
    total += len(scan("API response", json.dumps(API_RESPONSE)))
    total += len(scan("server log", SERVER_LOG))
    total += len(scan("error page", ERROR_PAGE))
    print(f"\n[=] Masked PAN, no secrets/PII in responses, redacted logs, generic errors → scanner finds")
    print(f"    {total} exposures. Minimize + mask + redact + encrypt in transit/at rest. Closed.")
