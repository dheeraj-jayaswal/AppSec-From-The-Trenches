#!/usr/bin/env python3
"""
❌ VULNERABLE data handling — LAB ONLY. Pure Python 3 stdlib (re), offline, no deps.

SENSITIVE DATA EXPOSURE. A scanner over what the app emits — API responses, server logs, and error
pages — showing it returns/records data it shouldn't: full PAN, password hashes, API keys, and PII in
cleartext, plus secrets echoed into logs and stack traces.

Backs ../../Sensitive-Data-Exposure.md.  Run:  python3 vulnerable_responses.py
"""
import re

API_RESPONSE = {
    "user": "alice",
    "card_number": "4111111111111111",         # BUG: full PAN returned
    "password_hash": "$2b$10$abcdef...",        # BUG: hash exposed to client
    "ssn": "123-45-6789",                        # BUG: PII in cleartext
    "api_key": "CANARY-7F3A-apikey",            # BUG: secret in response
}
SERVER_LOG = 'POST /login user=alice password=Hunter2 token=CANARY-7F3A-apikey'  # BUG: secrets logged
ERROR_PAGE = "Traceback... psycopg2 OperationalError: password=CANARY-7F3A-dbpw host=10.0.0.5"  # BUG

PATTERNS = {
    "PAN (card)": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "password/secret in text": re.compile(r"(?i)(password|pwd|token|api[_-]?key)\s*=\s*\S+"),
    "canary secret": re.compile(r"CANARY-[0-9A-Fa-f]{4}-[\w-]+"),
}


def scan(label, blob):
    hits = {n: p.findall(blob) for n, p in PATTERNS.items() if p.search(blob)}
    if hits:
        print(f"[{label}] exposes:")
        for n, v in hits.items():
            print(f"    - {n}: {v}")
    return hits


if __name__ == "__main__":
    import json
    n = 0
    n += len(scan("API response", json.dumps(API_RESPONSE)))
    n += len(scan("server log", SERVER_LOG))
    n += len(scan("error page", ERROR_PAGE))
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — sensitive data (incl. CANARY-7F3A) exposed across response,")
    print("    logs, and errors. Returning/logging secrets + PII in cleartext = sensitive data exposure.")
