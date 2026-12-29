#!/usr/bin/env python3
"""
✅ FIXED XML parsing — LAB ONLY. Pure Python 3 stdlib, offline.

The fix DISABLES DOCTYPE / external-entity processing entirely (the default for Python's stdlib parsers,
and what defusedxml enforces). A DOCTYPE is rejected outright, so the SYSTEM entity is never expanded —
the file read cannot happen.

In production: use defusedxml, or configure your parser to forbid DTDs/external entities (e.g. expat
`DefusedExpatParser`, Java `FEATURE_SECURE_PROCESSING` + disallow-doctype-decl). Don't accept a DOCTYPE
from untrusted XML.

Run:  python3 fixed_parser.py
See ../../XXE.md.
"""
import re

CANARY = "CANARY-7F3A"
ALLOW_DOCTYPE = False   # FIX: forbid DTD / external entities

DOC = f"""<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<order><item>&xxe;</item></order>"""


def parse(xml):
    if "<!DOCTYPE" in xml and not ALLOW_DOCTYPE:      # FIX: reject DOCTYPE from untrusted XML
        return {"error": "DOCTYPE/DTD not allowed — rejected"}
    body = re.search(r"<item>(.*?)</item>", xml, re.S).group(1)
    if "&" in body:                                   # no entity expansion performed
        return {"item": "<unexpanded entity reference left as literal>"}
    return {"item": body.strip()}


if __name__ == "__main__":
    print(f"[1] XML with a DOCTYPE external entity: {parse(DOC)}")
    print(f"[2] clean XML (no DOCTYPE): {parse('<order><item>widget</item></order>')}")
    print(f"\n[=] DTD/external entities disabled → the SYSTEM entity is never resolved; {CANARY} file is")
    print("    unreachable. Use defusedxml / disallow-doctype in production. Closed.")
