#!/usr/bin/env python3
"""
❌ VULNERABLE XML parsing — LAB ONLY. Pure Python 3 stdlib, offline, host-safe sandbox.

XXE (XML External Entity). The parser is configured to process a DOCTYPE with EXTERNAL ENTITIES, so an
entity declared as SYSTEM "file://…" is expanded with the contents of a local file — classic file
disclosure (and an SSRF primitive via http:// entities).

Python's stdlib XML parsers are safe-by-DEFAULT (external entities off), which is itself the lesson.
This lab models the VULNERABLE configuration deterministically: a small resolver that, when external
entities are ENABLED, expands `&xxe;` by reading the referenced file. Reads are JAILED to a temp
sandbox so the lab can't touch your real filesystem.

Backs ../../XXE.md.  Run:  python3 vulnerable_parser.py
"""
import os, re, tempfile

CANARY = "CANARY-7F3A"
_SANDBOX = tempfile.mkdtemp(prefix="xxe_lab_")
with open(os.path.join(_SANDBOX, "secret.txt"), "w") as f:
    f.write(f"{CANARY}-server-secret\n")

EXTERNAL_ENTITIES_ENABLED = True   # BUG: vulnerable parser config

DOC = f"""<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file://{_SANDBOX}/secret.txt"> ]>
<order><item>&xxe;</item></order>"""


def _resolve_entity(system_uri):
    # expands an external SYSTEM entity — jailed to the sandbox for host safety
    path = system_uri.replace("file://", "")
    real = os.path.realpath(path)
    if os.path.commonpath([os.path.realpath(_SANDBOX), real]) != os.path.realpath(_SANDBOX):
        return "<blocked: outside sandbox>"
    try:
        return open(real).read().strip()
    except OSError as e:
        return f"<err {e}>"


def parse(xml):
    m = re.search(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', xml)
    entities = {}
    if m and EXTERNAL_ENTITIES_ENABLED:          # BUG: external entities processed
        entities[m.group(1)] = _resolve_entity(m.group(2))
    body = re.search(r"<item>(.*?)</item>", xml, re.S).group(1)
    for name, val in entities.items():
        body = body.replace(f"&{name};", val)
    return body.strip()


if __name__ == "__main__":
    print("[*] parsing an order XML with a DOCTYPE external entity...")
    result = parse(DOC)
    print(f"    <item> resolved to: {result!r}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — the external entity read a server file "
          f"({CANARY}-server-secret) into the parsed document. External entities enabled = XXE.")
