#!/usr/bin/env python3
"""
✅ FIXED command execution — LAB ONLY. Pure Python 3 stdlib (subprocess), offline.

Fixes:
  - NO shell: pass an argument LIST with shell=False, so metacharacters are inert data, never parsed by
    a shell, and
  - validate the input against a strict allow-list (hostname pattern) before use.
The injection payload is now treated as a single literal argument — no second command runs.

Run:  python3 fixed_ping.py
See ../../Command-Injection.md.
"""
import subprocess, re

CANARY = "CANARY-7F3A"
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")   # strict allow-list


def lookup(host):
    if not HOSTNAME_RE.match(host):
        return None, "<rejected: invalid hostname>"
    # FIX: argument list, shell=False — no shell to inject into
    out = subprocess.run(["echo", "resolving", host], shell=False, capture_output=True, text=True)
    return ["echo", "resolving", host], out.stdout.strip()


if __name__ == "__main__":
    print("[1] intended use:")
    argv, out = lookup("example.com"); print(f"    argv={argv}\n    out={out!r}")

    print("\n[2] injection payload (now rejected by validation):")
    payload = f"example.com; echo INJECTED-{CANARY}"
    argv, out = lookup(payload); print(f"    result={out!r}")

    print("\n[3] even if validation were skipped, shell=False treats it as ONE literal arg:")
    out2 = subprocess.run(["echo", "resolving", payload], capture_output=True, text=True).stdout.strip()
    print(f"    out={out2!r}  (no second command ran)")
    print(f"\n[=] Arg-list + shell=False + hostname allow-list → metacharacters are inert; INJECTED-{CANARY}")
    print("    never executes. Closed.")
