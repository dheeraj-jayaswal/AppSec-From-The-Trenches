#!/usr/bin/env python3
"""
❌ VULNERABLE command execution — LAB ONLY. Pure Python 3 stdlib (subprocess), offline.

OS COMMAND INJECTION. A "look up a host" feature builds a shell command by concatenating user input and
runs it with shell=True. A shell metacharacter (;, |, &&, $()) lets the attacker append their own
command. This is a REAL demo, but the injected command here is a BENIGN marker (echo) — non-weaponized.

Backs ../../Command-Injection.md.  Run:  python3 vulnerable_ping.py
"""
import subprocess

CANARY = "CANARY-7F3A"


def lookup(host):
    # BUG: user input concatenated into a shell command, shell=True
    cmd = f"echo resolving {host}"            # stands in for e.g. `nslookup {host}`
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return cmd, out.stdout.strip()


if __name__ == "__main__":
    print("[1] intended use:")
    cmd, out = lookup("example.com"); print(f"    cmd={cmd!r}\n    out={out!r}")

    print("\n[2] command injection (benign marker appended):")
    payload = f"example.com; echo INJECTED-{CANARY}"
    cmd, out = lookup(payload)
    print(f"    cmd={cmd!r}\n    out={out!r}")
    injected = f"INJECTED-{CANARY}" in out
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — a second command ran via ';' (marker INJECTED-{CANARY} "
          f"present: {injected}).")
    print("    With shell=True + string concat, the attacker controls the command. Benign here; RCE in reality.")
