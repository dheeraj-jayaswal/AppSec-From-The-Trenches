#!/usr/bin/env python3
"""
✅ FIXED template rendering — LAB ONLY. Pure Python 3 stdlib, offline.

Fixes:
  - user input is DATA, not template source: it is substituted into a fixed placeholder and never
    parsed as an expression (no eval), and
  - output is HTML-escaped (so it's also not XSS).
`{{7*7}}` and `{{config['secret']}}` are now rendered as literal, escaped text — nothing evaluates.

In production: never build template SOURCE from user input; pass input as context VARIABLES to a
sandboxed/auto-escaping engine. Logic-less templates (no arbitrary expressions) are safest.

Run:  python3 fixed_template.py
See ../../SSTI.md.
"""
import html

CANARY = "CANARY-7F3A"
_SERVER_CONFIG = {"secret": f"{CANARY}-config-secret"}


def render(template, name):
    # FIX: name is treated as data — substituted + escaped, never evaluated as an expression
    return template.replace("{{name}}", html.escape(name))


if __name__ == "__main__":
    tmpl = "<h1>Hello {{name}}</h1>"
    print("[1] intended:", render(tmpl, "alice"))
    print("[2] math probe:", render(tmpl, "{{7*7}}"))
    print("[3] server-object probe:", render(tmpl, "{{config['secret']}}"))
    out = render(tmpl, "{{config['secret']}}")
    print(f"\n[=] Input substituted as escaped DATA, not evaluated → {{7*7}} stays literal and the secret")
    print(f"    ({CANARY}) is never reachable (leaked: {CANARY in out}). No expression eval. Closed.")
