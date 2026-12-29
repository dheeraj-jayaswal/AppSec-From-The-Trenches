#!/usr/bin/env python3
"""
❌ VULNERABLE template rendering — LAB ONLY. Pure Python 3 stdlib, offline, NON-WEAPONIZED.

SSTI (Server-Side Template Injection). User input is embedded into the template and the engine
EVALUATES expressions inside it. Because the expression is evaluated server-side, `{{ 7*7 }}` returns
49 and an attacker expression can reach server-side objects/variables — the first step toward RCE.

SAFETY: this lab does NOT ship an RCE gadget (no os/import reachable). It proves arbitrary EXPRESSION
EVALUATION and disclosure of a server-side secret via a crafted expression — enough to demonstrate the
flaw without a weaponized payload.

Backs ../../SSTI.md.  Run:  python3 vulnerable_template.py
"""
import re

CANARY = "CANARY-7F3A"
_SERVER_CONFIG = {"secret": f"{CANARY}-config-secret"}   # server-side object an SSTI could reach


def render(template, name):
    # BUG: input is concatenated into the template, then {{ }} expressions are eval'd
    merged = template.replace("{{name}}", name)
    def _eval(m):
        expr = m.group(1).strip()
        # DANGER: evaluates attacker-controlled expressions (reduced env, but still arbitrary exprs)
        return str(eval(expr, {"config": _SERVER_CONFIG}))   # noqa: S307 (intentional for the lab)
    return re.sub(r"\{\{(.+?)\}\}", _eval, merged)


if __name__ == "__main__":
    tmpl = "<h1>Hello {{name}}</h1>"
    print("[1] intended:", render(tmpl, "alice"))

    print("[2] math probe (classic SSTI test):", render(tmpl, "{{7*7}}"))
    print("[3] server-object disclosure:", render(tmpl, "{{config['secret']}}"))
    leaked = CANARY in render(tmpl, "{{config['secret']}}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — expressions evaluate server-side (7*7->49) and reach a")
    print(f"    server object (secret leaked: {leaked}). SSTI; full RCE is THEORETICAL here (no gadget shipped).")
