# Lab: Reflected XSS → Output-Encoding + CSP Fix

Backs **[XSS.md](../../XSS.md)**. The vulnerable renderer interpolates user input into HTML with no
encoding, so a `<script>` payload survives into the page; the fix HTML-escapes for the output context
and adds a restrictive CSP.

> ⚠️ Lab only. Pure Python 3 stdlib (`html`), offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_render.py` | ❌ raw interpolation, no CSP — payload reflected as a live `<script>` |
| `fixed_render.py` | ✅ `html.escape` (context encoding) + Content-Security-Policy |

```bash
python3 vulnerable_render.py   # <script> survives verbatim
python3 fixed_render.py        # payload rendered as inert text; CSP set
```

**Then practise** against [`../vuln-app/`](../vuln-app/) *(Phase 2)* with Burp/ZAP, and the external
labs in the page's Practice Labs section (PortSwigger XSS).

- **EVIDENCE:** VERIFIED in the lab (tag survives pre-fix; neutralised post-fix).
- **FACT:** encoding must match the **output context** (HTML body vs attribute vs JS vs URL) — `html.escape`
  covers the HTML-body case here; other contexts need their own encoding. CSP is defense-in-depth, not a
  substitute. CWE-79 by name; verify before a report.
