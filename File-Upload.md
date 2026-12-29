# Unrestricted File Upload — Enterprise Penetration Testing Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Senior Penetration Tester | 10+ Years Offensive Security
>
> **Category:** OWASP A05:2025 (Injection-adjacent) / Insecure Design · **CWE:** CWE-434 *(named; verify before a report)*
>
> **Severity:** High to Critical — a server-executable upload (web shell) → RCE and full compromise.

> 🧪 **Local practice target:** spin up **[`labs/vuln-app/`](labs/vuln-app/)** (`python3 labs/vuln-app/app.py` → http://127.0.0.1:5000/upload?file=) and practise against it — localhost only, detection-only (nothing executed).

---

## What It Is

The app accepts an uploaded file and trusts the client-supplied filename, extension, or MIME type,
storing it somewhere the server will execute (under the web root). An attacker uploads
server-executable content (`.php`, `.jsp`, `.aspx`, `.phtml`…) and browses to it → a web shell. Variants:
double extensions (`shell.php.png`), null-byte/encoding tricks, content-type spoofing, SVG→XSS, and
zip-slip/path traversal in archive extraction.

## Discovery

- Upload a benign file, then probe what's enforced: try a disallowed extension, a spoofed MIME, a
  double extension, and case/encoding variations; find where the file is stored and whether it's
  reachable + executed.
- Check image/document parsers for SVG-XSS and polyglot files.

## Exploitation (authorized testing only)

Confirm with a harmless marker file placed in an executable path (prove it would execute) rather than
dropping a live shell on a client system unless the rules of engagement explicitly permit it. For
archive features, test zip-slip with a path-traversal entry.

## Remediation

1. **Allow-list** permitted extensions/types (not a blocklist) and **verify content** (magic bytes) —
   don't trust the client MIME/extension.
2. **Rename** server-side (random name) and **store outside the web root** / in object storage with
   **execution disabled**.
3. Enforce **size limits**, re-encode images, scan content, and serve downloads with
   `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`.
4. For archives, resolve+confine extraction paths (prevent zip-slip).

## Detection (defender's view)

Alert on new executable files appearing in web-served directories, the web user writing to webroot, and
requests to recently-uploaded paths. File-integrity monitoring on webroot is the reliable signal.

## 🧑‍💻 Hands-On — Runnable Lab (vulnerable → prove → fixed)

> ▶ **Offline skill drill (pure-Python, no deps):** **[`labs/file-upload/`](labs/file-upload/)** — trusts client type and stores `shell.php` under the web root; fixed = extension allow-list + magic-byte sniff + random name + no-exec storage. Non-weaponized (nothing executed), dummy `CANARY-7F3A`. Then practise against `labs/vuln-app/`'s `/upload`.

## References (verify before quoting in client work)

- OWASP Top 10 (2025) A05/Insecure Design; OWASP File Upload Cheat Sheet.
- CWE-434: Unrestricted Upload of File with Dangerous Type.
- PortSwigger Web Security Academy — file upload labs.
