# XML External Entity (XXE) — Enterprise Penetration Testing Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Senior Penetration Tester | 10+ Years Offensive Security
>
> **Category:** Injection — OWASP A05:2025 · **CWE:** CWE-611 *(named; verify before a report)*
>
> **Severity:** High — local file disclosure, SSRF, and (via entity expansion) denial of service.

> 🧪 **Local practice target:** spin up **[`labs/vuln-app/`](labs/vuln-app/)** (`python3 labs/vuln-app/app.py` → POST XML to http://127.0.0.1:5000/xml) and practise against it — localhost only, host-safe (sandbox-jailed).

---

## What It Is

An XML parser that processes a DOCTYPE with **external entities** will expand an entity declared as
`<!ENTITY xxe SYSTEM "file:///etc/passwd">` with the contents of that resource — reading local files,
or reaching internal URLs (SSRF) via `http://` entities. Entity-expansion variants (billion laughs)
cause DoS.

Anywhere the app accepts XML: SOAP/legacy APIs, SAML, SVG/DOCX/XLSX (zipped XML), RSS/sitemaps, config
uploads.

## Discovery

- Submit XML with a harmless defined entity and see if it expands; then try an external `SYSTEM` entity
  pointing at a file you're allowed to read, or an OOB callback (`http://collaborator/`) for blind XXE.
- Test XML-backed formats even when the endpoint "takes a document" (SVG upload, Office files).

## Exploitation (authorized testing only)

Prove file read with a low-sensitivity file first; use OOB (DNS/HTTP) for blind cases and out-of-band
data exfiltration. Treat internal-URL reach as SSRF and scope per the rules of engagement. Avoid
entity-expansion DoS on client systems.

## Remediation

1. **Disable DTDs / external entity processing** — the single effective fix. Reject DOCTYPE in untrusted
   XML.
2. Use a hardened parser config: **defusedxml** (Python), `FEATURE_SECURE_PROCESSING` +
   `disallow-doctype-decl` (Java), `XmlResolver = null` / `DtdProcessing.Prohibit` (.NET).
3. Prefer **JSON** where XML isn't required; validate/transform uploads server-side.

## Detection (defender's view)

Flag inbound XML containing `<!DOCTYPE`/`<!ENTITY`, outbound connections from the parser host
(OOB/SSRF), and parser errors referencing `file://`/`SYSTEM`.

## 🧑‍💻 Hands-On — Runnable Lab (vulnerable → prove → fixed)

> ▶ **Offline skill drill (pure-Python, no deps):** **[`labs/xxe/`](labs/xxe/)** — external entities enabled read a server file; fixed = DOCTYPE/DTD rejected (use defusedxml). Sandbox-jailed, dummy `CANARY-7F3A`. Then practise against `labs/vuln-app/`'s `/xml`.

## References (verify before quoting in client work)

- OWASP Top 10 (2025) A05 Injection; OWASP XXE Prevention Cheat Sheet.
- CWE-611: Improper Restriction of XML External Entity Reference.
- PortSwigger Web Security Academy — XXE labs.
