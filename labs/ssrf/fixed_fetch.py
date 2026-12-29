#!/usr/bin/env python3
"""
✅ FIXED server-side fetch — LAB ONLY. Pure Python 3 stdlib, offline, no real network.

Defenses layered:
  - scheme allow-list (http/https only),
  - host ALLOW-LIST of approved external domains (positive model, not a blocklist), and
  - block requests that resolve to private / link-local / loopback ranges (defense-in-depth against
    DNS tricks and redirects).
The internal-target payloads are now refused.

Run:  python3 fixed_fetch.py
See ../../SSRF.md.
"""
import ipaddress
from urllib.parse import urlparse

ALLOWED_HOSTS = {"example.com", "cdn.example.com"}


def _resolves_to_internal(host):
    # In a real app, resolve DNS and check EVERY returned IP (and re-check after redirects).
    # Offline model: treat these literals as internal.
    internal_literals = {"169.254.169.254", "127.0.0.1", "localhost", "0.0.0.0", "::1"}
    if host in internal_literals:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False  # a hostname; must also be on the allow-list below


def server_fetch(url):
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return "<refused: scheme not allowed>"
    host = p.hostname or ""
    if _resolves_to_internal(host):
        return "<refused: resolves to internal/loopback/link-local range>"
    if host not in ALLOWED_HOSTS:
        return f"<refused: {host} not in allow-list>"
    return f"<fetched allow-listed {url}>"


if __name__ == "__main__":
    print("[1] allow-listed external:", server_fetch("http://example.com/image.png"))
    print("[2] cloud metadata:", server_fetch("http://169.254.169.254/latest/meta-data/iam/security-credentials/role"))
    print("[3] internal admin:", server_fetch("http://127.0.0.1/admin/users"))
    print("[4] non-allow-listed external:", server_fetch("http://evil.example/x"))
    print("\n[=] Scheme + host allow-list + internal-range block → internal targets refused, CANARY-7F3A")
    print("    unreachable. Prefer a positive allow-list; re-validate after DNS + redirects. Closed.")
