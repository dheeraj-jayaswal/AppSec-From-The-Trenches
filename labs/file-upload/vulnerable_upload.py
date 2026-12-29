#!/usr/bin/env python3
"""
❌ VULNERABLE file upload — LAB ONLY. Pure Python 3 stdlib, offline, NON-WEAPONIZED.

UNRESTRICTED FILE UPLOAD. The handler trusts the client-supplied filename/extension/MIME and stores the
file under the web root with its original name, so an attacker uploads server-executable content (e.g.
shell.php) to a path the server will execute → web shell / RCE.

SAFETY: nothing is executed here. The lab DETECTS that a dangerous file was accepted into an executable
location — it does not write or run a shell. Dummy content only.

Backs ../../File-Upload.md.  Run:  python3 vulnerable_upload.py
"""
import os, tempfile

CANARY = "CANARY-7F3A"
WEBROOT = tempfile.mkdtemp(prefix="upload_lab_")   # files here are "web-served & executable"
EXECUTABLE_EXTS = {".php", ".jsp", ".asp", ".aspx", ".phtml", ".cgi", ".py", ".sh"}


def upload(filename, content, client_mime):
    # BUG: trusts client filename/extension/MIME; stores under webroot with original name
    dest = os.path.join(WEBROOT, os.path.basename(filename))
    with open(dest, "w") as f:
        f.write(content)
    ext = os.path.splitext(dest)[1].lower()
    return {"stored_at": dest, "served_from_webroot": True,
            "executable_here": ext in EXECUTABLE_EXTS, "trusted_mime": client_mime}


if __name__ == "__main__":
    print("[1] benign image upload:")
    print("   ", upload("cat.png", "PNG...", "image/png"))

    print("[2] malicious upload (attacker lies about type):")
    r = upload("shell.php", f"<?php echo '{CANARY}'; /* web shell */ ?>", client_mime="image/png")
    print("   ", r)
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — a .php file was stored under the web root in an executable")
    print(f"    location (executable_here={r['executable_here']}). Trusting client type = web shell / RCE.")
