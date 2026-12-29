#!/usr/bin/env python3
"""
✅ FIXED file upload — LAB ONLY. Pure Python 3 stdlib, offline.

Defenses layered:
  - EXTENSION ALLOW-LIST (not a blocklist) of safe, non-executable types,
  - CONTENT sniffing (magic bytes) that must match the claimed type — don't trust the client MIME,
  - a server-generated RANDOM filename (ignore the client's), and
  - store OUTSIDE the web root / in a no-execute location.
The disguised shell.php is rejected; a genuine PNG is accepted and stored safely.

Run:  python3 fixed_upload.py
See ../../File-Upload.md.
"""
import os, secrets, tempfile

CANARY = "CANARY-7F3A"
STORAGE = tempfile.mkdtemp(prefix="upload_safe_")   # OUTSIDE webroot, no-execute
ALLOWED = {".png": b"\x89PNG", ".jpg": b"\xff\xd8\xff", ".pdf": b"%PDF"}


def upload(filename, content_bytes, client_mime):
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED:                                   # FIX: extension allow-list
        return {"accepted": False, "reason": f"extension {ext or '(none)'} not allowed"}
    if not content_bytes.startswith(ALLOWED[ext]):           # FIX: content must match (magic bytes)
        return {"accepted": False, "reason": "content does not match claimed type"}
    safe_name = secrets.token_hex(16) + ext                  # FIX: random server-chosen name
    dest = os.path.join(STORAGE, safe_name)                  # FIX: outside webroot / no-exec
    with open(dest, "wb") as f:
        f.write(content_bytes)
    return {"accepted": True, "stored_at": dest, "served_from_webroot": False}


if __name__ == "__main__":
    print("[1] genuine PNG:", upload("cat.png", b"\x89PNG\r\n...", "image/png"))
    print("[2] shell.php disguised as image:", upload("shell.php", f"<?php echo '{CANARY}';?>".encode(), "image/png"))
    print("[3] PNG name but PHP content:", upload("cat.png", b"<?php echo 'x';?>", "image/png"))
    print(f"\n[=] Allow-list + content sniff + random name + no-exec storage → the shell is rejected and")
    print("    uploads can't become executable web content. Closed.")
