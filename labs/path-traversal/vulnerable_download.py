#!/usr/bin/env python3
"""
❌ VULNERABLE file download — LAB ONLY. Pure Python 3 stdlib, offline (uses a temp sandbox it creates).

PATH TRAVERSAL. A "download this file from our docs folder" feature joins user input onto a base
directory with no canonicalization, so ../ sequences escape the intended folder and read arbitrary
files (here a planted "secret" outside the docs root). Real filesystem demo in a throwaway temp dir.

Backs ../../Path-Traversal.md.  Run:  python3 vulnerable_download.py
"""
import os, tempfile


def setup():
    root = tempfile.mkdtemp(prefix="pt_lab_")
    docs = os.path.join(root, "docs"); os.makedirs(docs)
    with open(os.path.join(docs, "readme.txt"), "w") as f: f.write("public readme\n")
    # a sensitive file OUTSIDE the docs root (e.g. app secret)
    with open(os.path.join(root, "secret.txt"), "w") as f: f.write("CANARY-7F3A-app-secret\n")
    return root, docs


def download(docs_dir, user_path):
    # BUG: naive join, no canonicalization / confinement
    full = os.path.join(docs_dir, user_path)
    try:
        with open(full) as f:
            return full, f.read().strip()
    except OSError as e:
        return full, f"<error: {e}>"


if __name__ == "__main__":
    root, docs = setup()
    print("[1] intended:", download(docs, "readme.txt"))
    print("[2] traversal:", download(docs, "../secret.txt"))
    print("[3] deeper traversal:", download(docs, "../../etc/hostname"))  # may or may not exist; illustrative
    print("\n[=] EVIDENCE: VERIFIED (lab) — ../ escaped the docs root and read CANARY-7F3A-app-secret.")
    print("    Unsanitized path join = path traversal.")
