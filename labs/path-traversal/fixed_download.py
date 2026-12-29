#!/usr/bin/env python3
"""
✅ FIXED file download — LAB ONLY. Pure Python 3 stdlib, offline (temp sandbox).

Defenses:
  - CANONICALIZE the resolved path (os.path.realpath) and CONFINE it: require that it stays within the
    docs root (os.path.commonpath), rejecting anything that escapes, and
  - prefer an allow-list / id→filename map over accepting raw paths at all.
The ../ payloads now resolve outside the root and are refused.

Run:  python3 fixed_download.py
See ../../Path-Traversal.md.
"""
import os, tempfile


def setup():
    root = tempfile.mkdtemp(prefix="pt_lab_")
    docs = os.path.join(root, "docs"); os.makedirs(docs)
    with open(os.path.join(docs, "readme.txt"), "w") as f: f.write("public readme\n")
    with open(os.path.join(root, "secret.txt"), "w") as f: f.write("CANARY-7F3A-app-secret\n")
    return root, docs


def _confined(docs_dir, user_path):
    # resolve symlinks + .. then require the result is inside docs_dir
    base = os.path.realpath(docs_dir)
    full = os.path.realpath(os.path.join(base, user_path))
    try:
        inside = os.path.commonpath([base, full]) == base
    except ValueError:
        inside = False   # different drive/root
    return full if inside else None


def download(docs_dir, user_path):
    full = _confined(docs_dir, user_path)
    if full is None:
        return "<refused: path escapes the docs root>"
    try:
        with open(full) as f:
            return f.read().strip()
    except OSError as e:
        return f"<error: {e}>"


if __name__ == "__main__":
    root, docs = setup()
    print("[1] intended:", download(docs, "readme.txt"))
    print("[2] traversal:", download(docs, "../secret.txt"))
    print("[3] deeper traversal:", download(docs, "../../etc/hostname"))
    print("\n[=] realpath + commonpath confinement → ../ escapes are refused; CANARY-7F3A-app-secret")
    print("    stays out of reach. Better still: map an id to an allow-listed filename. Closed.")
