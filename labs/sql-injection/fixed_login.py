#!/usr/bin/env python3
"""
✅ FIXED SQL auth + lookup — LAB ONLY. Pure Python 3 stdlib (sqlite3), offline, no deps.

The query uses PARAMETERIZED statements (bound placeholders), so user input is always data, never SQL.
The same payloads that broke the vulnerable version now match no row — the injection string is treated
as a literal username/password.

Run:  python3 fixed_login.py
See ../../SQL-Injection.md.
"""
import sqlite3


def seed():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE users (id INTEGER, username TEXT, password TEXT);
        INSERT INTO users VALUES (1,'alice','s3cr3t-alice'),(2,'admin','s3cr3t-admin');
        CREATE TABLE secrets (name TEXT, value TEXT);
        INSERT INTO secrets VALUES ('api_key','CANARY-7F3A-apikey');
    """)
    return db


def login(db, username, password):
    # FIX: bound parameters — input can never change the query structure
    q = "SELECT id, username FROM users WHERE username = ? AND password = ?"
    return q, db.execute(q, (username, password)).fetchall()


if __name__ == "__main__":
    db = seed()
    print("[1] valid login (alice / s3cr3t-alice):")
    _, r = login(db, "alice", "s3cr3t-alice"); print(f"    rows={r}")

    print("\n[2] auth-bypass payload (' OR '1'='1) as the password:")
    _, r = login(db, "alice", "' OR '1'='1"); print(f"    rows={r}")

    print("\n[3] UNION payload as the username:")
    _, r = login(db, "x' UNION SELECT name, value FROM secrets-- ", "x"); print(f"    rows={r}")

    print("\n[=] Parameterized queries: the injection strings match no row and CANARY-7F3A is unreachable.")
    print("    Input is data, not code. Closed.")
