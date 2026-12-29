#!/usr/bin/env python3
"""
🚨 DELIBERATELY-VULNERABLE WEB APP — LAB TARGET ONLY. 🚨

A small, intentionally-insecure web app (think DVWA/WebGoat-style) that gives the tool & recon pages in
this repo a REAL local target to practise against — nmap, Burp, sqlmap, ffuf, nikto, nuclei, OWASP ZAP,
curl/Postman, directory enumeration, recon. It mirrors the vuln classes covered by the offline labs.

────────────────────────────────────────────────────────────────────────────────────────────────────
⚠️  RUN ONLY ON A HOST YOU OWN, FOR YOUR OWN LEARNING. It binds to 127.0.0.1 only. Do NOT expose it to a
    network, do NOT deploy it, and never point it at anything but itself. It uses dummy data + canaries
    (CANARY-7F3A); there are no real secrets. It is intentionally broken BY DESIGN.
    Host-safety: the SSRF and path-traversal endpoints are CONFINED (SSRF hits an in-process fake
    internal map with no real sockets; file reads are jailed to this app's own temp sandbox), so running
    the target cannot pivot off your machine or read your real files.
────────────────────────────────────────────────────────────────────────────────────────────────────

Requires Flask:  pip install flask
Run:             python3 app.py       (then browse http://127.0.0.1:5000/)
See README.md for the per-tool practice guide.
"""
import os
import sqlite3
import tempfile
import base64
import json
from flask import Flask, request, Response, jsonify, make_response

app = Flask(__name__)
CANARY = "CANARY-7F3A"

# ── a jailed temp sandbox so the path-traversal endpoint can't read the real filesystem ──
_SANDBOX = tempfile.mkdtemp(prefix="vulnapp_")
os.makedirs(os.path.join(_SANDBOX, "docs"), exist_ok=True)
with open(os.path.join(_SANDBOX, "docs", "readme.txt"), "w") as f:
    f.write("public readme\n")
with open(os.path.join(_SANDBOX, "secret.txt"), "w") as f:
    f.write(f"{CANARY}-app-secret\n")   # lives OUTSIDE docs/ but INSIDE the sandbox

# ── in-memory DB (SQLi target) ──
def _db():
    db = sqlite3.connect(":memory:")
    db.executescript(f"""
        CREATE TABLE users(id INTEGER, username TEXT, password TEXT, role TEXT);
        INSERT INTO users VALUES (1,'alice','Password1','user'),(2,'admin','admin','admin');
        CREATE TABLE secrets(name TEXT, value TEXT);
        INSERT INTO secrets VALUES ('api_key','{CANARY}-apikey');
    """)
    return db

# ── in-process fake internal services (SSRF target — no real network) ──
_INTERNAL = {
    "169.254.169.254": {"/latest/meta-data/iam/security-credentials/role": f"{CANARY}-cloud-cred"},
    "127.0.0.1:9000": {"/admin": "internal admin ok"},
}

DOCS = {"1001": {"owner": "alice", "body": "alice note"},
        "2002": {"owner": "admin", "body": f"admin note — {CANARY}"}}


@app.after_request
def no_security_headers(resp):
    # BUG: deliberately leaks version + omits CSP/HSTS/nosniff/frame (for nikto/nuclei/zap practice)
    resp.headers["Server"] = "VulnApp/0.1 (lab)"
    resp.headers["X-Powered-By"] = "Flask-lab"
    return resp


@app.route("/")
def index():
    return Response(
        "<h1>VulnApp (lab target)</h1><p>Deliberately vulnerable. Endpoints:</p>"
        "<ul>"
        "<li>/login?user=&amp;pass=  (SQLi)</li>"
        "<li>/search?q=  (reflected XSS)</li>"
        "<li>/doc?id=  (IDOR)</li>"
        "<li>/fetch?url=  (SSRF — confined)</li>"
        "<li>/download?file=  (path traversal — jailed)</li>"
        "<li>/api/users  (sensitive data exposure)</li>"
        "<li>/api/me  (JWT alg:none accepted)</li>"
        "<li>/ping?host=  (command injection — confined)</li>"
        "<li>/xml  (XXE — confined; POST XML)</li>"
        "<li>/render?tpl=  (SSTI — confined)</li>"
        "<li>/upload?file=  (unrestricted upload — detection only)</li>"
        "<li>/admin  (exposed admin)</li>"
        "<li>/admin/delete?user=  (broken access control — no role check)</li>"
        "<li>hidden: /backup, /api/users, /.hidden/config  (dir enum)</li>"
        "</ul>", mimetype="text/html")


@app.route("/login")
def login():
    u = request.args.get("user", ""); p = request.args.get("pass", "")
    db = _db()
    q = f"SELECT id, username, role FROM users WHERE username='{u}' AND password='{p}'"  # BUG: SQLi
    try:
        rows = db.execute(q).fetchall()
    except sqlite3.Error as e:
        return Response(f"SQL error: {e}", status=500)  # BUG: verbose error
    resp = make_response(jsonify({"query": q, "rows": rows}))
    if rows:
        resp.set_cookie("session", f"{CANARY}-session")  # BUG: no HttpOnly/Secure/SameSite
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return Response(f"<h2>Results for {q}</h2>", mimetype="text/html")  # BUG: reflected XSS


@app.route("/doc")
def doc():
    return jsonify(DOCS.get(request.args.get("id", ""), {"error": "not found"}))  # BUG: IDOR, no authz


@app.route("/fetch")
def fetch():
    from urllib.parse import urlparse
    url = request.args.get("url", "")
    p = urlparse(url); host = (p.netloc or p.hostname or "")
    # BUG: SSRF — but CONFINED to the fake internal map (no real sockets)
    if host in _INTERNAL:
        return jsonify({"fetched_internal": host, "body": _INTERNAL[host].get(p.path, "<200>")})
    return jsonify({"note": "only the in-process fake internal map is reachable in this lab", "url": url})


@app.route("/download")
def download():
    name = request.args.get("file", "readme.txt")
    base = os.path.join(_SANDBOX, "docs")
    full = os.path.normpath(os.path.join(base, name))  # BUG: traversal possible...
    # ...but JAILED to the sandbox root so it can't read your real FS
    if os.path.commonpath([os.path.realpath(_SANDBOX), os.path.realpath(full)]) != os.path.realpath(_SANDBOX):
        return Response("blocked (outside sandbox)", status=403)
    try:
        with open(full) as fh:
            return Response(fh.read(), mimetype="text/plain")
    except OSError as e:
        return Response(f"error: {e}", status=404)


@app.route("/api/users")
def api_users():
    # BUG: sensitive data exposure
    return jsonify([{"user": "alice", "ssn": "123-45-6789", "card": "4111111111111111",
                     "api_key": f"{CANARY}-apikey"}])


@app.route("/api/me")
def api_me():
    # BUG: accepts JWT with alg:none (no signature) — forge any claims
    auth = request.headers.get("Authorization", "")
    tok = auth[7:] if auth.startswith("Bearer ") else auth
    try:
        h_b, p_b, _ = tok.split(".")
        hdr = json.loads(base64.urlsafe_b64decode(h_b + "=" * (-len(h_b) % 4)))
        claims = json.loads(base64.urlsafe_b64decode(p_b + "=" * (-len(p_b) % 4)))
        if hdr.get("alg") == "none":
            return jsonify({"accepted": True, "claims": claims})   # BUG
        return jsonify({"accepted": False, "reason": "lab only verifies alg:none"})
    except Exception:
        return jsonify({"error": "send a JWT in Authorization: Bearer <token>"}), 400


@app.route("/ping")
def ping():
    # BUG: command injection — CONFINED (simulated shell, no real execution) for host safety
    host = request.args.get("host", "")
    if ";" in host or "|" in host or "&" in host or "$(" in host or "`" in host:
        injected = host.split(";", 1)[-1].strip() if ";" in host else host
        return jsonify({"cmd": f"nslookup {host}", "injected_command_detected": injected,
                        "note": f"lab: a real shell=True would RUN this ({CANARY}); confined here"})
    return jsonify({"cmd": f"nslookup {host}", "output": f"resolving {host}"})


@app.route("/xml", methods=["POST", "GET"])
def xml_parse():
    # BUG: XXE — CONFINED (external entities resolved only within the jailed sandbox)
    data = request.get_data(as_text=True) or request.args.get("xml", "")
    import re as _re
    m = _re.search(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file://([^"]+)"', data)
    if m:
        p = os.path.realpath(m.group(2))
        if os.path.commonpath([os.path.realpath(_SANDBOX), p]) == os.path.realpath(_SANDBOX):
            try:
                return jsonify({"xxe": "external entity resolved (sandbox-jailed)", "content": open(p).read().strip()})
            except OSError as e:
                return jsonify({"error": str(e)})
        return jsonify({"blocked": "entity path outside sandbox"})
    return jsonify({"note": "POST XML with a DOCTYPE SYSTEM file:// entity to see XXE (sandbox-jailed)"})


@app.route("/render")
def render_tpl():
    # BUG: SSTI — CONFINED (expression eval with NO builtins/os reachable)
    tpl = request.args.get("tpl", "")
    import re as _re
    def _ev(m):
        try:
            return str(eval(m.group(1).strip(), {"__builtins__": {}}, {"config": {"secret": f"{CANARY}-config"}}))
        except Exception as e:
            return f"<err {e.__class__.__name__}>"
    return Response(_re.sub(r"\{\{(.+?)\}\}", _ev, tpl), mimetype="text/html")


@app.route("/upload", methods=["POST", "GET"])
def upload():
    # BUG: trusts client filename/extension (nothing is executed — detection only)
    name = request.args.get("file") or (request.files and next(iter(request.files)) ) or "x.txt"
    ext = os.path.splitext(str(name))[1].lower()
    dangerous = ext in {".php", ".jsp", ".asp", ".aspx", ".phtml", ".sh", ".py"}
    return jsonify({"filename": str(name), "accepted": True, "stored_under_webroot": True,
                    "would_be_executable": dangerous,
                    "note": f"lab: a dangerous ext is accepted into an executable path ({CANARY}); not executed"})


@app.route("/admin")
def admin():
    return Response(f"<h1>Admin</h1><p>default creds admin/admin · {CANARY}</p>", mimetype="text/html")


@app.route("/admin/delete")
def admin_delete():
    # BUG: broken access control (function-level) — no role check; any caller reaches this admin action
    target = request.args.get("user", "")
    return jsonify({"action": f"deleted user {target}", "role_checked": False,
                    "note": f"lab: admin-only function reachable by anyone (forced browsing) · {CANARY}"})


@app.route("/backup")
def backup():
    return Response("db.sql.bak (lab artefact)", mimetype="text/plain")  # dir-enum finding


@app.route("/.hidden/config")
def hidden_config():
    return jsonify({"debug": True, "secret": f"{CANARY}-env-secret"})  # dir-enum + misconfig


if __name__ == "__main__":
    print("🚨 VulnApp (lab) on http://127.0.0.1:5000  — deliberately vulnerable, localhost only.")
    print(f"   sandbox: {_SANDBOX}")
    # debug=True is itself a deliberate misconfiguration here; host fixed to loopback.
    app.run(host="127.0.0.1", port=5000, debug=True)
