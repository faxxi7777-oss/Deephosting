import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, request, redirect, url_for, session, flash, send_from_directory, abort, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# Required environment variables:
# ADMIN_SECRET = your private admin login secret
# SECRET_KEY  = a long random Flask session-signing secret

app = Flask(__name__)
# Defaults requested by the owner. Keep this file private.
# Render environment variables, if set, override these values.
app.secret_key = os.environ.get("SECRET_KEY", "R6ujnPvanUIAmWc7TA4voqqlUAijAh_MmhIvqdV5ESrxBhjCWRoovNTVd01F0FyO")
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "ADM-BLyPAljXr7hF8y2V8TZn6V6sglPAsF1y")

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "hosting_panel.sqlite3"
UPLOAD_DIR = BASE_DIR / "user_uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
MAX_FILE_MB = 2
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_MB * 1024 * 1024
ALLOWED_EXTENSIONS = {".py"}

PAGE = """
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Private Python Panel</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#e8ecf7;font:15px Arial,sans-serif}
.wrap{max-width:980px;margin:35px auto;padding:18px}.card{background:#151d33;border:1px solid #293653;border-radius:14px;padding:20px;margin:14px 0}
h1,h2{margin-top:0}.muted{color:#aab6d0}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input,button{border:0;border-radius:8px;padding:11px;font-size:14px}input{background:#0d1426;color:white;border:1px solid #34415e;max-width:100%}
button,.btn{background:#6478ff;color:white;cursor:pointer;text-decoration:none;padding:10px 13px;border-radius:8px;display:inline-block}
.danger{background:#c84c62}.ok{background:#218b68}.item{padding:12px 0;border-top:1px solid #293653}
.notice{padding:10px;border-radius:8px;background:#243454;margin:10px 0}.tag{color:#9fc8ff}
small{color:#aab6d0}
</style></head><body><div class="wrap">
<h1>Private Python Hosting Panel</h1><p class="muted">Admin-controlled access and private file storage</p>
{% with messages=get_flashed_messages() %}{% for m in messages %}<div class="notice">{{m}}</div>{% endfor %}{% endwith %}
{{ content|safe }}
</div></body></html>
"""

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_file_database(user_id, stored_name):
    """Create a private SQLite database dedicated to one uploaded Python file."""
    user_folder = UPLOAD_DIR / str(user_id)
    user_folder.mkdir(parents=True, exist_ok=True)
    file_db = user_folder / (stored_name + ".db")
    with sqlite3.connect(file_db) as con:
        con.execute("""CREATE TABLE IF NOT EXISTS file_metadata(
            id INTEGER PRIMARY KEY CHECK(id = 1),
            created_at TEXT NOT NULL,
            source_file TEXT NOT NULL)""")
        con.execute(
            "INSERT OR REPLACE INTO file_metadata(id, created_at, source_file) VALUES(1, ?, ?)",
            (datetime.now(timezone.utc).isoformat(), stored_name)
        )
    return file_db


def delete_file_and_database(user_id, stored_name):
    """Delete only this user's selected source file and its matching database."""
    folder = UPLOAD_DIR / str(user_id)
    (folder / stored_name).unlink(missing_ok=True)
    (folder / (stored_name + ".db")).unlink(missing_ok=True)


def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code_hash TEXT NOT NULL,
            label TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS files(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            stored_name TEXT NOT NULL,
            original_name TEXT NOT NULL,
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id))""")

init_db()

def current_user():
    if session.get("role") == "user" and session.get("user_id"):
        with db() as con:
            return con.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return None

def admin_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if session.get("role") != "admin":
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapped

def user_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        u = current_user()
        if not u or not u["active"]:
            session.clear()
            flash("Your access key is invalid or has been revoked.")
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapped

def page(content):
    return render_template_string(PAGE, content=content)

@app.route("/", methods=["GET", "POST"])
def login():
    if session.get("role") == "admin":
        return redirect(url_for("admin"))
    if current_user():
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        supplied = request.form.get("secret", "")
        if secrets.compare_digest(supplied, ADMIN_SECRET):
            session.clear()
            session["role"] = "admin"
            return redirect(url_for("admin"))
        with db() as con:
            users = con.execute("SELECT * FROM users WHERE active=1").fetchall()
        for u in users:
            if check_password_hash(u["code_hash"], supplied):
                session.clear()
                session["role"] = "user"
                session["user_id"] = u["id"]
                return redirect(url_for("dashboard"))
        flash("Incorrect or inactive secret key.")
    return page("""
    <div class="card"><h2>Login</h2><form method="post">
    <input name="secret" type="password" placeholder="Admin or user secret key" required autocomplete="off">
    <button type="submit">Login</button></form></div>
    <p class="muted">User access keys are created by the administrator.</p>
    <div style="text-align:center;margin-top:18px">
      <a class="btn" href="https://t.me/Hackerrrsr" target="_blank" rel="noopener noreferrer">DM TO ACCESS</a>
    </div>
    """)

@app.route("/admin")
@admin_required
def admin():
    with db() as con:
        users = con.execute("SELECT id,label,active,created_at FROM users ORDER BY id DESC").fetchall()
        files = con.execute("""SELECT f.id,f.original_name,f.uploaded_at,u.label
            FROM files f JOIN users u ON u.id=f.user_id ORDER BY f.id DESC""").fetchall()
    user_html = ""
    for u in users:
        user_html += f"""<div class="item"><b>{u['label']}</b> <span class="tag">#{u['id']}</span>
        — {'Active' if u['active'] else 'Blocked'} <small>{u['created_at']}</small>
        <form class="row" method="post" action="/admin/toggle/{u['id']}"><button>{'Block' if u['active'] else 'Unblock'}</button></form>
        <form class="row" method="post" action="/admin/revoke/{u['id']}" onsubmit="return confirm('Revoke this user key?')"><button class="danger">Revoke key</button></form></div>"""
    file_html = "".join(
        f"""<div class='item'><b>{f['original_name']}</b> — {f['label']} <small>{f['uploaded_at']}</small>
        <form method="post" action="/admin/delete-file/{f['id']}" style="display:inline"
        onsubmit="return confirm('Delete this file and its separate database?')">
        <button class="danger">Delete file + DB</button></form></div>"""
        for f in files
    ) or "<p>No uploaded files.</p>"
    return page(f"""
    <div class="card"><div class="row"><h2>Admin Dashboard</h2><a class="btn" href="/logout">Logout</a></div>
    <h3>Generate user access key</h3><form method="post" action="/admin/generate" class="row">
    <input name="label" placeholder="User label (e.g. User 1)" required maxlength="40"><button class="ok">Generate key</button></form>
    <p class="muted">The new key is shown once. Copy it and send it privately to that user.</p></div>
    <div class="card"><h2>Users</h2>{user_html or '<p>No users yet.</p>'}</div>
    <div class="card"><h2>All uploaded Python files</h2>{file_html}</div>
    """)

@app.route("/admin/generate", methods=["POST"])
@admin_required
def generate():
    label = re.sub(r"[^a-zA-Z0-9 _.-]", "", request.form.get("label", "").strip())[:40] or "User"
    code = "PY-" + secrets.token_urlsafe(18)
    with db() as con:
        con.execute("INSERT INTO users(code_hash,label,active,created_at) VALUES(?,?,1,?)",
                    (generate_password_hash(code), label, datetime.now(timezone.utc).isoformat()))
    flash("New user key (copy now; it will not be shown again): " + code)
    return redirect(url_for("admin"))

@app.route("/admin/toggle/<int:user_id>", methods=["POST"])
@admin_required
def toggle(user_id):
    with db() as con:
        con.execute("UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?", (user_id,))
    flash("User access status updated.")
    return redirect(url_for("admin"))

@app.route("/admin/revoke/<int:user_id>", methods=["POST"])
@admin_required
def revoke(user_id):
    with db() as con:
        rows = con.execute("SELECT stored_name FROM files WHERE user_id=?", (user_id,)).fetchall()
        for r in rows:
            (UPLOAD_DIR / str(user_id) / r["stored_name"]).unlink(missing_ok=True)
        con.execute("DELETE FROM files WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM users WHERE id=?", (user_id,))
    import shutil
    shutil.rmtree(UPLOAD_DIR / str(user_id), ignore_errors=True)
    flash("User key revoked and their stored files deleted.")
    return redirect(url_for("admin"))

@app.route("/admin/delete-file/<int:file_id>", methods=["POST"])
@admin_required
def admin_delete_file(file_id):
    with db() as con:
        f = con.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        if f:
            delete_file_and_database(f["user_id"], f["stored_name"])
            con.execute("DELETE FROM files WHERE id=?", (file_id,))
    flash("Selected Python file and its separate database were deleted.")
    return redirect(url_for("admin"))


@app.route("/dashboard")
@user_required
def dashboard():
    u = current_user()
    with db() as con:
        files = con.execute("SELECT * FROM files WHERE user_id=? ORDER BY id DESC", (u["id"],)).fetchall()
    items = ""
    for f in files:
        items += f"""<div class="item"><b>{f['original_name']}</b> <small>{f['uploaded_at']}</small>
        <form method="post" action="/delete/{f['id']}" style="display:inline" onsubmit="return confirm('Delete file?')"><button class="danger">Delete</button></form></div>"""
    return page(f"""
    <div class="card"><div class="row"><h2>User Dashboard: {u['label']}</h2><a class="btn" href="/logout">Logout</a></div>
    <h3>Upload Python file</h3><form method="post" action="/upload" enctype="multipart/form-data">
    <input type="file" name="file" accept=".py" required><button class="ok">Upload</button></form>
    <p class="muted">Only .py files, maximum {MAX_FILE_MB} MB.</p></div>
    <div class="card"><h2>Your files</h2>{items or '<p>No files uploaded yet.</p>'}</div>
    <div class="notice">Each uploaded file gets its own separate SQLite database. Upload management is enabled; uploaded Python code is not executed by this panel.</div>
    """)

@app.route("/upload", methods=["POST"])
@user_required
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Choose a Python file.")
        return redirect(url_for("dashboard"))
    original = secure_filename(f.filename)
    if Path(original).suffix.lower() not in ALLOWED_EXTENSIONS or original in {"", ".", ".."}:
        flash("Only .py files are allowed.")
        return redirect(url_for("dashboard"))
    u = current_user()
    folder = UPLOAD_DIR / str(u["id"])
    folder.mkdir(parents=True, exist_ok=True)
    stored = secrets.token_hex(12) + ".py"
    f.save(folder / stored)
    init_file_database(u["id"], stored)
    with db() as con:
        con.execute("INSERT INTO files(user_id,stored_name,original_name,uploaded_at) VALUES(?,?,?,?)",
                    (u["id"], stored, original, datetime.now(timezone.utc).isoformat()))
    flash("File uploaded.")
    return redirect(url_for("dashboard"))

@app.route("/delete/<int:file_id>", methods=["POST"])
@user_required
def delete_file(file_id):
    u = current_user()
    with db() as con:
        f = con.execute("SELECT * FROM files WHERE id=? AND user_id=?", (file_id, u["id"])).fetchone()
        if f:
            delete_file_and_database(u["id"], f["stored_name"])
            con.execute("DELETE FROM files WHERE id=?", (file_id,))
    flash("File deleted.")
    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.errorhandler(413)
def too_large(_):
    flash(f"File too large. Maximum size is {MAX_FILE_MB} MB.")
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
