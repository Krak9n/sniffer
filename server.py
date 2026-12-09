#!/home/qn1/env/bin/python3
#/usr/bin/env python3
import hashlib
import json
import mimetypes
import os
import threading
from datetime import datetime
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request

HOST = "0.0.0.0"
HTTP_PORT = 8080
HTTPS_PORT = 8443

BASE_DIR = Path(__file__).parent
PAGES_DIR = BASE_DIR / "pages" 
DATA_FILE = BASE_DIR / "data" / "users.json"       # registered
CAPTURED_FILE = BASE_DIR / "data" / "captured.json"  # captured traffic

STATIC_EXTENSIONS = {".css", ".js", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2"}

app = Flask(__name__)

# save also mac addresses
def save_user(name, password):
    users = json.loads(DATA_FILE.read_text()) if DATA_FILE.exists() else []
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    users.append({
        "name": name,
        "salt": salt.hex(),
        "hash": digest.hex(),   # only the hash of the password is ever stored
        "created_at": datetime.now().isoformat(timespec="seconds"),
    })
    DATA_FILE.parent.mkdir(exist_ok=True)
    DATA_FILE.write_text(json.dumps(users, indent=2))


def serve_page(filename, code=200):
    file = PAGES_DIR / filename
    if not file.is_file():
        abort(404)

    ctype = mimetypes.guess_type(str(file))[0] or "application/octet-stream"
    if ctype.startswith("text/") or ctype == "application/javascript":
        ctype += "; charset=utf-8"

    resp = Response(file.read_bytes(), status=code, content_type=ctype)
    if file.suffix in STATIC_EXTENSIONS:
        resp.headers["Cache-Control"] = "public, max-age=3600"
    else:
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(404)
def not_found(_e):
    return serve_page("404.html", 404)


@app.route("/api/captured")
def api_captured():
    body = CAPTURED_FILE.read_text() if CAPTURED_FILE.exists() else "[]"
    return Response(body, mimetype="application/json")


@app.route("/api/users")
def api_users():
    users = json.loads(DATA_FILE.read_text()) if DATA_FILE.exists() else []
    safe = [{"name": u["name"], "created_at": u["created_at"]} for u in users]
    return jsonify(safe)


@app.route("/submit", methods=["POST"])
def submit():
    name = request.form.get("name", "").strip()
    password = request.form.get("password", "")

    # change here later to something better and cuter
    if not name or not password:
        return serve_page("error.html", 400)

    save_user(name, password)
    return serve_page("success.html")


@app.route("/")
def index():
    return serve_page("form.html")


@app.route("/<path:name>")
def page(name):
    filename = name if "." in name else f"{name}.html"
    return serve_page(filename)


def run_http():
    print(f"HTTP server on http://{HOST}:{HTTP_PORT}, serving pages from {PAGES_DIR}")
    app.run(host=HOST, port=HTTP_PORT, use_reloader=False)


def run_https():
    print(f"HTTPS server on https://{HOST}:{HTTPS_PORT} (self-signed, on-the-fly certificate)")
    app.run(host=HOST, port=HTTPS_PORT, ssl_context="adhoc", use_reloader=False)


if __name__ == "__main__":
    threading.Thread(target=run_https, daemon=True).start()
    run_http()
