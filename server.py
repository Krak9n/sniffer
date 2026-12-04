#!/usr/bin/env python3
import hashlib
import json
import mimetypes
import os
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

HOST, PORT = "0.0.0.0", 8080  
BASE_DIR = Path(__file__).parent
PAGES_DIR = BASE_DIR / "pages"
DATA_FILE = BASE_DIR / "data" / "users.json" # registered
CAPTURED_FILE = BASE_DIR / "data" / "captured.json" # captured traffic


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


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_page(self, code, filename): # the correct mimetype
        file = PAGES_DIR / filename
        ctype = mimetypes.guess_type(str(file))[0] or "application/octet_stream"
        if ctype.startswith("text/") or ctype == "application/javascript":
            ctype += "; charset=utf-8"
        self._send(code, file.read_bytes(), ctype)
        
    def do_GET(self):
        if self.path == "/api/captured":
            body = CAPTURED_FILE.read_bytes() if CAPTURED_FILE.exists() else b"[]"
            return self._send(200, body, "application/json")

        if self.path == "/api/users":
            users = json.loads(DATA_FILE.read_text()) if DATA_FILE.exists() else []
            safe = [{"name": u["name"], "created_at": u["created_at"]} for u in users]
            return self._send(200, json.dumps(safe).encode(), "application/json")

        name = self.path.lstrip("/") or "form"
        filename = name if "." in name else f"{name}.html"

        if (PAGES_DIR / filename).is_file():
            self._send_page(200, filename)
        elif (PAGES_DIR / "404.html").is_file():
            self._send_page(404, "404.html")
        else: 
            self._send(404, b"Not found", "text/plain")

    def do_POST(self):
        if self.path != "/submit":
            return self._send(404, b"Not found", "text/plain")

        length = int(self.headers.get("Content-Length", 0))
        fields = parse_qs(self.rfile.read(length).decode("utf-8"))
        name = fields.get("name", [""])[0].strip()
        password = fields.get("password", [""])[0]

        # change here later to something better and cuter
        if not name or not password:
            return self._send_page(400, "error.html")

        save_user(name, password)
        self._send_page(200, "success.html")


if __name__ == "__main__":
    print(f"HTTP server on http://{HOST}:{PORT}, serving pages from {PAGES_DIR}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
