"""Small local login demo backed by SQLite (Python standard library only)."""

from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hashlib
import hmac
import json
import secrets
import sqlite3
import os


ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(__file__).resolve().parent / "users.db"
PBKDF2_ROUNDS = 310_000


def initialize_database():
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)


def password_digest(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS
    ).hex()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def send_json(self, status, data, cookie=None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path not in ("/api/register", "/api/login"):
            self.send_json(404, {"error": "Not found."})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 16_384:
                raise ValueError
            payload = json.loads(self.rfile.read(length))
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
        except (ValueError, json.JSONDecodeError, AttributeError):
            self.send_json(400, {"error": "Please provide a valid email and password."})
            return

        if len(email) > 254 or "@" not in email or len(password) < 8 or len(password) > 256:
            self.send_json(400, {"error": "Use a valid email and a password of at least 8 characters."})
            return

        if self.path == "/api/register":
            salt = secrets.token_bytes(16)
            digest = password_digest(password, salt)
            try:
                with sqlite3.connect(DB_PATH) as connection:
                    connection.execute(
                        "INSERT INTO users (email, password_hash, salt) VALUES (?, ?, ?)",
                        (email, digest, salt.hex()),
                    )
            except sqlite3.IntegrityError:
                self.send_json(409, {"error": "An account with that email already exists."})
                return
        else:
            with sqlite3.connect(DB_PATH) as connection:
                row = connection.execute(
                    "SELECT password_hash, salt FROM users WHERE email = ?", (email,)
                ).fetchone()
            if not row or not hmac.compare_digest(
                password_digest(password, bytes.fromhex(row[1])), row[0]
            ):
                self.send_json(401, {"error": "Email or password is incorrect."})
                return

        self.send_json(
            200,
            {"message": "Account created and signed in." if self.path == "/api/register" else "Signed in successfully."},
        )

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} - {fmt % args}")


if __name__ == "__main__":
    initialize_database()
    port = int(os.environ.get("PORT", "8000"))
    print(f"Solace login demo: http://localhost:{port}")
    print("Press Ctrl+C to stop the server.")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
