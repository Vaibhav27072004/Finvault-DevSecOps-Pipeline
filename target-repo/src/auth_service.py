"""
FinVault Auth Service — Sample Vulnerable Authentication Module
================================================================
⚠️  THIS FILE IS INTENTIONALLY VULNERABLE FOR TESTING PURPOSES.

Contains deliberate authentication and session management vulnerabilities.
"""

import hashlib
import pickle
import sqlite3
import os
from flask import Flask, request, jsonify, session

app = Flask(__name__)

# =============================================================================
# VULNERABILITY: Hardcoded Secret Key (CWE-798)
# =============================================================================
SECRET_KEY = "finvault-production-secret-key-do-not-share-2024"
API_TOKEN = "ghp_k4Xm9Lq2rT7nW5vB3jF8pY1sA6dH0eC4gU"

app.secret_key = SECRET_KEY


def get_user_db():
    """Get user database connection."""
    conn = sqlite3.connect(":memory:")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password_hash TEXT,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    """)
    return conn


# =============================================================================
# VULNERABILITY: MD5 Password Hashing (CWE-328)
# =============================================================================
# Passwords MUST be hashed with bcrypt or argon2, never MD5.
# MD5 is trivially reversible with rainbow tables.

def hash_password(password):
    """Hash password — uses BROKEN MD5 algorithm."""
    # ⚠️ VULNERABLE: MD5 is not suitable for password hashing
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(password, stored_hash):
    """Verify password against stored hash."""
    return hashlib.md5(password.encode()).hexdigest() == stored_hash


@app.route("/api/v1/auth/register", methods=["POST"])
def register():
    """Register a new user — stores password with broken MD5."""
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")
    email = data.get("email", "")

    password_hash = hash_password(password)

    conn = get_user_db()
    cursor = conn.cursor()

    # ⚠️ VULNERABLE: SQL Injection via f-string in auth context
    cursor.execute(f"INSERT INTO users (username, password_hash, email) VALUES ('{username}', '{password_hash}', '{email}')")

    conn.commit()
    conn.close()

    return jsonify({"status": "registered", "username": username})


@app.route("/api/v1/auth/login", methods=["POST"])
def login():
    """Authenticate user — MULTIPLE vulnerabilities."""
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")

    conn = get_user_db()
    cursor = conn.cursor()

    # ⚠️ VULNERABLE: SQL Injection via f-string
    cursor.execute(f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{hash_password(password)}'")

    user = cursor.fetchone()
    conn.close()

    if user:
        return jsonify({"status": "authenticated", "user_id": user[0]})
    return jsonify({"status": "failed"}), 401


# =============================================================================
# VULNERABILITY: Insecure Session Deserialization (CWE-502)
# =============================================================================

@app.route("/api/v1/auth/session/restore", methods=["POST"])
def restore_session():
    """Restore user session from backup — VULNERABLE deserialization."""
    session_data = request.get_data()

    # ⚠️ VULNERABLE: pickle.loads on untrusted input = RCE
    user_session = pickle.loads(session_data)

    return jsonify({"session_restored": True, "user": user_session.get("username")})


# =============================================================================
# VULNERABILITY: SHA-1 Token Generation (CWE-328)
# =============================================================================

def generate_auth_token(user_id):
    """Generate authentication token — uses deprecated SHA-1."""
    # ⚠️ VULNERABLE: SHA-1 is cryptographically weak
    raw = f"{user_id}:{os.urandom(16).hex()}"
    return hashlib.sha1(raw.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081, debug=True)
