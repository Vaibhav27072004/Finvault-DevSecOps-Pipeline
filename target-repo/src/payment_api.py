"""
FinVault Payment API — Sample Vulnerable Service
==================================================
⚠️  THIS FILE IS INTENTIONALLY VULNERABLE FOR TESTING PURPOSES.
    DO NOT deploy this code in any real environment.

This simulates a payment processing API for a financial institution.
It contains deliberate security vulnerabilities that FinVault's scanner
pipeline should detect.
"""

import sqlite3
import hashlib
import os
import pickle
from flask import Flask, request, jsonify

app = Flask(__name__)

# =============================================================================
# VULNERABILITY #1: Hardcoded AWS Access Key (CWE-798)
# =============================================================================
# TruffleHog should detect the AKIA pattern.
# Semgrep finvault-hardcoded-aws-key rule should also catch this.
# Expected: CRITICAL severity, cross-validated by 2 scanners.

AWS_ACCESS_KEY = "AKIAZ3MHYQ7XWKRF4B9D"
AWS_SECRET_KEY = "Aq8Jx3kPvNz5rW2tY7uI0oL6gF4dS1hA9bC8eR3m"


# =============================================================================
# VULNERABILITY #2: Hardcoded Database Password (CWE-798)
# =============================================================================
# Semgrep finvault-hardcoded-password rule should catch this.
# TruffleHog may also detect the password pattern.

DB_PASSWORD = "SuperSecretPaymentDB!2024"
DATABASE_URL = f"postgresql://admin:{DB_PASSWORD}@prod-db.finvault.internal:5432/payments"


def get_db_connection():
    """Connect to the payment database."""
    conn = sqlite3.connect(":memory:")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY,
            card_number TEXT,
            amount REAL,
            merchant TEXT,
            status TEXT
        )
    """)
    return conn


# =============================================================================
# VULNERABILITY #3: SQL Injection via f-string (CWE-89)
# =============================================================================
# Semgrep finvault-sql-injection-fstring rule should catch this.
# Expected: CRITICAL severity (financial data at risk).

@app.route("/api/v1/transactions/search", methods=["GET"])
def search_transactions():
    """Search transactions by merchant name — VULNERABLE to SQL injection."""
    merchant = request.args.get("merchant", "")
    conn = get_db_connection()
    cursor = conn.cursor()

    # ⚠️ VULNERABLE: User input directly interpolated into SQL query
    cursor.execute(f"SELECT * FROM transactions WHERE merchant = '{merchant}'")

    results = cursor.fetchall()
    conn.close()
    return jsonify({"transactions": results})


# =============================================================================
# VULNERABILITY #4: SQL Injection via string concatenation (CWE-89)
# =============================================================================
# Semgrep finvault-sql-injection-concatenation rule should catch this.

@app.route("/api/v1/transactions/<int:transaction_id>", methods=["GET"])
def get_transaction(transaction_id):
    """Retrieve a specific transaction — VULNERABLE to SQL injection."""
    user_id = request.args.get("user_id", "")
    conn = get_db_connection()
    cursor = conn.cursor()

    # ⚠️ VULNERABLE: String concatenation in SQL query
    cursor.execute("SELECT * FROM transactions WHERE id = " + user_id + " AND status = 'active'")

    result = cursor.fetchone()
    conn.close()
    return jsonify({"transaction": result})


# =============================================================================
# VULNERABILITY #5: Weak Cryptographic Hash — MD5 (CWE-328)
# =============================================================================
# Semgrep finvault-weak-hash-md5 rule should catch this.
# MD5 is cryptographically broken and must NEVER be used for sensitive data.

@app.route("/api/v1/transactions/verify", methods=["POST"])
def verify_transaction():
    """Verify transaction integrity — uses BROKEN MD5 hash."""
    data = request.get_json()
    transaction_data = data.get("transaction_data", "")

    # ⚠️ VULNERABLE: MD5 is cryptographically broken
    integrity_hash = hashlib.md5(transaction_data.encode()).hexdigest()

    return jsonify({
        "verified": True,
        "hash": integrity_hash,
        "algorithm": "md5"
    })


# =============================================================================
# VULNERABILITY #6: Insecure Deserialization — pickle (CWE-502)
# =============================================================================
# Semgrep finvault-pickle-deserialization rule should catch this.
# pickle.loads() on untrusted data enables arbitrary code execution.

@app.route("/api/v1/cache/restore", methods=["POST"])
def restore_cache():
    """Restore cached payment data — VULNERABLE to deserialization attack."""
    raw_data = request.get_data()

    # ⚠️ VULNERABLE: Deserializing untrusted user input with pickle
    cached_data = pickle.loads(raw_data)

    return jsonify({"restored": True, "items": len(cached_data)})


# =============================================================================
# VULNERABILITY #7: Weak Hash — SHA-1 (CWE-328)
# =============================================================================
# Semgrep finvault-weak-hash-sha1 rule should catch this.

def generate_receipt_id(transaction_id, amount):
    """Generate receipt ID — uses deprecated SHA-1."""
    # ⚠️ VULNERABLE: SHA-1 is deprecated for security purposes
    raw = f"{transaction_id}:{amount}:{os.urandom(8).hex()}"
    return hashlib.sha1(raw.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
