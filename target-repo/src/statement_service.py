"""
FinVault Statement Service — Sample Vulnerable Service
=======================================================
⚠️  THIS FILE IS INTENTIONALLY VULNERABLE FOR TESTING PURPOSES.
    DO NOT deploy this code in any real environment.

This module exists to exercise the Semgrep rules that the other fixture
files do not trigger, so that every declared rule has coverage:

    finvault-sql-injection-format   — str.format() inside cursor.execute()
    finvault-path-traversal-open    — open() on a non-literal path

Without a fixture that matches them, a rule can be silently broken — a bad
pattern, a wrong language tag — and the pipeline would still report a clean
run, because nothing ever asked those rules to fire.
"""

import sqlite3
import os
from flask import Flask, request, jsonify, send_file

app = Flask(__name__)

STATEMENT_DIR = "/var/finvault/statements"


# =============================================================================
# VULNERABILITY: SQL Injection via str.format() (CWE-89)
# =============================================================================
# Semgrep finvault-sql-injection-format should catch this.
# Distinct from the f-string and concatenation variants in payment_api.py —
# the same flaw expressed a third way, which is exactly the kind of variation
# a single pattern tends to miss.

@app.route("/statements/search")
def search_statements():
    """Search a customer's statements by description."""
    term = request.args.get("q", "")
    conn = sqlite3.connect("statements.db")
    cursor = conn.cursor()

    # ⚠️ VULNERABLE: user input formatted directly into SQL
    cursor.execute("SELECT * FROM statements WHERE description LIKE '%{}%'".format(term))

    rows = cursor.fetchall()
    conn.close()
    return jsonify({"results": rows})


@app.route("/statements/by-account")
def statements_by_account():
    """Fetch statements for an account number."""
    account = request.args.get("account", "")
    conn = sqlite3.connect("statements.db")
    cursor = conn.cursor()

    # ⚠️ VULNERABLE: second instance, different query shape
    cursor.execute("SELECT id, amount, posted_at FROM statements WHERE account_no = '{}'".format(account))

    rows = cursor.fetchall()
    conn.close()
    return jsonify({"statements": rows})


# =============================================================================
# VULNERABILITY: Path Traversal via open() (CWE-22)
# =============================================================================
# Semgrep finvault-path-traversal-open should catch these.
# A request for "../../etc/passwd" escapes STATEMENT_DIR entirely.

@app.route("/statements/download")
def download_statement():
    """Download a statement PDF by filename."""
    filename = request.args.get("file", "")

    # ⚠️ VULNERABLE: unvalidated path joined and opened
    path = os.path.join(STATEMENT_DIR, filename)
    with open(path, "rb") as handle:
        content = handle.read()

    return content, 200, {"Content-Type": "application/pdf"}


@app.route("/statements/export")
def export_statement():
    """Write an export file to a caller-supplied location."""
    target = request.args.get("target", "export.csv")

    # ⚠️ VULNERABLE: caller controls the write destination
    with open(target, "w") as handle:
        handle.write("id,amount,posted_at\n")

    return jsonify({"written": target})


def load_template(template_name):
    """Load a statement template from disk."""
    # ⚠️ VULNERABLE: template name is not constrained to a known set
    return open(template_name).read()


if __name__ == "__main__":
    # ⚠️ VULNERABLE: debug mode bound to all interfaces
    app.run(host="0.0.0.0", port=5002, debug=True)
