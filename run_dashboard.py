#!/usr/bin/env python3
"""Start the FinVault dashboard with one command.

Why this exists:
    Starting the dashboard by hand means setting an environment variable
    to the right database, remembering the uvicorn module path, picking a
    free port and then opening a browser. Four chances to get it wrong,
    and the one time it matters is in front of an audience.

    This script does all four, checks the database actually holds a scan
    before claiming to be ready, and says plainly what it found.

Usage:
    python run_dashboard.py
    python run_dashboard.py --port 8080
    python run_dashboard.py --db scan-output/finvault_history.db
    python run_dashboard.py --no-browser
"""

import argparse
import os
import socket
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Searched in order. The first one holding a recorded scan wins, so the
# launcher works whether the last run wrote to the normal output directory
# or to the verification one.
DB_CANDIDATES = [
    ROOT / "scan-output" / "finvault_history.db",
    ROOT / "scan-output-verify" / "finvault_history.db",
]


def find_database(explicit: str | None) -> Path:
    """Locate a scan store that actually has a scan in it."""
    if explicit:
        path = Path(explicit)
        if not path.is_absolute():
            path = ROOT / path
        if not path.exists():
            raise SystemExit(f"No scan store at {path}")
        return path

    found = [p for p in DB_CANDIDATES if p.exists()]
    if not found:
        raise SystemExit(
            "No scan store found.\n\n"
            "Run a scan first:\n"
            "    docker compose run --rm finvault-pipeline\n\n"
            "Or point this script at an existing one:\n"
            "    python run_dashboard.py --db path/to/finvault_history.db"
        )

    # Prefer one with scans recorded over one that merely exists.
    for path in found:
        if count_scans(path):
            return path
    return found[0]


def count_scans(db_path: Path) -> int:
    """Return how many scans the store holds, or 0 if it cannot be read."""
    import sqlite3
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            return conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        finally:
            conn.close()
    except Exception:
        return 0


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def pick_port(preferred: int) -> int:
    """Use the preferred port, or the next free one above it."""
    for port in range(preferred, preferred + 20):
        if port_is_free(port):
            return port
    raise SystemExit(
        f"No free port between {preferred} and {preferred + 19}. "
        f"Close whatever is using them, or pass --port.")


def banner(db_path: Path, scans: int, url: str) -> None:
    line = "=" * 62
    print(f"\n{line}")
    print("  FinVault - Security Posture Dashboard")
    print(line)
    print(f"  Scan store : {db_path.relative_to(ROOT)}")
    print(f"  Scans      : {scans}")
    print(f"  Dashboard  : {url}")
    print(f"  API docs   : {url}/docs")
    print(line)
    print("  Press Ctrl+C to stop.\n", flush=True)


def main() -> int:
    p = argparse.ArgumentParser(description="Start the FinVault dashboard")
    p.add_argument("--db", default=None,
                   help="scan store to serve (default: auto-detect)")
    p.add_argument("--port", type=int, default=8000,
                   help="preferred port; the next free one is used if taken")
    p.add_argument("--host", default="127.0.0.1",
                   help="interface to bind (default: 127.0.0.1)")
    p.add_argument("--no-browser", action="store_true",
                   help="do not open a browser window")
    args = p.parse_args()

    db_path = find_database(args.db)
    scans = count_scans(db_path)
    if scans == 0:
        print(f"WARNING: {db_path} holds no recorded scans.\n"
              f"         The dashboard will start but show nothing.\n")

    port = pick_port(args.port)
    if port != args.port:
        print(f"Port {args.port} is in use; using {port} instead.")

    url = f"http://{args.host}:{port}"
    os.environ["FINVAULT_DB"] = str(db_path)

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    try:
        import uvicorn
    except ImportError:
        raise SystemExit(
            "uvicorn is not installed in this environment.\n"
            "    pip install -r requirements.txt")

    banner(db_path, scans, url)

    if not args.no_browser:
        # After the server is listening, so the first request succeeds.
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()

    try:
        uvicorn.run("pipeline.api:app", host=args.host, port=port,
                    log_level="warning")
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
