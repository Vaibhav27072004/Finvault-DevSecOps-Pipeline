#!/usr/bin/env python3
"""Persists every scan to SQLite.

Findings accumulate instead of being overwritten, and human triage
verdicts carry forward across runs.

Why this exists:
    Before this module the pipeline wrote its results to scan-output/ and
    the next run overwrote them. Three consequences followed:

      1. No trend data. "Is the codebase getting safer?" was unanswerable,
         even though it is one of the stated goals of the project.
      2. No triage memory. A finding dismissed as a false positive came
         back identical on the next run, forever.
      3. No training data. A model that learns to filter false positives
         needs labelled historical findings. Nothing was being kept, so
         there was nothing to learn from.

    The third is the one that blocks Phase 2 outright.

Why sqlite:
    Zero infrastructure, single file, ships with Python, and handles the
    volumes a scan pipeline produces without complaint. The blueprint
    calls for PostgreSQL eventually; the schema here is deliberately
    portable so that move is a connection-string change rather than a
    rewrite. Nothing depends on SQLite-specific behaviour.

Key design decision — triage is keyed by fingerprint, not by row:
    A finding's identity is its fingerprint, which is stable across runs
    because it is derived from the normalised path, type and line bucket.
    Triage verdicts attach to that identity, so marking something a false
    positive once suppresses it in every later scan, and the verdict
    becomes a training label.

Usage:
    python pipeline/store.py record --input scan-output/finvault_aggregated_report.json
    python pipeline/store.py trend --limit 10
    python pipeline/store.py triage --fingerprint abc123 --status false_positive
    python pipeline/store.py export-training --output training_data.json
"""

import json
import logging
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import click
from pythonjsonlogger import jsonlogger

logger = logging.getLogger("finvault.store")
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(
    jsonlogger.JsonFormatter(
        fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
)
logger.addHandler(_handler)
logger.setLevel(logging.INFO)


DEFAULT_DB_PATH = "scan-output/finvault_history.db"

VALID_TRIAGE_STATUSES = (
    "new",
    "confirmed",
    "false_positive",
    "accepted_risk",
    "fixed",
)


# Schema
# Column types stay to the portable SQL subset so a later move to
# PostgreSQL does not require rewriting the DDL.

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id            TEXT PRIMARY KEY,
    scanned_at         TEXT NOT NULL,
    repository         TEXT,
    branch             TEXT,
    commit_hash        TEXT,
    total_findings     INTEGER NOT NULL DEFAULT 0,
    duplicates_removed INTEGER NOT NULL DEFAULT 0,
    cross_validated    INTEGER NOT NULL DEFAULT 0,
    risk_level         TEXT,
    compliance_score   REAL,
    severity_critical  INTEGER NOT NULL DEFAULT 0,
    severity_high      INTEGER NOT NULL DEFAULT 0,
    severity_medium    INTEGER NOT NULL DEFAULT 0,
    severity_low       INTEGER NOT NULL DEFAULT 0,
    severity_info      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id            TEXT NOT NULL,
    fingerprint        TEXT NOT NULL,
    scanner_source     TEXT,
    detected_by        TEXT,
    cross_validated    INTEGER NOT NULL DEFAULT 0,
    duplicate_count    INTEGER NOT NULL DEFAULT 1,
    vuln_type          TEXT,
    severity           TEXT,
    confidence         TEXT,
    file_path          TEXT,
    line_number        INTEGER,
    title              TEXT,
    description        TEXT,
    code_snippet       TEXT,
    cve_id             TEXT,
    cwe_id             TEXT,
    cvss_score         REAL,
    rule_id            TEXT,
    affected_component TEXT,
    installed_version  TEXT,
    fixed_version      TEXT,
    pci_dss            TEXT,
    risk_score         REAL,
    FOREIGN KEY (scan_id) REFERENCES scans (scan_id)
);

CREATE INDEX IF NOT EXISTS idx_findings_fingerprint
    ON findings (fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_scan
    ON findings (scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity
    ON findings (severity);

-- Triage verdicts are keyed by fingerprint so they survive across scans.
-- This table is both the suppression list and the label set the triage
-- classifier will train on.
CREATE TABLE IF NOT EXISTS triage (
    fingerprint   TEXT PRIMARY KEY,
    status        TEXT NOT NULL,
    notes         TEXT,
    triaged_by    TEXT,
    updated_at    TEXT NOT NULL,
    first_seen_at TEXT,
    vuln_type     TEXT,
    file_path     TEXT
);
"""


def connect(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open the history database, creating it and its schema if needed."""
    path = Path(db_path)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    # Enforce declared foreign keys; off by default in SQLite.
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def record_scan(
    report: dict,
    db_path: str = DEFAULT_DB_PATH,
    scan_id: Optional[str] = None,
) -> str:
    """Persist an aggregated report and return the scan id.

    Args:
        report: Aggregated report as produced by aggregate_results.py
        db_path: Path to the SQLite history file
        scan_id: Optional explicit id; a UUID is generated when omitted

    Returns:
        The scan id under which this run was stored
    """
    scan_id = scan_id or str(uuid.uuid4())
    summary = report.get("summary") or {}
    metadata = report.get("metadata") or report.get("scan_metadata") or {}
    severity = summary.get("severity_distribution") or {}
    compliance = report.get("compliance") or {}
    findings = report.get("findings") or []

    conn = connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO scans (
                scan_id, scanned_at, repository, branch, commit_hash,
                total_findings, duplicates_removed, cross_validated,
                risk_level, compliance_score,
                severity_critical, severity_high, severity_medium,
                severity_low, severity_info
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                scan_id,
                metadata.get("scan_timestamp")
                or datetime.now(timezone.utc).isoformat(),
                metadata.get("repository") or summary.get("repository"),
                metadata.get("branch") or summary.get("branch"),
                metadata.get("commit") or metadata.get("commit_hash"),
                summary.get("total_findings", len(findings)),
                summary.get("duplicates_removed", 0),
                summary.get("cross_validated_findings", 0),
                summary.get("risk_level"),
                compliance.get("compliance_score"),
                severity.get("CRITICAL", 0),
                severity.get("HIGH", 0),
                severity.get("MEDIUM", 0),
                severity.get("LOW", 0),
                severity.get("INFO", 0),
            ),
        )

        rows = []
        for f in findings:
            rows.append(
                (
                    scan_id,
                    f.get("fingerprint"),
                    f.get("scanner_source"),
                    json.dumps(f.get("detected_by") or []),
                    1 if f.get("cross_validated") else 0,
                    f.get("duplicate_count", 1),
                    f.get("vuln_type"),
                    f.get("severity"),
                    f.get("confidence"),
                    f.get("file_path"),
                    f.get("line_number"),
                    f.get("title"),
                    f.get("description"),
                    f.get("code_snippet"),
                    f.get("cve_id"),
                    f.get("cwe_id"),
                    f.get("cvss_score"),
                    f.get("rule_id"),
                    f.get("affected_component"),
                    f.get("installed_version"),
                    f.get("fixed_version"),
                    json.dumps(f.get("pci_dss_requirements") or []),
                    f.get("risk_score"),
                )
            )

        conn.executemany(
            """
            INSERT INTO findings (
                scan_id, fingerprint, scanner_source, detected_by,
                cross_validated, duplicate_count, vuln_type, severity,
                confidence, file_path, line_number, title, description,
                code_snippet, cve_id, cwe_id, cvss_score, rule_id,
                affected_component, installed_version, fixed_version,
                pci_dss, risk_score
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            rows,
        )

        # Seed triage rows for fingerprints never seen before, so that the
        # first_seen timestamp is accurate for age and trend analysis.
        now = datetime.now(timezone.utc).isoformat()
        conn.executemany(
            """
            INSERT OR IGNORE INTO triage (
                fingerprint, status, updated_at, first_seen_at,
                vuln_type, file_path
            ) VALUES (?, 'new', ?, ?, ?, ?)
            """,
            [
                (
                    f.get("fingerprint"),
                    now,
                    now,
                    f.get("vuln_type"),
                    f.get("file_path"),
                )
                for f in findings
                if f.get("fingerprint")
            ],
        )

        conn.commit()
        logger.info(
            "Scan recorded",
            extra={
                "scan_id": scan_id,
                "findings": len(rows),
                "db": db_path,
            },
        )
        return scan_id
    finally:
        conn.close()


def set_triage(
    fingerprint: str,
    status: str,
    notes: Optional[str] = None,
    triaged_by: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Record a human triage verdict against a finding fingerprint."""
    if status not in VALID_TRIAGE_STATUSES:
        raise ValueError(
            f"Invalid triage status {status!r}. "
            f"Choose one of: {', '.join(VALID_TRIAGE_STATUSES)}"
        )

    conn = connect(db_path)
    try:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO triage (fingerprint, status, notes, triaged_by,
                                updated_at, first_seen_at)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT (fingerprint) DO UPDATE SET
                status     = excluded.status,
                notes      = excluded.notes,
                triaged_by = excluded.triaged_by,
                updated_at = excluded.updated_at
            """,
            (fingerprint, status, notes, triaged_by, now, now),
        )
        conn.commit()
        logger.info(
            "Triage recorded",
            extra={"fingerprint": fingerprint, "status": status},
        )
    finally:
        conn.close()


def apply_known_triage(
    findings: list[dict],
    db_path: str = DEFAULT_DB_PATH,
) -> list[dict]:
    """Annotate findings with any stored triage verdict and first-seen scan.

    This is what makes a dismissed finding stay dismissed. The gate in
    policy.py reads `triage_status` and skips findings already judged
    false positives or accepted risks.
    """
    if not findings:
        return findings

    conn = connect(db_path)
    try:
        cursor = conn.execute(
            "SELECT fingerprint, status, notes, first_seen_at FROM triage"
        )
        known = {
            row["fingerprint"]: row for row in cursor.fetchall()
        }
    finally:
        conn.close()

    for finding in findings:
        row = known.get(finding.get("fingerprint"))
        if row:
            finding["triage_status"] = row["status"]
            finding["triage_notes"] = row["notes"]
            finding["first_seen_scan_id"] = row["first_seen_at"]
        else:
            finding.setdefault("triage_status", "new")

    return findings


def get_trend(limit: int = 20, db_path: str = DEFAULT_DB_PATH) -> list[dict]:
    """Return the most recent scans, newest first."""
    conn = connect(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT scan_id, scanned_at, repository, branch, total_findings,
                   cross_validated, risk_level, compliance_score,
                   severity_critical, severity_high, severity_medium,
                   severity_low
            FROM scans
            -- rowid breaks ties on scanned_at. Two scans can share a
            -- timestamp, and without a tie-break "the latest scan" --
            -- which almost every other query resolves first -- would
            -- be whichever row the engine happened to return.
            ORDER BY scanned_at DESC, rowid DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_finding_history(
    fingerprint: str,
    db_path: str = DEFAULT_DB_PATH,
) -> list[dict]:
    """Return every occurrence of one finding across scans, oldest first."""
    conn = connect(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT f.scan_id, s.scanned_at, f.severity, f.file_path,
                   f.line_number, f.cross_validated, f.detected_by
            FROM findings f
            JOIN scans s ON s.scan_id = f.scan_id
            WHERE f.fingerprint = ?
            ORDER BY s.scanned_at ASC
            """,
            (fingerprint,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def export_training_data(db_path: str = DEFAULT_DB_PATH) -> list[dict]:
    """Export triaged findings as labelled rows for the triage classifier.

    Only fingerprints with a human verdict other than "new" are returned —
    an untriaged finding carries no label and would just add noise. The
    label is binary: was this finding worth acting on?

    This is the dataset Phase 2's false-positive filter trains on, and the
    reason the store exists at all.
    """
    conn = connect(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT t.fingerprint, t.status, t.notes,
                   f.vuln_type, f.severity, f.confidence, f.scanner_source,
                   f.detected_by, f.cross_validated, f.duplicate_count,
                   f.file_path, f.cwe_id, f.cvss_score, f.rule_id,
                   f.pci_dss, COUNT(f.id) AS times_seen
            FROM triage t
            JOIN findings f ON f.fingerprint = t.fingerprint
            WHERE t.status != 'new'
            GROUP BY t.fingerprint
            """
        )
        rows = []
        for row in cursor.fetchall():
            record = dict(row)
            record["detected_by"] = json.loads(record["detected_by"] or "[]")
            record["pci_dss"] = json.loads(record["pci_dss"] or "[]")
            record["scanner_count"] = len(record["detected_by"])
            # Binary label for supervised training
            record["label_actionable"] = (
                0 if record["status"] == "false_positive" else 1
            )
            rows.append(record)
        return rows
    finally:
        conn.close()


def get_stats(db_path: str = DEFAULT_DB_PATH) -> dict:
    """Return headline counts describing what the store currently holds."""
    conn = connect(db_path)
    try:
        def scalar(sql: str) -> int:
            return conn.execute(sql).fetchone()[0]

        triaged = scalar(
            "SELECT COUNT(*) FROM triage WHERE status != 'new'"
        )
        return {
            "db_path": db_path,
            "scans": scalar("SELECT COUNT(*) FROM scans"),
            "finding_rows": scalar("SELECT COUNT(*) FROM findings"),
            "unique_fingerprints": scalar(
                "SELECT COUNT(DISTINCT fingerprint) FROM findings"
            ),
            "triaged_fingerprints": triaged,
            "training_rows_available": triaged,
        }
    finally:
        conn.close()


# Query API
# Read paths used by the HTTP layer in pipeline/api.py. They live here rather
# than in the API module so that all SQL stays in one place and the CLI, the
# API and the tests exercise the same queries.

SEVERITY_ORDER_SQL = (
    "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 "
    "WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END"
)


def _finding_row_to_dict(row: sqlite3.Row) -> dict:
    """Convert a findings row, decoding the JSON-encoded list columns."""
    d = dict(row)
    for field in ("detected_by", "pci_dss"):
        if field in d:
            try:
                d[field] = json.loads(d[field] or "[]")
            except (TypeError, ValueError):
                d[field] = []
    d["cross_validated"] = bool(d.get("cross_validated"))
    return d


def get_scan(scan_id: str, db_path: str = DEFAULT_DB_PATH) -> Optional[dict]:
    """Return one scan's summary row, or None if the id is unknown."""
    conn = connect(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_latest_scan(db_path: str = DEFAULT_DB_PATH) -> Optional[dict]:
    """Return the most recent scan, or None when the store is empty."""
    conn = connect(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM scans ORDER BY scanned_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_findings(
    scan_id: Optional[str] = None,
    severity: Optional[str] = None,
    vuln_type: Optional[str] = None,
    cross_validated: Optional[bool] = None,
    triage_status: Optional[str] = None,
    scanner: Optional[str] = None,
    pci_requirement: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    db_path: str = DEFAULT_DB_PATH,
) -> dict:
    """Return a filtered, paginated page of findings for one scan.

    Triage state is joined in, so a caller can distinguish a finding nobody
    has looked at from one a reviewer has already dismissed. Ordering puts
    the most severe first and, within a severity, the corroborated findings
    ahead of single-scanner ones, which is the order a reviewer wants.

    Returns a dict with the rows and the total matching count, so a UI can
    paginate without issuing a second query.
    """
    conn = connect(db_path)
    try:
        if scan_id is None:
            latest = conn.execute(
                "SELECT scan_id FROM scans ORDER BY scanned_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
            if latest is None:
                return {"findings": [], "total": 0, "limit": limit,
                        "offset": offset, "scan_id": None}
            scan_id = latest["scan_id"]

        where = ["f.scan_id = ?"]
        params: list = [scan_id]

        if severity:
            where.append("UPPER(f.severity) = ?")
            params.append(severity.upper())
        if vuln_type:
            where.append("f.vuln_type = ?")
            params.append(vuln_type)
        if cross_validated is not None:
            where.append("f.cross_validated = ?")
            params.append(1 if cross_validated else 0)
        if triage_status:
            # "new" covers findings with no triage row at all
            if triage_status == "new":
                where.append("(t.status IS NULL OR t.status = 'new')")
            else:
                where.append("t.status = ?")
                params.append(triage_status)
        # detected_by and pci_dss hold JSON arrays of strings. Matching the
        # quoted element is exact despite being a LIKE: '"semgrep"' cannot
        # match '"semgrep-pro"', and '"6.2.4"' cannot match '"6.2.41"'.
        # Doing it this way keeps the query portable to databases without
        # SQLite's JSON1 extension.
        if scanner:
            where.append("f.detected_by LIKE ?")
            params.append('%%"%s"%%' % scanner)
        if pci_requirement:
            where.append("f.pci_dss LIKE ?")
            params.append('%%"%s"%%' % pci_requirement)
        if search:
            where.append(
                "(f.file_path LIKE ? OR f.title LIKE ? OR f.cve_id LIKE ? "
                "OR f.rule_id LIKE ?)"
            )
            params.extend(['%%%s%%' % search] * 4)

        clause = " AND ".join(where)

        total = conn.execute(
            "SELECT COUNT(*) FROM findings f "
            "LEFT JOIN triage t ON t.fingerprint = f.fingerprint "
            "WHERE " + clause,
            params,
        ).fetchone()[0]

        rows = conn.execute(
            "SELECT f.*, COALESCE(t.status, 'new') AS triage_status, "
            "       t.notes AS triage_notes "
            "FROM findings f "
            "LEFT JOIN triage t ON t.fingerprint = f.fingerprint "
            "WHERE " + clause +
            " ORDER BY " + SEVERITY_ORDER_SQL + ", f.cross_validated DESC, "
            "          f.file_path, f.line_number "
            "LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()

        return {
            "scan_id": scan_id,
            "total": total,
            "limit": limit,
            "offset": offset,
            "findings": [_finding_row_to_dict(r) for r in rows],
        }
    finally:
        conn.close()


def get_finding(
    fingerprint: str, db_path: str = DEFAULT_DB_PATH
) -> Optional[dict]:
    """Return a finding's most recent occurrence, its triage state and history."""
    conn = connect(db_path)
    try:
        row = conn.execute(
            "SELECT f.*, COALESCE(t.status, 'new') AS triage_status, "
            "       t.notes AS triage_notes, t.triaged_by, t.updated_at, "
            "       t.first_seen_at "
            "FROM findings f "
            "LEFT JOIN triage t ON t.fingerprint = f.fingerprint "
            "JOIN scans s ON s.scan_id = f.scan_id "
            "WHERE f.fingerprint = ? "
            "ORDER BY s.scanned_at DESC LIMIT 1",
            (fingerprint,),
        ).fetchone()
        if row is None:
            return None
        finding = _finding_row_to_dict(row)
        finding["occurrences"] = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()[0]
        return finding
    finally:
        conn.close()


def get_compliance_posture(
    scan_id: Optional[str] = None, db_path: str = DEFAULT_DB_PATH
) -> dict:
    """Aggregate a scan's findings by the requirements they violate.

    The per-requirement breakdown is derived from the findings rather than
    stored separately, so it stays consistent with whatever triage has been
    applied. Findings marked false positive or accepted risk are counted
    separately so a reviewer can see posture before and after triage.
    """
    conn = connect(db_path)
    try:
        if scan_id is None:
            latest = conn.execute(
                "SELECT scan_id FROM scans ORDER BY scanned_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
            if latest is None:
                return {"scan_id": None, "requirements": [],
                        "requirements_failing": 0}
            scan_id = latest["scan_id"]

        rows = conn.execute(
            "SELECT f.pci_dss, f.severity, COALESCE(t.status,'new') AS st "
            "FROM findings f "
            "LEFT JOIN triage t ON t.fingerprint = f.fingerprint "
            "WHERE f.scan_id = ?",
            (scan_id,),
        ).fetchall()

        dismissed = {"false_positive", "accepted_risk", "fixed"}
        rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
        acc: dict[str, dict] = {}

        for r in rows:
            try:
                reqs = json.loads(r["pci_dss"] or "[]")
            except (TypeError, ValueError):
                reqs = []
            sev = (r["severity"] or "INFO").upper()
            for req in reqs:
                e = acc.setdefault(req, {
                    "requirement": req,
                    "finding_count": 0,
                    "dismissed_count": 0,
                    "highest_severity": "INFO",
                })
                if r["st"] in dismissed:
                    e["dismissed_count"] += 1
                    continue
                e["finding_count"] += 1
                if rank.get(sev, 0) > rank.get(e["highest_severity"], 0):
                    e["highest_severity"] = sev

        ordered = sorted(
            acc.values(),
            key=lambda e: (-rank.get(e["highest_severity"], 0),
                           -e["finding_count"], e["requirement"]),
        )
        failing = sum(1 for e in ordered if e["finding_count"] > 0)
        return {
            "scan_id": scan_id,
            "requirements": ordered,
            "requirements_failing": failing,
        }
    finally:
        conn.close()


def get_facets(
    scan_id: Optional[str] = None, db_path: str = DEFAULT_DB_PATH
) -> dict:
    """Return the distinct filter values present in a scan, for the UI."""
    conn = connect(db_path)
    try:
        if scan_id is None:
            latest = conn.execute(
                "SELECT scan_id FROM scans ORDER BY scanned_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
            if latest is None:
                return {"scan_id": None, "severities": [], "vuln_types": [],
                        "scanners": [], "scanner_counts": {},
                        "triage_statuses": list(VALID_TRIAGE_STATUSES)}
            scan_id = latest["scan_id"]

        def column(sql: str) -> list:
            return [r[0] for r in conn.execute(sql, (scan_id,)) if r[0]]

        severities = column(
            "SELECT DISTINCT severity FROM findings WHERE scan_id = ? "
            "ORDER BY " + SEVERITY_ORDER_SQL
        )
        vuln_types = column(
            "SELECT DISTINCT vuln_type FROM findings WHERE scan_id = ? "
            "ORDER BY vuln_type"
        )
        # Counted here rather than in the browser. A client that counts a
        # truncated page of findings reports fewer detections than the
        # scanners actually made -- the same silent under-reporting this
        # project exists to catch, reintroduced at the presentation layer.
        scanner_counts: dict = {}
        for r in conn.execute(
            "SELECT detected_by FROM findings WHERE scan_id = ?", (scan_id,)
        ):
            for s in (json.loads(r[0] or "[]") or []):
                scanner_counts[s] = scanner_counts.get(s, 0) + 1

        return {
            "scan_id": scan_id,
            "severities": severities,
            "vuln_types": vuln_types,
            "scanners": sorted(scanner_counts),
            "scanner_counts": dict(
                sorted(scanner_counts.items(), key=lambda kv: -kv[1])),
            "triage_statuses": list(VALID_TRIAGE_STATUSES),
        }
    finally:
        conn.close()


def get_requirement_breakdown(
    requirement: str,
    scan_id: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> dict:
    """Count a requirement's findings by severity and triage state.

    Counted in the database over every finding mapped to the requirement.
    Deriving these from a returned page instead would under-report any
    requirement with more findings than the page holds -- and the worst
    offenders are precisely the ones with the most findings, so the
    error would land hardest where it matters most.
    """
    conn = connect(db_path)
    try:
        if scan_id is None:
            latest = conn.execute(
                "SELECT scan_id FROM scans "
                "ORDER BY scanned_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
            if latest is None:
                return {"scan_id": None, "total": 0, "severity": {},
                        "triage": {}, "dismissed": 0, "open": 0}
            scan_id = latest["scan_id"]

        pattern = '%%"%s"%%' % requirement
        severity = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT UPPER(severity), COUNT(*) FROM findings "
                "WHERE scan_id = ? AND pci_dss LIKE ? "
                "GROUP BY UPPER(severity)",
                (scan_id, pattern),
            ) if row[0] is not None
        }
        triage = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT COALESCE(t.status, 'new'), COUNT(*) "
                "FROM findings f "
                "LEFT JOIN triage t ON t.fingerprint = f.fingerprint "
                "WHERE f.scan_id = ? AND f.pci_dss LIKE ? "
                "GROUP BY COALESCE(t.status, 'new')",
                (scan_id, pattern),
            )
        }
        total = sum(severity.values())
        dismissed = sum(v for k, v in triage.items()
                        if k in ("false_positive", "accepted_risk", "fixed"))
        return {
            "scan_id": scan_id,
            "total": total,
            "severity": {
                k: severity[k]
                for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                if severity.get(k)
            },
            "triage": triage,
            "dismissed": dismissed,
            "open": total - dismissed,
        }
    finally:
        conn.close()


def get_scan_breakdown(
    scan_id: str, db_path: str = DEFAULT_DB_PATH
) -> dict:
    """Return how one scan's findings divide by severity, type and scanner.

    Computed in the database over every row of the scan. The alternative --
    counting a page of findings in the client -- silently under-reports
    once a scan grows past the page size, which is the failure mode this
    project is built to expose.

    Returns:
        Dictionary of four count maps, each ordered most-numerous first,
        plus the number of findings a reviewer has dismissed.
    """
    conn = connect(db_path)
    try:
        def counts(sql: str) -> dict:
            return {
                row[0]: row[1]
                for row in conn.execute(sql, (scan_id,))
                if row[0] is not None
            }

        severity = counts(
            "SELECT UPPER(severity), COUNT(*) FROM findings "
            "WHERE scan_id = ? GROUP BY UPPER(severity)"
        )
        vuln_types = dict(sorted(
            counts(
                "SELECT vuln_type, COUNT(*) FROM findings "
                "WHERE scan_id = ? GROUP BY vuln_type"
            ).items(), key=lambda kv: -kv[1]))
        triage = counts(
            "SELECT COALESCE(t.status, 'new'), COUNT(*) FROM findings f "
            "LEFT JOIN triage t ON t.fingerprint = f.fingerprint "
            "WHERE f.scan_id = ? GROUP BY COALESCE(t.status, 'new')"
        )

        # detected_by is a JSON array, so a finding confirmed by three
        # scanners counts once for each. These totals therefore sum to more
        # than the finding count, which is the point: they measure each
        # tool's contribution, not a partition of the findings.
        scanners: dict = {}
        for row in conn.execute(
            "SELECT detected_by FROM findings WHERE scan_id = ?", (scan_id,)
        ):
            for s in (json.loads(row[0] or "[]") or []):
                scanners[s] = scanners.get(s, 0) + 1

        return {
            "scan_id": scan_id,
            "severity": {
                k: severity.get(k, 0)
                for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                if severity.get(k)
            },
            "vuln_types": vuln_types,
            "scanners": dict(
                sorted(scanners.items(), key=lambda kv: -kv[1])),
            "triage": triage,
            "dismissed": sum(
                v for k, v in triage.items()
                if k in ("false_positive", "accepted_risk", "fixed")),
        }
    finally:
        conn.close()


@click.group()
def cli():
    """FinVault scan history store."""


@cli.command("record")
@click.option("--input", "input_file", required=True, type=click.Path(exists=True))
@click.option("--db", "db_path", default=DEFAULT_DB_PATH, show_default=True)
def cli_record(input_file, db_path):
    """Record an aggregated report into the history store."""
    with open(input_file, "r", encoding="utf-8") as f:
        report = json.load(f)
    scan_id = record_scan(report, db_path=db_path)
    stats = get_stats(db_path)
    click.echo("")
    click.echo("=" * 60)
    click.echo("  FinVault - Scan Recorded")
    click.echo("=" * 60)
    click.echo(f"  Scan ID:              {scan_id}")
    click.echo(f"  Scans stored:         {stats['scans']}")
    click.echo(f"  Finding rows:         {stats['finding_rows']}")
    click.echo(f"  Unique fingerprints:  {stats['unique_fingerprints']}")
    click.echo(f"  Triaged (labelled):   {stats['triaged_fingerprints']}")
    click.echo("=" * 60)


@cli.command("trend")
@click.option("--limit", default=10, show_default=True)
@click.option("--db", "db_path", default=DEFAULT_DB_PATH, show_default=True)
def cli_trend(limit, db_path):
    """Show how findings have moved across recent scans."""
    scans = get_trend(limit, db_path)
    if not scans:
        click.echo("No scans recorded yet.")
        return

    click.echo("")
    click.echo("=" * 78)
    click.echo("  FinVault - Scan Trend (newest first)")
    click.echo("=" * 78)
    click.echo(
        f"  {'Scanned':20} {'Total':>6} {'Crit':>5} {'High':>5} "
        f"{'Risk':>9} {'PCI%':>6}"
    )
    click.echo("-" * 78)
    for s in scans:
        when = (s["scanned_at"] or "")[:19].replace("T", " ")
        pci = s["compliance_score"]
        click.echo(
            f"  {when:20} {s['total_findings']:>6} "
            f"{s['severity_critical']:>5} {s['severity_high']:>5} "
            f"{(s['risk_level'] or '-'):>9} "
            f"{(f'{pci:.1f}' if pci is not None else '-'):>6}"
        )

    if len(scans) >= 2:
        newest, previous = scans[0], scans[1]
        delta = newest["total_findings"] - previous["total_findings"]
        direction = "improving" if delta < 0 else ("worse" if delta > 0 else "flat")
        click.echo("-" * 78)
        click.echo(f"  Change since previous scan: {delta:+d} findings ({direction})")
    click.echo("=" * 78)


@cli.command("triage")
@click.option("--fingerprint", required=True)
@click.option(
    "--status",
    required=True,
    type=click.Choice(VALID_TRIAGE_STATUSES, case_sensitive=False),
)
@click.option("--notes", default=None)
@click.option("--by", "triaged_by", default=None)
@click.option("--db", "db_path", default=DEFAULT_DB_PATH, show_default=True)
def cli_triage(fingerprint, status, notes, triaged_by, db_path):
    """Record a triage verdict that persists across future scans."""
    set_triage(fingerprint, status.lower(), notes, triaged_by, db_path)
    click.echo(f"Triage set: {fingerprint[:16]}... -> {status.lower()}")


@cli.command("export-training")
@click.option("--output", "output_file", required=True, type=click.Path())
@click.option("--db", "db_path", default=DEFAULT_DB_PATH, show_default=True)
def cli_export(output_file, db_path):
    """Export triaged findings as labelled training data."""
    rows = export_training_data(db_path)
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)
    click.echo(f"Exported {len(rows)} labelled rows to {output_file}")
    if not rows:
        click.echo(
            "No labelled rows yet. Triage some findings first with "
            "'store.py triage' — the classifier needs verdicts to learn from."
        )


@cli.command("stats")
@click.option("--db", "db_path", default=DEFAULT_DB_PATH, show_default=True)
def cli_stats(db_path):
    """Show what the history store currently holds."""
    for key, value in get_stats(db_path).items():
        click.echo(f"  {key:24} {value}")


if __name__ == "__main__":
    cli()
