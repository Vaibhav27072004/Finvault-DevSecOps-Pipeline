#!/usr/bin/env python3
"""Tests:

    1. Schema creation is idempotent
    2. A scan round-trips: recorded, then readable
    3. Triage verdicts persist across scans and suppress repeat findings
    4. Trend data is ordered and reports deltas
    5. Training export only yields labelled rows

Run:
    pytest pipeline/tests/test_store.py -v
"""

import pytest

from pipeline.store import (
    connect,
    record_scan,
    set_triage,
    apply_known_triage,
    get_trend,
    get_finding_history,
    export_training_data,
    get_stats,
    VALID_TRIAGE_STATUSES,
)


@pytest.fixture
def db(tmp_path):
    """Path to a throwaway history database."""
    return str(tmp_path / "history.db")


def _finding(fingerprint, severity="HIGH", vuln_type="SQL_INJECTION", **kw):
    """Build a minimal finding dictionary."""
    base = {
        "fingerprint": fingerprint,
        "scanner_source": "semgrep",
        "detected_by": ["semgrep"],
        "cross_validated": False,
        "duplicate_count": 1,
        "vuln_type": vuln_type,
        "severity": severity,
        "confidence": "HIGH",
        "file_path": "src/payment_api.py",
        "line_number": 70,
        "title": "Test finding",
        "description": "Test description",
        "pci_dss_requirements": ["6.2.4"],
    }
    base.update(kw)
    return base


def _report(findings, total=None, risk="HIGH", score=50.0):
    """Build a minimal aggregated report."""
    return {
        "metadata": {
            "repository": "test-repo",
            "branch": "main",
            "scan_timestamp": "2026-10-08T10:00:00+00:00",
        },
        "summary": {
            "total_findings": total if total is not None else len(findings),
            "duplicates_removed": 0,
            "cross_validated_findings": 0,
            "risk_level": risk,
            "severity_distribution": {
                "CRITICAL": sum(1 for f in findings if f["severity"] == "CRITICAL"),
                "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 0,
            },
        },
        "compliance": {"compliance_score": score},
        "findings": findings,
    }


class TestSchema:
    """Tests for database initialisation."""

    def test_creates_database_file(self, db):
        conn = connect(db)
        conn.close()
        import os
        assert os.path.exists(db)

    def test_schema_creation_is_idempotent(self, db):
        """Connecting repeatedly must not fail on existing tables."""
        for _ in range(3):
            conn = connect(db)
            conn.close()

    def test_creates_nested_directory(self, tmp_path):
        nested = str(tmp_path / "a" / "b" / "history.db")
        conn = connect(nested)
        conn.close()
        import os
        assert os.path.exists(nested)

    def test_expected_tables_exist(self, db):
        conn = connect(db)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            names = {r["name"] for r in rows}
            assert {"scans", "findings", "triage"} <= names
        finally:
            conn.close()


class TestRecordScan:
    """Tests for persisting a scan."""

    def test_returns_scan_id(self, db):
        scan_id = record_scan(_report([_finding("fp1")]), db_path=db)
        assert scan_id

    def test_records_findings(self, db):
        record_scan(_report([_finding("fp1"), _finding("fp2")]), db_path=db)
        stats = get_stats(db)
        assert stats["scans"] == 1
        assert stats["finding_rows"] == 2
        assert stats["unique_fingerprints"] == 2

    def test_accumulates_across_scans(self, db):
        """The whole point: history must build up, not be overwritten."""
        record_scan(_report([_finding("fp1")]), db_path=db)
        record_scan(_report([_finding("fp1"), _finding("fp2")]), db_path=db)
        stats = get_stats(db)
        assert stats["scans"] == 2
        assert stats["finding_rows"] == 3
        assert stats["unique_fingerprints"] == 2

    def test_empty_scan_is_recorded(self, db):
        record_scan(_report([]), db_path=db)
        assert get_stats(db)["scans"] == 1

    def test_severity_counts_stored(self, db):
        findings = [_finding("fp1", severity="CRITICAL"), _finding("fp2")]
        record_scan(_report(findings), db_path=db)
        trend = get_trend(db_path=db)
        assert trend[0]["severity_critical"] == 1
        assert trend[0]["severity_high"] == 1

    def test_compliance_score_stored(self, db):
        record_scan(_report([_finding("fp1")], score=18.2), db_path=db)
        assert get_trend(db_path=db)[0]["compliance_score"] == 18.2


class TestTriage:
    """Tests for triage verdicts surviving across scans."""

    def test_new_findings_seeded_as_new(self, db):
        record_scan(_report([_finding("fp1")]), db_path=db)
        findings = apply_known_triage([_finding("fp1")], db_path=db)
        assert findings[0]["triage_status"] == "new"

    def test_verdict_is_applied_to_later_scan(self, db):
        """A dismissed finding must stay dismissed."""
        record_scan(_report([_finding("fp1")]), db_path=db)
        set_triage("fp1", "false_positive", notes="test fixture", db_path=db)

        findings = apply_known_triage([_finding("fp1")], db_path=db)
        assert findings[0]["triage_status"] == "false_positive"
        assert findings[0]["triage_notes"] == "test fixture"

    def test_verdict_can_be_updated(self, db):
        record_scan(_report([_finding("fp1")]), db_path=db)
        set_triage("fp1", "false_positive", db_path=db)
        set_triage("fp1", "confirmed", db_path=db)
        findings = apply_known_triage([_finding("fp1")], db_path=db)
        assert findings[0]["triage_status"] == "confirmed"

    def test_unknown_fingerprint_defaults_to_new(self, db):
        findings = apply_known_triage([_finding("never-seen")], db_path=db)
        assert findings[0]["triage_status"] == "new"

    def test_invalid_status_rejected(self, db):
        with pytest.raises(ValueError, match="Invalid triage status"):
            set_triage("fp1", "not-a-status", db_path=db)

    def test_all_declared_statuses_accepted(self, db):
        for status in VALID_TRIAGE_STATUSES:
            set_triage(f"fp-{status}", status, db_path=db)

    def test_triage_does_not_affect_other_fingerprints(self, db):
        """The collision regression: one verdict must not suppress others."""
        record_scan(
            _report([_finding("fp1"), _finding("fp2")]), db_path=db
        )
        set_triage("fp1", "false_positive", db_path=db)
        findings = apply_known_triage(
            [_finding("fp1"), _finding("fp2")], db_path=db
        )
        assert findings[0]["triage_status"] == "false_positive"
        assert findings[1]["triage_status"] == "new"

    def test_empty_findings_list_tolerated(self, db):
        assert apply_known_triage([], db_path=db) == []


class TestTrend:
    """Tests for historical reporting."""

    def test_empty_store_returns_no_scans(self, db):
        assert get_trend(db_path=db) == []

    def test_respects_limit(self, db):
        for i in range(5):
            record_scan(_report([_finding(f"fp{i}")]), db_path=db)
        assert len(get_trend(limit=3, db_path=db)) == 3

    def test_finding_history_tracks_recurrence(self, db):
        """A finding seen in three scans should have three history rows."""
        for _ in range(3):
            record_scan(_report([_finding("fp1")]), db_path=db)
        history = get_finding_history("fp1", db_path=db)
        assert len(history) == 3

    def test_finding_history_empty_for_unknown(self, db):
        assert get_finding_history("nope", db_path=db) == []


# Training data export
# This is why the store exists — Phase 2's triage classifier needs labels.

class TestTrainingExport:
    """Tests for labelled data export."""

    def test_untriaged_findings_are_not_exported(self, db):
        record_scan(_report([_finding("fp1")]), db_path=db)
        assert export_training_data(db) == []

    def test_triaged_findings_are_exported(self, db):
        record_scan(_report([_finding("fp1")]), db_path=db)
        set_triage("fp1", "confirmed", db_path=db)
        rows = export_training_data(db)
        assert len(rows) == 1
        assert rows[0]["fingerprint"] == "fp1"

    def test_false_positive_gets_zero_label(self, db):
        record_scan(_report([_finding("fp1")]), db_path=db)
        set_triage("fp1", "false_positive", db_path=db)
        assert export_training_data(db)[0]["label_actionable"] == 0

    def test_confirmed_gets_positive_label(self, db):
        record_scan(_report([_finding("fp1")]), db_path=db)
        set_triage("fp1", "confirmed", db_path=db)
        assert export_training_data(db)[0]["label_actionable"] == 1

    def test_export_includes_scanner_count_feature(self, db):
        finding = _finding("fp1", detected_by=["semgrep", "trivy", "trufflehog"])
        record_scan(_report([finding]), db_path=db)
        set_triage("fp1", "confirmed", db_path=db)
        assert export_training_data(db)[0]["scanner_count"] == 3

    def test_recurring_finding_exported_once(self, db):
        """One label per finding identity, not one per occurrence."""
        for _ in range(4):
            record_scan(_report([_finding("fp1")]), db_path=db)
        set_triage("fp1", "confirmed", db_path=db)
        rows = export_training_data(db)
        assert len(rows) == 1
        assert rows[0]["times_seen"] == 4
