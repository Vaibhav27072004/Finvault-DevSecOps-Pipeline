#!/usr/bin/env python3
"""Tests:

    1. De-duplication correctly merges identical findings
    2. Cross-validation detection works when multiple scanners agree
    3. Highest severity is retained during merge
    4. Statistics computation is accurate
    5. Risk level computation follows threshold rules
    6. Report generation produces complete output

Run:
    pytest pipeline/tests/test_aggregate.py -v
"""

import json
import os
import pytest
from pathlib import Path

from pipeline.aggregate_results import (
    AggregationEngine,
    aggregate,
    _dedup_key,
    _severity_rank,
    _compute_risk_level,
)


@pytest.fixture
def sample_findings():
    """Create a list of sample normalised findings for testing."""
    return [
        {
            "finding_id": "aaa-111",
            "scanner_source": "semgrep",
            "scan_timestamp": "2026-06-15T10:00:00Z",
            "vuln_type": "SQL_INJECTION",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "file_path": "src/payment_api.py",
            "line_number": 47,
            "title": "SQL Injection via f-string",
            "description": "SQL injection detected",
            "cve_id": None,
            "cwe_id": "CWE-89",
            "fingerprint": "abc123",
        },
        {
            "finding_id": "bbb-222",
            "scanner_source": "trivy",
            "scan_timestamp": "2026-06-15T10:00:00Z",
            "vuln_type": "DEPENDENCY_CVE",
            "severity": "HIGH",
            "confidence": "HIGH",
            "file_path": "requirements.txt",
            "line_number": None,
            "title": "CVE-2024-38816 in flask",
            "description": "Path traversal in Flask",
            "cve_id": "CVE-2024-38816",
            "cwe_id": "CWE-22",
            "cvss_score": 7.5,
            "affected_component": "flask",
            "installed_version": "2.2.0",
            "fixed_version": "2.3.3",
            "fingerprint": "def456",
        },
        {
            "finding_id": "ccc-333",
            "scanner_source": "trufflehog",
            "scan_timestamp": "2026-06-15T10:00:00Z",
            "vuln_type": "HARDCODED_SECRET",
            "severity": "HIGH",
            "confidence": "MEDIUM",
            "file_path": "config/settings.py",
            "line_number": 12,
            "title": "AWS key detected",
            "description": "Hardcoded AWS key",
            "cve_id": None,
            "cwe_id": "CWE-798",
            "fingerprint": "ghi789",
        },
        # Duplicate of finding ccc-333 from a different scanner
        {
            "finding_id": "ddd-444",
            "scanner_source": "semgrep",
            "scan_timestamp": "2026-06-15T10:00:00Z",
            "vuln_type": "HARDCODED_SECRET",
            "severity": "MEDIUM",  # Lower severity than TruffleHog's
            "confidence": "MEDIUM",
            "file_path": "config/settings.py",
            "line_number": 12,
            "title": "Hardcoded password",
            "description": "Hardcoded credential detected",
            "cve_id": None,
            "cwe_id": "CWE-798",
            "fingerprint": "jkl012",
        },
    ]


@pytest.fixture
def engine():
    """Create a fresh AggregationEngine instance."""
    return AggregationEngine()


class TestDeduplication:
    """Tests for finding de-duplication logic."""

    def test_duplicates_are_merged(self, engine, sample_findings):
        """Findings at same location with same type should merge."""
        deduped = engine.deduplicate(sample_findings)
        # 4 input findings → should merge the 2 HARDCODED_SECRET findings
        # at config/settings.py:12
        assert len(deduped) < len(sample_findings)

    def test_highest_severity_retained(self, engine, sample_findings):
        """When merging duplicates, the highest severity should win."""
        deduped = engine.deduplicate(sample_findings)
        secret_findings = [
            f for f in deduped if f["vuln_type"] == "HARDCODED_SECRET"
        ]
        assert len(secret_findings) == 1
        # TruffleHog's HIGH should win over Semgrep's MEDIUM
        assert secret_findings[0]["severity"] == "HIGH"

    def test_cross_validated_flag(self, engine, sample_findings):
        """Cross-validated findings should be flagged."""
        deduped = engine.deduplicate(sample_findings)
        secret_findings = [
            f for f in deduped if f["vuln_type"] == "HARDCODED_SECRET"
        ]
        assert secret_findings[0]["cross_validated"] is True

    def test_detected_by_multiple_scanners(self, engine, sample_findings):
        """Merged findings should list all contributing scanners."""
        deduped = engine.deduplicate(sample_findings)
        secret_findings = [
            f for f in deduped if f["vuln_type"] == "HARDCODED_SECRET"
        ]
        assert len(secret_findings[0]["detected_by"]) == 2
        assert "trufflehog" in secret_findings[0]["detected_by"]
        assert "semgrep" in secret_findings[0]["detected_by"]

    def test_confidence_upgraded_on_cross_validation(self, engine, sample_findings):
        """Cross-validated findings should have HIGH confidence."""
        deduped = engine.deduplicate(sample_findings)
        secret_findings = [
            f for f in deduped if f["vuln_type"] == "HARDCODED_SECRET"
        ]
        assert secret_findings[0]["confidence"] == "HIGH"

    def test_unique_findings_not_removed(self, engine, sample_findings):
        """Unique findings should pass through unchanged."""
        deduped = engine.deduplicate(sample_findings)
        sql_findings = [
            f for f in deduped if f["vuln_type"] == "SQL_INJECTION"
        ]
        assert len(sql_findings) == 1

    def test_duplicate_count_tracked(self, engine, sample_findings):
        """Engine should track how many duplicates were removed."""
        engine.deduplicate(sample_findings)
        assert engine.duplicates_removed >= 1


class TestStatistics:
    """Tests for aggregate statistics computation."""

    def test_severity_distribution(self, engine, sample_findings):
        deduped = engine.deduplicate(sample_findings)
        stats = engine.compute_statistics(deduped)
        assert "severity_distribution" in stats
        assert stats["severity_distribution"].get("CRITICAL", 0) >= 1

    def test_scanner_contribution(self, engine, sample_findings):
        deduped = engine.deduplicate(sample_findings)
        stats = engine.compute_statistics(deduped)
        assert "scanner_contribution" in stats
        assert stats["scanner_contribution"].get("semgrep", 0) >= 1

    def test_vuln_type_distribution(self, engine, sample_findings):
        deduped = engine.deduplicate(sample_findings)
        stats = engine.compute_statistics(deduped)
        assert "SQL_INJECTION" in stats["vuln_type_distribution"]

    def test_top_affected_files(self, engine, sample_findings):
        deduped = engine.deduplicate(sample_findings)
        stats = engine.compute_statistics(deduped)
        assert len(stats["top_affected_files"]) > 0


class TestRiskLevel:
    """Tests for overall risk level computation."""

    def test_clean(self):
        stats = {"total_findings": 0, "severity_distribution": {}}
        assert _compute_risk_level(stats) == "CLEAN"

    def test_critical_with_critical_findings(self):
        stats = {
            "total_findings": 1,
            "severity_distribution": {"CRITICAL": 1},
        }
        assert _compute_risk_level(stats) == "CRITICAL"

    def test_critical_with_many_high(self):
        stats = {
            "total_findings": 5,
            "severity_distribution": {"HIGH": 5},
        }
        assert _compute_risk_level(stats) == "CRITICAL"

    def test_high_with_some_high(self):
        stats = {
            "total_findings": 3,
            "severity_distribution": {"HIGH": 3},
        }
        assert _compute_risk_level(stats) == "HIGH"

    def test_medium(self):
        stats = {
            "total_findings": 2,
            "severity_distribution": {"MEDIUM": 2},
        }
        assert _compute_risk_level(stats) == "MEDIUM"

    def test_low(self):
        stats = {
            "total_findings": 3,
            "severity_distribution": {"LOW": 3},
        }
        assert _compute_risk_level(stats) == "LOW"


class TestReportGeneration:
    """Tests for aggregated report output."""

    def test_report_has_metadata(self, engine, sample_findings):
        deduped = engine.deduplicate(sample_findings)
        stats = engine.compute_statistics(deduped)
        report = engine.generate_report(
            deduped, stats, "test-repo", "main", "abc123"
        )
        assert report["report_metadata"]["repository"] == "test-repo"
        assert report["report_metadata"]["branch"] == "main"
        assert report["report_metadata"]["commit_hash"] == "abc123"

    def test_findings_sorted_by_severity(self, engine, sample_findings):
        deduped = engine.deduplicate(sample_findings)
        stats = engine.compute_statistics(deduped)
        report = engine.generate_report(deduped, stats)
        # First finding should be highest severity
        severities = [f["severity"] for f in report["findings"]]
        assert _severity_rank(severities[0]) >= _severity_rank(severities[-1])

    def test_report_to_json_file(self, engine, sample_findings, tmp_path):
        """Test full pipeline writing to a file."""
        # Write sample normalised results to temp file
        input_file = tmp_path / "normalised.json"
        with open(input_file, "w") as f:
            json.dump({"findings": sample_findings}, f)

        output_file = tmp_path / "report.json"
        report = aggregate(
            str(input_file), str(output_file), "test-repo", "main", "abc123"
        )

        assert output_file.exists()
        with open(output_file) as f:
            saved = json.load(f)
        assert saved["summary"]["total_findings"] > 0


class TestSeverityRank:
    """Tests for severity comparison utility."""

    def test_critical_is_highest(self):
        assert _severity_rank("CRITICAL") > _severity_rank("HIGH")

    def test_high_above_medium(self):
        assert _severity_rank("HIGH") > _severity_rank("MEDIUM")

    def test_unknown_is_zero(self):
        assert _severity_rank("UNKNOWN") == 0
