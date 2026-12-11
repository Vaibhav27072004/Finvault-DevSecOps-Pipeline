#!/usr/bin/env python3
"""Tests:

    1. Every finding gets at least one requirement
    2. Specific check IDs override the generic CWE mapping
    3. Every mapped requirement exists in the catalogue
    4. The compliance summary aggregates and ranks correctly

Run:
    pytest pipeline/tests/test_compliance.py -v
"""

import pytest

from pipeline.compliance import (
    PCI_DSS_REQUIREMENTS,
    CWE_TO_PCI_DSS,
    VULN_TYPE_TO_PCI_DSS,
    CHECK_ID_TO_PCI_DSS,
    map_finding_to_requirements,
    enrich_findings_with_compliance,
    compute_compliance_summary,
)


def _finding(**kw):
    base = {
        "vuln_type": "SQL_INJECTION",
        "severity": "HIGH",
        "file_path": "src/payment_api.py",
    }
    base.update(kw)
    return base


# Catalogue integrity
# A mapping that points at a requirement we cannot describe is worse than no
# mapping — the report would show a bare number with no control text.

class TestCatalogueIntegrity:
    """Tests that every mapping target is a known requirement."""

    def test_every_cwe_mapping_target_is_known(self):
        for cwe, reqs in CWE_TO_PCI_DSS.items():
            for req in reqs:
                assert req in PCI_DSS_REQUIREMENTS, f"{cwe} -> unknown {req}"

    def test_every_vuln_type_mapping_target_is_known(self):
        for vuln_type, reqs in VULN_TYPE_TO_PCI_DSS.items():
            for req in reqs:
                assert req in PCI_DSS_REQUIREMENTS, (
                    f"{vuln_type} -> unknown {req}"
                )

    def test_every_check_id_mapping_target_is_known(self):
        for check_id, reqs in CHECK_ID_TO_PCI_DSS.items():
            for req in reqs:
                assert req in PCI_DSS_REQUIREMENTS, (
                    f"{check_id} -> unknown {req}"
                )

    def test_requirements_have_title_and_goal(self):
        for req, meta in PCI_DSS_REQUIREMENTS.items():
            assert meta.get("title")
            assert meta.get("goal")


class TestMapping:
    """Tests for how a finding resolves to requirements."""

    def test_sql_injection_maps_to_secure_development(self):
        reqs = map_finding_to_requirements(_finding(cwe_id="CWE-89"))
        assert "6.2.4" in reqs

    def test_hardcoded_secret_maps_to_application_accounts(self):
        reqs = map_finding_to_requirements(
            _finding(vuln_type="HARDCODED_SECRET", cwe_id="CWE-798")
        )
        assert "8.6.2" in reqs

    def test_dependency_cve_maps_to_patching(self):
        reqs = map_finding_to_requirements(
            _finding(vuln_type="DEPENDENCY_CVE", cwe_id=None)
        )
        assert "6.3.3" in reqs

    def test_check_id_overrides_cwe(self):
        """RDS public access is an access-control failure specifically."""
        reqs = map_finding_to_requirements(
            _finding(
                vuln_type="IAC_MISCONFIGURATION",
                rule_id="AVD-AWS-0180",
                cwe_id=None,
            )
        )
        assert "7.2.1" in reqs

    def test_falls_back_to_vuln_type_without_cwe(self):
        reqs = map_finding_to_requirements(
            _finding(vuln_type="XSS", cwe_id=None)
        )
        assert "6.2.4" in reqs

    def test_unknown_cwe_still_maps_via_type(self):
        reqs = map_finding_to_requirements(
            _finding(vuln_type="XSS", cwe_id="CWE-99999")
        )
        assert reqs

    def test_every_vuln_type_yields_a_mapping(self):
        """No finding should end up with an empty compliance mapping."""
        for vuln_type in VULN_TYPE_TO_PCI_DSS:
            reqs = map_finding_to_requirements(
                _finding(vuln_type=vuln_type, cwe_id=None)
            )
            assert reqs, f"{vuln_type} produced no requirements"

    def test_result_is_sorted_and_deduplicated(self):
        reqs = map_finding_to_requirements(
            _finding(vuln_type="HARDCODED_SECRET", cwe_id="CWE-798")
        )
        assert reqs == sorted(set(reqs))


class TestEnrichment:
    """Tests for annotating findings in place."""

    def test_populates_pci_field(self):
        findings = enrich_findings_with_compliance([_finding(cwe_id="CWE-89")])
        assert findings[0]["pci_dss_requirements"]

    def test_populates_framework_map(self):
        findings = enrich_findings_with_compliance([_finding(cwe_id="CWE-89")])
        assert "PCI-DSS-v4.0" in findings[0]["compliance_frameworks"]

    def test_handles_empty_list(self):
        assert enrich_findings_with_compliance([]) == []

    def test_preserves_existing_framework_entries(self):
        finding = _finding(cwe_id="CWE-89")
        finding["compliance_frameworks"] = {"SOC2": ["CC6.1"]}
        enriched = enrich_findings_with_compliance([finding])[0]
        assert "SOC2" in enriched["compliance_frameworks"]
        assert "PCI-DSS-v4.0" in enriched["compliance_frameworks"]


class TestComplianceSummary:
    """Tests for the aggregate compliance posture."""

    def test_clean_scan_scores_full_marks(self):
        summary = compute_compliance_summary([])
        assert summary["compliance_score"] == 100.0
        assert summary["requirements_failing"] == 0

    def test_counts_findings_per_requirement(self):
        findings = enrich_findings_with_compliance(
            [_finding(cwe_id="CWE-89"), _finding(cwe_id="CWE-89")]
        )
        summary = compute_compliance_summary(findings)
        entry = next(
            v for v in summary["violations"] if v["requirement"] == "6.2.4"
        )
        assert entry["finding_count"] == 2

    def test_tracks_highest_severity_per_requirement(self):
        findings = enrich_findings_with_compliance(
            [
                _finding(cwe_id="CWE-89", severity="LOW"),
                _finding(cwe_id="CWE-89", severity="CRITICAL"),
            ]
        )
        summary = compute_compliance_summary(findings)
        entry = next(
            v for v in summary["violations"] if v["requirement"] == "6.2.4"
        )
        assert entry["highest_severity"] == "CRITICAL"

    def test_violations_ordered_by_severity(self):
        findings = enrich_findings_with_compliance(
            [
                _finding(cwe_id="CWE-778", severity="LOW"),
                _finding(cwe_id="CWE-89", severity="CRITICAL"),
            ]
        )
        summary = compute_compliance_summary(findings)
        assert summary["violations"][0]["highest_severity"] == "CRITICAL"

    def test_score_decreases_as_requirements_fail(self):
        clean = compute_compliance_summary([])["compliance_score"]
        dirty = compute_compliance_summary(
            enrich_findings_with_compliance([_finding(cwe_id="CWE-89")])
        )["compliance_score"]
        assert dirty < clean

    def test_summary_maps_unenriched_findings(self):
        """Callers may pass raw findings; the summary must still work."""
        summary = compute_compliance_summary([_finding(cwe_id="CWE-89")])
        assert summary["requirements_failing"] >= 1

    def test_disclaimer_is_present(self):
        """The score must not be presented as an assessment outcome."""
        summary = compute_compliance_summary([])
        assert "Qualified Security Assessor" in summary["disclaimer"]
