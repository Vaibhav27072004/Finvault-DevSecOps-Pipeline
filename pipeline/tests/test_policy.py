#!/usr/bin/env python3
"""Tests:

    1. Each named policy blocks what it claims to block
    2. Cross-validated findings are treated as stronger evidence
    3. Triaged findings do not block, so the gate stays workable
    4. Policies are ordered loosest to strictest
    5. The verdict renders without raising

Run:
    pytest pipeline/tests/test_policy.py -v
"""

import pytest

from pipeline.policy import (
    POLICIES,
    DEFAULT_POLICY,
    evaluate,
    format_verdict,
)


def _finding(severity="HIGH", cross_validated=False, detected_by=None, **kw):
    base = {
        "severity": severity,
        "vuln_type": "SQL_INJECTION",
        "file_path": "src/payment_api.py",
        "line_number": 70,
        "title": "Test finding",
        "cross_validated": cross_validated,
        "detected_by": detected_by or (["semgrep", "trivy"] if cross_validated else ["semgrep"]),
    }
    base.update(kw)
    return base


class TestPolicyDefinitions:
    """Tests for the policy catalogue itself."""

    def test_default_policy_exists(self):
        assert DEFAULT_POLICY in POLICIES

    def test_every_policy_has_a_description(self):
        for name, policy in POLICIES.items():
            assert policy.get("description"), f"{name} has no description"

    def test_none_policy_blocks_nothing(self):
        assert POLICIES["none"]["block_at_or_above"] is None
        assert POLICIES["none"]["block_cross_validated_at_or_above"] is None

    def test_unknown_policy_rejected(self):
        with pytest.raises(ValueError, match="Unknown policy"):
            evaluate([], policy_name="nonsense")


class TestBlocking:
    """Tests for what each policy actually blocks."""

    def test_none_passes_critical(self):
        verdict = evaluate([_finding(severity="CRITICAL")], "none")
        assert verdict["passed"]

    def test_critical_blocks_critical(self):
        verdict = evaluate([_finding(severity="CRITICAL")], "critical")
        assert not verdict["passed"]

    def test_critical_allows_lone_high(self):
        verdict = evaluate([_finding(severity="HIGH")], "critical")
        assert verdict["passed"]

    def test_balanced_allows_lone_high(self):
        """A single scanner reporting HIGH is not enough to block."""
        verdict = evaluate([_finding(severity="HIGH")], "balanced")
        assert verdict["passed"]

    def test_balanced_blocks_corroborated_high(self):
        """Two scanners agreeing on HIGH is enough."""
        verdict = evaluate(
            [_finding(severity="HIGH", cross_validated=True)], "balanced"
        )
        assert not verdict["passed"]

    def test_strict_blocks_lone_high(self):
        verdict = evaluate([_finding(severity="HIGH")], "strict")
        assert not verdict["passed"]

    def test_paranoid_blocks_medium(self):
        verdict = evaluate([_finding(severity="MEDIUM")], "paranoid")
        assert not verdict["passed"]

    def test_balanced_allows_medium(self):
        verdict = evaluate([_finding(severity="MEDIUM")], "balanced")
        assert verdict["passed"]

    def test_empty_findings_passes(self):
        assert evaluate([], DEFAULT_POLICY)["passed"]

    def test_policies_are_monotonic(self):
        """A stricter policy must never block fewer findings."""
        findings = [
            _finding(severity="CRITICAL"),
            _finding(severity="HIGH", cross_validated=True),
            _finding(severity="HIGH"),
            _finding(severity="MEDIUM"),
            _finding(severity="LOW"),
        ]
        counts = [
            evaluate(findings, name)["blocking_count"]
            for name in ("none", "critical", "balanced", "strict", "paranoid")
        ]
        assert counts == sorted(counts), counts


# Triage interaction
# Without this, one disputed finding blocks every future merge forever, and
# the team disables the gate.

class TestTriageInteraction:
    """Tests that triaged findings stop blocking."""

    def test_false_positive_does_not_block(self):
        verdict = evaluate(
            [_finding(severity="CRITICAL", triage_status="false_positive")],
            "critical",
        )
        assert verdict["passed"]

    def test_accepted_risk_does_not_block(self):
        verdict = evaluate(
            [_finding(severity="CRITICAL", triage_status="accepted_risk")],
            "critical",
        )
        assert verdict["passed"]

    def test_confirmed_still_blocks(self):
        verdict = evaluate(
            [_finding(severity="CRITICAL", triage_status="confirmed")],
            "critical",
        )
        assert not verdict["passed"]

    def test_new_still_blocks(self):
        verdict = evaluate(
            [_finding(severity="CRITICAL", triage_status="new")], "critical"
        )
        assert not verdict["passed"]

    def test_include_triaged_overrides_suppression(self):
        verdict = evaluate(
            [_finding(severity="CRITICAL", triage_status="false_positive")],
            "critical",
            ignore_triaged=False,
        )
        assert not verdict["passed"]


class TestVerdictReporting:
    """Tests for how the verdict is ordered and rendered."""

    def test_critical_listed_before_high(self):
        verdict = evaluate(
            [_finding(severity="HIGH", cross_validated=True),
             _finding(severity="CRITICAL")],
            "balanced",
        )
        assert verdict["blocking_findings"][0]["severity"] == "CRITICAL"

    def test_corroborated_ranked_above_lone_at_same_severity(self):
        verdict = evaluate(
            [_finding(severity="HIGH", file_path="lone.py"),
             _finding(severity="HIGH", cross_validated=True, file_path="both.py")],
            "strict",
        )
        assert verdict["blocking_findings"][0]["file_path"] == "both.py"

    def test_reasons_are_recorded(self):
        verdict = evaluate([_finding(severity="CRITICAL")], "critical")
        assert verdict["blocking_findings"][0]["reasons"]

    def test_corroboration_reason_names_scanners(self):
        verdict = evaluate(
            [_finding(severity="HIGH", cross_validated=True,
                      detected_by=["semgrep", "trivy", "trufflehog"])],
            "balanced",
        )
        reasons = " ".join(verdict["blocking_findings"][0]["reasons"])
        assert "trufflehog" in reasons

    def test_evaluated_count_reported(self):
        verdict = evaluate([_finding(), _finding()], "balanced")
        assert verdict["evaluated_count"] == 2

    def test_format_pass_verdict(self):
        out = format_verdict(evaluate([], "balanced"))
        assert "PASS" in out

    def test_format_fail_verdict_lists_findings(self):
        out = format_verdict(evaluate([_finding(severity="CRITICAL")], "critical"))
        assert "FAIL" in out
        assert "payment_api.py" in out

    def test_format_truncates_long_lists(self):
        findings = [_finding(severity="CRITICAL") for _ in range(25)]
        out = format_verdict(evaluate(findings, "critical"), max_listed=5)
        assert "and 20 more" in out

    def test_format_includes_pci_requirements(self):
        verdict = evaluate(
            [_finding(severity="CRITICAL", pci_dss_requirements=["6.2.4"])],
            "critical",
        )
        assert "6.2.4" in format_verdict(verdict)
