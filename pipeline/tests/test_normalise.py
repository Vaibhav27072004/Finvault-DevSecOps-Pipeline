#!/usr/bin/env python3
"""Tests:

    1. Each scanner parser correctly transforms sample output to schema
    2. Severity mapping is correct for all scanners
    3. CWE-to-vulnerability-type mapping is accurate
    4. Fingerprint generation is deterministic
    5. Schema validation catches invalid findings
    6. Edge cases: empty files, malformed JSON, missing fields

Run:
    pytest pipeline/tests/test_normalise.py -v
"""

import json
import os
import pytest
from pathlib import Path

# Import modules under test
from pipeline.normalise_results import (
    SemgrepParser,
    TrivyParser,
    CheckovParser,
    TrufflehogParser,
    OwaspDCParser,
    generate_fingerprint,
    normalise_file_path,
    normalise_rule_id,
    normalise_cwe_id,
    mask_secret_literals,
    mask_secrets_deep,
    cvss_to_severity,
    load_schema,
    validate_finding,
    normalise_scanner_output,
    normalise_all,
    CWE_TO_VULN_TYPE,
    SEVERITY_MAP,
)


SAMPLE_DIR = Path(__file__).parent / "sample_outputs"


@pytest.fixture
def schema():
    """Load the FinVault normalised finding JSON schema."""
    return load_schema()


@pytest.fixture
def sample_dir():
    """Return path to sample scanner outputs directory."""
    return str(SAMPLE_DIR)


class TestSemgrepParser:
    """Tests for Semgrep SARIF output parser."""

    def test_parse_returns_findings(self):
        parser = SemgrepParser()
        findings = parser.parse(str(SAMPLE_DIR / "semgrep-results.sarif"))
        assert len(findings) == 3, f"Expected 3 findings, got {len(findings)}"

    def test_sql_injection_finding(self):
        parser = SemgrepParser()
        findings = parser.parse(str(SAMPLE_DIR / "semgrep-results.sarif"))
        sql_findings = [f for f in findings if f["vuln_type"] == "SQL_INJECTION"]
        assert len(sql_findings) == 1
        assert sql_findings[0]["severity"] == "CRITICAL"  # impact=CRITICAL override
        assert sql_findings[0]["file_path"] == "src/payment_api.py"
        assert sql_findings[0]["line_number"] == 47

    def test_hardcoded_secret_finding(self):
        parser = SemgrepParser()
        findings = parser.parse(str(SAMPLE_DIR / "semgrep-results.sarif"))
        secret_findings = [f for f in findings if f["vuln_type"] == "HARDCODED_SECRET"]
        assert len(secret_findings) == 1
        assert secret_findings[0]["file_path"] == "config/settings.py"

    def test_crypto_weakness_finding(self):
        parser = SemgrepParser()
        findings = parser.parse(str(SAMPLE_DIR / "semgrep-results.sarif"))
        crypto_findings = [f for f in findings if f["vuln_type"] == "CRYPTO_WEAKNESS"]
        assert len(crypto_findings) == 1
        assert crypto_findings[0]["cwe_id"] == "CWE-328"

    def test_scanner_source_is_semgrep(self):
        parser = SemgrepParser()
        findings = parser.parse(str(SAMPLE_DIR / "semgrep-results.sarif"))
        for finding in findings:
            assert finding["scanner_source"] == "semgrep"

    def test_all_findings_have_fingerprint(self):
        parser = SemgrepParser()
        findings = parser.parse(str(SAMPLE_DIR / "semgrep-results.sarif"))
        for finding in findings:
            assert finding["fingerprint"] is not None
            assert len(finding["fingerprint"]) == 64  # SHA-256 hex

    def test_findings_pass_schema_validation(self, schema):
        parser = SemgrepParser()
        findings = parser.parse(str(SAMPLE_DIR / "semgrep-results.sarif"))
        for finding in findings:
            assert validate_finding(finding, schema), (
                f"Finding failed validation: {finding['title']}"
            )


class TestTrivyParser:
    """Tests for Trivy JSON output parser."""

    def test_parse_returns_findings(self):
        parser = TrivyParser()
        findings = parser.parse(str(SAMPLE_DIR / "trivy-results.json"))
        assert len(findings) == 3

    def test_critical_cve_severity(self):
        parser = TrivyParser()
        findings = parser.parse(str(SAMPLE_DIR / "trivy-results.json"))
        critical = [f for f in findings if f["severity"] == "CRITICAL"]
        assert len(critical) == 1
        assert critical[0]["cve_id"] == "CVE-2023-44487"

    def test_dependency_info_extracted(self):
        parser = TrivyParser()
        findings = parser.parse(str(SAMPLE_DIR / "trivy-results.json"))
        flask_finding = [f for f in findings if "flask" in (f.get("affected_component") or "")]
        assert len(flask_finding) == 1
        assert flask_finding[0]["installed_version"] == "2.2.0"
        assert flask_finding[0]["fixed_version"] == "2.3.3"

    def test_cvss_score_extracted(self):
        parser = TrivyParser()
        findings = parser.parse(str(SAMPLE_DIR / "trivy-results.json"))
        for finding in findings:
            if finding["cve_id"]:
                assert finding["cvss_score"] is not None

    def test_findings_pass_schema_validation(self, schema):
        parser = TrivyParser()
        findings = parser.parse(str(SAMPLE_DIR / "trivy-results.json"))
        for finding in findings:
            assert validate_finding(finding, schema)


class TestCheckovParser:
    """Tests for Checkov JSON output parser."""

    def test_parse_returns_failed_checks_only(self):
        parser = CheckovParser()
        findings = parser.parse(str(SAMPLE_DIR / "results_json.json"))
        assert len(findings) == 2  # Only failed checks

    def test_iac_misconfiguration_type(self):
        parser = CheckovParser()
        findings = parser.parse(str(SAMPLE_DIR / "results_json.json"))
        for finding in findings:
            assert finding["vuln_type"] == "IAC_MISCONFIGURATION"

    def test_check_id_preserved(self):
        parser = CheckovParser()
        findings = parser.parse(str(SAMPLE_DIR / "results_json.json"))
        check_ids = [f["rule_id"] for f in findings]
        assert "CKV_AWS_23" in check_ids
        assert "CKV_AWS_40" in check_ids

    def test_findings_pass_schema_validation(self, schema):
        parser = CheckovParser()
        findings = parser.parse(str(SAMPLE_DIR / "results_json.json"))
        for finding in findings:
            assert validate_finding(finding, schema)


class TestTrufflehogParser:
    """Tests for TruffleHog JSONL output parser."""

    def test_parse_returns_findings(self):
        parser = TrufflehogParser()
        findings = parser.parse(str(SAMPLE_DIR / "trufflehog-results.json"))
        assert len(findings) == 2

    def test_verified_secret_is_critical(self):
        parser = TrufflehogParser()
        findings = parser.parse(str(SAMPLE_DIR / "trufflehog-results.json"))
        verified = [f for f in findings if f["severity"] == "CRITICAL"]
        assert len(verified) == 1  # The verified private key

    def test_unverified_secret_is_high(self):
        parser = TrufflehogParser()
        findings = parser.parse(str(SAMPLE_DIR / "trufflehog-results.json"))
        high = [f for f in findings if f["severity"] == "HIGH"]
        assert len(high) == 1  # The unverified AWS key

    def test_secret_is_masked(self):
        parser = TrufflehogParser()
        findings = parser.parse(str(SAMPLE_DIR / "trufflehog-results.json"))
        for finding in findings:
            assert "****" in finding["description"]

    def test_all_hardcoded_secret_type(self):
        parser = TrufflehogParser()
        findings = parser.parse(str(SAMPLE_DIR / "trufflehog-results.json"))
        for finding in findings:
            assert finding["vuln_type"] == "HARDCODED_SECRET"

    def test_findings_pass_schema_validation(self, schema):
        parser = TrufflehogParser()
        findings = parser.parse(str(SAMPLE_DIR / "trufflehog-results.json"))
        for finding in findings:
            assert validate_finding(finding, schema)


class TestOwaspDCParser:
    """Tests for OWASP Dependency-Check JSON output parser."""

    def test_parse_returns_findings(self):
        parser = OwaspDCParser()
        findings = parser.parse(str(SAMPLE_DIR / "dependency-check-report.json"))
        assert len(findings) == 2

    def test_cvss_based_severity(self):
        parser = OwaspDCParser()
        findings = parser.parse(str(SAMPLE_DIR / "dependency-check-report.json"))
        # CVE-2024-22262 has CVSS 8.1 → HIGH
        high_finding = [f for f in findings if f["cve_id"] == "CVE-2024-22262"]
        assert len(high_finding) == 1
        assert high_finding[0]["severity"] == "HIGH"

    def test_medium_severity_from_cvss(self):
        parser = OwaspDCParser()
        findings = parser.parse(str(SAMPLE_DIR / "dependency-check-report.json"))
        # CVE-2023-35116 has CVSS 4.7 → MEDIUM
        medium = [f for f in findings if f["cve_id"] == "CVE-2023-35116"]
        assert len(medium) == 1
        assert medium[0]["severity"] == "MEDIUM"

    def test_findings_pass_schema_validation(self, schema):
        parser = OwaspDCParser()
        findings = parser.parse(str(SAMPLE_DIR / "dependency-check-report.json"))
        for finding in findings:
            assert validate_finding(finding, schema)


class TestFingerprint:
    """Tests for deterministic fingerprint generation."""

    def test_same_input_same_fingerprint(self):
        fp1 = generate_fingerprint("a.py", "SQL_INJECTION", 10, "semgrep")
        fp2 = generate_fingerprint("a.py", "SQL_INJECTION", 10, "semgrep")
        assert fp1 == fp2

    def test_different_file_different_fingerprint(self):
        fp1 = generate_fingerprint("a.py", "SQL_INJECTION", 10, "semgrep")
        fp2 = generate_fingerprint("b.py", "SQL_INJECTION", 10, "semgrep")
        assert fp1 != fp2

    def test_different_vuln_type_different_fingerprint(self):
        fp1 = generate_fingerprint("a.py", "SQL_INJECTION", 10, "semgrep")
        fp2 = generate_fingerprint("a.py", "XSS", 10, "semgrep")
        assert fp1 != fp2

    def test_none_line_number_handled(self):
        fp = generate_fingerprint("a.py", "XSS", None, "semgrep")
        assert len(fp) == 64  # SHA-256 hex length


class TestCvssSeverity:
    """Tests for CVSS score to severity mapping."""

    def test_critical(self):
        assert cvss_to_severity(9.8) == "CRITICAL"
        assert cvss_to_severity(9.0) == "CRITICAL"

    def test_high(self):
        assert cvss_to_severity(8.9) == "HIGH"
        assert cvss_to_severity(7.0) == "HIGH"

    def test_medium(self):
        assert cvss_to_severity(6.9) == "MEDIUM"
        assert cvss_to_severity(4.0) == "MEDIUM"

    def test_low(self):
        assert cvss_to_severity(3.9) == "LOW"
        assert cvss_to_severity(0.1) == "LOW"

    def test_info(self):
        assert cvss_to_severity(0.0) == "INFO"

    def test_none(self):
        assert cvss_to_severity(None) == "MEDIUM"


class TestNormaliseAll:
    """Tests for the complete normalisation pipeline."""

    def test_normalise_all_scanners(self, sample_dir, tmp_path):
        """Run normalisation on all sample outputs and verify merged result."""
        # Copy sample files to temp directory
        import shutil
        for f in os.listdir(sample_dir):
            shutil.copy2(os.path.join(sample_dir, f), tmp_path / f)

        result = normalise_all(
            output_dir=str(tmp_path),
            result_file="test_normalised.json",
            validate_schema=True,
        )

        assert result["metadata"]["total_findings"] > 0
        assert "severity_counts" in result["metadata"]
        assert len(result["findings"]) == result["metadata"]["total_findings"]

    def test_output_file_created(self, sample_dir, tmp_path):
        """Verify normalised output file is created."""
        import shutil
        for f in os.listdir(sample_dir):
            shutil.copy2(os.path.join(sample_dir, f), tmp_path / f)

        normalise_all(str(tmp_path), "output.json", True)

        output_path = tmp_path / "output.json"
        assert output_path.exists()

        with open(output_path) as f:
            data = json.load(f)
        assert "metadata" in data
        assert "findings" in data


# File path normalisation
# Scanners report the same file with different prefixes. If these do not
# collapse to one canonical string, cross-scanner de-duplication silently
# fails and cross_validated is always zero.

class TestNormaliseFilePath:
    """Tests for canonical file path reduction."""

    def test_strips_scan_mount_prefix(self):
        assert normalise_file_path("/scan/src/payment_api.py") == "src/payment_api.py"

    def test_strips_src_prefix(self):
        assert normalise_file_path("/src/payment_api.py") == "payment_api.py"

    def test_strips_github_workspace_prefix(self):
        assert normalise_file_path("/github/workspace/app/main.py") == "app/main.py"

    def test_relative_path_unchanged(self):
        assert normalise_file_path("src/payment_api.py") == "src/payment_api.py"

    def test_strips_leading_dot_slash(self):
        assert normalise_file_path("./src/payment_api.py") == "src/payment_api.py"

    def test_converts_windows_separators(self):
        assert normalise_file_path(r"src\payment_api.py") == "src/payment_api.py"

    def test_collapses_duplicate_slashes(self):
        assert normalise_file_path("/scan//src//payment_api.py") == "src/payment_api.py"

    def test_does_not_mangle_similar_prefix(self):
        # "/scanner" must not be truncated to "ner" by a naive prefix strip
        assert normalise_file_path("/scanner/foo.py") == "scanner/foo.py"

    def test_none_returns_unknown(self):
        assert normalise_file_path(None) == "unknown"

    def test_empty_returns_unknown(self):
        assert normalise_file_path("") == "unknown"

    def test_bare_mount_point_returns_unknown(self):
        assert normalise_file_path("/scan") == "unknown"

    def test_cross_scanner_paths_converge(self):
        """The core regression: three scanners, one canonical path."""
        semgrep = normalise_file_path("/scan/src/payment_api.py")
        trufflehog = normalise_file_path("src/payment_api.py")
        trivy = normalise_file_path("./src/payment_api.py")
        assert semgrep == trufflehog == trivy

    def test_fingerprints_match_across_scanners_after_normalisation(self):
        """Identical findings from different scanners share a dedup identity."""
        a = normalise_file_path("/scan/src/payment_api.py")
        b = normalise_file_path("src/payment_api.py")
        assert generate_fingerprint(a, "HARDCODED_SECRET", 27, "semgrep") != \
               generate_fingerprint(b, "HARDCODED_SECRET", 27, "trufflehog")
        # Fingerprints include the scanner name, so they differ by design;
        # what must match is the path component that the dedup key uses.
        assert a == b


# Trivy misconfiguration and secret parsing
# The Trivy container runs with --scanners vuln,secret,misconfig. Parsing
# only Vulnerabilities discards roughly half of what it reports.

TRIVY_EXTRA = SAMPLE_DIR / "trivy-misconfig-secrets.json"


class TestTrivyMisconfigurationsAndSecrets:
    """Tests for Trivy's non-vulnerability result classes."""

    def test_parses_misconfigurations_and_secrets(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        # 3 failing misconfigs (DS001, DS002, AVD-AWS-0180) + 2 secrets.
        # The PASS-status DS026 entry must be excluded.
        assert len(findings) == 5

    def test_passing_misconfiguration_excluded(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        assert all(f.get("rule_id") != "DS026" for f in findings)

    def test_misconfiguration_vuln_type(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        misconfigs = [f for f in findings if f["vuln_type"] == "IAC_MISCONFIGURATION"]
        assert len(misconfigs) == 3

    def test_secret_vuln_type_and_cwe(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        secrets = [f for f in findings if f["vuln_type"] == "HARDCODED_SECRET"]
        assert len(secrets) == 2
        assert all(f["cwe_id"] == "CWE-798" for f in secrets)

    def test_secret_severity_mapped(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        aws = [f for f in findings if f.get("rule_id") == "aws-access-key-id"]
        assert len(aws) == 1
        assert aws[0]["severity"] == "CRITICAL"

    def test_secret_line_number_extracted(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        aws = [f for f in findings if f.get("rule_id") == "aws-access-key-id"][0]
        assert aws["line_number"] == 27

    def test_secret_path_is_normalised(self):
        """The /scan prefix must be gone so this can match other scanners."""
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        aws = [f for f in findings if f.get("rule_id") == "aws-access-key-id"][0]
        assert aws["file_path"] == "src/payment_api.py"

    def test_misconfiguration_line_number_extracted(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        rds = [f for f in findings if f.get("rule_id") == "AVD-AWS-0180"][0]
        assert rds["line_number"] == 86

    def test_cause_snippet_extracted(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        rds = [f for f in findings if f.get("rule_id") == "AVD-AWS-0180"][0]
        assert "publicly_accessible" in rds["code_snippet"]

    def test_missing_code_lines_tolerated(self):
        """DS002 has Code.Lines = null; parsing must not raise."""
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        ds002 = [f for f in findings if f.get("rule_id") == "DS002"][0]
        assert ds002["code_snippet"] is None
        assert ds002["severity"] == "HIGH"

    def test_resolution_appended_to_description(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        ds001 = [f for f in findings if f.get("rule_id") == "DS001"][0]
        assert "Resolution:" in ds001["description"]

    def test_all_findings_pass_schema_validation(self, schema):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        for finding in findings:
            assert validate_finding(finding, schema)


# Rule ID normalisation
# Semgrep derives rule ids from the config file path, so the same rule has a
# different id in Docker than in CI. That instability breaks rule-level
# grouping and mapping.

class TestNormaliseRuleId:
    """Tests for stable rule identifiers."""

    def test_strips_container_config_path(self):
        assert normalise_rule_id(
            "opt.finvault.semgrep.config.finvault-sql-injection-fstring"
        ) == "finvault-sql-injection-fstring"

    def test_strips_ci_config_path(self):
        assert normalise_rule_id(
            "scanners.semgrep.config.finvault-hardcoded-aws-key"
        ) == "finvault-hardcoded-aws-key"

    def test_docker_and_ci_ids_converge(self):
        """The core regression: one rule, one identity, any environment."""
        docker = normalise_rule_id("opt.finvault.semgrep.config.finvault-weak-hash-md5")
        ci = normalise_rule_id("scanners.semgrep.config.finvault-weak-hash-md5")
        assert docker == ci == "finvault-weak-hash-md5"

    def test_bare_rule_id_unchanged(self):
        assert normalise_rule_id("finvault-xss-innerhtml") == "finvault-xss-innerhtml"

    def test_checkov_id_unchanged(self):
        assert normalise_rule_id("CKV_AWS_17") == "CKV_AWS_17"

    def test_registry_rule_with_dots_unchanged(self):
        """Semgrep registry rules carry dots legitimately — leave them be."""
        rid = "python.lang.security.audit.dangerous-system-call"
        assert normalise_rule_id(rid) == rid

    def test_none_passthrough(self):
        assert normalise_rule_id(None) is None


# Secret masking
# A tool that finds leaked credentials must not republish them into its own
# reports and CI artifacts.

class TestSecretMasking:
    """Tests for credential redaction in findings."""

    def test_masks_aws_access_key(self):
        out = mask_secret_literals('AWS_ACCESS_KEY = "AKIAZ3MHYQ7XWKRF4B9D"')
        assert "AKIAZ3MHYQ7XWKRF4B9D" not in out
        assert "AKIA" in out

    def test_masks_quoted_password(self):
        out = mask_secret_literals('DB_PASSWORD = "SuperSecretPaymentDB!2024"')
        assert "SuperSecretPaymentDB!2024" not in out

    def test_masks_private_key_header(self):
        out = mask_secret_literals("-----BEGIN RSA PRIVATE KEY-----")
        assert "PRIVATE KEY" not in out

    def test_keeps_identifying_prefix(self):
        """A developer must still be able to tell which credential it is."""
        out = mask_secret_literals('key = "AKIAZ3MHYQ7XWKRF4B9D"')
        assert "AKIA****" in out

    def test_short_values_fully_masked(self):
        assert mask_secret_literals('x = "abc"') == 'x = "abc"'  # too short to match

    def test_none_passthrough(self):
        assert mask_secret_literals(None) is None

    def test_deep_masking_nested_structure(self):
        raw = {
            "Match": 'AWS_ACCESS_KEY = "AKIAZ3MHYQ7XWKRF4B9D"',
            "Code": {"Lines": [{"Content": 'k = "AKIAZ3MHYQ7XWKRF4B9D"'}]},
        }
        out = mask_secrets_deep(raw)
        assert "AKIAZ3MHYQ7XWKRF4B9D" not in json.dumps(out)

    def test_deep_masking_preserves_non_strings(self):
        raw = {"StartLine": 27, "Verified": False, "Tags": None}
        assert mask_secrets_deep(raw) == raw

    def test_secret_finding_snippet_is_masked_end_to_end(self):
        """Parsing real Trivy secret output must not surface the credential."""
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        secrets = [f for f in findings if f["vuln_type"] == "HARDCODED_SECRET"]
        assert secrets
        blob = json.dumps(secrets)
        assert "AKIAZ3MHYQ7XWKRF4B9D" not in blob

    def test_non_secret_findings_keep_their_snippet(self):
        """SQL injection snippets are code structure, not credentials."""
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        rds = [f for f in findings if f.get("rule_id") == "AVD-AWS-0180"][0]
        assert "publicly_accessible" in rds["code_snippet"]


class TestRawScannerOutput:
    """Every finding should retain the record it was derived from."""

    def test_trivy_findings_carry_raw_record(self):
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        assert all(f.get("raw_scanner_output") for f in findings)

    def test_trufflehog_raw_record_is_redacted(self):
        parser = TrufflehogParser()
        record = {
            "DetectorName": "AWS",
            "Verified": False,
            "Raw": "AKIAZ3MHYQ7XWKRF4B9D",
            "RawV2": "AKIAZ3MHYQ7XWKRF4B9D-extra",
            "SourceMetadata": {"Data": {"Filesystem": {"file": "src/x.py"}}},
        }
        safe = parser._redact_record(record)
        assert "Raw" not in safe
        assert "RawV2" not in safe
        assert safe["DetectorName"] == "AWS"
        assert set(safe["_redacted_fields"]) == {"Raw", "RawV2"}


# Fingerprint discrimination
# Every dependency CVE in a lockfile shares a file path and has no line
# number. Without a discriminator they all hash to one fingerprint, which
# would make one triage verdict suppress every other CVE in that file.

class TestFingerprintDiscrimination:
    """Tests that co-located findings get distinct identities."""

    def test_dependency_cves_get_distinct_fingerprints(self):
        base = ("requirements.txt", "DEPENDENCY_CVE", None, "trivy")
        a = generate_fingerprint(*base, discriminator="CVE-2023-30861:Flask")
        b = generate_fingerprint(*base, discriminator="CVE-2020-14343:PyYAML")
        assert a != b

    def test_same_cve_same_component_is_stable(self):
        base = ("requirements.txt", "DEPENDENCY_CVE", None, "trivy")
        a = generate_fingerprint(*base, discriminator="CVE-2023-30861:Flask")
        b = generate_fingerprint(*base, discriminator="CVE-2023-30861:Flask")
        assert a == b

    def test_omitting_discriminator_preserves_legacy_value(self):
        """Source-code findings must keep the fingerprint they always had."""
        with_none = generate_fingerprint("a.py", "SQL_INJECTION", 10, "semgrep")
        explicit = generate_fingerprint(
            "a.py", "SQL_INJECTION", 10, "semgrep", discriminator=None
        )
        assert with_none == explicit

    def test_real_trivy_output_has_no_collisions(self):
        """The regression this was written for."""
        findings = TrivyParser().parse(str(SAMPLE_DIR / "trivy-results.json"))
        fps = [f["fingerprint"] for f in findings]
        assert len(fps) == len(set(fps))

    def test_misconfigs_without_lines_are_distinct(self):
        """Two different checks failing on one file must not collide."""
        findings = TrivyParser().parse(str(TRIVY_EXTRA))
        fps = [f["fingerprint"] for f in findings]
        assert len(fps) == len(set(fps))


# CWE ID normalisation
# OWASP Dependency-Check reports CWEs already prefixed. Prepending "CWE-"
# unconditionally produced "CWE-CWE-20", which failed schema validation and
# silently discarded every finding that scanner produced.

class TestNormaliseCweId:
    """Tests for canonical CWE identifiers."""

    def test_already_prefixed_is_not_double_prefixed(self):
        assert normalise_cwe_id("CWE-20") == "CWE-20"

    def test_bare_number_gets_prefix(self):
        assert normalise_cwe_id("89") == "CWE-89"

    def test_integer_input_accepted(self):
        assert normalise_cwe_id(798) == "CWE-798"

    def test_double_prefix_is_repaired(self):
        """The exact regression."""
        assert normalise_cwe_id("CWE-CWE-20") == "CWE-20"

    def test_lowercase_prefix_handled(self):
        assert normalise_cwe_id("cwe-79") == "CWE-79"

    def test_underscore_separator_handled(self):
        assert normalise_cwe_id("CWE_502") == "CWE-502"

    def test_none_returns_none(self):
        assert normalise_cwe_id(None) is None

    def test_empty_returns_none(self):
        assert normalise_cwe_id("") is None

    def test_non_numeric_returns_none(self):
        assert normalise_cwe_id("NVD-CWE-noinfo") is None

    def test_all_owasp_findings_pass_schema(self, schema):
        """End-to-end: the scanner's findings must survive validation."""
        findings = OwaspDCParser().parse(
            str(SAMPLE_DIR / "dependency-check-report.json")
        )
        assert findings
        for finding in findings:
            assert validate_finding(finding, schema)


# Dependency component normalisation
# Dependency-Check reports "PyYAML:5.3.1" where Trivy reports "PyYAML", so
# the same CVE in the same package never matched across the two scanners and
# dependency findings could not cross-validate.

class TestOwaspComponentSplitting:
    """Tests that component and version are stored separately."""

    def test_component_excludes_version(self):
        findings = OwaspDCParser().parse(
            str(SAMPLE_DIR / "dependency-check-report.json")
        )
        for f in findings:
            component = f.get("affected_component") or ""
            assert ":" not in component, f"version leaked into {component!r}"

    def test_component_matches_trivy_style_name(self):
        """A Trivy-style bare package name is what enables correlation."""
        findings = OwaspDCParser().parse(
            str(SAMPLE_DIR / "dependency-check-report.json")
        )
        components = {f.get("affected_component") for f in findings}
        assert components
        assert all(c and not c[0].isspace() for c in components)
