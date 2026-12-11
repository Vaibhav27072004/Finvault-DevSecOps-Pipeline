#!/usr/bin/env python3
"""Turns the output of five scanners into one schema.

The schema is defined in pipeline/schema.json. Every scanner's
native format is parsed into it by a dedicated parser.

Scanners supported:
    1. Semgrep      → Input: SARIF format
    2. Trivy        → Input: Trivy JSON format
    3. Checkov      → Input: Checkov JSON format
    4. TruffleHog   → Input: TruffleHog JSON lines (JSONL)
    5. OWASP DC     → Input: Dependency-Check JSON format

Architecture decision:
    Each scanner has a dedicated parser class that inherits from BaseParser.
    This plugin architecture isolates format-handling complexity, enabling
    scanners to be upgraded or replaced without affecting other parsers.

Output:
    A list of normalised finding dictionaries conforming to schema.json,
    written to a JSON file for downstream consumption (AI models, database).
"""

import json
import re
import hashlib
import uuid
import logging
import os
import sys
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import click
from jsonschema import validate, ValidationError
from pythonjsonlogger import jsonlogger


logger = logging.getLogger("finvault.normalise")
log_handler = logging.StreamHandler(sys.stdout)
formatter = jsonlogger.JsonFormatter(
    fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z"
)
log_handler.setFormatter(formatter)
logger.addHandler(log_handler)
logger.setLevel(logging.INFO)


# Severity mapping table
# Each scanner uses different severity scales. This table normalises them
# to FinVault's standardised 5-level scale: CRITICAL / HIGH / MEDIUM / LOW / INFO
#
# Mapping rationale:
#   - Semgrep:  ERROR → HIGH, WARNING → MEDIUM, INFO → LOW
#   - Trivy:    CRITICAL/HIGH/MEDIUM/LOW map directly
#   - Checkov:  FAILED → HIGH (IaC misconfigs are at least High)
#   - TruffleHog: All secrets are HIGH (minimum), CRITICAL if verified
#   - OWASP DC: Based on CVSS score ranges

SEVERITY_MAP = {
    "semgrep": {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "LOW",
        "INVENTORY": "INFO",
    },
    "trivy": {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "UNKNOWN": "INFO",
    },
    "checkov": {
        "FAILED": "HIGH",
        "WARNING": "MEDIUM",
        "PASSED": "INFO",
    },
    "trufflehog": {
        "VERIFIED": "CRITICAL",
        "UNVERIFIED": "HIGH",
    },
}


def cvss_to_severity(score: Optional[float]) -> str:
    """Convert CVSS v3.1 base score to normalised severity level.

    CVSS Score Ranges (NIST):
        9.0 - 10.0  →  CRITICAL
        7.0 - 8.9   →  HIGH
        4.0 - 6.9   →  MEDIUM
        0.1 - 3.9   →  LOW
        0.0          →  INFO
    """
    if score is None:
        return "MEDIUM"
    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    elif score > 0.0:
        return "LOW"
    return "INFO"


# Vulnerability type mapping
# Maps scanner-specific vulnerability identifiers to FinVault's normalised
# vulnerability type enum (defined in schema.json).

CWE_TO_VULN_TYPE = {
    "CWE-89":  "SQL_INJECTION",
    "CWE-564": "SQL_INJECTION",
    "CWE-79":  "XSS",
    "CWE-80":  "XSS",
    "CWE-639": "IDOR",
    "CWE-284": "IDOR",
    "CWE-798": "HARDCODED_SECRET",
    "CWE-259": "HARDCODED_SECRET",
    "CWE-321": "HARDCODED_SECRET",
    "CWE-22":  "PATH_TRAVERSAL",
    "CWE-23":  "PATH_TRAVERSAL",
    "CWE-36":  "PATH_TRAVERSAL",
    "CWE-328": "CRYPTO_WEAKNESS",
    "CWE-327": "CRYPTO_WEAKNESS",
    "CWE-326": "CRYPTO_WEAKNESS",
    "CWE-916": "CRYPTO_WEAKNESS",
    "CWE-502": "INSECURE_DESERIALIZATION",
    "CWE-78":  "COMMAND_INJECTION",
    "CWE-77":  "COMMAND_INJECTION",
    "CWE-918": "SSRF",
    "CWE-601": "OPEN_REDIRECT",
    "CWE-287": "WEAK_AUTHENTICATION",
    "CWE-306": "WEAK_AUTHENTICATION",
    "CWE-200": "SENSITIVE_DATA_EXPOSURE",
    "CWE-532": "SENSITIVE_DATA_EXPOSURE",
    "CWE-311": "MISSING_ENCRYPTION",
    "CWE-319": "MISSING_ENCRYPTION",
    "CWE-732": "EXCESSIVE_PERMISSIONS",
    "CWE-778": "LOGGING_FAILURE",
}


# File path normalisation
# Scanners disagree on how they report paths for the same file:
#
#   Semgrep     → /scan/src/payment_api.py   (container-absolute, mount prefix)
#   TruffleHog  → src/payment_api.py         (relative to scan root)
#   Checkov     → /src/payment_api.py        (leading slash, no mount prefix)
#   Trivy       → requirements.txt           (relative)
#
# Without a single canonical form, the de-duplication key in
# aggregate_results.py never matches across scanners, so cross-validation
# silently reports zero even when two scanners flag the identical line.
#
# This function reduces every variant to the same repository-relative path.

# Container mount points and CI workspace prefixes to strip, longest first
# so that e.g. "/github/workspace" is tried before "/github".
_PATH_PREFIXES = (
    "/scan",
    "/src",
    "/github/workspace",
    "/workspace",
    "/app",
)


def normalise_file_path(file_path: Optional[str]) -> str:
    """Reduce a scanner-reported path to a canonical repository-relative form.

    Strips container mount prefixes, normalises separators to forward
    slashes, and removes leading "./" and "/" so that the same file
    reported by different scanners yields an identical string.

    Args:
        file_path: Raw path as reported by a scanner (may be None)

    Returns:
        Canonical repository-relative path, or "unknown" if absent
    """
    if not file_path:
        return "unknown"

    # Normalise Windows separators so prefix matching is predictable
    path = str(file_path).replace("\\", "/")

    # Collapse duplicate slashes ("//scan//src" -> "/scan/src")
    while "//" in path:
        path = path.replace("//", "/")

    # Strip a known container mount / workspace prefix if present.
    # Only strip when the prefix is followed by a separator or ends the
    # string, so "/scanner/foo.py" is not mangled into "ner/foo.py".
    for prefix in _PATH_PREFIXES:
        if path == prefix:
            return "unknown"
        if path.startswith(prefix + "/"):
            path = path[len(prefix):]
            break

    # Drop leading "./" and any remaining leading slash
    while path.startswith("./"):
        path = path[2:]
    path = path.lstrip("/")

    return path or "unknown"


# Secret masking
# TruffleHog masks the credentials it reports. Semgrep and Trivy do not —
# their findings carry the matched source line verbatim, so a hardcoded key
# ends up copied into the normalised results, the aggregated report, the
# HTML report and (in CI) a 90-day artifact. For a tool whose job is finding
# leaked credentials, re-publishing them is the wrong default.
#
# Masking is applied only to findings classified as HARDCODED_SECRET. Other
# findings keep their snippets intact, because for a SQL injection or an
# unsafe deserialization the surrounding code *is* the useful information.

# Quoted string literals long enough to plausibly be a credential
_QUOTED_LITERAL = re.compile(r"""(['"])([^'"\n]{8,})(\1)""")

# Well-known credential shapes that may appear unquoted
_KNOWN_SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),                  # AWS access key id
    re.compile(r"ASIA[0-9A-Z]{16}"),                  # AWS temporary key id
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),        # GitHub tokens
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),      # Slack tokens
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),  # PEM private keys
)


def _mask_value(value: str) -> str:
    """Mask a single credential value, keeping a short identifying prefix."""
    if len(value) <= 4:
        return "****"
    return value[:4] + "****"


def mask_secret_literals(text: Optional[str]) -> Optional[str]:
    """Redact credential-looking values from a source snippet.

    Keeps the first four characters so a developer can still recognise
    which credential is meant, which is what makes the finding actionable
    without republishing the secret.

    Args:
        text: Source snippet or message, possibly containing a credential

    Returns:
        The text with credential values masked, or the input unchanged
        when there is nothing to mask
    """
    if not text:
        return text

    masked = text

    # Known credential shapes first — these are unambiguous
    for pattern in _KNOWN_SECRET_PATTERNS:
        masked = pattern.sub(lambda m: _mask_value(m.group(0)), masked)

    # Then any sufficiently long quoted literal, preserving the quotes
    masked = _QUOTED_LITERAL.sub(
        lambda m: f"{m.group(1)}{_mask_value(m.group(2))}{m.group(3)}",
        masked,
    )

    return masked


def mask_secrets_deep(value):
    """Recursively apply secret masking to every string in a structure.

    Used on a scanner's raw record so that traceability data can be
    retained without carrying the credential along with it.
    """
    if isinstance(value, str):
        return mask_secret_literals(value)
    if isinstance(value, dict):
        return {k: mask_secrets_deep(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_secrets_deep(v) for v in value]
    return value


# Rule ID normalisation
# Semgrep derives a rule's SARIF id from the path of the config file the rule
# was loaded from, so the same rule gets a different identity depending on
# where the ruleset sits on disk:
#
#   Docker container  → opt.finvault.semgrep.config.finvault-sql-injection-fstring
#   GitHub Actions    → scanners.semgrep.config.finvault-sql-injection-fstring
#
# An unstable rule id breaks rule-level CWE mapping, per-rule trend analysis
# and anything that groups findings by rule across environments. Stripping the
# path-derived namespace restores the id the ruleset actually declares.


def normalise_rule_id(rule_id: Optional[str]) -> Optional[str]:
    """Strip a path-derived namespace prefix from a scanner rule identifier.

    Semgrep namespaces rule ids with the dotted config path. The declared
    rule id is the final dot-separated segment, except where the rule id
    itself legitimately contains dots (registry rules such as
    "python.lang.security.audit.dangerous-system-call"), which are left
    untouched because they carry no filesystem prefix.

    Args:
        rule_id: Raw rule identifier as reported by the scanner

    Returns:
        Stable rule identifier, or None if absent
    """
    if not rule_id:
        return rule_id

    # FinVault's own rules are declared with a "finvault-" prefix. When a
    # path-derived namespace is present, the declared id is the segment
    # starting at that prefix.
    marker = ".finvault-"
    if marker in rule_id:
        return rule_id[rule_id.index(marker) + 1:]

    return rule_id


def generate_fingerprint(
    file_path: str,
    vuln_type: str,
    line_number: Optional[int],
    scanner_source: str,
    discriminator: Optional[str] = None,
) -> str:
    """Generate SHA-256 fingerprint for de-duplication.

    The fingerprint is a deterministic hash computed from the finding's
    key identity fields. Two findings with the same fingerprint are
    considered duplicates during aggregation.

    A discriminator is required for findings that share a location. Every
    dependency CVE in a lockfile reports the same file and no line number,
    so without one, all 29 CVEs in a requirements.txt collapse to a single
    fingerprint — which would make a triage verdict on one of them suppress
    all the others, and make per-finding history meaningless.

    Args:
        file_path: Relative path to the affected file
        vuln_type: Normalised vulnerability type
        line_number: Line number (or 0 if not available)
        scanner_source: Name of the originating scanner
        discriminator: Additional identity for findings that share a
            location, such as "CVE-2023-30861:Flask" for a dependency CVE

    Returns:
        SHA-256 hex digest string
    """
    raw = f"{file_path}:{vuln_type}:{line_number or 0}:{scanner_source}"
    if discriminator:
        raw = f"{raw}:{discriminator}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def normalise_cwe_id(raw) -> Optional[str]:
    """Return a CWE identifier in the canonical "CWE-<number>" form.

    Scanners disagree on how they report CWEs: Trivy uses "CWE-89", OWASP
    Dependency-Check uses "CWE-89" inside a list, and some tools report a
    bare integer. The schema requires "^CWE-[0-9]+$", so anything else is
    rejected at validation time and the finding is discarded.

    Args:
        raw: CWE value as reported — "CWE-89", "89", 89, or None

    Returns:
        Canonical "CWE-89", or None when no number can be recovered
    """
    if raw is None:
        return None

    text = str(raw).strip().upper()
    if not text:
        return None

    # Strip any number of leading "CWE-" / "CWE_" / "CWE " prefixes
    while text.startswith("CWE"):
        text = text[3:].lstrip("-_: ")

    digits = "".join(ch for ch in text if ch.isdigit())
    return f"CWE-{digits}" if digits else None


def _identity_discriminator(
    cve_id: Optional[str],
    affected_component: Optional[str],
    rule_id: Optional[str],
    line_number: Optional[int],
) -> Optional[str]:
    """Build the extra identity component for a finding's fingerprint.

    Returns None when file path and line number already identify the
    finding uniquely, so fingerprints for ordinary source-code findings
    are unchanged.

    Two cases need a discriminator:
      - dependency CVEs, which all point at the same lockfile with no line
      - IaC checks, where several distinct rules can fail on one resource
        and some providers report no line at all
    """
    if cve_id or affected_component:
        return f"{cve_id or ''}:{affected_component or ''}"

    # Without a line number, the rule id is the only thing separating two
    # different checks on the same file.
    if line_number is None and rule_id:
        return rule_id

    return None


class BaseParser(ABC):
    """Abstract base class for scanner output parsers.

    Every scanner parser must implement the `parse()` method, which reads
    the raw scanner output file and returns a list of normalised finding
    dictionaries conforming to schema.json.

    Design Pattern: Strategy Pattern — each parser encapsulates a specific
    parsing algorithm, and the normalisation engine selects the correct
    parser based on scanner type.
    """

    def __init__(self, scanner_name: str):
        self.scanner_name = scanner_name
        self.scan_timestamp = datetime.now(timezone.utc).isoformat()

    @abstractmethod
    def parse(self, file_path: str) -> list[dict]:
        """Parse scanner output file and return normalised findings.

        Args:
            file_path: Absolute path to the scanner output file

        Returns:
            List of normalised finding dictionaries
        """
        pass

    def _create_finding(
        self,
        vuln_type: str,
        severity: str,
        confidence: str,
        file_path: str,
        title: str,
        description: str,
        line_number: Optional[int] = None,
        line_end: Optional[int] = None,
        code_snippet: Optional[str] = None,
        cve_id: Optional[str] = None,
        cwe_id: Optional[str] = None,
        cvss_score: Optional[float] = None,
        affected_component: Optional[str] = None,
        installed_version: Optional[str] = None,
        fixed_version: Optional[str] = None,
        rule_id: Optional[str] = None,
        references: Optional[list[str]] = None,
        raw_scanner_output: Optional[dict] = None,
    ) -> dict:
        """Create a normalised finding dictionary.

        This factory method ensures all findings have the required fields
        and consistent formatting, regardless of which parser creates them.

        The file path and rule id are canonicalised here — the single
        chokepoint every parser passes through — so that cross-scanner
        de-duplication, rule-level grouping and the fingerprint below all
        operate on stable, environment-independent values.
        """
        file_path = normalise_file_path(file_path)
        rule_id = normalise_rule_id(rule_id)

        # Never republish a credential. Scanners that report secrets in
        # clear text have their snippet and raw record redacted here.
        if vuln_type == "HARDCODED_SECRET":
            code_snippet = mask_secret_literals(code_snippet)
            description = mask_secret_literals(description)
            raw_scanner_output = mask_secrets_deep(raw_scanner_output)

        finding = {
            "finding_id": str(uuid.uuid4()),
            "scanner_source": self.scanner_name,
            "scan_timestamp": self.scan_timestamp,
            "vuln_type": vuln_type,
            "severity": severity,
            "confidence": confidence,
            "file_path": file_path,
            "line_number": line_number,
            "line_end": line_end,
            "code_snippet": (code_snippet[:500] if code_snippet else None),
            "title": title,
            "description": description,
            "cve_id": cve_id,
            "cwe_id": cwe_id,
            "cvss_score": cvss_score,
            "affected_component": affected_component,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
            "rule_id": rule_id,
            "references": references or [],
            "raw_scanner_output": raw_scanner_output,
            "fingerprint": generate_fingerprint(
                file_path,
                vuln_type,
                line_number,
                self.scanner_name,
                discriminator=_identity_discriminator(
                    cve_id, affected_component, rule_id, line_number
                ),
            ),
        }
        return finding


class SemgrepParser(BaseParser):
    """Parses Semgrep output in SARIF (Static Analysis Results Interchange Format).

    SARIF is an OASIS standard JSON format for static analysis tool output.
    Semgrep produces SARIF v2.1.0 with results containing rule metadata,
    location information, and message text.

    SARIF Structure:
        runs[0].results[] → individual findings
        runs[0].tool.driver.rules[] → rule definitions with metadata
    """

    def __init__(self):
        super().__init__("semgrep")

    def parse(self, file_path: str) -> list[dict]:
        logger.info("Parsing Semgrep SARIF output", extra={"file": file_path})
        findings = []

        with open(file_path, "r", encoding="utf-8") as f:
            sarif_data = json.load(f)

        # Extract rule definitions for metadata lookup
        rules_by_id = {}
        for run in sarif_data.get("runs", []):
            for rule in run.get("tool", {}).get("driver", {}).get("rules", []):
                rules_by_id[rule["id"]] = rule

        # Process each result
        for run in sarif_data.get("runs", []):
            for result in run.get("results", []):
                try:
                    rule_id = result.get("ruleId", "unknown")
                    rule_meta = rules_by_id.get(rule_id, {})
                    properties = rule_meta.get("properties", {})

                    # Extract location
                    location = {}
                    if result.get("locations"):
                        phys_loc = result["locations"][0].get(
                            "physicalLocation", {}
                        )
                        location = {
                            "file": phys_loc.get("artifactLocation", {}).get(
                                "uri", "unknown"
                            ),
                            "line": phys_loc.get("region", {}).get(
                                "startLine"
                            ),
                            "end_line": phys_loc.get("region", {}).get(
                                "endLine"
                            ),
                            "snippet": phys_loc.get("region", {}).get(
                                "snippet", {}
                            ).get("text"),
                        }

                    # Map severity — SARIF stores rule severity in
                    # defaultConfiguration.level, not on individual results
                    default_config = rule_meta.get(
                        "defaultConfiguration", {}
                    )
                    semgrep_level = (
                        result.get("level")
                        or default_config.get("level")
                        or "warning"
                    ).upper()
                    severity = SEVERITY_MAP["semgrep"].get(
                        semgrep_level, "MEDIUM"
                    )

                    # If Semgrep metadata says impact is CRITICAL, override
                    if properties.get("impact", "").upper() == "CRITICAL":
                        severity = "CRITICAL"

                    # Extract CWE and confidence from properties.tags
                    # Semgrep SARIF stores these as tag strings like
                    # "CWE-89", "HIGH CONFIDENCE", "OWASP-A03:2021"
                    tags = properties.get("tags", [])

                    # Extract CWE from tags
                    cwe = properties.get("cwe", "")
                    if not cwe:
                        import re
                        for tag in tags:
                            cwe_match = re.match(r"(CWE-\d+)", str(tag))
                            if cwe_match:
                                cwe = cwe_match.group(1)
                                break
                    if isinstance(cwe, list):
                        cwe = cwe[0] if cwe else ""
                    cwe_id = cwe if cwe.startswith("CWE-") else None
                    vuln_type = CWE_TO_VULN_TYPE.get(cwe_id, "OTHER")

                    # Extract confidence from tags
                    confidence = properties.get("confidence", "").upper()
                    if not confidence:
                        for tag in tags:
                            tag_upper = str(tag).upper()
                            if "HIGH CONFIDENCE" in tag_upper:
                                confidence = "HIGH"
                                break
                            elif "MEDIUM CONFIDENCE" in tag_upper:
                                confidence = "MEDIUM"
                                break
                            elif "LOW CONFIDENCE" in tag_upper:
                                confidence = "LOW"
                                break
                    if confidence not in ("HIGH", "MEDIUM", "LOW"):
                        confidence = "MEDIUM"

                    # Build references
                    refs = []
                    help_uri = rule_meta.get("helpUri")
                    if help_uri:
                        if isinstance(help_uri, list):
                            refs.extend(help_uri)
                        else:
                            refs.append(help_uri)
                    if cwe_id:
                        cwe_num = cwe_id.replace("CWE-", "")
                        refs.append(
                            f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"
                        )

                    finding = self._create_finding(
                        vuln_type=vuln_type,
                        severity=severity,
                        confidence=confidence,
                        file_path=location.get("file", "unknown"),
                        title=f"[Semgrep] {rule_id}",
                        description=result.get("message", {}).get(
                            "text", "No description available"
                        ),
                        line_number=location.get("line"),
                        line_end=location.get("end_line"),
                        code_snippet=location.get("snippet"),
                        cwe_id=cwe_id,
                        rule_id=rule_id,
                        references=refs,
                        raw_scanner_output=result,
                    )
                    findings.append(finding)

                except Exception as e:
                    logger.error(
                        "Failed to parse Semgrep result",
                        extra={"error": str(e), "rule_id": rule_id},
                    )

        logger.info(
            "Semgrep parsing complete",
            extra={"finding_count": len(findings)},
        )
        return findings


class TrivyParser(BaseParser):
    """Parses Trivy output in its native JSON format.

    Trivy JSON Structure:
        Results[] → per-target results (e.g., per package manager lockfile)
        Results[].Vulnerabilities[]    → dependency / OS package CVEs
        Results[].Misconfigurations[]  → IaC and Dockerfile misconfigurations
        Results[].Secrets[]            → hardcoded secrets found by entropy
                                         and rule-based detectors

    All three result classes are parsed. The scanner container runs with
    `--scanners vuln,secret,misconfig`, so ignoring the latter two would
    silently discard roughly half of everything Trivy reports.
    """

    # Vulnerability class assigned when no CWE mapping applies. Filesystem
    # scans find dependency CVEs; image scans find CVEs in the image's OS
    # and language packages, which is a different finding class.
    default_vuln_type = "DEPENDENCY_CVE"

    def __init__(self):
        super().__init__("trivy")

    @staticmethod
    def _extract_cause_snippet(code_block: dict) -> Optional[str]:
        """Pull the offending source line out of a Trivy `Code.Lines` block.

        Trivy returns several lines of context and flags the culpable one
        with `IsCause`. Fall back to the first line when nothing is flagged.
        """
        lines = (code_block or {}).get("Lines") or []
        if not lines:
            return None
        for line in lines:
            if line.get("IsCause"):
                content = line.get("Content")
                if content:
                    return str(content).strip()
        return str(lines[0].get("Content", "")).strip() or None

    def parse(self, file_path: str) -> list[dict]:
        logger.info("Parsing Trivy JSON output", extra={"file": file_path})
        findings = []

        with open(file_path, "r", encoding="utf-8") as f:
            trivy_data = json.load(f)

        for result in trivy_data.get("Results", []):
            target = result.get("Target", "unknown")

            for vuln in result.get("Vulnerabilities", []):
                try:
                    cve_id = vuln.get("VulnerabilityID")
                    cvss_score = None
                    # Extract CVSS v3 score (prefer NVD, fallback to others)
                    cvss_data = vuln.get("CVSS", {})
                    for source in ["nvd", "redhat", "ghsa"]:
                        if source in cvss_data:
                            cvss_score = cvss_data[source].get("V3Score")
                            break
                    if cvss_score is None:
                        cvss_score = vuln.get("Score")

                    # Map severity
                    trivy_sev = vuln.get("Severity", "UNKNOWN").upper()
                    severity = SEVERITY_MAP["trivy"].get(trivy_sev, "MEDIUM")

                    # Map vulnerability type
                    cwe_ids = vuln.get("CweIDs", [])
                    cwe_id = cwe_ids[0] if cwe_ids else None
                    vuln_type = CWE_TO_VULN_TYPE.get(
                        cwe_id, self.default_vuln_type
                    )

                    # Build references
                    refs = vuln.get("References", [])
                    if cve_id:
                        refs.insert(
                            0,
                            f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        )

                    finding = self._create_finding(
                        vuln_type=vuln_type,
                        severity=severity,
                        confidence="HIGH",
                        file_path=target,
                        title=f"[Trivy] {cve_id or 'Unknown CVE'} in {vuln.get('PkgName', 'unknown')}",
                        description=vuln.get(
                            "Description", "No description available"
                        ),
                        cve_id=cve_id if cve_id and cve_id.startswith("CVE-") else None,
                        cwe_id=cwe_id,
                        cvss_score=cvss_score,
                        affected_component=vuln.get("PkgName"),
                        installed_version=vuln.get("InstalledVersion"),
                        fixed_version=vuln.get("FixedVersion"),
                        references=refs[:10],  # Cap at 10 refs
                        raw_scanner_output=vuln,
                    )
                    findings.append(finding)

                except Exception as e:
                    logger.error(
                        "Failed to parse Trivy vulnerability",
                        extra={
                            "error": str(e),
                            "cve": vuln.get("VulnerabilityID"),
                        },
                    )

            # IaC / dockerfile misconfigurations
            for misconf in result.get("Misconfigurations") or []:
                try:
                    # Trivy reports both passing and failing checks when
                    # configured to; only failures are findings.
                    if str(misconf.get("Status", "FAIL")).upper() == "PASS":
                        continue

                    cause = misconf.get("CauseMetadata") or {}
                    trivy_sev = misconf.get("Severity", "UNKNOWN").upper()

                    refs = list(misconf.get("References") or [])
                    primary = misconf.get("PrimaryURL")
                    if primary and primary not in refs:
                        refs.insert(0, primary)

                    check_id = misconf.get("ID") or misconf.get("AVDID")

                    # Message is the specific violation; Description is the
                    # generic rule text. Resolution is the fix guidance.
                    description = misconf.get("Message") or misconf.get(
                        "Description", "No description available"
                    )
                    resolution = misconf.get("Resolution")
                    if resolution:
                        description = f"{description} Resolution: {resolution}"

                    finding = self._create_finding(
                        vuln_type="IAC_MISCONFIGURATION",
                        severity=SEVERITY_MAP["trivy"].get(trivy_sev, "MEDIUM"),
                        confidence="HIGH",
                        file_path=target,
                        line_number=cause.get("StartLine"),
                        line_end=cause.get("EndLine"),
                        code_snippet=self._extract_cause_snippet(
                            cause.get("Code")
                        ),
                        title=f"[Trivy] {check_id or 'misconfiguration'}: "
                              f"{misconf.get('Title', 'Misconfiguration')}",
                        description=description,
                        rule_id=check_id,
                        references=refs[:10],
                        raw_scanner_output=misconf,
                    )
                    findings.append(finding)

                except Exception as e:
                    logger.error(
                        "Failed to parse Trivy misconfiguration",
                        extra={"error": str(e), "check_id": misconf.get("ID")},
                    )

            # Hardcoded secrets
            for secret in result.get("Secrets") or []:
                try:
                    trivy_sev = secret.get("Severity", "CRITICAL").upper()
                    rule_id = secret.get("RuleID")

                    finding = self._create_finding(
                        vuln_type="HARDCODED_SECRET",
                        severity=SEVERITY_MAP["trivy"].get(trivy_sev, "HIGH"),
                        confidence="HIGH",
                        file_path=target,
                        line_number=secret.get("StartLine"),
                        line_end=secret.get("EndLine"),
                        code_snippet=self._extract_cause_snippet(
                            secret.get("Code")
                        ),
                        title=f"[Trivy] {secret.get('Title', 'Hardcoded secret')}",
                        description=(
                            f"A hardcoded secret of category "
                            f"'{secret.get('Category', 'unknown')}' was detected "
                            f"by rule '{rule_id}'. Rotate the exposed credential "
                            f"and move it to a secrets manager."
                        ),
                        cwe_id="CWE-798",
                        rule_id=rule_id,
                        raw_scanner_output=secret,
                    )
                    findings.append(finding)

                except Exception as e:
                    logger.error(
                        "Failed to parse Trivy secret",
                        extra={"error": str(e), "rule_id": secret.get("RuleID")},
                    )

        logger.info(
            "Trivy parsing complete", extra={"finding_count": len(findings)}
        )
        return findings


class TrivyImageParser(TrivyParser):
    """Parses Trivy output from a container *image* scan.

    The JSON shape is identical to a filesystem scan, so all parsing logic
    is inherited. What differs is the meaning of the findings: these are
    CVEs in the image that will actually ship, including everything
    contributed by the base image, which no amount of source scanning will
    reveal.

    `scanner_source` stays "trivy" because that is the tool that produced
    the finding and the schema enumerates tools, not invocations. The
    distinction is carried by vuln_type instead.
    """

    default_vuln_type = "CONTAINER_CVE"


class CheckovParser(BaseParser):
    """Parses Checkov output in its native JSON format.

    Checkov JSON Structure:
        [] → array of check type results
        [].results.failed_checks[] → individual failed check findings
    """

    def __init__(self):
        super().__init__("checkov")

    def parse(self, file_path: str) -> list[dict]:
        logger.info("Parsing Checkov JSON output", extra={"file": file_path})
        findings = []

        with open(file_path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
            # Checkov may output an array or a single object
            checkov_data = json.loads(raw)
            if isinstance(checkov_data, dict):
                checkov_data = [checkov_data]

        for check_type_result in checkov_data:
            passed_checks = check_type_result.get("results", {}).get(
                "passed_checks", []
            )
            failed_checks = check_type_result.get("results", {}).get(
                "failed_checks", []
            )

            for check in failed_checks:
                try:
                    check_id = check.get("check_id", "unknown")
                    resource = check.get("resource", "unknown")
                    file_p = check.get("file_path", "unknown")
                    # Remove leading slashes from Checkov paths
                    if file_p.startswith("/"):
                        file_p = file_p[1:]

                    guideline = check.get("guideline", "")

                    finding = self._create_finding(
                        vuln_type="IAC_MISCONFIGURATION",
                        severity="HIGH",
                        confidence="HIGH",
                        file_path=file_p,
                        title=f"[Checkov] {check_id}: {check.get('check_name', 'Unknown check')}",
                        description=(
                            f"Infrastructure-as-Code misconfiguration detected "
                            f"in resource '{resource}'. "
                            f"Check: {check.get('check_name', 'N/A')}. "
                            f"This configuration violates security best practices "
                            f"and may expose the infrastructure to attacks."
                        ),
                        line_number=check.get("file_line_range", [None])[0],
                        line_end=(
                            check.get("file_line_range", [None, None])[1]
                            if len(check.get("file_line_range", [])) > 1
                            else None
                        ),
                        rule_id=check_id,
                        references=[guideline] if guideline else [],
                        raw_scanner_output=check,
                    )
                    findings.append(finding)

                except Exception as e:
                    logger.error(
                        "Failed to parse Checkov check",
                        extra={
                            "error": str(e),
                            "check_id": check.get("check_id"),
                        },
                    )

        logger.info(
            "Checkov parsing complete",
            extra={"finding_count": len(findings)},
        )
        return findings


class TrufflehogParser(BaseParser):
    """Parses TruffleHog output in JSON Lines (JSONL) format.

    TruffleHog outputs one JSON object per line, each representing a
    detected secret. The 'Verified' field indicates whether TruffleHog
    was able to confirm the secret is still active/valid.
    """

    # Fields in a TruffleHog record that carry the credential in clear text.
    # These must never reach the normalised output — the finding stores only
    # a masked form, and retaining the raw record would defeat that.
    _SECRET_FIELDS = ("Raw", "RawV2", "Redacted")

    def __init__(self):
        super().__init__("trufflehog")

    @classmethod
    def _redact_record(cls, record: dict) -> dict:
        """Return a copy of a TruffleHog record with secret values removed.

        Preserves everything useful for traceability (detector, source
        metadata, verification status) while stripping the credential
        itself, so the record is safe to persist alongside the finding.
        """
        safe = {
            k: v for k, v in record.items() if k not in cls._SECRET_FIELDS
        }
        safe["_redacted_fields"] = [
            k for k in cls._SECRET_FIELDS if k in record
        ]
        return safe

    def parse(self, file_path: str) -> list[dict]:
        logger.info(
            "Parsing TruffleHog JSONL output", extra={"file": file_path}
        )
        findings = []

        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    secret = json.loads(line)

                    # Determine severity based on verification
                    verified = secret.get("Verified", False)
                    severity = "CRITICAL" if verified else "HIGH"
                    confidence = "HIGH" if verified else "MEDIUM"

                    # Extract source metadata
                    source_meta = secret.get("SourceMetadata", {}).get(
                        "Data", {}
                    )
                    # TruffleHog may have different source types
                    file_info = source_meta.get(
                        "Filesystem", source_meta.get("Git", {})
                    )
                    source_file = "unknown"
                    line_number = None
                    if isinstance(file_info, dict):
                        source_file = file_info.get("file", "unknown")
                        line_number = file_info.get("line")

                    detector_name = secret.get("DetectorName", "unknown")
                    raw_secret = secret.get("Raw", "")
                    # Mask the secret for safe storage (show first 4 chars only)
                    masked = (
                        raw_secret[:4] + "****" if len(raw_secret) > 4 else "****"
                    )

                    finding = self._create_finding(
                        vuln_type="HARDCODED_SECRET",
                        severity=severity,
                        confidence=confidence,
                        file_path=source_file,
                        title=f"[TruffleHog] {detector_name} secret detected",
                        description=(
                            f"{'Verified' if verified else 'Potential'} "
                            f"{detector_name} credential detected. "
                            f"Masked value: {masked}. "
                            f"Hardcoded secrets in source code violate "
                            f"PCI-DSS Requirements 3.4.1 and 8.3.1. "
                            f"Move this credential to a secrets manager "
                            f"(e.g., AWS Secrets Manager) immediately."
                        ),
                        line_number=line_number,
                        cwe_id="CWE-798",
                        rule_id=f"trufflehog-{detector_name}",
                        raw_scanner_output=self._redact_record(secret),
                    )
                    findings.append(finding)

                except json.JSONDecodeError:
                    logger.warning(
                        "Skipping non-JSON line in TruffleHog output"
                    )
                except Exception as e:
                    logger.error(
                        "Failed to parse TruffleHog secret",
                        extra={"error": str(e)},
                    )

        logger.info(
            "TruffleHog parsing complete",
            extra={"finding_count": len(findings)},
        )
        return findings


class OwaspDCParser(BaseParser):
    """Parses OWASP Dependency-Check output in JSON format.

    DC JSON Structure:
        dependencies[] → scanned dependencies
        dependencies[].vulnerabilities[] → CVEs affecting the dependency
    """

    def __init__(self):
        super().__init__("owasp_dependency_check")

    def parse(self, file_path: str) -> list[dict]:
        logger.info(
            "Parsing OWASP Dependency-Check JSON output",
            extra={"file": file_path},
        )
        findings = []

        with open(file_path, "r", encoding="utf-8") as f:
            dc_data = json.load(f)

        for dep in dc_data.get("dependencies", []):
            dep_file = dep.get("filePath", dep.get("fileName", "unknown"))

            # Dependency-Check reports the component as "name:version"
            # (e.g. "PyYAML:5.3.1"), while Trivy reports just "PyYAML".
            # Keeping the version inline meant the same CVE in the same
            # package never matched across the two scanners, so dependency
            # findings could never cross-validate. Split them apart: the
            # schema has a dedicated field for the installed version.
            raw_component = dep.get("fileName", "unknown")
            package_name, _, detected_version = raw_component.partition(":")
            package_name = package_name.strip() or "unknown"
            detected_version = detected_version.strip() or None

            for vuln in dep.get("vulnerabilities", []):
                try:
                    cve_id = vuln.get("name")
                    description = vuln.get("description", "No description")

                    # Extract CVSS score (prefer v3, fallback to v2)
                    cvss_score = None
                    cvss_v3 = vuln.get("cvssv3")
                    cvss_v2 = vuln.get("cvssv2")
                    if cvss_v3:
                        cvss_score = cvss_v3.get("baseScore")
                    elif cvss_v2:
                        cvss_score = cvss_v2.get("score")

                    severity = cvss_to_severity(cvss_score)

                    # Extract CWE. Dependency-Check reports these already
                    # prefixed ("CWE-20"), so prepending unconditionally
                    # produced "CWE-CWE-20", which fails schema validation
                    # and silently dropped every finding this scanner made.
                    cwes = vuln.get("cwes", [])
                    cwe_id = normalise_cwe_id(cwes[0] if cwes else None)
                    vuln_type = CWE_TO_VULN_TYPE.get(
                        cwe_id, "DEPENDENCY_CVE"
                    )

                    # Build references
                    refs = []
                    for ref in vuln.get("references", []):
                        url = ref.get("url")
                        if url:
                            refs.append(url)
                    if cve_id and cve_id.startswith("CVE-"):
                        refs.insert(
                            0,
                            f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        )

                    finding = self._create_finding(
                        vuln_type=vuln_type,
                        severity=severity,
                        confidence="HIGH",
                        file_path=dep_file,
                        title=f"[OWASP-DC] {cve_id or 'Unknown'} in {package_name}",
                        description=description,
                        cve_id=(
                            cve_id if cve_id and cve_id.startswith("CVE-")
                            else None
                        ),
                        cwe_id=cwe_id,
                        cvss_score=cvss_score,
                        affected_component=package_name,
                        installed_version=detected_version,
                        references=refs[:10],
                        raw_scanner_output=vuln,
                    )
                    findings.append(finding)

                except Exception as e:
                    logger.error(
                        "Failed to parse OWASP-DC vulnerability",
                        extra={
                            "error": str(e),
                            "cve": vuln.get("name"),
                        },
                    )

        logger.info(
            "OWASP-DC parsing complete",
            extra={"finding_count": len(findings)},
        )
        return findings


# Parser registry: maps scanner name to parser class
PARSER_REGISTRY: dict[str, type[BaseParser]] = {
    "semgrep": SemgrepParser,
    "trivy": TrivyParser,
    "trivy_image": TrivyImageParser,
    "checkov": CheckovParser,
    "trufflehog": TrufflehogParser,
    "owasp_dependency_check": OwaspDCParser,
}

# Expected output filenames from each scanner.
#
# "trivy_image" is a second pass by the same tool against a built container
# image rather than the source tree. The two are kept separate because they
# answer different questions — "are my declared dependencies vulnerable" and
# "is the image I am about to ship vulnerable" — and because the base image
# contributes CVEs that appear nowhere in the repository.
SCANNER_OUTPUT_FILES = {
    "semgrep": "semgrep-results.sarif",
    "trivy": "trivy-results.json",
    "trivy_image": "trivy-image-results.json",
    "checkov": "results_json.json",
    "trufflehog": "trufflehog-results.json",
    "owasp_dependency_check": "dependency-check-report.json",
}


def load_schema() -> dict:
    """Load the FinVault normalised finding JSON schema."""
    schema_path = Path(__file__).parent / "schema.json"
    with open(schema_path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate_finding(finding: dict, schema: dict) -> bool:
    """Validate a single normalised finding against the JSON schema.

    Returns True if valid, False if validation fails.
    Logs validation errors for debugging.
    """
    try:
        validate(instance=finding, schema=schema)
        return True
    except ValidationError as e:
        logger.warning(
            "Finding failed schema validation",
            extra={
                "finding_id": finding.get("finding_id"),
                "error": str(e.message),
                "path": str(e.path),
            },
        )
        return False


def normalise_scanner_output(
    scanner_name: str,
    output_file: str,
    schema: Optional[dict] = None,
) -> list[dict]:
    """Normalise output from a single scanner.

    Args:
        scanner_name: Name of the scanner (must be in PARSER_REGISTRY)
        output_file: Path to the scanner's output file
        schema: Optional JSON schema for validation

    Returns:
        List of normalised, validated finding dictionaries

    Raises:
        ValueError: If scanner_name is not recognised
        FileNotFoundError: If output_file does not exist
    """
    if scanner_name not in PARSER_REGISTRY:
        raise ValueError(
            f"Unknown scanner: {scanner_name}. "
            f"Supported: {list(PARSER_REGISTRY.keys())}"
        )

    if not os.path.exists(output_file):
        raise FileNotFoundError(
            f"Scanner output not found: {output_file}"
        )

    parser = PARSER_REGISTRY[scanner_name]()
    findings = parser.parse(output_file)

    # Validate against schema if provided
    if schema:
        valid_findings = []
        for finding in findings:
            if validate_finding(finding, schema):
                valid_findings.append(finding)
        logger.info(
            f"Schema validation: {len(valid_findings)}/{len(findings)} valid",
            extra={"scanner": scanner_name},
        )
        return valid_findings

    return findings


def normalise_all(
    output_dir: str,
    result_file: str = "finvault_normalised_results.json",
    validate_schema: bool = True,
) -> dict:
    """Normalise output from all scanners found in the output directory.

    This is the main orchestration function. It:
    1. Scans the output directory for known scanner output files
    2. Parses each file using the appropriate scanner parser
    3. Validates each finding against the JSON schema
    4. Writes all normalised findings to a single JSON file

    Args:
        output_dir: Directory containing scanner output files
        result_file: Output filename for normalised results
        validate_schema: Whether to validate findings against schema

    Returns:
        Dictionary with 'findings' list and 'metadata' summary
    """
    schema = load_schema() if validate_schema else None
    all_findings = []
    scanner_stats = {}

    for scanner_name, output_filename in SCANNER_OUTPUT_FILES.items():
        output_path = os.path.join(output_dir, output_filename)
        if os.path.exists(output_path):
            logger.info(
                f"Found {scanner_name} output",
                extra={"path": output_path},
            )
            try:
                findings = normalise_scanner_output(
                    scanner_name, output_path, schema
                )
                all_findings.extend(findings)
                scanner_stats[scanner_name] = len(findings)
            except Exception as e:
                logger.error(
                    f"Failed to normalise {scanner_name} output",
                    extra={"error": str(e)},
                )
                scanner_stats[scanner_name] = -1  # Error indicator
        else:
            logger.warning(
                f"Scanner output not found: {output_filename}",
                extra={"scanner": scanner_name},
            )
            scanner_stats[scanner_name] = 0

    # Build result document
    result = {
        "metadata": {
            "finvault_version": "1.0.0",
            "schema_version": "1.0.0",
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "total_findings": len(all_findings),
            "scanner_stats": scanner_stats,
            "severity_counts": {
                "CRITICAL": sum(
                    1 for f in all_findings if f["severity"] == "CRITICAL"
                ),
                "HIGH": sum(
                    1 for f in all_findings if f["severity"] == "HIGH"
                ),
                "MEDIUM": sum(
                    1 for f in all_findings if f["severity"] == "MEDIUM"
                ),
                "LOW": sum(
                    1 for f in all_findings if f["severity"] == "LOW"
                ),
                "INFO": sum(
                    1 for f in all_findings if f["severity"] == "INFO"
                ),
            },
        },
        "findings": all_findings,
    }

    # Write output
    result_path = os.path.join(output_dir, result_file)
    with open(result_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    logger.info(
        "Normalisation complete",
        extra={
            "total_findings": len(all_findings),
            "output_file": result_path,
            "scanner_stats": scanner_stats,
        },
    )

    return result


@click.command()
@click.option(
    "--output-dir", "-o",
    required=True,
    help="Directory containing scanner output files",
)
@click.option(
    "--result-file", "-r",
    default="finvault_normalised_results.json",
    help="Output filename for normalised results",
)
@click.option(
    "--validate/--no-validate",
    default=True,
    help="Validate findings against JSON schema",
)
@click.option(
    "--scanner", "-s",
    multiple=True,
    help="Specific scanner(s) to normalise (default: all found)",
)
@click.option(
    "--verbose", "-v",
    is_flag=True,
    help="Enable verbose (DEBUG) logging",
)
def main(output_dir, result_file, validate, scanner, verbose):
    """FinVault Scanner Normalisation Layer.

    Transforms raw output from security scanners (Semgrep, Trivy, Checkov,
    TruffleHog, OWASP Dependency-Check) into a unified JSON format.

    Example:
        python normalise_results.py -o ./scanner-output/ -v
    """
    if verbose:
        logger.setLevel(logging.DEBUG)

    logger.info("Starting FinVault normalisation", extra={"output_dir": output_dir})

    if not os.path.isdir(output_dir):
        logger.error(f"Output directory not found: {output_dir}")
        sys.exit(1)

    result = normalise_all(
        output_dir=output_dir,
        result_file=result_file,
        validate_schema=validate,
    )

    # Print summary to stdout
    meta = result["metadata"]
    click.echo("\n" + "=" * 60)
    click.echo("  FinVault - Normalisation Summary")
    click.echo("=" * 60)
    click.echo(f"  Total Findings:  {meta['total_findings']}")
    click.echo(f"  Critical:        {meta['severity_counts']['CRITICAL']}")
    click.echo(f"  High:            {meta['severity_counts']['HIGH']}")
    click.echo(f"  Medium:          {meta['severity_counts']['MEDIUM']}")
    click.echo(f"  Low:             {meta['severity_counts']['LOW']}")
    click.echo(f"  Info:            {meta['severity_counts']['INFO']}")
    click.echo("-" * 60)
    for scanner_name, count in meta["scanner_stats"].items():
        status = f"{count} findings" if count >= 0 else "ERROR"
        click.echo(f"  {scanner_name:30s} {status}")
    click.echo("=" * 60 + "\n")


if __name__ == "__main__":
    main()
