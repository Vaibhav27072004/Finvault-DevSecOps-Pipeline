#!/usr/bin/env python3
"""Maps findings to the PCI-DSS v4.0 requirements they violate.

The result is a per-requirement compliance summary rather than a
count of findings by severity.

Why this exists:
    A payment-sector audit does not ask "how many HIGH findings are there".
    It asks "which requirements are we failing, and where is the evidence".
    Severity alone cannot answer that. This module turns a finding into a
    statement about a specific control.

Scope and honesty about it:
    These mappings are *indicative*, derived from the stated intent of each
    requirement. A formal compliance determination is the job of a Qualified
    Security Assessor (QSA) and depends on cardholder-data scope, network
    segmentation and compensating controls that a code scanner cannot see.
    What this module provides is a defensible starting point that directs
    an auditor to the relevant control, not a certification.

Reference:
    PCI-DSS v4.0, published March 2022 by the PCI Security Standards Council.
"""

from typing import Optional


# PCI-DSS v4.0 requirement catalogue
# Only the requirements a source-code / IaC / dependency scanner can speak
# to are listed. Requirements covering physical security, personnel policy
# and network architecture are deliberately absent — a scanner has nothing
# useful to say about them, and claiming otherwise would be misleading.

# Each entry carries two pieces of explanatory text beyond the title:
#
#   requires     — what the control obliges the organisation to do, in
#                  plain words rather than standards language.
#   scanner_view — what this pipeline can actually observe about it, and
#                  why a finding of a given kind is evidence against this
#                  requirement. This field is also where the limits of a
#                  code scanner are stated, so a reader is not left to
#                  assume the mapping is stronger than it is.
#
# Both are shown to the reviewer alongside the findings, because a
# requirement number on its own tells a developer nothing about what to
# change or why it matters.

PCI_DSS_REQUIREMENTS = {
    # --- Requirement 2: secure configurations ---
    "2.2.1": {
        "title": "Configuration standards are developed and applied",
        "goal": "Build and Maintain a Secure Network and Systems",
        "requires":
            "Every system component is configured to a documented standard "
            "that covers all known security vulnerabilities and follows an "
            "industry-accepted hardening guide.",
        "scanner_view":
            "Infrastructure-as-code is the configuration standard in a "
            "modern deployment, so Terraform, Dockerfile and Kubernetes "
            "misconfigurations are direct evidence here. A permissive "
            "security group or a container running as root is a hardening "
            "standard that was never applied. What the scanner cannot see "
            "is configuration applied outside version control.",
    },
    "2.2.2": {
        "title": "Vendor default accounts are managed or removed",
        "goal": "Build and Maintain a Secure Network and Systems",
        "requires":
            "Vendor default accounts are removed or disabled before a "
            "system goes live. Where one must be kept, its default "
            "password is changed.",
        "scanner_view":
            "Default and sample credentials left in configuration files, "
            "compose files or seed scripts are what a scanner can catch. "
            "Accounts created by an installer on a running host are "
            "outside its view.",
    },
    "2.2.6": {
        "title": "System security parameters prevent misuse",
        "goal": "Build and Maintain a Secure Network and Systems",
        "requires":
            "Security parameters are set so that a component cannot be "
            "misused — debug interfaces closed, unsafe defaults overridden, "
            "unnecessary services switched off.",
        "scanner_view":
            "Debug mode left enabled, permissive CORS, disabled TLS "
            "verification and similar settings in code or IaC are the "
            "evidence this pipeline contributes.",
    },

    # --- Requirement 3: protect stored account data ---
    "3.5.1": {
        "title": "Primary Account Number is rendered unreadable wherever stored",
        "goal": "Protect Stored Account Data",
        "requires":
            "Anywhere a PAN is stored it must be unreadable — through a "
            "one-way hash of the whole PAN, truncation, a token, or strong "
            "cryptography with proper key management.",
        "scanner_view":
            "A scanner can find card numbers written to logs, held in "
            "plaintext fields, or returned in responses, and weak or "
            "absent encryption around them. It cannot confirm that a "
            "given column actually holds a PAN, so a reviewer must judge "
            "whether the data in question is in scope.",
    },
    "3.6.1": {
        "title": "Cryptographic keys protecting account data are secured",
        "goal": "Protect Stored Account Data",
        "requires":
            "Keys that protect stored account data are themselves "
            "protected against disclosure and misuse, and held in as few "
            "places and forms as possible.",
        "scanner_view":
            "A key committed to the repository is the clearest possible "
            "failure of this control, and secret scanning finds exactly "
            "that. Every hard-coded key, token or certificate here is a "
            "key stored in the least protected place available.",
    },
    "3.7.1": {
        "title": "Key management procedures govern key generation and storage",
        "goal": "Protect Stored Account Data",
        "requires":
            "Documented procedures govern how cryptographic keys are "
            "generated, distributed, stored, rotated and retired, and "
            "generation produces strong keys.",
        "scanner_view":
            "Keys generated with a predictable source, undersized key "
            "lengths, and keys checked into source control are visible in "
            "code. The procedural half of this requirement is not "
            "something a scanner can assess.",
    },

    # --- Requirement 4: protect data in transit ---
    "4.2.1": {
        "title": "Strong cryptography protects account data during transmission",
        "goal": "Protect Cardholder Data in Transit",
        "requires":
            "Account data sent across open or public networks is protected "
            "with strong cryptography and current protocol versions, and "
            "certificates are validated.",
        "scanner_view":
            "Plain HTTP endpoints, disabled certificate verification, and "
            "pinned-down obsolete TLS versions appear in code and IaC. "
            "Whether a particular channel actually carries cardholder data "
            "is a scope question the reviewer answers.",
    },

    # --- Requirement 6: secure development ---
    "6.2.3": {
        "title": "Bespoke and custom software is reviewed before release",
        "goal": "Develop and Maintain Secure Systems and Software",
        "requires":
            "Custom software is reviewed before it reaches production, by "
            "someone other than the author or by an automated tool, and "
            "the issues found are corrected before release.",
        "scanner_view":
            "This pipeline is itself part of the evidence for this "
            "control: it is the automated review, and the gate is what "
            "makes correction-before-release more than an intention. An "
            "open finding here is a review result that has not yet been "
            "acted on.",
    },
    "6.2.4": {
        "title": "Software engineering techniques prevent common software attacks",
        "goal": "Develop and Maintain Secure Systems and Software",
        "requires":
            "Developers use techniques that prevent the common attack "
            "classes — injection, broken access control, cross-site "
            "scripting, insecure deserialisation and the rest — rather "
            "than relying on testing to catch them afterwards.",
        "scanner_view":
            "This is the requirement most static analysis findings speak "
            "to. SQL injection, command injection, XSS, path traversal "
            "and unsafe deserialisation in application code each show a "
            "place where the preventive technique was not used.",
    },
    "6.3.1": {
        "title": "Security vulnerabilities are identified and managed",
        "goal": "Develop and Maintain Secure Systems and Software",
        "requires":
            "New vulnerabilities are identified from recognised sources, "
            "assigned a risk ranking, and tracked to resolution.",
        "scanner_view":
            "Dependency and container scanning against CVE feeds is the "
            "identification half. The triage state recorded against each "
            "finding is the management half — which is why a dismissed "
            "finding still counts as handled here, while an untouched one "
            "does not.",
    },
    "6.3.3": {
        "title": "System components are protected from known vulnerabilities",
        "goal": "Develop and Maintain Secure Systems and Software",
        "requires":
            "Components carry the applicable security patches. Critical "
            "and high-severity patches are applied within a month of "
            "release; others on a defined schedule.",
        "scanner_view":
            "Every dependency and container CVE with a fixed version "
            "available is an unapplied patch. Where the finding names a "
            "fixed version, the remediation is the upgrade itself.",
    },
    "6.4.1": {
        "title": "Public-facing web applications are protected against attacks",
        "goal": "Develop and Maintain Secure Systems and Software",
        "requires":
            "Public-facing web applications are protected either by "
            "regular review against application attacks or by a control "
            "that detects and prevents web attacks in front of them.",
        "scanner_view":
            "Web-layer weaknesses — XSS, CSRF, open redirect, SSRF — are "
            "what this pipeline contributes. Whether the application is "
            "in fact public-facing, and whether a WAF sits in front of "
            "it, are deployment facts a scanner does not hold.",
    },
    "6.5.1": {
        "title": "Changes to production follow a controlled process",
        "goal": "Develop and Maintain Secure Systems and Software",
        "requires":
            "Production changes follow a documented process covering "
            "reason, approval, testing and the ability to back the change "
            "out.",
        "scanner_view":
            "The gate decision is the testable part: a change that would "
            "block cannot proceed unreviewed. The approval and rollback "
            "elements live in the change process, not in the code.",
    },

    # --- Requirement 7: restrict access by need to know ---
    "7.2.1": {
        "title": "An access control model restricts access by business need",
        "goal": "Implement Strong Access Control Measures",
        "requires":
            "An access control model is defined that grants access only "
            "according to business need-to-know, and it covers every "
            "component in scope.",
        "scanner_view":
            "Over-broad IAM policies, wildcard permissions, publicly "
            "readable storage and open security groups in IaC are the "
            "model as actually deployed. Those are the findings mapped "
            "here.",
    },
    "7.2.2": {
        "title": "Access is assigned based on job classification and least privilege",
        "goal": "Implement Strong Access Control Measures",
        "requires":
            "Each account receives the least privilege needed for its "
            "role, and nothing beyond it.",
        "scanner_view":
            "Privileged containers, roles granting administrative rights, "
            "and application-level authorisation gaps such as insecure "
            "direct object references are the observable breaches of "
            "least privilege.",
    },

    # --- Requirement 8: authenticate access ---
    "8.3.1": {
        "title": "Strong authentication is required for all access",
        "goal": "Implement Strong Access Control Measures",
        "requires":
            "Access to system components is authenticated with at least "
            "one factor, and authentication cannot be bypassed.",
        "scanner_view":
            "Missing authentication checks on routes, endpoints reachable "
            "without a session, and weak or absent credential validation "
            "in code are the evidence a scanner can supply.",
    },
    "8.3.2": {
        "title": "Authentication factors are protected with strong cryptography",
        "goal": "Implement Strong Access Control Measures",
        "requires":
            "Passwords and other authentication factors are unreadable "
            "both in storage and in transit, using strong cryptography.",
        "scanner_view":
            "Weak or broken hash functions used on passwords, credentials "
            "stored in reversible form, and factors transmitted without "
            "encryption are all visible in source.",
    },
    "8.6.1": {
        "title": "Application and system account use is managed",
        "goal": "Implement Strong Access Control Measures",
        "requires":
            "Accounts used by applications and systems are managed: their "
            "use is restricted to what the application needs, and "
            "interactive use is controlled.",
        "scanner_view":
            "Service credentials embedded in application code or "
            "configuration are unmanaged by definition — nobody can "
            "rotate or revoke what is compiled into a release.",
    },
    "8.6.2": {
        "title": "Passwords for application accounts are not hard-coded",
        "goal": "Implement Strong Access Control Measures",
        "requires":
            "Passwords and passphrases for application and system "
            "accounts are not hard-coded in scripts, configuration files, "
            "property files or source code.",
        "scanner_view":
            "This is the requirement secret scanning maps to most "
            "directly. A credential in the repository is an unambiguous "
            "violation, and remains one after the line is deleted, "
            "because the value stays in version history until it is "
            "rotated.",
    },

    # --- Requirement 10: logging and monitoring ---
    "10.2.1": {
        "title": "Audit logs capture all access to system components",
        "goal": "Regularly Monitor and Test Networks",
        "requires":
            "Audit logs are enabled and active across system components, "
            "and record access to cardholder data and administrative "
            "actions.",
        "scanner_view":
            "Disabled logging in IaC, and code paths that handle "
            "sensitive operations without an audit trail, are what the "
            "scanner can point at. Whether the logs are reviewed is "
            "outside its reach.",
    },
    "10.3.2": {
        "title": "Audit logs are protected from unauthorised modification",
        "goal": "Regularly Monitor and Test Networks",
        "requires":
            "Log files are protected so that they cannot be altered by "
            "the people whose actions they record.",
        "scanner_view":
            "Log storage without write protection or retention settings "
            "in IaC is observable. Operational access control over the "
            "log store is not.",
    },

    # --- Requirement 11: test security regularly ---
    "11.3.1": {
        "title": "Internal vulnerability scans are performed regularly",
        "goal": "Regularly Monitor and Test Networks",
        "requires":
            "Internal vulnerability scans run at least quarterly and "
            "after any significant change, high-risk findings are "
            "resolved, and rescans confirm the fix.",
        "scanner_view":
            "A pipeline that scans on every push exceeds the quarterly "
            "cadence this requirement sets, and the scan history is the "
            "evidence. The open findings listed here are what the most "
            "recent scan returned and has not yet seen resolved.",
    },
}


# CWE to PCI-DSS requirement mapping
# A single weakness often implicates several requirements. Hard-coded
# credentials, for example, violate the application-account rules in
# Requirement 8 *and* the key-protection rules in Requirement 3.

CWE_TO_PCI_DSS = {
    # --- Injection and input handling: Req 6.2.4 is the anchor ---
    "CWE-89": ["6.2.4", "6.3.1"],            # SQL injection
    "CWE-79": ["6.2.4", "6.4.1"],            # Cross-site scripting
    "CWE-20": ["6.2.4"],                      # Improper input validation
    "CWE-22": ["6.2.4", "7.2.1"],            # Path traversal
    "CWE-502": ["6.2.4"],                     # Insecure deserialization
    "CWE-611": ["6.2.4"],                     # XXE
    "CWE-150": ["6.2.4"],                     # Escape sequence handling
    "CWE-1336": ["6.2.4"],                    # Template injection
    "CWE-693": ["6.2.4"],                     # Protection mechanism failure

    # --- Credentials and secrets ---
    "CWE-798": ["8.6.2", "8.6.1", "3.6.1", "2.2.2"],  # Hard-coded credentials
    "CWE-522": ["8.3.1", "3.6.1"],            # Insufficiently protected creds
    "CWE-256": ["8.3.2"],                     # Plaintext credential storage

    "CWE-328": ["3.5.1", "8.3.2", "4.2.1"],  # Weak / reversible hash
    "CWE-327": ["3.5.1", "4.2.1"],            # Broken crypto algorithm
    "CWE-311": ["3.5.1", "4.2.1"],            # Missing encryption
    "CWE-295": ["4.2.1"],                     # Improper certificate validation
    "CWE-345": ["6.2.4", "4.2.1"],           # Insufficient authenticity check

    # --- Access control and privilege ---
    "CWE-284": ["7.2.1", "7.2.2"],           # Improper access control
    "CWE-863": ["7.2.1", "7.2.2"],           # Incorrect authorization
    "CWE-732": ["7.2.1", "3.6.1"],           # Incorrect permission assignment
    "CWE-250": ["7.2.2", "2.2.6"],           # Unnecessary privileges
    "CWE-269": ["7.2.2"],                     # Improper privilege management

    # --- Information exposure ---
    "CWE-200": ["3.5.1"],                     # Information exposure
    "CWE-203": ["3.5.1"],                     # Observable discrepancy
    "CWE-524": ["3.5.1"],                     # Sensitive data in cache
    "CWE-539": ["3.5.1"],                     # Sensitive data in cookies
    "CWE-377": ["3.5.1"],                     # Insecure temporary file

    "CWE-778": ["10.2.1"],                    # Insufficient logging
    "CWE-117": ["10.3.2"],                    # Improper log output neutralization

    # --- Configuration and supply chain ---
    "CWE-1188": ["2.2.1"],                    # Insecure default initialization
    "CWE-1104": ["6.3.3"],                    # Unmaintained components
    "CWE-1035": ["6.3.3"],                    # Vulnerable third-party component

    # --- Memory safety and correctness in dependencies ---
    # These reach FinVault almost exclusively via dependency CVEs, so the
    # controlling requirement is "patch known vulnerabilities", not the
    # specific weakness class.
    "CWE-476": ["6.3.3"],
    "CWE-193": ["6.3.3"],
    "CWE-843": ["6.3.3"],
    "CWE-405": ["6.3.3"],
    "CWE-459": ["6.3.3"],
    "CWE-670": ["6.3.3"],
    "CWE-754": ["6.3.3"],
}


# Vulnerability type fallback
# Every normalised finding carries a vuln_type even when no CWE could be
# determined, so this guarantees a mapping for all findings.

VULN_TYPE_TO_PCI_DSS = {
    "SQL_INJECTION": ["6.2.4", "6.3.1"],
    "XSS": ["6.2.4", "6.4.1"],
    "IDOR": ["7.2.1", "7.2.2"],
    "HARDCODED_SECRET": ["8.6.2", "8.6.1", "3.6.1"],
    "PATH_TRAVERSAL": ["6.2.4", "7.2.1"],
    "CRYPTO_WEAKNESS": ["3.5.1", "4.2.1", "8.3.2"],
    "DEPENDENCY_CVE": ["6.3.3", "11.3.1"],
    "CONTAINER_CVE": ["6.3.3", "11.3.1"],
    "IAC_MISCONFIGURATION": ["2.2.1", "2.2.6"],
    "INSECURE_DESERIALIZATION": ["6.2.4"],
    "COMMAND_INJECTION": ["6.2.4"],
    "SSRF": ["6.2.4"],
    "OPEN_REDIRECT": ["6.2.4", "6.4.1"],
    "WEAK_AUTHENTICATION": ["8.3.1", "8.3.2"],
    "SENSITIVE_DATA_EXPOSURE": ["3.5.1"],
    "MISSING_ENCRYPTION": ["3.5.1", "4.2.1"],
    "EXCESSIVE_PERMISSIONS": ["7.2.1", "7.2.2"],
    "LOGGING_FAILURE": ["10.2.1"],
    "OTHER": ["6.3.1"],
}


# Check-id overrides
# A handful of IaC checks map more precisely than their CWE would suggest.

CHECK_ID_TO_PCI_DSS = {
    # Public exposure of data stores is an access-control failure first
    "CKV_AWS_17": ["7.2.1"],                                     # RDS public
    "AVD-AWS-0180": ["7.2.1"],                                   # RDS public
    "CKV_AWS_18": ["10.2.1"],                                    # S3 logging
    "AVD-AWS-0017": ["10.2.1"],                                  # Log encryption
    "CKV_AWS_19": ["3.5.1"],                                     # S3 encryption
    "AVD-AWS-0088": ["3.5.1"],                                   # S3 encryption
    "AVD-AWS-0080": ["3.5.1"],                                   # RDS encryption
    "CKV_AWS_16": ["3.5.1"],                                     # RDS at rest
    "CKV_DOCKER_3": ["7.2.2", "2.2.6"],                          # Runs as root
    "DS002": ["7.2.2", "2.2.6"],                                 # Runs as root
}


def map_finding_to_requirements(finding: dict) -> list[str]:
    """Return the PCI-DSS requirement ids a finding implicates.

    Resolution order, most specific first:
        1. An explicit check-ID override (IaC checks with a precise control)
        2. The finding's CWE
        3. The finding's normalised vulnerability type

    Args:
        finding: A normalised finding dictionary

    Returns:
        Sorted list of requirement ids, empty only if the finding carries
        neither a recognised type nor a CWE
    """
    requirements: list[str] = []

    rule_id = finding.get("rule_id")
    if rule_id and rule_id in CHECK_ID_TO_PCI_DSS:
        requirements.extend(CHECK_ID_TO_PCI_DSS[rule_id])

    cwe_id = finding.get("cwe_id")
    if cwe_id and cwe_id in CWE_TO_PCI_DSS:
        requirements.extend(CWE_TO_PCI_DSS[cwe_id])

    if not requirements:
        vuln_type = finding.get("vuln_type", "OTHER")
        requirements.extend(VULN_TYPE_TO_PCI_DSS.get(vuln_type, []))

    # De-duplicate while keeping only requirements we can actually describe
    seen = []
    for req in requirements:
        if req in PCI_DSS_REQUIREMENTS and req not in seen:
            seen.append(req)

    return sorted(seen)


def enrich_findings_with_compliance(findings: list[dict]) -> list[dict]:
    """Attach PCI-DSS requirement mappings to every finding in place.

    Populates both `pci_dss_requirements` (the flat list the schema
    declares) and `compliance_frameworks` (the extensible form, so other
    frameworks such as SOC 2 or ISO 27001 can be added without a schema
    change).
    """
    for finding in findings:
        requirements = map_finding_to_requirements(finding)
        finding["pci_dss_requirements"] = requirements
        frameworks = finding.get("compliance_frameworks") or {}
        if requirements:
            frameworks["PCI-DSS-v4.0"] = requirements
        finding["compliance_frameworks"] = frameworks
    return findings


def compute_compliance_summary(findings: list[dict]) -> dict:
    """Summarise which PCI-DSS requirements the scanned code is failing.

    The compliance score is the share of in-scope requirements with no
    violating finding. It is a progress indicator for engineering, not an
    assessment outcome — see the module docstring.

    Args:
        findings: Normalised findings, ideally already enriched

    Returns:
        Dictionary with per-requirement violation detail and a headline score
    """
    violations: dict[str, dict] = {}

    for finding in findings:
        requirements = finding.get("pci_dss_requirements")
        if requirements is None:
            requirements = map_finding_to_requirements(finding)

        for req in requirements:
            entry = violations.setdefault(
                req,
                {
                    "requirement": req,
                    "title": PCI_DSS_REQUIREMENTS[req]["title"],
                    "goal": PCI_DSS_REQUIREMENTS[req]["goal"],
                    "finding_count": 0,
                    "highest_severity": "INFO",
                    "severity_counts": {},
                },
            )
            entry["finding_count"] += 1

            severity = (finding.get("severity") or "INFO").upper()
            entry["severity_counts"][severity] = (
                entry["severity_counts"].get(severity, 0) + 1
            )
            if _severity_rank(severity) > _severity_rank(entry["highest_severity"]):
                entry["highest_severity"] = severity

    total_in_scope = len(PCI_DSS_REQUIREMENTS)
    failing = len(violations)
    passing = total_in_scope - failing
    score = round((passing / total_in_scope) * 100, 1) if total_in_scope else 0.0

    # Order the report by how badly each requirement is failing
    ordered = sorted(
        violations.values(),
        key=lambda v: (-_severity_rank(v["highest_severity"]), -v["finding_count"]),
    )

    return {
        "framework": "PCI-DSS v4.0",
        "requirements_in_scope": total_in_scope,
        "requirements_failing": failing,
        "requirements_passing": passing,
        "compliance_score": score,
        "violations": ordered,
        "disclaimer": (
            "Indicative mapping for engineering triage. A formal PCI-DSS "
            "assessment requires a Qualified Security Assessor and depends "
            "on cardholder-data scope and compensating controls that a code "
            "scanner cannot observe."
        ),
    }


_SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


def _severity_rank(severity: Optional[str]) -> int:
    """Return a numeric rank for severity comparison."""
    return _SEVERITY_ORDER.get((severity or "INFO").upper(), 0)
