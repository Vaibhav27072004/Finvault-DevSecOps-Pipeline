#!/usr/bin/env python3
"""Writes the HTML and Markdown vulnerability reports.

Both are generated from the aggregated results, enriched with CWE
codes and severity classifications.

Input:      finvault_aggregated_report.json
Output:     finvault_vulnerability_report.html
            finvault_vulnerability_report.md
"""

import json
import logging
import sys
import os
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter
from typing import Optional

import click
from pythonjsonlogger import jsonlogger


logger = logging.getLogger("finvault.report")
log_handler = logging.StreamHandler(sys.stdout)
formatter = jsonlogger.JsonFormatter(
    fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z"
)
log_handler.setFormatter(formatter)
logger.addHandler(log_handler)
logger.setLevel(logging.INFO)


# CWE enrichment database
# Maps CWE IDs to full names and descriptions for the report.

CWE_DATABASE = {
    "CWE-22": {
        "name": "Path Traversal",
        "description": "Improper Limitation of a Pathname to a Restricted Directory",
        "category": "Input Validation",
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "description": "Improper Neutralization of Input During Web Page Generation",
        "category": "Input Validation",
    },
    "CWE-89": {
        "name": "SQL Injection",
        "description": "Improper Neutralization of Special Elements used in an SQL Command",
        "category": "Input Validation",
    },
    "CWE-200": {
        "name": "Information Exposure",
        "description": "Exposure of Sensitive Information to an Unauthorized Actor",
        "category": "Information Disclosure",
    },
    "CWE-284": {
        "name": "Improper Access Control",
        "description": "The software does not restrict or incorrectly restricts access to a resource",
        "category": "Access Control",
    },
    "CWE-311": {
        "name": "Missing Encryption",
        "description": "Missing Encryption of Sensitive Data",
        "category": "Cryptography",
    },
    "CWE-328": {
        "name": "Weak Hash (Reversible One-Way Hash)",
        "description": "Use of Weak Hash - the software uses a hashing algorithm that produces a hash value that can be reversed",
        "category": "Cryptography",
    },
    "CWE-502": {
        "name": "Deserialization of Untrusted Data",
        "description": "The application deserializes untrusted data without sufficiently verifying it is valid",
        "category": "Data Integrity",
    },
    "CWE-732": {
        "name": "Incorrect Permission Assignment",
        "description": "Incorrect Permission Assignment for Critical Resource",
        "category": "Access Control",
    },
    "CWE-798": {
        "name": "Hardcoded Credentials",
        "description": "Use of Hard-coded Credentials in source code",
        "category": "Authentication",
    },
}

# Checkov check-id to CWE mapping
# Maps Checkov check IDs to CWE codes for IaC findings.

CHECKOV_TO_CWE = {
    # Terraform - AWS
    "CKV_AWS_17": "CWE-284",     # RDS publicly accessible
    "CKV_AWS_18": "CWE-311",     # S3 bucket access logging
    "CKV_AWS_19": "CWE-311",     # S3 bucket encryption
    "CKV_AWS_21": "CWE-311",     # S3 bucket versioning
    "CKV_AWS_23": "CWE-284",     # Security group description
    "CKV_AWS_24": "CWE-284",     # SSH open to world
    "CKV_AWS_25": "CWE-284",     # RDP open to world
    "CKV_AWS_145": "CWE-311",    # S3 KMS encryption
    "CKV_AWS_157": "CWE-311",    # RDS encryption
    "CKV_AWS_260": "CWE-284",    # Security group ingress open
    "CKV_AWS_16": "CWE-311",     # RDS encryption at rest
    # Dockerfile
    "CKV_DOCKER_2": "CWE-693",   # No healthcheck
    "CKV_DOCKER_3": "CWE-250",   # No user (runs as root)
    # TruffleHog detectors
    "AWS": "CWE-798",
    "PrivateKey": "CWE-798",
    "GenericSecret": "CWE-798",
}

# Trivy check-id to CWE mapping
# Trivy reports IaC and Dockerfile misconfigurations with its own AVD
# (Aqua Vulnerability Database) identifiers rather than CWE codes. Without
# this map every Trivy misconfiguration renders as "Uncategorized".

TRIVY_TO_CWE = {
    # Dockerfile security checks
    "DS001": "CWE-1104",   # ':latest' tag used
    "DS002": "CWE-250",    # Image user should not be 'root'
    "DS004": "CWE-250",    # Privileged ports
    "DS005": "CWE-1104",   # ADD instead of COPY
    "DS013": "CWE-250",    # Missing USER
    "DS026": "CWE-693",    # No HEALTHCHECK
    # Terraform - AWS (AVD identifiers)
    "AVD-AWS-0017": "CWE-778",   # CloudWatch log group not encrypted
    "AVD-AWS-0080": "CWE-311",   # RDS encryption not enabled
    "AVD-AWS-0086": "CWE-284",   # S3 access block should block public ACL
    "AVD-AWS-0087": "CWE-284",   # S3 block public policy
    "AVD-AWS-0088": "CWE-311",   # S3 bucket encryption
    "AVD-AWS-0091": "CWE-284",   # S3 block public ACLs
    "AVD-AWS-0092": "CWE-284",   # S3 bucket publicly accessible
    "AVD-AWS-0093": "CWE-284",   # S3 restrict public buckets
    "AVD-AWS-0104": "CWE-284",   # Egress security group rule open
    "AVD-AWS-0107": "CWE-284",   # Ingress security group rule open
    "AVD-AWS-0124": "CWE-1188",  # Security group rule missing description
    "AVD-AWS-0177": "CWE-693",   # RDS deletion protection disabled
    "AVD-AWS-0180": "CWE-284",   # RDS publicly accessible
    "AVD-AWS-0178": "CWE-778",   # VPC flow logs not enabled
}


# CWE database extension
# Covers the CWEs that appear in real scanner output beyond the handful the
# planted test vulnerabilities exercise. Trivy's dependency CVEs in
# particular carry a long tail of CWE codes from the NVD feed.

CWE_DATABASE.update({
    # --- Privilege and access control ---
    "CWE-250": {
        "name": "Execution with Unnecessary Privileges",
        "description": "The software performs operations at a privilege level higher than necessary",
        "category": "Privilege Management",
    },
    "CWE-269": {
        "name": "Improper Privilege Management",
        "description": "The product does not properly assign, modify, track, or check privileges",
        "category": "Privilege Management",
    },
    "CWE-522": {
        "name": "Insufficiently Protected Credentials",
        "description": "The product transmits or stores credentials using an insecure method",
        "category": "Authentication",
    },
    "CWE-863": {
        "name": "Incorrect Authorization",
        "description": "The product performs an authorization check but does so incorrectly",
        "category": "Access Control",
    },
    # --- Security architecture ---
    "CWE-693": {
        "name": "Protection Mechanism Failure",
        "description": "The product does not use or incorrectly uses a protection mechanism",
        "category": "Security Architecture",
    },
    "CWE-1104": {
        "name": "Use of Unmaintained Third Party Components",
        "description": "The product relies on components that are not actively maintained or pinned",
        "category": "Supply Chain",
    },
    "CWE-1188": {
        "name": "Insecure Default Initialization",
        "description": "The product initializes a resource using an insecure default value",
        "category": "Security Architecture",
    },
    "CWE-1336": {
        "name": "Template Injection",
        "description": "Improper neutralization of special elements used in a template engine",
        "category": "Input Validation",
    },
    # --- Input validation and injection ---
    "CWE-20": {
        "name": "Improper Input Validation",
        "description": "The product does not validate or incorrectly validates input",
        "category": "Input Validation",
    },
    "CWE-611": {
        "name": "XML External Entity Reference (XXE)",
        "description": "Improper restriction of XML external entity references",
        "category": "Input Validation",
    },
    "CWE-150": {
        "name": "Improper Neutralization of Escape Sequences",
        "description": "The product does not neutralize escape, meta, or control sequences",
        "category": "Input Validation",
    },
    # --- Cryptography and transport ---
    "CWE-295": {
        "name": "Improper Certificate Validation",
        "description": "The product does not validate, or incorrectly validates, a certificate",
        "category": "Cryptography",
    },
    "CWE-345": {
        "name": "Insufficient Verification of Data Authenticity",
        "description": "The product does not sufficiently verify the origin or authenticity of data",
        "category": "Data Integrity",
    },
    "CWE-203": {
        "name": "Observable Discrepancy",
        "description": "The product behaves differently in a way observable to an attacker, leaking information",
        "category": "Information Disclosure",
    },
    # --- Information disclosure ---
    "CWE-524": {
        "name": "Use of Cache Containing Sensitive Information",
        "description": "The product stores sensitive information in a cache without access control",
        "category": "Information Disclosure",
    },
    "CWE-539": {
        "name": "Use of Persistent Cookies Containing Sensitive Information",
        "description": "The product uses persistent cookies that contain sensitive information",
        "category": "Information Disclosure",
    },
    "CWE-377": {
        "name": "Insecure Temporary File",
        "description": "Creating and using insecure temporary files can leave data exposed",
        "category": "Information Disclosure",
    },
    "CWE-778": {
        "name": "Insufficient Logging",
        "description": "The product does not log security-relevant events, hindering forensic analysis",
        "category": "Logging and Monitoring",
    },
    # --- Memory and resource handling (common in native dependency CVEs) ---
    "CWE-476": {
        "name": "NULL Pointer Dereference",
        "description": "The product dereferences a pointer it expects to be valid but is NULL",
        "category": "Memory Safety",
    },
    "CWE-193": {
        "name": "Off-by-one Error",
        "description": "The product calculates or uses an incorrect maximum or minimum value",
        "category": "Memory Safety",
    },
    "CWE-843": {
        "name": "Type Confusion",
        "description": "The product accesses a resource using a type incompatible with the original type",
        "category": "Memory Safety",
    },
    "CWE-405": {
        "name": "Asymmetric Resource Consumption",
        "description": "The product does not properly control situations where high work is done for low input",
        "category": "Availability",
    },
    "CWE-459": {
        "name": "Incomplete Cleanup",
        "description": "The product does not properly clean up resources before reuse or release",
        "category": "Availability",
    },
    "CWE-670": {
        "name": "Always-Incorrect Control Flow Implementation",
        "description": "The code contains a control flow construct that always behaves incorrectly",
        "category": "Correctness",
    },
    "CWE-754": {
        "name": "Improper Check for Unusual Conditions",
        "description": "The product does not check for unusual or exceptional conditions",
        "category": "Correctness",
    },
})


SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",  # Red
    "HIGH": "#ea580c",      # Orange
    "MEDIUM": "#d97706",    # Amber
    "LOW": "#16a34a",       # Green
    "INFO": "#6b7280",      # Gray
}

SEVERITY_BG_COLORS = {
    "CRITICAL": "#fef2f2",
    "HIGH": "#fff7ed",
    "MEDIUM": "#fffbeb",
    "LOW": "#f0fdf4",
    "INFO": "#f9fafb",
}


# Vulnerability type fallbacks
# Every normalised finding carries a vuln_type, so these maps guarantee a
# sensible CWE code and category even when a scanner supplies neither a CWE
# nor a check ID this module recognises.

VULN_TYPE_TO_CWE = {
    "SQL_INJECTION": "CWE-89",
    "XSS": "CWE-79",
    "IDOR": "CWE-863",
    "HARDCODED_SECRET": "CWE-798",
    "PATH_TRAVERSAL": "CWE-22",
    "CRYPTO_WEAKNESS": "CWE-328",
    "DEPENDENCY_CVE": "CWE-1104",
    "CONTAINER_CVE": "CWE-1104",
    "IAC_MISCONFIGURATION": "CWE-1188",
    "INSECURE_DESERIALIZATION": "CWE-502",
    "COMMAND_INJECTION": "CWE-20",
    "SSRF": "CWE-20",
    "OPEN_REDIRECT": "CWE-20",
    "WEAK_AUTHENTICATION": "CWE-522",
    "SENSITIVE_DATA_EXPOSURE": "CWE-200",
    "MISSING_ENCRYPTION": "CWE-311",
    "EXCESSIVE_PERMISSIONS": "CWE-732",
    "LOGGING_FAILURE": "CWE-778",
}

VULN_TYPE_TO_CATEGORY = {
    "SQL_INJECTION": "Input Validation",
    "XSS": "Input Validation",
    "IDOR": "Access Control",
    "HARDCODED_SECRET": "Authentication",
    "PATH_TRAVERSAL": "Input Validation",
    "CRYPTO_WEAKNESS": "Cryptography",
    "DEPENDENCY_CVE": "Supply Chain",
    "CONTAINER_CVE": "Supply Chain",
    "IAC_MISCONFIGURATION": "Security Architecture",
    "INSECURE_DESERIALIZATION": "Data Integrity",
    "COMMAND_INJECTION": "Input Validation",
    "SSRF": "Input Validation",
    "OPEN_REDIRECT": "Input Validation",
    "WEAK_AUTHENTICATION": "Authentication",
    "SENSITIVE_DATA_EXPOSURE": "Information Disclosure",
    "MISSING_ENCRYPTION": "Cryptography",
    "EXCESSIVE_PERMISSIONS": "Access Control",
    "LOGGING_FAILURE": "Logging and Monitoring",
}


def enrich_finding_with_cwe(finding: dict) -> dict:
    """Enrich a finding with CWE information from the database."""
    cwe_id = finding.get("cwe_id")

    # If no CWE from scanner, try to derive from Checkov check ID
    if not cwe_id and finding.get("scanner_source") == "checkov":
        rule_id = finding.get("rule_id", "")
        cwe_id = CHECKOV_TO_CWE.get(rule_id)

    # If no CWE from scanner, try to derive from TruffleHog detector
    if not cwe_id and finding.get("scanner_source") == "trufflehog":
        detector = finding.get("rule_id", "")
        cwe_id = CHECKOV_TO_CWE.get(detector, "CWE-798")

    # If no CWE from scanner, try to derive from a Trivy AVD / DS check ID
    if not cwe_id and finding.get("scanner_source") == "trivy":
        cwe_id = TRIVY_TO_CWE.get(finding.get("rule_id", ""))

    # Last resort: fall back to the normalised vulnerability type, which is
    # always present. This keeps IaC and dependency findings out of the
    # "Uncategorized" bucket even when no check-ID mapping exists yet.
    if not cwe_id:
        cwe_id = VULN_TYPE_TO_CWE.get(finding.get("vuln_type", ""))

    if cwe_id and cwe_id in CWE_DATABASE:
        finding["cwe_id"] = cwe_id
        finding["cwe_name"] = CWE_DATABASE[cwe_id]["name"]
        finding["cwe_description"] = CWE_DATABASE[cwe_id]["description"]
        finding["cwe_category"] = CWE_DATABASE[cwe_id]["category"]
    elif cwe_id:
        # Known CWE code with no local description — show the code itself
        # rather than discarding it, and categorise by vulnerability type.
        finding["cwe_id"] = cwe_id
        finding["cwe_name"] = cwe_id
        finding["cwe_description"] = ""
        finding["cwe_category"] = VULN_TYPE_TO_CATEGORY.get(
            finding.get("vuln_type", ""), "Uncategorized"
        )
    else:
        finding["cwe_name"] = "Unknown"
        finding["cwe_description"] = ""
        finding["cwe_category"] = "Uncategorized"

    return finding


def generate_html_report(report_data: dict, output_path: str) -> None:
    """Generate a formatted HTML vulnerability report."""
    findings = report_data.get("findings", [])
    summary = report_data.get("summary", {})
    metadata = report_data.get("report_metadata", {})
    scanner_contrib = report_data.get("scanner_contribution", {})
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Enrich all findings with CWE data
    enriched_findings = [enrich_finding_with_cwe(f.copy()) for f in findings]

    # Count CWEs
    cwe_counts = Counter(
        f.get("cwe_id", "Unknown") for f in enriched_findings
    )

    # Count severities
    sev_dist = summary.get("severity_distribution", {})

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>FinVault Security Scan Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #0f172a;
            color: #e2e8f0;
            line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 24px; }}

        /* Header */
        .header {{
            background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
            border: 1px solid #334155;
            border-radius: 12px;
            padding: 32px;
            margin-bottom: 24px;
        }}
        .header h1 {{
            font-size: 28px;
            font-weight: 700;
            color: #f8fafc;
            margin-bottom: 8px;
        }}
        .header .subtitle {{
            color: #94a3b8;
            font-size: 14px;
        }}
        .header .risk-badge {{
            display: inline-block;
            padding: 6px 16px;
            border-radius: 20px;
            font-weight: 600;
            font-size: 14px;
            margin-top: 12px;
        }}
        .risk-CRITICAL, .risk-HIGH {{ background: #dc2626; color: white; }}
        .risk-MEDIUM {{ background: #d97706; color: white; }}
        .risk-LOW {{ background: #16a34a; color: white; }}

        /* Stats Grid */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .stat-card {{
            background: #1e293b;
            border: 1px solid #334155;
            border-radius: 10px;
            padding: 20px;
            text-align: center;
        }}
        .stat-card .stat-value {{
            font-size: 36px;
            font-weight: 700;
            color: #f8fafc;
        }}
        .stat-card .stat-label {{
            color: #94a3b8;
            font-size: 13px;
            margin-top: 4px;
        }}

        /* Severity Bar */
        .severity-bar {{
            display: flex;
            height: 8px;
            border-radius: 4px;
            overflow: hidden;
            margin-bottom: 24px;
            background: #1e293b;
        }}
        .severity-segment {{
            height: 100%;
            transition: width 0.3s;
        }}

        /* Sections */
        .section {{
            background: #1e293b;
            border: 1px solid #334155;
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 24px;
        }}
        .section h2 {{
            font-size: 18px;
            color: #f8fafc;
            margin-bottom: 16px;
            padding-bottom: 12px;
            border-bottom: 1px solid #334155;
        }}

        /* Findings Table */
        .findings-table {{
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
        }}
        .findings-table th {{
            background: #0f172a;
            color: #94a3b8;
            font-weight: 600;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            padding: 12px 16px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }}
        .findings-table td {{
            padding: 12px 16px;
            border-bottom: 1px solid #1e293b;
            font-size: 13px;
            vertical-align: top;
        }}
        .findings-table tr:hover td {{
            background: #0f172a;
        }}

        /* Severity Badge */
        .severity-badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 11px;
            font-weight: 600;
            text-transform: uppercase;
        }}
        .sev-CRITICAL {{ background: #7f1d1d; color: #fca5a5; }}
        .sev-HIGH {{ background: #7c2d12; color: #fdba74; }}
        .sev-MEDIUM {{ background: #78350f; color: #fcd34d; }}
        .sev-LOW {{ background: #14532d; color: #86efac; }}
        .sev-INFO {{ background: #374151; color: #d1d5db; }}

        /* CWE Badge */
        .cwe-badge {{
            display: inline-block;
            padding: 2px 8px;
            background: #312e81;
            color: #a5b4fc;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 600;
            font-family: monospace;
        }}

        /* Scanner Badge */
        .scanner-badge {{
            display: inline-block;
            padding: 2px 8px;
            background: #064e3b;
            color: #6ee7b7;
            border-radius: 6px;
            font-size: 11px;
        }}

        .code-snippet {{
            font-family: 'Cascadia Code', 'Fira Code', monospace;
            font-size: 12px;
            background: #0f172a;
            padding: 4px 8px;
            border-radius: 4px;
            color: #fbbf24;
            word-break: break-all;
        }}

        /* CWE Summary Table */
        .cwe-table {{
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
        }}
        .cwe-table th {{
            background: #0f172a;
            color: #94a3b8;
            font-weight: 600;
            font-size: 12px;
            text-transform: uppercase;
            padding: 10px 16px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }}
        .cwe-table td {{
            padding: 10px 16px;
            border-bottom: 1px solid #1e293b;
            font-size: 13px;
        }}

        /* Footer */
        .footer {{
            text-align: center;
            color: #64748b;
            font-size: 12px;
            padding: 24px;
        }}

        /* Print Styles */
        @media print {{
            body {{ background: white; color: #1e293b; }}
            .header {{ background: #f1f5f9; border-color: #e2e8f0; }}
            .section {{ background: white; border-color: #e2e8f0; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <h1>FinVault Security Vulnerability Report</h1>
            <div class="subtitle">
                Repository: <strong>{metadata.get('repository', 'N/A')}</strong> |
                Branch: <strong>{metadata.get('branch', 'N/A')}</strong> |
                Generated: <strong>{generated_at}</strong>
            </div>
            <div class="risk-badge risk-{summary.get('risk_level', 'MEDIUM')}">
                Risk Level: {summary.get('risk_level', 'UNKNOWN')}
            </div>
        </div>

        <!-- Stats Grid -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{summary.get('total_findings', 0)}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color: {SEVERITY_COLORS['CRITICAL']}">{sev_dist.get('CRITICAL', 0)}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color: {SEVERITY_COLORS['HIGH']}">{sev_dist.get('HIGH', 0)}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color: {SEVERITY_COLORS['MEDIUM']}">{sev_dist.get('MEDIUM', 0)}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color: {SEVERITY_COLORS['LOW']}">{sev_dist.get('LOW', 0)}</div>
                <div class="stat-label">Low</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{summary.get('duplicates_removed', 0)}</div>
                <div class="stat-label">Duplicates Removed</div>
            </div>
        </div>

        <!-- Severity Distribution Bar -->
        <div class="severity-bar">"""

    total = max(summary.get("total_findings", 1), 1)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = sev_dist.get(sev, 0)
        pct = (count / total) * 100
        if count > 0:
            html += f'\n            <div class="severity-segment" style="width:{pct}%; background:{SEVERITY_COLORS[sev]}"></div>'

    html += """
        </div>

        <!-- CWE Summary -->
        <div class="section">
            <h2>CWE Distribution</h2>
            <table class="cwe-table">
                <thead>
                    <tr>
                        <th>CWE Code</th>
                        <th>Vulnerability Type</th>
                        <th>Count</th>
                        <th>Category</th>
                    </tr>
                </thead>
                <tbody>"""

    for cwe_id, count in sorted(cwe_counts.items(), key=lambda x: -x[1]):
        cwe_info = CWE_DATABASE.get(cwe_id, {})
        cwe_name = cwe_info.get("name", "Unknown")
        cwe_cat = cwe_info.get("category", "Uncategorized")
        html += f"""
                    <tr>
                        <td><span class="cwe-badge">{cwe_id}</span></td>
                        <td>{cwe_name}</td>
                        <td><strong>{count}</strong></td>
                        <td>{cwe_cat}</td>
                    </tr>"""

    html += """
                </tbody>
            </table>
        </div>

        <!-- Scanner Contributions -->
        <div class="section">
            <h2>Scanner Contributions</h2>
            <table class="cwe-table">
                <thead>
                    <tr>
                        <th>Scanner</th>
                        <th>Findings</th>
                        <th>Type</th>
                    </tr>
                </thead>
                <tbody>"""

    scanner_types = {
        "semgrep": "SAST (Static Application Security Testing)",
        "checkov": "IaC Security (Infrastructure-as-Code)",
        "trivy": "SCA + Container Scanning",
        "trufflehog": "Secret Detection",
        "owasp_dependency_check": "SCA (Software Composition Analysis)",
    }
    for scanner, count in scanner_contrib.items():
        stype = scanner_types.get(scanner, "Security Scanner")
        html += f"""
                    <tr>
                        <td><span class="scanner-badge">{scanner}</span></td>
                        <td><strong>{count}</strong></td>
                        <td>{stype}</td>
                    </tr>"""

    html += """
                </tbody>
            </table>
        </div>

        <!-- Detailed Findings -->
        <div class="section">
            <h2>Detailed Vulnerability Findings</h2>
            <table class="findings-table">
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Severity</th>
                        <th>CWE</th>
                        <th>Vulnerability</th>
                        <th>File : Line</th>
                        <th>Scanner</th>
                    </tr>
                </thead>
                <tbody>"""

    for i, finding in enumerate(enriched_findings, 1):
        sev = finding.get("severity", "MEDIUM")
        cwe_id = finding.get("cwe_id", "N/A")
        cwe_name = finding.get("cwe_name", "Unknown")
        title = finding.get("title", "").replace("[Semgrep] ", "").replace("[Checkov] ", "")
        # Clean up long rule IDs
        if "finvault-" in title:
            title = title.split("finvault-")[-1].replace("-", " ").title()
        elif "CKV_" in title:
            parts = title.split(": ", 1)
            title = parts[1] if len(parts) > 1 else title
        fpath = finding.get("file_path", "unknown")
        if fpath.startswith("/scan/"):
            fpath = fpath[6:]
        line = finding.get("line_number", "?")
        scanner = finding.get("scanner_source", "unknown")
        desc = finding.get("description", "")
        snippet = finding.get("code_snippet", "")

        html += f"""
                    <tr>
                        <td>{i}</td>
                        <td><span class="severity-badge sev-{sev}">{sev}</span></td>
                        <td><span class="cwe-badge">{cwe_id}</span><br><small>{cwe_name}</small></td>
                        <td>
                            <strong>{title}</strong><br>
                            <small style="color:#94a3b8">{desc[:150]}{'...' if len(desc) > 150 else ''}</small>
                            {'<br><code class="code-snippet">' + snippet[:100] + '</code>' if snippet else ''}
                        </td>
                        <td><code>{fpath}:{line}</code></td>
                        <td><span class="scanner-badge">{scanner}</span></td>
                    </tr>"""

    html += f"""
                </tbody>
            </table>
        </div>

        <!-- Footer -->
        <div class="footer">
            Generated by FinVault DevSecOps Pipeline v1.0.0 | {generated_at}<br>
            Scanners: Semgrep, Trivy, Checkov, TruffleHog, OWASP Dependency-Check
        </div>
    </div>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    logger.info("HTML report generated", extra={"output": output_path})


# Pull request comment
# This is the only part of FinVault most developers will ever read, so it has
# to answer one question: what do I fix, and where?
#
# A severity count table does not answer that. It says "19 HIGH" and links to
# an artifacts page, which is how scanner output gets ignored. What follows is
# deliberately short, ordered by what deserves attention first, and names a
# file and line for every item.

# Concise remediation guidance per vulnerability class. Deliberately short —
# a PR comment is not documentation, and a developer who knows the fix does
# not need a paragraph about it.
FIX_HINTS = {
    "SQL_INJECTION": "Use parameterised queries; never interpolate input into SQL.",
    "XSS": "Use textContent or an escaping template instead of innerHTML.",
    "HARDCODED_SECRET": "Rotate the credential now, then load it from a secrets manager.",
    "CRYPTO_WEAKNESS": "Replace MD5/SHA-1 with SHA-256, or bcrypt/argon2 for passwords.",
    "INSECURE_DESERIALIZATION": "Avoid pickle on untrusted input; use JSON.",
    "PATH_TRAVERSAL": "Resolve the path and verify it stays inside the intended directory.",
    "COMMAND_INJECTION": "Pass arguments as a list; avoid shell=True.",
    "DEPENDENCY_CVE": "Upgrade to the fixed version shown below.",
    "CONTAINER_CVE": "Rebuild on a patched base image.",
    "IAC_MISCONFIGURATION": "Apply the resolution in the finding detail.",
    "MISSING_ENCRYPTION": "Enable encryption at rest and in transit.",
    "EXCESSIVE_PERMISSIONS": "Restrict to least privilege.",
    "SENSITIVE_DATA_EXPOSURE": "Remove sensitive values from logs and responses.",
    "WEAK_AUTHENTICATION": "Require strong authentication for this path.",
    "LOGGING_FAILURE": "Log security-relevant events for this component.",
}

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
    "INFO": "⚪",
}

# Display names for vulnerability types. Title-casing the enum value turns
# "DEPENDENCY_CVE" into "Dependency Cve" and "IAC_MISCONFIGURATION" into
# "Iac Misconfiguration", which looks careless in the one artifact
# developers actually read.
VULN_TYPE_DISPLAY = {
    "SQL_INJECTION": "SQL Injection",
    "XSS": "Cross-Site Scripting",
    "IDOR": "Insecure Direct Object Reference",
    "HARDCODED_SECRET": "Hardcoded Secret",
    "PATH_TRAVERSAL": "Path Traversal",
    "CRYPTO_WEAKNESS": "Weak Cryptography",
    "DEPENDENCY_CVE": "Dependency CVE",
    "CONTAINER_CVE": "Container Image CVE",
    "IAC_MISCONFIGURATION": "IaC Misconfiguration",
    "INSECURE_DESERIALIZATION": "Insecure Deserialization",
    "COMMAND_INJECTION": "Command Injection",
    "SSRF": "Server-Side Request Forgery",
    "OPEN_REDIRECT": "Open Redirect",
    "WEAK_AUTHENTICATION": "Weak Authentication",
    "SENSITIVE_DATA_EXPOSURE": "Sensitive Data Exposure",
    "MISSING_ENCRYPTION": "Missing Encryption",
    "EXCESSIVE_PERMISSIONS": "Excessive Permissions",
    "LOGGING_FAILURE": "Insufficient Logging",
    "OTHER": "Other",
}


def _display_vuln_type(vuln_type: Optional[str]) -> str:
    """Return a human-readable name for a vulnerability type."""
    if not vuln_type:
        return "Finding"
    return VULN_TYPE_DISPLAY.get(
        vuln_type, vuln_type.replace("_", " ").title()
    )


def _fix_hint(finding: dict) -> Optional[str]:
    """Pick the most specific remediation text available for a finding.

    Order of preference:
      1. An explicit remediation field (populated by Phase 2's explainer)
      2. A concrete version upgrade, for dependency and container CVEs
      3. The scanner's own resolution text, which Trivy supplies for
         misconfigurations and is far more useful than a generic hint
      4. A static hint keyed on vulnerability type
    """
    if finding.get("remediation"):
        return finding["remediation"]

    component = finding.get("affected_component")
    fixed = finding.get("fixed_version")
    if component and fixed:
        installed = finding.get("installed_version") or "current"
        return f"Upgrade `{component}` from {installed} to **{fixed}**."

    # Trivy appends "Resolution: <text>" to misconfiguration descriptions
    description = finding.get("description") or ""
    if "Resolution:" in description:
        resolution = description.split("Resolution:", 1)[1].strip()
        if resolution:
            return resolution if resolution.endswith(".") else f"{resolution}."

    return FIX_HINTS.get(finding.get("vuln_type", ""))


def _severity_rank_for_sort(severity: str) -> int:
    """Rank severity for ordering, highest first."""
    return {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}.get(
        (severity or "INFO").upper(), 0
    )


def generate_pr_comment(report_data: dict, max_listed: int = 10) -> str:
    """Build the Markdown body for a pull-request comment.

    Ordering puts cross-validated findings ahead of single-scanner ones at
    equal severity, because corroboration is the strongest false-positive
    filter available without a model: if three independent tools agree, the
    finding is almost certainly real and worth the developer's attention
    before anything a single tool reported.

    Args:
        report_data: Aggregated report
        max_listed: How many findings to show in full before summarising

    Returns:
        Markdown string ready to post as a comment
    """
    findings = [enrich_finding_with_cwe(dict(f)) for f in report_data.get("findings", [])]
    summary = report_data.get("summary", {}) or {}
    severity_counts = summary.get("severity_distribution", {}) or {}
    compliance = report_data.get("compliance") or {}

    total = summary.get("total_findings", len(findings))
    risk = summary.get("risk_level", "UNKNOWN")
    cross_validated = summary.get("cross_validated_findings", 0)

    lines: list[str] = []

    if total == 0:
        lines.append("## ✅ FinVault Security Scan — no findings")
        lines.append("")
        lines.append("Nothing to fix. Five scanners found no issues in this change.")
        return "\n".join(lines)

    lines.append(f"## {SEVERITY_EMOJI.get(risk, '🔵')} FinVault Security Scan — {risk}")
    lines.append("")

    counts = " · ".join(
        f"**{severity_counts.get(sev, 0)}** {sev.lower()}"
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        if severity_counts.get(sev, 0)
    )
    lines.append(f"{total} findings — {counts}")
    if cross_validated:
        lines.append("")
        lines.append(
            f"{cross_validated} confirmed by two or more independent scanners."
        )
    lines.append("")

    # --- What to fix first ------------------------------------------------
    ordered = sorted(
        findings,
        key=lambda f: (
            -_severity_rank_for_sort(f.get("severity")),
            not f.get("cross_validated"),
        ),
    )
    shown = ordered[:max_listed]

    lines.append("### Fix these first")
    lines.append("")

    for i, f in enumerate(shown, 1):
        severity = (f.get("severity") or "INFO").upper()
        emoji = SEVERITY_EMOJI.get(severity, "⚪")
        vuln_type = f.get("vuln_type", "OTHER")

        location = f.get("file_path") or "unknown"
        if f.get("line_number"):
            location = f"{location}:{f['line_number']}"

        badge = ""
        if f.get("cross_validated"):
            detectors = f.get("detected_by") or []
            badge = f" · confirmed by {len(detectors)} scanners"

        lines.append(
            f"**{i}. {emoji} {severity} — {_display_vuln_type(vuln_type)}**{badge}"
        )
        lines.append("")
        lines.append(f"`{location}`")
        lines.append("")

        # CWE and compliance context
        context = []
        if f.get("cwe_id"):
            name = f.get("cwe_name")
            context.append(f"{f['cwe_id']}" + (f" ({name})" if name and name != f["cwe_id"] else ""))
        reqs = f.get("pci_dss_requirements") or []
        if reqs:
            context.append(f"PCI-DSS {', '.join(reqs)}")
        if f.get("cve_id"):
            context.append(f["cve_id"])
        if context:
            lines.append(" · ".join(context))
            lines.append("")

        # Remediation
        hint = _fix_hint(f)
        if hint:
            lines.append(f"> {hint}")
            lines.append("")

    remaining = len(ordered) - len(shown)
    if remaining > 0:
        lines.append(f"<details><summary>{remaining} more findings</summary>")
        lines.append("")
        lines.append("| Severity | Type | Location |")
        lines.append("|---|---|---|")
        for f in ordered[len(shown):]:
            location = f.get("file_path") or "unknown"
            if f.get("line_number"):
                location = f"{location}:{f['line_number']}"
            lines.append(
                f"| {(f.get('severity') or '').upper()} "
                f"| {_display_vuln_type(f.get('vuln_type'))} "
                f"| `{location}` |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if compliance.get("violations"):
        failing = compliance.get("requirements_failing", 0)
        in_scope = compliance.get("requirements_in_scope", 0)
        lines.append("### PCI-DSS")
        lines.append("")
        lines.append(
            f"{failing} of {in_scope} in-scope requirements have at least one "
            f"violating finding."
        )
        lines.append("")
        lines.append("| Requirement | Findings | Control |")
        lines.append("|---|---|---|")
        for v in compliance["violations"][:5]:
            lines.append(
                f"| `{v['requirement']}` | {v['finding_count']} | {v['title']} |"
            )
        lines.append("")
        lines.append(
            "_Indicative mapping for triage. A formal assessment requires a "
            "QSA and depends on cardholder-data scope._"
        )
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "_Secrets are masked in this report. Full results are attached to the "
        "workflow run as artifacts._"
    )

    return "\n".join(lines)


def generate_markdown_report(report_data: dict, output_path: str) -> None:
    """Generate a Markdown vulnerability report."""
    findings = report_data.get("findings", [])
    summary = report_data.get("summary", {})
    metadata = report_data.get("report_metadata", {})
    scanner_contrib = report_data.get("scanner_contribution", {})
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    enriched_findings = [enrich_finding_with_cwe(f.copy()) for f in findings]
    cwe_counts = Counter(f.get("cwe_id", "Unknown") for f in enriched_findings)
    sev_dist = summary.get("severity_distribution", {})

    md = f"""# FinVault Security Vulnerability Report

**Repository:** {metadata.get('repository', 'N/A')}
**Branch:** {metadata.get('branch', 'N/A')}
**Generated:** {generated_at}
**Risk Level:** **{summary.get('risk_level', 'UNKNOWN')}**

---

## Executive Summary

| Metric | Value |
|---|---|
| Total Findings | **{summary.get('total_findings', 0)}** |
| Critical | {sev_dist.get('CRITICAL', 0)} |
| High | {sev_dist.get('HIGH', 0)} |
| Medium | {sev_dist.get('MEDIUM', 0)} |
| Low | {sev_dist.get('LOW', 0)} |
| Duplicates Removed | {summary.get('duplicates_removed', 0)} |
| Cross-Validated | {summary.get('cross_validated_findings', 0)} |

---

## CWE Distribution

| CWE Code | Vulnerability Type | Count | Category |
|---|---|---|---|
"""

    for cwe_id, count in sorted(cwe_counts.items(), key=lambda x: -x[1]):
        cwe_info = CWE_DATABASE.get(cwe_id, {})
        cwe_name = cwe_info.get("name", "Unknown")
        cwe_cat = cwe_info.get("category", "Uncategorized")
        md += f"| `{cwe_id}` | {cwe_name} | **{count}** | {cwe_cat} |\n"

    # --- PCI-DSS compliance posture ---------------------------------------
    # This is the section an auditor reads first. Severity counts do not
    # answer "which controls are we failing"; a requirement mapping does.
    compliance = report_data.get("compliance") or {}
    if compliance.get("violations"):
        md += f"""
---

## PCI-DSS Compliance

| Metric | Value |
|---|---|
| Framework | {compliance.get('framework', 'PCI-DSS v4.0')} |
| Requirements in scope | {compliance.get('requirements_in_scope', 0)} |
| Requirements failing | **{compliance.get('requirements_failing', 0)}** |
| Requirements passing | {compliance.get('requirements_passing', 0)} |
| Compliance score | **{compliance.get('compliance_score', 0)}%** |

### Requirements with violations

| Requirement | Highest Severity | Findings | Control |
|---|---|---|---|
"""
        for v in compliance["violations"]:
            md += (
                f"| `{v['requirement']}` | {v['highest_severity']} "
                f"| {v['finding_count']} | {v['title']} |\n"
            )

        md += f"\n> {compliance.get('disclaimer', '')}\n"

    md += f"""
---

## Scanner Contributions

| Scanner | Findings | Type |
|---|---|---|
"""

    scanner_types = {
        "semgrep": "SAST",
        "checkov": "IaC Security",
        "trivy": "SCA + Container",
        "trufflehog": "Secret Detection",
        "owasp_dependency_check": "SCA",
    }
    for scanner, count in scanner_contrib.items():
        stype = scanner_types.get(scanner, "Scanner")
        md += f"| {scanner} | **{count}** | {stype} |\n"

    md += f"""
---

## Detailed Findings

| # | Severity | CWE | Vulnerability | File:Line | Scanner |
|---|---|---|---|---|---|
"""

    for i, finding in enumerate(enriched_findings, 1):
        sev = finding.get("severity", "MEDIUM")
        cwe_id = finding.get("cwe_id", "N/A")
        title = finding.get("title", "").replace("[Semgrep] ", "").replace("[Checkov] ", "")
        if "finvault-" in title:
            title = title.split("finvault-")[-1].replace("-", " ").title()
        elif "CKV_" in title:
            parts = title.split(": ", 1)
            title = parts[1] if len(parts) > 1 else title
        fpath = finding.get("file_path", "unknown")
        if fpath.startswith("/scan/"):
            fpath = fpath[6:]
        line = finding.get("line_number", "?")
        scanner = finding.get("scanner_source", "unknown")
        md += f"| {i} | **{sev}** | `{cwe_id}` | {title} | `{fpath}:{line}` | {scanner} |\n"

    md += f"""
---

*Generated by FinVault DevSecOps Pipeline v1.0.0 | {generated_at}*
"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(md)

    logger.info("Markdown report generated", extra={"output": output_path})


@click.command()
@click.option(
    "--input", "-i", "input_file",
    required=True,
    help="Path to finvault_aggregated_report.json"
)
@click.option(
    "--output-dir", "-o", "output_dir",
    required=True,
    help="Directory to write reports to"
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
def main(input_file: str, output_dir: str, verbose: bool) -> None:
    """Generate vulnerability reports from aggregated scan results."""
    if verbose:
        logger.setLevel(logging.DEBUG)

    logger.info("Loading aggregated report", extra={"file": input_file})

    with open(input_file, "r", encoding="utf-8") as f:
        report_data = json.load(f)

    total = report_data.get("summary", {}).get("total_findings", 0)
    logger.info("Loaded findings", extra={"count": total})

    os.makedirs(output_dir, exist_ok=True)

    # Generate HTML report
    html_path = os.path.join(output_dir, "finvault_vulnerability_report.html")
    generate_html_report(report_data, html_path)

    # Generate Markdown report
    md_path = os.path.join(output_dir, "finvault_vulnerability_report.md")
    generate_markdown_report(report_data, md_path)

    # Generate the pull-request comment body. This is the surface a developer
    # actually reads, so it is built here where the data lives rather than
    # assembled inline in CI.
    pr_path = os.path.join(output_dir, "finvault_pr_comment.md")
    with open(pr_path, "w", encoding="utf-8") as f:
        f.write(generate_pr_comment(report_data))

    logger.info(
        "Report generation complete",
        extra={
            "html_report": html_path,
            "md_report": md_path,
            "pr_comment": pr_path,
            "total_findings": total,
        }
    )

    # Print summary
    click.echo("\n" + "=" * 60)
    click.echo("  FinVault - Vulnerability Report Generated")
    click.echo("=" * 60)
    click.echo(f"  Findings:  {total}")
    click.echo(f"  HTML:      {html_path}")
    click.echo(f"  Markdown:  {md_path}")
    click.echo(f"  PR body:   {pr_path}")
    click.echo("=" * 60 + "\n")


if __name__ == "__main__":
    main()
