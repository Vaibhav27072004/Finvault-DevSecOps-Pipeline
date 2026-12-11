#!/usr/bin/env python3
"""Merges the normalised findings into one de-duplicated report.

Overlapping detections collapse to a single finding, and the
summary statistics are computed from what survives.

De-duplication Strategy:
    Hash-based on (file_path + vuln_type + line_number). When two or more
    scanners report the same vulnerability at the same location, the engine
    retains the finding with the highest severity and annotates it with all
    scanner sources that detected it (cross-validation evidence).

Output:
    A single aggregated JSON report containing de-duplicated findings,
    summary statistics, and scanner cross-reference data.
"""

import json
import hashlib
import logging
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import click
from pythonjsonlogger import jsonlogger

# This module runs both as a package member (tests, imports) and as a bare
# script (`python pipeline/aggregate_results.py`, which is how the Docker
# Compose and CI stages invoke it). In script mode sys.path[0] is the
# pipeline/ directory itself, so the package-qualified import is not
# available and the sibling module must be imported directly.
try:
    from pipeline.compliance import (
        compute_compliance_summary,
        enrich_findings_with_compliance,
    )
except ModuleNotFoundError:  # pragma: no cover - script-mode fallback
    from compliance import (
        compute_compliance_summary,
        enrich_findings_with_compliance,
    )

try:
    from pipeline.store import apply_known_triage
except ModuleNotFoundError:  # pragma: no cover - script-mode fallback
    from store import apply_known_triage


logger = logging.getLogger("finvault.aggregate")
log_handler = logging.StreamHandler(sys.stdout)
formatter = jsonlogger.JsonFormatter(
    fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z"
)
log_handler.setFormatter(formatter)
logger.addHandler(log_handler)
logger.setLevel(logging.INFO)


SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}


def _severity_rank(severity: str) -> int:
    """Return numeric rank for severity comparison."""
    return SEVERITY_ORDER.get(severity.upper(), 0)


def _dedup_key(finding: dict) -> str:
    """Generate a de-duplication key for a finding.

    Two findings are considered duplicates if they share the same:
    - Normalised file path
    - Vulnerability type
    - Approximate line number (within ±3 lines tolerance)

    The line number tolerance handles cases where different scanners
    report the same vulnerability at slightly different line numbers
    (e.g., Semgrep reports at the function signature, while another
    scanner reports at the vulnerable statement inside the function).

    For dependency/CVE findings, we use the CVE ID + affected component
    instead of file path + line number, since the same CVE in the same
    library is a single finding regardless of which lockfile references it.
    """
    vuln_type = finding.get("vuln_type", "OTHER")
    cve_id = finding.get("cve_id")
    component = finding.get("affected_component")

    # For dependency/CVE findings: de-dup by CVE + component.
    # Component names are case-folded because ecosystems disagree on
    # capitalisation for the same package — PyPI treats "PyYAML" and
    # "pyyaml" as one project, and different scanners pick different forms.
    if cve_id and component:
        raw = f"CVE:{cve_id}:{component.strip().lower()}"
    else:
        # For source code findings: de-dup by file + vuln_type + line bucket
        file_path = finding.get("file_path", "unknown")
        line = finding.get("line_number") or 0
        # Bucket lines into groups of 5 for fuzzy line matching
        line_bucket = (line // 5) * 5
        raw = f"CODE:{file_path}:{vuln_type}:{line_bucket}"

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AggregationEngine:
    """Merges, de-duplicates, and summarises normalised scanner findings.

    The engine processes findings in three steps:

    1. GROUPING — Findings are grouped by their de-duplication key.
       Findings in the same group are considered reports of the same
       vulnerability from different scanners.

    2. MERGING — For each group, the finding with the highest severity
       is retained as the canonical finding. Scanner sources from all
       findings in the group are recorded as 'detected_by' — providing
       cross-validation evidence (a vulnerability confirmed by multiple
       scanners has higher confidence).

    3. SUMMARISATION — Aggregate statistics are computed: total counts,
       severity distribution, scanner contribution breakdown, top
       affected files, and vulnerability type distribution.
    """

    def __init__(self):
        self.findings: list[dict] = []
        self.duplicates_removed: int = 0
        self.cross_validated: int = 0

    def load_normalised_results(self, file_path: str) -> list[dict]:
        """Load normalised findings from a JSON file.

        Accepts both the full normalised result document (with 'metadata'
        and 'findings' keys) and a plain array of findings.
        """
        logger.info("Loading normalised results", extra={"file": file_path})

        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, dict) and "findings" in data:
            findings = data["findings"]
        elif isinstance(data, list):
            findings = data
        else:
            raise ValueError(
                f"Unexpected data format in {file_path}. "
                f"Expected dict with 'findings' key or a list."
            )

        logger.info(
            "Loaded findings",
            extra={"count": len(findings), "file": file_path},
        )
        return findings

    def deduplicate(self, findings: list[dict]) -> list[dict]:
        """De-duplicate findings using hash-based grouping.

        For each group of duplicates:
        - The finding with the highest severity is kept
        - All scanner sources are recorded in 'detected_by'
        - The 'cross_validated' flag is set if 2+ scanners agree
        - Confidence is upgraded to HIGH if cross-validated

        Returns:
            List of de-duplicated findings
        """
        logger.info("Starting de-duplication", extra={"input_count": len(findings)})

        # Group findings by de-duplication key
        groups: dict[str, list[dict]] = defaultdict(list)
        for finding in findings:
            key = _dedup_key(finding)
            groups[key].append(finding)

        # Merge each group
        merged_findings = []
        for key, group in groups.items():
            if len(group) == 1:
                # No duplicates — just annotate and keep
                canonical = group[0]
                canonical["detected_by"] = [canonical["scanner_source"]]
                canonical["cross_validated"] = False
                canonical["duplicate_count"] = 1
            else:
                # Multiple scanners found the same thing — merge
                # Sort by severity (highest first)
                group.sort(
                    key=lambda f: _severity_rank(f.get("severity", "INFO")),
                    reverse=True,
                )

                # Take the highest-severity finding as canonical
                canonical = group[0].copy()

                # Collect all scanner sources
                all_sources = list(
                    dict.fromkeys(f["scanner_source"] for f in group)
                )
                canonical["detected_by"] = all_sources
                canonical["cross_validated"] = len(all_sources) > 1
                canonical["duplicate_count"] = len(group)

                # Upgrade confidence if cross-validated
                if canonical["cross_validated"]:
                    canonical["confidence"] = "HIGH"
                    self.cross_validated += 1

                self.duplicates_removed += len(group) - 1

                # Merge descriptions from different scanners
                if len(all_sources) > 1:
                    source_list = ", ".join(all_sources)
                    canonical["description"] = (
                        f"[Cross-validated by {len(all_sources)} scanners: "
                        f"{source_list}] "
                        f"{canonical['description']}"
                    )

            merged_findings.append(canonical)

        logger.info(
            "De-duplication complete",
            extra={
                "output_count": len(merged_findings),
                "duplicates_removed": self.duplicates_removed,
                "cross_validated": self.cross_validated,
            },
        )
        return merged_findings

    def compute_statistics(self, findings: list[dict]) -> dict:
        """Compute aggregate statistics for the report.

        Returns a comprehensive statistics dictionary covering:
        - Severity distribution
        - Scanner contribution breakdown
        - Vulnerability type distribution
        - Top affected files
        - Cross-validation summary
        """
        stats = {
            "total_findings": len(findings),
            "duplicates_removed": self.duplicates_removed,
            "cross_validated_findings": self.cross_validated,
            "severity_distribution": defaultdict(int),
            "scanner_contribution": defaultdict(int),
            "vuln_type_distribution": defaultdict(int),
            "confidence_distribution": defaultdict(int),
            "top_affected_files": defaultdict(int),
            "findings_with_cve": 0,
            "findings_with_fix": 0,
        }

        for finding in findings:
            # Severity counts
            stats["severity_distribution"][finding.get("severity", "UNKNOWN")] += 1

            # Scanner contribution (which scanners found the most)
            for scanner in finding.get("detected_by", [finding.get("scanner_source")]):
                stats["scanner_contribution"][scanner] += 1

            # Vulnerability type distribution
            stats["vuln_type_distribution"][finding.get("vuln_type", "OTHER")] += 1

            # Confidence distribution
            stats["confidence_distribution"][finding.get("confidence", "UNKNOWN")] += 1

            # File hotspots
            stats["top_affected_files"][finding.get("file_path", "unknown")] += 1

            # CVE and fix coverage
            if finding.get("cve_id"):
                stats["findings_with_cve"] += 1
            if finding.get("fixed_version"):
                stats["findings_with_fix"] += 1

        # Convert defaultdicts to regular dicts for JSON serialisation
        stats["severity_distribution"] = dict(stats["severity_distribution"])
        stats["scanner_contribution"] = dict(stats["scanner_contribution"])
        stats["vuln_type_distribution"] = dict(stats["vuln_type_distribution"])
        stats["confidence_distribution"] = dict(stats["confidence_distribution"])

        # Sort top affected files by count, keep top 10
        sorted_files = sorted(
            stats["top_affected_files"].items(),
            key=lambda x: x[1],
            reverse=True,
        )[:10]
        stats["top_affected_files"] = dict(sorted_files)

        return stats

    def generate_report(
        self,
        findings: list[dict],
        stats: dict,
        repository: str = "unknown",
        branch: str = "unknown",
        commit_hash: str = "unknown",
    ) -> dict:
        """Generate the final aggregated report document.

        The report contains:
        - Header metadata (repository, branch, commit, timestamps)
        - Summary statistics
        - De-duplicated, sorted findings (CRITICAL first)
        """
        # Sort findings: CRITICAL → HIGH → MEDIUM → LOW → INFO
        sorted_findings = sorted(
            findings,
            key=lambda f: _severity_rank(f.get("severity", "INFO")),
            reverse=True,
        )

        report = {
            "report_metadata": {
                "finvault_version": "1.0.0",
                "report_type": "aggregated_scan_report",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "repository": repository,
                "branch": branch,
                "commit_hash": commit_hash,
                "pipeline_stage": "Phase 1 — Scanner Aggregation",
            },
            "summary": {
                "total_findings": stats["total_findings"],
                "severity_distribution": stats["severity_distribution"],
                "duplicates_removed": stats["duplicates_removed"],
                "cross_validated_findings": stats["cross_validated_findings"],
                "findings_with_cve": stats["findings_with_cve"],
                "findings_with_fix": stats["findings_with_fix"],
                "risk_level": _compute_risk_level(stats),
            },
            "scanner_contribution": stats["scanner_contribution"],
            "vuln_type_distribution": stats["vuln_type_distribution"],
            "top_affected_files": stats["top_affected_files"],
            "findings": sorted_findings,
        }

        return report


def _compute_risk_level(stats: dict) -> str:
    """Compute an overall risk level from severity distribution.

    Risk Level Thresholds:
        CRITICAL — Any Critical finding OR 5+ High findings
        HIGH     — Any High finding OR 10+ Medium findings
        MEDIUM   — Any Medium finding
        LOW      — Only Low/Info findings
        CLEAN    — Zero findings
    """
    dist = stats.get("severity_distribution", {})
    critical = dist.get("CRITICAL", 0)
    high = dist.get("HIGH", 0)
    medium = dist.get("MEDIUM", 0)

    if stats["total_findings"] == 0:
        return "CLEAN"
    if critical > 0 or high >= 5:
        return "CRITICAL"
    if high > 0 or medium >= 10:
        return "HIGH"
    if medium > 0:
        return "MEDIUM"
    return "LOW"


def aggregate(
    input_file: str,
    output_file: str,
    repository: str = "unknown",
    branch: str = "unknown",
    commit_hash: str = "unknown",
    history_db: Optional[str] = None,
) -> dict:
    """Run the full aggregation pipeline.

    Steps:
    1. Load normalised findings
    2. De-duplicate
    3. Compute statistics
    4. Generate report
    5. Write to output file

    Args:
        input_file: Path to normalised results JSON
        output_file: Path to write aggregated report
        repository: Repository name (for report metadata)
        branch: Branch name
        commit_hash: Commit SHA

    Returns:
        The aggregated report dictionary
    """
    engine = AggregationEngine()

    # Step 1: Load
    findings = engine.load_normalised_results(input_file)

    # Step 2: De-duplicate
    deduped = engine.deduplicate(findings)

    # Step 3: Carry forward human triage verdicts from previous scans. A
    # finding dismissed once must stay dismissed, otherwise the gate blocks
    # on the same disputed item forever and the team turns it off.
    if history_db:
        try:
            apply_known_triage(deduped, db_path=history_db)
        except Exception as e:
            logger.warning(
                "Could not apply triage history; continuing without it",
                extra={"error": str(e), "db": history_db},
            )

    # Step 4: Map findings to the compliance controls they violate. This runs
    # before statistics so the summary can report a compliance posture, and
    # before the gate so a blocking finding can cite its requirement.
    enrich_findings_with_compliance(deduped)
    compliance = compute_compliance_summary(deduped)

    # Step 5: Statistics
    stats = engine.compute_statistics(deduped)

    # Step 6: Generate report
    report = engine.generate_report(
        deduped, stats, repository, branch, commit_hash
    )
    report["compliance"] = compliance

    # Step 7: Write output
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    logger.info(
        "Aggregation complete",
        extra={
            "output_file": output_file,
            "total_findings": stats["total_findings"],
            "duplicates_removed": stats["duplicates_removed"],
            "risk_level": report["summary"]["risk_level"],
        },
    )

    return report


@click.command()
@click.option(
    "--input", "-i", "input_file",
    required=True,
    help="Path to normalised results JSON file",
)
@click.option(
    "--output", "-o", "output_file",
    default="finvault_aggregated_report.json",
    help="Path for aggregated report output",
)
@click.option(
    "--repository", "-r",
    default="unknown",
    help="Repository name for report metadata",
)
@click.option(
    "--branch", "-b",
    default="unknown",
    help="Branch name for report metadata",
)
@click.option(
    "--commit", "-c",
    default="unknown",
    help="Commit hash for report metadata",
)
@click.option(
    "--history-db",
    default=None,
    help="Scan history database. When given, triage verdicts recorded "
         "against a finding fingerprint in previous scans are applied, so "
         "findings marked false positive or accepted risk stop blocking.",
)
@click.option(
    "--verbose", "-v",
    is_flag=True,
    help="Enable verbose (DEBUG) logging",
)
def main(input_file, output_file, repository, branch, commit, history_db, verbose):
    """FinVault Result Aggregation Engine.

    Merges normalised scanner findings, removes duplicates, and generates
    a consolidated report with summary statistics.

    Example:
        python aggregate_results.py \\
            -i ./scanner-output/finvault_normalised_results.json \\
            -o ./finvault_aggregated_report.json \\
            -r payment-service -b main -c a1b2c3d4
    """
    if verbose:
        logger.setLevel(logging.DEBUG)

    report = aggregate(
        input_file=input_file,
        output_file=output_file,
        repository=repository,
        branch=branch,
        commit_hash=commit,
        history_db=history_db,
    )

    # Print summary
    summary = report["summary"]
    click.echo("\n" + "=" * 60)
    click.echo("  FinVault - Aggregation Report Summary")
    click.echo("=" * 60)
    click.echo(f"  Repository:           {report['report_metadata']['repository']}")
    click.echo(f"  Risk Level:           {summary['risk_level']}")
    click.echo(f"  Total Findings:       {summary['total_findings']}")
    click.echo(f"  Duplicates Removed:   {summary['duplicates_removed']}")
    click.echo(f"  Cross-Validated:      {summary['cross_validated_findings']}")
    click.echo("-" * 60)
    click.echo("  Severity Breakdown:")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = summary["severity_distribution"].get(sev, 0)
        bar = "#" * min(count, 40)
        click.echo(f"    {sev:10s}  {count:4d}  {bar}")
    click.echo("-" * 60)
    click.echo("  Scanner Contributions:")
    for scanner, count in report["scanner_contribution"].items():
        click.echo(f"    {scanner:30s}  {count:4d} findings")
    click.echo("=" * 60 + "\n")


if __name__ == "__main__":
    main()
