#!/usr/bin/env python3
"""Decides whether a scan result should block a merge.

Exits with a non-zero status when it should.

Why this exists:
    Before this module, every stage of the pipeline was soft-fail. The
    pipeline reported findings and always exited 0, which makes it a
    dashboard rather than a gate. Nothing obliged a developer to act, so
    the central premise — catch issues at push time so they are fixed
    then, rather than at audit — had no enforcement behind it.

Design position:
    Blocking on everything destroys developer velocity and trains people
    to bypass the gate, which is worse than no gate. Blocking on nothing
    is what we had. The default here is deliberately narrow:

        block when a CRITICAL finding exists,
        or when a HIGH finding is corroborated by two or more scanners.

    The second clause is the interesting one. Cross-validation is a strong
    false-positive filter: when three independent tools flag the same line,
    arguing about it is usually not worth a developer's time. That makes it
    a fair basis for blocking in a way raw severity is not.

    Everything is configurable, because this is a policy decision that
    belongs to the team running the pipeline, not to this file.

Usage:
    python pipeline/policy.py --input scan-output/finvault_aggregated_report.json
    python pipeline/policy.py --input ... --fail-on critical
    python pipeline/policy.py --input ... --fail-on none       # report only

Exit codes:
    0  policy satisfied (or --fail-on none)
    1  policy violated — merge should be blocked
    2  could not evaluate (missing or malformed input)
"""

import json
import logging
import sys
from typing import Optional

import click
from pythonjsonlogger import jsonlogger

logger = logging.getLogger("finvault.policy")
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(
    jsonlogger.JsonFormatter(
        fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
)
logger.addHandler(_handler)
logger.setLevel(logging.INFO)


SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

# Named policies, loosest to strictest. "balanced" is the default and the
# one documented in the README.
POLICIES = {
    "none": {
        "description": "Report only. Never blocks. Use while onboarding a "
                       "team, so findings become visible before they bite.",
        "block_at_or_above": None,
        "block_cross_validated_at_or_above": None,
    },
    "critical": {
        "description": "Block only on CRITICAL findings.",
        "block_at_or_above": "CRITICAL",
        "block_cross_validated_at_or_above": None,
    },
    "balanced": {
        "description": "Block on CRITICAL, or on HIGH corroborated by two or "
                       "more independent scanners.",
        "block_at_or_above": "CRITICAL",
        "block_cross_validated_at_or_above": "HIGH",
    },
    "strict": {
        "description": "Block on CRITICAL or HIGH, regardless of corroboration.",
        "block_at_or_above": "HIGH",
        "block_cross_validated_at_or_above": "HIGH",
    },
    "paranoid": {
        "description": "Block on anything MEDIUM or above. Expect friction.",
        "block_at_or_above": "MEDIUM",
        "block_cross_validated_at_or_above": "MEDIUM",
    },
}

DEFAULT_POLICY = "balanced"


def _rank(severity: Optional[str]) -> int:
    """Return a numeric rank for severity comparison."""
    return SEVERITY_ORDER.get((severity or "INFO").upper(), 0)


def evaluate(
    findings: list[dict],
    policy_name: str = DEFAULT_POLICY,
    ignore_triaged: bool = True,
) -> dict:
    """Evaluate findings against a named gate policy.

    Args:
        findings: Aggregated findings
        policy_name: Key into POLICIES
        ignore_triaged: When True, findings a human has marked
            false_positive or accepted_risk do not block. This is what
            keeps the gate workable over time — without it, a single
            disputed finding blocks every future merge.

    Returns:
        Dictionary describing the verdict and the findings responsible
    """
    if policy_name not in POLICIES:
        raise ValueError(
            f"Unknown policy {policy_name!r}. "
            f"Choose one of: {', '.join(POLICIES)}"
        )

    policy = POLICIES[policy_name]
    severity_floor = policy["block_at_or_above"]
    cross_floor = policy["block_cross_validated_at_or_above"]

    excluded_statuses = {"false_positive", "accepted_risk", "fixed"}
    blocking: list[dict] = []

    for finding in findings:
        if ignore_triaged and finding.get("triage_status") in excluded_statuses:
            continue

        severity = (finding.get("severity") or "INFO").upper()
        reasons = []

        if severity_floor and _rank(severity) >= _rank(severity_floor):
            reasons.append(f"severity {severity} at or above {severity_floor}")

        if (
            cross_floor
            and finding.get("cross_validated")
            and _rank(severity) >= _rank(cross_floor)
        ):
            detected_by = finding.get("detected_by") or []
            reasons.append(
                f"{severity} corroborated by {len(detected_by)} scanners "
                f"({', '.join(detected_by)})"
            )

        if reasons:
            blocking.append(
                {
                    # The fingerprint travels with the verdict so a blocking
                    # finding can be looked up, triaged, or traced across
                    # scans. Without it the gate names a problem the reader
                    # has no handle on.
                    "fingerprint": finding.get("fingerprint"),
                    "severity": severity,
                    "vuln_type": finding.get("vuln_type"),
                    "file_path": finding.get("file_path"),
                    "line_number": finding.get("line_number"),
                    "title": finding.get("title"),
                    "rule_id": finding.get("rule_id"),
                    "detected_by": finding.get("detected_by") or [],
                    "cross_validated": bool(finding.get("cross_validated")),
                    "pci_dss_requirements": finding.get("pci_dss_requirements") or [],
                    "reasons": reasons,
                }
            )

    # Worst first, and corroborated findings ahead of single-scanner ones at
    # the same severity, since those are the ones worth a developer's time.
    blocking.sort(
        key=lambda f: (-_rank(f["severity"]), not f["cross_validated"])
    )

    return {
        "policy": policy_name,
        "policy_description": policy["description"],
        "passed": not blocking,
        "blocking_count": len(blocking),
        "blocking_findings": blocking,
        "evaluated_count": len(findings),
    }


def format_verdict(verdict: dict, max_listed: int = 10) -> str:
    """Render a human-readable gate verdict for CI logs."""
    lines = []
    lines.append("=" * 60)
    lines.append("  FinVault - Security Gate")
    lines.append("=" * 60)
    lines.append(f"  Policy:     {verdict['policy']}")
    lines.append(f"  Evaluated:  {verdict['evaluated_count']} findings")

    if verdict["passed"]:
        lines.append("  Result:     PASS")
        lines.append("-" * 60)
        lines.append("  No finding met the blocking criteria.")
        lines.append("=" * 60)
        return "\n".join(lines)

    lines.append(f"  Result:     FAIL ({verdict['blocking_count']} blocking)")
    lines.append("-" * 60)
    lines.append(f"  {verdict['policy_description']}")
    lines.append("-" * 60)

    for i, f in enumerate(verdict["blocking_findings"][:max_listed], 1):
        location = f["file_path"] or "unknown"
        if f["line_number"]:
            location = f"{location}:{f['line_number']}"
        badge = " [cross-validated]" if f["cross_validated"] else ""
        lines.append(f"  {i}. [{f['severity']}] {f['vuln_type']}{badge}")
        lines.append(f"     {location}")
        if f["pci_dss_requirements"]:
            lines.append(
                f"     PCI-DSS: {', '.join(f['pci_dss_requirements'])}"
            )

    remaining = verdict["blocking_count"] - max_listed
    if remaining > 0:
        lines.append(f"  ... and {remaining} more")

    lines.append("=" * 60)
    return "\n".join(lines)


@click.command()
@click.option(
    "--input",
    "input_file",
    required=True,
    type=click.Path(),
    help="Aggregated report JSON produced by aggregate_results.py",
)
@click.option(
    "--fail-on",
    "policy_name",
    type=click.Choice(sorted(POLICIES), case_sensitive=False),
    default=DEFAULT_POLICY,
    show_default=True,
    help="Gate policy to apply",
)
@click.option(
    "--include-triaged",
    is_flag=True,
    default=False,
    help="Also block on findings already triaged as false positive or accepted risk",
)
@click.option(
    "--output",
    "output_file",
    type=click.Path(),
    default=None,
    help="Optional path to write the verdict as JSON",
)
def main(input_file, policy_name, include_triaged, output_file):
    """Evaluate a FinVault aggregated report against a gate policy."""
    try:
        with open(input_file, "r", encoding="utf-8") as f:
            report = json.load(f)
    except FileNotFoundError:
        logger.error("Aggregated report not found", extra={"file": input_file})
        click.echo(f"ERROR: no such file: {input_file}", err=True)
        sys.exit(2)
    except json.JSONDecodeError as e:
        logger.error("Aggregated report is not valid JSON", extra={"error": str(e)})
        click.echo(f"ERROR: malformed JSON in {input_file}: {e}", err=True)
        sys.exit(2)

    findings = report.get("findings")
    if findings is None:
        click.echo("ERROR: report contains no 'findings' key", err=True)
        sys.exit(2)

    verdict = evaluate(
        findings,
        policy_name=policy_name.lower(),
        ignore_triaged=not include_triaged,
    )

    click.echo("")
    click.echo(format_verdict(verdict))

    if output_file:
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(verdict, f, indent=2)
        logger.info("Verdict written", extra={"file": output_file})

    logger.info(
        "Gate evaluation complete",
        extra={
            "policy": verdict["policy"],
            "passed": verdict["passed"],
            "blocking_count": verdict["blocking_count"],
        },
    )

    sys.exit(0 if verdict["passed"] else 1)


if __name__ == "__main__":
    main()
