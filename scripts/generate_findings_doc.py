#!/usr/bin/env python3
"""Generates Findings.md and the cross-reference analysis.

Both are built from the actual aggregated scan report and checked
against the planted vulnerability manifest.

Script:     scripts/generate_findings_doc.py

Why this exists:
    These documents used to be written by hand. They went stale immediately:
    they described a two-scanner run that produced 22 findings, claimed
    seven findings in a file that had since been remediated, and reported
    detection rates nobody could re-derive. A reader had no way to tell
    which numbers were still true.

    Generating them means the numbers are whatever the last scan actually
    produced, and the detection rate is measured against a declared
    manifest rather than asserted.

Usage:
    python scripts/generate_findings_doc.py         --input scan-output/finvault_aggregated_report.json         --manifest target-repo/PLANTED_VULNERABILITIES.yml         --output Findings.md

Exit codes:
    0  document generated
    1  a planted vulnerability was not detected (regression)
    2  inputs missing or malformed
"""

import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import click
import yaml


def _load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_yaml(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _findings_index(findings: list[dict]) -> dict:
    """Index findings for manifest matching.

    Returns a mapping of (file_path, cwe_id) -> list of findings, plus
    per-file and per-scanner views.
    """
    by_file_cwe = defaultdict(list)
    by_file = defaultdict(list)
    for f in findings:
        path = f.get("file_path") or "unknown"
        by_file[path].append(f)
        by_file_cwe[(path, f.get("cwe_id"))].append(f)
    return {"by_file_cwe": by_file_cwe, "by_file": by_file}


def _check_code_expectations(manifest: dict, index: dict) -> list[dict]:
    """Check each declared code-level vulnerability against scan results."""
    results = []
    for entry in manifest.get("code", []) or []:
        path = entry["file"]
        cwe = entry.get("cwe")
        matches = index["by_file_cwe"].get((path, cwe), [])

        # Fall back to a file-level match: a scanner may classify the same
        # flaw under a related CWE, which is a mapping difference rather
        # than a miss.
        if not matches:
            matches = [
                f for f in index["by_file"].get(path, [])
                if f.get("cwe_id") == cwe
            ]

        detected_by = sorted({
            s for f in matches for s in (f.get("detected_by") or [f.get("scanner_source")]) if s
        })

        results.append({
            "file": path,
            "cwe": cwe,
            "description": entry.get("description", ""),
            "expected_instances": entry.get("instances", 1),
            "found": len(matches),
            "detected": bool(matches),
            "detected_by": detected_by,
            "expected_scanners": entry.get("expect_scanners", []),
            "severity": matches[0].get("severity") if matches else None,
        })
    return results


def _check_category_expectations(
    manifest: dict, index: dict, section: str
) -> list[dict]:
    """Check file-level category expectations (IaC, dependencies)."""
    results = []
    for entry in manifest.get(section, []) or []:
        path = entry["file"]
        matches = index["by_file"].get(path, [])
        detected_by = sorted({
            s for f in matches for s in (f.get("detected_by") or [f.get("scanner_source")]) if s
        })
        results.append({
            "file": path,
            "category": entry.get("category", ""),
            "found": len(matches),
            "detected": bool(matches),
            "detected_by": detected_by,
            "expected_scanners": entry.get("expect_scanners", []),
        })
    return results


def _check_remediated(manifest: dict, index: dict) -> list[dict]:
    """Check that remediated files produce no findings.

    A finding here is a false positive, which matters as much as a miss:
    it is what trains developers to stop reading the reports.
    """
    results = []
    for entry in manifest.get("remediated", []) or []:
        path = entry["file"]
        matches = index["by_file"].get(path, [])
        results.append({
            "file": path,
            "description": entry.get("description", "").strip(),
            "expected": entry.get("expect_findings", 0),
            "actual": len(matches),
            "clean": len(matches) == entry.get("expect_findings", 0),
        })
    return results


def _render(report: dict, checks: dict) -> str:
    """Render the Findings document."""
    summary = report.get("summary") or {}
    metadata = report.get("metadata") or {}
    compliance = report.get("compliance") or {}
    findings = report.get("findings") or []

    severity = summary.get("severity_distribution") or {}
    scanner_counts = Counter()
    for f in findings:
        for s in (f.get("detected_by") or [f.get("scanner_source")]):
            if s:
                scanner_counts[s] += 1

    code = checks["code"]
    infra = checks["infrastructure"]
    deps = checks["dependencies"]
    remediated = checks["remediated"]

    detected_code = sum(1 for c in code if c["detected"])
    detected_infra = sum(1 for c in infra if c["detected"])
    detected_deps = sum(1 for c in deps if c["detected"])
    total_expected = len(code) + len(infra) + len(deps)
    total_detected = detected_code + detected_infra + detected_deps
    rate = (total_detected / total_expected * 100) if total_expected else 0.0

    L = []
    A = L.append

    A("# FinVault — Pipeline Findings")
    A("")
    A("> Generated by `scripts/generate_findings_doc.py` from the aggregated")
    A("> scan report. Do not edit by hand — rerun the script instead.")
    A("")
    A(f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ")
    A(f"**Repository:** {metadata.get('repository') or 'local'}  ")
    A(f"**Branch:** {metadata.get('branch') or 'local'}")
    A("")
    A("---")
    A("")

    # --- Scan result -------------------------------------------------------
    A("## Scan result")
    A("")
    A("| Metric | Value |")
    A("|---|---|")
    A(f"| Total findings | **{summary.get('total_findings', len(findings))}** |")
    A(f"| Risk level | **{summary.get('risk_level', 'UNKNOWN')}** |")
    A(f"| Duplicates removed | {summary.get('duplicates_removed', 0)} |")
    A(f"| Cross-validated | {summary.get('cross_validated_findings', 0)} |")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if severity.get(sev):
            A(f"| {sev.title()} | {severity[sev]} |")
    if compliance.get("compliance_score") is not None:
        A(
            f"| PCI-DSS requirements failing | "
            f"{compliance.get('requirements_failing')} of "
            f"{compliance.get('requirements_in_scope')} |"
        )
    A("")

    A("### Scanner contributions")
    A("")
    A("| Scanner | Findings |")
    A("|---|---|")
    for scanner, count in scanner_counts.most_common():
        A(f"| {scanner} | {count} |")
    A("")
    A(
        "A finding corroborated by several scanners is counted under each of "
        "them, so these figures sum to more than the total."
    )
    A("")
    A("---")
    A("")

    # --- Detection against the manifest ------------------------------------
    A("## Detection against the planted manifest")
    A("")
    A(
        f"**{total_detected} of {total_expected} declared vulnerabilities "
        f"detected ({rate:.0f}%).**"
    )
    A("")
    A("Expectations are declared in `target-repo/PLANTED_VULNERABILITIES.yml`")
    A("and checked against this scan, so this figure is measured rather than")
    A("asserted. A regression in a scanner rule shows up here as a miss.")
    A("")

    A("### Code-level")
    A("")
    A("| Status | File | CWE | Vulnerability | Detected by |")
    A("|---|---|---|---|---|")
    for c in code:
        mark = "detected" if c["detected"] else "**MISSED**"
        detectors = ", ".join(c["detected_by"]) if c["detected_by"] else "—"
        A(
            f"| {mark} | `{c['file']}` | {c['cwe']} | "
            f"{c['description']} | {detectors} |"
        )
    A("")

    A("### Infrastructure as code")
    A("")
    A("| Status | File | Category | Detected by |")
    A("|---|---|---|---|")
    for c in infra:
        mark = "detected" if c["detected"] else "**MISSED**"
        detectors = ", ".join(c["detected_by"]) if c["detected_by"] else "—"
        A(f"| {mark} | `{c['file']}` | {c['category']} | {detectors} |")
    A("")

    A("### Dependencies")
    A("")
    A("| Status | File | Category | Detected by |")
    A("|---|---|---|---|")
    for c in deps:
        mark = "detected" if c["detected"] else "**MISSED**"
        detectors = ", ".join(c["detected_by"]) if c["detected_by"] else "—"
        A(f"| {mark} | `{c['file']}` | {c['category']} | {detectors} |")
    A("")
    A("---")
    A("")

    # --- Remediated files ---------------------------------------------------
    A("## Remediated code — false-positive check")
    A("")
    A(
        "These files previously carried vulnerabilities and have since been "
        "fixed. They stay in the fixture on purpose: a scanner that still "
        "reports them is producing false positives, which is as damaging as "
        "a miss, because it is what teaches developers to ignore the report."
    )
    A("")
    A("| Status | File | Expected | Actual |")
    A("|---|---|---|---|")
    for r in remediated:
        mark = "clean" if r["clean"] else "**FALSE POSITIVE**"
        A(f"| {mark} | `{r['file']}` | {r['expected']} | {r['actual']} |")
    A("")
    for r in remediated:
        if r["description"]:
            A(f"- `{r['file']}`: {r['description']}")
    A("")
    A("---")
    A("")

    # --- Cross-validation ---------------------------------------------------
    cross = [f for f in findings if f.get("cross_validated")]
    A("## Cross-validated findings")
    A("")
    if cross:
        A(
            f"{len(cross)} findings were reported independently by two or "
            f"more scanners. Agreement between tools that parse different "
            f"formats, use different severity scales and disagree about "
            f"paths is the strongest false-positive filter available "
            f"without a model."
        )
        A("")
        A("| Severity | Type | Location | Scanners |")
        A("|---|---|---|---|")
        for f in sorted(
            cross,
            key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(
                (x.get("severity") or "").upper(), 4
            ),
        ):
            loc = f.get("file_path") or "unknown"
            if f.get("line_number"):
                loc = f"{loc}:{f['line_number']}"
            A(
                f"| {f.get('severity')} | {f.get('vuln_type')} | "
                f"`{loc}` | {', '.join(f.get('detected_by') or [])} |"
            )
    else:
        A("No findings were corroborated by more than one scanner in this run.")
    A("")

    if compliance.get("violations"):
        A("---")
        A("")
        A("## PCI-DSS requirements with violations")
        A("")
        A("| Requirement | Highest severity | Findings | Control |")
        A("|---|---|---|---|")
        for v in compliance["violations"]:
            A(
                f"| `{v['requirement']}` | {v['highest_severity']} | "
                f"{v['finding_count']} | {v['title']} |"
            )
        A("")
        A(f"_{compliance.get('disclaimer', '')}_")
        A("")

    return "\n".join(L)


@click.command()
@click.option(
    "--input", "input_file",
    default="scan-output/finvault_aggregated_report.json",
    show_default=True,
    help="Aggregated report JSON",
)
@click.option(
    "--manifest",
    default="target-repo/PLANTED_VULNERABILITIES.yml",
    show_default=True,
    help="Planted vulnerability manifest",
)
@click.option(
    "--output", "output_file",
    default="Findings.md",
    show_default=True,
    help="Document to write",
)
@click.option(
    "--fail-on-miss",
    is_flag=True,
    default=False,
    help="Exit 1 if a declared vulnerability was not detected",
)
def main(input_file, manifest, output_file, fail_on_miss):
    """Generate the findings document from real scan output."""
    try:
        report = _load_json(input_file)
        manifest_data = _load_yaml(manifest)
    except FileNotFoundError as e:
        click.echo(f"ERROR: {e}", err=True)
        sys.exit(2)
    except (json.JSONDecodeError, yaml.YAMLError) as e:
        click.echo(f"ERROR: malformed input: {e}", err=True)
        sys.exit(2)

    findings = report.get("findings")
    if findings is None:
        click.echo("ERROR: report has no 'findings' key", err=True)
        sys.exit(2)

    index = _findings_index(findings)
    checks = {
        "code": _check_code_expectations(manifest_data, index),
        "infrastructure": _check_category_expectations(
            manifest_data, index, "infrastructure"
        ),
        "dependencies": _check_category_expectations(
            manifest_data, index, "dependencies"
        ),
        "remediated": _check_remediated(manifest_data, index),
    }

    document = _render(report, checks)
    Path(output_file).write_text(document, encoding="utf-8")

    missed = [
        c for section in ("code", "infrastructure", "dependencies")
        for c in checks[section] if not c["detected"]
    ]
    false_positives = [r for r in checks["remediated"] if not r["clean"]]

    total = sum(len(checks[s]) for s in ("code", "infrastructure", "dependencies"))
    detected = total - len(missed)

    click.echo("")
    click.echo("=" * 60)
    click.echo("  FinVault - Findings Document Generated")
    click.echo("=" * 60)
    click.echo(f"  Output:            {output_file}")
    click.echo(f"  Findings in scan:  {len(findings)}")
    click.echo(f"  Detected:          {detected}/{total}")
    click.echo(f"  Missed:            {len(missed)}")
    click.echo(f"  False positives:   {len(false_positives)}")
    click.echo("=" * 60)

    if missed:
        click.echo("")
        click.echo("  Not detected:")
        for m in missed:
            label = m.get("description") or m.get("category") or ""
            click.echo(f"    - {m['file']}: {label}")

    if false_positives:
        click.echo("")
        click.echo("  Findings in remediated code:")
        for fp in false_positives:
            click.echo(f"    - {fp['file']}: {fp['actual']} (expected {fp['expected']})")

    click.echo("")

    if fail_on_miss and missed:
        sys.exit(1)


if __name__ == "__main__":
    main()
