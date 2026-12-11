#!/usr/bin/env python3
"""HTTP layer over the scan history store.

A dashboard, or any other client, reads findings, compliance posture
and trends through it, and records triage verdicts back.

Design position:
    This module contains no SQL. Every data access goes through
    pipeline/store.py, so the CLI, this API and the test suite exercise the
    same queries. The API's job is request validation, serialisation and
    error mapping, nothing more.

    The read endpoints are the dashboard's data source. The single write
    endpoint, POST /api/findings/{fingerprint}/triage, is the reason the API
    exists at all rather than the dashboard reading the database directly:
    triage verdicts are the one thing a viewer creates, they are keyed by
    fingerprint so they persist across scans, and the enforcement gate in
    policy.py reads them. Recording a verdict from the UI therefore changes
    what blocks a future merge, and it accumulates the labelled data that
    any later prioritisation model would need.

Run:
    uvicorn pipeline.api:app --reload --port 8000
    FINVAULT_DB=scan-output/finvault_history.db uvicorn pipeline.api:app

Then:
    http://127.0.0.1:8000/docs        interactive API documentation
    http://127.0.0.1:8000/api/health  liveness and store summary
"""

import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

try:
    from pipeline import store
    from pipeline.compliance import PCI_DSS_REQUIREMENTS as _REQUIREMENTS
    from pipeline.policy import POLICIES as _POLICIES, evaluate as _evaluate
except ModuleNotFoundError:  # pragma: no cover - script-mode fallback
    import store  # type: ignore
    from compliance import PCI_DSS_REQUIREMENTS as _REQUIREMENTS  # type: ignore
    from policy import POLICIES as _POLICIES, evaluate as _evaluate  # type: ignore


# Configuration
# The database path is taken from the environment so the same process can be
# pointed at a verification run or at the committed scan output without a
# code change.

DB_PATH = os.environ.get("FINVAULT_DB", store.DEFAULT_DB_PATH)

# The dashboard is served separately during development, so the browser
# calls this API cross-origin. Origins are restricted to local development
# hosts; a deployment behind the same origin as the dashboard needs none of
# this, and a deployment on a different origin should set FINVAULT_ORIGINS
# explicitly rather than widening the default.
_DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173," \
                   "http://localhost:3000,http://127.0.0.1:3000"
ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get("FINVAULT_ORIGINS", _DEFAULT_ORIGINS).split(",")
    if o.strip()
]


app = FastAPI(
    title="FinVault API",
    version="1.0.0",
    description=(
        "Read access to FinVault scan history, findings and compliance "
        "posture, plus triage recording. All data is served from the local "
        "SQLite scan store; nothing is sent to any external service."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class TriageRequest(BaseModel):
    """A reviewer's verdict on a finding."""

    status: str = Field(
        ...,
        description="One of: " + ", ".join(store.VALID_TRIAGE_STATUSES),
        examples=["false_positive"],
    )
    notes: Optional[str] = Field(
        None,
        max_length=2000,
        description="Why this verdict was reached. Recorded with the verdict "
                    "so a later reviewer, or an auditor, can see the reasoning.",
    )
    triaged_by: Optional[str] = Field(
        None,
        max_length=200,
        description="Who recorded the verdict.",
    )


# Dashboard
# The dashboard is served by this same process so that a demonstration needs
# one command and one URL. It is a single self-contained HTML file with no
# build step and no external dependencies, so it renders without a network
# connection.

DASHBOARD = Path(__file__).parent / "dashboard" / "index.html"


@app.get("/", include_in_schema=False)
def dashboard() -> HTMLResponse:
    """Serve the dashboard."""
    if not DASHBOARD.exists():
        return HTMLResponse(
            "<h1>FinVault</h1><p>Dashboard file not found at %s. "
            "The API is still available at "
            "<a href='/docs'>/docs</a>.</p>" % DASHBOARD,
            status_code=404)
    return FileResponse(DASHBOARD, media_type="text/html")


@app.get("/api/health", tags=["meta"])
def health() -> dict:
    """Liveness check that also reports what the store currently holds."""
    try:
        stats = store.get_stats(DB_PATH)
    except Exception as e:  # the store file may not exist yet
        raise HTTPException(
            status_code=503,
            detail="Scan store unavailable at %r: %s" % (DB_PATH, e),
        )
    return {"status": "ok", "database": DB_PATH, "store": stats}


@app.get("/api/stats", tags=["meta"])
def stats() -> dict:
    """Headline counts for the store."""
    return store.get_stats(DB_PATH)


@app.get("/api/scans", tags=["scans"])
def list_scans(
    limit: int = Query(20, ge=1, le=200,
                       description="How many scans to return, newest first."),
) -> dict:
    """Return recent scans, newest first.

    This is the dashboard's trend source: each row carries the totals and
    severity breakdown for one run, so a chart of findings over time needs
    no further queries.
    """
    scans = store.get_trend(limit=limit, db_path=DB_PATH)
    delta = None
    if len(scans) >= 2:
        delta = scans[0]["total_findings"] - scans[1]["total_findings"]
    return {"scans": scans, "count": len(scans),
            "change_since_previous": delta}


@app.get("/api/scans/latest", tags=["scans"])
def latest_scan() -> dict:
    """Return the most recent scan's summary."""
    scan = store.get_latest_scan(DB_PATH)
    if scan is None:
        raise HTTPException(status_code=404,
                            detail="No scans recorded yet.")
    return scan


@app.get("/api/scans/{scan_id}", tags=["scans"])
def scan_detail(scan_id: str) -> dict:
    """Return one scan in full: totals, breakdown, movement and worst findings.

    A scan is only meaningful next to the one before it. A run reporting
    400 findings is good news after 600 and bad news after 200, so the
    comparison is computed here rather than left to the reader.

    The per-severity movement is the part worth reading closely: a drop in
    the total with a rise in CRITICAL is a worse result than the headline
    suggests, and that is exactly the shape a severity-blind summary hides.
    """
    scan = store.get_scan(scan_id, DB_PATH)
    if scan is None:
        raise HTTPException(status_code=404,
                            detail="No scan with id %r." % scan_id)

    # Locate the run immediately before this one, by recorded order.
    trend = store.get_trend(limit=200, db_path=DB_PATH)
    previous = None
    for i, row in enumerate(trend):
        if row["scan_id"] == scan_id:
            previous = trend[i + 1] if i + 1 < len(trend) else None
            break

    movement = None
    if previous:
        def shift(field: str) -> int:
            return (scan.get(field) or 0) - (previous.get(field) or 0)
        movement = {
            "total_findings": shift("total_findings"),
            "severity_critical": shift("severity_critical"),
            "severity_high": shift("severity_high"),
            "severity_medium": shift("severity_medium"),
            "severity_low": shift("severity_low"),
            "cross_validated": shift("cross_validated"),
        }

    scan["breakdown"] = store.get_scan_breakdown(scan_id, DB_PATH)
    scan["previous"] = previous
    scan["movement"] = movement
    scan["top_findings"] = store.list_findings(
        scan_id=scan_id, limit=8, db_path=DB_PATH)["findings"]
    return scan


@app.get("/api/findings", tags=["findings"])
def findings(
    scan_id: Optional[str] = Query(
        None, description="Defaults to the most recent scan."),
    severity: Optional[str] = Query(
        None, description="CRITICAL, HIGH, MEDIUM, LOW or INFO."),
    vuln_type: Optional[str] = Query(
        None, description="Normalised vulnerability type."),
    cross_validated: Optional[bool] = Query(
        None,
        description="True returns only findings confirmed by two or more "
                    "independent scanners."),
    triage_status: Optional[str] = Query(
        None, description="One of: " + ", ".join(store.VALID_TRIAGE_STATUSES)),
    scanner: Optional[str] = Query(
        None, max_length=60,
        description="Only findings this scanner contributed to, whether or "
                    "not it was the one that reported them first."),
    pci_requirement: Optional[str] = Query(
        None, max_length=10,
        description="Only findings mapped to this PCI-DSS requirement, "
                    "for example 6.2.4."),
    search: Optional[str] = Query(
        None, min_length=1, max_length=200,
        description="Substring match on file path, title, CVE or rule id."),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    """Return a filtered, paginated page of findings.

    Ordering is most-severe first and, within a severity, corroborated
    findings ahead of single-scanner ones. That is the order a reviewer
    wants: agreement between tools that disagree about formats and severity
    scales is the strongest available indication that a finding is real.
    """
    if severity and severity.upper() not in (
            "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        raise HTTPException(status_code=422,
                            detail="Unknown severity %r." % severity)
    if triage_status and triage_status not in store.VALID_TRIAGE_STATUSES:
        raise HTTPException(
            status_code=422,
            detail="Unknown triage status %r. Valid values: %s"
                   % (triage_status, ", ".join(store.VALID_TRIAGE_STATUSES)),
        )
    if pci_requirement and pci_requirement not in _REQUIREMENTS:
        raise HTTPException(
            status_code=422,
            detail="%r is not a PCI-DSS requirement this pipeline maps to."
                   % pci_requirement,
        )

    return store.list_findings(
        scan_id=scan_id,
        severity=severity,
        vuln_type=vuln_type,
        cross_validated=cross_validated,
        triage_status=triage_status,
        scanner=scanner,
        pci_requirement=pci_requirement,
        search=search,
        limit=limit,
        offset=offset,
        db_path=DB_PATH,
    )


@app.get("/api/findings/facets", tags=["findings"])
def facets(
    scan_id: Optional[str] = Query(
        None, description="Defaults to the most recent scan."),
) -> dict:
    """Return the distinct filter values present in a scan.

    Lets the dashboard build its filter controls from what the data actually
    contains rather than from the full schema enumeration, most of which
    will be empty for any given repository.
    """
    return store.get_facets(scan_id=scan_id, db_path=DB_PATH)


@app.get("/api/findings/{fingerprint}", tags=["findings"])
def finding_detail(fingerprint: str) -> dict:
    """Return one finding's latest occurrence, triage state and recurrence."""
    finding = store.get_finding(fingerprint, DB_PATH)
    if finding is None:
        raise HTTPException(
            status_code=404,
            detail="No finding with fingerprint %r." % fingerprint)
    return finding


@app.get("/api/findings/{fingerprint}/history", tags=["findings"])
def finding_history(fingerprint: str) -> dict:
    """Return every scan in which this finding appeared, oldest first.

    A finding that keeps reappearing across runs has not been fixed, which
    is a different situation from one seen once and resolved.
    """
    history = store.get_finding_history(fingerprint, DB_PATH)
    if not history:
        raise HTTPException(
            status_code=404,
            detail="No history for fingerprint %r." % fingerprint)
    return {"fingerprint": fingerprint, "occurrences": len(history),
            "history": history}


@app.post("/api/findings/{fingerprint}/triage", tags=["triage"],
          status_code=200)
def set_triage(fingerprint: str, body: TriageRequest) -> dict:
    """Record a reviewer's verdict against a finding.

    The verdict is keyed by fingerprint, so it carries forward to every
    later scan: a finding dismissed once stays dismissed. The enforcement
    gate reads these verdicts, so marking a finding a false positive or an
    accepted risk stops it blocking future merges without removing it from
    the reports.
    """
    status = body.status.strip().lower()
    if status not in store.VALID_TRIAGE_STATUSES:
        raise HTTPException(
            status_code=422,
            detail="Invalid status %r. Valid values: %s"
                   % (body.status, ", ".join(store.VALID_TRIAGE_STATUSES)),
        )

    if store.get_finding(fingerprint, DB_PATH) is None:
        raise HTTPException(
            status_code=404,
            detail="No finding with fingerprint %r." % fingerprint)

    store.set_triage(
        fingerprint=fingerprint,
        status=status,
        notes=body.notes,
        triaged_by=body.triaged_by,
        db_path=DB_PATH,
    )
    return {"fingerprint": fingerprint, "status": status,
            "finding": store.get_finding(fingerprint, DB_PATH)}


@app.get("/api/compliance", tags=["compliance"])
def compliance(
    scan_id: Optional[str] = Query(
        None, description="Defaults to the most recent scan."),
) -> dict:
    """Return per-requirement compliance posture for a scan.

    The breakdown is derived from the findings rather than stored
    separately, so it reflects current triage state. Findings a reviewer has
    dismissed are reported in a separate count, which lets the dashboard
    show posture before and after triage without conflating the two.

    The figures are an engineering progress indicator, not an assessment
    outcome: a formal determination requires a Qualified Security Assessor
    and depends on cardholder-data scope and compensating controls that a
    scanner cannot observe.
    """
    posture = store.get_compliance_posture(scan_id=scan_id, db_path=DB_PATH)

    # Attach each requirement's wording from the catalogue. Without this the
    # dashboard has to keep its own copy of all 22 titles, which is a second
    # source of truth that will drift the first time one is reworded.
    for entry in posture.get("requirements", []):
        catalogue = _REQUIREMENTS.get(entry["requirement"], {})
        entry["title"] = catalogue.get("title", "")
        entry["goal"] = catalogue.get("goal", "")

    posture["disclaimer"] = (
        "Indicative mapping for engineering triage. A formal PCI-DSS "
        "assessment requires a Qualified Security Assessor and depends on "
        "cardholder-data scope and compensating controls that a code "
        "scanner cannot observe."
    )
    return posture


@app.get("/api/compliance/{requirement}", tags=["compliance"])
def compliance_requirement(
    requirement: str,
    scan_id: Optional[str] = Query(
        None, description="Defaults to the most recent scan."),
    limit: int = Query(100, ge=1, le=500),
) -> dict:
    """Explain one PCI-DSS requirement and list the findings implicating it.

    A requirement number and a count tell a developer nothing they can
    act on. This returns three things together: what the control actually
    obliges the organisation to do, what this pipeline is able to observe
    about it and what it cannot, and the specific findings behind the
    verdict.

    The last of those matters most. A requirement is marked failing
    because particular lines of code were flagged, and a reviewer who
    disagrees with the mapping should be able to see those lines rather
    than argue with a score.
    """
    entry = _REQUIREMENTS.get(requirement)
    if entry is None:
        raise HTTPException(
            status_code=404,
            detail="%r is not a PCI-DSS requirement this pipeline maps to. "
                   "In scope: %s"
                   % (requirement, ", ".join(sorted(_REQUIREMENTS))),
        )

    page = store.list_findings(
        scan_id=scan_id, pci_requirement=requirement,
        limit=limit, db_path=DB_PATH)

    # Counted over every finding mapped to the requirement, not over the
    # page returned above. The page is a sample for display; these are the
    # figures the reader will quote.
    breakdown = store.get_requirement_breakdown(
        requirement, scan_id=scan_id, db_path=DB_PATH)
    severity_counts = breakdown["severity"]
    triage_counts = breakdown["triage"]
    dismissed = breakdown["dismissed"]
    open_count = breakdown["open"]
    findings = page["findings"]

    return {
        "requirement": requirement,
        "title": entry["title"],
        "goal": entry["goal"],
        "requires": entry.get("requires"),
        "scanner_view": entry.get("scanner_view"),
        "scan_id": page["scan_id"],
        "status": "failing" if open_count > 0 else "clean",
        "finding_count": page["total"],
        "open_count": open_count,
        "dismissed_count": dismissed,
        "severity_counts": severity_counts,
        "triage_counts": triage_counts,
        "findings": findings,
        "disclaimer": (
            "Indicative mapping for engineering triage. A formal PCI-DSS "
            "assessment requires a Qualified Security Assessor and depends "
            "on cardholder-data scope and compensating controls that a code "
            "scanner cannot observe."
        ),
    }


@app.get("/api/gate", tags=["gate"])
def gate(
    policy: str = Query(
        "balanced",
        description="One of: " + ", ".join(sorted(_POLICIES))),
    scan_id: Optional[str] = Query(
        None, description="Defaults to the most recent scan."),
) -> dict:
    """Evaluate the current scan against a gate policy.

    Returns the same verdict the continuous integration gate would reach,
    including which findings would block a merge. Triage verdicts are
    honoured, so a finding a reviewer has dismissed does not block.
    """
    if policy not in _POLICIES:
        raise HTTPException(
            status_code=422,
            detail="Unknown policy %r. Valid values: %s"
                   % (policy, ", ".join(sorted(_POLICIES))))

    page = store.list_findings(scan_id=scan_id, limit=5000, db_path=DB_PATH)
    verdict = _evaluate(page["findings"], policy_name=policy)
    verdict["scan_id"] = page["scan_id"]
    verdict["policies"] = {
        name: cfg["description"] for name, cfg in _POLICIES.items()
    }
    return verdict


@app.get("/api/training-data", tags=["meta"])
def training_data() -> dict:
    """Export triaged findings as labelled rows.

    Only fingerprints carrying a human verdict are returned; an untriaged
    finding has no label and would add noise. This endpoint exists so that
    the labelled set accumulated through the dashboard can be inspected and
    exported without shell access to the store.
    """
    rows = store.export_training_data(DB_PATH)
    return {"count": len(rows), "rows": rows}
