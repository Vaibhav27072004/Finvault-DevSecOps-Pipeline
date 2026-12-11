#!/usr/bin/env python3
"""Tests:

    1. Every read endpoint responds and reports the store's real contents
    2. Finding filters narrow correctly and reject invalid values
    3. Ordering puts severe and corroborated findings first
    4. Triage round-trips, persists, and is reflected in compliance posture
    5. Unknown ids produce 404 rather than an empty success

Each test runs against a throwaway database built by the fixtures, so no
test touches a real scan store.

Run:
    pytest pipeline/tests/test_api.py -v
"""

import importlib
import os

import pytest
from fastapi.testclient import TestClient

from pipeline import store


def _finding(fingerprint, severity="HIGH", vuln_type="SQL_INJECTION",
             cross_validated=False, pci=None, **kw):
    base = {
        "fingerprint": fingerprint,
        "scanner_source": "semgrep",
        "detected_by": (["semgrep", "trivy"] if cross_validated
                        else ["semgrep"]),
        "cross_validated": cross_validated,
        "duplicate_count": 2 if cross_validated else 1,
        "vuln_type": vuln_type,
        "severity": severity,
        "confidence": "HIGH",
        "file_path": "src/payment_api.py",
        "line_number": 70,
        "title": "[Semgrep] test finding",
        "description": "Test description",
        "cve_id": None,
        "cwe_id": "CWE-89",
        "rule_id": "finvault-sql-injection-fstring",
        "pci_dss_requirements": pci if pci is not None else ["6.2.4"],
    }
    base.update(kw)
    return base


def _report(findings):
    sev = {}
    for f in findings:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    return {
        "metadata": {"repository": "test-repo", "branch": "main",
                     "scan_timestamp": "2026-11-23T10:00:00+00:00"},
        "summary": {
            "total_findings": len(findings),
            "duplicates_removed": 0,
            "cross_validated_findings": sum(
                1 for f in findings if f["cross_validated"]),
            "risk_level": "CRITICAL" if sev.get("CRITICAL") else "HIGH",
            "severity_distribution": {
                k: sev.get(k, 0)
                for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        },
        "compliance": {"compliance_score": 40.0},
        "findings": findings,
    }


@pytest.fixture
def api(tmp_path, monkeypatch):
    """A TestClient bound to a throwaway store seeded with known findings."""
    db = str(tmp_path / "api-test.db")

    findings = [
        _finding("fp-crit", severity="CRITICAL",
                 vuln_type="HARDCODED_SECRET", cross_validated=True,
                 pci=["8.6.2", "3.6.1"],
                 file_path="src/payment_api.py", line_number=27),
        _finding("fp-high-x", severity="HIGH", cross_validated=True,
                 file_path="infra/main.tf", line_number=86,
                 vuln_type="IAC_MISCONFIGURATION", pci=["7.2.1"]),
        _finding("fp-high", severity="HIGH", file_path="src/dashboard.js",
                 vuln_type="XSS", pci=["6.2.4", "6.4.1"]),
        _finding("fp-med", severity="MEDIUM", file_path="src/auth.py"),
        _finding("fp-low", severity="LOW", file_path="src/util.py"),
    ]
    store.record_scan(_report(findings), db_path=db)

    monkeypatch.setenv("FINVAULT_DB", db)
    import pipeline.api as api_module
    importlib.reload(api_module)
    return TestClient(api_module.app)


class TestReadEndpoints:
    """Every read endpoint responds and reflects the seeded store."""

    def test_health_reports_store_contents(self, api):
        r = api.get("/api/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["store"]["scans"] == 1
        assert body["store"]["finding_rows"] == 5

    def test_stats(self, api):
        body = api.get("/api/stats").json()
        assert body["unique_fingerprints"] == 5

    def test_list_scans(self, api):
        body = api.get("/api/scans").json()
        assert body["count"] == 1
        assert body["scans"][0]["total_findings"] == 5

    def test_latest_scan(self, api):
        body = api.get("/api/scans/latest").json()
        assert body["severity_critical"] == 1
        assert body["severity_high"] == 2

    def test_scan_detail_by_id(self, api):
        scan_id = api.get("/api/scans/latest").json()["scan_id"]
        assert api.get("/api/scans/%s" % scan_id).status_code == 200

    def test_facets_reflect_present_data_only(self, api):
        body = api.get("/api/findings/facets").json()
        assert body["severities"] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        assert "HARDCODED_SECRET" in body["vuln_types"]
        assert set(body["scanners"]) == {"semgrep", "trivy"}

    def test_facets_carry_scanner_counts(self, api):
        """Per-scanner totals are computed over the whole scan.

        The dashboard draws its scanner-contribution chart from these.
        It once counted a fetched page of findings instead, which
        under-reported every scanner as soon as a scan grew past the page
        size — silent under-reporting of exactly the kind this project
        exists to detect, reintroduced in the UI.

        All five seeded findings name semgrep; the two corroborated ones
        also name trivy.
        """
        counts = api.get("/api/findings/facets").json()["scanner_counts"]
        assert counts == {"semgrep": 5, "trivy": 2}

    def test_scanner_counts_exceed_a_page_of_findings(self, api):
        """Counts come from the store, so paging cannot shrink them."""
        counts = api.get("/api/findings/facets").json()["scanner_counts"]
        one_row = api.get("/api/findings?limit=1").json()
        assert len(one_row["findings"]) == 1
        assert counts["semgrep"] == one_row["total"] == 5

    def test_training_data_empty_before_triage(self, api):
        assert api.get("/api/training-data").json()["count"] == 0


class TestFindings:
    """Filtering, ordering and pagination."""

    def test_returns_all_by_default(self, api):
        body = api.get("/api/findings").json()
        assert body["total"] == 5
        assert len(body["findings"]) == 5

    def test_most_severe_first(self, api):
        rows = api.get("/api/findings").json()["findings"]
        assert rows[0]["severity"] == "CRITICAL"
        assert rows[-1]["severity"] == "LOW"

    def test_corroborated_ranked_above_lone_at_same_severity(self, api):
        rows = [f for f in api.get("/api/findings").json()["findings"]
                if f["severity"] == "HIGH"]
        assert rows[0]["cross_validated"] is True
        assert rows[-1]["cross_validated"] is False

    def test_filter_by_severity(self, api):
        body = api.get("/api/findings?severity=HIGH").json()
        assert body["total"] == 2
        assert all(f["severity"] == "HIGH" for f in body["findings"])

    def test_severity_filter_is_case_insensitive(self, api):
        assert api.get("/api/findings?severity=high").json()["total"] == 2

    def test_filter_by_vuln_type(self, api):
        body = api.get("/api/findings?vuln_type=XSS").json()
        assert body["total"] == 1

    def test_filter_cross_validated(self, api):
        body = api.get("/api/findings?cross_validated=true").json()
        assert body["total"] == 2
        assert all(f["cross_validated"] for f in body["findings"])

    def test_filter_search_on_path(self, api):
        body = api.get("/api/findings?search=main.tf").json()
        assert body["total"] == 1
        assert body["findings"][0]["file_path"] == "infra/main.tf"

    def test_pagination(self, api):
        page1 = api.get("/api/findings?limit=2&offset=0").json()
        page2 = api.get("/api/findings?limit=2&offset=2").json()
        assert page1["total"] == page2["total"] == 5
        assert len(page1["findings"]) == len(page2["findings"]) == 2
        seen = {f["fingerprint"] for f in page1["findings"]}
        assert not seen & {f["fingerprint"] for f in page2["findings"]}

    def test_detected_by_is_decoded_to_a_list(self, api):
        f = api.get("/api/findings?cross_validated=true").json()["findings"][0]
        assert isinstance(f["detected_by"], list)
        assert len(f["detected_by"]) == 2

    def test_invalid_severity_rejected(self, api):
        r = api.get("/api/findings?severity=URGENT")
        assert r.status_code == 422

    def test_invalid_triage_status_rejected(self, api):
        r = api.get("/api/findings?triage_status=maybe")
        assert r.status_code == 422


class TestFindingDetail:
    """Single-finding lookups and history."""

    def test_detail_by_fingerprint(self, api):
        body = api.get("/api/findings/fp-crit").json()
        assert body["severity"] == "CRITICAL"
        assert body["triage_status"] == "new"
        assert body["occurrences"] == 1

    def test_unknown_fingerprint_is_404(self, api):
        assert api.get("/api/findings/nope").status_code == 404

    def test_history(self, api):
        body = api.get("/api/findings/fp-crit/history").json()
        assert body["occurrences"] == 1

    def test_history_unknown_is_404(self, api):
        assert api.get("/api/findings/nope/history").status_code == 404


# Triage
# This is the only write path, and the reason the API exists rather than the
# dashboard reading SQLite directly.

class TestTriage:
    """Recording and persisting reviewer verdicts."""

    def test_record_verdict(self, api):
        r = api.post("/api/findings/fp-crit/triage",
                     json={"status": "false_positive",
                           "notes": "test fixture credential",
                           "triaged_by": "reviewer"})
        assert r.status_code == 200
        assert r.json()["finding"]["triage_status"] == "false_positive"

    def test_verdict_persists_to_later_reads(self, api):
        api.post("/api/findings/fp-high/triage",
                 json={"status": "accepted_risk"})
        assert api.get("/api/findings/fp-high").json()["triage_status"] \
            == "accepted_risk"

    def test_verdict_is_filterable(self, api):
        api.post("/api/findings/fp-med/triage",
                 json={"status": "confirmed"})
        body = api.get("/api/findings?triage_status=confirmed").json()
        assert body["total"] == 1
        assert body["findings"][0]["fingerprint"] == "fp-med"

    def test_untriaged_findings_report_as_new(self, api):
        body = api.get("/api/findings?triage_status=new").json()
        assert body["total"] == 5

    def test_verdict_can_be_revised(self, api):
        api.post("/api/findings/fp-low/triage",
                 json={"status": "false_positive"})
        api.post("/api/findings/fp-low/triage",
                 json={"status": "confirmed"})
        assert api.get("/api/findings/fp-low").json()["triage_status"] \
            == "confirmed"

    def test_invalid_status_rejected(self, api):
        r = api.post("/api/findings/fp-crit/triage",
                     json={"status": "not-a-status"})
        assert r.status_code == 422

    def test_triage_of_unknown_finding_is_404(self, api):
        r = api.post("/api/findings/nope/triage",
                     json={"status": "confirmed"})
        assert r.status_code == 404

    def test_triage_produces_training_rows(self, api):
        assert api.get("/api/training-data").json()["count"] == 0
        api.post("/api/findings/fp-crit/triage",
                 json={"status": "false_positive"})
        body = api.get("/api/training-data").json()
        assert body["count"] == 1
        assert body["rows"][0]["label_actionable"] == 0


class TestDrilldownFilters:
    """Filters that exist so a figure elsewhere can be opened.

    Every count the dashboard shows — a severity bar, a scanner's
    contribution, a failing requirement — has to resolve to the findings
    behind it, or the reader is left to reconstruct the query by hand.
    """

    def test_filter_by_scanner(self, api):
        """All five seeded findings name semgrep; two also name trivy."""
        assert api.get("/api/findings?scanner=semgrep").json()["total"] == 5
        assert api.get("/api/findings?scanner=trivy").json()["total"] == 2

    def test_scanner_filter_matches_contributors_not_just_reporter(self, api):
        """A scanner that corroborated a finding counts as having found it.

        scanner_source names one tool; detected_by names every tool that
        agreed. Filtering on the former would hide corroboration, which is
        the signal this project is built around.
        """
        body = api.get("/api/findings?scanner=trivy").json()
        assert {f["fingerprint"] for f in body["findings"]} \
            == {"fp-crit", "fp-high-x"}
        assert all(f["scanner_source"] == "semgrep"
                   for f in body["findings"])

    def test_scanner_filter_does_not_match_on_a_prefix(self, api):
        """'semgrep' must not be matched by a search for 'semg'."""
        assert api.get("/api/findings?scanner=semg").json()["total"] == 0

    def test_filter_by_pci_requirement(self, api):
        """8.6.2 is on the secret alone; 6.2.4 is the fixture's default."""
        assert api.get(
            "/api/findings?pci_requirement=8.6.2").json()["total"] == 1
        assert api.get(
            "/api/findings?pci_requirement=6.2.4").json()["total"] == 3

    def test_pci_filter_does_not_match_on_a_prefix(self, api):
        """6.2.4 must not be caught by a query for 6.2."""
        r = api.get("/api/findings?pci_requirement=6.2")
        assert r.status_code == 422

    def test_unknown_pci_requirement_rejected(self, api):
        assert api.get(
            "/api/findings?pci_requirement=99.9.9").status_code == 422

    def test_filters_combine(self, api):
        body = api.get(
            "/api/findings?pci_requirement=6.2.4&severity=HIGH").json()
        assert body["total"] == 1
        assert body["findings"][0]["fingerprint"] == "fp-high"


class TestRequirementDetail:
    """One PCI requirement, explained, with its evidence attached.

    A requirement number and a count are not actionable. The endpoint
    has to carry the control's wording, the limits of what a scanner can
    say about it, and the findings themselves.
    """

    def test_returns_the_catalogue_wording(self, api):
        d = api.get("/api/compliance/8.6.2").json()
        assert d["requirement"] == "8.6.2"
        assert "hard-coded" in d["title"].lower()
        assert d["goal"]

    def test_explains_the_control_and_the_scanner_limits(self, api):
        """Both explanatory fields are present and non-trivial."""
        d = api.get("/api/compliance/8.6.2").json()
        assert len(d["requires"]) > 60
        assert len(d["scanner_view"]) > 60

    def test_every_in_scope_requirement_is_explained(self, api):
        """No requirement may ship with the explanation left empty."""
        from pipeline.compliance import PCI_DSS_REQUIREMENTS
        for req in PCI_DSS_REQUIREMENTS:
            d = api.get("/api/compliance/%s" % req).json()
            assert d["requires"], "%s has no 'requires' text" % req
            assert d["scanner_view"], "%s has no 'scanner_view' text" % req

    def test_carries_the_findings_behind_the_verdict(self, api):
        d = api.get("/api/compliance/8.6.2").json()
        assert d["finding_count"] == 1
        assert d["findings"][0]["fingerprint"] == "fp-crit"
        assert d["severity_counts"] == {"CRITICAL": 1}

    def test_counts_cover_every_finding_not_just_the_page(self, api):
        """Asking for one finding must not shrink the reported counts.

        The counts are what a reader quotes; the list is a sample. A
        requirement with more findings than the page holds would
        otherwise report a smaller, better-looking posture than the truth.
        """
        full = api.get("/api/compliance/6.2.4").json()
        paged = api.get("/api/compliance/6.2.4?limit=1").json()
        assert len(paged["findings"]) == 1
        assert paged["finding_count"] == full["finding_count"] == 3
        assert paged["severity_counts"] == full["severity_counts"]
        assert sum(paged["severity_counts"].values()) == 3

    def test_status_reflects_open_findings(self, api):
        assert api.get("/api/compliance/8.6.2").json()["status"] == "failing"

    def test_triage_clears_the_requirement(self, api):
        """Dismissing the only finding leaves the requirement clean.

        The finding stays listed — it is still the evidence — but it no
        longer counts as open, which is what posture is measured on.
        """
        api.post("/api/findings/fp-crit/triage",
                 json={"status": "false_positive"})
        d = api.get("/api/compliance/8.6.2").json()
        assert d["status"] == "clean"
        assert d["open_count"] == 0
        assert d["dismissed_count"] == 1
        assert d["finding_count"] == 1

    def test_requirement_with_no_findings_is_clean(self, api):
        d = api.get("/api/compliance/10.3.2").json()
        assert d["status"] == "clean"
        assert d["findings"] == []

    def test_unknown_requirement_is_404(self, api):
        assert api.get("/api/compliance/99.9.9").status_code == 404

    def test_posture_list_carries_titles(self, api):
        """So the dashboard does not keep its own copy of the catalogue."""
        for entry in api.get("/api/compliance").json()["requirements"]:
            assert entry["title"]
            assert entry["goal"]


class TestScanDetail:
    """A scan opened in full: breakdown, movement and worst findings."""

    def test_includes_breakdown(self, api):
        sid = api.get("/api/scans/latest").json()["scan_id"]
        b = api.get("/api/scans/%s" % sid).json()["breakdown"]
        assert b["severity"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 1,
                                 "LOW": 1}
        assert b["scanners"] == {"semgrep": 5, "trivy": 2}
        assert b["vuln_types"]["SQL_INJECTION"] == 2

    def test_breakdown_counts_every_row_not_a_page(self, api):
        """Totals come from the database, so paging cannot shrink them."""
        sid = api.get("/api/scans/latest").json()["scan_id"]
        b = api.get("/api/scans/%s" % sid).json()["breakdown"]
        assert sum(b["severity"].values()) == 5

    def test_includes_top_findings_most_severe_first(self, api):
        sid = api.get("/api/scans/latest").json()["scan_id"]
        top = api.get("/api/scans/%s" % sid).json()["top_findings"]
        assert top[0]["severity"] == "CRITICAL"

    def test_single_scan_has_no_movement(self, api):
        """Nothing to compare against must read as absent, not as zero."""
        sid = api.get("/api/scans/latest").json()["scan_id"]
        assert api.get("/api/scans/%s" % sid).json()["movement"] is None

    def test_movement_is_signed_against_the_previous_scan(
            self, tmp_path, monkeypatch):
        db = str(tmp_path / "movement.db")
        earlier = _report([
            _finding("a", severity="CRITICAL"), _finding("b"),
            _finding("c"), _finding("d"),
        ])
        earlier["metadata"]["scan_timestamp"] = "2026-11-23T09:00:00+00:00"
        later = _report([
            _finding("a", severity="CRITICAL"),
            _finding("e", severity="CRITICAL"),
        ])
        later["metadata"]["scan_timestamp"] = "2026-11-23T10:00:00+00:00"
        store.record_scan(earlier, db_path=db)
        store.record_scan(later, db_path=db)

        monkeypatch.setenv("FINVAULT_DB", db)
        import pipeline.api as api_module
        importlib.reload(api_module)
        client = TestClient(api_module.app)

        sid = client.get("/api/scans/latest").json()["scan_id"]
        m = client.get("/api/scans/%s" % sid).json()["movement"]
        # Fewer findings overall, but more of them critical: the headline
        # improves while the posture worsens.
        assert m["total_findings"] == -2
        assert m["severity_critical"] == 1

    def test_dismissed_count_reflects_triage(self, api):
        sid = api.get("/api/scans/latest").json()["scan_id"]
        assert api.get(
            "/api/scans/%s" % sid).json()["breakdown"]["dismissed"] == 0
        api.post("/api/findings/fp-low/triage",
                 json={"status": "accepted_risk"})
        assert api.get(
            "/api/scans/%s" % sid).json()["breakdown"]["dismissed"] == 1

    def test_scans_sharing_a_timestamp_order_by_insertion(
            self, tmp_path, monkeypatch):
        """The latest of two same-second scans is the one recorded last.

        Almost every query resolves "the latest scan" first, so an
        ambiguous ordering here would make the whole dashboard show a
        different run depending on the engine's mood.
        """
        db = str(tmp_path / "tie.db")
        for n in (1, 2, 3):
            report = _report([_finding("fp-%d" % i) for i in range(n)])
            report["metadata"]["scan_timestamp"] = "2026-11-23T10:00:00+00:00"
            store.record_scan(report, db_path=db)

        monkeypatch.setenv("FINVAULT_DB", db)
        import pipeline.api as api_module
        importlib.reload(api_module)
        client = TestClient(api_module.app)

        assert client.get(
            "/api/scans/latest").json()["total_findings"] == 3
        assert [s["total_findings"]
                for s in client.get("/api/scans").json()["scans"]] == [3, 2, 1]

    def test_unknown_scan_is_404(self, api):
        assert api.get("/api/scans/nope").status_code == 404

    def test_latest_is_not_shadowed_by_the_id_route(self, api):
        """/api/scans/latest must keep resolving to the latest scan."""
        assert api.get("/api/scans/latest").status_code == 200


class TestGate:
    """The gate endpoint re-evaluates stored findings under any policy.

    The seeded store holds one CRITICAL (corroborated), one HIGH
    (corroborated), one HIGH (single scanner), one MEDIUM and one LOW, so
    each policy has a different, predictable blocking count. That is what
    makes the policy selector worth showing: the same findings, a different
    merge decision.
    """

    def test_default_policy_is_balanced(self, api):
        assert api.get("/api/gate").json()["policy"] == "balanced"

    def test_none_never_blocks(self, api):
        body = api.get("/api/gate?policy=none").json()
        assert body["passed"] is True
        assert body["blocking_count"] == 0

    def test_critical_blocks_only_critical(self, api):
        body = api.get("/api/gate?policy=critical").json()
        assert body["blocking_count"] == 1
        assert body["blocking_findings"][0]["fingerprint"] == "fp-crit"

    def test_balanced_adds_corroborated_high(self, api):
        body = api.get("/api/gate?policy=balanced").json()
        assert body["passed"] is False
        assert body["blocking_count"] == 2
        assert {f["fingerprint"] for f in body["blocking_findings"]} \
            == {"fp-crit", "fp-high-x"}

    def test_strict_blocks_uncorroborated_high_too(self, api):
        assert api.get("/api/gate?policy=strict").json()["blocking_count"] == 3

    def test_paranoid_blocks_medium_and_above(self, api):
        assert api.get(
            "/api/gate?policy=paranoid").json()["blocking_count"] == 4

    def test_policy_descriptions_offered_for_the_selector(self, api):
        policies = api.get("/api/gate").json()["policies"]
        assert set(policies) == {"none", "critical", "balanced", "strict",
                                 "paranoid"}
        assert all(isinstance(v, str) and v for v in policies.values())

    def test_invalid_policy_rejected(self, api):
        assert api.get("/api/gate?policy=lenient").status_code == 422

    def test_triage_releases_the_gate(self, api):
        """Dismissing the blocking findings turns a FAIL into a PASS.

        This is the loop the project exists to demonstrate: a human
        verdict keyed by fingerprint changes the merge decision without
        the finding being deleted or the scanners being re-run.
        """
        assert api.get("/api/gate").json()["passed"] is False
        for fp in ("fp-crit", "fp-high-x"):
            api.post("/api/findings/%s/triage" % fp,
                     json={"status": "false_positive"})
        body = api.get("/api/gate").json()
        assert body["passed"] is True
        assert body["blocking_count"] == 0
        # The findings are released, not hidden.
        assert api.get("/api/findings").json()["total"] == 5

    def test_gate_reports_the_scan_it_judged(self, api):
        body = api.get("/api/gate").json()
        assert body["scan_id"]
        assert body["scan_id"] == api.get(
            "/api/scans/latest").json()["scan_id"]

    def test_empty_store_passes_rather_than_errors(self, tmp_path,
                                                   monkeypatch):
        db = str(tmp_path / "gate-empty.db")
        store.connect(db).close()
        monkeypatch.setenv("FINVAULT_DB", db)
        import pipeline.api as api_module
        importlib.reload(api_module)
        body = TestClient(api_module.app).get("/api/gate").json()
        assert body["passed"] is True
        assert body["blocking_count"] == 0


class TestDashboardPage:
    """The root path serves the operator dashboard.

    Serving the page from the API itself is deliberate: one process, one
    URL, no build step and no external fetches, so the dashboard works on
    a laptop with no network.
    """

    def test_root_serves_html(self, api):
        r = api.get("/")
        assert r.status_code == 200
        assert "text/html" in r.headers["content-type"]

    def test_page_is_complete(self, api):
        body = api.get("/").text
        assert "FinVault" in body
        assert "</html>" in body

    def test_page_fetches_nothing_externally(self, api):
        """No CDN, no web fonts — an offline venue must not degrade it."""
        body = api.get("/").text
        for marker in ("https://", "//cdn.", "@import url(http"):
            assert marker not in body

    def test_openapi_still_documents_the_api(self, api):
        """The page route is hidden from the schema; the API is not."""
        paths = api.get("/openapi.json").json()["paths"]
        assert "/" not in paths
        assert "/api/findings" in paths
        assert "/api/gate" in paths


class TestCompliance:
    """Per-requirement posture, and its response to triage."""

    def test_aggregates_requirements_from_findings(self, api):
        body = api.get("/api/compliance").json()
        reqs = {r["requirement"]: r for r in body["requirements"]}
        assert "6.2.4" in reqs
        assert "8.6.2" in reqs
        assert body["requirements_failing"] > 0

    def test_counts_findings_per_requirement(self, api):
        reqs = {r["requirement"]: r
                for r in api.get("/api/compliance").json()["requirements"]}
        # 6.2.4 is attached to the XSS finding plus the three defaults
        assert reqs["6.2.4"]["finding_count"] >= 1

    def test_highest_severity_tracked(self, api):
        reqs = {r["requirement"]: r
                for r in api.get("/api/compliance").json()["requirements"]}
        assert reqs["8.6.2"]["highest_severity"] == "CRITICAL"

    def test_ordered_by_severity(self, api):
        reqs = api.get("/api/compliance").json()["requirements"]
        assert reqs[0]["highest_severity"] == "CRITICAL"

    def test_dismissed_findings_move_out_of_failing_count(self, api):
        before = api.get("/api/compliance").json()
        reqs_before = {r["requirement"]: r for r in before["requirements"]}
        assert reqs_before["8.6.2"]["finding_count"] == 1

        api.post("/api/findings/fp-crit/triage",
                 json={"status": "false_positive"})

        after = api.get("/api/compliance").json()
        reqs_after = {r["requirement"]: r for r in after["requirements"]}
        assert reqs_after["8.6.2"]["finding_count"] == 0
        assert reqs_after["8.6.2"]["dismissed_count"] == 1

    def test_disclaimer_present(self, api):
        """The score must not be presented as an assessment outcome."""
        body = api.get("/api/compliance").json()
        assert "Qualified Security Assessor" in body["disclaimer"]


class TestEmptyStore:
    """The API must degrade gracefully before any scan is recorded."""

    @pytest.fixture
    def empty_api(self, tmp_path, monkeypatch):
        db = str(tmp_path / "empty.db")
        store.connect(db).close()
        monkeypatch.setenv("FINVAULT_DB", db)
        import pipeline.api as api_module
        importlib.reload(api_module)
        return TestClient(api_module.app)

    def test_health_still_ok(self, empty_api):
        assert empty_api.get("/api/health").status_code == 200

    def test_scans_empty(self, empty_api):
        assert empty_api.get("/api/scans").json()["count"] == 0

    def test_latest_scan_is_404(self, empty_api):
        assert empty_api.get("/api/scans/latest").status_code == 404

    def test_findings_empty_not_error(self, empty_api):
        body = empty_api.get("/api/findings").json()
        assert body["total"] == 0
        assert body["findings"] == []

    def test_compliance_empty_not_error(self, empty_api):
        body = empty_api.get("/api/compliance").json()
        assert body["requirements"] == []
