#!/usr/bin/env python3
"""Freeze the live dashboard into a single HTML file.

Data and all, so it opens with a double-click and needs no server.

Why this exists:
    The dashboard normally reads from the API, which reads from the scan
    store. That is the right architecture, but it means a demonstration
    depends on a process starting, a port being free, and a database being
    where it was left. None of those are certain on someone else's machine
    or a borrowed projector laptop.

    This script answers that by recording every response the dashboard
    asks for and embedding them in a copy of the page. The copy renders
    the same markup through the same code paths — only the transport is
    replaced. It is a fallback for a demonstration, not a second
    implementation to keep in step.

What it is not:
    The snapshot is read-only. Triage writes are refused with a visible
    notice rather than silently dropped, because a reviewer verdict that
    appears to save and then vanishes is worse than one that is plainly
    unavailable.

Usage:
    python pipeline/dashboard/build_snapshot.py
    python pipeline/dashboard/build_snapshot.py --db scan-output/finvault_history.db
    python pipeline/dashboard/build_snapshot.py --output demo.html
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_DB = "scan-output/finvault_history.db"
DEFAULT_OUTPUT = HERE / "finvault-dashboard-offline.html"

# The corpus the snapshot filters, sorts and pages over to answer the
# table's queries offline. Not a URL the dashboard requests: it is the
# snapshot's stand-in for the database.
FINDINGS_KEY = "/api/findings?limit=500"

# Every request the dashboard issues on load or in response to a control.
# Kept explicit rather than scraped from the page, so an endpoint added to
# the dashboard without a snapshot entry fails loudly in review instead of
# producing a snapshot with a dead tab.
CAPTURE = [
    "/api/health",
    "/api/scans/latest",
    "/api/scans?limit=20",
    "/api/compliance",
    "/api/findings/facets",
    "/api/findings?limit=500",
    "/api/findings?cross_validated=true&limit=10",
    "/api/gate?policy=none",
    "/api/gate?policy=critical",
    "/api/gate?policy=balanced",
    "/api/gate?policy=strict",
    "/api/gate?policy=paranoid",
]


def capture(db_path: str, max_findings: int = 500,
            max_details: int = 500, max_req_findings: int = 100) -> dict:
    """Record each endpoint's response by calling the real application.

    Args:
        db_path: Scan store to read
        max_findings: Rows embedded in the findings table
        max_details: Drawer views embedded. These dominate the file size,
            so a smaller number trades depth for a page that opens
            quickly on a modest machine.
        max_req_findings: Evidence rows embedded per PCI requirement.
    """
    os.environ["FINVAULT_DB"] = db_path

    import importlib
    from fastapi.testclient import TestClient

    import pipeline.api as api_module
    importlib.reload(api_module)
    client = TestClient(api_module.app)

    responses = {}
    for path in CAPTURE:
        # The dashboard asks for this exact string, so it stays the key
        # even when a shallower capture was requested.
        fetch_path = (path.replace("limit=500", f"limit={max_findings}")
                      if path == FINDINGS_KEY else path)
        r = client.get(fetch_path)
        if r.status_code != 200:
            raise SystemExit(
                f"  {fetch_path} returned {r.status_code}: {r.text[:200]}\n"
                f"  The snapshot would contain a broken panel. "
                f"Check that {db_path} holds a recorded scan."
            )
        responses[path] = r.json()
        print(f"  captured {path}")

    # Every PCI requirement, not only the failing ones: a reader can reach
    # a clean requirement from a finding's chips, and a snapshot that
    # 404s there would look like a broken dashboard rather than a frozen
    # one.
    try:
        from pipeline.compliance import PCI_DSS_REQUIREMENTS
    except ModuleNotFoundError:  # pragma: no cover - script-mode fallback
        from compliance import PCI_DSS_REQUIREMENTS  # type: ignore
    # Each requirement carries its own evidence list, so this limit --
    # not the requirement count -- is what decides the file size here.
    req_limit = max_req_findings
    for req in PCI_DSS_REQUIREMENTS:
        r = client.get(f"/api/compliance/{req}?limit={req_limit}")
        if r.status_code == 200:
            responses[f"/api/compliance/{req}"] = r.json()
    print(f"  captured {len(PCI_DSS_REQUIREMENTS)} requirement explanations "
          f"({req_limit} findings each at most)")

    # Scan detail views, reachable from the history table and the trend.
    scans = responses["/api/scans?limit=20"]["scans"]
    for scan in scans:
        sid = scan["scan_id"]
        r = client.get(f"/api/scans/{sid}")
        if r.status_code == 200:
            responses[f"/api/scans/{sid}"] = r.json()
    print(f"  captured {len(scans)} scan detail views")

    # Detail views come last, and cover every finding anything captured
    # above can link to -- the table, each requirement's evidence list and
    # each scan's worst findings. Capturing only the table's rows would
    # leave the requirement drawers pointing at findings the snapshot
    # cannot open, which reads as a broken dashboard.
    wanted: list = []
    seen = set()

    def want(findings, cap=None):
        for f in (findings or [])[:cap]:
            fp = f.get("fingerprint")
            if fp and fp not in seen:
                seen.add(fp)
                wanted.append(fp)

    want(responses[FINDINGS_KEY]["findings"], max_details)
    for key, value in responses.items():
        if key.startswith("/api/compliance/"):
            want(value.get("findings"))
        elif key.startswith("/api/scans/") and isinstance(value, dict):
            want(value.get("top_findings"))

    for fp in wanted:
        d = client.get(f"/api/findings/{fp}")
        if d.status_code == 200:
            responses[f"/api/findings/{fp}"] = d.json()
    print(f"  captured {len(wanted)} finding detail views "
          f"(everything the snapshot links to)")

    return responses


# The transport replacement. Relative /api/ reads are answered from the
# embedded table; writes are refused with a notice.
SHIM = """
<script>
/* ===================================================================
   Offline snapshot shim.
   Serves the recorded responses in place of the network. The page's
   own code is untouched: it still calls fetch() and still parses JSON.
   =================================================================== */
(function(){
  const DATA = __SNAPSHOT__;
  const BUILT = "__BUILT__";

  function respond(body, status){
    return Promise.resolve(new Response(JSON.stringify(body), {
      status: status || 200,
      headers: {'Content-Type':'application/json'}
    }));
  }

  const realFetch = window.fetch ? window.fetch.bind(window) : null;

  window.fetch = function(url, opts){
    const path = String(url);
    if(!path.startsWith('/api/')){
      return realFetch ? realFetch(url, opts)
                       : Promise.reject(new Error('offline snapshot'));
    }
    if(opts && opts.method && opts.method.toUpperCase() !== 'GET'){
      return respond({detail:
        'This is an offline snapshot of a scan. Triage verdicts are '+
        'recorded against the live API, which is not running here.'}, 503);
    }
    if(path in DATA) return respond(DATA[path]);

    /* Findings queries are answered by filtering the recorded page, so the
       table's filters, search and paging stay live in the snapshot. */
    if(path.startsWith('/api/findings?')){
      const q = new URLSearchParams(path.split('?')[1] || '');
      let rows = (DATA['/api/findings?limit=500'].findings || []).slice();
      const eq = (k, field) => {
        const v = q.get(k);
        if(v) rows = rows.filter(r => String(r[field]) === v);
      };
      eq('severity','severity');
      eq('vuln_type','vuln_type');
      eq('triage_status','triage_status');
      /* detected_by and pci_dss are arrays: a finding matches when the
         value appears anywhere in them, which is how the live query
         treats them too. */
      const inArray = (k, field) => {
        const v = q.get(k);
        if(v) rows = rows.filter(r => (r[field] || []).includes(v));
      };
      inArray('scanner','detected_by');
      inArray('pci_requirement','pci_dss');
      if(q.get('cross_validated') === 'true') rows = rows.filter(r => r.cross_validated);
      if(q.get('cross_validated') === 'false') rows = rows.filter(r => !r.cross_validated);
      const s = (q.get('search') || '').toLowerCase();
      if(s) rows = rows.filter(r =>
        (r.file_path||'').toLowerCase().includes(s) ||
        (r.title||'').toLowerCase().includes(s) ||
        (r.vuln_type||'').toLowerCase().includes(s));
      const total = rows.length;
      const off = parseInt(q.get('offset') || '0', 10);
      const lim = parseInt(q.get('limit') || '25', 10);
      return respond({
        scan_id: DATA['/api/findings?limit=500'].scan_id,
        total: total, count: Math.min(lim, Math.max(0, total - off)),
        limit: lim, offset: off,
        findings: rows.slice(off, off + lim)
      });
    }
    return respond({detail: 'Not captured in this snapshot: ' + path}, 404);
  };

  /* A visible, permanent marker. A snapshot that looks identical to the
     live dashboard would be a way to mislead a reviewer by accident. */
  window.addEventListener('DOMContentLoaded', function(){
    const bar = document.createElement('div');
    bar.textContent =
      'Offline snapshot \\u2014 recorded ' + BUILT + ' \\u2014 read-only';
    bar.style.cssText =
      'background:#1e3a5f;color:#cfe0f5;font:500 12px/1 system-ui,sans-serif;'+
      'padding:7px 16px;text-align:center;letter-spacing:.3px';
    document.body.insertBefore(bar, document.body.firstChild);
  });
})();
</script>
"""


def build(db_path: str, output: Path, max_findings: int = 500,
          max_details: int = 500, max_req_findings: int = 100) -> Path:
    source = HERE / "index.html"
    if not source.exists():
        raise SystemExit(f"Dashboard not found at {source}")

    print(f"Reading scan store: {db_path}")
    responses = capture(db_path, max_findings, max_details, max_req_findings)

    html = source.read_text(encoding="utf-8")
    built = datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC")

    shim = (SHIM
            .replace("__SNAPSHOT__", json.dumps(responses, separators=(",", ":")))
            .replace("__BUILT__", built))

    # Ahead of the page's own script, so fetch is replaced before first use.
    marker = "<script>"
    if marker not in html:
        raise SystemExit("Could not find the dashboard script block.")
    html = html.replace(marker, shim.strip() + "\n" + marker, 1)
    html = html.replace("<title>",
                        "<title>[Snapshot] ", 1)

    output.write_text(html, encoding="utf-8")
    size = output.stat().st_size / 1024
    print(f"\nWrote {output}  ({size:.0f} KB)")
    print("Open it directly in a browser. No server, no network, no install.")
    return output


def main() -> int:
    p = argparse.ArgumentParser(
        description="Freeze the FinVault dashboard into one offline HTML file")
    p.add_argument("--db", default=DEFAULT_DB,
                   help=f"scan store to read (default: {DEFAULT_DB})")
    p.add_argument("--output", type=Path, default=DEFAULT_OUTPUT,
                   help="where to write the snapshot")
    p.add_argument("--max-findings", type=int, default=500,
                   help="rows embedded in the findings table (default: 500)")
    p.add_argument("--max-details", type=int, default=500,
                   help="drawer views embedded; these dominate file size "
                        "(default: 500)")
    p.add_argument("--max-req-findings", type=int, default=100,
                   help="evidence rows embedded per PCI requirement "
                        "(default: 100)")
    args = p.parse_args()

    if not Path(args.db).exists():
        raise SystemExit(
            f"No scan store at {args.db}\n"
            f"Run a scan first, or pass --db with the correct path.")

    build(args.db, args.output, args.max_findings, args.max_details,
          args.max_req_findings)
    return 0


if __name__ == "__main__":
    sys.exit(main())
