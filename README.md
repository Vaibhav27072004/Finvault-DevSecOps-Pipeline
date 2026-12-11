# FinVault

A shift-left DevSecOps pipeline for financial-sector codebases. Five security
scanners run on push, their incompatible output is resolved into a single set
of findings, mapped to the PCI-DSS v4.0 requirements they violate, and used to
decide whether a merge proceeds.

The point is not that scanning early is new. It is that combining five
scanners correctly is harder than it looks, and most of the engineering here
is in that layer.

> **Status:** academic project, MCA dissertation (Bennett University).
> Evaluated against one synthetic subject, not production traffic. See
> [Limitations](#limitations) before using any of it for real decisions.

---

## Contents

- [Quick start](#quick-start)
- [Results](#results)
- [How it works](#how-it-works)
- [Usage](#usage)
- [Configuration](#configuration)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)

---

## Quick start

Requires Python 3.11+. Docker Desktop is needed only for a live scan.

**Windows** — one command, runs the test suite, demonstrates the gate and
opens the dashboard on the recorded scan:

```powershell
.\run_finvault.ps1
```

**Any platform** — the dashboard alone:

```bash
python run_dashboard.py
```

Neither modifies the recorded scan data. To re-run the scanners for real, see
[Running a live scan](#running-a-live-scan).

---

## Results

Measured against `target-repo/`, a deliberately vulnerable subject whose
planted weaknesses are declared up front in
`target-repo/PLANTED_VULNERABILITIES.yml`. That manifest is the control: it is
the only independent check on whether the pipeline is finding things or quietly
failing.

| | |
|---|---|
| Distinct findings | 586 |
| Duplicates resolved | 64 |
| Corroborated by 2+ independent scanners | 6 |
| Findings carrying a CVE | 552 |
| Findings carrying a fix version | 384 |
| **Planted vulnerabilities detected** | **22 of 22 (100%)** |

**By severity**

| CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|
| 13 | 176 | 233 | 164 |

**By scanner** — a corroborated finding counts under each scanner that found
it, so these sum to more than 586.

| Trivy | Semgrep | OWASP Dependency-Check | Checkov | TruffleHog |
|---|---|---|---|---|
| 555 | 18 | 15 | 4 | 1 |

**Compliance** — 18 of 22 in-scope PCI-DSS v4.0 requirements carried at least
one violation, for a coverage score of 18.2%. This is an engineering progress
indicator, not an assessment outcome; see [Limitations](#limitations).

**Gate** — the same 586 findings, two policies: `balanced` blocks on 17,
`strict` blocks on 189. The difference is the argument for corroboration over
raw severity.

The test suite is 286 unit tests over roughly 6,000 lines of pipeline code.

---

## How it works

```
  Semgrep ──┐
  Trivy  ───┤  (filesystem + image: two passes)
  Checkov ──┼──→ normalise ──→ aggregate ──→ compliance ──→ gate
  TruffleHog┤     1 schema      fingerprint    PCI-DSS       exit 0/1/2
  OWASP DC ─┘    41 fields       dedup +        mapping
                                 cross-val
                                      │
                                      └──→ SQLite store ──→ dashboard + API
                                           (triage persists)
```

Five scanners, six passes. Each is pinned to an exact version so a re-run
scans with the same rules:

| Scanner | Version | Scope |
|---|---|---|
| Semgrep | 1.75.0 | SAST, 11 custom financial-sector rules |
| Trivy | 0.52.2 | Dependencies, container image, IaC, secrets |
| Checkov | 3.2.145 | Infrastructure as code |
| TruffleHog | 3.78.1 | Secrets, scanning commit history |
| OWASP Dependency-Check | 10.0.3 | Software composition analysis |

### Finding identity

The central problem. Five tools report the same weakness five different ways:
a scanner in a container says `/scan/src/payment_api.py` while one on the host
says `src/payment_api.py`; two analysers disagree about which line a flaw is
on because one anchors on the sink and the other on the source; rule
identifiers share no namespace.

Each finding gets a SHA-256 fingerprint over four normalised components:

1. the canonicalised file path,
2. the vulnerability class,
3. the line number bucketed to the nearest five lines, and
4. a discriminator — the CVE identifier plus the case-folded package name.

The line bucket absorbs the disagreement between analysers without merging
genuinely distinct findings on adjacent lines. The discriminator is what keeps
two different CVEs in the same dependency from collapsing into one.

### Cross-validation

A finding confirmed by two or more *independent scanner categories* is
promoted, not filtered. Two passes of the same tool do not count as
corroboration — that would make Trivy's filesystem and image passes agree with
themselves.

This is a better basis for blocking a merge than severity alone. When
independent tools agree on a line, arguing about it usually costs more than
fixing it. Blocking on everything, by contrast, teaches people to route around
the gate.

### Why history is kept

Every scan is recorded in SQLite. Triage verdicts are keyed by fingerprint, so
a finding dismissed once stays dismissed in later scans, and the verdict
becomes a labelled training example. A multi-tool pipeline fails by
*under-reporting* rather than by erroring, and reduced output is
indistinguishable from improved code unless you can compare against what came
before.

---

## Usage

### Running a live scan

Needs Docker Desktop with Linux containers. First, restore the fixture's
commit history — TruffleHog reads commits, not the working tree, and the
planted credential lives in one:

```bash
bash scripts/restore_fixture_history.sh
```

Container image scanning needs an image tarball:

```bash
./scripts/build_target_image.sh
```

Then:

```bash
docker compose -f docker-compose.scanners.yml up --build
```

Scanners run in parallel, then normalise, aggregate and report in sequence.
Output lands in `scan-output/`. Without the image tarball the `trivy-image`
service writes an empty result and the pipeline continues.

A cold first run is slow: OWASP Dependency-Check downloads roughly 400,000 NVD
records. Set `NVD_API_KEY` to cut that to minutes.

### Pipeline stages individually

```bash
python pipeline/normalise_results.py --output-dir scan-output --validate
```

```bash
python pipeline/aggregate_results.py --input scan-output/finvault_normalised_results.json --output scan-output/finvault_aggregated_report.json
```

```bash
python pipeline/generate_report.py --input scan-output/finvault_aggregated_report.json --output-dir scan-output
```

### The gate

```bash
python pipeline/policy.py --input scan-output/finvault_aggregated_report.json --fail-on balanced
```

Exit code 0 means the policy passed, 1 means a finding met the blocking
criteria, 2 means the report could not be read. The distinction matters: a
pipeline that cannot evaluate its own input must not report success.

| Policy | Blocks on |
|---|---|
| `none` | Nothing. Report only. |
| `critical` | CRITICAL findings |
| `balanced` *(default)* | CRITICAL, or HIGH corroborated by 2+ independent scanners |
| `strict` | CRITICAL or HIGH |
| `paranoid` | MEDIUM and above |

### Scan history and triage

```bash
python pipeline/store.py record --input scan-output/finvault_aggregated_report.json
```

```bash
python pipeline/store.py trend --limit 10
```

```bash
python pipeline/store.py triage --fingerprint <fp> --status false_positive --notes "test fixture"
```

```bash
python pipeline/store.py export-training --output training_data.json
```

### Regenerating the findings document

`Findings.md` is generated from the scan, not written by hand, and checked
against the declared manifest:

```bash
python scripts/generate_findings_doc.py --input scan-output/finvault_aggregated_report.json --output Findings.md
```

Detection rate is measured rather than asserted, and any declared
vulnerability that was *not* found is named. `--fail-on-miss` exits non-zero
when one goes undetected, so a broken scanner rule fails loudly instead of
disappearing.

### Tests

```bash
python -m pytest -q
```

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `TARGET_REPO_PATH` | `./target-repo` | Directory to scan |
| `FINVAULT_DB` | `scan-output/finvault_history.db` | History store the API reads |
| `NVD_API_KEY` | unset | Strongly recommended. Without it the OWASP DC database update pulls ~400,000 records and can take over an hour; with it, minutes. Free from [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key). |

Trivy and OWASP Dependency-Check keep their vulnerability databases in named
volumes (`finvault-trivy-cache`, `finvault-nvd-cache`), so the slow first run
is paid once.

### Two compose files

`docker-compose.scanners.yml` is the pipeline. `docker-compose.verify.yml` is
an override that redirects output to `scan-output-verify/`, so a verification
run cannot overwrite the recorded evidence:

```bash
docker compose -f docker-compose.scanners.yml -f docker-compose.verify.yml up
```

---

## Repository layout

```
run_finvault.ps1            One command: check, test, gate demo, dashboard
run_dashboard.py            Dashboard only
Findings.md                 Generated scan findings, checked against the manifest

pipeline/
  schema.json               Unified finding schema, 41 fields
  normalise_results.py      Six parsers into one schema
  aggregate_results.py      Fingerprint dedup, cross-validation, statistics
  compliance.py             PCI-DSS v4.0 mapping
  policy.py                 Merge gate
  store.py                  SQLite history and triage persistence
  generate_report.py        HTML, Markdown and PR comment
  api.py                    Read API over the history store
  dashboard/                Single-page UI and offline snapshot builder
  tests/                    286 unit tests

scanners/                   One Dockerfile and config per scanner
target-repo/                Deliberately vulnerable subject
  PLANTED_VULNERABILITIES.yml    Declared expectations, checked by script

scripts/
  build_target_image.sh          Build and export the image for container scanning
  generate_findings_doc.py       Generate Findings.md from scan output
  restore_fixture_history.sh     Restore target-repo's commit history
  target-repo-history.bundle     That history, as a git bundle

.github/workflows/          CI pipeline
```

### The fixture's commit history

`target-repo/` is the vulnerable subject the pipeline scans. Its commit
history ships as a git bundle rather than a nested `.git` directory, because
git can only record a nested repository as a gitlink — which would leave the
fixture's own files out of every clone.

This matters for one scanner. TruffleHog runs in git mode
(`trufflehog git file:///scan`), reading commits rather than the working tree,
and the planted credential lives in the commit *"Update API keys and database
credentials"*. Without the history it reports nothing and the secrets count
silently drops to zero — exactly the kind of silent under-reporting this
project is about. `run_finvault.ps1 -FullScan` checks for it and says so if it
is missing.

---

## Limitations

**`target-repo/` is intentionally vulnerable.** It contains real-looking
hardcoded credentials and exploitable patterns and exists only as a test
fixture. Do not deploy it or copy from it. Cloning this repository may trigger
your host's secret scanning, which is working as intended.

**Secrets are masked in output.** Semgrep and Trivy report the matched source
line verbatim, which would copy a live credential into reports and CI
artifacts. Findings classified as `HARDCODED_SECRET` have their snippets and
raw records redacted, keeping a four-character prefix so the credential stays
identifiable.

**Severity is normalised, not authoritative.** Each tool uses its own scale
and the mapping between them is a documented judgement call, not a standard.

**PCI-DSS mappings are indicative.** They point an auditor at the relevant
control. A compliance determination requires a Qualified Security Assessor and
depends on cardholder-data scope, network segmentation and compensating
controls that a code scanner cannot observe.

**Push-triggered scanning has a blind spot.** A dependency that is clean today
becomes vulnerable when a CVE is published next month. The CI workflow runs on
a schedule as well as on push for this reason, but closing the gap properly
needs an SBOM inventory of what is actually deployed.

**Pre-merge scanning catches a category, not a volume.** It finds known-CVE
dependencies, hardcoded secrets, common injection patterns and IaC
misconfiguration. It does not find business logic flaws, contextual
authorisation bugs, race conditions or architectural problems. An independent
audit is still required — PCI-DSS mandates one — and the aim is to change what
that audit spends its time on, not to remove it.

**The evaluation is n=1.** One synthetic subject, with vulnerabilities planted
by the same person who wrote the detection rules. The 100% detection rate
measures internal consistency, not real-world recall.

**The CI workflow is reasoning-verified, not run-verified.** It is written and
reviewed but has not executed on a hosted runner.

**No machine learning yet.** Risk scoring, false-positive classification and
explanation generation are designed but not built. The schema, history store
and triage labelling exist to make them possible: a classifier that filters
false positives needs accumulated labelled findings, and that is what the
store collects.

---

## License

[MIT](LICENSE). Copyright (c) 2026 Vaibhav Kumar Sahu.
