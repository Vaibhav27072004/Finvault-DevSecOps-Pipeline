# FinVault

![Python](https://img.shields.io/badge/python-3.11+-3776AB?logo=python&logoColor=white)
![Scanners](https://img.shields.io/badge/scanners-5_tools_·_6_passes-0A7E8C)
![Tests](https://img.shields.io/badge/unit_tests-286-success)
![Compliance](https://img.shields.io/badge/PCI--DSS-v4.0_mapped-4B2E83)
![License](https://img.shields.io/badge/license-MIT-green)

**A shift-left DevSecOps pipeline for financial-sector codebases.** Five
security scanners run when a developer pushes. Their incompatible output is
resolved into a single set of findings, mapped to the PCI-DSS v4.0
requirements they violate, and used to decide whether the merge proceeds.

The point is not that scanning early is new. It is that combining five
scanners *correctly* is harder than it looks — and that is where the
engineering is.

> **Status:** academic project, MCA dissertation (Bennett University).
> Evaluated against one synthetic subject, not production traffic. Read
> [Limitations](#limitations) before trusting any of it for real decisions.

---

## The problem, in one picture

A payment organisation writes code, builds it, tests it, and *then* has an
audit team look for vulnerabilities. Anything audit finds goes back to the
developers and the whole cycle runs again. That loop is the expensive part.

```mermaid
flowchart LR
    DEV["👩‍💻 Developer<br/>pushes code"]
    OPS["⚙️ DevOps<br/>builds &amp; deploys"]
    QA["🧪 QA<br/>tests the product"]
    AUD["🔍 Audit<br/>finds the CVEs"]
    FV["🛡️ FinVault<br/>scans the push"]
    FIX["✅ Fixed before<br/>it ever merges"]

    DEV --> OPS --> QA --> AUD
    AUD -->|"the whole cycle repeats — weeks"| DEV
    DEV ==> FV
    FV ==>|"findings in minutes"| FIX

    classDef slow fill:#fee2e2,stroke:#b91c1c,stroke-width:1px,color:#111
    classDef fast fill:#dcfce7,stroke:#15803d,stroke-width:2px,color:#111
    classDef dev  fill:#e0e7ff,stroke:#4338ca,stroke-width:1px,color:#111
    class OPS,QA,AUD slow
    class FV,FIX fast
    class DEV dev
```

Move the detection to the push and audit stops being a rework trigger. The
red path still exists — an independent audit is mandatory under PCI-DSS — but
it inherits a much shorter list.

---

## Contents

- [Quick start](#quick-start)
- [Results](#results)
- [How it works](#how-it-works)
- [The hard part: silent degradation](#the-hard-part-silent-degradation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)

---

## Quick start

Requires Python 3.11+. Docker is needed only for a live scan.

**Windows** — one command. Checks the environment, runs the 286 tests,
demonstrates the gate, opens the dashboard on the recorded scan:

```powershell
.\run_finvault.ps1
```

**Any platform** — the dashboard alone:

```bash
python run_dashboard.py
```

Neither modifies the recorded scan data. For a real scan see
[Usage](#usage).

---

## Results

Measured against `target-repo/`, a deliberately vulnerable subject whose
weaknesses are **declared up front** in
`target-repo/PLANTED_VULNERABILITIES.yml`. That manifest is the control: it is
the only independent check on whether the pipeline is finding things or
quietly failing.

<table>
<tr><td>

| | |
|---|---|
| Distinct findings | **586** |
| Duplicates resolved | 64 |
| Corroborated by 2+ independent scanners | 6 |
| Carrying a CVE | 552 |
| Carrying a fix version | 384 |
| **Planted vulnerabilities detected** | **22 / 22 (100%)** |

</td><td>

```mermaid
pie showData
    title 586 findings by severity
    "MEDIUM" : 233
    "HIGH" : 176
    "LOW" : 164
    "CRITICAL" : 13
```

</td></tr>
</table>

**By scanner.** A corroborated finding counts under each scanner that found
it, so these sum to more than 586.

| Trivy | Semgrep | OWASP Dependency-Check | Checkov | TruffleHog |
|:---:|:---:|:---:|:---:|:---:|
| 555 | 18 | 15 | 4 | 1 |

**Compliance.** 18 of 22 in-scope PCI-DSS v4.0 requirements carried at least
one violation — a coverage score of 18.2%. An engineering progress indicator,
not an assessment outcome.

**The gate.** Same 586 findings, two policies:

| Policy | Blocks | |
|---|---|---|
| `balanced` *(default)* | **17** | CRITICAL, or HIGH that two independent scanners agree on |
| `strict` | **189** | every CRITICAL or HIGH |

That gap — 17 against 189 — is the whole argument for gating on
*corroboration* rather than raw severity. A gate that blocks 189 times gets
routed around by the end of the week.

---

## How it works

```mermaid
flowchart TB
    subgraph SC["🔬 Scanners — 6 passes, every version pinned"]
        direction LR
        SG["Semgrep<br/><small>SAST</small>"]
        TF["Trivy<br/><small>filesystem</small>"]
        TI["Trivy<br/><small>image</small>"]
        CK["Checkov<br/><small>IaC</small>"]
        TH["TruffleHog<br/><small>git history</small>"]
        DC["OWASP DC<br/><small>SCA</small>"]
    end

    SC --> NORM["<b>normalise</b><br/>6 parsers → one 41-field schema"]
    NORM --> AGG["<b>aggregate</b><br/>fingerprint dedup + cross-validation"]
    AGG --> COMP["<b>compliance</b><br/>findings → PCI-DSS v4.0 requirements"]
    COMP --> GATE{"<b>gate</b><br/>policy decision"}

    GATE -->|"exit 0"| OK["✅ merge proceeds"]
    GATE -->|"exit 1"| NO["⛔ merge blocked"]
    GATE -->|"exit 2"| ERR["⚠️ could not evaluate"]

    AGG --> DB[("SQLite store<br/>triage persists by fingerprint")]
    DB --> UI["📊 dashboard + read API"]

    classDef stage fill:#e0e7ff,stroke:#4338ca,color:#111
    classDef good  fill:#dcfce7,stroke:#15803d,color:#111
    classDef bad   fill:#fee2e2,stroke:#b91c1c,color:#111
    classDef warn  fill:#fef3c7,stroke:#b45309,color:#111
    class NORM,AGG,COMP stage
    class OK good
    class NO bad
    class ERR warn
```

Exit code 2 matters as much as 0 and 1: a pipeline that cannot evaluate its
own input must not be able to report success.

<details>
<summary><b>Pinned scanner versions</b></summary>

| Scanner | Version | Scope |
|---|---|---|
| Semgrep | 1.75.0 | SAST, 11 custom financial-sector rules |
| Trivy | 0.52.2 | Dependencies, container image, IaC, secrets |
| Checkov | 3.2.145 | Infrastructure as code |
| TruffleHog | 3.78.1 | Secrets, scanning **commit history** |
| OWASP Dependency-Check | 10.0.3 | Software composition analysis |

Pinned so that a re-run scans with the same rules, not whatever the tool
shipped this week.

</details>

### Resolving one finding's identity across five tools

Three scanners find the same hardcoded AWS key. None of them describes it the
same way:

```mermaid
flowchart LR
    A["<b>Semgrep</b><br/>/scan/src/payment_api.py:27<br/><small>rule id from config path</small>"]
    B["<b>Trivy</b><br/>/scan/src/payment_api.py:27<br/><small>own severity scale</small>"]
    C["<b>TruffleHog</b><br/>src/payment_api.py:27<br/><small>host-relative path</small>"]

    FP{{"<b>SHA-256 fingerprint</b><br/>canonical path · vulnerability class<br/>line bucket ÷5 · CVE + package name"}}

    ONE["<b>1 finding</b><br/>corroborated by 3 independent scanners<br/>→ promoted, not filtered"]

    A --> FP
    B --> FP
    C --> FP
    FP ==> ONE

    classDef raw fill:#f1f5f9,stroke:#64748b,color:#111
    classDef key fill:#ede9fe,stroke:#6d28d9,stroke-width:2px,color:#111
    classDef out fill:#dcfce7,stroke:#15803d,stroke-width:2px,color:#111
    class A,B,C raw
    class FP key
    class ONE out
```

Each component of the fingerprint earns its place:

| Component | Why it is there |
|---|---|
| **Canonical path** | A scanner in a container reports its mount point; one on the host reports a relative path. Same file. |
| **Vulnerability class** | Two tools name the same weakness differently; the normalised class is what they agree on. |
| **Line number ÷ 5** | Analysers disagree about which line a flaw is on — one anchors on the sink, one on the source. The bucket absorbs that without merging genuinely separate findings. |
| **CVE + package name** | Without it, every CVE in one lockfile collapses into a single finding. This is what keeps them apart. |

**Corroboration requires independent scanner *categories*.** Two passes of
the same tool do not count — otherwise Trivy's filesystem and image passes
would agree with themselves and manufacture confidence out of nothing.

---

## The hard part: silent degradation

A multi-tool pipeline does not fail by crashing. It fails by **finding less**,
and reduced output is indistinguishable from improved code.

Before path normalisation, this pipeline reported **zero** cross-validated
findings. Not an error. Not a warning. Zero — which is a perfectly plausible
number, and gave no indication that correlation had failed structurally. After
normalisation it reported **six**.

Five classes of defect share that characteristic:

| Class | Observed behaviour |
|---|---|
| **Path representation** | Tools report container-absolute, relative and leading-slash forms of one file |
| **Rule identity** | Semgrep derives SARIF rule IDs from the config file path, so one rule has different identities in a container and in CI |
| **Identity collision** | Every lockfile CVE reports the same file and no line number, so a naive fingerprint merges them all |
| **Component naming** | Dependency-Check reports `PyYAML:5.3.1` where Trivy reports `PyYAML` |
| **Weakness encoding** | Prepending a CWE prefix unconditionally yields `CWE-CWE-20`, silently discarded at schema validation |

This is why the declared manifest and the recorded history exist. Without a
control sample you cannot tell a clean run from a broken one, and without
history you cannot tell whether today's drop in findings is progress or a
regression.

---

## Usage

<details>
<summary><b>Running a live scan</b> — needs Docker</summary>

First restore the subject's commit history. TruffleHog reads commits, not the
working tree, and the planted credential lives in one:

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

</details>

<details>
<summary><b>Pipeline stages individually</b></summary>

```bash
python pipeline/normalise_results.py --output-dir scan-output --validate
```

```bash
python pipeline/aggregate_results.py --input scan-output/finvault_normalised_results.json --output scan-output/finvault_aggregated_report.json
```

```bash
python pipeline/generate_report.py --input scan-output/finvault_aggregated_report.json --output-dir scan-output
```

</details>

<details>
<summary><b>The gate and its policies</b></summary>

```bash
python pipeline/policy.py --input scan-output/finvault_aggregated_report.json --fail-on balanced
```

Exit 0 — policy passed. Exit 1 — a finding met the blocking criteria. Exit 2 —
the report could not be read.

| Policy | Blocks on |
|---|---|
| `none` | Nothing. Report only. |
| `critical` | CRITICAL findings |
| `balanced` *(default)* | CRITICAL, or HIGH corroborated by 2+ independent scanners |
| `strict` | CRITICAL or HIGH |
| `paranoid` | MEDIUM and above |

</details>

<details>
<summary><b>Scan history and triage</b></summary>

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

A triage verdict is keyed by fingerprint, so it carries forward: a finding
dismissed once stays dismissed in every later scan, and the verdict becomes a
labelled training example.

</details>

<details>
<summary><b>Regenerating the findings document</b></summary>

`Findings.md` is generated from the scan, not written by hand, and checked
against the declared manifest:

```bash
python scripts/generate_findings_doc.py --input scan-output/finvault_aggregated_report.json --output Findings.md
```

Detection rate is measured rather than asserted, and any declared
vulnerability that was *not* found is named. `--fail-on-miss` exits non-zero
when one goes undetected, so a broken scanner rule fails loudly instead of
disappearing.

</details>

<details>
<summary><b>Tests</b></summary>

```bash
python -m pytest -q
```

286 tests over roughly 6,000 lines of pipeline code.

</details>

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `TARGET_REPO_PATH` | `./target-repo` | Directory to scan |
| `FINVAULT_DB` | `scan-output/finvault_history.db` | History store the API reads |
| `NVD_API_KEY` | unset | **Strongly recommended.** Without it the OWASP DC update pulls ~400,000 records and can take over an hour; with it, minutes. [Free key](https://nvd.nist.gov/developers/request-an-api-key). |

Trivy and OWASP Dependency-Check keep their databases in named volumes
(`finvault-trivy-cache`, `finvault-nvd-cache`), so the slow first run is paid
once.

<details>
<summary><b>Why there are two compose files</b></summary>

`docker-compose.scanners.yml` is the pipeline. `docker-compose.verify.yml` is
an override that redirects output to `scan-output-verify/`, so a verification
run cannot overwrite recorded evidence:

```bash
docker compose -f docker-compose.scanners.yml -f docker-compose.verify.yml up
```

</details>

---

## Repository layout

```
run_finvault.ps1            One command: check, test, gate demo, dashboard
run_dashboard.py            Dashboard only
Findings.md                 Generated findings, checked against the manifest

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

<details>
<summary><b>Why the subject's git history ships as a bundle</b></summary>

`target-repo/` is the vulnerable subject the pipeline scans. Its commit
history ships as a git bundle rather than a nested `.git` directory, because
git can only record a nested repository as a gitlink — which would leave the
subject's own files out of every clone.

This matters for one scanner. TruffleHog runs in git mode
(`trufflehog git file:///scan`), reading commits rather than the working tree,
and the planted credential lives in the commit *"Update API keys and database
credentials"*. Without the history it reports nothing and the secrets count
silently drops to zero — exactly the failure mode this project is about.
`run_finvault.ps1 -FullScan` checks for it and says so if it is missing.

</details>

---

## Limitations

Stated plainly, because a security tool that oversells itself is worse than
none.

**`target-repo/` is intentionally vulnerable.** It contains real-looking
hardcoded credentials and exploitable patterns and exists only as a test
subject. Do not deploy it or copy from it. Cloning this repository may trigger
your host's secret scanning — that is the scanner working correctly.

**Secrets are masked in output.** Semgrep and Trivy report the matched source
line verbatim, which would copy a live credential into reports and CI
artifacts. Findings classified as `HARDCODED_SECRET` have snippets and raw
records redacted, keeping a four-character prefix so the credential stays
identifiable.

**Severity is normalised, not authoritative.** Each tool uses its own scale
and the mapping between them is a documented judgement call, not a standard.

**PCI-DSS mappings are indicative.** They point an auditor at the relevant
control. A compliance determination requires a Qualified Security Assessor and
depends on cardholder-data scope, network segmentation and compensating
controls that a code scanner cannot observe.

**Push-triggered scanning has a blind spot.** A dependency that is clean today
becomes vulnerable when a CVE is published next month. The CI workflow runs on
a schedule as well as on push for that reason, but closing the gap properly
needs an SBOM inventory of what is actually deployed.

**Pre-merge scanning catches a category, not a volume.** It finds known-CVE
dependencies, hardcoded secrets, common injection patterns and IaC
misconfiguration. It does not find business logic flaws, contextual
authorisation bugs, race conditions or architectural problems. An independent
audit is still required — PCI-DSS mandates one — and the aim is to change what
that audit spends its time on, not to remove it.

**The evaluation is n=1.** One synthetic subject, with weaknesses planted by
the same person who wrote the detection rules. The 100% detection rate
measures internal consistency, not real-world recall.

**The CI workflow is reasoning-verified, not run-verified.** It is written and
reviewed but has not executed on a hosted runner.

**No machine learning yet.** Risk scoring, false-positive classification and
explanation generation are designed but not built. The schema, history store
and triage labelling exist to make them possible: a classifier that filters
false positives needs accumulated labelled findings, and collecting them is
what the store is for.

---

## License

[MIT](LICENSE). Copyright (c) 2026 Vaibhav Kumar Sahu.
