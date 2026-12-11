#requires -Version 5.1
<#
=============================================================================
FinVault - One-command launcher
=============================================================================
Runs everything in the right order and stops with a clear message the moment
something is wrong, instead of failing halfway through in front of an
audience.

    .\run_finvault.ps1                     Demo run. Read-only. Use this one.
    .\run_finvault.ps1 -Rebuild -Force     Re-run normalise -> aggregate -> report
    .\run_finvault.ps1 -FullScan -Force    Run the five scanners in Docker first
    .\run_finvault.ps1 -SkipTests          Skip the 286-test self-check
    .\run_finvault.ps1 -Port 8080          Serve on a different port
    .\run_finvault.ps1 -NoBrowser          Do not open a browser window

The default run changes NOTHING on disk. It checks the environment, proves
the pipeline works by running the test suite, demonstrates the gate, and
serves the recorded scan. That is the mode to use for a demonstration.

-Rebuild and -FullScan overwrite the scan evidence and add a row to the
history store, so they refuse to run without -Force and print exactly what
they would replace. The project is not under version control: there is
nothing to restore from.
=============================================================================
#>

[CmdletBinding()]
param(
    [switch] $FullScan,
    [switch] $Rebuild,
    [switch] $Force,
    [switch] $SkipTests,
    [switch] $NoBrowser,
    [int]    $Port = 8000
)

# A full scan is pointless without rebuilding the reports from its output.
if ($FullScan) { $Rebuild = $true }

$Root = $PSScriptRoot
Set-Location $Root

# Where a rebuild writes. The verify directory exists so a re-run cannot
# overwrite the committed artifacts the dissertation reports.
$OutDir = Join-Path $Root 'scan-output-verify'
$Normalised = Join-Path $OutDir 'finvault_normalised_results.json'
$Aggregated = Join-Path $OutDir 'finvault_aggregated_report.json'
$HistoryDb  = Join-Path $OutDir 'finvault_history.db'

$Step = 0
$script:Warnings = @()

# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------

function Write-Head($Text) {
    $script:Step++
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
    Write-Host ("  STEP {0}  {1}" -f $script:Step, $Text) -ForegroundColor Cyan
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
}

function Write-Ok($Text)   { Write-Host "  [ OK ]   $Text" -ForegroundColor Green }
function Write-Info($Text) { Write-Host "  [ .. ]   $Text" -ForegroundColor Gray }

function Write-Warn($Text) {
    Write-Host "  [WARN]   $Text" -ForegroundColor Yellow
    $script:Warnings += $Text
}

function Stop-With($Text, $Fix) {
    Write-Host ''
    Write-Host "  [FAIL]   $Text" -ForegroundColor Red
    if ($Fix) {
        Write-Host ''
        Write-Host "  To fix it:" -ForegroundColor Yellow
        foreach ($line in $Fix) { Write-Host "      $line" -ForegroundColor Yellow }
    }
    Write-Host ''
    exit 1
}

Write-Host ''
Write-Host '  ######## ##### ####   ## ##   ##  ####  ##   ## ##   ########' -ForegroundColor DarkCyan
Write-Host '     FinVault - Shift-Left DevSecOps Pipeline' -ForegroundColor White
Write-Host '     Vaibhav Kumar Sahu  .  S25MCAG0003' -ForegroundColor DarkGray
Write-Host ''
if ($FullScan)    { Write-Host '     Mode: FULL SCAN  (Docker scanners, then rebuild)' -ForegroundColor Yellow }
elseif ($Rebuild) { Write-Host '     Mode: REBUILD    (re-run the pipeline stages)'    -ForegroundColor Yellow }
else              { Write-Host '     Mode: DEMO       (read-only; nothing is modified)' -ForegroundColor Green }

# --------------------------------------------------------------------------
# Guard: the writing modes overwrite the evidence a demonstration depends on,
# and the project is not under version control, so there is nothing to
# restore from. Naming -Force is the acknowledgement.
# --------------------------------------------------------------------------

if ($Rebuild -and -not $Force) {
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor Yellow
    Write-Host '  THIS WOULD OVERWRITE YOUR SCAN EVIDENCE' -ForegroundColor Yellow
    Write-Host ('=' * 70) -ForegroundColor Yellow
    Write-Host ''
    Write-Host '  Files in scan-output-verify/ that would be rewritten:' -ForegroundColor White
    Write-Host ''
    if ($FullScan) {
        Write-Host '    raw scanner output      semgrep / trivy / checkov / trufflehog /' -ForegroundColor Gray
        Write-Host '                            dependency-check' -ForegroundColor Gray
    }
    Write-Host '    finvault_normalised_results.json' -ForegroundColor Gray
    Write-Host '    finvault_aggregated_report.json   <- the 586 findings' -ForegroundColor Gray
    Write-Host '    finvault_vulnerability_report.{html,md}' -ForegroundColor Gray
    Write-Host '    finvault_pr_comment.md' -ForegroundColor Gray
    Write-Host '    finvault_history.db               <- a new scan row is added' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  The project is not under version control, so this cannot be undone.' -ForegroundColor Yellow
    if ($FullScan) {
        Write-Host '  A cold OWASP Dependency-Check run also downloads ~440,000 NVD records' -ForegroundColor Yellow
        Write-Host '  and can take over an hour.' -ForegroundColor Yellow
    }
    Write-Host ''
    Write-Host '  To serve the recorded scan instead, changing nothing:' -ForegroundColor Green
    Write-Host '      .\run_finvault.ps1' -ForegroundColor Green
    Write-Host ''
    Write-Host '  To go ahead anyway, add -Force:' -ForegroundColor White
    if ($FullScan) { Write-Host '      .\run_finvault.ps1 -FullScan -Force' -ForegroundColor White }
    else           { Write-Host '      .\run_finvault.ps1 -Rebuild -Force'  -ForegroundColor White }
    Write-Host ''
    exit 0
}

# --------------------------------------------------------------------------
# STEP 1 - Python environment
# --------------------------------------------------------------------------

Write-Head 'Python environment'

$Py = Join-Path $Root '.venv\Scripts\python.exe'

if (-not (Test-Path $Py)) {
    Write-Warn 'No virtual environment found. Creating one (this takes a minute).'

    $system = (Get-Command python -ErrorAction SilentlyContinue)
    if (-not $system) {
        Stop-With 'Python is not on PATH, so the environment cannot be created.' @(
            'Install Python 3.11 or newer from https://python.org',
            'Tick "Add python.exe to PATH" in the installer, then run this script again.'
        )
    }

    & python -m venv (Join-Path $Root '.venv')
    if ($LASTEXITCODE -ne 0) { Stop-With 'Creating the virtual environment failed.' $null }

    Write-Info 'Installing dependencies from pipeline/requirements.txt ...'
    & $Py -m pip install --quiet --upgrade pip
    & $Py -m pip install --quiet -r (Join-Path $Root 'pipeline\requirements.txt')
    if ($LASTEXITCODE -ne 0) { Stop-With 'Installing dependencies failed.' $null }

    Write-Ok 'Virtual environment created.'
}

$pyVersion = (& $Py --version 2>&1)
Write-Ok "$pyVersion at .venv\Scripts\python.exe"

# uvicorn is the one dependency whose absence only shows up at the last step,
# which is the worst possible moment, so check it now.
& $Py -c "import uvicorn, fastapi, click, jsonschema" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Warn 'Some dependencies are missing. Installing them now.'
    & $Py -m pip install --quiet -r (Join-Path $Root 'pipeline\requirements.txt')
    if ($LASTEXITCODE -ne 0) { Stop-With 'Installing dependencies failed.' $null }
}
Write-Ok 'All pipeline and API dependencies present.'

# --------------------------------------------------------------------------
# STEP 2 - Self-check
# --------------------------------------------------------------------------

if ($SkipTests) {
    Write-Head 'Self-check  (skipped)'
    Write-Warn 'Tests were skipped with -SkipTests.'
} else {
    Write-Head 'Self-check - running the test suite'
    Write-Info 'This takes about 20 seconds.'

    $testOutput = & $Py -m pytest -q 2>&1
    $testCode = $LASTEXITCODE

    $summary = $testOutput | Select-String -Pattern 'passed|failed|error' | Select-Object -Last 1

    if ($testCode -ne 0) {
        $testOutput | Select-Object -Last 25 | ForEach-Object { Write-Host "      $_" -ForegroundColor DarkGray }
        Stop-With 'The test suite did not pass, so the pipeline is not trustworthy right now.' @(
            'Read the failures above.',
            'To start the dashboard anyway:  .\run_finvault.ps1 -SkipTests'
        )
    }

    if ($summary) { Write-Ok ($summary.ToString().Trim()) } else { Write-Ok 'Test suite passed.' }
}

# --------------------------------------------------------------------------
# STEP 3 - Scanners  (only with -FullScan)
# --------------------------------------------------------------------------

if ($FullScan) {
    Write-Head 'Security scanners - full Docker run'

    & docker info 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Stop-With 'Docker is not running, so the scanners cannot start.' @(
            'Start Docker Desktop and wait for it to report "Engine running".',
            'Then run this script again.',
            '',
            'Or drop -FullScan to serve the recorded scan instead:',
            '    .\run_finvault.ps1'
        )
    }
    Write-Ok 'Docker daemon is responding.'

    # TruffleHog scans commits, not the working tree, so without the
    # fixture's history it reports nothing and the secrets count silently
    # goes to zero. A fresh clone has no history until it is restored.
    if (-not (Test-Path (Join-Path $Root 'target-repo\.git'))) {
        Write-Warn 'target-repo has no commit history, so TruffleHog will find no secrets.'
        Write-Host '           Restore it first (needs Git Bash, which ships with Git for Windows):' -ForegroundColor Yellow
        Write-Host '             bash scripts/restore_fixture_history.sh' -ForegroundColor White
        Write-Host '           Continuing without it would under-report by one finding.' -ForegroundColor Yellow
        Write-Host ''
        $answer = Read-Host '           Continue anyway? (y/N)'
        if ($answer -ne 'y') {
            Stop-With 'Stopped so the fixture history can be restored first.' @(
                'bash scripts/restore_fixture_history.sh',
                'Then run this script again.'
            )
        }
    } else {
        Write-Ok 'Fixture commit history is present, so TruffleHog can scan it.'
    }

    if (-not $env:NVD_API_KEY) {
        Write-Warn 'NVD_API_KEY is not set. The OWASP Dependency-Check database update'
        Write-Host '           pulls ~400,000 records and can take over an hour on a cold cache.' -ForegroundColor Yellow
        Write-Host '           Free key: https://nvd.nist.gov/developers/request-an-api-key' -ForegroundColor Yellow
    }

    Write-Info 'Running five scanners in six passes. Output goes to scan-output-verify/.'
    Write-Info 'A cold first run can take a long time. Ctrl+C aborts.'

    & docker compose -f docker-compose.scanners.yml -f docker-compose.verify.yml up --build
    if ($LASTEXITCODE -ne 0) {
        Stop-With 'The scanner run did not finish cleanly.' @(
            'Scroll up for the failing service.',
            'The recorded scan is still intact - run without -FullScan to use it.'
        )
    }
    Write-Ok 'All scanner passes finished.'
}

# --------------------------------------------------------------------------
# STEP 4 - Pipeline stages  (only with -Rebuild)
# --------------------------------------------------------------------------

if ($Rebuild) {
    Write-Head 'Pipeline - normalise, aggregate, report, record'

    Write-Info 'Normalising six scanner formats into one schema ...'
    & $Py (Join-Path $Root 'pipeline\normalise_results.py') --output-dir $OutDir --validate
    if ($LASTEXITCODE -ne 0) { Stop-With 'Normalisation failed.' $null }
    Write-Ok 'Normalised, and validated against the schema.'

    Write-Info 'Correlating by fingerprint and cross-validating between tools ...'
    & $Py (Join-Path $Root 'pipeline\aggregate_results.py') `
        --input $Normalised --output $Aggregated --history-db $HistoryDb
    if ($LASTEXITCODE -ne 0) { Stop-With 'Aggregation failed.' $null }
    Write-Ok 'Aggregated. Duplicates resolved, triage verdicts re-applied.'

    Write-Info 'Generating HTML, Markdown and the pull-request comment ...'
    & $Py (Join-Path $Root 'pipeline\generate_report.py') --input $Aggregated --output-dir $OutDir
    if ($LASTEXITCODE -ne 0) { Stop-With 'Report generation failed.' $null }
    Write-Ok 'Reports written to scan-output-verify/.'

    Write-Info 'Recording this scan in the history store ...'
    & $Py (Join-Path $Root 'pipeline\store.py') record --input $Aggregated --db $HistoryDb
    if ($LASTEXITCODE -ne 0) { Stop-With 'Recording the scan failed.' $null }
    Write-Ok 'Scan recorded. Triage verdicts carry forward by fingerprint.'
}

# --------------------------------------------------------------------------
# STEP 5 - Verify the artifacts the dashboard needs
# --------------------------------------------------------------------------

Write-Head 'Scan data'

if (-not (Test-Path $Aggregated)) {
    Stop-With 'No aggregated report found, so there is nothing to serve.' @(
        'Run the scanners and build one:',
        '    .\run_finvault.ps1 -FullScan',
        '',
        'That needs Docker Desktop running.'
    )
}

if (-not (Test-Path $HistoryDb)) {
    Write-Warn 'No history store found. The dashboard will have no scan to show.'
} else {
    $scanCount = & $Py -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print(c.execute('SELECT COUNT(*) FROM scans').fetchone()[0])" $HistoryDb 2>$null
    if ($LASTEXITCODE -eq 0) { Write-Ok "History store holds $($scanCount.Trim()) recorded scan(s)." }
}

$age = (Get-Item $Aggregated).LastWriteTime
Write-Ok "Aggregated report present, last written $($age.ToString('yyyy-MM-dd HH:mm'))."

# --------------------------------------------------------------------------
# STEP 6 - The gate
# --------------------------------------------------------------------------

Write-Head 'Security gate - the merge decision'

Write-Host ''
Write-Host '  Policy: BALANCED  (the default - CRITICAL, or HIGH that two independent scanners agree on)' -ForegroundColor White
Write-Host ''
& $Py (Join-Path $Root 'pipeline\policy.py') --input $Aggregated --fail-on balanced
$balancedCode = $LASTEXITCODE

Write-Host ''
Write-Host "  -> exit code $balancedCode" -NoNewline
if     ($balancedCode -eq 0) { Write-Host '  (0 = pass, the merge proceeds)' -ForegroundColor Green }
elseif ($balancedCode -eq 1) { Write-Host '  (1 = block, the merge is refused)' -ForegroundColor Red }
else                         { Write-Host '  (2 = could not evaluate - NOT the same as a pass)' -ForegroundColor Yellow }

Write-Host ''
Write-Host '  Policy: STRICT    (same data, one word changed - CRITICAL or HIGH, no corroboration needed)' -ForegroundColor White
Write-Host ''
& $Py (Join-Path $Root 'pipeline\policy.py') --input $Aggregated --fail-on strict
$strictCode = $LASTEXITCODE

Write-Host ''
Write-Host "  -> exit code $strictCode" -ForegroundColor DarkGray
Write-Host ''
Write-Host '  That difference is the argument: severity alone blocks on far more than' -ForegroundColor DarkGray
Write-Host '  corroboration does, and a gate that blocks everything gets switched off.' -ForegroundColor DarkGray

# --------------------------------------------------------------------------
# STEP 7 - Dashboard
# --------------------------------------------------------------------------

Write-Head 'Dashboard'

if ($script:Warnings.Count -gt 0) {
    Write-Host ''
    Write-Host "  $($script:Warnings.Count) warning(s) along the way:" -ForegroundColor Yellow
    foreach ($w in $script:Warnings) { Write-Host "    - $w" -ForegroundColor Yellow }
}

Write-Host ''
Write-Info 'Starting the API and the dashboard. Press Ctrl+C to stop.'
Write-Host ''

$dashArgs = @((Join-Path $Root 'run_dashboard.py'), '--port', $Port)
if ($NoBrowser) { $dashArgs += '--no-browser' }

& $Py $dashArgs

Write-Host ''
Write-Host '  Dashboard stopped.' -ForegroundColor DarkGray
Write-Host ''
