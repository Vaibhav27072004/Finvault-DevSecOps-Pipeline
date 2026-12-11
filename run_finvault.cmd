@echo off
REM ==========================================================================
REM FinVault - double-click launcher
REM
REM Runs run_finvault.ps1 without touching the machine's execution policy.
REM Any arguments are passed straight through, so this works too:
REM     run_finvault.cmd -FullScan
REM     run_finvault.cmd -SkipTests -Port 8080
REM ==========================================================================
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_finvault.ps1" %*
echo.
pause
