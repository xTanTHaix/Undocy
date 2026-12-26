# Undocy Hub launcher (Windows PowerShell) — pywebview ONLY.
# Creates an isolated venv, installs pywebview>=5.0, then starts the native window.
# Usage:  .\run.ps1            -> native pywebview window
#         .\run.ps1 -Selftest  -> data + redaction check

[CmdletBinding()]
param(
    [switch]$Selftest,
    [string]$Hub,
    [int]$Port = 0,
    [switch]$SkipInstall
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$venv = Join-Path $here '.venv'
$python = Join-Path $venv 'Scripts\python.exe'
$req = Join-Path $here 'requirements.txt'

if (-not (Test-Path $python)) {
    Write-Host 'Creating virtual environment...' -ForegroundColor Cyan
    python -m venv $venv
}

if (-not $SkipInstall) {
    Write-Host 'Installing pywebview dependencies...' -ForegroundColor Cyan
    & $python -m pip install --disable-pip-version-check --quiet -r $req
    if ($LASTEXITCODE -ne 0) {
        Write-Error 'pywebview installation failed. Undocy Hub requires pywebview (no browser fallback).'
        exit $LASTEXITCODE
    }
}

$app = Join-Path $here 'hub_app.py'
$arguments = @($app)
if ($Hub) { $arguments += @('--hub', $Hub) }
if ($Port -gt 0) { $arguments += @('--port', $Port) }
if ($Selftest) { $arguments += '--selftest' }

& $python @arguments
exit $LASTEXITCODE
