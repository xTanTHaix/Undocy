# =============================================================================
# Undocy MCP App & Release Build Script
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\build_ui.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\build_ui.ps1 -Release
# =============================================================================
[CmdletBinding()]
param(
    [switch]$Release
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$McpAppDir = Join-Path $RepoRoot "mcp_app"
$StylesPath = Join-Path $McpAppDir "src\styles.css"
$BuildMjs = Join-Path $McpAppDir "build.mjs"
$DistHtml = Join-Path $McpAppDir "dist\hub.html"
$ReleaseExe = Join-Path $RepoRoot "target\release\undocy-mcp.exe"
$OldExe = Join-Path $RepoRoot "target\release\undocy-mcp.exe.old"

function Write-Step([string]$Msg) {
    Write-Host "[undocy-build] $Msg" -ForegroundColor Cyan
}

function Write-Ok([string]$Msg) {
    Write-Host "[OK] $Msg" -ForegroundColor Green
}

function Write-Fail([string]$Msg) {
    Write-Host "[ERROR] $Msg" -ForegroundColor Red
}

# 1. Verify prerequisites
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Fail "Node.js ('node') was not found on PATH."
    exit 1
}
if (-not (Test-Path (Join-Path $McpAppDir "node_modules"))) {
    Write-Fail "Missing mcp_app\node_modules. Run 'npm install' inside mcp_app first."
    exit 1
}
if (-not (Test-Path $BuildMjs)) {
    Write-Fail "Missing build script: $BuildMjs"
    exit 1
}

# 2. Validate CSS brace balance before bundling so edits fail fast
if (Test-Path $StylesPath) {
    $cssText = [System.IO.File]::ReadAllText($StylesPath, [System.Text.UTF8Encoding]::new($false))
    $openCount = ([regex]::Matches($cssText, '\{')).Count
    $closeCount = ([regex]::Matches($cssText, '\}')).Count
    if ($openCount -ne $closeCount) {
        Write-Fail "Unbalanced braces in mcp_app\src\styles.css: '{' = $openCount, '}' = $closeCount"
        exit 1
    }
    Write-Ok "CSS brace check passed ($openCount/$closeCount)"
}

# 3. Build single-file MCP App bundle (mcp_app/dist/hub.html)
Write-Step "Building MCP App UI bundle..."
Push-Location $McpAppDir
try {
    & node $BuildMjs
    if ($LASTEXITCODE -ne 0) {
        throw "node build.mjs exited with code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

if (-not (Test-Path $DistHtml)) {
    Write-Fail "Expected output not found: $DistHtml"
    exit 1
}

$htmlInfo = Get-Item $DistHtml
Write-Ok ("Built {0} ({1:N0} bytes) at {2}" -f $htmlInfo.FullName, $htmlInfo.Length, $htmlInfo.LastWriteTime.ToString("HH:mm:ss"))

if (-not $Release) {
    Write-Host ""
    Write-Host "UI updated! Close and reopen the 'Undocy Hub' tab in Antigravity to view changes." -ForegroundColor Yellow
    Write-Host "(No Rust rebuild needed when UNDOCY_APP_HTML points to mcp_app\dist\hub.html.)" -ForegroundColor DarkGray
    exit 0
}

# 4. Optional full release build (embeds latest dist/hub.html into undocy-mcp.exe)
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Fail "Rust ('cargo') was not found on PATH."
    exit 1
}

if (Test-Path $OldExe) {
    Remove-Item $OldExe -Force -ErrorAction SilentlyContinue
}

$movedOld = $false
if (Test-Path $ReleaseExe) {
    try {
        $fs = [System.IO.File]::Open($ReleaseExe, "Open", "ReadWrite", "None")
        $fs.Close()
    } catch {
        # Antigravity keeps the live stdio binary locked on Windows; rename aside before relinking.
        Move-Item $ReleaseExe $OldExe -Force
        $movedOld = $true
        Write-Step "Moved running undocy-mcp.exe to undocy-mcp.exe.old"
    }
}

Write-Step "Compiling release binary (cargo build --release -p undocy-mcp)..."
Push-Location $RepoRoot
try {
    & cargo build --release -p undocy-mcp
    $cargoRc = $LASTEXITCODE
} finally {
    Pop-Location
}

if ($cargoRc -ne 0) {
    if ($movedOld -and -not (Test-Path $ReleaseExe) -and (Test-Path $OldExe)) {
        Move-Item $OldExe $ReleaseExe -Force
        Write-Step "Restored previous undocy-mcp.exe after failed build."
    }
    Write-Fail "cargo build failed with exit code $cargoRc"
    exit $cargoRc
}

$exeInfo = Get-Item $ReleaseExe
Write-Ok ("Built {0} ({1:N0} bytes) at {2}" -f $exeInfo.FullName, $exeInfo.Length, $exeInfo.LastWriteTime.ToString("HH:mm:ss"))
Write-Host ""
Write-Host "Release build complete! Restart / refresh the Undocy MCP server in Antigravity (or press Ctrl+R)." -ForegroundColor Yellow
exit 0
