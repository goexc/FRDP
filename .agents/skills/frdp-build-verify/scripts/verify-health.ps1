param(
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"

# Resolve repo root from .agents/skills/frdp-build-verify/scripts/verify-health.ps1
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")).Path
$DistDir = Join-Path $RepoRoot "dist\FRDP-Windows-x64"
$AppExe = Join-Path $DistDir "FRDP.exe"
$EngineExe = Join-Path $DistDir "frdp-engine.exe"
$CoreDir = Join-Path $RepoRoot "core"

$failures = 0

function Pass([string]$msg) {
    Write-Host "[PASS] $msg" -ForegroundColor Green
}

function Warn([string]$msg) {
    Write-Host "[WARN] $msg" -ForegroundColor Yellow
}

function Fail([string]$msg) {
    Write-Host "[FAIL] $msg" -ForegroundColor Red
    $script:failures++
}

Write-Host "=== FRDP Runtime & Build Health Check ===" -ForegroundColor Cyan
Write-Host "RepoRoot: $RepoRoot"

# 1. Check build artifacts exist
if (Test-Path $EngineExe) {
    Pass "frdp-engine.exe exists ($((Get-Item $EngineExe).Length) bytes)"
} else {
    Fail "Missing $EngineExe (run scripts/build.ps1 first)"
}

if (Test-Path $AppExe) {
    Pass "FRDP.exe exists ($((Get-Item $AppExe).Length) bytes)"
} else {
    Fail "Missing $AppExe (run scripts/build.ps1 first)"
}

# 2. Check no legacy Windows-side Linux frps binaries exist
$legacyPaths = @(
    (Join-Path $RepoRoot "assets\frps"),
    (Join-Path $DistDir "assets\frps")
)
$legacyFound = $false
foreach ($lp in $legacyPaths) {
    if (Test-Path $lp) {
        Fail "Legacy Windows-side Linux frps directory found: $lp (violates AV compliance rule)"
        $legacyFound = $true
    }
}
if (-not $legacyFound) {
    Pass "No legacy Windows-side assets/frps artifacts present"
}

# 3. Smoke-test frdp-engine.exe version & host-status
if (Test-Path $EngineExe) {
    $verOut = & $EngineExe version 2>&1
    if ($LASTEXITCODE -eq 0 -and ($verOut -join "`n") -match '"type":"result"') {
        Pass "frdp-engine.exe version OK: $(($verOut -join ' ').Trim())"
    } else {
        Fail "frdp-engine.exe version failed (exit=$LASTEXITCODE): $($verOut -join ' ')"
    }

    $stOut = & $EngineExe host-status 2>&1
    if ($LASTEXITCODE -eq 0 -and ($stOut -join "`n") -match '"type":"result"') {
        Pass "frdp-engine.exe host-status OK"
    } else {
        Fail "frdp-engine.exe host-status failed (exit=$LASTEXITCODE): $($stOut -join ' ')"
    }
}

# 4. Check FRDP.exe process status
$frdpProcs = Get-Process -Name "FRDP" -ErrorAction SilentlyContinue
if ($frdpProcs) {
    $pids = ($frdpProcs | Select-Object -ExpandProperty Id) -join ", "
    Pass "FRDP.exe is running (PID: $pids)"
} else {
    Warn "FRDP.exe is NOT running (AGENTS.md requires launching latest dist\FRDP-Windows-x64\FRDP.exe after build/tests)"
}

# 5. Check FRDPHostService status & binary SHA-256 sync
$hostSvc = Get-Service -Name "FRDPHostService" -ErrorAction SilentlyContinue
if ($hostSvc) {
    if ($hostSvc.Status -eq "Running") {
        Pass "FRDPHostService is Running"
    } else {
        Fail "FRDPHostService is installed but Status=$($hostSvc.Status) (expected Running)"
    }

    $svcBin = Join-Path $env:ProgramData "FRDP\frdp-engine.exe"
    if ((Test-Path $svcBin) -and (Test-Path $EngineExe)) {
        try {
            $hDist = (Get-FileHash -Algorithm SHA256 $EngineExe).Hash
            $hSvc = (Get-FileHash -Algorithm SHA256 $svcBin).Hash
            if ($hDist -eq $hSvc) {
                Pass "FRDPHostService binary SHA-256 matches dist\FRDP-Windows-x64\frdp-engine.exe"
            } else {
                Warn "FRDPHostService binary SHA-256 differs from dist (re-run build.ps1 elevated to sync)"
            }
        } catch {
            Warn "Could not read $svcBin hash (requires Administrator elevation): $($_.Exception.Message)"
        }
    }
} else {
    Pass "FRDPHostService not installed on this machine (skipped)"
}

# 6. Optional Go unit & E2E tests
if ($RunTests) {
    Write-Host "`nRunning Go test suite (-tags frpc,noweb)..." -ForegroundColor Cyan
    Push-Location $CoreDir
    try {
        go test -tags "frpc,noweb" ./...
        if ($LASTEXITCODE -eq 0) {
            Pass "Go tests passed"
        } else {
            Fail "Go tests failed (exit=$LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
}

Write-Host ""
if ($failures -gt 0) {
    Write-Host "Health check finished with $failures failure(s)." -ForegroundColor Red
    exit 1
}
Write-Host "Health check passed cleanly." -ForegroundColor Green
exit 0
