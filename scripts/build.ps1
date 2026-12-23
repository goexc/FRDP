param(
    [switch]$SkipWpf,
    [switch]$SkipTests,
    [switch]$NoLaunch,
    [switch]$NoZip,
    [switch]$SkipAudit,
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$CoreDir = Join-Path $RepoRoot "core"
$WpfProj = Join-Path $RepoRoot "clients\windows\FrdpApp\FrdpApp.csproj"
$WpfTestProj = Join-Path $RepoRoot "clients\windows\FrdpApp.Tests\FrdpApp.Tests.csproj"
$EngineMainGo = Join-Path $CoreDir "cmd\frdp-engine\main.go"
$DistDir = Join-Path $RepoRoot "dist\FRDP-Windows-x64"
$AppExe = Join-Path $DistDir "FRDP.exe"

# Verify version synchronization between WPF FrdpApp.csproj and Go core EngineVersion (AGENTS.md invariant).
$csprojText = Get-Content -Path $WpfProj -Raw
if ($csprojText -notmatch '<Version>([^<]+)</Version>') {
    throw "Could not parse <Version> from $WpfProj"
}
$appVer = $Matches[1].Trim()

$mainGoText = Get-Content -Path $EngineMainGo -Raw
if ($mainGoText -notmatch 'const\s+EngineVersion\s*=\s*"([^"]+)"') {
    throw "Could not parse EngineVersion from $EngineMainGo"
}
$engineVer = $Matches[1].Trim()
if ($appVer -ne $engineVer) {
    throw "Version mismatch: FrdpApp.csproj ($appVer) != core/cmd/frdp-engine/main.go ($engineVer). Keep both synchronized before building."
}
Write-Host "==> Verified synchronized FRDP version: v$appVer" -ForegroundColor Cyan

# Clean any legacy Windows-side Linux frps artifacts (Option B: server-side 3-tier acquisition).
Remove-Item -Recurse -Force (Join-Path $RepoRoot "assets\frps") -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $DistDir "assets\frps") -ErrorAction SilentlyContinue

# Stop existing FRDP.exe cleanly if running so publish can replace binaries cleanly.
$runningApps = Get-Process -Name "FRDP" -ErrorAction SilentlyContinue
if ($runningApps) {
    Write-Host "==> [0/4] Stopping running FRDP.exe before rebuild..." -ForegroundColor Yellow
    $runningApps | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 600
}

# Clean stale artifacts in DistDir before full build so stray DLLs/files never enter the offline upgrade ZIP.
if (-not $SkipWpf -and (Test-Path $DistDir)) {
    Remove-Item -Recurse -Force $DistDir -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Push-Location $CoreDir
try {
    if (-not $SkipTests) {
        Write-Host "==> [1/4] Running Go core unit & E2E tests..." -ForegroundColor Cyan
        go test -tags "frpc,noweb" ./...
        if ($LASTEXITCODE -ne 0) { throw "Go tests failed" }
    } else {
        Write-Host "==> [1/4] Skipping Go & C# tests (SkipTests=True)." -ForegroundColor Yellow
    }

    Write-Host "==> [2/4] Building frdp-engine.exe (windows/amd64, preserving normal symbols)..." -ForegroundColor Cyan
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $engineOut = Join-Path $DistDir "frdp-engine.exe"
    go build -trimpath -tags "frpc,noweb" -o $engineOut ./cmd/frdp-engine
    if ($LASTEXITCODE -ne 0) { throw "Failed to build frdp-engine.exe" }
} finally {
    Pop-Location
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
}

if (-not $SkipWpf -and (Test-Path $WpfProj)) {
    if (-not $SkipTests -and (Test-Path $WpfTestProj)) {
        Write-Host "==> [2.5/4] Running WPF client unit tests (FrdpApp.Tests)..." -ForegroundColor Cyan
        dotnet test $WpfTestProj -c $Configuration --verbosity minimal
        if ($LASTEXITCODE -ne 0) { throw "WPF unit tests failed" }
    }

    Write-Host "==> [3/4] Building Windows Native WPF App ($Configuration, win-x64 ReadyToRun)..." -ForegroundColor Cyan
    dotnet publish $WpfProj `
        -c $Configuration `
        -r win-x64 `
        --self-contained false `
        -p:PublishReadyToRun=true `
        -o $DistDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

    # Generate frdp-package.json integrity manifest (full-file SHA-256 + versions) for zero-execution offline verification.
    $frpVer = "0.72.0"
    $verJsonRaw = (& (Join-Path $DistDir "frdp-engine.exe") version 2>$null) -join "`n"
    if ($verJsonRaw -match '"frpVersion"\s*:\s*"([^"]+)"') {
        $frpVer = $Matches[1].Trim()
    }
    $manifestPath = Join-Path $DistDir "frdp-package.json"
    if (Test-Path $manifestPath) {
        Remove-Item -Force $manifestPath
    }
    $filesMap = [ordered]@{}
    $distFiles = Get-ChildItem -Path $DistDir -Recurse -File | Sort-Object FullName
    $distPrefix = (Resolve-Path $DistDir).Path.TrimEnd('\') + '\'
    foreach ($f in $distFiles) {
        $rel = $f.FullName.Substring($distPrefix.Length).Replace('\', '/')
        if ($rel -ieq "frdp-package.json") { continue }
        $hash = (Get-FileHash -Algorithm SHA256 -Path $f.FullName).Hash.ToLowerInvariant()
        $filesMap[$rel] = [ordered]@{
            sha256 = $hash
            size   = [int64]$f.Length
        }
    }
    $manifestObj = [ordered]@{
        schemaVersion = 1
        engineVersion = $appVer
        frpVersion    = $frpVer
        arch          = "amd64"
        builtAt       = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        files         = $filesMap
    }
    $manifestJson = $manifestObj | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($manifestPath, $manifestJson + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "    Generated integrity manifest frdp-package.json ($($filesMap.Count) files, v$appVer / FRP v$frpVer)." -ForegroundColor Green

    if (-not $NoZip) {
        $zipPath = Join-Path (Split-Path -Parent $DistDir) "FRDP-Windows-x64-v$appVer.zip"
        Write-Host "==> Packaging offline upgrade archive: $zipPath" -ForegroundColor Cyan
        if (Test-Path $zipPath) {
            Remove-Item -Force $zipPath
        }
        Compress-Archive -Path $DistDir -DestinationPath $zipPath -CompressionLevel Optimal
        Write-Host "    Upgrade ZIP ready ($([math]::Round((Get-Item $zipPath).Length / 1MB, 2)) MB)." -ForegroundColor Green
    }
} else {
    Write-Host "==> [3/4] Skipping WPF build (SkipWpf=$SkipWpf)." -ForegroundColor Yellow
}

# Sync installed FRDPHostService binary (if installed & running elevated) and guarantee it stays Running.
$hostSvc = Get-Service -Name "FRDPHostService" -ErrorAction SilentlyContinue
if ($hostSvc) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $svcBin = Join-Path $env:ProgramData "FRDP\frdp-engine.exe"
    $newEngine = Join-Path $DistDir "frdp-engine.exe"
    if ($isAdmin -and (Test-Path $newEngine)) {
        $needUpdate = $true
        if (Test-Path $svcBin) {
            $h1 = (Get-FileHash -Algorithm SHA256 $newEngine).Hash
            $h2 = (Get-FileHash -Algorithm SHA256 $svcBin).Hash
            $needUpdate = ($h1 -ne $h2)
        }
        if ($needUpdate) {
            Write-Host "==> Syncing updated frdp-engine.exe to FRDPHostService..." -ForegroundColor Cyan
            if ($hostSvc.Status -eq "Running") {
                Stop-Service -Name "FRDPHostService" -Force
            }
            Copy-Item -Force $newEngine $svcBin
            & icacls $svcBin /inheritance:r /grant:r "*S-1-5-18:F" /grant:r "*S-1-5-32-544:F" | Out-Null
            Start-Service -Name "FRDPHostService"
        } elseif ($hostSvc.Status -ne "Running") {
            Write-Host "==> Ensuring FRDPHostService is Running..." -ForegroundColor Cyan
            Start-Service -Name "FRDPHostService"
        }
        $hostSvc.Refresh()
        Write-Host "    FRDPHostService status: $($hostSvc.Status)" -ForegroundColor Green
    } else {
        $hostSvc.Refresh()
        Write-Host "    [WARN] Not running elevated: skipped syncing C:\ProgramData\FRDP\frdp-engine.exe (FRDPHostService status: $($hostSvc.Status)). Re-run elevated to sync service binary." -ForegroundColor Yellow
    }
}

if (-not $NoLaunch -and -not $SkipWpf -and (Test-Path $AppExe)) {
    Write-Host "==> [4/4] Launching latest FRDP.exe..." -ForegroundColor Cyan
    Start-Process -FilePath $AppExe
    Start-Sleep -Milliseconds 1200
    $started = Get-Process -Name "FRDP" -ErrorAction SilentlyContinue
    if ($started) {
        Write-Host "    FRDP.exe is running (PID: $($started[0].Id))." -ForegroundColor Green
    }
} else {
    Write-Host "==> [4/4] Skipping launch (NoLaunch=$NoLaunch, SkipWpf=$SkipWpf)." -ForegroundColor Yellow
}

if (-not $SkipAudit) {
    $auditScript = Join-Path $RepoRoot ".agents\skills\frdp-security-host-audit\scripts\security-audit.ps1"
    if (Test-Path $auditScript) {
        Write-Host "==> Running static security & AV compliance audit..." -ForegroundColor Cyan
        & $auditScript
        if ($LASTEXITCODE -ne 0) { throw "Security & compliance audit failed" }
    }
}

Write-Host "`nBuild succeeded! Output directory: $DistDir" -ForegroundColor Green
Get-ChildItem $DistDir | Select-Object Name, Length
