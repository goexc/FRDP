param(
    [switch]$SkipWpf,
    [switch]$NoLaunch,
    [switch]$NoZip,
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$CoreDir = Join-Path $RepoRoot "core"
$WpfProj = Join-Path $RepoRoot "clients\windows\FrdpApp\FrdpApp.csproj"
$DistDir = Join-Path $RepoRoot "dist\FRDP-Windows-x64"
$AppExe = Join-Path $DistDir "FRDP.exe"

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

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

Write-Host "==> [1/4] Running Go core unit & E2E tests..." -ForegroundColor Cyan
Push-Location $CoreDir
try {
    go test -tags "frpc,noweb" ./...
    if ($LASTEXITCODE -ne 0) { throw "Go tests failed" }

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
    Write-Host "==> [3/4] Building Windows Native WPF App ($Configuration, win-x64 ReadyToRun)..." -ForegroundColor Cyan
    dotnet publish $WpfProj `
        -c $Configuration `
        -r win-x64 `
        --self-contained false `
        -p:PublishReadyToRun=true `
        -o $DistDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

    if (-not $NoZip) {
        $appVer = "1.0.0"
        $csprojText = Get-Content -Path $WpfProj -Raw
        if ($csprojText -match '<Version>([^<]+)</Version>') {
            $appVer = $Matches[1].Trim()
        }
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
    }
    $hostSvc.Refresh()
    Write-Host "    FRDPHostService status: $($hostSvc.Status)" -ForegroundColor Green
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

Write-Host "`nBuild succeeded! Output directory: $DistDir" -ForegroundColor Green
Get-ChildItem $DistDir | Select-Object Name, Length
