param(
    [switch]$RunCryptoTests
)

$ErrorActionPreference = "Stop"

# Resolve repo root from .agents/skills/frdp-security-host-audit/scripts/security-audit.ps1
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")).Path
$CoreDir = Join-Path $RepoRoot "core"
$failures = 0

function Pass([string]$msg) {
    Write-Host "[PASS] $msg" -ForegroundColor Green
}

function Fail([string]$msg) {
    Write-Host "[FAIL] $msg" -ForegroundColor Red
    $script:failures++
}

Write-Host "=== FRDP Security & AV Compliance Audit ===" -ForegroundColor Cyan

# 1. Check Git tracked/staged/untracked non-ignored files for forbidden secrets or binaries
$forbiddenPattern = '(?i)(\.(pem|ppk|key|p12|pfx|dat|exe|dll|pdb|rdp|env)$|(^|/)(\.env|frps\.toml|frpc\.toml|frpc-host\.toml|frpc-visitor\.toml)$|(^|/)(\.diagnostics|assets/frps)/)'
$gitTracked = git -C $RepoRoot ls-files 2>$null
$gitUntracked = git -C $RepoRoot ls-files --others --exclude-standard 2>$null
$allCandidateFiles = @($gitTracked) + @($gitUntracked) | Where-Object { $_ }
$badGitFiles = @($allCandidateFiles | Where-Object { $_ -match $forbiddenPattern })
if ($badGitFiles.Count -gt 0) {
    Fail "Forbidden secret/binary files visible to Git: $($badGitFiles -join ', ')"
} else {
    Pass "No secrets, runtime configs, or build binaries tracked/unignored in Git"
}

# 2. Verify no ProxyTypeTCP / disabled encryption / disabled TLS in core/internal/tunnel
$tunnelFiles = Get-ChildItem -Path (Join-Path $CoreDir "internal\tunnel") -Filter "*.go" -Exclude "*_test.go"
$tunnelBad = @()
foreach ($f in $tunnelFiles) {
    $lines = Get-Content -Path $f.FullName
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*//') { continue }
        if ($line -match 'ProxyTypeTCP|TCPProxyConfig|UseEncryption\s*:\s*false|Enable\s*:\s*boolPtr\(false\)') {
            $tunnelBad += "$($f.Name):$($i+1): $($line.Trim())"
        }
    }
}
if ($tunnelBad.Count -gt 0) {
    Fail "Insecure FRP tunnel configuration detected:`n  $($tunnelBad -join "`n  ")"
} else {
    Pass "Tunnel configs enforce xtcp/stcp only with TLS and UseEncryption enabled"
}

# 3. Verify no -ldflags "-s -w" symbol stripping in scripts/
$scriptFiles = Get-ChildItem -Path (Join-Path $RepoRoot "scripts") -Filter "*.ps1" -ErrorAction SilentlyContinue
$stripBad = @()
foreach ($sf in $scriptFiles) {
    $lines = Get-Content -Path $sf.FullName
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*#') { continue }
        if ($line -match '-ldflags\s+["'']?[^"'']*(-s|-w)') {
            $stripBad += "$($sf.Name):$($i+1): $($line.Trim())"
        }
    }
}
if ($stripBad.Count -gt 0) {
    Fail "AV-risk symbol stripping (-ldflags -s/-w) detected:`n  $($stripBad -join "`n  ")"
} else {
    Pass "Build scripts preserve normal Go symbols (no -ldflags -s -w)"
}

# 4. Verify no legacy Windows-side Linux frps directory exists
if (Test-Path (Join-Path $RepoRoot "assets\frps")) {
    Fail "Legacy assets\frps directory exists on Windows workspace (violates Option B server-side acquisition)"
} else {
    Pass "No local Linux frps binaries in assets/frps"
}

# 5. Verify icacls never applies (OI)(CI) to file targets (build.ps1 & hostsvc)
$aclBad = @()
$buildPs1 = Join-Path $RepoRoot "scripts\build.ps1"
if (Test-Path $buildPs1) {
    $lines = Get-Content -Path $buildPs1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match 'icacls\s+\$svcBin' -and $lines[$i] -match '\(OI\)|\(CI\)') {
            $aclBad += "build.ps1:$($i+1): $($lines[$i].Trim())"
        }
    }
}
$hostSvcGo = Join-Path $CoreDir "internal\hostsvc\service_windows.go"
if (Test-Path $hostSvcGo) {
    $lines = Get-Content -Path $hostSvcGo
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match 'icacls.*filePath' -and $lines[$i] -match '\(OI\)|\(CI\)') {
            $aclBad += "service_windows.go:$($i+1): $($lines[$i].Trim())"
        }
    }
}
if ($aclBad.Count -gt 0) {
    Fail "Dangerous icacls (OI)(CI) flag applied to a file target:`n  $($aclBad -join "`n  ")"
} else {
    Pass "icacls file ACL calls do not use (OI)(CI) inheritance flags"
}

# 6. Verify ShareCode v1 wire format invariants exist
$shareGo = Join-Path $CoreDir "internal\sharecode\sharecode.go"
$shareText = Get-Content -Path $shareGo -Raw
if (($shareText -match 'CodePrefix\s*=\s*"frdp://v1\."') -and
    ($shareText -match 'argon2\.IDKey') -and
    ($shareText -match 'cipher\.NewGCM') -and
    ($shareText -match 'io\.LimitReader\(zr,\s*64\*1024\)')) {
    Pass "ShareCode v1 cryptographic & zip-bomb guard invariants intact"
} else {
    Fail "ShareCode v1 invariants missing or altered in core/internal/sharecode/sharecode.go"
}

# 7. Optional unit tests for dpapi, sharecode, hostsvc
if ($RunCryptoTests) {
    Write-Host "`nRunning dpapi, sharecode & hostsvc tests..." -ForegroundColor Cyan
    Push-Location $CoreDir
    try {
        go test -v -tags "frpc,noweb" ./internal/dpapi ./internal/sharecode ./internal/hostsvc
        if ($LASTEXITCODE -eq 0) {
            Pass "DPAPI, ShareCode & HostSvc ACL tests passed"
        } else {
            Fail "DPAPI/ShareCode/HostSvc tests failed (exit=$LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
}

Write-Host ""
if ($failures -gt 0) {
    Write-Host "Security audit failed with $failures violation(s)." -ForegroundColor Red
    exit 1
}
Write-Host "Security & compliance audit passed cleanly." -ForegroundColor Green
exit 0
