<#
.SYNOPSIS
  Collects read-only server diagnostics (frps-rdp, frdp-stun, frdp-telemetry, UDP/TCP stats,
  and server-ingested client JSONL files) plus local Windows visitor/host JSONL logs into
  .diagnostics/<timestamp>/ (strictly gitignored) and runs three-end analysis.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\collect-diagnostics.ps1 -SkipServer
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\collect-diagnostics.ps1 -ServerHost 203.0.113.10 -SshUser root -IdentityFile C:\keys\relay.pem -Since "7 days ago"
#>
param(
    [string]$ServerHost = "",
    [int]$SshPort = 22,
    [string]$SshUser = "root",
    [string]$IdentityFile = "",
    [string]$Since = "7 days ago",
    [switch]$SkipServer,
    [switch]$NoAnalyze
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DiagRoot = Join-Path $RepoRoot ".diagnostics"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BatchDir = Join-Path $DiagRoot $Stamp

New-Item -ItemType Directory -Force -Path $BatchDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $BatchDir "local-visitor") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $BatchDir "local-host") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $BatchDir "server-clients") | Out-Null

Write-Host "=== FRDP Full-Stack Diagnostics Collector ===" -ForegroundColor Cyan
Write-Host "Output batch: $BatchDir" -ForegroundColor Gray

# 1. Collect local Windows visitor telemetry JSONL (%LocalAppData%\FRDP\logs)
$localVisitorDir = Join-Path $env:LOCALAPPDATA "FRDP\logs"
$visitorCount = 0
if (Test-Path $localVisitorDir) {
    $vFiles = Get-ChildItem -Path $localVisitorDir -Filter "visitor-events.jsonl*" -File -ErrorAction SilentlyContinue
    foreach ($f in $vFiles) {
        Copy-Item -Force $f.FullName (Join-Path $BatchDir "local-visitor\$($f.Name)")
        $visitorCount++
    }
}
Write-Host "[Local Visitor] Copied $visitorCount file(s) from $localVisitorDir" -ForegroundColor Green

# 2. Collect local Windows host service telemetry (C:\ProgramData\FRDP\public)
$programDataRoot = if ($env:ProgramData) { $env:ProgramData } else { "C:\ProgramData" }
$localHostPublic = Join-Path $programDataRoot "FRDP\public"
$hostCount = 0
if (Test-Path $localHostPublic) {
    $hFiles = Get-ChildItem -Path $localHostPublic -Filter "host-telemetry.jsonl*" -File -ErrorAction SilentlyContinue
    foreach ($f in $hFiles) {
        Copy-Item -Force $f.FullName (Join-Path $BatchDir "local-host\$($f.Name)")
        $hostCount++
    }
    $actFile = Join-Path $localHostPublic "remote-activity.json"
    if (Test-Path $actFile) {
        Copy-Item -Force $actFile (Join-Path $BatchDir "local-host\remote-activity.json")
    }
}
Write-Host "[Local Host]    Copied $hostCount telemetry file(s) from $localHostPublic" -ForegroundColor Green

# 3. Collect read-only Linux relay server logs & server-aggregated client telemetry over SSH/SCP
function Resolve-OpenSshTool {
    param([string]$ToolName)
    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    $candidates = @(
        "C:\Windows\System32\OpenSSH\$ToolName.exe",
        "C:\Program Files\Git\usr\bin\$ToolName.exe",
        "C:\Program Files (x86)\Git\usr\bin\$ToolName.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

function Invoke-RemoteShellScript {
    param(
        [string]$SshExe,
        [string[]]$BaseArgs,
        [string]$Target,
        [string]$ScriptBody
    )
    $lf = $ScriptBody -replace "`r`n", "`n"
    $b64 = [Convert]::ToBase64String([System.Text.UTF8Encoding]::new($false).GetBytes($lf))
    return & $SshExe @BaseArgs $Target "printf '%s' '$b64' | base64 -d | sh"
}

if (-not $SkipServer -and -not [string]::IsNullOrWhiteSpace($ServerHost)) {
    $sshExe = Resolve-OpenSshTool "ssh"
    $scpExe = Resolve-OpenSshTool "scp"
    if (-not $sshExe) {
        throw "OpenSSH client (ssh.exe) not found in PATH or standard OpenSSH/Git directories; pass -SkipServer for local-only analysis."
    }

    $sshBaseArgs = @("-p", "$SshPort", "-o", "BatchMode=no", "-o", "ConnectTimeout=15")
    if (-not [string]::IsNullOrWhiteSpace($IdentityFile)) {
        $sshBaseArgs += @("-i", $IdentityFile)
    }
    $target = if ([string]::IsNullOrWhiteSpace($SshUser)) { $ServerHost } else { "$SshUser@$ServerHost" }

    Write-Host "[Server]        Using SSH: $sshExe" -ForegroundColor Gray
    Write-Host "[Server]        Pulling frps-rdp, frdp-stun, frdp-telemetry journals & netstat from $target (since '$Since')..." -ForegroundColor Cyan

    # Single-quote safe $Since for remote POSIX sh
    $safeSince = $Since.Replace("'", "'`"'`"'")

    $frpsScript = "journalctl -u frps-rdp.service --since '$safeSince' --no-pager 2>/dev/null | grep -v 'receive heartbeat' || true"
    $frpsOut = Invoke-RemoteShellScript -SshExe $sshExe -BaseArgs $sshBaseArgs -Target $target -ScriptBody $frpsScript
    [System.IO.File]::WriteAllLines((Join-Path $BatchDir "server-frps.log"), @($frpsOut), [System.Text.UTF8Encoding]::new($false))

    $stunScript = "journalctl -u frdp-stun.service --since '$safeSince' --no-pager 2>/dev/null || true"
    $stunOut = Invoke-RemoteShellScript -SshExe $sshExe -BaseArgs $sshBaseArgs -Target $target -ScriptBody $stunScript
    [System.IO.File]::WriteAllLines((Join-Path $BatchDir "server-stun.log"), @($stunOut), [System.Text.UTF8Encoding]::new($false))

    $telemSvcScript = "journalctl -u frdp-telemetry.service --since '$safeSince' --no-pager 2>/dev/null || true"
    $telemSvcOut = Invoke-RemoteShellScript -SshExe $sshExe -BaseArgs $sshBaseArgs -Target $target -ScriptBody $telemSvcScript
    [System.IO.File]::WriteAllLines((Join-Path $BatchDir "server-telemetry-svc.log"), @($telemSvcOut), [System.Text.UTF8Encoding]::new($false))

    $netScript = @'
echo "=== DATE UTC ==="
date -u
echo "=== SERVICES ==="
systemctl is-active frps-rdp.service frdp-stun.service frdp-telemetry.service 2>/dev/null || true
echo "=== FRPS.TOML (REDACTED) ==="
if [ -f /etc/frp-rdp/frps.toml ]; then
  sed -E 's/(auth\.token[[:space:]]*=[[:space:]]*).*/\1"***REDACTED***"/' /etc/frp-rdp/frps.toml
fi
echo "=== SS SUMMARY ==="
ss -s 2>/dev/null || true
echo "=== UDP SNMP ==="
nstat -az UdpInDatagrams UdpNoPorts UdpInErrors UdpOutDatagrams UdpRcvbufErrors UdpSndbufErrors 2>/dev/null || grep -E '^Udp:' /proc/net/snmp 2>/dev/null || true
'@
    $netOut = Invoke-RemoteShellScript -SshExe $sshExe -BaseArgs $sshBaseArgs -Target $target -ScriptBody $netScript
    [System.IO.File]::WriteAllLines((Join-Path $BatchDir "server-netstat.txt"), @($netOut), [System.Text.UTF8Encoding]::new($false))

    # Pull server-aggregated client JSONL archive if /var/lib/frp-rdp/telemetry contains files
    $hasRemoteTelem = Invoke-RemoteShellScript -SshExe $sshExe -BaseArgs $sshBaseArgs -Target $target -ScriptBody "ls -1 /var/lib/frp-rdp/telemetry/*.jsonl 2>/dev/null | wc -l"
    $remoteFileCount = 0
    [void][int]::TryParse(($hasRemoteTelem | Select-Object -First 1).ToString().Trim(), [ref]$remoteFileCount)
    if ($remoteFileCount -gt 0) {
        if (-not $scpExe) {
            throw "OpenSSH scp.exe not found; unable to download $remoteFileCount aggregated client file(s)."
        }
        Write-Host "[Server]        Found $remoteFileCount aggregated client JSONL file(s) in /var/lib/frp-rdp/telemetry/, downloading..." -ForegroundColor Cyan
        $scpArgs = @("-P", "$SshPort", "-o", "ConnectTimeout=15")
        if (-not [string]::IsNullOrWhiteSpace($IdentityFile)) {
            $scpArgs += @("-i", $IdentityFile)
        }
        $dstClients = Join-Path $BatchDir "server-clients"
        & $scpExe @scpArgs "$target`:/var/lib/frp-rdp/telemetry/*.jsonl" $dstClients
        Write-Host "[Server]        Downloaded aggregated client JSONL files to $dstClients" -ForegroundColor Green
    } else {
        Write-Host "[Server]        No aggregated client files under /var/lib/frp-rdp/telemetry/ (switch may be off or idle)." -ForegroundColor Yellow
    }
} elseif (-not $SkipServer) {
    Write-Host "[Server]        Skipped (pass -ServerHost <ip> to also pull Linux relay server & aggregated client logs)." -ForegroundColor Yellow
}

# Record LATEST pointer
[System.IO.File]::WriteAllText((Join-Path $DiagRoot "LATEST.txt"), $BatchDir, [System.Text.UTF8Encoding]::new($false))

if (-not $NoAnalyze) {
    $analyzeScript = Join-Path $PSScriptRoot "analyze-diagnostics.ps1"
    if (Test-Path $analyzeScript) {
        & $analyzeScript -InputDir $BatchDir
    }
}
