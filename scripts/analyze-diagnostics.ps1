<#
.SYNOPSIS
  Offline three-end diagnostic analyzer for FRDP (pure Windows PowerShell 5.1, zero external deps).
  Reads client JSONL logs (local visitor/host + server-aggregated) and server logs (frps-rdp + frdp-stun),
  joins cross-node events by sid & runId, and emits a quantitative Markdown report (report.md).

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\analyze-diagnostics.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\analyze-diagnostics.ps1 -InputDir .\.diagnostics\20261222-180000
#>
param(
    [string]$InputDir = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DiagRoot = Join-Path $RepoRoot ".diagnostics"
$BT = [char]96

if ([string]::IsNullOrWhiteSpace($InputDir)) {
    $latestFile = Join-Path $DiagRoot "LATEST.txt"
    if (Test-Path $latestFile) {
        $InputDir = (Get-Content -Path $latestFile -Raw).Trim()
    }
}
if ([string]::IsNullOrWhiteSpace($InputDir) -or -not (Test-Path $InputDir)) {
    throw "Diagnostic batch directory not found. Run scripts/collect-diagnostics.ps1 first or pass -InputDir."
}

function Get-Percentile {
    param([double[]]$Values, [double]$P)
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $sorted = @($Values | Sort-Object)
    $idx = [int][math]::Ceiling(($P / 100.0) * $sorted.Count) - 1
    if ($idx -lt 0) { $idx = 0 }
    if ($idx -ge $sorted.Count) { $idx = $sorted.Count - 1 }
    return [math]::Round($sorted[$idx], 1)
}

function Format-Ms {
    param($Val)
    if ($null -eq $Val) { return "-" }
    return "${Val} ms"
}

function Format-Pct {
    param([int]$Num, [int]$Den)
    if ($Den -le 0) { return "N/A (0/0)" }
    $pct = [math]::Round(100.0 * $Num / $Den, 1)
    return "$pct% ($Num/$Den)"
}

function Get-Prop {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    $p = $Obj.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { return $Default }
    return $p.Value
}

Write-Host "=== FRDP Three-End Protocol Switching Analyzer ===" -ForegroundColor Cyan
Write-Host "Input: $InputDir" -ForegroundColor Gray

# 1. Load & deduplicate all client JSONL files (local-visitor, local-host, server-clients)
$jsonlFiles = @(Get-ChildItem -Path $InputDir -Recurse -File -Filter "*.jsonl*" -ErrorAction SilentlyContinue)
$seenKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$events = New-Object System.Collections.ArrayList

foreach ($file in $jsonlFiles) {
    foreach ($line in [System.IO.File]::ReadLines($file.FullName)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        try {
            $ev = $trimmed | ConvertFrom-Json
        } catch {
            continue
        }
        $evName = [string](Get-Prop $ev "event" "")
        if ([string]::IsNullOrWhiteSpace($evName)) { continue }
        $dedupKey = "{0}|{1}|{2}|{3}|{4}|{5}" -f (Get-Prop $ev "role" ""), (Get-Prop $ev "nodeId" ""), (Get-Prop $ev "ts" ""), (Get-Prop $ev "seq" 0), $evName, (Get-Prop $ev "stage" "")
        if ($seenKeys.Add($dedupKey)) {
            [void]$events.Add($ev)
        }
    }
}

# 2. Parse server-frps.log (NatholeController + control-plane diagnostics)
$frpsLogPath = Join-Path $InputDir "server-frps.log"
$srvSidInfo = @{}
$srvHeartbeatTimeouts = 0
$srvLogins = 0
$srvHasDebug = $false

function Ensure-SidRec([string]$sid) {
    if (-not $script:srvSidInfo.ContainsKey($sid)) {
        $script:srvSidInfo[$sid] = [PSCustomObject]@{
            Sid             = $sid
            ServerStatus    = "unknown"
            ServerMode      = ""
            ServerDetail    = ""
            VisitorNat      = ""
            ClientNat       = ""
            VisitorStages   = (New-Object System.Collections.ArrayList)
            HostStages      = (New-Object System.Collections.ArrayList)
            VisitorErrors   = (New-Object System.Collections.ArrayList)
            HostErrors      = (New-Object System.Collections.ArrayList)
            MakeHoleCostMs  = 0
        }
    }
    return $script:srvSidInfo[$sid]
}

if (Test-Path $frpsLogPath) {
    foreach ($line in [System.IO.File]::ReadLines($frpsLogPath)) {
        if ($line -match '\[D\]') { $srvHasDebug = $true }
        if ($line -match 'client login info:') { $srvLogins++ }
        if ($line -match 'heartbeat timeout') { $srvHeartbeatTimeouts++ }

        if ($line -match 'sid \[([^\]]+)\] report make hole success:\s*(true|false),\s*mode\s*(\S+)') {
            $r = Ensure-SidRec $Matches[1]
            $r.ServerStatus = if ($Matches[2] -eq "true") { "success" } else { "failed" }
            $r.ServerMode = $Matches[3]
        }
        elseif ($line -match 'wait for NatHoleClient message timeout, sid \[([^\]]+)\]') {
            $r = Ensure-SidRec $Matches[1]
            $r.ServerStatus = "host_exchange_timeout"
            $r.ServerDetail = "wait for NatHoleClient message timeout"
        }
        elseif ($line -match 'sid \[([^\]]+)\] analysis error:\s*(.+)$') {
            $r = Ensure-SidRec $Matches[1]
            $r.ServerStatus = "analysis_error"
            $r.ServerDetail = $Matches[2].Trim()
        }
        elseif ($line -match 'sid \[([^\]]+)\] visitor nat:\s*([^;]+);\s*client nat:\s*([^,]+)') {
            $r = Ensure-SidRec $Matches[1]
            $r.VisitorNat = $Matches[2].Trim()
            $r.ClientNat = $Matches[3].Trim()
        }
    }
}

# 3. Parse server-stun.log (stun_window JSON summaries)
$stunLogPath = Join-Path $InputDir "server-stun.log"
$srvStunWindows = 0
$srvStunPrimary = 0
$srvStunAlt = 0
$srvStunResp = 0
$srvStunRateLimited = 0
$srvStunMalformed = 0
$srvStunSendErr = 0

if (Test-Path $stunLogPath) {
    foreach ($line in [System.IO.File]::ReadLines($stunLogPath)) {
        $idx = $line.IndexOf('{"ts":')
        if ($idx -lt 0) { continue }
        $jsonPart = $line.Substring($idx)
        try {
            $sw = $jsonPart | ConvertFrom-Json
            if ((Get-Prop $sw "event" "") -eq "stun_window") {
                $srvStunWindows++
                $srvStunPrimary += [int](Get-Prop $sw "primaryReqs" 0)
                $srvStunAlt += [int](Get-Prop $sw "altReqs" 0)
                $srvStunResp += [int](Get-Prop $sw "responses" 0)
                $srvStunRateLimited += [int](Get-Prop $sw "rateLimited" 0)
                $srvStunMalformed += [int](Get-Prop $sw "malformed" 0)
                $srvStunSendErr += [int](Get-Prop $sw "sendErrors" 0)
            }
        } catch { }
    }
}

# 4. Aggregate client events into scorecards
$nodes = @{}
$sessions = @{}
$ctrlDial = @{ quicOk = 0; quicFail = 0; tcpOk = 0; tcpFail = 0 }
$quicDialMs = New-Object System.Collections.ArrayList
$tcpDialMs = New-Object System.Collections.ArrayList
$ctrlSwitches = New-Object System.Collections.ArrayList
$powerResumes = 0

$stunProbesTotal = 0
$stunProbesOk = 0
$stunFellBack = 0
$stunStep1Ms = New-Object System.Collections.ArrayList
$stunStep2Ms = New-Object System.Collections.ArrayList
$stunTotalMs = New-Object System.Collections.ArrayList

$p2pStageStats = @{}
$p2pMakeHoleMs = New-Object System.Collections.ArrayList
$dataPathCounts = @{ xtcp = 0; stcp = 0; fallback = 0; keepaliveLost = 0 }
$hostInboundCounts = @{ xtcp = 0; stcp = 0 }
$prewarmOutcomes = @{}
$takeoverStats = @{ ok = 0; fail = 0 }
$takeoverMs = New-Object System.Collections.ArrayList
$wtsChannels = @{}
$wtsMatchAges = New-Object System.Collections.ArrayList
$tunSessions = @{ tunOn = 0; tunOff = 0; tunOnP2P = 0; tunOffP2P = 0 }
$presetOnStcp = 0
$totalStcpSessions = 0

foreach ($ev in $events) {
    $role = [string](Get-Prop $ev "role" "")
    $nodeId = [string](Get-Prop $ev "nodeId" "unknown")
    $nodes["$role/$nodeId"] = $true

    $sessId = [string](Get-Prop $ev "sessionId" "")
    if (-not [string]::IsNullOrWhiteSpace($sessId) -and -not $sessions.ContainsKey($sessId)) {
        $sessions[$sessId] = [PSCustomObject]@{
            SessionId   = $sessId
            TunDetected = $false
            RdpPreset   = ""
            ForceRelay  = $false
            HadP2P      = $false
            HadStcp     = $false
        }
    }

    $evName = [string](Get-Prop $ev "event" "")
    $stage = [string](Get-Prop $ev "stage" "")
    $proto = ([string](Get-Prop $ev "proto" "")).ToLowerInvariant()
    $ok = Get-Prop $ev "ok" $null
    $costMs = [double](Get-Prop $ev "costMs" 0)
    $sid = [string](Get-Prop $ev "sid" "")
    $fields = Get-Prop $ev "fields" $null

    switch ($evName) {
        "env_context" {
            if ($sessId -and $sessions.ContainsKey($sessId) -and $fields) {
                $sessions[$sessId].TunDetected = [bool](Get-Prop $fields "tunDetected" $false)
                $sessions[$sessId].RdpPreset = [string](Get-Prop $fields "rdpPreset" "")
                $sessions[$sessId].ForceRelay = [bool](Get-Prop $fields "forceRelay" $false)
            }
        }
        "ctrl_dial" {
            if ($stage -eq "connector_open") {
                if ($proto -eq "quic") {
                    if ($ok -eq $true) { $ctrlDial.quicOk++; [void]$quicDialMs.Add($costMs) } else { $ctrlDial.quicFail++ }
                } elseif ($proto -eq "tcp") {
                    if ($ok -eq $true) { $ctrlDial.tcpOk++; [void]$tcpDialMs.Add($costMs) } else { $ctrlDial.tcpFail++ }
                }
            }
        }
        "ctrl_switch" {
            [void]$ctrlSwitches.Add($ev)
        }
        "power_resume" {
            $powerResumes++
        }
        "stun_probe" {
            $stunProbesTotal++
            if ($ok -eq $true) { $stunProbesOk++ }
            if ($costMs -gt 0) { [void]$stunTotalMs.Add($costMs) }
            if ($fields) {
                if ([bool](Get-Prop $fields "fellBack" $false)) { $stunFellBack++ }
                $s1 = [double](Get-Prop $fields "step1Ms" 0)
                $s2 = [double](Get-Prop $fields "step2Ms" 0)
                if ($s1 -gt 0) { [void]$stunStep1Ms.Add($s1) }
                if ($s2 -gt 0) { [void]$stunStep2Ms.Add($s2) }
            }
        }
        "p2p_attempt" {
            $k = "$role|$stage"
            if (-not $p2pStageStats.ContainsKey($k)) {
                $p2pStageStats[$k] = @{ ok = 0; fail = 0 }
            }
            if ($ok -eq $true) { $p2pStageStats[$k].ok++ } elseif ($ok -eq $false) { $p2pStageStats[$k].fail++ }

            if ($stage -eq "makehole" -and $ok -eq $true -and $costMs -gt 0) {
                [void]$p2pMakeHoleMs.Add($costMs)
            }
            if ($sid) {
                $sr = Ensure-SidRec $sid
                if ($role -eq "host") {
                    [void]$sr.HostStages.Add("$stage($ok)")
                    $errStr = [string](Get-Prop $ev "error" "")
                    if ($errStr) { [void]$sr.HostErrors.Add("${stage}: $errStr") }
                } else {
                    [void]$sr.VisitorStages.Add("$stage($ok)")
                    $errStr = [string](Get-Prop $ev "error" "")
                    if ($errStr) { [void]$sr.VisitorErrors.Add("${stage}: $errStr") }
                    if ($stage -eq "makehole" -and $costMs -gt 0) { $sr.MakeHoleCostMs = [int64]$costMs }
                }
                if ($fields) {
                    $m = [string](Get-Prop $fields "mode" "")
                    if ($m -and -not $sr.ServerMode) { $sr.ServerMode = $m }
                }
            }
        }
        "data_path" {
            if ($stage -eq "p2p_active") {
                $dataPathCounts.xtcp++
                if ($sessId -and $sessions.ContainsKey($sessId)) { $sessions[$sessId].HadP2P = $true }
            } elseif ($stage -eq "fallback_stcp") {
                $dataPathCounts.fallback++
                $dataPathCounts.stcp++
                if ($sessId -and $sessions.ContainsKey($sessId)) { $sessions[$sessId].HadStcp = $true }
            } elseif ($stage -eq "stcp_active") {
                $dataPathCounts.stcp++
                if ($sessId -and $sessions.ContainsKey($sessId)) { $sessions[$sessId].HadStcp = $true }
            } elseif ($stage -eq "p2p_keepalive_lost") {
                $dataPathCounts.keepaliveLost++
            } elseif ($stage -eq "host_inbound_p2p") {
                $hostInboundCounts.xtcp++
            } elseif ($stage -eq "host_inbound_relay") {
                $hostInboundCounts.stcp++
            }
        }
        "ui_prewarm" {
            if (-not $prewarmOutcomes.ContainsKey($stage)) { $prewarmOutcomes[$stage] = 0 }
            $prewarmOutcomes[$stage]++
        }
        "p2p_takeover" {
            if ($ok -eq $true) {
                $takeoverStats.ok++
                if ($costMs -gt 0) { [void]$takeoverMs.Add($costMs) }
            } else {
                $takeoverStats.fail++
            }
        }
        "wts_session" {
            if ($stage -eq "connected" -and $fields) {
                $ch = [string](Get-Prop $fields "channel" "unknown")
                if (-not $wtsChannels.ContainsKey($ch)) { $wtsChannels[$ch] = 0 }
                $wtsChannels[$ch]++
                $age = [double](Get-Prop $fields "matchAgeMs" -1)
                if ($age -ge 0) { [void]$wtsMatchAges.Add($age) }
            }
        }
    }
}

foreach ($s in $sessions.Values) {
    if (-not $s.ForceRelay) {
        if ($s.TunDetected) {
            $tunSessions.tunOn++
            if ($s.HadP2P) { $tunSessions.tunOnP2P++ }
        } else {
            $tunSessions.tunOff++
            if ($s.HadP2P) { $tunSessions.tunOffP2P++ }
        }
    }
    if ($s.HadStcp) {
        $totalStcpSessions++
        if ($s.RdpPreset -eq "p2p_hq") { $presetOnStcp++ }
    }
}

# 5. Build Markdown Diagnostic Report
$sb = New-Object System.Text.StringBuilder
$nodeList = if ($nodes.Count -gt 0) { (@($nodes.Keys | Sort-Object) -join ', ') } else { '-' }
$prewarmStr = if ($prewarmOutcomes.Count -gt 0) { (@($prewarmOutcomes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ') } else { '-' }
$wtsStr = if ($wtsChannels.Count -gt 0) { (@($wtsChannels.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ') } else { '-' }

[void]$sb.AppendLine("# FRDP 全链路协议切换诊断分析报告")
[void]$sb.AppendLine("")
[void]$sb.AppendLine("- **生成时间 (UTC)**：$((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ssZ'))")
[void]$sb.AppendLine("- **批次目录**：${BT}${InputDir}${BT}")
[void]$sb.AppendLine("- **客户端事件总数**：$($events.Count) 条（来自 $($jsonlFiles.Count) 个 JSONL 文件，涉及节点：$nodeList）")
[void]$sb.AppendLine("- **主控连接会话数**：$($sessions.Count) | **服务端 ${BT}frps${BT} 登录数**：$srvLogins（含 debug 日志：$srvHasDebug） | **跨端追踪 ${BT}sid${BT} 数**：$($srvSidInfo.Count)")
[void]$sb.AppendLine("")

[void]$sb.AppendLine("## 1. 控制平面稳定性与 QUIC <-> TCP 切换画像")
[void]$sb.AppendLine("")
$qTotal = $ctrlDial.quicOk + $ctrlDial.quicFail
$tTotal = $ctrlDial.tcpOk + $ctrlDial.tcpFail
[void]$sb.AppendLine("| 指标 | 统计结果 |")
[void]$sb.AppendLine("| :--- | :--- |")
[void]$sb.AppendLine("| QUIC 控制面拨号成功率 | $(Format-Pct $ctrlDial.quicOk $qTotal)（P50=$(Format-Ms (Get-Percentile @($quicDialMs) 50)) / P95=$(Format-Ms (Get-Percentile @($quicDialMs) 95))） |")
[void]$sb.AppendLine("| TCP+TLS 控制面拨号成功率 | $(Format-Pct $ctrlDial.tcpOk $tTotal)（P50=$(Format-Ms (Get-Percentile @($tcpDialMs) 50)) / P95=$(Format-Ms (Get-Percentile @($tcpDialMs) 95))） |")
[void]$sb.AppendLine("| 控制面切换/断线事件数 | $($ctrlSwitches.Count) 次（服务端心跳超时：$srvHeartbeatTimeouts 次） |")
[void]$sb.AppendLine("| 被控端休眠唤醒重连 | $powerResumes 次 |")
[void]$sb.AppendLine("")
if ($ctrlSwitches.Count -gt 0) {
    $swGroups = $ctrlSwitches | Group-Object { "{0} | {1} | {2}" -f (Get-Prop $_ "role" ""), (Get-Prop $_ "stage" ""), (Get-Prop $_ "reason" "") }
    [void]$sb.AppendLine("| 角色 \| 阶段 \| 原因 | 次数 |")
    [void]$sb.AppendLine("| :--- | ---: |")
    foreach ($g in ($swGroups | Sort-Object Count -Descending)) {
        [void]$sb.AppendLine("| $($g.Name) | $($g.Count) |")
    }
    [void]$sb.AppendLine("")
}

[void]$sb.AppendLine("## 2. STUN 探测与自建服务健康度")
[void]$sb.AppendLine("")
[void]$sb.AppendLine("| 指标 | 统计结果 |")
[void]$sb.AppendLine("| :--- | :--- |")
[void]$sb.AppendLine("| 客户端启动 STUN 探活成功率 | $(Format-Pct $stunProbesOk $stunProbesTotal)（自动回退公共 STUN：$stunFellBack 次） |")
[void]$sb.AppendLine("| 客户端 STUN 耗时分布 | Step1 P50=$(Format-Ms (Get-Percentile @($stunStep1Ms) 50)) / Step2 P50=$(Format-Ms (Get-Percentile @($stunStep2Ms) 50)) / 总耗时 P95=$(Format-Ms (Get-Percentile @($stunTotalMs) 95)) |")
[void]$sb.AppendLine("| 服务端 ${BT}frdp-stun${BT} 窗口汇总 | $srvStunWindows 个活跃窗口：主端口=$srvStunPrimary、副端口=$srvStunAlt、响应=$srvStunResp、限速丢弃=$srvStunRateLimited、畸形=$srvStunMalformed、发送失败=$srvStunSendErr |")
[void]$sb.AppendLine("")

[void]$sb.AppendLine("## 3. P2P (${BT}xtcp${BT}) 打洞漏斗与三端 ${BT}sid${BT} 对齐")
[void]$sb.AppendLine("")
if ($p2pStageStats.Count -gt 0) {
    [void]$sb.AppendLine("| 角色 \| 打洞阶段 | 成功 | 失败 | 成功率 |")
    [void]$sb.AppendLine("| :--- | ---: | ---: | :--- |")
    foreach ($k in ($p2pStageStats.Keys | Sort-Object)) {
        $st = $p2pStageStats[$k]
        [void]$sb.AppendLine("| $k | $($st.ok) | $($st.fail) | $(Format-Pct $st.ok ($st.ok + $st.fail)) |")
    }
    [void]$sb.AppendLine("")
}
[void]$sb.AppendLine("- **MakeHole 成功耗时分布**：P50 = $(Format-Ms (Get-Percentile @($p2pMakeHoleMs) 50))，P90 = $(Format-Ms (Get-Percentile @($p2pMakeHoleMs) 90))，P99 = $(Format-Ms (Get-Percentile @($p2pMakeHoleMs) 99))（当前主控预热窗 = 4000 ms，STCP 回退窗 = 5000 ms）。")
[void]$sb.AppendLine("")

$anomalies = @($srvSidInfo.Values | Where-Object { $_.ServerStatus -ne "success" -or $_.VisitorErrors.Count -gt 0 -or $_.HostErrors.Count -gt 0 } | Select-Object -First 20)
if ($anomalies.Count -gt 0) {
    [void]$sb.AppendLine("### 异常 / 失败 ${BT}sid${BT} 三端对齐切片（最多展示 20 条）")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("| SID | Mode | 服务端结论 | 主控阶段/错误 | 被控阶段/错误 |")
    [void]$sb.AppendLine("| :--- | :---: | :--- | :--- | :--- |")
    foreach ($a in $anomalies) {
        $vTxt = if ($a.VisitorErrors.Count -gt 0) { ($a.VisitorErrors -join '; ') } else { ($a.VisitorStages -join ' -> ') }
        $hTxt = if ($a.HostErrors.Count -gt 0) { ($a.HostErrors -join '; ') } else { ($a.HostStages -join ' -> ') }
        $sTxt = if ($a.ServerDetail) { "$($a.ServerStatus): $($a.ServerDetail)" } else { $a.ServerStatus }
        [void]$sb.AppendLine("| ${BT}$($a.Sid)${BT} | $($a.ServerMode) | $sTxt | $vTxt | $hTxt |")
    }
    [void]$sb.AppendLine("")
}

[void]$sb.AppendLine("## 4. 数据面通道、预热与一键切 P2P 接管质量")
[void]$sb.AppendLine("")
[void]$sb.AppendLine("| 指标 | 统计结果 |")
[void]$sb.AppendLine("| :--- | :--- |")
[void]$sb.AppendLine("| 主控端数据路径分布 | ${BT}xtcp${BT} P2P = $($dataPathCounts.xtcp) \| ${BT}stcp${BT} 中转 = $($dataPathCounts.stcp)（其中打洞超时回退 = $($dataPathCounts.fallback)） \| 后台 P2P 掉线 = $($dataPathCounts.keepaliveLost) |")
[void]$sb.AppendLine("| 被控端入站流记录 | ${BT}xtcp${BT} P2P = $($hostInboundCounts.xtcp) \| ${BT}stcp${BT} 中转 = $($hostInboundCounts.stcp) |")
[void]$sb.AppendLine("| 预热窗口结局 | $prewarmStr |")
[void]$sb.AppendLine("| 一键切换 P2P 接管 | 成功率 $(Format-Pct $takeoverStats.ok ($takeoverStats.ok + $takeoverStats.fail))（接管耗时 P50=$(Format-Ms (Get-Percentile @($takeoverMs) 50)) / P95=$(Format-Ms (Get-Percentile @($takeoverMs) 95))） |")
[void]$sb.AppendLine("| ${BT}p2p_hq${BT} 预设落入 ${BT}stcp${BT} 比例 | $(Format-Pct $presetOnStcp $totalStcpSessions) |")
[void]$sb.AppendLine("| 被控端 WTS 归因分布 | $wtsStr（匹配延迟 P50=$(Format-Ms (Get-Percentile @($wtsMatchAges) 50))） |")
[void]$sb.AppendLine("")

[void]$sb.AppendLine("## 5. 环境归因（Clash / TUN 虚拟网卡）")
[void]$sb.AppendLine("")
[void]$sb.AppendLine("- **开启 TUN 代理网卡会话 P2P 成功率**：$(Format-Pct $tunSessions.tunOnP2P $tunSessions.tunOn)")
[void]$sb.AppendLine("- **未开启 TUN 网卡会话 P2P 成功率**：$(Format-Pct $tunSessions.tunOffP2P $tunSessions.tunOff)")
[void]$sb.AppendLine("")

[void]$sb.AppendLine("## 6. 自动生成的架构调优线索")
[void]$sb.AppendLine("")
$hints = New-Object System.Collections.ArrayList
if ($srvStunPrimary -gt 5 -and $srvStunAlt -eq 0) {
    [void]$hints.Add("- **[高优 · 云安全组]** 服务端 ${BT}frdp-stun${BT} 主端口收到 $srvStunPrimary 次请求但副端口为 0，极可能云安全组漏放副 UDP 端口，导致双步 STUN 必败。")
}
if ($srvStunRateLimited -gt 0) {
    [void]$hints.Add("- **[中优 · STUN 限速]** 服务端 ${BT}frdp-stun${BT} 触发令牌桶限速 $srvStunRateLimited 次，建议检查是否同 NAT 出口双端探测触发了 ${BT}rate=5/s${BT}。")
}
$p90Hole = Get-Percentile @($p2pMakeHoleMs) 90
if ($null -ne $p90Hole -and $p90Hole -gt 3800) {
    [void]$hints.Add("- **[中优 · 预热超时]** MakeHole 成功耗时 P90 达 ${p90Hole}ms，接近或超过当前 ${BT}PrewarmP2PDelayMs=4000ms${BT}，可考虑适度放宽预热窗口或并行化启动 STUN。")
}
if ($qTotal -gt 0 -and $ctrlDial.quicFail -gt 0 -and ($ctrlDial.quicFail / $qTotal) -ge 0.3) {
    [void]$hints.Add("- **[中优 · QUIC 回退]** QUIC 控制面拨号失败率偏高 ($(Format-Pct $ctrlDial.quicFail $qTotal))，建议核对运营商 UDP 限速及被控端长期驻留 TCP 后定期探测恢复 QUIC 的策略。")
}
if ($totalStcpSessions -gt 0 -and ($presetOnStcp / $totalStcpSessions) -ge 0.5) {
    [void]$hints.Add("- **[体验优化 · 画质预设]** 超过半数回退到 ${BT}stcp${BT} 的会话仍使用 ${BT}p2p_hq${BT} 高画质预设，可评估按实际通道动态提示/切换 ${BT}relay_lite${BT}。")
}
if (-not $srvHasDebug -and (Test-Path $frpsLogPath)) {
    [void]$hints.Add("- **[观测建议]** 当前 ${BT}server-frps.log${BT} 未检测到 ${BT}[D]${BT} 级日志；若需查看双端 NAT 类型与 ${BT}Mode 0-4${BT} 决策细节，可在「高级选项」开启排障模式重部署。")
}
if ($hints.Count -eq 0) {
    [void]$hints.Add("- 当前采集样本未触发明显异常阈值；建议在家庭宽带 / 公司内网 / 手机热点 / 休眠唤醒等多样网络下积累更多真实会话后再次运行本分析脚本。")
}
foreach ($h in $hints) {
    [void]$sb.AppendLine($h)
}

$reportPath = Join-Path $InputDir "report.md"
[System.IO.File]::WriteAllText($reportPath, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))
Write-Host "Report written to: $reportPath" -ForegroundColor Green
