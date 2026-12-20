<#
.SYNOPSIS
    FRDP Windows 远程桌面 (RDP / NLA / CredSSP / LSA) 一键只读诊断脚本。

.DESCRIPTION
    用于快速排查连接远端主机时出现「出现身份验证错误。无法连接到本地安全机构 (0x80090304)」、
    「这可能是由于密码已过期」、CredSSP/NLA 握手失败、127.27.x.y 环回路由或账户策略冲突等问题。
    本脚本严格只读，不修改系统配置，不读取也不输出任何明文密码、Token 或 SecretKey。
    建议分别在【本机主控端】和【远端被控主机】上各运行一次以对照定位。

.PARAMETER AccountName
    要核查状态的本地 Windows 账户名，默认依次检测 Administrator 与当前登录用户。

.PARAMETER Hours
    回溯事件日志的小时数，默认 24 小时。

.PARAMETER SaveReport
    将脱敏诊断报告保存到 %TEMP%\frdp-rdp-diag-<主机名>-<时间>.txt 便于留存或比对。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\diagnose-rdp-auth.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\diagnose-rdp-auth.ps1 -AccountName Administrator -SaveReport
#>
param(
    [string]$AccountName = "",
    [int]$Hours = 24,
    [switch]$SaveReport
)

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$script:ReportLines = New-Object System.Collections.Generic.List[string]
$script:Findings = New-Object System.Collections.Generic.List[string]
$script:Warnings = New-Object System.Collections.Generic.List[string]

function Write-Line([string]$Text, [ConsoleColor]$Color = [ConsoleColor]::Gray) {
    Write-Host $Text -ForegroundColor $Color
    $script:ReportLines.Add($Text)
}

function Write-Section([string]$Title) {
    Write-Line ""
    Write-Line ("=" * 72) Cyan
    Write-Line " $Title" Cyan
    Write-Line ("=" * 72) Cyan
}

function Write-Pass([string]$Msg) {
    Write-Line "[PASS] $Msg" Green
}

function Write-Info([string]$Msg) {
    Write-Line "[INFO] $Msg" Gray
}

function Write-Warn([string]$Msg) {
    Write-Line "[WARN] $Msg" Yellow
    $script:Warnings.Add($Msg)
}

function Write-Fail([string]$Msg) {
    Write-Line "[FAIL] $Msg" Red
    $script:Findings.Add($Msg)
}

function Get-RegValue([string]$Path, [string]$Name) {
    if (-not (Test-Path $Path)) { return $null }
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

$isAdmin = Test-IsAdmin
$since = (Get-Date).AddHours(-1 * [Math]::Max(1, $Hours))

Write-Line "FRDP RDP / CredSSP / LSA 一键诊断工具 (只读模式 / 零明文密钥)" White
Write-Line ("执行时间: {0} | 回溯日志: 最近 {1} 小时 | 管理员权限: {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"), $Hours, $isAdmin) DarkGray
if (-not $isAdmin) {
    Write-Warn "当前非管理员权限运行：部分 Security 审核日志与受保护目录无法读取，建议以管理员身份重新运行以获取完整诊断。"
}

# ============================================================================
# [1/9] 基础系统、加域状态与时钟同步
# ============================================================================
Write-Section "[1/9] 基础系统信息、加域状态与时间同步"

try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $ubr = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "UBR"
    $displayVer = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "DisplayVersion"
    Write-Info ("计算机名: {0} | 当前用户: {1}" -f $env:COMPUTERNAME, [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    Write-Info ("操作系统: {0} {1} (Build {2}.{3})" -f $os.Caption, $displayVer, $os.BuildNumber, $ubr)
} catch {
    Write-Warn ("读取操作系统信息失败: {0}" -f $_.Exception.Message)
}

try {
    $dsOut = & dsregcmd /status 2>$null
    if ($dsOut) {
        $joinLines = $dsOut | Select-String -Pattern "AzureAdJoined|DomainJoined|EnterpriseJoined|WorkplaceJoined"
        foreach ($jl in $joinLines) {
            Write-Info ("加域状态: {0}" -f $jl.Line.Trim())
        }
    }
} catch {}

Write-Info ("本机当前时间: {0} (UTC: {1})" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss"))
try {
    $tz = Get-TimeZone
    Write-Info ("时区: {0} (UTC{1:+#0;-#0;+0}:{2:00})" -f $tz.Id, $tz.BaseUtcOffset.Hours, [Math]::Abs($tz.BaseUtcOffset.Minutes))
} catch {}

try {
    $w32Svc = Get-Service -Name "W32Time" -ErrorAction SilentlyContinue
    $ntpSrv = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters" "NtpServer"
    Write-Info ("时间服务: W32Time={0} | NtpServer={1}" -f $(if ($w32Svc) { $w32Svc.Status } else { "未找到" }), $(if ($ntpSrv) { $ntpSrv } else { "(未设)" }))
    $w32 = & w32tm /query /status 2>&1
    if ($LASTEXITCODE -eq 0) {
        $syncLine = ($w32 | Select-String -Pattern "20\d\d[-/]\d\d[-/]\d\d" | Select-Object -First 1)
        if ($syncLine) { Write-Info ("最近时间同步记录: {0}" -f ($syncLine.Line.Trim() -replace '^[^0-9]*', '')) }
    } else {
        Write-Warn "Windows 时间服务 (w32tm) 未运行或查询失败，请人工确认客户端与远端时间差不超过 5 分钟。"
    }
} catch {
    Write-Warn "无法查询 w32tm 状态，请人工确认两端系统时间一致。"
}

# ============================================================================
# [2/9] 本机 RDP / NLA / 安全层与证书状态（作为被控主机时的关键配置）
# ============================================================================
Write-Section "[2/9] RDP / NLA / 安全层、服务与自签名证书状态"

$rdpTcpPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
$tsPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
$tsPolicyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"

$fDeny = Get-RegValue $tsPath "fDenyTSConnections"
$userAuth = Get-RegValue $rdpTcpPath "UserAuthentication"
$secLayer = Get-RegValue $rdpTcpPath "SecurityLayer"
$minEnc = Get-RegValue $rdpTcpPath "MinEncryptionLevel"
$rdpPort = Get-RegValue $rdpTcpPath "PortNumber"
$allowNeg = Get-RegValue $rdpTcpPath "fAllowSecProtocolNegotiation"
$customCert = Get-RegValue $rdpTcpPath "SSLCertificateSHA1Hash"

if ($fDeny -eq 0) {
    Write-Pass "已启用远程桌面 (fDenyTSConnections = 0)"
} else {
    Write-Warn ("远程桌面未启用或未知 (fDenyTSConnections = {0})" -f $fDeny)
}

$secLayerDesc = switch ($secLayer) {
    0 { "0 (RDP 安全层)" }
    1 { "1 (协商 Negotiate)" }
    2 { "2 (SSL/TLS)" }
    default { "$secLayer (未知)" }
}
Write-Info ("RDP-Tcp 配置: Port={0} | UserAuthentication(NLA)={1} | SecurityLayer={2} | MinEncryptionLevel={3} | AllowNegotiation={4}" -f $rdpPort, $userAuth, $secLayerDesc, $minEnc, $allowNeg)
if ($secLayer -eq 0 -and $userAuth -eq 1) {
    Write-Fail "RDP-Tcp 配置冲突：SecurityLayer=0 (纯 RDP) 与 UserAuthentication=1 (NLA) 冲突，会导致 CredSSP/TLS 握手失败！"
}
if ($null -ne $customCert) {
    Write-Info "检测到 RDP-Tcp 绑定了自定义 SSLCertificateSHA1Hash，请确认对应证书未过期且私钥权限正常。"
}

# Check Group Policy overrides
$polUserAuth = Get-RegValue $tsPolicyPath "UserAuthentication"
$polSecLayer = Get-RegValue $tsPolicyPath "SecurityLayer"
$polDeny = Get-RegValue $tsPolicyPath "fDenyTSConnections"
$polH264 = Get-RegValue $tsPolicyPath "AVCHardwareEncodePreferred"
$polAvc444 = Get-RegValue $tsPolicyPath "AVC444ModePreferred"
$polDisableUdp = Get-RegValue "$tsPolicyPath\Client" "fClientDisableUDP"
Write-Info ("组策略覆盖: Policy.fDeny={0} | Policy.UserAuth={1} | Policy.SecurityLayer={2} | H264={3} | AVC444={4} | ClientDisableUDP={5}" -f `
    $(if ($null -eq $polDeny) { "(未设)" } else { $polDeny }), `
    $(if ($null -eq $polUserAuth) { "(未设)" } else { $polUserAuth }), `
    $(if ($null -eq $polSecLayer) { "(未设)" } else { $polSecLayer }), `
    $(if ($null -eq $polH264) { "(未设)" } else { $polH264 }), `
    $(if ($null -eq $polAvc444) { "(未设)" } else { $polAvc444 }), `
    $(if ($null -eq $polDisableUdp) { "(未设)" } else { $polDisableUdp }))

foreach ($svcName in @("TermService", "SessionEnv", "UmRdpService", "LanmanWorkstation")) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Warn "未找到系统服务: $svcName"
    } elseif ($svc.Status -eq "Running") {
        Write-Pass ("系统服务 {0}: Running" -f $svcName)
    } else {
        if ($svcName -in @("TermService", "LanmanWorkstation")) {
            Write-Fail ("关键系统服务 {0} 未运行 (Status={1})，会影响 RDP/LSA 认证！" -f $svcName, $svc.Status)
        } else {
            Write-Info ("系统服务 {0}: {1}" -f $svcName, $svc.Status)
        }
    }
}

$portToCheck = if ($rdpPort -and $rdpPort -gt 0) { [int]$rdpPort } else { 3389 }
$rdpListen = Get-NetTCPConnection -LocalPort $portToCheck -State Listen -ErrorAction SilentlyContinue
if ($rdpListen) {
    $addrs = ($rdpListen | Select-Object -ExpandProperty LocalAddress | Sort-Object -Unique) -join ", "
    Write-Pass ("本机 RDP 端口 {0} 正在监听 ({1})" -f $portToCheck, $addrs)
} else {
    Write-Info ("本机端口 {0} 当前未监听（若本机仅作主控端可忽略）" -f $portToCheck)
}

try {
    $rdpCerts = Get-ChildItem "Cert:\LocalMachine\Remote Desktop" -ErrorAction SilentlyContinue
    if ($rdpCerts) {
        foreach ($c in $rdpCerts) {
            $expired = ($c.NotAfter -lt (Get-Date))
            $msg = ("RDP 证书: Subject={0} | NotAfter={1:yyyy-MM-dd} | HasPrivateKey={2}" -f $c.Subject, $c.NotAfter, $c.HasPrivateKey)
            if ($expired -or -not $c.HasPrivateKey) {
                Write-Fail ($msg + "（证书已过期或缺失私钥，会导致 SSL 握手失败！）")
            } else {
                Write-Pass $msg
            }
        }
    } else {
        Write-Info "Cert:\LocalMachine\Remote Desktop 中未发现证书（仅作主控端或尚未初始化 RDP 证书时正常）。"
    }
} catch {
    Write-Warn ("读取 RDP 证书存储失败: {0}" -f $_.Exception.Message)
}

# ============================================================================
# [3/9] LSA / CredSSP / NTLM / Schannel 安全策略与 SSPI 包健康度
# ============================================================================
Write-Section "[3/9] LSA / CredSSP / NTLM / Schannel 与 SSPI 安全提供程序"

$lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
$msvPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
$credsspPolicyPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters"

$forceGuest = Get-RegValue $lsaPath "forceguest"
$limitBlank = Get-RegValue $lsaPath "LimitBlankPasswordUse"
$lmCompat = Get-RegValue $lsaPath "LmCompatibilityLevel"
$lsaCfgFlags = Get-RegValue $lsaPath "LsaCfgFlags"
$authPkgs = Get-RegValue $lsaPath "Authentication Packages"
$secProviders = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders" "SecurityProviders"
$fipsEnabled = Get-RegValue "$lsaPath\FipsAlgorithmPolicy" "Enabled"

if ($forceGuest -eq 1) {
    Write-Fail "检测到 LSA forceguest=1（「网络访问: 本地账户的共享和安全模型」被设为【仅来宾】），会导致工作组 NLA/CredSSP 认证失败！应改为 0（经典）。"
} else {
    Write-Pass ("LSA forceguest = {0} (经典本地身份验证模式)" -f $(if ($null -eq $forceGuest) { "0(默认)" } else { $forceGuest }))
}

Write-Info ("LSA 策略: LimitBlankPasswordUse={0} | LmCompatibilityLevel={1} | LsaCfgFlags(CredGuard)={2} | FIPS={3}" -f `
    $(if ($null -eq $limitBlank) { "(默认1)" } else { $limitBlank }), `
    $(if ($null -eq $lmCompat) { "(默认)" } else { $lmCompat }), `
    $(if ($null -eq $lsaCfgFlags) { "(未设)" } else { $lsaCfgFlags }), `
    $(if ($null -eq $fipsEnabled) { "0" } else { $fipsEnabled }))

if ($limitBlank -ne 0) {
    Write-Info "提示: LimitBlankPasswordUse=1 时，若远端目标账户为空密码，网络登录 / NLA 将被拒绝。"
}

if ($authPkgs) {
    $pkgList = ($authPkgs -join ", ")
    Write-Info ("LSA Authentication Packages: {0}" -f $pkgList)
    $nonStandard = @($authPkgs | Where-Object { $_ -and $_ -notmatch '^(msv1_0|SshdAuth)$' })
    if ($nonStandard.Count -gt 0) {
        Write-Warn ("检测到非标准 LSA 认证包: {0}（请确认无第三方远控/安全组件拦截 LSA 认证）" -f ($nonStandard -join ", "))
    }
}
Write-Info ("SecurityProviders: {0}" -f $secProviders)

$ntlmRecv = Get-RegValue $msvPath "RestrictReceivingNTLMTraffic"
$ntlmSend = Get-RegValue $msvPath "RestrictSendingNTLMTraffic"
$ntlmMinCli = Get-RegValue $msvPath "NtlmMinClientSec"
$ntlmMinSrv = Get-RegValue $msvPath "NtlmMinServerSec"
Write-Info ("NTLM 策略: RestrictReceiving={0} | RestrictSending={1} | MinClientSec={2} | MinServerSec={3}" -f `
    $(if ($null -eq $ntlmRecv) { "(默认允许)" } else { $ntlmRecv }), `
    $(if ($null -eq $ntlmSend) { "(默认允许)" } else { $ntlmSend }), `
    $(if ($null -eq $ntlmMinCli) { "(默认)" } else { "0x{0:X}" -f $ntlmMinCli }), `
    $(if ($null -eq $ntlmMinSrv) { "(默认)" } else { "0x{0:X}" -f $ntlmMinSrv }))

if ($ntlmRecv -eq 2 -or $ntlmSend -eq 2) {
    Write-Fail "检测到策略全面禁止 NTLM 流量 (RestrictReceiving/SendingNTLMTraffic=2)，工作组或 IP/回环地址 RDP NLA 无法完成认证！"
}

$oracle = Get-RegValue $credsspPolicyPath "AllowEncryptionOracle"
$oracleDesc = switch ($oracle) {
    $null { "(未配置，系统默认 Mitigated)" }
    0 { "0 (Force Updated Clients)" }
    1 { "1 (Mitigated)" }
    2 { "2 (Vulnerable)" }
    default { "$oracle" }
}
Write-Info ("CredSSP AllowEncryptionOracle: {0}" -f $oracleDesc)

# Check Schannel TLS protocol overrides
$schannelProtoRoot = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
if (Test-Path $schannelProtoRoot) {
    $protoKeys = Get-ChildItem $schannelProtoRoot -Recurse -ErrorAction SilentlyContinue
    if ($protoKeys) {
        foreach ($pk in $protoKeys) {
            $props = Get-ItemProperty $pk.PSPath -ErrorAction SilentlyContinue
            $en = $props.Enabled
            $dis = $props.DisabledByDefault
            if ($null -ne $en -or $null -ne $dis) {
                $rel = $pk.Name -replace '^.*\\Protocols\\', ''
                Write-Info ("Schannel 协议覆盖: {0} -> Enabled={1}, DisabledByDefault={2}" -f $rel, $en, $dis)
                if ($rel -match 'TLS 1\.2' -and ($en -eq 0 -or $dis -eq 1)) {
                    Write-Fail ("TLS 1.2 被手动禁用 ({0})，会导致 RDP SSL/CredSSP 握手失败！" -f $rel)
                }
            }
        }
    } else {
        Write-Pass "Schannel Protocols 未设置异常协议禁用覆盖（使用系统默认 TLS 协商）"
    }
} else {
    Write-Pass "Schannel Protocols 使用系统默认配置"
}

# Check live SSPI packages via EnumerateSecurityPackagesW
try {
    if (-not ("FrdpSspiDiag" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class FrdpSspiDiag {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SecPkgInfo {
        public uint fCapabilities;
        public ushort wVersion;
        public ushort wRPCID;
        public uint cbMaxToken;
        public IntPtr Name;
        public IntPtr Comment;
    }
    [DllImport("secur32.dll", CharSet = CharSet.Unicode)]
    public static extern int EnumerateSecurityPackagesW(out uint pcPackages, out IntPtr ppPackageInfo);
    [DllImport("secur32.dll")]
    public static extern int FreeContextBuffer(IntPtr pvContextBuffer);
    public static string[] ListNames() {
        uint count; IntPtr ptr;
        int rc = EnumerateSecurityPackagesW(out count, out ptr);
        if (rc != 0) return new[] { "ERR:0x" + rc.ToString("X8") };
        try {
            var res = new string[count];
            int sz = Marshal.SizeOf<SecPkgInfo>();
            for (int i = 0; i < count; i++) {
                var info = Marshal.PtrToStructure<SecPkgInfo>(IntPtr.Add(ptr, i * sz));
                res[i] = Marshal.PtrToStringUni(info.Name);
            }
            return res;
        } finally { FreeContextBuffer(ptr); }
    }
}
"@ -ErrorAction Stop
    }
    $pkgs = [FrdpSspiDiag]::ListNames()
    $requiredPkgs = @("CREDSSP", "TSSSP", "NTLM", "Negotiate", "Schannel")
    $missing = @($requiredPkgs | Where-Object { $pkgs -notcontains $_ })
    if ($missing.Count -eq 0) {
        Write-Pass ("SSPI 核心安全包均已加载: {0}" -f ($pkgs -join ", "))
    } else {
        Write-Fail ("缺失关键 SSPI 安全包: {0}（已加载: {1}）" -f ($missing -join ", "), ($pkgs -join ", "))
    }
} catch {
    Write-Warn ("无法枚举 SSPI 安全包: {0}" -f $_.Exception.Message)
}

# ============================================================================
# [4/9] 本地目标账户状态、密码过期与 Windows Hello 无密码策略
# ============================================================================
Write-Section "[4/9] 本地目标账户状态、密码策略与无密码 (Windows Hello) 检查"

$passwordless = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device" "DevicePasswordLessBuildVersion"
if ($passwordless -eq 2) {
    Write-Warn "检测到「仅允许对此设备上的 Microsoft 账户使用 Windows Hello 登录」(DevicePasswordLessBuildVersion=2)：若使用微软账户登录远端，可能阻断 RDP NLA 密码校验，请改用本地账户或在设置->账户->登录选项中关闭后用密码本地登录一次。"
} else {
    Write-Pass ("DevicePasswordLessBuildVersion = {0}（未强制无密码阻断）" -f $(if ($null -eq $passwordless) { "(未启用)" } else { $passwordless }))
}

$targetAccounts = New-Object System.Collections.Generic.List[string]
if (-not [string]::IsNullOrWhiteSpace($AccountName)) {
    $targetAccounts.Add($AccountName.Trim())
} else {
    $targetAccounts.Add("Administrator")
    $curShort = $env:USERNAME
    if ($curShort -and ($curShort -ine "Administrator")) {
        $targetAccounts.Add($curShort)
    }
}

foreach ($acc in $targetAccounts) {
    try {
        $u = Get-LocalUser -Name $acc -ErrorAction Stop
        Write-Info ("账户 [{0}]: Enabled={1} | PrincipalSource={2} | PasswordRequired={3} | PasswordLastSet={4} | PasswordExpires={5} | AccountExpires={6}" -f `
            $u.Name, $u.Enabled, $u.PrincipalSource, $u.PasswordRequired, `
            $(if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString("yyyy-MM-dd HH:mm") } else { "(空/从未设置)" }), `
            $(if ($u.PasswordExpires) { $u.PasswordExpires.ToString("yyyy-MM-dd HH:mm") } else { "永不过期" }), `
            $(if ($u.AccountExpires) { $u.AccountExpires.ToString("yyyy-MM-dd HH:mm") } else { "永不过期" }))

        if (-not $u.Enabled) {
            Write-Warn ("账户 [{0}] 当前处于禁用状态！" -f $u.Name)
        }
        if ($u.PasswordExpires -and $u.PasswordExpires -lt (Get-Date)) {
            Write-Fail ("账户 [{0}] 密码已于 {1:yyyy-MM-dd HH:mm} 过期！NLA 下将直接报错「无法连接到本地安全机构 / 密码已过期」。" -f $u.Name, $u.PasswordExpires)
        }
        if ($u.AccountExpires -and $u.AccountExpires -lt (Get-Date)) {
            Write-Fail ("账户 [{0}] 已于 {1:yyyy-MM-dd HH:mm} 过期！" -f $u.Name, $u.AccountExpires)
        }
        if ($u.PrincipalSource -eq "MicrosoftAccount") {
            Write-Warn ("账户 [{0}] 关联了 Microsoft 账户，远程连接需使用 MicrosoftAccount\<邮箱> + 微软账户真实密码（不能填 PIN）。" -f $u.Name)
        }
    } catch {
        Write-Info ("未找到本地账户 [{0}] 或读取失败: {1}" -f $acc, $_.Exception.Message)
    }
}

try {
    $netAcc = & net accounts 2>$null
    if ($netAcc) {
        $lockLine = $netAcc | Select-String -Pattern "Lockout threshold|锁定阈值|Maximum password age|密码最长使用期限"
        foreach ($l in $lockLine) {
            Write-Info ("账户策略: {0}" -f $l.Line.Trim())
        }
    }
} catch {}

# Check RDP group membership
foreach ($grp in @("Administrators", "Remote Desktop Users")) {
    try {
        $members = Get-LocalGroupMember -Group $grp -ErrorAction Stop | Select-Object -ExpandProperty Name
        Write-Info ("本地组 [{0}] 成员: {1}" -f $grp, ($members -join ", "))
    } catch {}
}

# ============================================================================
# [5/9] 客户端回环路由 (127.x)、凭据管理器与代理 TUN 网卡
# ============================================================================
Write-Section "[5/9] 回环路由 (127.x)、凭据缓存、mstsc 注册表与虚拟代理网卡"

try {
    $loopRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "127.0.0.0/8" -ErrorAction SilentlyContinue
    if ($loopRoute) {
        Write-Pass ("127.0.0.0/8 路由正常 -> NextHop={0}, Interface={1}" -f $loopRoute[0].NextHop, $loopRoute[0].InterfaceAlias)
    } else {
        Write-Warn "未通过 Get-NetRoute 查到 127.0.0.0/8，回退查看 route print 127.*:"
        (& route print 127.* 2>$null | Select-String -Pattern "127\.") | ForEach-Object { Write-Info ("  " + $_.Line.Trim()) }
    }
} catch {}

# Check TUN / virtual proxy adapters
try {
    $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" }
    $tunFound = @()
    foreach ($ad in $adapters) {
        $ip = (Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress) -join ","
        if ($ad.Name -match '(?i)mihomo|clash|meta|wintun|sing-box|nekoray|v2ray|tun' -or
            $ad.InterfaceDescription -match '(?i)wintun|meta|clash|mihomo|sing-box' -or
            $ip -match '^198\.18\.') {
            $tunFound += ("{0} ({1}, IP={2})" -f $ad.Name, $ad.InterfaceDescription, $ip)
        }
    }
    if ($tunFound.Count -gt 0) {
        Write-Warn ("检测到活跃的虚拟代理 TUN 网卡: {0}（请确认代理规则放行 127.0.0.0/8 及中转服务器 IP）" -f ($tunFound -join "; "))
    } else {
        Write-Pass "未检测到常见代理 TUN 网卡干扰"
    }
} catch {}

# Check saved TERMSRV credentials (target names only, zero passwords)
try {
    $cmdkeyOut = & cmdkey /list 2>$null
    $termsrvMatches = @()
    for ($i = 0; $i -lt $cmdkeyOut.Count; $i++) {
        if ($cmdkeyOut[$i] -match 'TERMSRV/|127\.27\.|127\.0\.0\.1') {
            $block = $cmdkeyOut[$i].Trim()
            if ($i + 2 -lt $cmdkeyOut.Count -and $cmdkeyOut[$i + 2] -match 'User:|用户:') {
                $block += " | " + $cmdkeyOut[$i + 2].Trim()
            }
            $termsrvMatches += $block
        }
    }
    if ($termsrvMatches.Count -gt 0) {
        Write-Info "凭据管理器中已保存的 TERMSRV / 回环条目（不含密码）:"
        foreach ($m in $termsrvMatches) { Write-Info ("  " + $m) }
    } else {
        Write-Info "凭据管理器中无 TERMSRV / 127.27.* 缓存条目。"
    }
} catch {}

# Check HKCU Terminal Server Client Servers (UsernameHint & CertHash presence)
$tscServers = "HKCU:\Software\Microsoft\Terminal Server Client\Servers"
if (Test-Path $tscServers) {
    $srvKeys = Get-ChildItem $tscServers -ErrorAction SilentlyContinue
    if ($srvKeys) {
        Write-Info "mstsc 已记录服务器列表 (Servers):"
        foreach ($sk in $srvKeys) {
            $p = Get-ItemProperty $sk.PSPath -ErrorAction SilentlyContinue
            $hasCert = ($null -ne $p.CertHash)
            Write-Info ("  Server={0} | UsernameHint={1} | CertHashSaved={2}" -f $sk.PSChildName, $p.UsernameHint, $hasCert)
        }
    }
}

$tscDefault = "HKCU:\Software\Microsoft\Terminal Server Client\Default"
if (Test-Path $tscDefault) {
    $mruProps = (Get-ItemProperty $tscDefault -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -like "MRU*" }
    if ($mruProps) {
        $mrus = ($mruProps | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ", "
        Write-Info ("mstsc MRU 历史: {0}" -f $mrus)
    }
}

# Check third-party AV
try {
    $avs = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue
    if ($avs) {
        foreach ($av in $avs) {
            Write-Info ("安全软件/杀软: {0} (productState=0x{1:X})" -f $av.displayName, $av.productState)
        }
    }
} catch {}

# ============================================================================
# [6/9] FRDP 运行态与服务状态
# ============================================================================
Write-Section "[6/9] FRDP 进程、被控服务与活跃回环监听"

$frdpProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(FRDP|frdp-engine|mstsc)\.exe$' }
if ($frdpProcs) {
    foreach ($fp in $frdpProcs) {
        Write-Info ("进程: PID={0} | Name={1} | Path={2}" -f $fp.ProcessId, $fp.Name, $fp.ExecutablePath)
    }
} else {
    Write-Info "当前无运行中的 FRDP.exe / frdp-engine.exe / mstsc.exe 进程。"
}

$hostSvc = Get-Service -Name "FRDPHostService" -ErrorAction SilentlyContinue
if ($hostSvc) {
    if ($hostSvc.Status -eq "Running") {
        Write-Pass "FRDPHostService 状态: Running"
    } else {
        Write-Warn ("FRDPHostService 已安装但状态异常: {0}" -f $hostSvc.Status)
    }
} else {
    Write-Info "本机未安装 FRDPHostService（若本机仅作主控端则正常）。"
}

$loopListeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -like "127.27.*" }
if ($loopListeners) {
    foreach ($ll in $loopListeners) {
        Write-Info ("活跃 FRDP 访客监听: {0}:{1} (PID={2})" -f $ll.LocalAddress, $ll.LocalPort, $ll.OwningProcess)
    }
} else {
    Write-Info "当前无活跃的 127.27.* FRDP 访客隧道监听。"
}

# ============================================================================
# [7/9] 客户端 RDPClient/Operational 事件日志分析
# ============================================================================
Write-Section "[7/9] 客户端事件日志 (RDPClient/Operational, 最近 $Hours 小时)"

try {
    $rdpCliEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
        StartTime = $since
    } -ErrorAction Stop | Where-Object { $_.Id -in @(1024, 1025, 1026, 1027, 1028, 1029, 226) } | Sort-Object TimeCreated

    if ($rdpCliEvents) {
        $tail = $rdpCliEvents | Select-Object -Last 40
        $saw519 = $false
        $sawX224 = $false
        $sawSslFail = $false
        foreach ($ev in $tail) {
            $msgOneLine = ($ev.Message -replace '\r?\n', ' ').Trim()
            Write-Info ("{0} | Id={1,-4} | {2}" -f $ev.TimeCreated.ToString("MM-dd HH:mm:ss.fff"), $ev.Id, $msgOneLine)
            if ($msgOneLine -match '原因=\s*519|Reason=\s*519') { $saw519 = $true }
            if ($msgOneLine -match 'TcpEventErrorProcessingX224CC') { $sawX224 = $true }
            if ($msgOneLine -match 'TsSslEventHandshakeContinueFailed') { $sawSslFail = $true }
        }
        if ($sawSslFail -and $saw519) {
            Write-Fail "客户端日志确认：CredSSP/SSL 握手阶段中断 (TsSslEventHandshakeContinueFailed + Reason=519 / 0x80090304)。"
        }
        if ($sawX224) {
            Write-Warn "客户端日志确认：首次 CredSSP 失败后 mstsc 尝试非 NLA 降级重连，被远端以 X.224 协商拒绝 (TcpEventErrorProcessingX224CC)，表明远端已开启强制 NLA。"
        }
    } else {
        Write-Info "最近 $Hours 小时无客户端 RDPClient/Operational 连接记录。"
    }
} catch {
    Write-Info ("读取 RDPClient/Operational 无事件或不可用: {0}" -f $_.Exception.Message)
}

# ============================================================================
# [8/9] 被控端连接、Schannel 与 Security (4625/4776/4648) 事件日志分析
# ============================================================================
Write-Section "[8/9] 被控端事件日志 (RemoteConnectionManager / Schannel / Security)"

try {
    $rcmEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
        StartTime = $since
    } -ErrorAction Stop | Sort-Object TimeCreated | Select-Object -Last 15
    if ($rcmEvents) {
        Write-Info "RemoteConnectionManager/Operational 最近记录:"
        foreach ($ev in $rcmEvents) {
            Write-Info ("  {0} | Id={1,-4} | {2}" -f $ev.TimeCreated.ToString("MM-dd HH:mm:ss"), $ev.Id, (($ev.Message -replace '\r?\n', ' ').Trim()))
        }
    } else {
        Write-Info "最近 $Hours 小时无 RemoteConnectionManager 入站记录。"
    }
} catch {
    Write-Info "最近 $Hours 小时无 RemoteConnectionManager 入站记录。"
}

try {
    $sysEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "System"
        StartTime = $since
    } -ErrorAction Stop | Where-Object {
        $_.Level -le 3 -and ($_.ProviderName -match 'Schannel|Lsa|Kerberos|NTLM|CredSSP|Term')
    } | Sort-Object TimeCreated | Select-Object -Last 15
    if ($sysEvents) {
        Write-Warn "System 日志中发现以下 Schannel / LSA / Term 告警或错误:"
        foreach ($ev in $sysEvents) {
            Write-Info ("  {0} | {1} | Id={2} | {3}" -f $ev.TimeCreated.ToString("MM-dd HH:mm:ss"), $ev.ProviderName, $ev.Id, (($ev.Message -replace '\r?\n', ' ').Trim()))
        }
    } else {
        Write-Pass "System 日志最近 $Hours 小时无 Schannel / LSA / Term 严重错误。"
    }
} catch {
    Write-Info ("查询 System 日志完成: {0}" -f $_.Exception.Message)
}

function Resolve-NtStatusHint([string]$Code) {
    if ([string]::IsNullOrWhiteSpace($Code)) { return "" }
    switch ($Code.ToLowerInvariant()) {
        "0xc0000064" { return "用户不存在" }
        "0xc000006a" { return "密码错误" }
        "0xc000006d" { return "用户名或密码错误 / 认证拒绝" }
        "0xc000006e" { return "账户受限（可能为空密码被 LimitBlankPasswordUse 拦截）" }
        "0xc0000070" { return "工作站登录受限" }
        "0xc0000071" { return "密码已过期" }
        "0xc0000072" { return "账户已禁用" }
        "0xc0000193" { return "账户已过期" }
        "0xc0000224" { return "用户必须在下次登录时更改密码" }
        "0xc0000234" { return "账户当前已被锁定" }
        "0xc000015b" { return "未授予此登录类型（请检查允许通过远程桌面服务登录策略）" }
        default { return "" }
    }
}

if ($isAdmin) {
    try {
        $authFails = Get-WinEvent -FilterHashtable @{
            LogName   = "Security"
            Id        = @(4625, 4776)
            StartTime = $since
        } -ErrorAction Stop | Sort-Object TimeCreated | Select-Object -Last 20
        $printedAuthFail = $false
        foreach ($ev in $authFails) {
            $xml = [xml]$ev.ToXml()
            $dataMap = @{}
            foreach ($d in $xml.Event.EventData.Data) {
                $dataMap[$d.Name] = $d.'#text'
            }
            if ($ev.Id -eq 4625) {
                $hint = Resolve-NtStatusHint $dataMap["SubStatus"]
                if (-not $hint) { $hint = Resolve-NtStatusHint $dataMap["Status"] }
                $hintText = if ($hint) { " [$hint]" } else { "" }
                Write-Fail ("  {0} | 4625 登录失败 | User={1}\{2} | LogonType={3} | Status={4} | SubStatus={5}{6} | SourceIP={7}" -f `
                    $ev.TimeCreated.ToString("MM-dd HH:mm:ss"), $dataMap["TargetDomainName"], $dataMap["TargetUserName"], `
                    $dataMap["LogonType"], $dataMap["Status"], $dataMap["SubStatus"], $hintText, $dataMap["IpAddress"])
                $printedAuthFail = $true
            } elseif ($ev.Id -eq 4776) {
                $status = $dataMap["Status"]
                if ($status -and $status -ne "0x0") {
                    $hint = Resolve-NtStatusHint $status
                    $hintText = if ($hint) { " [$hint]" } else { "" }
                    Write-Fail ("  {0} | 4776 NTLM 校验失败 | User={1} | Workstation={2} | ErrorCode={3}{4}" -f `
                        $ev.TimeCreated.ToString("MM-dd HH:mm:ss"), $dataMap["TargetUserName"], $dataMap["Workstation"], $status, $hintText)
                    $printedAuthFail = $true
                }
            }
        }
        if (-not $printedAuthFail) {
            Write-Pass "Security 日志最近 $Hours 小时无 4625 / 4776 认证失败事件。"
        }
    } catch {
        Write-Info ("Security 日志最近 $Hours 小时无 4625 / 4776 事件（或审核策略未开启）。")
    }

    try {
        $explicitLogons = Get-WinEvent -FilterHashtable @{
            LogName   = "Security"
            Id        = 4648
            StartTime = $since
        } -ErrorAction Stop | Sort-Object TimeCreated | Where-Object {
            $_.Message -match 'lsass\.exe|mstsc\.exe' -and $_.Message -notmatch 'Window Manager|Font Driver Host'
        } | Select-Object -Last 10
        if ($explicitLogons) {
            Write-Info "Security 4648 显式凭据记录 (lsass/mstsc):"
            foreach ($ev in $explicitLogons) {
                $xml = [xml]$ev.ToXml()
                $dataMap = @{}
                foreach ($d in $xml.Event.EventData.Data) {
                    $dataMap[$d.Name] = $d.'#text'
                }
                Write-Info ("  {0} | 4648 显式凭据 | Account={1}\{2} | TargetServer={3} | Process={4}" -f `
                    $ev.TimeCreated.ToString("MM-dd HH:mm:ss"), $dataMap["TargetDomainName"], $dataMap["TargetUserName"], `
                    $dataMap["TargetServerName"], $dataMap["ProcessName"])
            }
        }
    } catch {}
} else {
    Write-Info "已跳过 Security (4625/4776/4648) 检查（需管理员权限）。"
}

# ============================================================================
# [9/9] 诊断总结与对照排查指引
# ============================================================================
Write-Section "[9/9] 诊断总结与建议"

if ($script:Findings.Count -eq 0 -and $script:Warnings.Count -eq 0) {
    Write-Pass "本机未发现明显配置错误。"
} else {
    if ($script:Findings.Count -gt 0) {
        Write-Line ("发现 {0} 项高风险异常 ([FAIL]):" -f $script:Findings.Count) Red
        foreach ($f in $script:Findings) { Write-Line ("  - " + $f) Red }
    }
    if ($script:Warnings.Count -gt 0) {
        Write-Line ("发现 {0} 项注意事项 ([WARN]):" -f $script:Warnings.Count) Yellow
        foreach ($w in $script:Warnings) { Write-Line ("  - " + $w) Yellow }
    }
}

Write-Line ""
Write-Info "对照排查提示："
Write-Info "  1. 请在【主控端】和【远端被控机】分别以管理员运行本脚本（加 -SaveReport），重点比对两端的系统时间、4625/4776/Schannel 错误码及 forceguest/SecurityLayer/AllowEncryptionOracle。"
Write-Info "  2. 若 127.0.0.1 可正常连而 127.27.x.y 报 0x80090304，请重点记录本机与远端的 Security 4625/4776 与 Schannel 日志，用于判断是远端策略拒登还是回环目标地址 (127.27.x.y vs 127.0.0.1) 触发了 CredSSP/NLA 差异。"

if ($SaveReport) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $reportPath = Join-Path $env:TEMP ("frdp-rdp-diag-{0}-{1}.txt" -f $env:COMPUTERNAME, $stamp)
    [System.IO.File]::WriteAllLines($reportPath, $script:ReportLines, (New-Object System.Text.UTF8Encoding($true)))
    Write-Pass ("脱敏诊断报告已保存至: {0}" -f $reportPath)
}

exit 0
