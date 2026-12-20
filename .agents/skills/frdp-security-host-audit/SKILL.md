---
name: frdp-security-host-audit
description: >-
  Guides auditing and modifying FRDP's security boundaries, Windows host service
  (FRDPHostService), WinRDP/NLA/H.264 registry hardening, DPAPI encryption, NTFS
  icacls ACL rules, frdp://v1. ShareCode cryptography (Argon2id + AES-256-GCM),
  antivirus compliance, and pre-commit secret checks. Use this skill when touching
  hostsvc/, winrdp/, dpapi/, sharecode/, ACLs, or before committing changes to Git.
---

# FRDP 安全红线、Windows 被控加固与提交前审计规范

本 Skill 守护 FRDP 的高权限系统操作（Windows 服务、注册表、DPAPI、NTFS ACL）、加密分享协议及 Git/杀软合规红线。

## 一、Windows 被控服务与 RDP 安全不变量

修改 `core/internal/hostsvc/` 与 `core/internal/winrdp/` 时必须遵守：

1. **绝不开放公网 3389 防火墙**：`winrdp.Configure` 仅开启本地 RDP（`fDenyTSConnections = 0`）、强制 NLA（`UserAuthentication = 1`）、H.264/AVC 硬件编码策略（`AVCHardwareEncodePreferred = 1`、`fEnableVirtualizedGraphics = 1`、`AVC444ModePreferred`）并确保 `TermService` 运行；FRP 仅转发 `127.0.0.1:3389`，严禁添加外部 3389 入站防火墙放行规则。
2. **DPAPI 作用域区分**：
   - 主控端本地配置文件（`%LocalAppData%\FRDP\profiles.dat`）：必须使用 **CurrentUser**（`localMachine = false`）；
   - 被控端服务配置（`C:\ProgramData\FRDP\host.dat`）：必须使用 **LocalMachine**（`localMachine = true`），以便以 `NT AUTHORITY\SYSTEM` 运行的 `FRDPHostService` 解密读取。
3. **NTFS `icacls` 目录 vs 文件致命陷阱**：
   - **目录**（`C:\ProgramData\FRDP`）：使用继承标志 `(OI)(CI)F`：
     `icacls <dir> /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"`
   - **文件**（`host.dat`、`frdp-engine.exe`）：**严禁附加 `(OI)(CI)`**，必须直接用 `:F`：
     `icacls <file> /inheritance:r /grant:r "*S-1-5-18:F" /grant:r "*S-1-5-32-544:F"`
   - 否则 Windows 会清空文件 DACL 导致 `FRDPHostService` 启动报 `Access is denied`。任何修改都必须通过回归测试 `TestHardenDirAndFileACLRemainsReadable`。
4. **服务韧性与环境感知**：
   - `FRDPHostService` 必须保留 `svc.AcceptPowerEvent`，监听 `PBT_APMRESUMEAUTOMATIC (0x12)` 与 `PBT_APMRESUMESUSPEND (0x07)`，在休眠唤醒后等待 2 秒网卡/DHCP 就绪再自动重建隧道；
   - `winrdp.Inspect()` 需保持中英文双语 `net accounts` 锁定阈值解析及虚拟代理 TUN 网卡（`meta`/`clash`/`mihomo`/`wintun`/`sing-box`/`198.18.*`）探测提示。

## 二、`frdp://v1.` 加密连接码兼容契约

`core/internal/sharecode/sharecode.go` 需保持跨平台（含未来 Android 端）严格兼容：

- **线格式**：`frdp://v1.<base64url_raw(version(1) || salt(16) || nonce(12) || aes256gcm(zlib(json)))>`
- **加密参数**：Argon2id（`t=3`, `m=64 MiB`, `p=4`, `keyLen=32`）+ AES-256-GCM；`AAD = version || salt`（防止头字节篡改）。
- **解压防护**：保留 `io.LimitReader(zr, 64*1024)` 防止压缩炸弹攻击。
- **版本演进**：严禁破坏性修改 `v1` 线格式或 Argon2id 参数；若未来需不兼容升级，必须引入 `frdp://v2.` 并保留 `v1` 解码兼容。

## 三、杀软合规与 Git 提交前自动审计

每次提交 Git 或修改安全/构建相关代码前，执行内置静态合规审计脚本 [security-audit.ps1](./scripts/security-audit.ps1)：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\.agents\skills\frdp-security-host-audit\scripts\security-audit.ps1
```

该脚本自动检查：
1. **Git 敏感文件与二进制泄漏**：核对 `git status --porcelain` 与已跟踪文件，拦截 `*.pem`/`*.ppk`/`*.key`/`*.dat`/`*.exe`/`*.dll`/`*.rdp`/`frps.toml`/`frpc.toml`/`.env`；
2. **协议安全红线**：核查 `core/internal/tunnel/` 未出现 `ProxyTypeTCP`、`UseEncryption: false` 或关闭 TLS；
3. **杀软误报红线**：核查 `scripts/` 未包含 `-ldflags` 剥离符号表（`-s -w`），且工作区无 Windows 本地预置的 `assets/frps`；
4. **ACL 回归红线**：核查 `icacls` 针对具体文件路径（如 `$svcBin`、`filePath`）未误带 `(OI)(CI)`；
5. **密码学与 ACL 单测**（加 `-RunCryptoTests` 时自动运行 `dpapi`、`sharecode`、`hostsvc` 测试）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\.agents\skills\frdp-security-host-audit\scripts\security-audit.ps1 -RunCryptoTests
```
