# FRDP — Windows 原生远程桌面穿透与一键部署工具

FRDP 是一套基于 **FRP（`xtcp` P2P 直连 + `stcp` TLS 加密中转自动回退）** 与 **Windows 原生 RDP（3389 + NLA + H.264/AVC 硬件编码）** 构建的轻量、高性能、零公网 3389 暴露的远程桌面穿透方案。

## 核心特性

1. **Windows 一体化纯原生应用（零 Web / Electron / WebView2）**
   - 不拆分主控端与被控端，由 **C# / .NET 10 WPF（DirectX 原生 UI）+ Go 1.27 核心引擎 (`frdp-engine.exe`)** 组成；
   - **① 公网中转一键隔离部署**：支持 SSH 密钥（OpenSSH PEM）或密码登录、SHA-256 主机指纹校验（TOFU）、只读环境巡检与端口避让；Windows 本地不预置 Linux `frps` 二进制（零杀软 `HackTool/Linux.Frp` 误报），部署时采用**服务端三级获取策略**（优先只读复制目标机已有兼容 `frps` → 服务端在线拉取官方 Release 或自定义国内镜像并做 SHA-256 校验 → 可选手动 SFTP 上传本地离线 `.tar.gz`）隔离安装至 `/opt/frp-rdp/frps`，自动配置低权限 `frp-rdp` 系统用户、`systemd` 硬化单元、系统防火墙与外网 TCP/QUIC 连通性自检；
   - **② 本机被控端一键部署**：自动配置 Windows 原生 RDP + 强制 NLA + H.264/AVC 硬件编码组策略（不开放外部 3389 防火墙），安装原生开机自启 Windows 服务 `FRDPHostService`（支持休眠唤醒自动重连与 DPAPI 加密存储），并输出完整的「中转服务器信息 + 本机连接信息」；
   - **③ 单串加密连接码分享（`frdp://v1.<payload>`）**：采用 **Argon2id + AES-256-GCM** 认证加密打包连接信息，另一台 Windows 一键解密导入；
   - **④ 远程连接与原生 `mstsc.exe` 唤起**：绝不自研远程桌面协议或渲染器；按需拉起绑定 Win32 **Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）** 的访客隧道（零明文落盘、退出零孤儿进程），实时展示 **P2P 直连 (`xtcp`) / 公网中转 (`stcp`)** 状态，就绪后直接唤起系统原生 `mstsc.exe`。

## 安全红线

- **严禁裸暴露 3389**：引擎仅注册 `xtcp` 与 `stcp`，强制 TLS 传输与端到端加密。
- **密钥永不入库 / 永不明文落盘**：Windows 端采用 **DPAPI** 加密保存凭据，隧道运行采用内存配置与管道注入（无临时明文 `frpc.toml`），所有日志自动脱敏。
- **公网机最小权限隔离**：独立 `frp-rdp` 非 root 系统用户、独立 `/opt/frp-rdp` 与 `/etc/frp-rdp`（`0600`）目录，不修改现网其他业务或系统 `frps`。

## 目录结构

```text
FRDP/
├── core/                      # Go 1.27 核心引擎（嵌入 FRP v0.72.0 + SSH/SFTP 部署 + Windows 服务 + ShareCode）
├── clients/windows/FrdpApp/   # C# / .NET 10 WPF 纯原生一体化桌面应用
├── scripts/build.ps1          # 一键编译脚本（单元测试 + frdp-engine.exe + WPF ReadyToRun）
└── dist/FRDP-Windows-x64/     # 构建产物目录（已 .gitignore）
```

## 构建与运行

前置要求：Windows 10/11 x64、Go 1.25+、.NET 10 SDK。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

构建脚本会自动关闭旧版 `FRDP.exe`、完成测试与编译、确保本机 `FRDPHostService`（如已安装）同步更新并保持运行，最后**自动启动最新版 `dist\FRDP-Windows-x64\FRDP.exe`**（仅在无需自动拉起时加 `-NoLaunch`）。完整技术架构与协议决策说明见 [ARCHITECTURE.md](ARCHITECTURE.md)，工程与运维规范见 [AGENTS.md](AGENTS.md)。

## 使用流程

1. 打开 **「本机与部署」** 第 1 步：填写公网 Linux 服务器 IP、账号及 SSH 私钥/密码，点击 **一键部署中转与 STUN**（默认自动部署中转 `7100` 与自建双端口 STUN `7101/7102 UDP`）；如外网探测提示端口超时，请前往云厂商控制台安全组放行 `7100/tcp`、`7100/udp` 及 `7101–7102/udp` 后点击 **检测连通性**。
2. 在 **「本机与部署」** 第 2 步点击 **一键开启本机远程访问**（非管理员将通过 UAC 提权）；完成后点击 **生成加密连接码**。
3. 在另一台 Windows 上打开 **「远程桌面」**：点击 **导入连接码**，选中主机并点击 **连接远程桌面**。

> **代理 / TUN 环境提示**：若本机或远端开启了 Clash Verge（Meta TUN 模式），请参考 [CLASH_TUN_P2P_GUIDE.md](CLASH_TUN_P2P_GUIDE.md) 配置全局扩展脚本，避免分路或 Fake-IP 影响 P2P 直连。
