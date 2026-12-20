---
name: frdp-build-verify
description: >-
  Guides building, testing, packaging, restarting FRDP.exe, syncing FRDPHostService,
  and verifying runtime health for the FRDP Windows client and Go engine. Use this skill
  whenever building the project, running Go/WPF tests, troubleshooting build failures,
  syncing C:\ProgramData\FRDP\frdp-engine.exe, or performing post-change smoke checks.
---

# FRDP 构建、发布与运行态验收规范

本 Skill 封装 FRDP（Go 核心引擎 `frdp-engine.exe` + .NET 10 WPF 原生客户端 `FRDP.exe`）的标准编译、服务同步、强制重启与健康验收流程。

## 强制前置与构建红线

1. **优先使用官方一键脚本**：日常构建统一执行仓库根目录的 `scripts/build.ps1`，不要自行拼装省略步骤的命令。
2. **禁止过度剥离 Go 符号表**：编译 `frdp-engine.exe` 必须使用 `go build -trimpath -tags "frpc,noweb"`，**严禁**添加 `-ldflags "-s -w"`（防止触发杀软启发式误报）。
3. **禁止在 Windows 本地预置 Linux `frps`**：确保仓库与 `dist/` 下不存在 `assets/frps` 目录或 Linux `frps` 二进制。
4. **构建/测试后必须恢复在线态**：
   - 若构建、冒烟测试或截屏验证中途关闭了 `FRDP.exe`，收尾阶段**必须重新拉起最新版** `dist\FRDP-Windows-x64\FRDP.exe`。
   - 若本机已安装 Windows 服务 `FRDPHostService`，必须确保其二进制已同步且服务处于 `Running` 状态。

## 标准构建步骤

### 1. 完整构建与自动拉起（默认推荐）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

该脚本按顺序执行：
- `[0/4]` 结束运行中的旧版 `FRDP.exe`，释放文件锁；
- `[1/4]` 在 `core/` 下运行 `go test -tags "frpc,noweb" ./...`（含单元测试、ACL 回归测试及 `xtcp -> stcp` 内存端到端测试）；
- `[2/4]` 编译 `dist\FRDP-Windows-x64\frdp-engine.exe`（`CGO_ENABLED=0 GOOS=windows GOARCH=amd64`，保留正常符号）；
- `[3/4]` 发布 .NET 10 WPF ReadyToRun 客户端（`win-x64`, `--self-contained false`, `-p:PublishReadyToRun=true`）；
- 服务同步：如本机已安装 `FRDPHostService` 且当前具备管理员权限，对比 SHA-256 同步 `C:\ProgramData\FRDP\frdp-engine.exe`，使用文件安全 ACL（`*S-1-5-18:F`、`*S-1-5-32-544:F`，**绝不加 `(OI)(CI)`**），并确保服务 `Running`；
- `[4/4]` 自动启动最新版 `dist\FRDP-Windows-x64\FRDP.exe`。

### 2. 仅验证 Go 核心引擎（跳过 WPF 发布）

仅修改 `core/` 且处于高频迭代阶段时，可先执行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1 -SkipWpf -NoLaunch
```

> 迭代收尾时**必须**执行一次完整 `scripts/build.ps1`（不带 `-SkipWpf` / `-NoLaunch`），确保 `FRDP.exe` 与 `FRDPHostService` 同步在线。

### 3. 手动同步 `FRDPHostService`（仅在非管理员构建后需要补同步时）

在管理员权限 PowerShell 中执行：

```powershell
$src = "d:\Code\FRDP\dist\FRDP-Windows-x64\frdp-engine.exe"
$dst = "$env:ProgramData\FRDP\frdp-engine.exe"
Stop-Service -Name FRDPHostService -Force
Copy-Item -Force $src $dst
icacls $dst /inheritance:r /grant:r "*S-1-5-18:F" /grant:r "*S-1-5-32-544:F"
Start-Service -Name FRDPHostService
Get-Service -Name FRDPHostService
```

## 验收与健康检查

执行内置只读验收脚本 [verify-health.ps1](./scripts/verify-health.ps1) 进行一键核查：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\.agents\skills\frdp-build-verify\scripts\verify-health.ps1
```

可选传入 `-RunTests` 同时执行 Go 测试套件：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\.agents\skills\frdp-build-verify\scripts\verify-health.ps1 -RunTests
```

### 验收通过判定标准

- `dist\FRDP-Windows-x64\frdp-engine.exe version` 返回合法 NDJSON `result` 事件（含 `engineVersion` 与 `frpVersion`）；
- `dist\FRDP-Windows-x64\frdp-engine.exe host-status` 返回本机 RDP/NLA/服务状态 JSON 且退出码为 `0`；
- `FRDP` 进程存在（PID 非空）；
- 若已安装 `FRDPHostService`，状态为 `Running`，且 `C:\ProgramData\FRDP\frdp-engine.exe` 的 SHA-256 与 `dist` 一致；
- 不存在遗留 `assets\frps` 目录或违规二进制。

## 常见故障定位

| 现象 | 排查要点 |
| :--- | :--- |
| `dotnet publish` 报文件被占用 | 确认 `FRDP.exe`（含托盘常驻实例）与 `frdp-engine.exe` 访客子进程已退出 |
| `FRDPHostService` 启动报 `Access is denied` | 检查是否误对文件执行了带 `(OI)(CI)` 的 `icacls`；按上文重新授予 `*S-1-5-18:F` 与 `*S-1-5-32-544:F` |
| `go test` 偶发端口/超时失败 | 确认本机未拦截回环 UDP/TCP（如代理 TUN 劫持 `127.0.0.1`），并检查 `-tags "frpc,noweb"` 是否遗漏 |
| 启动 `FRDP.exe` 后窗口未出现 | 检查是否因单实例互斥锁唤醒了托盘中的旧实例，或启动参数带 `--minimized` |
