# FRDP 项目开发与运维规范（AGENTS.md）

本文件用于约束本仓库的架构边界、构建运维流程与安全红线，所有后续开发与自动化代理均须严格遵守。

---

## 1. 构建、版本升级与重启动强制要求（极重要）

1. **每次更新内容重新构建前必须升级版本号**：
   - 只要修改了应用或引擎代码并重新构建，**构建前必须递增版本号**（仅修改纯文档/规范且未重新构建应用时除外）。
   - 采用语义化版本格式 `MAJOR.MINOR.PATCH`，**根据更新内容的重要程度决定升级小版本还是大版本**：
     - **修订小版本（PATCH，`x.y.Z`）**：Bug 修复、小幅体验打磨、细节加固或局部优化；
     - **功能小版本（MINOR，`x.Y.0`）**：新增向后兼容的功能特性、较重要的交互/运维能力增强；
     - **重大大版本（MAJOR，`X.0.0`）**：重大架构升级、协议/连接码/配置 Schema 不兼容变更或里程碑级版本发布。
   - 升级版本时必须**同步更新以下两处定义**，保持客户端、引擎与离线升级包（`dist\FRDP-Windows-x64-vX.Y.Z.zip`）版本一致：
     - `clients/windows/FrdpApp/FrdpApp.csproj` 中的 `<Version>X.Y.Z</Version>`；
     - `core/cmd/frdp-engine/main.go` 中的 `const EngineVersion = "X.Y.Z"`。
2. **构建后必须重启最新版客户端**：
   - 每次重新构建 Windows 客户端（执行 `scripts/build.ps1` 或手动执行 `go build` / `dotnet publish`）时，若为解除文件占用关闭了旧版 `FRDP.exe`，**构建完成后必须立即启动最新版 `dist\FRDP-Windows-x64\FRDP.exe`**（切勿在构建或测试后将客户端停在关闭状态）。
   - 执行冒烟测试或截屏验证结束后，如中途关闭/结束了 `FRDP.exe`，也必须在收尾阶段重新拉起最新版 `FRDP.exe`。
3. **确保本机被控服务持续在线**：
   - 构建完成后须核查 Windows 服务 `FRDPHostService` 状态；若本机已安装该服务且 `frdp-engine.exe` 有更新（在管理员权限下），应同步更新 `C:\ProgramData\FRDP\frdp-engine.exe` 并确保 `FRDPHostService` 处于 `Running` 状态，避免远端主机无法访问本地主机。
4. **默认构建脚本行为**：
   - `scripts/build.ps1` 默认自动执行：关闭旧版 `FRDP.exe` → 运行 Go 单元测试与端到端测试 → 构建 `frdp-engine.exe` → 发布 WPF ReadyToRun 客户端并按 `<Version>` 打包离线升级 ZIP → 若本机已安装 `FRDPHostService` 则同步确保其 `Running` → 自动拉起最新版 `dist\FRDP-Windows-x64\FRDP.exe`（仅在明确传入 `-NoLaunch` 时跳过拉起）。

---

## 2. 技术栈与架构边界

- **Windows 一体化纯原生应用**：采用 **C# / .NET 10 WPF（Fluent Light 原生 UI）+ Go 1.27 核心引擎（`frdp-engine.exe`）**，严禁引入 Electron / WebView2 / Web 壳。
- **完全复用 Windows 原生 RDP**：本项目仅负责公网中转部署与加密穿透（FRP `xtcp` 优先 + `stcp` 自动回退），被控端复用 Windows 原生 `TermService`（3389 + NLA + H.264/AVC），主控端由应用自动拉起原生 `mstsc.exe`，绝不自研远程桌面协议或渲染器。
- **跨平台核心选型**：隧道内核与 SSH 部署引擎统一使用 Go 1.27 直接嵌入 `github.com/fatedier/frp`（`v0.72.0`），通过 stdin JSON 传参 + stdout NDJSON 事件流通信，Win32 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）保证退出零孤儿进程。
- **Android 端状态**：当前阶段暂不开发 Android 端，后续扩展时保持加密连接码与配置 Schema 兼容。

---

## 3. 杀软误报治理与合规构建规范

- **严禁在 Windows 本地磁盘编译或预置 Linux `frps` 二进制**：公网机部署 `frps` 统一采用**服务端三级获取策略**（① 只读复制目标机已有兼容版 `frps` → ② 目标 Linux 机侧下载官方 Release / 自定义镜像并校验 SHA-256 → ③ 可选用户手动 SFTP 上传离线包），禁止通过加密压缩/混淆等方式做免杀规避。
- **Go 编译保留正常符号**：构建 `frdp-engine.exe` 使用 `go build -trimpath -tags "frpc,noweb"`，**不要**使用 `-ldflags "-s -w"` 过度剥离符号表，降低杀软启发式误报风险。

---

## 4. 安全红线

1. **严禁提交任何密钥、私钥、Token、SecretKey、服务器真实运行态配置或构建二进制到 Git**（已通过 `.gitignore` 兜底，但每次提交前仍须核对 `git status`）。
2. **严禁使用 `frp tcp` 裸暴露 3389**：仅注册 `xtcp` + `stcp`，强制开启 TLS 与端到端加密，被控端不开放外部 3389 防火墙。
3. **明文密钥不落盘**：Windows 客户端凭据经 DPAPI 加密持久化，隧道运行态配置全内存构建并通过管道注入，日志流自动脱敏；分享连接码采用 `frdp://v1.<payload>`（Argon2id + AES-256-GCM）。
4. **公网服务器隔离**：部署至独立系统用户 `frp-rdp`、独立目录 `/opt/frp-rdp` 与 `/etc/frp-rdp`（`0600`）及独立单元 `frps-rdp.service`，绝不修改或干扰同机 PhotoGallery（`caddy`、`frps`、`frps-prod`）及相关内核防 Bufferbloat 参数（`fq` + `bbr`）。

---

## 5. UI 与交互规范

- 采用简洁克制的 **Windows Fluent Light** 视觉体系，保持每屏唯一清晰主按钮与渐进式披露（低频运维参数收进默认折叠的 `Expander`）。
- 侧边栏所有导航 `RadioButton` 必须共用 `GroupName="MainNav"`，且 `OnNavChanged` 按 `sender` 严格互斥切换页面，防止页面叠层。
- 卡片头部左右元素并排时必须使用显式 `<Grid.ColumnDefinitions>`（`* / Auto`）与省略号截断，防止窄窗口文字重叠。
- Windows ACL 加固注意：`icacls` 对**目录**使用 `(OI)(CI)F`，对**文件**严禁附加 `(OI)(CI)`（必须用 `F`），避免清空文件 DACL 导致 `FRDPHostService` 启动报 `Access is denied`。
