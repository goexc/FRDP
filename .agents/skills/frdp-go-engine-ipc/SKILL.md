---
name: frdp-go-engine-ipc
description: >-
  Guides developing, modifying, and testing FRDP's Go core engine (core/), embedded
  FRP v0.72.0 xtcp/stcp tunnels, LogHook state machine, stdin JSON / stdout NDJSON
  IPC protocol, and Go-to-C# schema synchronization. Use this skill when adding or
  changing frdp-engine subcommands, FRP tunnel configs, event streams, or shared data models.
---

# FRDP Go 核心引擎、FRP 隧道与 IPC 契约开发规范

本 Skill 约束 `core/`（Go 核心引擎 `frdp-engine.exe`）中嵌入 `github.com/fatedier/frp v0.72.0` 的隧道编排、内存零落盘机制、跨语言 NDJSON 通信协议及端到端测试范式。完整子命令、事件字段与退出码表见 [references/ipc-contract.md](./references/ipc-contract.md)。

## 目录职责边界

- `core/cmd/frdp-engine/main.go`：CLI 入口，路由 13 个子命令、解析 stdin JSON（自动去除 UTF-8 BOM）、注册脱敏密钥与特殊退出码（`10`/`11`）。
- `core/internal/schema/schema.go`：Go 侧数据契约与线程安全 `EventEmitter`（内置密钥脱敏）。
- `core/internal/tunnel/`：`host.go`（被控端）、`visitor.go`（主控端）、`loghook.go`（FRP 日志拦截与状态机）、`e2e_test.go`（全链路内存回归测试）。

## 嵌入 FRP v0.72.0 核心不变量

修改 `BuildHostFRPConfigs` 或 `BuildVisitorFRPConfigs` 时必须严格遵守：

1. **只允许 `xtcp` + `stcp`**：绝不注册 `ProxyTypeTCP` 或任何公网开放 3389 的代理；被控端后端强制绑定 `127.0.0.1:<rdpPort>`。
2. **强制加密与关闭重复压缩**：
   - `Transport.TLS.Enable = boolPtr(true)`；
   - 代理与访客均设置 `UseEncryption = true`、`UseCompression = false`（Windows RDP 已启用 H.264/AVC 硬件编码，二次压缩反而增加延迟与 CPU 开销）。
3. **纯内存配置注入**：
   - 必须通过 `source.NewConfigSource()` + `cfgSource.ReplaceAll(...)` + `source.NewAggregator(...)` 构建 `client.NewService`，**严禁**生成临时 `frpc.toml` 文件；
   - 启动前必须依次调用 `common.Complete()`、`config.CompleteProxyConfigurers` / `CompleteVisitorConfigurers` 与 `validation.ValidateAllClientConfig(..., security.NewUnsafeFeatures(nil))`。
4. **XTCP 优先 + STCP 自动回退结构**：
   - 访客非强制中转模式下，注册两条 Visitor：内部 `stcp` 访客设置 `BindPort = -1`，入口 `xtcp` 访客设置 `Protocol: "quic"`、`KeepTunnelOpen`、`FallbackTo: stcpFallbackName`、`FallbackTimeoutMs`（默认 `5000`）；
   - 本地回环绑定必须通过 `IsLoopbackIP` 校验（仅允许 `127.0.0.0/8` 或 `::1`），并使用 `ResolveLoopbackBindPort` 优先保留确定性端口（维持 Windows 凭据与证书缓存）。
5. **常驻内存上限**：`RunHost` 与 `RunVisitor` 入口保留 `debug.SetMemoryLimit(64 * 1024 * 1024)`；被控端设置 `LoginFailExit = boolPtr(false)` 支持断网自动重连，访客端设置 `LoginFailExit = boolPtr(true)` 快速暴露故障。

## 跨语言 IPC 与 Schema 同步流程

当新增/修改任意请求、响应或事件字段时，按以下清单同步：

1. **同步结构体**：同时更新 `core/internal/schema/schema.go` 与 `clients/windows/FrdpApp/Models/Models.cs`，保持 JSON `camelCase` 字段名完全一致。
2. **向后兼容与迁移**：
   - 涉及 `ShareBundle` / `HostConnectionInfo` 的字段变更须保证旧版 `frdp://v1.` 连接码反序列化兼容（新增字段使用 `omitempty` 并设合理默认值）；
   - 涉及客户端本地持久化 `AppStoreData` 的默认值变更，须在 `ProfileStore.cs` 的 `MigrateIfNeeded` 中递增版本号做平滑迁移。
3. **脱敏前置**：在子命令解析完 stdin JSON 后、发射任何 `Progress` / `Log` / `State` / `Error` 事件前，必须先对所有敏感字段调用 `emitter.AddSecret(...)`（`Password`、`KeyPassphrase`、`PrivateKeyPEM`、`AuthToken`、`SecretKey`）。
4. **`--watch-stdin` 访客协议**：`visitor --watch-stdin` 第一行读取单行无换行 JSON 请求，之后持续监听 stdin，收到 `"stop"` 或 EOF 即触发 `context.Cancel` 优雅退出并输出 `state: "stopped"`。

## LogHook 状态机维护要点

- `LogHook.Install()` 替换 `frplog.Logger` 输出并设为 `goliblog.DebugLevel`，按行匹配 FRP v0.72.0 内部日志发射 `connecting` → `ready` → `p2p_xtcp` / `relay_stcp` → `stopped` 状态事件；
- **升级 FRP 版本后必做**：核对 `core/internal/tunnel/loghook.go` 中的 9 个正则（如 `nathole prepare success`、`establishing nat hole connection successful`、`try to transfer connection to visitor`、`get a new stcp user connection`），并在 `loghook_test.go` 补充实测日志样本。

## 验证方法

在 `core/` 目录执行全部单元测试与内存 E2E 测试（必须携带 `frpc,noweb` 标签）：

```powershell
cd core
go test -v -tags "frpc,noweb" ./internal/tunnel ./internal/sharecode ./internal/deploy ./internal/dpapi ./internal/hostsvc
```

新增隧道逻辑时，优先沿用 `core/internal/tunnel/e2e_test.go` 的无外网确定性模式：进程内启动本地 Echo 后端 + 强制 TLS 的 `frps` + 刻意无效的 STUN (`127.0.0.1:1`)，断言端到端字节回环、`relay_stcp` 状态上报以及事件流中零密钥泄露。
