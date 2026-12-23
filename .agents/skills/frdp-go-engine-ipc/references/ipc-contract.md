# FRDP Core Engine IPC Contract Reference

本参考文档汇总 `frdp-engine.exe`（`core/cmd/frdp-engine/main.go`）与 WPF 客户端（`clients/windows/FrdpApp/Services/EngineClient.cs`）之间的完整跨进程契约。

## 通信约定

- **传输层**：子进程 `stdin`（UTF-8 无 BOM JSON）→ `stdout`（UTF-8 单行 NDJSON `EngineEvent`）；`frdp-engine.exe` 统一自动剥离前导 UTF-8 BOM (`0xEF 0xBB 0xBF`)。
- **单命令模式**：WPF 写入完整 JSON 后关闭 `stdin`，逐行读取 `stdout` 直到进程退出。
- **流式访客模式**（`visitor --watch-stdin`）：WPF 写入单行压缩 JSON + `\n` 并 `Flush()`（引擎单行读取上限 256 KiB）；支持运行期写入 `event <json>\n` 注入脱敏 UI 遥测事件；需要关闭时写入 `"stop\n"` 并关闭 `stdin`，WPF 优雅等待 3500ms（匹配 Go 2000ms 遥测排空窗口）超时再强杀进程树。
- **生命周期兜底**：WPF 通过 Win32 `JobObject`（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）托管全部子进程，确保崩溃/退出零孤儿。

## 退出码规范

| Exit Code | 含义 | 伴随事件 |
| :---: | :--- | :--- |
| `0` | 成功完成（或访客收到 `stop` 优雅关闭） | `type: "result"` 或 `state: "stopped"` |
| `1` | 业务或运行时错误 | `type: "error"` |
| `2` | 缺少参数或未知子命令 | `type: "error"` / stderr usage |
| `10` | SSH 首次连接主机公钥未信任（TOFU 交互） | `type: "hostkey"`（`data` 为 `HostKeyUntrustedInfo`） |
| `11` | SSH 主机公钥指纹不匹配（疑似中间人攻击） | `type: "error"`（`data` 为 `HostKeyMismatchError`） |

## 18 个子命令清单

| 子命令 | Stdin JSON 类型 | `result.data` 类型 | 说明 |
| :--- | :--- | :--- | :--- |
| `version` | 无 | `{ engineVersion, frpVersion }` | 返回引擎版本与嵌入 FRP 版本 |
| `inspect` | `DeployRequest` | `ServerInspection` | SSH 只读巡检 Linux 系统、内核、端口、防火墙、现有 `frps`、`frdp-stun` 与 `frdp-telemetry` |
| `deploy` | `DeployRequest` | `DeployResult` | 三级获取 `frps` + 隔离部署 `frps-rdp` + 独享 `frdp-stun` + 可选 `frdp-telemetry` + 防火墙 + 外网探测 |
| `undeploy` | `UndeployRequest` | `UndeployResult` | 隔离卸载 `frps-rdp`、`frdp-stun` 与 `frdp-telemetry` 及对应防火墙规则，不影响现网其他业务 |
| `probe` | `ProbeRequest` | `ProbeResult` | 并行执行真实 FRP TLS（强校验固定 CA）+ Wire v2 + Token 登录探测 TCP/QUIC 与双步 STUN |
| `host-status` | 无 | `WindowsHostStatus` | 检测管理员态、RDP/NLA/H.264/AVC444、锁定阈值、服务、TUN 网卡与实时远控快照 |
| `host-setup` | `HostSetupRequest` | `HostConnectionInfo` | 配置 RDP/H.264、DPAPI 持久化 `host.dat`、注册并启动 `FRDPHostService` |
| `host-fix-rdp` | `HostFixRdpRequest` | `WindowsHostStatus` | 按当前 LSA 共享模式（`forceguest`）一键修复 RDP/NLA/H.264 策略并验证 3389 监听 |
| `host-legal-notice` | `HostLegalNoticeRequest` | `RemoteActivitySnapshot` | 开关被控期间 `LegalNoticeText` 并通过 `SERVICE_CONTROL_PARAMCHANGE` 热同步给运行中服务 |
| `host-telemetry` | `HostTelemetryRequest` | `HostTelemetryResult` | 开关被控端遥测汇聚并热同步给运行中服务（返回 `serviceSynced`） |
| `host-uninstall` | 无 | `{ uninstalled: true }` | 停止删除 `FRDPHostService`、还原 `LegalNotice` 并清理 `C:\ProgramData\FRDP\` |
| `host-service` | 无（SCM 拉起） | 无（写 Windows EventLog） | 进入 Windows SCM 服务主循环，支持休眠唤醒防抖重连、会话审计与参数热更新 |
| `host-run` | `LocalHostServiceConfig` | 流式 `state` / `log` | 前台调试运行被控端隧道（响应 SIGINT/SIGTERM） |
| `visitor [--watch-stdin]` | `VisitorRequest` | 流式 `state` / `log` | 启动按需回环访客隧道（`xtcp` 优先 + `stcp` 自动回退） |
| `share-encode` | `ShareEncodeRequest` | `ShareEncodeResponse` | Argon2id + AES-256-GCM 打包 `frdp://v1.<payload>` |
| `share-decode` | `ShareDecodeRequest` | `ShareDecodeResponse` | 解密校验 `frdp://v1.<payload>` 返回 `ShareBundle` |
| `update-inspect` | `UpdateInspectRequest` | `UpdateInspectResult` | 安全解压离线 `.zip`、纯只读 `debug/pe`+`debug/buildinfo` 与 `frdp-package.json` 全文件 SHA-256 校验（零执行） |
| `self-update --plan <path>` | 无（读计划文件） | 写 `SelfUpdateStatus` | 独立脱离进程执行全文件哈希复核、原子替换、受保护暂存引擎服务同步、失败自动回滚与降权拉起新版 `FRDP.exe` |

## NDJSON `EngineEvent` 结构

```json
{
  "ts": "2026-12-20T10:00:00.000Z",
  "type": "progress | state | log | result | error | hostkey",
  "level": "debug | info | warn | error",
  "step": "ssh_connect | inspect | prepare | install_frps | write_config | start_service | probe | done",
  "percent": 0,
  "state": "connecting | ready | p2p_xtcp | relay_stcp | error | stopped",
  "localAddr": "127.27.x.y:23456",
  "remoteAddr": "x.x.x.x:yyyy",
  "natType": "EasyNAT (HardBehavior)",
  "message": "自动脱敏后的中文状态说明",
  "data": {}
}
```

## 默认常量对照

| 常量 | 值 | 定义位置 |
| :--- | :--- | :--- |
| `SchemaVersion` | `1` | `core/internal/schema/schema.go` |
| `DefaultBindPort` | `7100` | `schema.go` / `Models.cs` |
| `DefaultStunServer` | `stun.miwifi.com:3478` | `schema.go` / `Models.cs` |
| `DefaultProtocol` | `quic` | `schema.go` / `Models.cs` |
| `DefaultWireProtocol` | `v2`（FRDP v2.0+ 强制唯一协议，且强制要求 `tlsCaCertPem`） | `schema.go` / `Models.cs` |
| `DefaultFallbackMs` | `5000` | `schema.go` / `Models.cs` / `ProfileStore.cs` (v2 migration) |
| `DefaultServiceName` | `FRDPHostService` | `schema.go` / `hostsvc/service_windows.go` |
