---
name: frdp-relay-deploy-ops
description: >-
  Guides developing, modifying, and troubleshooting FRDP's isolated Linux frps-rdp
  deployment over SSH/SFTP (core/internal/deploy/), server-side 3-tier frps binary
  acquisition, TOFU host key pinning, read-only server inspection, and TCP/QUIC relay
  probing. Use this skill when working on SSH deploy/undeploy, firewall/systemd units,
  or diagnosing public relay connectivity issues.
---

# FRDP 公网 Linux 中转隔离部署与诊断规范

本 Skill 约束 `core/internal/deploy/`（`ssh.go`、`inspector.go`、`deployer.go`）中针对公网 Linux 服务器部署隔离 `frps-rdp` 中转服务的架构红线、开发规范与故障诊断流程。完整远端文件布局、配置模板与 systemd 硬化单元见 [references/linux-isolation-spec.md](./references/linux-isolation-spec.md)。

## 不可突破的隔离与合规红线

1. **严禁 Windows 本地预置或交叉编译 Linux `frps`**：
   - 为避免 Windows 杀软触发 `HackTool/Linux.Frp` 误报，部署一律走**服务端三级获取策略**（`FrpsSourceMode`）：
     1. `reuse`（`auto` 优先）：只读复制目标机已有兼容版 `frps`（FRDP v2.0+ 强制要求 `>= v0.72.0` 以支持 WireProtocol v2，按 `/opt/frp-rdp/frps` → `/usr/local/bin/frps` → `/usr/bin/frps` → `PATH` 顺序发现），**绝不修改源文件**；
     2. `download`（`auto` 回退）：由目标 Linux 机侧执行 `curl`/`wget` 拉取官方 GitHub Release（`v0.72.0`）或用户自定义镜像 URL，并支持 64 位十六进制 SHA-256 校验；
     3. `sftp_upload`（用户主动选择）：通过 SFTP 上传用户指定的本地离线 `.tar.gz` 或二进制并做端到端 SHA-256 校验。
2. **与现网业务严格隔离**：
   - 仅使用独立系统账户 `frp-rdp`（nologin）、独立目录 `/opt/frp-rdp` 与 `/etc/frp-rdp`、独立单元 `frps-rdp.service` 与独享自建 STUN 单元 `frdp-stun.service`；
   - **绝不**修改、重启或删除同机其他服务（如 PhotoGallery 及其独立 STUN、`caddy`、系统既有 `frps`/`frps-prod`、`/usr/local/bin/frps`、`/etc/frp`）以及现有内核防 Bufferbloat `sysctl` 参数（`fq` + `bbr`）；
   - `UndeployRelay` 仅清理上述 FRDP 专属隔离资源（`frps-rdp`、`frdp-stun`、`/opt/frp-rdp`、`/etc/frp-rdp`、`frp-rdp` 账户）及对应 `bindPort` 与 STUN UDP 防火墙规则。
3. **保留端口与最小权限**：
   - `bindPort` 必须在 `1024–65535` 且避开 `ReservedPorts`（`22, 80, 443, 1443, 3389, 8080, 8443, 8444`，默认 `7100`）；
   - 敏感配置 `/etc/frp-rdp/frps.toml`（含 `auth.token`）必须通过 `WriteBytesSFTP(..., 0o600)` 写入并 `chown frp-rdp:frp-rdp`，**严禁**拼接在 shell 命令行参数中（防止泄露至 `ps` 或日志）。

## SSH/SFTP 与远端脚本编写规范

修改 `inspector.go` 或 `deployer.go` 中的远端脚本时必须遵守：

1. **Shell 兼容性**：所有远端脚本通过 `SSHSession.RunScript` 经由 `sh -s` 执行并自动归一化 `\r\n` → `\n`；脚本必须兼容 POSIX `sh`（`dash`/`bash`/`zsh` 登录壳均可运行），动态字符串一律经过 `shellQuote(...)` 转义。
2. **只读巡检先于写操作**：`InspectServer` 必须保持严格只读，输出 `KEY:...` 与 `SECTION:PORTS` / `SECTION:SERVICES` 结构化格式；部署前若检测到目标端口冲突且非 `FrpsRdpActive && ForceReplace`，必须中止并报错。
3. **TOFU 主机指纹安全链路**：
   - `DialSSH` 默认校验 `ExpectedFingerprint`；未提供且 `TrustOnFirstUse == false` 时返回 `*HostKeyUntrustedError`（`main.go` 发射 `type: "hostkey"` 并以退出码 `10` 退出，由 WPF 弹出 `HostKeyDialog`）；
   - 指纹不一致时返回 `*HostKeyMismatchError`（退出码 `11`，硬阻断）。
4. **私钥格式友好提示**：检测到 `PuTTY-User-Key-File-` 头部时明确提示改选 OpenSSH PEM 私钥；密码登录同时提供 `ssh.Password` 与 `ssh.KeyboardInteractive`。
5. **配置验证与原子替换**：二进制先落地 `/opt/frp-rdp/frps.tmp` 设置 `root:frp-rdp 0750` 后原子 `mv -f` 至 `/opt/frp-rdp/frps`；重启服务前必须以 `frp-rdp` 身份执行 `frps verify -c /etc/frp-rdp/frps.toml`。

## 外网连通性诊断决策树

`ProbeRelay` 会从本机真实发起 FRP `TLS + Token` 登录握手（分别测试 `tcp` 与 `quic`）：

| 探测结果 | 根因判断 | 处理建议 |
| :--- | :--- | :--- |
| TCP 通 + QUIC 通 | 完整就绪 | 优先使用 `quic` 协议降低信令与重连延迟 |
| TCP 通 + QUIC 不通 | 云安全组漏放 UDP 端口，或运营商 UDP 限速/阻断 | 核对云安全组 `bindPort/udp`；若网络阻断 UDP，自动/手动切为 `tcp` 协议 |
| TCP 不通 + QUIC 通 | 云安全组漏放 TCP 端口 | 放行云安全组 `bindPort/tcp` |
| TCP 与 QUIC 均不通 | 云厂商安全组未放行、或远端防火墙/服务未监听 | 先检查 `inspect` 输出的 `frpsRdpActive` 与 `ss -tulpn`，再在云控制台放行 `bindPort/tcp` 与 `bindPort/udp` |

## 验证方法

```powershell
cd core
go test -v -tags "frpc,noweb" ./internal/deploy
```

重点验证：版本兼容判断（`IsCompatibleFrpsVersion`）、下载 URL 校验、`RenderFrpsToml` 强制开启 `transport.tls.force = true` 且绑定 `quicBindPort`、`RenderSystemdUnit` 全部硬化项以及保留端口拦截。
