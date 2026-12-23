# FRDP Linux `frps-rdp` & 独享 `frdp-stun` Isolation Specification

本规范记录 FRDP 在公网 Linux 服务器（`amd64` / `arm64`）上创建的全部专属隔离资产，便于审计、排障与无残留卸载。

## 一、远端隔离路径与权限矩阵（全归属 `frp-rdp`）

| 资源 | 路径 / 名称 | 所有者 | 权限 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| 系统账户 | `frp-rdp` | — | nologin | 非 root、无家目录、无登录壳（运行 `frps-rdp.service` 与独享 `frdp-stun.service`） |
| 程序目录 | `/opt/frp-rdp` | `root:frp-rdp` | `0750` | 存放隔离 `frps`、独享 `frdp-stun.py` 及临时工作目录（退出即 `trap rm -rf`） |
| 中转二进制 | `/opt/frp-rdp/frps` | `root:frp-rdp` | `0750` | FRDP v2.0+ 强制要求 `frps >= v0.72.0`（支持 WireProtocol v2、`xtcp fallbackTo`、`quicBindPort`） |
| 独享 STUN 脚本 | `/opt/frp-rdp/frdp-stun.py` | `root:frp-rdp` | `0750` | 纯 Python 3 标准库（兼容 `< 3.10`），内置单源 IP 令牌桶 + 全局抗放大令牌桶限速与 `--self-test` |
| 遥测汇聚脚本 | `/opt/frp-rdp/frdp-telemetry.py` | `root:frp-rdp` | `0750` | 可选（默认关闭）仅写 HTTPS 诊断日志接收器，复用 TLS 证书与 HMAC-SHA256 鉴权，工作线程 TLS 握手 + `BoundedSemaphore(32)` 防慢连接 DoS |
| 遥测存储目录 | `/var/lib/frp-rdp/telemetry` | `frp-rdp:frp-rdp` | `0750` | 由 `StateDirectory=frp-rdp` 托管，按配额/文件数上限自动轮转清理，卸载时彻底清除 |
| 配置目录 | `/etc/frp-rdp` | `root:frp-rdp` | `0750` | 隔离配置与证书根目录 |
| 配置文件 | `/etc/frp-rdp/frps.toml` | `frp-rdp:frp-rdp` | `0600` | 经 SFTP 原子写入，含随机 64 位十六进制 `auth.token` 与 TLS 证书路径 |
| CA 证书 | `/etc/frp-rdp/ca.crt` | `frp-rdp:frp-rdp` | `0644` | 每节点独立 ECDSA P-256 自签 CA（同节点重部署校验公私钥匹配、剩余有效期 ≥30 天且 SAN 覆盖时自动复用） |
| 服务端证书 | `/etc/frp-rdp/server.crt` | `frp-rdp:frp-rdp` | `0644` | 绑定中转机域名/公网 IP SAN 的 TLS 服务端证书 |
| 服务端私钥 | `/etc/frp-rdp/server.key` | `frp-rdp:frp-rdp` | `0600` | 经 SFTP 预设 `0600` 后原子写入，严禁暴露给非 `frp-rdp` 用户 |
| 中转 Unit | `/etc/systemd/system/frps-rdp.service` | `root:root` | `0644` | 独立服务单元，不触碰系统既有 `frps.service` |
| STUN Unit | `/etc/systemd/system/frdp-stun.service` | `root:root` | `0644` | FRDP 独享双端口 STUN 单元（默认 `7101/7102 UDP`，`TasksMax=16` / `MemoryMax=64M`） |
| 遥测 Unit | `/etc/systemd/system/frdp-telemetry.service` | `root:root` | `0644` | 可选仅写 HTTPS 日志汇聚单元（默认 `7103 TCP`，`TasksMax=64` / `MemoryMax=128M` / `OOMScoreAdjust=100`） |

## 二、生成的 `frps.toml` 模板

```toml
bindAddr = "0.0.0.0"
bindPort = 7100
quicBindPort = 7100

auth.method = "token"
auth.token = "<32-byte-random-hex>"

transport.tls.force = true
transport.tls.certFile = "/etc/frp-rdp/server.crt"
transport.tls.keyFile = "/etc/frp-rdp/server.key"
transport.maxPoolCount = 16

log.to = "console"
log.level = "info"
```

## 三、生成的硬化 `systemd` 单元

### `frps-rdp.service`

```ini
[Unit]
Description=FRDP Relay Server (FRP xtcp/stcp)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=frp-rdp
Group=frp-rdp
ExecStart=/opt/frp-rdp/frps -c /etc/frp-rdp/frps.toml
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
OOMScoreAdjust=-500
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/frp-rdp /opt/frp-rdp

[Install]
WantedBy=multi-user.target
```

### `frdp-stun.service`（FRDP 独享 STUN）

```ini
[Unit]
Description=FRDP Lightweight STUN Server (RFC 5389/5780)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=frp-rdp
Group=frp-rdp
ExecStart=/usr/bin/python3 -u /opt/frp-rdp/frdp-stun.py --public-ip <IPv4> --port 7101 --alt-port 7102
Restart=on-failure
RestartSec=3s
LimitNOFILE=4096
TasksMax=16
MemoryMax=64M
OOMScoreAdjust=-500
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/opt/frp-rdp

[Install]
WantedBy=multi-user.target
```

### `frdp-telemetry.service`（可选仅写 HTTPS 日志汇聚，默认关闭）

```ini
[Unit]
Description=FRDP Write-Only Diagnostic Telemetry Receiver (HTTPS)
After=network-online.target frps-rdp.service
Wants=network-online.target

[Service]
Type=simple
User=frp-rdp
Group=frp-rdp
StateDirectory=frp-rdp
StateDirectoryMode=0750
ExecStart=/usr/bin/python3 -u /opt/frp-rdp/frdp-telemetry.py --listen 0.0.0.0 --port 7103 --cert /etc/frp-rdp/server.crt --key /etc/frp-rdp/server.key --frps-config /etc/frp-rdp/frps.toml --data-dir /var/lib/frp-rdp/telemetry --max-total-mb 32
Restart=on-failure
RestartSec=3s
LimitNOFILE=1024
TasksMax=64
MemoryMax=128M
OOMScoreAdjust=100
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/frp-rdp /opt/frp-rdp

[Install]
WantedBy=multi-user.target
```

## 四、防火墙与端口避让清单

- **自动适配**：仅在 `firewalld` 或 `ufw` 处于 active 时放行 `<bindPort>/tcp`、`<bindPort>/udp`、独享 STUN `<stunPort>/udp`/`<stunAltPort>/udp` 及可选 `<telemetryPort>/tcp`；卸载时先校验 root 权限，再对称清理 `frps-rdp.service`、`frdp-stun.service`、`frdp-telemetry.service`、`/opt/frp-rdp`、`/etc/frp-rdp`、`/var/lib/frp-rdp`、`frp-rdp` 账户/组及对应防火墙规则，绝不触碰同机其他项目服务。
- **官方下载校验**：`v0.72.0` `amd64`/`arm64` 默认内置官方 Release SHA-256 摘要强制校验，仅允许 `https://`（禁用 HTTP 降级），流式解包并在 `frp-rdp` 权限下验证版本 `>= 0.72.0` 后原子替换。
- **保留端口（禁止部署选用）**：`22`（SSH）、`80`（HTTP）、`443`（HTTPS/HTTP3）、`1443`（Caddy/HTTPS）、`3389`（RDP 严禁公网暴露）、`8080`（Web）、`8443` / `8444`（HTTPS-Alt）。
- **只读巡检采集项**：OS、Kernel、Arch、内存、根分区余量、拥塞控制算法（`tcp_congestion_control`）、`default_qdisc`、`tcp_wmem`、防火墙状态、`frps-rdp` 安装/活跃态、已有 `frps` 路径与版本、`python3` 路径与版本、独享 `frdp-stun` 安装/活跃/PID/端口、监听端口（`ss -tulpn`）及关键在运行服务名。
