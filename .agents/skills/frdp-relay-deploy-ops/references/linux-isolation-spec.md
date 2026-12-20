# FRDP Linux `frps-rdp` Isolation Specification

本规范记录 FRDP 在公网 Linux 服务器（`amd64` / `arm64`）上创建的全部隔离资产，便于审计、排障与无残留卸载。

## 远端隔离路径与权限矩阵

| 资源 | 路径 / 名称 | 所有者 | 权限 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| 系统账户 | `frp-rdp` | — | nologin | 非 root、无家目录、无登录壳 |
| 二进制目录 | `/opt/frp-rdp` | `root:frp-rdp` | `0750` | 仅存放隔离 `frps` 及临时工作目录（退出即 `trap rm -rf`） |
| 服务二进制 | `/opt/frp-rdp/frps` | `root:frp-rdp` | `0750` | `frps >= v0.58.0`（支持 TOML、`xtcp fallbackTo`、`quicBindPort`） |
| 配置目录 | `/etc/frp-rdp` | `root:frp-rdp` | `0750` | 隔离配置根目录 |
| 配置文件 | `/etc/frp-rdp/frps.toml` | `frp-rdp:frp-rdp` | `0600` | 经 SFTP 写入，含随机 64 位十六进制 `auth.token` |
| Systemd 单元 | `/etc/systemd/system/frps-rdp.service` | `root:root` | `0644` | 独立服务单元，不触碰系统既有 `frps.service` |

## 生成的 `frps.toml` 模板

```toml
bindAddr = "0.0.0.0"
bindPort = 7100
quicBindPort = 7100

auth.method = "token"
auth.token = "<32-byte-random-hex>"

transport.tls.force = true
transport.maxPoolCount = 16

log.to = "console"
log.level = "info"
```

## 生成的硬化 `systemd` 单元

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

## 防火墙与端口避让清单

- **自动适配**：仅在 `firewalld` 或 `ufw` 处于 active 时按端口放行 `<bindPort>/tcp` 与 `<bindPort>/udp`；卸载时对称移除。
- **保留端口（禁止部署选用）**：`22`（SSH）、`80`（HTTP）、`443`（HTTPS/HTTP3）、`1443`（Caddy/HTTPS）、`3389`（RDP 严禁公网暴露）、`8080`（Web）、`8443` / `8444`（HTTPS-Alt）。
- **只读巡检采集项**：OS、Kernel、Arch、内存、根分区余量、拥塞控制算法（`tcp_congestion_control`）、`default_qdisc`、`tcp_wmem`、防火墙状态、`frps-rdp` 安装/活跃态、已有 `frps` 路径与版本、监听端口（`ss -tulpn`）及关键在运行服务名。
