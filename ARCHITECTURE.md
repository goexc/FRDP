# FRDP 技术架构与协议决策说明

本文档汇总 FRDP 项目的整体技术架构、所采用的远程连接与传输协议栈、各子系统的实现机制，以及系统在不同网络与配置条件下**如何自动决定并切换协议**。

---

## 一、整体架构总览

FRDP 采用 **“纯原生桌面壳 + 嵌入 FRP 的 Go 核心引擎 + 隔离部署的公网信令/STUN/中转节点 + Windows 原生 RDP”** 架构：

- **绝不自研远程桌面协议或画面渲染器**：被控端复用 Windows 原生 `TermService`（`127.0.0.1:3389`），主控端拉起系统原生 `mstsc.exe`。
- **绝不公网裸暴露 3389**：所有远程桌面流量均经由加密穿透隧道（`xtcp` P2P 优先 + `stcp` 加密中转自动回退）仅转发至被控端本地回环 `127.0.0.1:3389`。
- **一体化原生双端**：主控端与被控端集成在同一套 **C# / .NET 10 WPF（Fluent Light）+ Go 1.27 (`frdp-engine.exe`)** 应用中，无 Electron / WebView2 依赖。

```mermaid
flowchart LR
    subgraph Controller["主控端 Windows"]
        UI["FRDP.exe (.NET 10 WPF)"]
        ENG_V["frdp-engine.exe visitor\n(嵌入 FRP v0.72.0 · Win32 JobObject)"]
        MSTSC["原生 mstsc.exe"]
        UI -->|"stdin JSON / stdout NDJSON"| ENG_V
        MSTSC -->|"RDP over 127.27.x.y:23400-38399"| ENG_V
    end

    subgraph Relay["公网 Linux 中转节点"]
        FRPS["frps-rdp.service (账户 frp-rdp)\nTCP/QUIC :7100 (强制 TLS + ECDSA CA + Wire v2)"]
        STUN["frdp-stun.service (独享隔离 · 账户 frp-rdp)\n双端口 UDP :7101 / :7102"]
    end

    subgraph Controlled["被控端 Windows"]
        SVC["FRDPHostService\n(C:\\ProgramData\\FRDP\\frdp-engine.exe)"]
        RDP["Windows TermService\n127.0.0.1:3389 (H.264/AVC)"]
        SVC -->|"仅转发本地回环"| RDP
    end

    ENG_V <-->|"控制信令 & stcp 回退中转 (QUIC/TCP + TLS)"| FRPS
    SVC <-->|"控制信令 & stcp 回退中转 (QUIC/TCP + TLS)"| FRPS
    ENG_V -.->|"NAT 探测 (STUN 两步)"| STUN
    SVC -.->|"NAT 探测 (STUN 两步)"| STUN
    ENG_V <==>|"优先通道: xtcp P2P 直连 (QUIC over UDP + TLS)"| SVC
```

### 技术栈与模块划分

| 层次 | 目录 / 组件 | 技术选型 | 核心职责 |
| :--- | :--- | :--- | :--- |
| 桌面 UI 层 | `clients/windows/FrdpApp/` | C# / .NET 10 WPF（Fluent Light，ReadyToRun） | 远程连接、一键部署向导、托盘单实例、凭据与配置持久化（DPAPI）、原生 `mstsc.exe` 唤起、被控提醒与离线升级 |
| 核心引擎层 | `core/cmd/frdp-engine/` | Go 1.27（静态单文件 `frdp-engine.exe`） | CLI 子命令路由、stdin JSON / stdout NDJSON 通信、全局日志密钥脱敏 |
| 穿透隧道层 | `core/internal/tunnel/` | 嵌入 `github.com/fatedier/frp v0.72.0` | 纯内存构建 `xtcp` + `stcp` 客户端与访客配置、FRP 日志状态机拦截 |
| 公网部署层 | `core/internal/deploy/` | `golang.org/x/crypto/ssh` + `pkg/sftp` + `golib/net/stun` | SSH/TOFU 指纹校验、只读巡检、三级 `frps` 获取、自建 Python 3 STUN 部署、外网三项连通性探测与干净卸载 |
| 被控宿主层 | `core/internal/hostsvc/` & `core/internal/winrdp/` | Win32 SCM / WTS / 注册表 / DPAPI / `icacls` | `FRDPHostService` 系统服务、休眠唤醒重连、RDP/NLA/H.264 策略配置、入站远控感知与动态 `LegalNotice` |
| 分享与升级 | `core/internal/sharecode/` & `core/internal/selfupdate/` | Argon2id + AES-256-GCM / 独立升级进程 | `frdp://v1.` 加密连接码编解码、离线 ZIP 校验覆盖与失败自动回滚 |

---

## 二、采用的远程连接与辅助协议栈

FRDP 将远程桌面会话按职责拆分为 **6 类协同协议**，各层独立加密、互不耦合：

| 协议层 | 采用协议 | 承载传输 | 加密与鉴权 | 代码位置 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 远程桌面应用层** | **Windows 原生 RDP**（含 H.264/AVC 硬件编码、可选 AVC 444） | 本地回环 TCP（主控 `127.27.x.y:23400–38399` → 被控 `127.0.0.1:3389`） | CredSSP/NLA 或 TLS 协商 + Windows 账户认证 | `clients/windows/FrdpApp/Services/RdpLauncher.cs`、`core/internal/winrdp/` |
| **2. 穿透控制平面** | **FRP v0.72.0 控制协议（强制 Wire v2）** | **QUIC (UDP, 默认优先)** 或 **TCP (方案 A 运行期自动无感回退)**，默认端口 `7100` | **强制 TLS + 每中转独立 ECDSA P-256 CA 纯内存强校验（`InsecureSkipVerify=false`）** + Wire v2 AEAD + 256-bit `AuthToken` | `core/internal/tunnel/connector.go`、`core/internal/tunnel/host.go`、`core/internal/tunnel/visitor.go`、`core/internal/deploy/cert.go` |
| **3. NAT 探测协议** | **STUN (RFC 5389 / RFC 5780 / RFC 3489)** | UDP 双端口（FRDP 独享自建默认 `7101/7102`，运行期不可达时自动回退 `stun.miwifi.com:3478`） | 无状态纯 Binding 请求，严格报文校验、单源 IP 令牌桶限速防 UDP 反射、无 TURN 中继 | `core/internal/deploy/stun.go` |
| **4. P2P 直连数据平面** | **FRP `xtcp` (P2P)** | **QUIC over UDP**（UDP 打洞直连后建立多路复用会话） | QUIC 内置 TLS + `SecretKey` 双向签名鉴权 + `UseEncryption=true`（关闭重复压缩） | `core/internal/tunnel/visitor.go`、`core/internal/tunnel/host.go` |
| **5. 加密中转数据平面** | **FRP `stcp` (Relay)** | 复用公网中转节点 TCP / QUIC 通道 | 传输层 TLS + 端到端 `UseEncryption=true` + `SecretKey` 鉴权（中转机仅转发密文） | `core/internal/tunnel/visitor.go`、`core/internal/tunnel/host.go` |
| **6. 运维与分享协议** | **SSH/SFTP**、**`frdp://v1.` 连接码**、**NDJSON IPC** | SSH TCP 22 / 文本分享码 / 匿名管道 stdin+stdout | SSH TOFU SHA-256 指纹钉住；分享码采用 `zlib` + Argon2id (`t=3, 64MiB, p=4`) + AES-256-GCM (带 AAD) | `core/internal/deploy/ssh.go`、`core/internal/sharecode/sharecode.go`、`core/internal/schema/schema.go` |

> **为什么所有隧道都强制关闭压缩（`UseCompression = false`）？**  
> Windows RDP 已在应用层开启 H.264/AVC 视频流硬件编码及自身 RDP 压缩；在隧道层做二次压缩几乎无法降低流量，反而显著增加延迟与 CPU 开销。

---

## 三、核心决策机制：何种情况下采用何种协议

系统在运行期存在 **四处关键协议/路径决策点**，全部遵循 **“低延迟优先、异常自动无感回退、安全底线不可降级”** 原则。

### 决策 1：控制平面传输协议（QUIC vs TCP，方案 A 运行期回退 + 零安全降级）

1. **公网中转部署完成时并行实测**（`core/internal/deploy/deployer.go` → `ProbeRelay`）：
   - 引擎并行从本机分别使用 `tcp`、`quic` 和 `STUN` 向公网中转节点发起**真实 FRP TLS（强校验固定 ECDSA CA）+ Wire v2 + Token 登录握手**，且不污染全局日志。
   - **选择规则**：
     - `QUIC` 可达（无论 TCP 通不通）→ 选用 **`quic`**（连接与弱网重连更快，无 TCP 队头阻塞）；
     - `QUIC` 不通但 `TCP` 通（常见于云安全组漏放 UDP 端口或运营商限制 UDP）→ 自动切换为 **`tcp`**；
     - 两者均不通 → 提示用户在云厂商安全组放行 `bindPort/tcp` 与 `bindPort/udp`。
2. **方案 A 运行期透明回退（不篡改持久化配置）**：
   - 被控端（`RunHostWithHooks`）与访客端（`RunVisitor`）在 `QUIC` 控制面拨号/握手失败，或在线期间 QUIC 断线持续超时（主控 18s / 被控 20s）时，**仅在当前会话内透明回退至 `TCP + TLS`**，绝不回写修改 `host.dat` / `profiles.json`，待下次连接或网络恢复后继续优先 `QUIC`。
   - **安全底线不可降级（FRDP v2.0+）**：若失败原因为 **Token 认证失败、TLS CA 证书不匹配、缺少 CA 或服务端不支持 Wire v2**，立即中止并明确报错，**绝不**绕过证书校验（已彻底移除 `InsecureSkipVerify` 与 Wire v1 兼容回退）。

---

### 决策 2：数据平面通道（`xtcp` P2P 直连 vs `stcp` 公网加密中转）

这是 FRDP 最核心的自动切换机制，由 **FRP 内存双访客编排 + 4 秒预热窗口 + 5 秒回退阈值 + 90 秒后台重探测** 协同完成：

```mermaid
flowchart TD
    Start["用户点击「连接远程桌面」"] --> CheckForce{"是否勾选\n「强制加密中转」?"}
    CheckForce -- "是 (ForceRelayOnly=true)" --> OnlySTCP["仅注册单条 stcp 访客\n直连公网加密中转"]
    OnlySTCP --> LaunchRelay["150ms 后拉起 mstsc.exe\n徽标: 加密中转 · 已加密"]

    CheckForce -- "否 (默认智能模式)" --> DualReg["内存同时注册双访客:\n• 入口 xtcp (绑定 127.27.x.y:port, FallbackTo=stcp, 5000ms)\n• 内部 stcp (BindPort=-1, 仅接收回退转交)"]
    DualReg --> Login["登录公网中转 (QUIC/TCP + TLS)\nLogHook 发射 state=ready"]
    Login --> Prewarm["后台立即启动首轮 makeNatHole()\nUI 等待最多 4 秒预热 (PrewarmP2PDelayMs=4000)"]

    Prewarm --> Step1["① PreCheck (5s)\n确认远端 xtcp 代理在线"]
    Step1 --> Step2["② 本机 STUN 两步探测 (每步 3s)\n主端口 -> OTHER-ADDRESS 副端口\n识别 EasyNAT / HardNAT"]
    Step2 --> Step3["③ ExchangeInfo (5s)\n经 frps 通知被控端做 STUN 探测\nfrps Analyzer 按双方 NAT 匹配 Mode 0–4"]
    Step3 --> Step4["④ MakeHole (UDP 双向打洞)\n成功后初始化 QUIC 直连会话"]

    Step4 -- "4秒预热内成功" --> DirectP2P["LogHook 发射 state=p2p_xtcp\n立即拉起 mstsc.exe\n徽标: P2P 直连 · 低延迟"]
    Prewarm -- "4秒预热到期仍未就绪" --> LaunchWait["自动拉起 mstsc.exe 连入本地回环\nXTCPVisitor.handleConn 最长等待 5 秒 (FallbackTimeoutMs)"]

    LaunchWait --> Race{"5秒内 P2P 隧道\n是否就绪?"}
    Race -- "是" --> DirectP2P
    Race -- "否 (open tunnel timeout)" --> Transfer["TransferConn 无缝转交内部 stcp 访客\nLogHook 发射 state=relay_stcp\n徽标: 加密中转 · 已加密"]

    Transfer --> KeepAlive["keepTunnelOpenWorker 每 90 秒\n在后台继续尝试 P2P 打洞"]
    KeepAlive -- "后台打洞成功且 mstsc 运行中" --> UpgradeHint["不中断当前桌面\n徽标切为: 中转中 · 可切 P2P\n点击「再次打开桌面」即切换至 P2P"]
```

#### FRP 服务端打洞策略自动选择（`Mode 0–4`）

当双方完成 STUN 两步探测并把各自外部映射地址上报到 `frps` 后，FRP 内置的 `nathole.Analyzer`（基于双方 NAT 类型与端口变化规律）自动决策具体打洞方式，并按历史成功率动态打分：

| 双方 NAT 组合 | 自动选用的打洞模式 | 策略说明 |
| :--- | :--- | :--- |
| **双端 `EasyNAT`**（含一端公网 IP） | **Mode 0** | 简单低 TTL 探测（TTL=7/4 或无 TTL 组合，公网端优先作 `receiver`），成功率最高、耗时通常 `< 200ms` |
| **一端 `EasyNAT` + 一端规律端口变化 `HardNAT`**（端口差 `1–5`） | **Mode 1**（回退 Mode 2 / 0） | `HardNAT` 作为 `sender`，`EasyNAT` 向预测端口范围（最多 10 个端口）发低 TTL 开洞包 |
| **一端 `EasyNAT` + 一端随机端口变化 `HardNAT`** | **Mode 2**（回退 Mode 1 / 0） | `HardNAT` 监听 256 个随机端口（生日悖论概率碰撞），`EasyNAT` 向 1000 个随机端口发送探测包 |
| **双端规律端口变化 `HardNAT`** | **Mode 3**（回退 Mode 4） | 双方互相向对方预测的端口小范围发送探测包 |
| **一端规律 + 一端随机 `HardNAT`** | **Mode 4** | 随机端监听 256 个端口，规律端向随机端口与小范围端口发包 |
| **双端完全随机对称 NAT / UDP 被封 / STUN 失败** | **打洞失败 → 自动回退 `stcp`** | 超过 `FallbackTimeoutMs`（默认 `5000ms`）即无缝转交加密中转，保证 100% 可连通 |

#### 不同场景下的最终协议对照表

| 实际网络 / 配置场景 | 最终采用的协议路径 | 判定依据与表现 |
| :--- | :--- | :--- |
| 常规家庭/办公宽带（至少一端 `EasyNAT`），STUN 通畅且无分路 | **`xtcp` (QUIC P2P 直连)** | 4 秒预热内或 5 秒内完成 `MakeHole`，零中转流量消耗，端到端直连最低延迟 |
| 用户主动勾选「强制加密中转」 | **`stcp` (公网 TLS 加密中转)** | 不注册 `xtcp`，不发 STUN，150ms 内直连中转拉起桌面 |
| STUN 服务器超时 / 丢包（单步 3 秒零重传）或对端 STUN 不可达 | **`stcp` (自动回退)** | `nathole prepare` 或 `ExchangeInfo` (5s) 失败，触发 `open tunnel timeout` 转交 `stcp` |
| 运营商完全阻断 UDP 或双端严格随机对称 NAT | **`stcp` (自动回退)** | `MakeHole` 超时后自动转交 `stcp`；若 QUIC 控制面也受阻，控制面切为 `tcp` |
| 初始因瞬时抖动落入 `stcp`，随后后台重探测成功 | **当前会话保持 `stcp` + 提示可切 `xtcp`** | 避免粗暴断线打断用户操作，点击「再次打开桌面」的新 `mstsc.exe` 会直接复用后台就绪的 P2P 隧道 |

---

### 决策 3：STUN 服务端选择（FRDP 独享自建双端口 STUN vs 公共 STUN）

1. **隔离独享自建（`frdp-stun.service`）**：
   - 在「本机与部署」点击「一键部署中转与 STUN」时，部署器先只读巡检目标 Linux 服务器：
     - 若检测到 `python3`、可解析公网 IPv4 且两个 UDP 端口（默认 `7101`/`7102`，紧随 `bindPort` 并自动跳过保留端口）无其他业务占用 → 在同一隔离账户 `frp-rdp` 与目录 `/opt/frp-rdp` 下部署 `/opt/frp-rdp/frdp-stun.py` 与硬化单元 `frdp-stun.service`，校验 `--self-test` 后启动，并将中转配置的 `StunServer` 设为 `<公网地址>:<stunPort>`。
     - 若目标机精简未安装 `python3` 或无 IPv4 地址 → **不阻断 `frps-rdp` 部署**，告警并自动回退至公共 STUN（`stun.miwifi.com:3478`）。
     - 若运行期自建 STUN 暂时不可达（如云安全组尚未放行对应 UDP 端口），主被控引擎自动做 1.2s 探活并在当前会话临时回退公共 STUN 保障 P2P 打洞。
2. **协议兼容性与 UDP 反射防护**：
   - FRP v0.72.0 的 `nathole.Prepare` 要求单次发现至少获得 **2 个映射地址**（`len(addrs) >= 2`），因此 STUN 响应必须携带 `OTHER-ADDRESS` (`0x802c`) 或 `CHANGED-ADDRESS` (`0x0005`)。独享 `frdp-stun.py` 在双 UDP 端口互指对方地址，天然满足该要求。
   - 脚本内置轻量**单源 IP 令牌桶限速**（默认突发 20 包、稳态 5 包/秒、源 IP 表上限 4096 项做定时与 LRU 满载淘汰），防止公网 UDP 反射滥用拖垮中转机出口带宽。
3. **严格隔离卸载**：
   - 卸载 FRDP 中转时对称清理 `frps-rdp.service`、`frdp-stun.service`、`/opt/frp-rdp`、`/etc/frp-rdp`、`frp-rdp` 账户及对应防火墙规则，绝不触碰同机其他项目（如 PhotoGallery）的任何独立服务或端口规则。

---

### 决策 4：Windows RDP 认证层与画质预设选择

1. **NLA 与局域网共享模型自动适配**（`core/internal/winrdp/policy.go`）：
   - 检测注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\forceguest`：
     - **经典模型（`forceguest = 0`）** → 强制开启 NLA（`UserAuthentication = 1`）；
     - **仅来宾局域网共享模型（`forceguest = 1`）** → 自动关闭 NLA（`UserAuthentication = 0`）并确保 `SecurityLayer >= 1`（保留 TLS 协商，同时保留外层 FRP 端到端加密），规避 CredSSP/NTLM 报 `SEC_E_INTERNAL_ERROR (0x80090304)`。
2. **RDP 体验预设**（`clients/windows/FrdpApp/Services/RdpLauncher.cs`）：
   - **`p2p_hq`（默认，适配 P2P 直连）**：32 位色深、`connection type:i:6`（LAN）、开启音频重定向、桌面合成与字体平滑。
   - **`relay_lite`（低带宽中转优化）**：16 位色深、`connection type:i:3`、关闭壁纸/整窗拖动/菜单动画/主题/音频，大幅降低公网中转带宽占用。

---

## 四、关键子系统实现机制

### 1. 纯内存配置注入与日志驱动状态机（`core/internal/tunnel/`）
- **零临时明文文件**：`BuildHostFRPConfigs` 与 `BuildVisitorFRPConfigs` 通过 FRP 的 `source.NewConfigSource()` + `ReplaceAll(...)` + `validation.ValidateAllClientConfig(...)` 在纯内存中初始化 `client.Service`，从不生成磁盘 `frpc.toml`。
- **内存上限**：常驻隧道入口固定调用 `debug.SetMemoryLimit(64 * 1024 * 1024)` 控制常驻内存。
- **状态机与脱敏**：`LogHook.Install()` 接管 FRP 内部 `DebugLevel` 日志，按正则识别 `login to server success`、`nathole prepare success`、`establishing nat hole connection successful`、`try to transfer connection to visitor`、`get a new stcp user connection` 等关键节点，实时向 WPF 推送 `connecting → ready → p2p_xtcp / relay_stcp → stopped` 状态事件；所有事件经 `EventEmitter.Redact` 自动屏蔽 `AuthToken`、`SecretKey`、SSH 密码与私钥口令。

### 2. 确定性回环身份与 `mstsc.exe` 托管（`RdpLauncher.cs` & `EngineClient.cs`）
- **确定性回环映射**：基于远端主机代理名计算 `SHA-256("frdp-loopback-v1:" + seed)`，映射为固定本地地址 `127.27.[1..250].[1..250]:[23400..38399]`，使 Windows 凭据管理器（`TERMSRV/<ip>`）、RDP 证书信任与本地设备授权按主机稳定持久化，不会因随机端口每次重输密码。
- **安全临时 `.rdp`**：以 UTF-8 with BOM 写入 `%LocalAppData%\FRDP\tmp\session-<guid>.rdp`，零凭据明文，显式关闭智能卡、WebAuthn、COM/POS、定位与磁盘驱动器重定向，仅按用户偏好开关剪贴板与打印机；拉起 `mstsc.exe` 后 15 秒自动删除临时文件。
- **零孤儿进程与自动收尾**：所有 `frdp-engine.exe` 子进程均绑定 Win32 **Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）**，主程序退出或崩溃由内核立即清理子进程；当跟踪的全部 `mstsc.exe` 窗口关闭后，默认经 15 秒倒计时自动优雅停止访客隧道。

### 3. 被控端系统服务、远控透明化与防护（`core/internal/hostsvc/`）
- **后台持久化服务**：`FRDPHostService` 以 `LocalSystem` 运行 `C:\ProgramData\FRDP\frdp-engine.exe host-service`，配置经 Windows **DPAPI（`LocalMachine`）** 加密存入 `C:\ProgramData\FRDP\host.dat`，配合严格 NTFS ACL（目录 `(OI)(CI)F`，文件仅 `F`）；监听电源 `PBT_APMRESUMESUSPEND` 事件，休眠唤醒自动重连中转机。
- **实时被控感知与审计**：同时监听 WTS 远程会话与 FRP 入站回调（`HandleWorkConnCb` 识别 `stcp` 中转来源，`LogHook` 识别 `xtcp` P2P 来源），将非敏感会话快照写入 `C:\ProgramData\FRDP\public\remote-activity.json`，驱动桌面端告警横幅、托盘红点图标、历史审计日志以及可选的被控期间动态 Windows `LegalNoticeText` 锁屏提示。

### 4. 公网机隔离部署与合规防误报（`core/internal/deploy/`）
- **严格隔离**：公网机独立创建无登录权限系统账户 `frp-rdp`，文件集中于 `/opt/frp-rdp` 与 `/etc/frp-rdp`（`0600`），仅管理独立单元 `frps-rdp.service` 与独享 `frdp-stun.service`，巡检阶段严格拦截异构端口冲突，卸载时仅清理 FRDP 自身隔离资产，绝不触碰同机其他业务与内核 `sysctl`（`fq`+`bbr`）。
- **杀软合规**：Windows 端不编译、不预置任何 Linux `frps` 二进制，改由服务端三级获取（① 只读复用同机兼容版 `frps >= v0.72.0` → ② 目标 Linux 机直接下载官方 Release 或自定义镜像并做 SHA-256 校验 → ③ 用户主动 SFTP 上传离线包）；自建 STUN 采用纯 Python 3 标准库文本脚本通过 SFTP 下发并执行 `--self-test`。Go 编译 `frdp-engine.exe` 保留正常符号表（`-trimpath -tags "frpc,noweb"`，不使用 `-ldflags "-s -w"`）。

---

## 五、相关文档索引

- 项目总览与构建说明：[README.md](README.md)
- Clash Verge (TUN 模式) 配合 FRDP P2P 直连指南：[CLASH_TUN_P2P_GUIDE.md](CLASH_TUN_P2P_GUIDE.md)
- 开发、安全与运维红线规范：[AGENTS.md](AGENTS.md)
