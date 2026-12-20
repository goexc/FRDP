---
name: frdp-wpf-native-ui
description: >-
  Guides developing and refining FRDP's pure native .NET 10 WPF (Fluent Light) desktop
  UI, sidebar navigation, system tray, single-instance lifecycle, Win32 JobObject /
  Credential Manager interop, and native mstsc.exe launching. Use this skill when editing
  XAML/C# under clients/windows/FrdpApp/, adding views or dialogs, or fixing UI layout,
  RDP launch, or tray behavior.
---

# FRDP Windows 原生 WPF UI 与 Win32/`mstsc` 集成规范

本 Skill 规范 `clients/windows/FrdpApp/` 的纯原生桌面实现，确保视觉克制、零 Web 壳依赖、零孤儿进程，并稳定复用 Windows 原生远程桌面与系统凭据缓存。设计令牌与控件样式速查见 [references/ui-tokens-and-patterns.md](./references/ui-tokens-and-patterns.md)。

## 架构定位与硬性约束

1. **纯原生 .NET 10 WPF**：严禁引入 Electron、WebView2 或任何嵌入式浏览器控件；绝不自研 RDP 客户端或渲染器，一律由 `RdpLauncher.LaunchMstsc` 拉起系统原生 `mstsc.exe`。
2. **命名空间冲突防护**：项目同时启用 `<UseWPF>true</UseWPF>` 与 `<UseWindowsForms>true</UseWindowsForms>`（仅用于托盘 `NotifyIcon`）。在 `Views/*.cs` 顶部必须保持显式别名（`Forms = System.Windows.Forms`、`Brush = System.Windows.Media.Brush`、`Clipboard = System.Windows.Clipboard`、`MessageBox = System.Windows.MessageBox`、`OpenFileDialog = Microsoft.Win32.OpenFileDialog`），避免编译二义性。

## Fluent Light UI 与布局防踩坑规范

1. **克制层次与渐进式披露**：
   - 统一复用 `App.xaml` 资源字典中的颜色画刷与样式（`CardBorder`、`PrimaryButton`、`SecondaryButton`、`GhostButton`、`DangerSoftButton`、`NavButton`、`NavSubtleButton`），不要在局部 XAML 中硬编码冲突色值；
   - 每屏仅保留**唯一清晰主按钮**（`PrimaryButton`）；低频运维参数（如强制中转、STUN、自定义限速、手动展开连接信息）收入默认折叠的 `Expander` 或只读信息抽屉；
   - 图标统一使用 `Segoe MDL2 Assets` 字体码点，字体族保持 `Microsoft YaHei UI, Segoe UI`；
   - **严禁内容区文字模糊（WPF 渲染硬红线）**：
     - **绝不在包裹文字的 `Border`/`Panel`（如 `CardBorder`）上直接挂载 `DropShadowEffect` / `UIElement.Effect`**（WPF 会把整棵子树光栅化到离屏位图并强制关闭 ClearType，导致标题栏清晰而卡片内容发虚）；
     - 新增或修改任何 `Window`/弹窗都必须显式挂载 `Style="{StaticResource AppWindowStyle}"`（因为 WPF 隐式 `TargetType="Window"` 不作用于派生窗口类），确保 `UseLayoutRounding="True"`、`SnapsToDevicePixels="True"`、`TextOptions.TextFormattingMode="Display"`、`TextOptions.TextRenderingMode="ClearType"`、`RenderOptions.ClearTypeHint="Enabled"` 与 `BgCanvas` 全部生效；
     - 保持 `app.manifest` 中 `PerMonitorV2` DPI 感知声明完整。
2. **侧边栏导航严格互斥（防页面叠层）**：
   - 所有导航 `RadioButton` 必须共用 `GroupName="MainNav"`；
   - `OnNavChanged` 必须通过 `ReferenceEquals(sender, NavXxx)` 显式设置全部页面的 `Visibility`（`Visible` / `Collapsed`），新增页面时同步补充空值保护与互斥切换。
3. **窄窗口防重叠（`MinWidth="940"`）**：
   - 卡片头部左右并排元素（标题 + 状态胶囊/操作按钮）**禁止**仅靠 `Grid` 同格左右对齐叠加；必须显式声明 `<Grid.ColumnDefinitions>`（`*` / 间距 / `Auto`），并在左侧 `TextBlock` 添加 `TextTrimming="CharacterEllipsis"`。
4. **敏感信息默认脱敏**：
   - 卡片与抽屉中的 `AuthToken` / `SecretKey` 默认掩码展示，仅在用户主动点击「显示密钥」后按需展示，且切换选中主机时立即重置为隐藏态。

## Win32 原生集成与 `mstsc.exe` 不变量

1. **确定性回环地址与凭据持久化**：
   - 访客隧道必须调用 `RdpLauncher.ComputeDeterministicLoopback(host)`（基于 `xtcpProxyName` 的 SHA-256 映射到 `127.27.x.y:23400-38399`），确保同一远端主机在 Windows 凭据管理器（`TERMSRV/<ip>`）、RDP 证书信任与本地设备授权中保持稳定身份；
   - 拉起 `mstsc.exe` 前，通过 `WindowsCredentialHelper.TryGetSavedRdpUsername`（只读 `advapi32.dll CredReadW`，绝不读取或暴露密码）匹配已有凭据用户名，避免 `.rdp` 中 `username:s:` 与缓存凭据冲突导致重复弹窗。
2. **临时 `.rdp` 文件安全规范**：
   - 写入 `%LocalAppData%\FRDP\tmp\session-<guid>.rdp` 时**必须使用 UTF-8 with BOM**（`new UTF8Encoding(true)`，`mstsc.exe` 识别 Unicode 所需）；
   - 文件内**零密码、零 Token、零 SecretKey**；显式禁用高风险设备重定向（`redirectsmartcards:i:0`、`redirectwebauthn:i:0`、`redirectcomports:i:0`、`redirectposdevices:i:0`、`redirectlocation:i:0`、`drivestoredirect:s:`），仅按偏好开关剪贴板与打印机；
   - 区分 `p2p_hq`（32-bit / LAN `connection type:i:6` / 音频开启）与 `relay_lite`（16-bit / `connection type:i:3` / 精简特效）两套预设；启动后 15 秒异步清理临时 `.rdp` 文件。
3. **进程托管与异步会话隔离**：
   - 所有通过 `EngineClient` 启动的子进程均加入 `JobObject`（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）；
   - 隧道事件回调（`OnVisitorEvent` / `OnVisitorExited` / 预热与自动断开计时器）必须校验单调递增的 `_tunnelSessionId`，丢弃旧会话的迟到事件；
   - 保持 4 秒 P2P 预热（`PrewarmP2PDelayMs = 4000`）：若已回退 `stcp` 且 `mstsc` 已打开期间后台 P2P 打洞成功，仅切换徽标为「中转中 · 可切 P2P」提示点击「再次打开桌面」，不强行中断当前桌面。
4. **单实例、托盘与开机自启**：
   - `App.xaml.cs` 通过 `Local\FRDP_Desktop_SingleInstance_Mutex_v1` + `Local\FRDP_Desktop_Activate_Event_v1` 唤醒已有托盘实例；
   - `AutoStartHelper` 写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`（免管理员权限），勾选静默启动时附加 `--minimized`；
   - 真正退出（托盘「退出 FRDP」、提权重启、系统注销 `SessionEnding`）前必须调用 `PrepareForceExit()`，并在 `OnWindowClosing` 完整释放 `_engine` 与 `_trayIcon`。

## 验证方法

1. 修改 XAML 或 C# 后运行 `scripts/build.ps1` 验证编译、ReadyToRun 发布与自动启动；
2. 人工或自动化核查：
   - 窗口缩至最小尺寸（`940 × 600`）切换 4 个侧边栏页面，确认无页面叠层、无卡片头部文字重叠；
   - 关闭窗口最小化到托盘后再次运行 `FRDP.exe`，确认单实例唤醒主窗口且进程数为 1；
   - 退出 `FRDP.exe` 后确认任务管理器无残留 `frdp-engine.exe` 访客子进程（`FRDPHostService` 的系统服务进程除外）。
