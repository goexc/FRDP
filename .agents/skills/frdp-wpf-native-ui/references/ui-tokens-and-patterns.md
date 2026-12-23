# FRDP WPF Fluent Light Design Tokens & Interop Patterns

## 颜色与语义画刷（定义于 `clients/windows/FrdpApp/App.xaml`）

| 类别 | Resource Key | Hex | 用途 |
| :--- | :--- | :--- | :--- |
| 表面 | `BgCanvas` / `BgSidebar` / `BgCard` / `BgSurfaceSubtle` | `#F5F7FA` / `#FFFFFF` / `#FFFFFF` / `#F8FAFC` | 画布、侧边栏、卡片、次级底色 |
| 边框 | `BorderSubtle` / `BorderInput` / `BorderFocus` | `#E2E8F0` / `#CBD5E1` / `#2563EB` | 卡片描边、输入框常态与聚焦态 |
| 文字 | `TextPrimary` / `TextSecondary` / `TextMuted` | `#0F172A` / `#64748B` / `#94A3B8` | 主标题、说明文字、弱辅助信息 |
| 品牌 | `BrandPrimary` / `BrandHover` / `BrandPressed` / `BrandSoftBg` / `BrandSoftBorder` / `BrandDarkText` | `#2563EB` / `#1D4ED8` / `#1E40AF` / `#EFF6FF` / `#BFDBFE` / `#1E3A8A` | 主按钮（悬停/按下）、导航激活态、连接中与品牌提示 |
| 成功 | `SuccessText` / `SuccessBg` / `SuccessBorder` | `#047857` / `#ECFDF5` / `#A7F3D0` | P2P 直连、RDP/服务就绪胶囊 |
| 警告 | `WarningText` / `WarningBg` / `WarningBorder` | `#B45309` / `#FFFBEB` / `#FDE68A` | STCP 中转、可切 P2P、TUN 代理提示 |
| 危险 | `DangerText` / `DangerBg` / `DangerBorder` | `#DC2626` / `#FEF2F2` / `#FECACA` | 断开/删除柔和危险按钮、错误态 |
| 中性 | `NeutralPillBg` | `#F1F5F9` | 未连接/未开启胶囊背景 |

## 常用组件样式

- **窗口基础样式**：所有 `Window` 派生类必须显式应用 `Style="{StaticResource AppWindowStyle}"`（统一 `BgCanvas`、`Microsoft YaHei UI, Segoe UI`、`UseLayoutRounding`、`Display` + `ClearType` 锐利文字渲染）
- **卡片容器**：`Style="{StaticResource CardBorder}"`（`CornerRadius="10"`，`Padding="20"`，纯白 `#FFFFFF` + 1px `#E2E8F0` 描边，**绝不附加 `DropShadowEffect`** 以免破坏 ClearType）
- **标题层级**：`PageTitle`（20px Bold）、`PageSubtitle`（12.5px）、`CardTitle`（15px SemiBold）、`FieldLabel`（12px Medium）
- **按钮层级**：`PrimaryButton`（唯一主操作）、`SecondaryButton`（次操作）、`GhostButton`（轻量文字操作）、`DangerSoftButton`（非刺眼柔和危险操作），全部含 `IsMouseOver` / `IsPressed` / `IsKeyboardFocused` 反馈。
- **进度条样式**：全局 `ProgressBar` 统一使用品牌蓝圆角样式（`BrandPrimary` 填充 + `BorderSubtle` 轨道，绝不回退经典 Windows 绿条）。
- **侧边栏导航**：核心任务用 `NavButton`（`NavConnect`、`NavSetup`），底部弱导航用 `NavSubtleButton`（`NavSettings`、`NavLogs`），全部共用 `GroupName="MainNav"`。

## 窄窗口卡片头部标准模板

```xml
<Grid Margin="0,0,0,8">
    <Grid.ColumnDefinitions>
        <ColumnDefinition Width="*"/>
        <ColumnDefinition Width="12"/>
        <ColumnDefinition Width="Auto"/>
    </Grid.ColumnDefinitions>
    <StackPanel Grid.Column="0">
        <TextBlock Text="..." Style="{StaticResource CardTitle}" TextTrimming="CharacterEllipsis"/>
        <TextBlock Text="..." Foreground="{StaticResource TextSecondary}" TextTrimming="CharacterEllipsis"/>
    </StackPanel>
    <Border Grid.Column="2" HorizontalAlignment="Right" VerticalAlignment="Top"
            Background="{StaticResource NeutralPillBg}" CornerRadius="14" Padding="12,5">
        <TextBlock Text="状态" FontSize="12" FontWeight="SemiBold"/>
    </Border>
</Grid>
```

## 视图与弹窗清单

- `Views/MainWindow.xaml`：四页单窗体工作区（`PageConnect` 远程连接默认首页含搜索/活跃状态指示/双击与右键菜单、`PageSetup` 本机与部署、`PageSettings` 设置与离线升级、`PageLogs` 批处理分级过滤日志）。
- `Views/ShareCodeDialog.xaml`：加密连接码（`frdp://v1.`）生成与解密导入（支持自动识别剪贴板连接码、一键粘贴、隐私防泄漏复制与 `Enter`/`Esc`）。
- `Views/AddHostDialog.xaml`：手动新增/编辑远程主机配置（默认掩码敏感凭据、响应式高度适配高 DPI、`Enter`/`Esc`）。
- `Views/HostKeyDialog.xaml`：SSH 首次连接（ExitCode `10`）SHA-256 主机指纹人工核验确认框。
- `Views/HostConfigAlertDialog.xaml`：注册表/TermService 实时监控发现本机 RDP/NLA/forceguest 冲突时的引导修复弹窗。
- `Views/TelemetryPromptDialog.xaml`：版本更新后的统一排障模式 opt-in 选择弹窗。

## Win32 P/Invoke 清单

| 类 | Win32 API | 用途与安全边界 |
| :--- | :--- | :--- |
| `Native/JobObject.cs` | `CreateJobObjectW`, `SetInformationJobObject`, `AssignProcessToJobObject` | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 防孤儿引擎进程 |
| `Native/DpapiCrypto.cs` | `CryptProtectData`, `CryptUnprotectData` (`crypt32.dll`) | `ProfileStore` 以 `CurrentUser` 加密 `%LocalAppData%\FRDP\profiles.dat`（释放前清零明文堆） |
| `Native/WindowsCredentialHelper.cs` | `CredReadW`, `CredFree` (`advapi32.dll`) | 仅读取 `TERMSRV/<ip>` 的 `UserName`，绝不读取 `CredentialBlob` |
| `Native/ClipboardHelper.cs` | `OpenClipboard`, `SetClipboardData`, `RegisterClipboardFormatW`, `GetClipboardSequenceNumber` | 复制 Token/密钥/连接码时注入 Windows 隐私剪贴板格式（禁历史/云同步）并 45s 校验序号自动清空 |
| `Native/HostConfigWatcher.cs` | `RegNotifyChangeKeyValue`, `OpenSCManagerW`, `QueryServiceStatus` | 免管理员实时监听 LSA/RDP 注册表变更与 `TermService` 状态 |
| `Native/TcpConnectionHelper.cs` | `GetExtendedTcpTable` (`iphlpapi.dll`) | 安全边界校验后探测活跃 `mstsc.exe` 与本地回环隧道的 TCP 会话归属 |
| `Native/WtsSessionMonitor.cs` | `WTSRegisterSessionNotification`, `WTSEnumerateSessionsW`, `WTSQuerySessionInformationW` | 实时感知本机被控状态与本地控制台解锁/接管事件 |
