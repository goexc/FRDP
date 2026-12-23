using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Drawing;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using FrdpApp.Models;
using FrdpApp.Native;
using FrdpApp.Services;
using Forms = System.Windows.Forms;
using Brush = System.Windows.Media.Brush;
using MessageBox = System.Windows.MessageBox;

namespace FrdpApp.Views;

/// <summary>
/// Core window shell, navigation, lifecycle, persisted store coordination, and shared UI primitives.
/// Domain-specific logic is split cleanly across:
/// - MainWindow.Connect.cs (remote host list, multi-host concurrent TunnelSessionManager binding)
/// - MainWindow.RelayDeploy.cs (public Linux relay SSH deploy / inspect / probe / undeploy)
/// - MainWindow.HostSetup.cs (local Windows RDP/service setup, HostConfigWatcher, RemoteActivityMonitor)
/// - MainWindow.SettingsAndUpdate.cs (preferences, autostart, unified telemetry, UpgradeCoordinator UI)
/// - MainWindow.TrayAndLogs.cs (system tray multi-session menu, buffered log stream)
/// </summary>
public partial class MainWindow : Window
{
    private static readonly SolidColorBrush DotNeutral = CreateFrozenBrush("#94A3B8");
    private static readonly SolidColorBrush DotBrand = CreateFrozenBrush("#2563EB");
    private static readonly SolidColorBrush DotSuccess = CreateFrozenBrush("#059669");
    private static readonly SolidColorBrush DotWarning = CreateFrozenBrush("#D97706");
    private static readonly SolidColorBrush DotDanger = CreateFrozenBrush("#DC2626");
    private static readonly SolidColorBrush BrandBorderSoft = CreateFrozenBrush("#BFDBFE");
    private static readonly SolidColorBrush BrandHeadingDark = CreateFrozenBrush("#1E3A8A");
    private static readonly SolidColorBrush BrandHintDark = CreateFrozenBrush("#1D4ED8");

    private static SolidColorBrush CreateFrozenBrush(string hex)
    {
        var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
        b.Freeze();
        return b;
    }

    private static Brush ResolveDotBrush(string dotKey) => dotKey switch
    {
        "brand" => DotBrand,
        "success" => DotSuccess,
        "warning" => DotWarning,
        "danger" => DotDanger,
        _ => DotNeutral
    };

    private enum HostConfigIssue
    {
        None,
        ForceGuestNlaConflict,
        RdpDisabled,
        ClassicNlaDisabled
    }

    private enum TrayBalloonAction
    {
        None,
        OpenSetup,
        OpenRemoteActivity
    }

    // Core services & stores
    private readonly ProfileStore _store = new();
    private readonly EngineClient _engine = new();
    private readonly HostConfigWatcher _hostConfigWatcher = new();
    private readonly TunnelSessionManager _sessions;
    private readonly UpgradeCoordinator _upgrade = new();
    private AppStoreData _data = new();

    // Collections & shared selection state
    private readonly ObservableCollection<RelayServerInfo> _relays = [];
    private readonly ObservableCollection<HostConnectionInfo> _hosts = [];
    private RelayServerInfo? _activeRelayInfo;
    private HostConnectionInfo? _localHostInfo;
    private bool _showHostSecret;
    private bool _showSelectedHostSecret;
    private bool _editingRelayForm;
    private bool _syncingHostSelection;
    private bool _hostFormInitialized;
    private string _pinnedSshHost = string.Empty;
    private string _pinnedSshFingerprint = string.Empty;
    private string _hostSearchQuery = string.Empty;
    private bool _localTunProxyDetected;
    private bool _syncingDeployTelemetryUi;
    private bool _telemetryPromptDeferred;
    private bool _telemetryPromptOpen;
    private CancellationTokenSource? _deployOpCts;

    // Host configuration monitoring & remote-control awareness state
    private bool _hostConfigMutationInProgress;
    private bool _hostAlertDialogOpen;
    private HostConfigIssue _currentHostConfigIssue = HostConfigIssue.None;
    private HostConfigIssue _lastPromptedHostIssue = HostConfigIssue.None;
    private TrayBalloonAction _balloonAction = TrayBalloonAction.None;
    private RemoteActivityMonitor? _remoteMonitor;
    private RemoteActivityState _remoteState = new();
    private bool _hostServiceInstalled;
    private bool _hostServiceRunning;
    private bool _syncingLegalNoticeUi;
    private bool _lastLoggedControlledState;
    private string _lastLoggedControlledKey = string.Empty;

    // Tray & window lifecycle state
    private Forms.NotifyIcon? _trayIcon;
    private Forms.ToolStripMenuItem? _trayRemoteStatusItem;
    private Forms.ToolStripMenuItem? _trayQuickConnectMenu;
    private Forms.ToolStripMenuItem? _trayActiveSessionsMenu;
    private Forms.ToolStripMenuItem? _traySwitchP2PItem;
    private Forms.ToolStripMenuItem? _trayDisconnectItem;
    private Forms.ToolStripMenuItem? _trayCancelUpgradeItem;
    private Icon? _trayAppIcon;
    private Icon? _trayRemoteAlertIcon;
    private bool _trayShowingRemoteAlert;
    private Font? _trayBoldFont;
    private bool _forceExit;
    private bool _trayHintShown;
    private bool _loadingSettings = true;
    private string _lastTrayBaseTip = "FRDP · 主动连接：未连接";

    // Version, upgrade timer & UI timers
    private string _currentEngineVersion = GetAssemblyVersionString();
    private string _currentFrpVersion = string.Empty;
    private DispatcherTimer? _upgradeTimer;
    private string _lastCountdownTrayKey = string.Empty;
    private DispatcherTimer? _secretAutoHideTimer;

    // Buffered log viewer state
    private readonly List<(string Level, string Line)> _logBuffer = [];
    private readonly List<(string Level, string Line)> _pendingLogLines = [];
    private DispatcherTimer? _logFlushTimer;
    private const int MaxLogBufferLines = 1500;

    private static string GetAssemblyVersionString()
    {
        var v = typeof(MainWindow).Assembly.GetName().Version;
        return v is null ? "0.0.0" : $"{v.Major}.{v.Minor}.{Math.Max(v.Build, 0)}";
    }

    public MainWindow()
    {
        _sessions = new TunnelSessionManager(
            _engine,
            RunOnUi,
            ResolveEffectiveRdpPreset,
            GetTunnelLaunchPreferences);
        _sessions.SessionUpdated += OnTunnelSessionUpdated;
        _sessions.ActiveSessionsChanged += OnActiveSessionsChanged;
        _sessions.LogEmitted += AppendLog;

        InitializeComponent();
        TxtPillUpgradeState.Text = $"当前 v{_currentEngineVersion}";
        InitializeTrayIcon();
        if (App.StartMinimized)
        {
            ShowInTaskbar = false;
            WindowState = WindowState.Minimized;
        }
        Loaded += OnWindowLoaded;
    }

    private void RunOnUi(Action action)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        if (Dispatcher.CheckAccess())
        {
            action();
            return;
        }
        try
        {
            Dispatcher.BeginInvoke(action);
        }
        catch { }
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            if (App.StartMinimized)
            {
                Hide();
                ShowInTaskbar = false;
            }
            SelfUpdateService.CleanupStaleArtifacts();
            UpdateAdminIndicator();
            LoadPersistedData();
            LoadSettingsUi();
            StartRemoteActivityMonitor();
            try { await CheckEngineVersionAsync(); } catch (Exception ex) { AppendLog("warn", $"检查引擎版本异常: {ex.Message}"); }
            try { await RefreshLocalHostStatusAsync(allowConflictPrompt: !App.PendingAutoFixHostRdp); } catch (Exception ex) { AppendLog("warn", $"刷新本机状态异常: {ex.Message}"); }
            StartHostConfigWatcher();
            CheckAndNotifyAwayRemoteSessions(_remoteState, wasJustTakenOver: false, takenOverSession: null);
            CheckPostUpgradeStatus();
            try { await ResumePendingUpgradeFromArgsAsync(); } catch (Exception ex) { AppendLog("warn", $"恢复升级参数异常: {ex.Message}"); }
            if (App.PendingAutoFixHostRdp)
            {
                RestoreFromTray();
                SelectSetupSubTab(showRelayTab: false);
                NavSetup.IsChecked = true;
                await FixHostRdpConfigAsync(showSuccessToast: true);
            }
            if (App.PendingSyncHostTelemetry.HasValue)
            {
                RestoreFromTray();
                NavSettings.IsChecked = true;
                await ApplyUnifiedTelemetrySettingAsync(App.PendingSyncHostTelemetry.Value, promptElevationIfNeeded: false, showFeedbackBanner: true);
            }
            else if (!App.PendingAutoFixHostRdp && string.IsNullOrWhiteSpace(App.PendingUpgradeZip))
            {
                await CheckAndShowTelemetryPromptIfNeededAsync();
            }
        }
        catch (Exception ex)
        {
            AppendLog("error", $"窗口初始化阶段出现未预期异常: {ex.Message}");
        }
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        bool minimizeToTray = _data.Preferences?.MinimizeToTrayOnClose ?? true;
        if (!_forceExit && minimizeToTray)
        {
            e.Cancel = true;
            HideAllRevealedSecrets();
            Hide();
            ShowInTaskbar = false;
            if (!_trayHintShown && _trayIcon is not null)
            {
                _trayHintShown = true;
                _balloonAction = TrayBalloonAction.None;
                _trayIcon.ShowBalloonTip(
                    2500,
                    "FRDP 已最小化到托盘",
                    "远程隧道将在后台保持运行，双击托盘图标恢复界面，右键可退出。",
                    Forms.ToolTipIcon.Info);
            }
            return;
        }

        if (!_forceExit)
        {
            if (_upgrade.IsCountdownActive && !_upgrade.IsExecuting)
            {
                var confirm = MessageBox.Show(
                    this,
                    "当前存在正在进行的离线包升级倒计时，退出 FRDP 将取消本次升级计划。\n\n是否确认退出？",
                    "确认退出",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
                CancelUpgradeCountdown(userCancelled: true);
            }
            else if (_sessions.ActiveSessionCount > 0)
            {
                var active = _sessions.GetActiveSessions();
                string names = string.Join("、", active.Select(s => s.Host.Name));
                var confirm = MessageBox.Show(
                    this,
                    $"当前仍有 {active.Count} 条活动远程隧道（{names}），直接退出将立即中断这些远程桌面会话。\n\n是否确认退出 FRDP？",
                    "确认退出",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
            }
        }

        _secretAutoHideTimer?.Stop();
        _logFlushTimer?.Stop();
        EndDeployOpCts(cancelFirst: true);
        StopUpgradeTimer();
        _sessions.Dispose();
        _remoteMonitor?.Dispose();
        _remoteMonitor = null;
        _upgrade.CleanupOnWindowClosing(SelfUpdateService.CleanupStagingDir);
        _hostConfigWatcher.Dispose();
        _engine.Dispose();
        DisposeTrayResources();
    }

    private void UpdateAdminIndicator()
    {
        BtnElevate.Visibility = EngineClient.IsCurrentProcessAdmin() ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnElevateClick(object sender, RoutedEventArgs e)
    {
        if (EngineClient.RestartElevated())
        {
            PrepareForceExit();
            Close();
        }
    }

    private void LoadPersistedData()
    {
        _data = _store.Load();
        if (!string.IsNullOrWhiteSpace(_store.LastLoadWarning))
        {
            string warn = _store.LastLoadWarning;
            AppendLog("warn", warn);
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
            {
                MessageBox.Show(this, warn, "配置加载提醒", MessageBoxButton.OK, MessageBoxImage.Warning);
            });
        }
        RefreshRelayBindings();
        RefreshHostBindings();

        if (_relays.Count > 0)
        {
            _activeRelayInfo = _relays[0];
            CmbSavedRelaysDeploy.SelectedIndex = 0;
            _editingRelayForm = false;
            SyncHostProtocolFromActiveRelay();
            SelectSetupSubTab(showRelayTab: false);
        }
        else
        {
            _editingRelayForm = true;
            SelectSetupSubTab(showRelayTab: true);
        }
        UpdateRelayStepView();
    }

    private void RefreshRelayBindings()
    {
        string? prevId = _activeRelayInfo?.Id ?? (CmbSavedRelaysDeploy.SelectedItem as RelayServerInfo)?.Id;
        _relays.Clear();
        foreach (var r in _data.Relays) _relays.Add(r);
        CmbSavedRelaysDeploy.ItemsSource = _relays;
        CmbSavedRelaysDeploy.Visibility = _relays.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
        if (!string.IsNullOrEmpty(prevId))
        {
            var match = _relays.FirstOrDefault(r => string.Equals(r.Id, prevId, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                CmbSavedRelaysDeploy.SelectedItem = match;
            }
        }
    }

    private void RefreshHostBindings()
    {
        string? prevId = (LstHosts.SelectedItem as HostConnectionInfo)?.Id;
        string q = (_hostSearchQuery ?? string.Empty).Trim();

        _hosts.Clear();
        foreach (var h in _data.Hosts)
        {
            if (string.IsNullOrEmpty(q) ||
                h.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                h.RelayAddr.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                h.DisplayProxy.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                h.RdpUsername.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                _hosts.Add(h);
            }
        }
        LstHosts.ItemsSource = _hosts;
        SyncHostListSessionIndicators();
        RebuildTrayQuickConnectMenu();

        bool hasAnyHosts = _data.Hosts.Count > 0;
        TxtHostCount.Text = string.IsNullOrEmpty(q)
            ? $"{_data.Hosts.Count} 台"
            : $"{_hosts.Count} / {_data.Hosts.Count} 台";
        PanelConnectEmpty.Visibility = hasAnyHosts ? Visibility.Collapsed : Visibility.Visible;
        PanelConnectMain.Visibility = hasAnyHosts ? Visibility.Visible : Visibility.Collapsed;
        PanelConnectHeaderActions.Visibility = hasAnyHosts ? Visibility.Visible : Visibility.Collapsed;
        if (PanelHostSearch is not null)
        {
            PanelHostSearch.Visibility = _data.Hosts.Count >= 2 ? Visibility.Visible : Visibility.Collapsed;
        }

        if (_hosts.Count == 0) return;
        if (!string.IsNullOrEmpty(prevId))
        {
            LstHosts.SelectedItem = _hosts.FirstOrDefault(h => h.Id == prevId);
        }
        if (LstHosts.SelectedItem is null)
        {
            LstHosts.SelectedIndex = 0;
        }
    }

    private async Task CheckEngineVersionAsync()
    {
        var res = await _engine.RunCommandAsync("version", null);
        if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
        {
            string fallbackVer = GetAssemblyVersionString();
            string eng = el.TryGetProperty("engineVersion", out var v1) ? v1.GetString() ?? fallbackVer : fallbackVer;
            string frp = el.TryGetProperty("frpVersion", out var v2) ? v2.GetString() ?? "" : "";
            _currentEngineVersion = string.IsNullOrWhiteSpace(eng) ? fallbackVer : eng;
            _currentFrpVersion = frp;
            TxtEngineVersion.Text = string.IsNullOrWhiteSpace(frp)
                ? $"FRDP v{_currentEngineVersion}"
                : $"FRDP v{_currentEngineVersion} · FRP v{frp}";
            if (!_upgrade.IsCountdownActive && !_upgrade.IsInspecting && _upgrade.StagedUpgrade is null)
            {
                SetUpgradePill($"当前 v{_currentEngineVersion}", "NeutralPillBg", "TextSecondary");
            }
        }
        else
        {
            TxtEngineVersion.Text = "未找到核心引擎";
            TxtEngineVersion.Foreground = (Brush)FindResource("DangerText");
            AppendLog("error", res.ErrorEvent?.Message ?? "未检测到 frdp-engine.exe");
        }
    }

    private void OnNavChanged(object sender, RoutedEventArgs e)
    {
        if (PageConnect is null || PageSetup is null || PageSettings is null || PageLogs is null) return;
        HideAllRevealedSecrets();
        bool isConnect = ReferenceEquals(sender, NavConnect);
        bool isSetup = ReferenceEquals(sender, NavSetup);
        bool isSettings = ReferenceEquals(sender, NavSettings);
        bool isLogs = ReferenceEquals(sender, NavLogs);
        PageConnect.Visibility = isConnect ? Visibility.Visible : Visibility.Collapsed;
        PageSetup.Visibility = isSetup ? Visibility.Visible : Visibility.Collapsed;
        PageSettings.Visibility = isSettings ? Visibility.Visible : Visibility.Collapsed;
        PageLogs.Visibility = isLogs ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnSetupSubNavChanged(object sender, RoutedEventArgs e)
    {
        if (PanelSetupTabLocalHost is null || PanelSetupTabRelay is null) return;
        bool showRelay = ReferenceEquals(sender, TabSetupRelay);
        PanelSetupTabRelay.Visibility = showRelay ? Visibility.Visible : Visibility.Collapsed;
        PanelSetupTabLocalHost.Visibility = showRelay ? Visibility.Collapsed : Visibility.Visible;
    }

    private void SelectSetupSubTab(bool showRelayTab)
    {
        if (TabSetupRelay is null || TabSetupLocalHost is null) return;
        if (showRelayTab)
        {
            TabSetupRelay.IsChecked = true;
        }
        else
        {
            TabSetupLocalHost.IsChecked = true;
        }
        if (PanelSetupTabRelay is not null && PanelSetupTabLocalHost is not null)
        {
            PanelSetupTabRelay.Visibility = showRelayTab ? Visibility.Visible : Visibility.Collapsed;
            PanelSetupTabLocalHost.Visibility = showRelayTab ? Visibility.Collapsed : Visibility.Visible;
        }
    }

    private void OnSwitchToRelayTabClick(object sender, RoutedEventArgs e)
    {
        SelectSetupSubTab(showRelayTab: true);
    }

    private void HideAllRevealedSecrets()
    {
        _secretAutoHideTimer?.Stop();
        if (_showSelectedHostSecret)
        {
            _showSelectedHostSecret = false;
            if (BtnToggleSelectedSecret is not null) BtnToggleSelectedSecret.Content = "显示密钥";
            RenderSelectedHostInfoCard();
        }
        if (_showHostSecret)
        {
            _showHostSecret = false;
            if (BtnToggleHostSecret is not null) BtnToggleHostSecret.Content = "显示完整密钥";
            UpdateShareCard();
        }
    }

    private void ScheduleSecretAutoHide()
    {
        _secretAutoHideTimer ??= new DispatcherTimer { Interval = TimeSpan.FromSeconds(60) };
        _secretAutoHideTimer.Stop();
        _secretAutoHideTimer.Tick -= OnSecretAutoHideTick;
        _secretAutoHideTimer.Tick += OnSecretAutoHideTick;
        _secretAutoHideTimer.Start();
    }

    private void OnSecretAutoHideTick(object? sender, EventArgs e)
    {
        HideAllRevealedSecrets();
    }

    private void OnGoSetupClick(object sender, RoutedEventArgs e)
    {
        SelectSetupSubTab(showRelayTab: _activeRelayInfo is null);
        NavSetup.IsChecked = true;
    }

    private bool TrySetClipboardText(string text, out string error, bool sensitive = false)
    {
        error = string.Empty;
        bool ok = sensitive
            ? ClipboardHelper.TrySetSensitiveText(text, autoClearSeconds: 45)
            : ClipboardHelper.TrySetText(text);
        if (ok) return true;

        error = "剪贴板正被占用";
        AppendLog("warn", "写入系统剪贴板失败（可能正被远程桌面 rdpclip 占用）。");
        return false;
    }

    private static string BuildLocalHostSummary(HostConnectionInfo h, bool reveal)
    {
        string tok = reveal ? h.AuthToken : FrdpConstants.MaskSecret(h.AuthToken);
        string sk = reveal ? h.SecretKey : FrdpConstants.MaskSecret(h.SecretKey);
        string tlsNote = PemHelper.IsValidCaCertificatePem(h.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false)
            ? "TLS CA 强校验"
            : "⚠ 缺少 TLS CA";
        return $"[中转服务器]\n"
             + $"  地址：{h.RelayAddr}:{h.RelayPort}（{h.Protocol.ToUpperInvariant()} / Wire v2 / {tlsNote}）\n"
             + $"  Token：{tok}\n"
             + $"  STUN：{h.StunServer}\n\n"
             + $"[本机连接信息]\n"
             + $"  主机名：{h.Name}（RDP 账号：{h.RdpUsername}）\n"
             + $"  xtcp 代理：{h.XtcpProxyName}\n"
             + $"  stcp 代理：{h.StcpProxyName}\n"
             + $"  访问密钥：{sk}";
    }
}
