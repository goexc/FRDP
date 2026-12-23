using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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
using Clipboard = System.Windows.Clipboard;
using MessageBox = System.Windows.MessageBox;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;

namespace FrdpApp.Views;

public partial class MainWindow : Window
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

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

    private readonly ProfileStore _store = new();
    private readonly EngineClient _engine = new();
    private readonly HostConfigWatcher _hostConfigWatcher = new();
    private AppStoreData _data = new();
    private bool _hostConfigMutationInProgress;
    private bool _hostAlertDialogOpen;
    private HostConfigIssue _currentHostConfigIssue = HostConfigIssue.None;
    private HostConfigIssue _lastPromptedHostIssue = HostConfigIssue.None;
    private TrayBalloonAction _balloonAction = TrayBalloonAction.None;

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

    private const int PrewarmP2PDelayMs = 4000;
    private const int StunRetryPrewarmDelayMs = 3500;
    private const int P2PSwitchTakeoverWaitMs = 25000;
    private const int AutoDisconnectGraceSeconds = 15;

    private string _activeLocalEndpoint = string.Empty;
    private string _activeTelemetrySessionId = string.Empty;
    private DateTime _prewarmStartedUtc;
    private bool _localTunProxyDetected;
    private bool _syncingDeployTelemetryUi;
    private bool _telemetryPromptDeferred;
    private bool _telemetryPromptOpen;
    private bool _autoLaunchPending;
    private bool _mstscLaunchedForSession;
    private bool _prewarmScheduled;
    private bool _stunRetryInProgress;
    private bool _hasFallenBackToRelay;
    private bool _p2pReadyInBackground;
    private bool _p2pSwitchInProgress;
    private int _p2pSwitchNewPid;
    private string _p2pBackgroundRemoteAddr = string.Empty;
    private bool _sessionForceRelay;
    private bool _sessionKeepTunnelOpen = true;
    private string _sessionEffectiveProtocol = string.Empty;
    private string _sessionWireProtocol = string.Empty;
    private bool _sessionTlsVerified;
    private string _liveLocalAddrText = "-";
    private string _liveRemoteAddrText = "-";
    private string _liveNatTypeText = "-";
    private string _liveTransportText = "-";
    private string _liveBadgeText = "未连接";
    private string _liveBadgeBgKey = "NeutralPillBg";
    private string _liveBadgeFgKey = "TextSecondary";
    private string _liveTunnelMessage = "点击下方按钮将自动建立安全加密隧道并启动 Windows 远程桌面。";
    private long _tunnelSessionId;
    private int _activeMstscCount;
    private readonly HashSet<int> _trackedMstscPids = [];
    private HostConnectionInfo? _connectingHost;
    private CancellationTokenSource? _prewarmCts;
    private CancellationTokenSource? _p2pSwitchCts;
    private CancellationTokenSource? _autoDisconnectCts;
    private CancellationTokenSource? _deployOpCts;

    private Forms.NotifyIcon? _trayIcon;
    private Forms.ToolStripMenuItem? _trayRemoteStatusItem;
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

    // Host remote-control awareness & LegalNotice state
    private RemoteActivityMonitor? _remoteMonitor;
    private RemoteActivityState _remoteState = new();
    private bool _hostServiceInstalled;
    private bool _hostServiceRunning;
    private bool _syncingLegalNoticeUi;
    private bool _lastLoggedControlledState;
    private string _lastLoggedControlledKey = string.Empty;

    // Offline ZIP self-upgrade state
    private string _currentEngineVersion = GetAssemblyVersionString();
    private string _currentFrpVersion = string.Empty;
    private UpdateInspectResult? _stagedUpgrade;
    private bool _upgradeInspecting;
    private bool _upgradeCountdownActive;
    private bool _upgradeCountdownPaused;
    private bool _upgradeExecuting;
    private TimeSpan _upgradeTotalDuration = TimeSpan.FromMinutes(5);
    private TimeSpan _upgradeRemaining = TimeSpan.FromMinutes(5);
    private DateTime _upgradeTargetUtc;
    private DispatcherTimer? _upgradeTimer;
    private string _lastCountdownTrayKey = string.Empty;

    // Sprint 3 UX polish state
    private string _lastSessionHostId = string.Empty;
    private string _hostSearchQuery = string.Empty;
    private DateTime _lastManualMstscLaunchUtc = DateTime.MinValue;
    private Forms.ToolStripMenuItem? _trayQuickConnectMenu;
    private DispatcherTimer? _secretAutoHideTimer;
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

    private void InitializeTrayIcon()
    {
        Icon? appIcon = null;
        try
        {
            var resInfo = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/frdp.ico"));
            if (resInfo is not null)
            {
                using var stream = resInfo.Stream;
                appIcon = new Icon(stream);
                _trayAppIcon = appIcon;
            }
        }
        catch { }
        appIcon ??= SystemIcons.Application;
        try
        {
            _trayRemoteAlertIcon = TrayIconFactory.CreateRemoteControlledTrayIcon();
        }
        catch { }

        var menu = new Forms.ContextMenuStrip();
        _trayRemoteStatusItem = new Forms.ToolStripMenuItem("当前正被远程控制") { Visible = false };
        _trayRemoteStatusItem.ForeColor = System.Drawing.Color.FromArgb(220, 38, 38);
        _trayRemoteStatusItem.Click += (_, _) => RunOnUi(() =>
        {
            RestoreFromTray(suppressTelemetryPrompt: true);
            NavigateToRemoteActivityCard();
        });

        var openItem = new Forms.ToolStripMenuItem("打开 FRDP 主界面");
        _trayBoldFont = new Font(openItem.Font, System.Drawing.FontStyle.Bold);
        openItem.Font = _trayBoldFont;
        _trayRemoteStatusItem.Font = _trayBoldFont;
        openItem.Click += (_, _) => RunOnUi(() => RestoreFromTray());

        _trayQuickConnectMenu = new Forms.ToolStripMenuItem("快速连接远程电脑") { Visible = false };

        _traySwitchP2PItem = new Forms.ToolStripMenuItem("立即切换 P2P 直连（保留桌面）") { Visible = false };
        _traySwitchP2PItem.ForeColor = System.Drawing.Color.FromArgb(5, 150, 105);
        _traySwitchP2PItem.Font = _trayBoldFont;
        _traySwitchP2PItem.Click += (_, _) => RunOnUi(() =>
        {
            if (_engine.IsVisitorRunning && _p2pReadyInBackground && !_p2pSwitchInProgress)
            {
                LaunchMstscAndTrack(_tunnelSessionId, isAutoLaunch: false);
            }
        });

        _trayDisconnectItem = new Forms.ToolStripMenuItem("断开当前隧道") { Enabled = false };
        _trayDisconnectItem.Click += (_, _) => RunOnUi(() => OnDisconnectClick(this, new RoutedEventArgs()));

        _trayCancelUpgradeItem = new Forms.ToolStripMenuItem("取消升级倒计时") { Visible = false };
        _trayCancelUpgradeItem.Click += (_, _) => RunOnUi(() => CancelUpgradeCountdown(userCancelled: true));

        var exitItem = new Forms.ToolStripMenuItem("退出 FRDP");
        exitItem.Click += (_, _) => RunOnUi(() =>
        {
            if (_upgradeCountdownActive && !_upgradeExecuting)
            {
                var confirm = MessageBox.Show(
                    this,
                    "当前存在正在进行的离线包升级倒计时，退出 FRDP 将取消本次升级计划。\n\n是否确认退出？",
                    "确认退出",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes) return;
                CancelUpgradeCountdown(userCancelled: true);
            }
            PrepareForceExit();
            Close();
        });

        menu.Items.Add(_trayRemoteStatusItem);
        menu.Items.Add(openItem);
        menu.Items.Add(_trayQuickConnectMenu);
        menu.Items.Add(_traySwitchP2PItem);
        menu.Items.Add(_trayDisconnectItem);
        menu.Items.Add(_trayCancelUpgradeItem);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(exitItem);

        _trayIcon = new Forms.NotifyIcon
        {
            Icon = appIcon,
            Text = "FRDP - 远程桌面穿透",
            Visible = true,
            ContextMenuStrip = menu
        };
        _trayIcon.DoubleClick += (_, _) => RunOnUi(() => RestoreFromTray());
        _trayIcon.BalloonTipClicked += (_, _) => RunOnUi(() =>
        {
            var action = _balloonAction;
            _balloonAction = TrayBalloonAction.None;
            bool urgentAlert = action == TrayBalloonAction.OpenRemoteActivity;
            RestoreFromTray(suppressTelemetryPrompt: urgentAlert);
            if (action == TrayBalloonAction.OpenSetup)
            {
                NavSetup.IsChecked = true;
            }
            else if (action == TrayBalloonAction.OpenRemoteActivity)
            {
                NavigateToRemoteActivityCard();
            }
        });
    }

    public void RestoreFromTray(bool suppressTelemetryPrompt = false)
    {
        ShowInTaskbar = true;
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
        if (!suppressTelemetryPrompt && _telemetryPromptDeferred && !_telemetryPromptOpen)
        {
            _telemetryPromptDeferred = false;
            _ = CheckAndShowTelemetryPromptIfNeededAsync();
        }
    }

    public void PrepareForceExit()
    {
        _forceExit = true;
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
            if (_upgradeCountdownActive && !_upgradeExecuting)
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
            else if (_engine.IsVisitorRunning && _connectingHost is not null)
            {
                var confirm = MessageBox.Show(
                    this,
                    $"当前仍有连向「{_connectingHost.Name}」的活动远程隧道，直接退出将立即中断远程桌面。\n\n是否确认退出 FRDP？",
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

        _prewarmCts?.Cancel();
        CancelP2PSwitchMonitor();
        CancelAutoDisconnectTimer();
        EndDeployOpCts(cancelFirst: true);
        StopUpgradeTimer();
        _remoteMonitor?.Dispose();
        _remoteMonitor = null;
        if (!_upgradeExecuting && _stagedUpgrade is not null)
        {
            SelfUpdateService.CleanupStagingDir(_stagedUpgrade.StagingDir);
            _stagedUpgrade = null;
        }
        _hostConfigWatcher.Dispose();
        _engine.Dispose();
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.ContextMenuStrip?.Dispose();
            _trayIcon.Dispose();
            _trayIcon = null;
        }
        _trayBoldFont?.Dispose();
        _trayBoldFont = null;
        _trayRemoteAlertIcon?.Dispose();
        _trayRemoteAlertIcon = null;
        _trayAppIcon?.Dispose();
        _trayAppIcon = null;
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
        }
        else
        {
            _editingRelayForm = true;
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

    private void OnHostSearchChanged(object sender, TextChangedEventArgs e)
    {
        _hostSearchQuery = TxtHostSearch?.Text ?? string.Empty;
        if (TxtHostSearchPlaceholder is not null)
        {
            TxtHostSearchPlaceholder.Visibility = string.IsNullOrEmpty(_hostSearchQuery) ? Visibility.Visible : Visibility.Collapsed;
        }
        if (BtnClearHostSearch is not null)
        {
            BtnClearHostSearch.Visibility = string.IsNullOrEmpty(_hostSearchQuery) ? Visibility.Collapsed : Visibility.Visible;
        }
        RefreshHostBindings();
    }

    private void OnClearHostSearchClick(object sender, RoutedEventArgs e)
    {
        TxtHostSearch.Text = string.Empty;
        TxtHostSearch.Focus();
    }

    private void OnHostListDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo) return;
        if (IsSelectedHostActiveTunnel())
        {
            if (BtnLaunchMstscNow.IsEnabled)
            {
                OnLaunchMstscNowClick(sender, new RoutedEventArgs());
            }
            return;
        }
        StartSelectedHostTunnel(autoLaunchMstsc: true);
    }

    private void OnHostListKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Enter && LstHosts.SelectedItem is HostConnectionInfo)
        {
            e.Handled = true;
            if (IsSelectedHostActiveTunnel())
            {
                if (BtnLaunchMstscNow.IsEnabled)
                {
                    OnLaunchMstscNowClick(sender, new RoutedEventArgs());
                }
            }
            else
            {
                StartSelectedHostTunnel(autoLaunchMstsc: true);
            }
        }
    }

    private void SyncHostListSessionIndicators()
    {
        bool active = _engine.IsVisitorRunning && _connectingHost is not null;
        string activeId = active ? _connectingHost!.Id : string.Empty;
        string label;
        string color;
        if (_liveBadgeText.Contains("P2P", StringComparison.OrdinalIgnoreCase) && !_liveBadgeText.Contains("探测"))
        {
            label = "P2P";
            color = "#059669";
        }
        else if (_liveBadgeText.Contains("中转", StringComparison.OrdinalIgnoreCase))
        {
            label = "中转";
            color = "#2563EB";
        }
        else if (_liveBadgeText.Contains("异常", StringComparison.OrdinalIgnoreCase))
        {
            label = "异常";
            color = "#DC2626";
        }
        else
        {
            label = "连接中";
            color = "#D97706";
        }

        foreach (var h in _data.Hosts)
        {
            bool match = active && string.Equals(h.Id, activeId, StringComparison.OrdinalIgnoreCase);
            h.IsSessionActive = match;
            h.ActiveStatusLabel = match ? label : string.Empty;
            h.ActiveDotColor = match ? color : "#94A3B8";
        }
    }

    private void RebuildTrayQuickConnectMenu()
    {
        if (_trayQuickConnectMenu is null) return;
        _trayQuickConnectMenu.DropDownItems.Clear();
        if (_data.Hosts.Count == 0)
        {
            _trayQuickConnectMenu.Visible = false;
            return;
        }
        _trayQuickConnectMenu.Visible = true;
        foreach (var host in _data.Hosts.Take(12))
        {
            var captured = host;
            var item = new Forms.ToolStripMenuItem(captured.Name);
            item.Click += (_, _) => RunOnUi(() =>
            {
                NavConnect.IsChecked = true;
                if (!string.IsNullOrEmpty(_hostSearchQuery))
                {
                    TxtHostSearch.Text = string.Empty;
                }
                LstHosts.SelectedItem = _hosts.FirstOrDefault(x => string.Equals(x.Id, captured.Id, StringComparison.OrdinalIgnoreCase));
                StartSelectedHostTunnel(autoLaunchMstsc: true);
            });
            _trayQuickConnectMenu.DropDownItems.Add(item);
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
            if (!_upgradeCountdownActive && !_upgradeInspecting && _stagedUpgrade is null)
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
        NavSetup.IsChecked = true;
    }

    // ========================== VIEW 1: REMOTE CONNECT ==========================

    private void OnHostSelected(object sender, SelectionChangedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        _showSelectedHostSecret = false;
        BtnToggleSelectedSecret.Content = "显示密钥";
        TxtSelectedInfoHint.Text = string.Empty;

        TxtSelectedHostTitle.Text = h.Name;
        string userHint = string.IsNullOrWhiteSpace(h.RdpUsername) ? "" : $" · 账号 {h.RdpUsername}";
        string secHint = IsValidPemCertificateText(h.TlsCaCertPem)
            ? " · Wire v2 · TLS CA 强校验"
            : " · ⚠ 缺少 TLS CA（请重新导入新版连接码）";
        TxtSelectedHostMeta.Text = $"中转 {h.RelayAddr}:{h.RelayPort} · {h.Protocol.ToUpperInvariant()}{secHint}{userHint}";

        _syncingHostSelection = true;
        try
        {
            string effectivePreset = string.IsNullOrWhiteSpace(h.PreferredPreset)
                ? (_data.Preferences?.DefaultRdpPreset ?? "p2p_hq")
                : h.PreferredPreset;
            CmbRdpPreset.SelectedIndex = string.Equals(effectivePreset, "relay_lite", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        }
        finally
        {
            _syncingHostSelection = false;
        }

        RenderSelectedHostInfoCard();
        RefreshSelectedHostConnectionUi();
    }

    private void OnRdpPresetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncingHostSelection || LstHosts.SelectedItem is not HostConnectionInfo h) return;
        string preset = (CmbRdpPreset.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "p2p_hq";
        if (!string.Equals(h.PreferredPreset, preset, StringComparison.OrdinalIgnoreCase))
        {
            h.PreferredPreset = preset;
            _store.Save(_data);
        }
    }

    private bool IsSelectedHostActiveTunnel()
    {
        return _engine.IsVisitorRunning
            && _connectingHost is not null
            && LstHosts.SelectedItem is HostConnectionInfo selected
            && string.Equals(selected.Id, _connectingHost.Id, StringComparison.OrdinalIgnoreCase);
    }

    private void RefreshSelectedHostConnectionUi()
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo selected) return;
        bool hasActiveTunnel = _engine.IsVisitorRunning && _connectingHost is not null;
        if (!hasActiveTunnel)
        {
            BtnConnectMstsc.Content = "连接远程桌面";
            BtnConnectMstsc.Visibility = Visibility.Visible;
            BtnLaunchMstscNow.Visibility = Visibility.Collapsed;
            BtnDisconnect.Content = "断开连接";
            BtnDisconnect.Visibility = Visibility.Collapsed;
            BtnConnectOnly.IsEnabled = true;
            // Isolate idle/error status per host so an error on Host A never bleeds onto Host B.
            bool belongsToSelected = string.Equals(selected.Id, _lastSessionHostId, StringComparison.OrdinalIgnoreCase);
            if (belongsToSelected)
            {
                ApplyTunnelBadge(_liveBadgeText, _liveBadgeBgKey, _liveBadgeFgKey);
                TxtTunnelMessage.Text = _liveTunnelMessage;
            }
            else
            {
                ApplyTunnelBadge("未连接", "NeutralPillBg", "TextSecondary");
                TxtTunnelMessage.Text = "点击下方按钮将自动建立安全加密隧道并启动 Windows 远程桌面。";
            }
            TxtLiveLocalAddr.Text = "-";
            TxtLiveRemoteAddr.Text = "-";
            TxtLiveNatType.Text = "-";
            TxtLiveTransport.Text = "-";
            return;
        }

        if (string.Equals(selected.Id, _connectingHost!.Id, StringComparison.OrdinalIgnoreCase))
        {
            BtnConnectMstsc.Visibility = Visibility.Collapsed;
            BtnLaunchMstscNow.Visibility = Visibility.Visible;
            BtnLaunchMstscNow.IsEnabled = !string.IsNullOrWhiteSpace(_activeLocalEndpoint) && !_p2pSwitchInProgress;
            UpdateLaunchMstscButtonAppearance();
            BtnDisconnect.Content = "断开连接";
            BtnDisconnect.Visibility = Visibility.Visible;
            BtnConnectOnly.IsEnabled = false;
            ApplyTunnelBadge(_liveBadgeText, _liveBadgeBgKey, _liveBadgeFgKey);
            TxtTunnelMessage.Text = _liveTunnelMessage;
            TxtLiveLocalAddr.Text = _liveLocalAddrText;
            TxtLiveRemoteAddr.Text = _liveRemoteAddrText;
            TxtLiveNatType.Text = _liveNatTypeText;
            TxtLiveTransport.Text = _liveTransportText;
        }
        else
        {
            // Viewing another host while a tunnel is active: keep actions and telemetry unambiguous.
            BtnConnectMstsc.Content = "切换并连接此电脑";
            BtnConnectMstsc.Visibility = Visibility.Visible;
            BtnLaunchMstscNow.Visibility = Visibility.Collapsed;
            BtnDisconnect.Content = $"断开「{_connectingHost.Name}」";
            BtnDisconnect.Visibility = Visibility.Visible;
            BtnConnectOnly.IsEnabled = true;
            ApplyTunnelBadge("未连接", "NeutralPillBg", "TextSecondary");
            TxtTunnelMessage.Text = $"当前活动隧道正连向「{_connectingHost.Name}」；点击「切换并连接此电脑」将自动断开旧隧道并连接「{selected.Name}」。";
            TxtLiveLocalAddr.Text = "-";
            TxtLiveRemoteAddr.Text = "-";
            TxtLiveNatType.Text = "-";
            TxtLiveTransport.Text = "-";
        }
    }

    private void RenderSelectedHostInfoCard()
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        string stun = string.IsNullOrWhiteSpace(h.StunServer) ? "stun.miwifi.com:3478" : h.StunServer;
        string tlsNote = IsValidPemCertificateText(h.TlsCaCertPem) ? "TLS CA 强校验" : "⚠ 缺少 TLS CA";
        TxtInfoRelayEndpoint.Text = $"{h.RelayAddr}:{h.RelayPort} ({h.Protocol.ToUpperInvariant()} · Wire v2 · {tlsNote} · STUN {stun})";
        TxtInfoAuthToken.Text = _showSelectedHostSecret ? h.AuthToken : MaskSecret(h.AuthToken);
        TxtInfoProxies.Text = $"{h.XtcpProxyName} / {h.StcpProxyName}";
        TxtInfoSecretKey.Text = _showSelectedHostSecret ? h.SecretKey : MaskSecret(h.SecretKey);
    }

    private void OnToggleSelectedHostInfoClick(object sender, RoutedEventArgs e)
    {
        bool show = PanelSelectedHostInfo.Visibility != Visibility.Visible;
        PanelSelectedHostInfo.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        BtnToggleSelectedInfo.Content = show ? "收起连接信息" : "查看连接信息";
        if (show) RenderSelectedHostInfoCard();
    }

    private void OnToggleSelectedHostSecretClick(object sender, RoutedEventArgs e)
    {
        _showSelectedHostSecret = !_showSelectedHostSecret;
        BtnToggleSelectedSecret.Content = _showSelectedHostSecret ? "隐藏密钥" : "显示密钥";
        RenderSelectedHostInfoCard();
        if (_showSelectedHostSecret) ScheduleSecretAutoHide();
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

    private void SetSelectedInfoHint(string text, bool isSuccess)
    {
        TxtSelectedInfoHint.Foreground = (Brush)FindResource(isSuccess ? "SuccessText" : "WarningText");
        TxtSelectedInfoHint.Text = text;
    }

    private void OnCopySelectedTokenClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h || string.IsNullOrWhiteSpace(h.AuthToken)) return;
        bool ok = TrySetClipboardText(h.AuthToken, out _, sensitive: true);
        SetSelectedInfoHint(
            ok ? "已安全复制中转 Token（不入历史/云同步，45 秒后自动清空）" : "剪贴板正被占用，请重试或手动复制。",
            ok);
    }

    private void OnCopySelectedSecretClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h || string.IsNullOrWhiteSpace(h.SecretKey)) return;
        bool ok = TrySetClipboardText(h.SecretKey, out _, sensitive: true);
        SetSelectedInfoHint(
            ok ? "已安全复制主机访问密钥（不入历史/云同步，45 秒后自动清空）" : "剪贴板正被占用，请重试或手动复制。",
            ok);
    }

    private void OnCopySelectedHostAllClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        bool ok = TrySetClipboardText(BuildLocalHostSummary(h, reveal: true), out _, sensitive: true);
        SetSelectedInfoHint(
            ok ? "已安全复制完整连接信息（不入历史/云同步，45 秒后自动清空）" : "剪贴板正被占用，请重试或手动复制。",
            ok);
    }

    private void OnReuseSelectedRelayClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        if (string.IsNullOrWhiteSpace(h.RelayAddr) || h.RelayPort <= 0 || string.IsNullOrWhiteSpace(h.AuthToken))
        {
            MessageBox.Show(this, "当前主机缺少有效的中转服务器信息。", "无法复用", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!IsValidPemCertificateText(h.TlsCaCertPem))
        {
            MessageBox.Show(this, "当前主机条目缺少中转 TLS CA 证书（FRDP v2.0+ 强制校验 CA），请先重新导入新版加密连接码后再复用。", "缺少 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string reuseStun = string.IsNullOrWhiteSpace(h.StunServer) ? "stun.miwifi.com:3478" : h.StunServer;
        bool reuseSelfHosted = IsStunOnRelayHost(h.RelayAddr, reuseStun, out int reuseStunPort);
        var relay = new RelayServerInfo
        {
            Id = $"relay-{h.RelayAddr.Replace('.', '-')}-{h.RelayPort}",
            Name = h.RelayAddr,
            ServerAddr = h.RelayAddr,
            ServerPort = h.RelayPort,
            AuthToken = h.AuthToken,
            Protocol = string.IsNullOrWhiteSpace(h.Protocol) ? "quic" : h.Protocol,
            WireProtocol = "v2",
            TlsCaCertPem = h.TlsCaCertPem.Trim() + "\n",
            TlsCertFingerprint = ComputeCertSha256Fingerprint(h.TlsCaCertPem),
            StunServer = reuseStun,
            SelfHostedStun = reuseSelfHosted,
            StunPort = reuseStunPort,
            TelemetryEnabled = h.TelemetryEnabled,
            TelemetryPort = h.TelemetryPort,
            StcpBandwidthLimit = h.StcpBandwidthLimit,
            DeployedAt = DateTime.Now.ToString("O")
        };

        _store.UpsertRelay(_data, relay);
        RefreshRelayBindings();
        _activeRelayInfo = relay;
        _editingRelayForm = false;
        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();

        NavSetup.IsChecked = true;
        AppendLog("info", $"已将「{h.Name}」的公网中转配置 ({relay.ServerAddr}:{relay.ServerPort}) 复用到本机第 1 步");
        MessageBox.Show(this,
            $"已将公网中转服务器 {relay.ServerAddr}:{relay.ServerPort} 与认证 Token 自动配置到「本机与部署」第 1 步。\n现在直接点击第 2 步「一键开启本机远程访问」即可！",
            "已复用中转配置", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void OnImportShareCodeClick(object sender, RoutedEventArgs e)
    {
        var dlg = new ShareCodeDialog(_engine, hostToEncode: null) { Owner = this };
        if (dlg.ShowDialog() == true && dlg.ImportedHost is not null)
        {
            if (dlg.ImportedHost.FallbackTimeoutMs <= 0 || dlg.ImportedHost.FallbackTimeoutMs == 2500)
            {
                dlg.ImportedHost.FallbackTimeoutMs = 5000;
            }
            if (string.IsNullOrWhiteSpace(dlg.ImportedHost.PreferredPreset))
            {
                dlg.ImportedHost.PreferredPreset = _data.Preferences?.DefaultRdpPreset ?? "p2p_hq";
            }
            _store.UpsertHost(_data, dlg.ImportedHost);
            RefreshHostBindings();
            LstHosts.SelectedItem = _hosts.FirstOrDefault(h => h.Id == dlg.ImportedHost.Id);
            AppendLog("info", $"已导入远程电脑：{dlg.ImportedHost.Name} ({dlg.ImportedHost.RelayAddr}:{dlg.ImportedHost.RelayPort})");
        }
    }

    private void OnAddHostClick(object sender, RoutedEventArgs e)
    {
        var dlg = new AddHostDialog(existing: null, defaultPreset: _data.Preferences?.DefaultRdpPreset) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            _store.UpsertHost(_data, dlg.ResultHost);
            RefreshHostBindings();
            LstHosts.SelectedItem = _hosts.FirstOrDefault(h => h.Id == dlg.ResultHost.Id);
        }
    }

    private void OnEditHostClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        var dlg = new AddHostDialog(h) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            _store.UpsertHost(_data, dlg.ResultHost);
            RefreshHostBindings();
            LstHosts.SelectedItem = _hosts.FirstOrDefault(x => x.Id == dlg.ResultHost.Id);
        }
    }

    private void OnExportSelectedHostClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        var dlg = new ShareCodeDialog(_engine, h) { Owner = this };
        dlg.ShowDialog();
    }

    private void OnDeleteHostClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        if (MessageBox.Show(this, $"确认删除「{h.Name}」？", "确认删除", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;

        if (_engine.IsVisitorRunning && _connectingHost is not null &&
            string.Equals(_connectingHost.Id, h.Id, StringComparison.OrdinalIgnoreCase))
        {
            _tunnelSessionId++;
            _prewarmCts?.Cancel();
            CancelP2PSwitchMonitor();
            CancelAutoDisconnectTimer();
            _engine.StopVisitor();
            ResetTunnelUi($"已删除「{h.Name}」并自动断开远程隧道。");
        }

        _store.RemoveHost(_data, h.Id);
        RefreshHostBindings();
    }

    private void OnConnectAndLaunchClick(object sender, RoutedEventArgs e) => StartSelectedHostTunnel(autoLaunchMstsc: true);

    private void OnConnectOnlyClick(object sender, RoutedEventArgs e) => StartSelectedHostTunnel(autoLaunchMstsc: false);

    private void OnLaunchMstscNowClick(object sender, RoutedEventArgs e)
    {
        if ((DateTime.UtcNow - _lastManualMstscLaunchUtc) < TimeSpan.FromMilliseconds(1200))
        {
            return;
        }
        _lastManualMstscLaunchUtc = DateTime.UtcNow;
        LaunchMstscAndTrack(_tunnelSessionId, isAutoLaunch: false);
    }

    private void OnDisconnectClick(object sender, RoutedEventArgs e)
    {
        _tunnelSessionId++;
        _prewarmCts?.Cancel();
        CancelP2PSwitchMonitor();
        CancelAutoDisconnectTimer();
        _engine.StopVisitor();
        ResetTunnelUi("已断开远程隧道。");
    }

    private async void StartSelectedHostTunnel(bool autoLaunchMstsc)
    {
        try
        {
            if (LstHosts.SelectedItem is not HostConnectionInfo host) return;
            if (!IsValidPemCertificateText(host.TlsCaCertPem))
            {
                MessageBox.Show(this,
                    $"远程主机「{host.Name}」缺少有效的中转 TLS CA 证书（FRDP v2.0+ 已停用无 CA 兼容模式）。\n\n请由被控端重新生成加密连接码并导入，或点击左下角「编辑」补充 CA 证书。",
                    "需要中转 TLS CA 证书",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            if (_engine.IsVisitorRunning && _connectingHost is not null &&
                !string.Equals(_connectingHost.Id, host.Id, StringComparison.OrdinalIgnoreCase) &&
                _activeMstscCount > 0)
            {
                var confirmSwitch = MessageBox.Show(
                    this,
                    $"当前正与「{_connectingHost.Name}」保持远程桌面会话，切换连接「{host.Name}」将断开当前隧道。\n\n是否确认切换？",
                    "确认切换远程主机",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);
                if (confirmSwitch != MessageBoxResult.Yes)
                {
                    return;
                }
            }

            long sessionId = ++_tunnelSessionId;
            _prewarmCts?.Cancel();
            _prewarmCts = new CancellationTokenSource();
            CancelP2PSwitchMonitor();
            CancelAutoDisconnectTimer();
            _connectingHost = host;
            _lastSessionHostId = host.Id;
            _autoLaunchPending = autoLaunchMstsc;
            _mstscLaunchedForSession = false;
            _prewarmScheduled = false;
            _stunRetryInProgress = false;
            _hasFallenBackToRelay = false;
            _p2pReadyInBackground = false;
            _p2pSwitchInProgress = false;
            _p2pSwitchNewPid = 0;
            _p2pBackgroundRemoteAddr = string.Empty;
            _sessionForceRelay = ChkForceRelay.IsChecked == true;
            _sessionKeepTunnelOpen = host.KeepTunnelOpen;
            _sessionEffectiveProtocol = string.IsNullOrWhiteSpace(host.Protocol) ? "quic" : host.Protocol.ToLowerInvariant();
            _sessionWireProtocol = "v2";
            _sessionTlsVerified = true;
            _activeMstscCount = 0;
            _trackedMstscPids.Clear();
            _activeLocalEndpoint = string.Empty;
            _activeTelemetrySessionId = $"s-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}-{Guid.NewGuid().ToString("N")[..4]}";
            _prewarmStartedUtc = DateTime.MinValue;

            BtnConnectMstsc.Visibility = Visibility.Collapsed;
            BtnLaunchMstscNow.Visibility = Visibility.Visible;
            BtnLaunchMstscNow.IsEnabled = false;
            UpdateLaunchMstscButtonAppearance();
            BtnDisconnect.Visibility = Visibility.Visible;
            BtnConnectOnly.IsEnabled = false;

            SetTunnelBadge("连接中...", "BrandSoftBg", "BrandPrimary");
            _liveLocalAddrText = "分配中...";
            _liveRemoteAddrText = "-";
            _liveNatTypeText = _sessionForceRelay ? "已跳过 (强制中转)" : "探测中...";
            _liveTransportText = FormatLiveTransport(host, _sessionEffectiveProtocol, _sessionWireProtocol, _sessionTlsVerified);
            TxtLiveLocalAddr.Text = _liveLocalAddrText;
            TxtLiveRemoteAddr.Text = _liveRemoteAddrText;
            TxtLiveNatType.Text = _liveNatTypeText;
            TxtLiveTransport.Text = _liveTransportText;
            SetLiveTunnelMessage($"正在建立连向「{host.Name}」的加密隧道...");
            SetSidebarTunnel("主动连接：连接中", DotBrand, host.Name);
            BtnDisconnect.Content = "断开连接";

            var (bindAddr, bindPort) = RdpLauncher.ComputeDeterministicLoopback(host);
            string activePreset = ((CmbRdpPreset.SelectedItem as ComboBoxItem)?.Tag?.ToString()
                ?? (!string.IsNullOrWhiteSpace(host.PreferredPreset) ? host.PreferredPreset : (_data.Preferences?.DefaultRdpPreset ?? "p2p_hq")));
            int telemPort = ResolveTelemetryPortForHost(host);
            bool telemUpload = (_data.Preferences?.TelemetryUploadEnabled == true) && telemPort > 0;
            var req = new
            {
                host,
                localBindAddr = bindAddr,
                localBindPort = bindPort,
                forceRelayOnly = _sessionForceRelay,
                sessionId = _activeTelemetrySessionId,
                telemetryEnabled = telemUpload,
                telemetryPort = telemPort,
                rdpPreset = activePreset,
                tunDetected = _localTunProxyDetected
            };

            // Wait for any previous visitor process to flush telemetry and release its deterministic
            // loopback port cleanly BEFORE starting the new visitor process.
            await _engine.StartVisitorAsync(
                req,
                ev => OnVisitorEvent(sessionId, ev),
                exitCode => OnVisitorExited(sessionId, exitCode),
                shouldContinue: () => sessionId == _tunnelSessionId);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"启动远程连接异常: {ex.Message}");
            ResetTunnelUi($"启动连接失败：{ex.Message}");
        }
    }

    private int ResolveTelemetryPortForHost(HostConnectionInfo host)
    {
        if (host.TelemetryPort is >= 1024 and <= 65535)
        {
            return host.TelemetryPort;
        }
        var matchingRelay = _data.Relays.FirstOrDefault(r =>
            string.Equals(r.ServerAddr, host.RelayAddr, StringComparison.OrdinalIgnoreCase) &&
            r.ServerPort == host.RelayPort &&
            r.TelemetryPort is >= 1024 and <= 65535);
        if (matchingRelay is not null)
        {
            return matchingRelay.TelemetryPort;
        }
        return ComputeDefaultTelemetryPort(host.RelayPort > 0 ? host.RelayPort : 7100);
    }

    private int ResolveTelemetryPortForLocalHost()
    {
        if (_activeRelayInfo is not null && _activeRelayInfo.TelemetryPort is >= 1024 and <= 65535)
        {
            return _activeRelayInfo.TelemetryPort;
        }
        if (_localHostInfo is not null && _localHostInfo.TelemetryPort is >= 1024 and <= 65535)
        {
            return _localHostInfo.TelemetryPort;
        }
        int relayPort = _activeRelayInfo?.ServerPort > 0
            ? _activeRelayInfo.ServerPort
            : (_localHostInfo?.RelayPort > 0 ? _localHostInfo.RelayPort : 7100);
        return ComputeDefaultTelemetryPort(relayPort);
    }

    private void SendUiTelemetry(string eventName, string stage, bool? ok = null, long costMs = 0, string? reason = null, Dictionary<string, object?>? fields = null)
    {
        if (!_engine.IsVisitorRunning || string.IsNullOrWhiteSpace(_activeTelemetrySessionId)) return;
        _engine.SendVisitorTelemetryEvent(new
        {
            role = "ui",
            sessionId = _activeTelemetrySessionId,
            @event = eventName,
            stage,
            ok,
            costMs,
            reason,
            fields
        });
    }

    private static string FormatLiveTransport(HostConnectionInfo? host, string effectiveProto, string wireProto, bool tlsVerified)
    {
        var parts = new List<string>();
        string prefProto = string.IsNullOrWhiteSpace(host?.Protocol) ? "quic" : host.Protocol.ToLowerInvariant();
        string actualProto = string.IsNullOrWhiteSpace(effectiveProto) ? prefProto : effectiveProto.ToLowerInvariant();
        if (prefProto == "quic" && actualProto == "tcp")
        {
            parts.Add("TCP (QUIC 自动回退)");
        }
        else
        {
            parts.Add(actualProto.ToUpperInvariant());
        }
        string actualWire = string.IsNullOrWhiteSpace(wireProto) ? "v2" : wireProto;
        parts.Add($"Wire {actualWire}");
        parts.Add(tlsVerified ? "TLS CA 强校验" : "TLS CA 待校验");
        return string.Join(" · ", parts);
    }

    private void OnVisitorEvent(long sessionId, EngineEvent ev)
    {
        RunOnUi(() =>
        {
            if (sessionId != _tunnelSessionId) return;

            if (ev.Type == "log" || ev.Type == "error")
            {
                AppendLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, ev.Message);
            }
            if (ev.Type == "error")
            {
                CancelAutoDisconnectTimer();
                SetLiveTunnelMessage("连接异常：" + ev.Message);
                SetTunnelBadge("连接异常", "DangerBg", "DangerText");
                SetSidebarTunnel("主动连接：连接异常", DotDanger, _connectingHost?.Name);
                return;
            }
            if (ev.Type != "state") return;

            bool isSelected = IsSelectedHostActiveTunnel();
            if (!string.IsNullOrWhiteSpace(ev.LocalAddr))
            {
                _activeLocalEndpoint = ev.LocalAddr;
                _liveLocalAddrText = ev.LocalAddr;
                if (isSelected) TxtLiveLocalAddr.Text = _liveLocalAddrText;
            }
            if (!string.IsNullOrWhiteSpace(ev.RemoteAddr))
            {
                _liveRemoteAddrText = ev.RemoteAddr;
                if (isSelected) TxtLiveRemoteAddr.Text = _liveRemoteAddrText;
            }
            if (!string.IsNullOrWhiteSpace(ev.NatType))
            {
                _liveNatTypeText = ev.NatType;
                if (isSelected) TxtLiveNatType.Text = _liveNatTypeText;
            }
            if (!string.IsNullOrWhiteSpace(ev.Protocol) || !string.IsNullOrWhiteSpace(ev.WireProtocol) || ev.TlsVerified)
            {
                if (!string.IsNullOrWhiteSpace(ev.Protocol)) _sessionEffectiveProtocol = ev.Protocol;
                if (!string.IsNullOrWhiteSpace(ev.WireProtocol)) _sessionWireProtocol = ev.WireProtocol;
                if (ev.TlsVerified) _sessionTlsVerified = true;
                _liveTransportText = FormatLiveTransport(_connectingHost, _sessionEffectiveProtocol, _sessionWireProtocol, _sessionTlsVerified);
                if (isSelected) TxtLiveTransport.Text = _liveTransportText;
            }
            if (!string.IsNullOrWhiteSpace(ev.Message) && _autoDisconnectCts is null)
            {
                bool skipStunReloadReadyMsg = _stunRetryInProgress
                    && string.Equals(ev.State, "ready", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(ev.Step, "visitor_ready", StringComparison.OrdinalIgnoreCase);
                if (!skipStunReloadReadyMsg)
                {
                    SetLiveTunnelMessage(ev.Message);
                }
            }

            switch (ev.State)
            {
                case "connecting":
                    _stunRetryInProgress = false;
                    if (string.Equals(ev.Step, "proto_fallback_tcp", StringComparison.OrdinalIgnoreCase))
                    {
                        SetTunnelBadge("TCP 回退重连中...", "WarningBg", "WarningText");
                        SetSidebarTunnel("主动连接：TCP 回退", DotWarning, _connectingHost?.Name);
                    }
                    else if (string.Equals(ev.Step, "control_reconnecting", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(ev.Step, "login_retry", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(ev.Step, "reconnecting", StringComparison.OrdinalIgnoreCase))
                    {
                        CancelP2PSwitchMonitor();
                        _p2pReadyInBackground = false;
                        _p2pSwitchInProgress = false;
                        _p2pSwitchNewPid = 0;
                        _p2pBackgroundRemoteAddr = string.Empty;
                        _liveRemoteAddrText = "-";
                        if (isSelected)
                        {
                            TxtLiveRemoteAddr.Text = "-";
                            BtnLaunchMstscNow.IsEnabled = !string.IsNullOrWhiteSpace(_activeLocalEndpoint);
                        }
                        UpdateLaunchMstscButtonAppearance();
                        SetTunnelBadge("中转重连中...", "WarningBg", "WarningText");
                        SetSidebarTunnel("主动连接：重连中", DotWarning, _connectingHost?.Name);
                    }
                    else
                    {
                        SetTunnelBadge("连接中...", "BrandSoftBg", "BrandPrimary");
                        SetSidebarTunnel("主动连接：连接中", DotBrand, _connectingHost?.Name);
                    }
                    break;

                case "ready":
                    if (isSelected)
                    {
                        BtnLaunchMstscNow.IsEnabled = !string.IsNullOrWhiteSpace(_activeLocalEndpoint) && !_p2pSwitchInProgress;
                    }
                    if (string.Equals(ev.Step, "p2p_stun_retry", StringComparison.OrdinalIgnoreCase))
                    {
                        _stunRetryInProgress = true;
                        if (!_hasFallenBackToRelay && !_p2pReadyInBackground)
                        {
                            SetTunnelBadge("STUN 重试中...", "BrandSoftBg", "BrandPrimary");
                            SetSidebarTunnel("主动连接：P2P 重试", DotBrand, _connectingHost?.Name);
                        }
                        if (_autoLaunchPending && !_mstscLaunchedForSession)
                        {
                            ReschedulePrewarmLaunch(
                                sessionId,
                                StunRetryPrewarmDelayMs,
                                $"首轮 STUN 探测偶发超时，正在立即重试连向「{_connectingHost?.Name}」的 P2P 直连（最多再等 {StunRetryPrewarmDelayMs / 1000} 秒后自动打开桌面）...");
                        }
                        break;
                    }
                    if (string.Equals(ev.Step, "p2p_attempt_failed", StringComparison.OrdinalIgnoreCase))
                    {
                        _stunRetryInProgress = false;
                        // P2P prewarm attempt already failed and FRP entered its 10s cooldown:
                        // skip the remaining prewarm delay and launch mstsc immediately so STCP fallback takes over smoothly.
                        if (_autoLaunchPending && !_mstscLaunchedForSession)
                        {
                            long waitedMs = _prewarmStartedUtc != DateTime.MinValue ? (long)(DateTime.UtcNow - _prewarmStartedUtc).TotalMilliseconds : 0;
                            SendUiTelemetry("ui_prewarm", "early_cancel_failed", ok: false, costMs: waitedMs, reason: "p2p_attempt_failed");
                            _prewarmCts?.Cancel();
                            LaunchMstscOnce(sessionId);
                        }
                        break;
                    }
                    if (!_stunRetryInProgress && !_hasFallenBackToRelay && !_p2pReadyInBackground)
                    {
                        SetTunnelBadge(_sessionForceRelay ? "中转就绪" : "P2P 探测中...", "BrandSoftBg", "BrandPrimary");
                        SetSidebarTunnel(_sessionForceRelay ? "主动连接：中转就绪" : "主动连接：P2P 探测", DotBrand, _connectingHost?.Name);
                    }
                    if (_autoLaunchPending && !_mstscLaunchedForSession && !_prewarmScheduled)
                    {
                        _prewarmScheduled = true;
                        SchedulePrewarmLaunch(sessionId);
                    }
                    break;

                case "p2p_xtcp":
                    _stunRetryInProgress = false;
                    if (isSelected)
                    {
                        BtnLaunchMstscNow.IsEnabled = !string.IsNullOrWhiteSpace(_activeLocalEndpoint) && !_p2pSwitchInProgress;
                    }
                    _prewarmCts?.Cancel();

                    if (string.Equals(ev.Step, "p2p_active", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.IsNullOrWhiteSpace(ev.RemoteAddr))
                        {
                            _p2pBackgroundRemoteAddr = ev.RemoteAddr;
                            _liveRemoteAddrText = ev.RemoteAddr;
                            if (isSelected) TxtLiveRemoteAddr.Text = _liveRemoteAddrText;
                        }
                        if (_p2pSwitchInProgress)
                        {
                            if (_autoDisconnectCts is null)
                            {
                                SetLiveTunnelMessage($"新桌面已通过 P2P 直连 ({ev.RemoteAddr}) 建流，等待会话接管完成后将自动关闭旧中转窗口...");
                            }
                            break;
                        }
                        // Confirmed active RDP TCP stream flowing directly over XTCP P2P:
                        // automatically clear any stale "中转中 · 可切 P2P" state (e.g. when mstsc's
                        // short initial NLA handshake used STCP and its desktop session hit P2P).
                        bool wasRelayOrPendingSwitch = _hasFallenBackToRelay || _p2pReadyInBackground;
                        _hasFallenBackToRelay = false;
                        _p2pReadyInBackground = false;
                        SetTunnelBadge("P2P 直连 · 低延迟", "SuccessBg", "SuccessText");
                        SetSidebarTunnel("主动连接：P2P 直连", DotSuccess, _connectingHost?.Name);
                        if (_autoDisconnectCts is null && wasRelayOrPendingSwitch)
                        {
                            SetLiveTunnelMessage($"当前远程桌面会话已自动通过 P2P 直连 ({ev.RemoteAddr}) 传输，低延迟运行中。");
                        }
                        UpdateLaunchMstscButtonAppearance();
                        break;
                    }

                    // step == "p2p_ready": background hole-punching succeeded.
                    // If an active relay RDP session is open (either tracked auto-launched mstsc or user-initiated via Connect Only),
                    // do not falsely claim the existing TCP stream upgraded in-place; offer 1-click switch & auto-close.
                    bool existingRelaySessionOpen = _hasFallenBackToRelay && (_activeMstscCount > 0 || !_mstscLaunchedForSession);
                    if (existingRelaySessionOpen)
                    {
                        _p2pReadyInBackground = true;
                        _p2pBackgroundRemoteAddr = ev.RemoteAddr;
                        SetTunnelBadge("中转中 · 可切 P2P", "WarningBg", "WarningText");
                        SetSidebarTunnel("主动连接：可切 P2P", DotWarning, _connectingHost?.Name);
                        if (_autoDisconnectCts is null)
                        {
                            SetLiveTunnelMessage($"后台 P2P 打洞已成功 ({ev.RemoteAddr})；当前已打开的桌面仍沿用原加密中转，点击「立即切换 P2P（保留桌面）」即可无缝接管并自动关闭旧窗口。");
                        }
                        UpdateLaunchMstscButtonAppearance();
                    }
                    else
                    {
                        _hasFallenBackToRelay = false;
                        _p2pReadyInBackground = false;
                        SetTunnelBadge("P2P 直连 · 低延迟", "SuccessBg", "SuccessText");
                        SetSidebarTunnel("主动连接：P2P 直连", DotSuccess, _connectingHost?.Name);
                        UpdateLaunchMstscButtonAppearance();
                        if (_autoLaunchPending && !_mstscLaunchedForSession)
                        {
                            long waitedMs = _prewarmStartedUtc != DateTime.MinValue ? (long)(DateTime.UtcNow - _prewarmStartedUtc).TotalMilliseconds : 0;
                            SendUiTelemetry("ui_prewarm", "p2p_ready_launch", ok: true, costMs: waitedMs, reason: "p2p_ready");
                            LaunchMstscOnce(sessionId);
                        }
                    }
                    break;

                case "p2p_lost":
                    _stunRetryInProgress = false;
                    _p2pReadyInBackground = false;
                    _p2pBackgroundRemoteAddr = string.Empty;
                    _liveRemoteAddrText = "-";
                    if (isSelected) TxtLiveRemoteAddr.Text = "-";
                    UpdateLaunchMstscButtonAppearance();
                    if (_hasFallenBackToRelay)
                    {
                        SetTunnelBadge("加密中转 · 已加密", "WarningBg", "WarningText");
                        SetSidebarTunnel("主动连接：加密中转", DotWarning, _connectingHost?.Name);
                    }
                    else
                    {
                        SetTunnelBadge("P2P 重探中...", "WarningBg", "WarningText");
                        SetSidebarTunnel("主动连接：P2P 重探", DotWarning, _connectingHost?.Name);
                    }
                    break;

                case "relay_stcp":
                    _stunRetryInProgress = false;
                    CancelP2PSwitchMonitor();
                    _hasFallenBackToRelay = true;
                    _p2pReadyInBackground = false;
                    _p2pSwitchInProgress = false;
                    _p2pSwitchNewPid = 0;
                    _p2pBackgroundRemoteAddr = string.Empty;
                    _liveRemoteAddrText = "-";
                    if (isSelected)
                    {
                        TxtLiveRemoteAddr.Text = "-";
                        BtnLaunchMstscNow.IsEnabled = !string.IsNullOrWhiteSpace(_activeLocalEndpoint);
                    }
                    UpdateLaunchMstscButtonAppearance();
                    SetTunnelBadge("加密中转 · 已加密", "WarningBg", "WarningText");
                    SetSidebarTunnel("主动连接：加密中转", DotWarning, _connectingHost?.Name);
                    break;

                case "stopped":
                    ResetTunnelUi("远程隧道已关闭。");
                    break;
            }
        });
    }

    private void SchedulePrewarmLaunch(long sessionId)
    {
        bool shouldPrewarmP2P = !_sessionForceRelay && _sessionKeepTunnelOpen;
        int delayMs = shouldPrewarmP2P ? PrewarmP2PDelayMs : 150;
        string? statusMsg = shouldPrewarmP2P
            ? $"隧道已就绪，正在优先探测连向「{_connectingHost?.Name}」的 P2P 直连（最多等待 {PrewarmP2PDelayMs / 1000} 秒后自动打开桌面）..."
            : null;
        ReschedulePrewarmLaunch(sessionId, delayMs, statusMsg);
    }

    private void ReschedulePrewarmLaunch(long sessionId, int delayMs, string? statusMessage)
    {
        try { _prewarmCts?.Cancel(); } catch { }
        try { _prewarmCts?.Dispose(); } catch { }
        _prewarmCts = new CancellationTokenSource();
        var ct = _prewarmCts.Token;

        if (_prewarmStartedUtc == DateTime.MinValue)
        {
            _prewarmStartedUtc = DateTime.UtcNow;
        }
        if (!string.IsNullOrWhiteSpace(statusMessage) && _autoDisconnectCts is null)
        {
            SetLiveTunnelMessage(statusMessage);
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(delayMs, ct);
                RunOnUi(() =>
                {
                    if (sessionId == _tunnelSessionId)
                    {
                        long waitedMs = _prewarmStartedUtc != DateTime.MinValue ? (long)(DateTime.UtcNow - _prewarmStartedUtc).TotalMilliseconds : delayMs;
                        SendUiTelemetry("ui_prewarm", "timeout_launch", ok: false, costMs: waitedMs, reason: $"delay_{delayMs}ms");
                        LaunchMstscOnce(sessionId);
                    }
                });
            }
            catch (TaskCanceledException) { }
        }, ct);
    }

    private void LaunchMstscOnce(long sessionId)
    {
        if (sessionId != _tunnelSessionId || _mstscLaunchedForSession)
            return;
        _mstscLaunchedForSession = true;
        _autoLaunchPending = false;
        LaunchMstscAndTrack(sessionId, isAutoLaunch: true);
    }

    private void LaunchMstscAndTrack(long sessionId, bool isAutoLaunch)
    {
        if (sessionId != _tunnelSessionId || string.IsNullOrWhiteSpace(_activeLocalEndpoint) || _connectingHost is null)
            return;

        _prewarmCts?.Cancel();
        CancelAutoDisconnectTimer();
        _mstscLaunchedForSession = true;
        _autoLaunchPending = false;

        bool isOneClickP2PSwitch = !isAutoLaunch && _p2pReadyInBackground && !_p2pSwitchInProgress;
        List<int> oldRelayPids = isOneClickP2PSwitch ? _trackedMstscPids.ToList() : [];
        string switchTargetRemote = _p2pBackgroundRemoteAddr;

        string preset = IsSelectedHostActiveTunnel()
            ? ((CmbRdpPreset.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? _connectingHost.PreferredPreset ?? "p2p_hq")
            : (!string.IsNullOrWhiteSpace(_connectingHost.PreferredPreset) ? _connectingHost.PreferredPreset : (_data.Preferences?.DefaultRdpPreset ?? "p2p_hq"));
        bool shareClipboard = _data.Preferences?.RedirectClipboard ?? true;
        bool sharePrinters = _data.Preferences?.RedirectPrinters ?? true;
        Process? proc = null;
        try
        {
            proc = RdpLauncher.LaunchMstsc(_activeLocalEndpoint, _connectingHost.RdpUsername, preset, shareClipboard, sharePrinters);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"唤起 mstsc.exe 失败: {ex.Message}");
            SetLiveTunnelMessage("唤起 Windows 远程桌面失败：" + ex.Message);
            return;
        }

        int? launchedPid = null;
        if (proc is not null)
        {
            try
            {
                launchedPid = proc.Id;
                _trackedMstscPids.Add(proc.Id);
            }
            catch { }
            _activeMstscCount++;
            int pidForWait = launchedPid ?? 0;
            _ = Task.Run(async () =>
            {
                try
                {
                    await proc.WaitForExitAsync();
                }
                catch { }
                finally
                {
                    try { proc.Dispose(); } catch { }
                }

                try
                {
                    await Dispatcher.InvokeAsync(() => OnTrackedMstscExited(sessionId, pidForWait));
                }
                catch { }
            });
        }

        if (isOneClickP2PSwitch && oldRelayPids.Count > 0 && launchedPid is int newPid && newPid > 0)
        {
            _p2pReadyInBackground = false;
            _p2pSwitchInProgress = true;
            _p2pSwitchNewPid = newPid;
            if (IsSelectedHostActiveTunnel())
            {
                BtnLaunchMstscNow.IsEnabled = false;
            }
            SetTunnelBadge("正在切换 P2P...", "BrandSoftBg", "BrandPrimary");
            SetSidebarTunnel("主动连接：切换 P2P", DotBrand, _connectingHost.Name);
            SetLiveTunnelMessage($"正在通过 P2P 直连 ({switchTargetRemote}) 打开新桌面接管当前会话，接管成功后将自动关闭旧中转窗口...");
            UpdateLaunchMstscButtonAppearance();
            AppendLog("info", $"开始一键切换至 P2P 直连 ({switchTargetRemote})：新 mstsc PID={newPid}，待自动清理旧中转窗口 PID=[{string.Join(", ", oldRelayPids)}]");
            SendUiTelemetry("ui_mstsc_launch", "p2p_switch_start", ok: true, fields: new Dictionary<string, object?>
            {
                ["preset"] = preset,
                ["isAutoLaunch"] = isAutoLaunch,
                ["isOneClickP2PSwitch"] = true,
                ["oldRelayCount"] = oldRelayPids.Count
            });
            StartP2PSwitchTakeoverMonitor(sessionId, newPid, oldRelayPids, _activeLocalEndpoint, switchTargetRemote);
            return;
        }

        if (_p2pReadyInBackground)
        {
            _hasFallenBackToRelay = false;
            _p2pReadyInBackground = false;
            SetTunnelBadge("P2P 直连 · 低延迟", "SuccessBg", "SuccessText");
            SetSidebarTunnel("主动连接：P2P 直连", DotSuccess, _connectingHost.Name);
            SetLiveTunnelMessage($"已通过新会话切换至 P2P 直连 ({switchTargetRemote}) 并打开远程桌面。");
            UpdateLaunchMstscButtonAppearance();
        }
        else if (!isAutoLaunch)
        {
            SetLiveTunnelMessage($"已再次打开连向「{_connectingHost.Name}」的远程桌面。");
        }

        AppendLog("info", isAutoLaunch
            ? $"隧道已就绪，已自动打开原生 mstsc.exe -> {_activeLocalEndpoint}（预设：{preset}）"
            : $"已唤起原生 mstsc.exe -> {_activeLocalEndpoint}（预设：{preset}）");
        SendUiTelemetry("ui_mstsc_launch", isAutoLaunch ? "auto" : "manual", ok: true, fields: new Dictionary<string, object?>
        {
            ["preset"] = preset,
            ["isAutoLaunch"] = isAutoLaunch,
            ["hasFallenBackToRelay"] = _hasFallenBackToRelay
        });
    }

    private void StartP2PSwitchTakeoverMonitor(
        long sessionId,
        int newPid,
        List<int> oldRelayPids,
        string localEndpoint,
        string targetRemote)
    {
        CancelP2PSwitchMonitor();
        var cts = new CancellationTokenSource();
        _p2pSwitchCts = cts;
        var ct = cts.Token;

        _ = Task.Run(async () =>
        {
            var remainingOld = new List<int>(oldRelayPids);
            var sw = Stopwatch.StartNew();
            DateTime? newEstablishedSince = null;
            int closedCount = 0;

            try
            {
                while (!ct.IsCancellationRequested && sw.ElapsedMilliseconds < P2PSwitchTakeoverWaitMs)
                {
                    await Task.Delay(350, ct);

                    if (!IsProcessAlive(newPid))
                    {
                        long abortMs = sw.ElapsedMilliseconds;
                        RunOnUi(() => OnP2PSwitchAborted(sessionId, newPid, targetRemote, timedOut: false, elapsedMs: abortMs));
                        return;
                    }

                    bool newEstab = TcpConnectionHelper.HasEstablishedTcpTo(newPid, localEndpoint);
                    if (newEstab)
                    {
                        newEstablishedSince ??= DateTime.UtcNow;
                    }
                    else
                    {
                        newEstablishedSince = null;
                    }

                    // Only close an old relay mstsc window once the new P2P mstsc holds a continuous Established TCP stream
                    // for >= 500ms AND the old relay mstsc has lost its Established TCP stream (confirming remote RDP takeover),
                    // preventing any accidental termination if the user is still typing credentials or cancels.
                    if (newEstab && newEstablishedSince.HasValue && (DateTime.UtcNow - newEstablishedSince.Value).TotalMilliseconds >= 500)
                    {
                        for (int i = remainingOld.Count - 1; i >= 0; i--)
                        {
                            int oldPid = remainingOld[i];
                            if (!IsProcessAlive(oldPid))
                            {
                                remainingOld.RemoveAt(i);
                                continue;
                            }
                            if (!TcpConnectionHelper.HasEstablishedTcpTo(oldPid, localEndpoint))
                            {
                                if (CloseMstscProcessSafely(oldPid))
                                {
                                    closedCount++;
                                }
                                remainingOld.RemoveAt(i);
                            }
                        }

                        if (remainingOld.Count == 0)
                        {
                            int totalClosed = closedCount;
                            long doneMs = sw.ElapsedMilliseconds;
                            RunOnUi(() => OnP2PSwitchCompleted(sessionId, newPid, targetRemote, totalClosed, oldWindowsRemaining: false, elapsedMs: doneMs));
                            return;
                        }
                    }
                }

                if (ct.IsCancellationRequested) return;

                bool finalNewEstab = IsProcessAlive(newPid) && TcpConnectionHelper.HasEstablishedTcpTo(newPid, localEndpoint);
                int finalClosed = closedCount;
                long finalMs = sw.ElapsedMilliseconds;
                RunOnUi(() =>
                {
                    if (finalNewEstab)
                    {
                        OnP2PSwitchCompleted(sessionId, newPid, targetRemote, finalClosed, oldWindowsRemaining: remainingOld.Count > 0, elapsedMs: finalMs);
                    }
                    else
                    {
                        OnP2PSwitchAborted(sessionId, newPid, targetRemote, timedOut: true, elapsedMs: finalMs);
                    }
                });
            }
            catch (TaskCanceledException) { }
            catch { }
        }, ct);
    }

    private void OnP2PSwitchCompleted(long sessionId, int newPid, string targetRemote, int closedCount, bool oldWindowsRemaining, long elapsedMs = 0)
    {
        if (sessionId != _tunnelSessionId || !_p2pSwitchInProgress || _p2pSwitchNewPid != newPid)
            return;

        CancelP2PSwitchMonitor();
        _p2pSwitchInProgress = false;
        _p2pSwitchNewPid = 0;
        _hasFallenBackToRelay = false;
        _p2pReadyInBackground = false;
        if (IsSelectedHostActiveTunnel())
        {
            BtnLaunchMstscNow.IsEnabled = !string.IsNullOrWhiteSpace(_activeLocalEndpoint);
        }
        SetTunnelBadge("P2P 直连 · 低延迟", "SuccessBg", "SuccessText");
        SetSidebarTunnel("主动连接：P2P 直连", DotSuccess, _connectingHost?.Name);
        UpdateLaunchMstscButtonAppearance();

        string msg = oldWindowsRemaining
            ? $"已切换至 P2P 直连 ({targetRemote})；旧桌面仍保持独立会话未强制关闭，可按需手动关闭。"
            : (closedCount > 0
                ? $"已切换至 P2P 直连 ({targetRemote})，并自动关闭了 {closedCount} 个旧中转窗口。"
                : $"已切换至 P2P 直连 ({targetRemote}) 并接管远程桌面。");
        SetLiveTunnelMessage(msg);
        AppendLog("info", msg);
        SendUiTelemetry("p2p_takeover", "completed", ok: true, costMs: elapsedMs, fields: new Dictionary<string, object?>
        {
            ["closedCount"] = closedCount,
            ["oldWindowsRemaining"] = oldWindowsRemaining
        });
    }

    private void OnP2PSwitchAborted(long sessionId, int newPid, string targetRemote, bool timedOut = false, long elapsedMs = 0)
    {
        if (sessionId != _tunnelSessionId || !_p2pSwitchInProgress || _p2pSwitchNewPid != newPid)
            return;

        CancelP2PSwitchMonitor();
        _p2pSwitchInProgress = false;
        _p2pSwitchNewPid = 0;
        if (IsSelectedHostActiveTunnel())
        {
            BtnLaunchMstscNow.IsEnabled = !string.IsNullOrWhiteSpace(_activeLocalEndpoint);
        }

        if (_trackedMstscPids.Count > 0)
        {
            _hasFallenBackToRelay = true;
            _p2pReadyInBackground = true;
            _p2pBackgroundRemoteAddr = targetRemote;
            SetTunnelBadge("中转中 · 可切 P2P", "WarningBg", "WarningText");
            SetSidebarTunnel("主动连接：可切 P2P", DotWarning, _connectingHost?.Name);
            string msg = timedOut
                ? "等待新 P2P 桌面接管超时，已保留原加密中转窗口；可随时再次点击「立即切换 P2P（保留桌面）」。"
                : "新 P2P 桌面窗口已关闭，已保留原加密中转桌面；可随时再次点击「立即切换 P2P（保留桌面）」。";
            SetLiveTunnelMessage(msg);
            AppendLog("warn", msg);
        }
        SendUiTelemetry("p2p_takeover", timedOut ? "timeout" : "aborted", ok: false, costMs: elapsedMs, reason: timedOut ? "takeover_timeout_25s" : "new_mstsc_closed");
        UpdateLaunchMstscButtonAppearance();
    }

    private void CancelP2PSwitchMonitor()
    {
        if (_p2pSwitchCts is null) return;
        try { _p2pSwitchCts.Cancel(); } catch { }
        try { _p2pSwitchCts.Dispose(); } catch { }
        _p2pSwitchCts = null;
    }

    private static bool IsProcessAlive(int pid)
    {
        if (pid <= 0) return false;
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }

    private static bool CloseMstscProcessSafely(int pid)
    {
        if (pid <= 0) return false;
        try
        {
            using var proc = Process.GetProcessById(pid);
            if (proc.HasExited) return true;
            if (!string.Equals(proc.ProcessName, "mstsc", StringComparison.OrdinalIgnoreCase))
                return false;

            try
            {
                if (proc.CloseMainWindow() && proc.WaitForExit(500))
                    return true;
            }
            catch { }

            if (!proc.HasExited)
            {
                proc.Kill();
                proc.WaitForExit(1000);
            }
            return true;
        }
        catch (ArgumentException)
        {
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void OnTrackedMstscExited(long sessionId, int exitedPid)
    {
        if (sessionId != _tunnelSessionId || !_engine.IsVisitorRunning)
            return;

        if (exitedPid > 0)
        {
            _trackedMstscPids.Remove(exitedPid);
        }
        _activeMstscCount = Math.Max(0, _activeMstscCount - 1);

        if (_p2pSwitchInProgress && exitedPid > 0 && exitedPid == _p2pSwitchNewPid)
        {
            OnP2PSwitchAborted(sessionId, exitedPid, _p2pBackgroundRemoteAddr);
        }

        if (_activeMstscCount > 0)
            return;

        bool autoDisconnect = _data.Preferences?.AutoDisconnectOnMstscExit ?? true;
        if (!autoDisconnect)
        {
            AppendLog("info", "检测到远程桌面窗口已关闭（已在设置中关闭自动断开，隧道继续保持）。");
            SetLiveTunnelMessage("远程桌面窗口已关闭，隧道保持运行（可点击「再次打开桌面」或手动「断开连接」）。");
            return;
        }

        StartAutoDisconnectCountdown(sessionId);
    }

    private void StartAutoDisconnectCountdown(long sessionId)
    {
        CancelAutoDisconnectTimer();
        var cts = new CancellationTokenSource();
        _autoDisconnectCts = cts;
        var ct = cts.Token;

        AppendLog("info", $"检测到远程桌面窗口已关闭，将在 {AutoDisconnectGraceSeconds} 秒后自动断开隧道...");

        _ = Task.Run(async () =>
        {
            try
            {
                for (int remaining = AutoDisconnectGraceSeconds; remaining > 0; remaining--)
                {
                    int sec = remaining;
                    await Dispatcher.InvokeAsync(() =>
                    {
                        if (ct.IsCancellationRequested || sessionId != _tunnelSessionId) return;
                        SetLiveTunnelMessage($"远程桌面窗口已关闭，将在 {sec} 秒后自动断开隧道（点击「再次打开桌面」可取消）。");
                    });
                    await Task.Delay(1000, ct);
                }

                await Dispatcher.InvokeAsync(() =>
                {
                    if (ct.IsCancellationRequested || sessionId != _tunnelSessionId || _activeMstscCount > 0 || !_engine.IsVisitorRunning)
                        return;

                    string hostName = _connectingHost?.Name ?? "远端主机";
                    AppendLog("info", $"连向「{hostName}」的远程桌面已关闭，已自动断开隧道以释放连接。");
                    _tunnelSessionId++;
                    _prewarmCts?.Cancel();
                    CancelAutoDisconnectTimer();
                    _engine.StopVisitor();
                    ResetTunnelUi("远程桌面窗口已关闭，已自动断开隧道。");
                });
            }
            catch (TaskCanceledException) { }
        }, ct);
    }

    private void CancelAutoDisconnectTimer()
    {
        if (_autoDisconnectCts is null) return;
        try { _autoDisconnectCts.Cancel(); } catch { }
        try { _autoDisconnectCts.Dispose(); } catch { }
        _autoDisconnectCts = null;
    }

    private void OnVisitorExited(long sessionId, int exitCode)
    {
        RunOnUi(() =>
        {
            if (sessionId != _tunnelSessionId) return;
            if (!_engine.IsVisitorRunning)
            {
                ResetTunnelUi(exitCode == 0 ? "远程隧道已关闭。" : $"连接中断 (ExitCode={exitCode})，可在「运行日志」查看详情。");
            }
        });
    }

    private void ResetTunnelUi(string message)
    {
        _prewarmCts?.Cancel();
        CancelP2PSwitchMonitor();
        CancelAutoDisconnectTimer();
        _connectingHost = null;
        BtnConnectMstsc.Content = "连接远程桌面";
        BtnConnectMstsc.Visibility = Visibility.Visible;
        BtnLaunchMstscNow.Visibility = Visibility.Collapsed;
        BtnDisconnect.Content = "断开连接";
        BtnDisconnect.Visibility = Visibility.Collapsed;
        BtnConnectOnly.IsEnabled = true;
        _activeLocalEndpoint = string.Empty;
        _activeTelemetrySessionId = string.Empty;
        _prewarmStartedUtc = DateTime.MinValue;
        _autoLaunchPending = false;
        _mstscLaunchedForSession = false;
        _prewarmScheduled = false;
        _stunRetryInProgress = false;
        _hasFallenBackToRelay = false;
        _p2pReadyInBackground = false;
        _p2pSwitchInProgress = false;
        _p2pSwitchNewPid = 0;
        _p2pBackgroundRemoteAddr = string.Empty;
        _sessionForceRelay = false;
        _sessionKeepTunnelOpen = true;
        _sessionEffectiveProtocol = string.Empty;
        _sessionWireProtocol = string.Empty;
        _sessionTlsVerified = false;
        _liveLocalAddrText = "-";
        _liveRemoteAddrText = "-";
        _liveNatTypeText = "-";
        _liveTransportText = "-";
        _activeMstscCount = 0;
        _trackedMstscPids.Clear();
        _liveBadgeText = "未连接";
        _liveBadgeBgKey = "NeutralPillBg";
        _liveBadgeFgKey = "TextSecondary";
        _liveTunnelMessage = message;
        UpdateLaunchMstscButtonAppearance();
        ApplyTunnelBadge(_liveBadgeText, _liveBadgeBgKey, _liveBadgeFgKey);
        TxtLiveLocalAddr.Text = "-";
        TxtLiveRemoteAddr.Text = "-";
        TxtLiveNatType.Text = "-";
        TxtLiveTransport.Text = "-";
        TxtTunnelMessage.Text = message;
        SetSidebarTunnel("主动连接：未连接", DotNeutral, targetHostName: null);
        SyncHostListSessionIndicators();
    }

    private void UpdateLaunchMstscButtonAppearance()
    {
        if (_p2pSwitchInProgress)
        {
            BtnLaunchMstscNow.Content = "正在切换 P2P...";
            BtnLaunchMstscNow.ToolTip = "正在通过 P2P 直连打开新桌面接管当前会话，接管完成后将自动关闭旧中转窗口。";
        }
        else if (_p2pReadyInBackground)
        {
            BtnLaunchMstscNow.Content = "立即切换 P2P（保留桌面）";
            BtnLaunchMstscNow.ToolTip = "通过已打通的 P2P 通道打开新桌面无缝接管当前会话，并自动关闭旧中转窗口（远端已打开的程序和窗口均保留）。";
        }
        else
        {
            BtnLaunchMstscNow.Content = "再次打开桌面";
            BtnLaunchMstscNow.ToolTip = "重新打开一个指向当前加密隧道的 Windows 远程桌面窗口。";
        }

        if (_traySwitchP2PItem is not null)
        {
            _traySwitchP2PItem.Visible = _engine.IsVisitorRunning && _p2pReadyInBackground && !_p2pSwitchInProgress;
        }
    }

    private void SetLiveTunnelMessage(string message)
    {
        _liveTunnelMessage = message;
        if (!_engine.IsVisitorRunning || IsSelectedHostActiveTunnel())
        {
            TxtTunnelMessage.Text = message;
        }
    }

    private void SetTunnelBadge(string text, string bgKey, string fgKey)
    {
        _liveBadgeText = text;
        _liveBadgeBgKey = bgKey;
        _liveBadgeFgKey = fgKey;
        if (!_engine.IsVisitorRunning || IsSelectedHostActiveTunnel())
        {
            ApplyTunnelBadge(text, bgKey, fgKey);
        }
        SyncHostListSessionIndicators();
    }

    private void ApplyTunnelBadge(string text, string bgKey, string fgKey)
    {
        TxtTunnelModeBadge.Text = text;
        BadgeTunnelMode.Background = (Brush)FindResource(bgKey);
        TxtTunnelModeBadge.Foreground = (Brush)FindResource(fgKey);
    }

    private void SetSidebarTunnel(string statusText, Brush dotBrush, string? targetHostName)
    {
        TxtSidebarTunnel.Text = statusText;
        DotSidebarTunnel.Fill = dotBrush;
        if (string.IsNullOrWhiteSpace(targetHostName))
        {
            TxtSidebarTarget.Visibility = Visibility.Collapsed;
            TxtSidebarTarget.Text = string.Empty;
            TxtSidebarTarget.ToolTip = null;
        }
        else
        {
            TxtSidebarTarget.Text = $"→ {targetHostName}";
            TxtSidebarTarget.ToolTip = $"目标主机：{targetHostName}";
            TxtSidebarTarget.Visibility = Visibility.Visible;
        }

        if (_trayIcon is not null)
        {
            string tip = string.IsNullOrWhiteSpace(targetHostName)
                ? $"FRDP · {statusText}"
                : $"FRDP · {statusText} → {targetHostName}";
            _lastTrayBaseTip = tip;
            RefreshTrayAppearance();
        }
        if (_trayDisconnectItem is not null)
        {
            _trayDisconnectItem.Enabled = _engine.IsVisitorRunning;
        }
    }

    private void SetSidebarHostSvc(string statusText, Brush dotBrush)
    {
        TxtSidebarHostSvc.Text = statusText;
        DotSidebarHostSvc.Fill = dotBrush;
    }

    // ========================== REMOTE CONTROL AWARENESS & TRAY ICON ==========================

    private void StartRemoteActivityMonitor()
    {
        if (_remoteMonitor is not null) return;
        _remoteMonitor = new RemoteActivityMonitor(Dispatcher);
        _remoteMonitor.StateChanged += state => RunOnUi(() => ApplyRemoteActivityState(state));
        _remoteMonitor.LocalConsoleReturned += args => RunOnUi(() =>
        {
            ApplyRemoteActivityState(args.LatestState);
            CheckAndNotifyAwayRemoteSessions(args.LatestState, args.WasJustTakenOver, args.TakenOverSession);
        });
        _remoteMonitor.Start(this);
    }

    private void ApplyRemoteActivityState(RemoteActivityState state)
    {
        _remoteState = state;
        bool isControlled = state.IsBeingControlled;
        var primary = state.PrimaryActiveSession;

        // 1. Log transitions cleanly
        if (isControlled && primary is not null)
        {
            string key = $"{primary.SessionId}|{primary.ClientName}|{primary.AccessChannel}|{primary.PeerAddr}";
            if (!_lastLoggedControlledState || !string.Equals(key, _lastLoggedControlledKey, StringComparison.Ordinal))
            {
                _lastLoggedControlledState = true;
                _lastLoggedControlledKey = key;
                string ch = RemoteActivityMonitor.FormatAccessChannel(primary.AccessChannel);
                string peerPart = string.IsNullOrWhiteSpace(primary.PeerAddr) ? "" : $" ({primary.PeerAddr})";
                AppendLog("warn", $"[被控提醒] 当前主机正被「{primary.ClientName}」（账号：{primary.UserName}，方式：{ch}{peerPart}）远程控制。");
            }
        }
        else if (_lastLoggedControlledState)
        {
            _lastLoggedControlledState = false;
            _lastLoggedControlledKey = string.Empty;
            AppendLog("info", "[被控提醒] 远程控制会话已结束，当前主机已恢复空闲待命状态。");
        }

        // 2. Sidebar & Step 2 host service status indicator
        UpdateSidebarHostControlUi();
        UpdateHostServicePillUi();

        // 3. Top global alert banner
        if (isControlled && primary is not null)
        {
            string extraCount = state.ActiveSessions.Count > 1 ? $"（共 {state.ActiveSessions.Count} 个远程会话）" : string.Empty;
            TxtBannerBeingControlledTitle.Text = $"当前主机正被「{primary.ClientName}」远程控制{extraCount}";
            TxtBannerBeingControlledDetail.Text = FormatActiveSessionMeta(primary);
            BannerBeingControlled.Visibility = Visibility.Visible;
        }
        else
        {
            BannerBeingControlled.Visibility = Visibility.Collapsed;
        }

        // 4. Remote Activity card inside PageSetup
        if (isControlled && primary is not null)
        {
            TxtPillRemoteControlState.Text = "正被远控";
            PillRemoteControlState.Background = (Brush)FindResource("DangerBg");
            TxtPillRemoteControlState.Foreground = (Brush)FindResource("DangerText");

            string extraCount = state.ActiveSessions.Count > 1 ? $"（共 {state.ActiveSessions.Count} 个活动远程会话）" : string.Empty;
            TxtRemoteActiveTitle.Text = $"正被「{primary.ClientName}」远程控制{extraCount}";
            TxtRemoteActiveMeta.Text = FormatActiveSessionMeta(primary);
            PanelRemoteControlActive.Visibility = Visibility.Visible;
            PanelRemoteControlIdle.Visibility = Visibility.Collapsed;
        }
        else
        {
            TxtPillRemoteControlState.Text = "空闲待命";
            PillRemoteControlState.Background = (Brush)FindResource("NeutralPillBg");
            TxtPillRemoteControlState.Foreground = (Brush)FindResource("TextSecondary");

            PanelRemoteControlActive.Visibility = Visibility.Collapsed;
            PanelRemoteControlIdle.Visibility = Visibility.Visible;
        }

        // 5. LegalNotice state pill & checkbox sync (only overwrite checkbox when snapshot comes from host service)
        if (state.ServiceSnapshotAvailable)
        {
            SyncLegalNoticeCheckboxUi(state.LegalNoticeEnabled, state.LegalNoticeActive);
        }
        else
        {
            UpdateLegalNoticePill(ChkLegalNoticeOnRemote.IsChecked == true, state.LegalNoticeActive);
        }

        // 6. Recent remote sessions audit list
        RenderRecentRemoteSessions(state.RecentSessions);

        // 7. System Tray icon & tooltip (explicitly ONLY switches NotifyIcon, never Window.Icon or TaskbarItemInfo)
        RefreshTrayAppearance();
    }

    private void UpdateSidebarHostControlUi()
    {
        if (_remoteState.IsBeingControlled && _remoteState.PrimaryActiveSession is { } primary)
        {
            SetSidebarHostSvc("被动连接：正被远控", DotDanger);
            TxtSidebarHostSvc.Foreground = (Brush)FindResource("DangerText");
            string shortChan = primary.AccessChannel switch
            {
                "frdp_p2p" => "P2P",
                "frdp_relay" => "中转",
                "frdp_tunnel" => "FRDP",
                "direct_rdp" => "直连 RDP",
                _ => "RDP"
            };
            TxtSidebarRemoteClient.Text = $"← {primary.ClientName} · {shortChan}";
            TxtSidebarRemoteClient.ToolTip = $"当前正被「{primary.ClientName}」远程控制\n{FormatActiveSessionMeta(primary)}";
            TxtSidebarRemoteClient.Visibility = Visibility.Visible;
            return;
        }

        TxtSidebarHostSvc.Foreground = (Brush)FindResource("TextSecondary");
        TxtSidebarRemoteClient.Visibility = Visibility.Collapsed;
        TxtSidebarRemoteClient.Text = string.Empty;
        TxtSidebarRemoteClient.ToolTip = null;

        bool effectiveHostRunning = _remoteState.ServiceSnapshotAvailable
            ? _remoteState.ServiceRunning
            : _hostServiceRunning;
        if (effectiveHostRunning)
        {
            if (_currentHostConfigIssue == HostConfigIssue.ForceGuestNlaConflict)
            {
                SetSidebarHostSvc("被动连接：配置冲突", DotWarning);
            }
            else if (_currentHostConfigIssue == HostConfigIssue.RdpDisabled)
            {
                SetSidebarHostSvc("被动连接：RDP 异常", DotWarning);
            }
            else if (_remoteState.ServiceSnapshotAvailable && !_remoteState.TunnelOnline)
            {
                if (string.Equals(_remoteState.TunnelState, "error", StringComparison.OrdinalIgnoreCase))
                {
                    SetSidebarHostSvc("被动连接：中转异常", DotDanger);
                }
                else if (string.Equals(_remoteState.TunnelState, "connecting", StringComparison.OrdinalIgnoreCase))
                {
                    SetSidebarHostSvc("被动连接：中转重连", DotWarning);
                }
                else
                {
                    SetSidebarHostSvc("被动连接：已开启", DotSuccess);
                }
            }
            else if (_remoteState.TunnelOnline &&
                     string.Equals(_remoteState.TunnelProtocol, "tcp", StringComparison.OrdinalIgnoreCase) &&
                     string.Equals(_localHostInfo?.Protocol, "quic", StringComparison.OrdinalIgnoreCase))
            {
                SetSidebarHostSvc("被动连接：在线(TCP回退)", DotSuccess);
            }
            else
            {
                SetSidebarHostSvc(_remoteState.TunnelOnline ? "被动连接：已在线" : "被动连接：已开启", DotSuccess);
            }
        }
        else if (_hostServiceInstalled)
        {
            SetSidebarHostSvc("被动连接：已停止", DotWarning);
        }
        else
        {
            SetSidebarHostSvc("被动连接：未开启", DotNeutral);
        }
    }

    private void UpdateHostServicePillUi()
    {
        if (PillSvc is null || TxtPillSvc is null) return;
        bool running = _remoteState.ServiceSnapshotAvailable
            ? _remoteState.ServiceRunning
            : _hostServiceRunning;
        if (!running)
        {
            SetPill(PillSvc, TxtPillSvc, "后台服务未启动", false);
            PillSvc.ToolTip = null;
            return;
        }

        if (_remoteState.ServiceSnapshotAvailable && _remoteState.TunnelOnline)
        {
            string proto = _remoteState.TunnelProtocol?.Trim().ToUpperInvariant() ?? string.Empty;
            bool fellBackTcp = proto == "TCP" && string.Equals(_localHostInfo?.Protocol, "quic", StringComparison.OrdinalIgnoreCase);
            string tag = fellBackTcp ? "TCP回退" : proto;
            SetPill(PillSvc, TxtPillSvc, string.IsNullOrEmpty(tag) ? "中转已在线" : $"中转在线 ({tag})", true);
            string wire = string.IsNullOrWhiteSpace(_remoteState.TunnelWireProtocol) ? "" : $" · Wire {_remoteState.TunnelWireProtocol}";
            string tls = _remoteState.TunnelTlsVerified ? " · TLS 证书已校验" : " · TLS";
            PillSvc.ToolTip = $"FRDPHostService 隧道在线 ({(string.IsNullOrEmpty(tag) ? "TLS" : tag)}{wire}{tls})";
        }
        else if (_remoteState.ServiceSnapshotAvailable && string.Equals(_remoteState.TunnelState, "error", StringComparison.OrdinalIgnoreCase))
        {
            SetPillWarning(PillSvc, TxtPillSvc, "中转连接异常");
            PillSvc.ToolTip = string.IsNullOrWhiteSpace(_remoteState.TunnelLastError)
                ? "FRDPHostService 已运行，但连接公网中转失败"
                : _remoteState.TunnelLastError;
        }
        else if (_remoteState.ServiceSnapshotAvailable && string.Equals(_remoteState.TunnelState, "connecting", StringComparison.OrdinalIgnoreCase))
        {
            SetPillWarning(PillSvc, TxtPillSvc, "中转重连中...");
            PillSvc.ToolTip = string.IsNullOrWhiteSpace(_remoteState.TunnelLastError)
                ? "FRDPHostService 正在连接公网中转服务器"
                : _remoteState.TunnelLastError;
        }
        else
        {
            SetPill(PillSvc, TxtPillSvc, "后台服务运行中", true);
            PillSvc.ToolTip = null;
        }
    }

    private void RefreshTrayAppearance()
    {
        if (_trayIcon is null) return;

        bool isControlled = _remoteState.IsBeingControlled;
        var primary = _remoteState.PrimaryActiveSession;

        if (isControlled != _trayShowingRemoteAlert)
        {
            _trayShowingRemoteAlert = isControlled;
            Icon? targetIcon = isControlled
                ? (_trayRemoteAlertIcon ?? _trayAppIcon)
                : _trayAppIcon;
            if (targetIcon is not null)
            {
                _trayIcon.Icon = targetIcon;
            }
        }

        if (_trayRemoteStatusItem is not null)
        {
            if (isControlled && primary is not null)
            {
                string ch = RemoteActivityMonitor.FormatAccessChannel(primary.AccessChannel);
                _trayRemoteStatusItem.Text = $"正被 {primary.ClientName} 远程控制 ({ch})";
                _trayRemoteStatusItem.Visible = true;
            }
            else
            {
                _trayRemoteStatusItem.Visible = false;
            }
        }

        string tip;
        if (_upgradeCountdownActive)
        {
            string clock = FormatCountdown(_upgradeRemaining);
            string baseUpgrade = _upgradeCountdownPaused ? $"升级已暂停 {clock}" : $"升级倒计时 {clock}";
            tip = isControlled && primary is not null
                ? $"FRDP · 被控:{primary.ClientName} · {baseUpgrade}"
                : $"FRDP · {baseUpgrade}";
        }
        else if (isControlled && primary is not null)
        {
            tip = _engine.IsVisitorRunning && _connectingHost is not null
                ? $"FRDP · 正被 {primary.ClientName} 远控 | 连向 {_connectingHost.Name}"
                : $"FRDP · 正被 {primary.ClientName} 远程控制";
        }
        else
        {
            tip = _lastTrayBaseTip;
        }
        _trayIcon.Text = tip.Length > 63 ? tip[..63] : tip;
    }

    private void SyncLegalNoticeCheckboxUi(bool enabled, bool active)
    {
        _syncingLegalNoticeUi = true;
        try
        {
            ChkLegalNoticeOnRemote.IsChecked = enabled;
        }
        finally
        {
            _syncingLegalNoticeUi = false;
        }
        UpdateLegalNoticePill(enabled, active);
    }

    private void UpdateLegalNoticePill(bool enabled, bool active)
    {
        if (active)
        {
            TxtPillLegalNoticeState.Text = "拦截生效中";
            PillLegalNoticeState.Background = (Brush)FindResource("DangerBg");
            TxtPillLegalNoticeState.Foreground = (Brush)FindResource("DangerText");
        }
        else if (enabled)
        {
            TxtPillLegalNoticeState.Text = "已开启（远控时自动生效）";
            PillLegalNoticeState.Background = (Brush)FindResource("SuccessBg");
            TxtPillLegalNoticeState.Foreground = (Brush)FindResource("SuccessText");
        }
        else
        {
            TxtPillLegalNoticeState.Text = "未开启";
            PillLegalNoticeState.Background = (Brush)FindResource("NeutralPillBg");
            TxtPillLegalNoticeState.Foreground = (Brush)FindResource("TextSecondary");
        }
    }

    private void RenderRecentRemoteSessions(List<RemoteSessionRecord> records)
    {
        if (records.Count == 0)
        {
            TxtRecentRemoteCount.Text = "0 条";
            TxtRecentRemoteEmpty.Visibility = Visibility.Visible;
            ScrollRecentRemote.Visibility = Visibility.Collapsed;
            LstRecentRemoteSessions.ItemsSource = null;
            return;
        }

        TxtRecentRemoteCount.Text = $"近 {records.Count} 条";
        TxtRecentRemoteEmpty.Visibility = Visibility.Collapsed;
        ScrollRecentRemote.Visibility = Visibility.Visible;

        var items = new List<RemoteSessionDisplayItem>(Math.Min(records.Count, 15));
        var activeBg = (Brush)FindResource("DangerBg");
        var activeFg = (Brush)FindResource("DangerText");
        var takeoverBg = (Brush)FindResource("WarningBg");
        var takeoverFg = (Brush)FindResource("WarningText");
        var neutralBg = (Brush)FindResource("NeutralPillBg");
        var neutralFg = (Brush)FindResource("TextSecondary");

        foreach (var r in records.Take(15))
        {
            bool isActive = string.IsNullOrWhiteSpace(r.DisconnectedAt);
            bool isTakeover = string.Equals(r.EndReason, "local_takeover", StringComparison.OrdinalIgnoreCase);

            string client = string.IsNullOrWhiteSpace(r.ClientName) ? "远端主机" : r.ClientName;
            string userPart = string.IsNullOrWhiteSpace(r.UserName) ? string.Empty : $" · 账号 {r.UserName}";
            string channel = RemoteActivityMonitor.FormatAccessChannel(r.AccessChannel);
            string peerPart = string.IsNullOrWhiteSpace(r.PeerAddr) ? string.Empty : $" · 来源 {r.PeerAddr}";
            string durPart = isActive ? string.Empty : $" · 持续 {FormatDurationCN(r.DurationSec)}";

            items.Add(new RemoteSessionDisplayItem
            {
                PrimaryLine = $"{client}{userPart}",
                DetailLine = $"{channel}{peerPart}{durPart}",
                TimeRangeLine = FormatSessionTimeRange(r.ConnectedAt, r.DisconnectedAt),
                StatusText = RemoteActivityMonitor.FormatEndReason(r.EndReason),
                StatusBg = isActive ? activeBg : (isTakeover ? takeoverBg : neutralBg),
                StatusFg = isActive ? activeFg : (isTakeover ? takeoverFg : neutralFg)
            });
        }
        LstRecentRemoteSessions.ItemsSource = items;
    }

    private void CheckAndNotifyAwayRemoteSessions(RemoteActivityState state, bool wasJustTakenOver, ActiveRemoteSession? takenOverSession)
    {
        // Never consume or show local-owner unlock alerts while the current desktop session is itself remote RDP.
        if (state.IsCurrentSessionRemote) return;

        _data.Preferences ??= new AppPreferences();
        bool notifyEnabled = _data.Preferences.NotifyRemoteControlOnUnlock;

        var completed = state.RecentSessions
            .Where(r => !string.IsNullOrWhiteSpace(r.DisconnectedAt) && !string.IsNullOrWhiteSpace(r.Id))
            .ToList();

        string lastSeenId = _data.Preferences.LastSeenRemoteRecordId ?? string.Empty;
        var unseen = new List<RemoteSessionRecord>();
        foreach (var rec in completed)
        {
            if (!string.IsNullOrEmpty(lastSeenId) && string.Equals(rec.Id, lastSeenId, StringComparison.Ordinal))
            {
                break;
            }
            if (string.IsNullOrEmpty(lastSeenId))
            {
                // On first run before any record has been acknowledged, only alert sessions ended within the last 12 hours.
                if (DateTimeOffset.TryParse(rec.DisconnectedAt, out var endedAt) &&
                    DateTimeOffset.Now - endedAt > TimeSpan.FromHours(12))
                {
                    break;
                }
            }
            unseen.Add(rec);
        }

        if (notifyEnabled && _trayIcon is not null)
        {
            if (wasJustTakenOver)
            {
                var latestTakeover = unseen.FirstOrDefault(r => string.Equals(r.EndReason, "local_takeover", StringComparison.OrdinalIgnoreCase))
                    ?? unseen.FirstOrDefault();
                string who = takenOverSession?.ClientName
                    ?? latestTakeover?.ClientName
                    ?? "远端主机";
                string ch = RemoteActivityMonitor.FormatAccessChannel(takenOverSession?.AccessChannel ?? latestTakeover?.AccessChannel);
                string body = $"刚才正被「{who}」（{ch}）远程控制，您接管本地桌面后已自动中断远端会话。";
                _balloonAction = TrayBalloonAction.OpenRemoteActivity;
                _trayIcon.ShowBalloonTip(5500, "已接管本地桌面 · 远控已断开", body, Forms.ToolTipIcon.Warning);
                AppendLog("warn", $"[本地接管] {body}");
            }
            else if (unseen.Count > 0)
            {
                var latest = unseen[0];
                string who = string.IsNullOrWhiteSpace(latest.ClientName) ? "远端主机" : latest.ClientName;
                string range = FormatSessionTimeRange(latest.ConnectedAt, latest.DisconnectedAt);
                string ch = RemoteActivityMonitor.FormatAccessChannel(latest.AccessChannel);
                string title = unseen.Count == 1
                    ? "离席期间本机曾被远程控制"
                    : $"离席期间本机曾被远程控制（共 {unseen.Count} 次）";
                string body = unseen.Count == 1
                    ? $"「{who}」曾于 {range} 远程控制本机（{ch}）。双击托盘图标可查看记录。"
                    : $"最近一次来自「{who}」（{range} · {ch}），双击托盘图标可查看完整被控记录。";
                _balloonAction = TrayBalloonAction.OpenRemoteActivity;
                _trayIcon.ShowBalloonTip(6000, title, body, Forms.ToolTipIcon.Warning);
                AppendLog("info", $"[离席被控提醒] {title}：{body}");
            }
        }

        if (completed.Count > 0 && !string.Equals(lastSeenId, completed[0].Id, StringComparison.Ordinal))
        {
            _data.Preferences.LastSeenRemoteRecordId = completed[0].Id;
            try { _store.Save(_data); } catch { }
        }
    }

    private void OnGoRemoteActivityClick(object sender, RoutedEventArgs e)
    {
        NavigateToRemoteActivityCard();
    }

    private void NavigateToRemoteActivityCard()
    {
        NavSetup.IsChecked = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            try { CardRemoteActivity.BringIntoView(); } catch { }
        });
    }

    private async void OnLegalNoticeToggleChanged(object sender, RoutedEventArgs e)
    {
        if (_syncingLegalNoticeUi || ChkLegalNoticeOnRemote is null) return;

        bool desired = ChkLegalNoticeOnRemote.IsChecked == true;
        if (!EngineClient.IsCurrentProcessAdmin())
        {
            SyncLegalNoticeCheckboxUi(!desired, _remoteState.LegalNoticeActive);
            if (MessageBox.Show(this,
                    "开关 Windows 登录前提示（LegalNoticeText）需要管理员权限。\n是否立即以管理员身份重启 FRDP？",
                    "需要管理员权限", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes &&
                EngineClient.RestartElevated())
            {
                PrepareForceExit();
                Close();
            }
            return;
        }

        if (!_hostServiceInstalled && _localHostInfo is null)
        {
            SyncLegalNoticeCheckboxUi(false, false);
            TxtLegalNoticeFeedback.Visibility = Visibility.Visible;
            TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("WarningText");
            TxtLegalNoticeFeedback.Text = "请先完成上方第 2 步「一键开启本机远程访问」安装后台服务，再启用登录前提示。";
            return;
        }

        ChkLegalNoticeOnRemote.IsEnabled = false;
        TxtLegalNoticeFeedback.Visibility = Visibility.Visible;
        TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("TextSecondary");
        TxtLegalNoticeFeedback.Text = desired
            ? "正在开启被控期间登录前提示（不断开当前隧道）..."
            : "正在关闭登录前提示并还原系统原策略...";

        try
        {
            var res = await _engine.RunCommandAsync("host-legal-notice", new { enabled = desired });
            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var snap = JsonSerializer.Deserialize<RemoteActivitySnapshot>(el.GetRawText(), JsonOptions);
                _remoteMonitor?.ApplyExternalSnapshot(snap);
                SyncLegalNoticeCheckboxUi(desired, snap?.LegalNoticeActive ?? false);
                TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("SuccessText");
                TxtLegalNoticeFeedback.Text = res.ResultEvent?.Message ?? (desired ? "已开启登录前提示。" : "已关闭并还原原策略。");
                AppendLog("info", TxtLegalNoticeFeedback.Text);
            }
            else
            {
                SyncLegalNoticeCheckboxUi(!desired, _remoteState.LegalNoticeActive);
                string errMsg = res.ErrorEvent?.Message ?? "更新登录前提示策略失败";
                TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("DangerText");
                TxtLegalNoticeFeedback.Text = errMsg;
                AppendLog("error", errMsg);
            }
        }
        catch (Exception ex)
        {
            SyncLegalNoticeCheckboxUi(!desired, _remoteState.LegalNoticeActive);
            string errMsg = $"更新登录前提示策略异常：{ex.Message}";
            TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("DangerText");
            TxtLegalNoticeFeedback.Text = errMsg;
            AppendLog("error", errMsg);
        }
        finally
        {
            ChkLegalNoticeOnRemote.IsEnabled = true;
        }
    }

    private static string FormatActiveSessionMeta(ActiveRemoteSession s)
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(s.UserName)) parts.Add($"账号：{s.UserName}");
        parts.Add($"方式：{RemoteActivityMonitor.FormatAccessChannel(s.AccessChannel)}");
        if (!string.IsNullOrWhiteSpace(s.PeerAddr)) parts.Add($"来源：{s.PeerAddr}");
        if (DateTimeOffset.TryParse(s.ConnectedAt, out var dt))
        {
            parts.Add($"开始于 {dt.ToLocalTime():HH:mm:ss}");
        }
        return string.Join(" · ", parts);
    }

    private static string FormatSessionTimeRange(string startIso, string endIso)
    {
        string start = DateTimeOffset.TryParse(startIso, out var s)
            ? (s.ToLocalTime().Date == DateTime.Today ? s.ToLocalTime().ToString("HH:mm") : s.ToLocalTime().ToString("MM-dd HH:mm"))
            : "-";
        if (string.IsNullOrWhiteSpace(endIso))
        {
            return $"{start} 至今";
        }
        string end = DateTimeOffset.TryParse(endIso, out var e)
            ? e.ToLocalTime().ToString("HH:mm")
            : "-";
        return $"{start} – {end}";
    }

    private static string FormatDurationCN(long seconds)
    {
        if (seconds < 60) return $"{Math.Max(1, seconds)} 秒";
        long mins = seconds / 60;
        long remSec = seconds % 60;
        if (mins < 60) return remSec > 0 ? $"{mins} 分 {remSec} 秒" : $"{mins} 分钟";
        long hours = mins / 60;
        long remMin = mins % 60;
        return remMin > 0 ? $"{hours} 小时 {remMin} 分" : $"{hours} 小时";
    }

    private sealed class RemoteSessionDisplayItem
    {
        public string PrimaryLine { get; init; } = string.Empty;
        public string DetailLine { get; init; } = string.Empty;
        public string TimeRangeLine { get; init; } = string.Empty;
        public string StatusText { get; init; } = string.Empty;
        public Brush StatusBg { get; init; } = System.Windows.Media.Brushes.Transparent;
        public Brush StatusFg { get; init; } = System.Windows.Media.Brushes.Black;
    }

    // ========================== VIEW 2: THIS PC & DEPLOYMENT ==========================

    private void SyncHostProtocolFromActiveRelay()
    {
        if (_activeRelayInfo is null || CmbHostProto is null) return;
        CmbHostProto.SelectedIndex = string.Equals(_activeRelayInfo.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
    }

    private void UpdateRelayStepView()
    {
        bool hasRelay = _activeRelayInfo is not null && !string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken);
        if (hasRelay)
        {
            Step1Badge.Background = (Brush)FindResource("SuccessText");
            Step1BadgeText.Text = "✓";
            TxtRelayReadyTitle.Text = $"已就绪 · {_activeRelayInfo!.ServerAddr}:{_activeRelayInfo.ServerPort}";
            string stunLabel = _activeRelayInfo.SelfHostedStun && _activeRelayInfo.StunPort > 0 && _activeRelayInfo.StunAltPort > 0
                ? $"{_activeRelayInfo.StunServer}（独享自建 {_activeRelayInfo.StunPort}/{_activeRelayInfo.StunAltPort} UDP）"
                : (_activeRelayInfo.SelfHostedStun ? $"{_activeRelayInfo.StunServer}（独享自建）" : _activeRelayInfo.StunServer);
            string tlsTag = IsValidPemCertificateText(_activeRelayInfo.TlsCaCertPem)
                ? "TLS CA 强校验"
                : "⚠ 缺少 TLS CA（请修改补充或重部署）";
            string telemTag = _activeRelayInfo.TelemetryEnabled && _activeRelayInfo.TelemetryPort > 0
                ? $" · 诊断汇聚 TCP {_activeRelayInfo.TelemetryPort}"
                : string.Empty;
            TxtRelayReadySub.Text = $"协议：{_activeRelayInfo.Protocol.ToUpperInvariant()} · Wire v2（{tlsTag}） · STUN：{stunLabel}{telemTag}";
            BtnCancelRelayEdit.Visibility = Visibility.Visible;
        }
        else
        {
            Step1Badge.Background = (Brush)FindResource("BrandPrimary");
            Step1BadgeText.Text = "1";
            BtnCancelRelayEdit.Visibility = Visibility.Collapsed;
        }

        PanelRelayReady.Visibility = (hasRelay && !_editingRelayForm) ? Visibility.Visible : Visibility.Collapsed;
        PanelRelayForm.Visibility = (!hasRelay || _editingRelayForm) ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnExpandRelayFormClick(object sender, RoutedEventArgs e)
    {
        _editingRelayForm = true;
        UpdateRelayStepView();
    }

    private void OnCollapseRelayFormClick(object sender, RoutedEventArgs e)
    {
        _editingRelayForm = false;
        UpdateRelayStepView();
    }

    private void OnRemoveLocalRelayClick(object sender, RoutedEventArgs e)
    {
        if (_activeRelayInfo is null) return;
        string target = $"{_activeRelayInfo.ServerAddr}:{_activeRelayInfo.ServerPort}";
        var confirm = MessageBox.Show(
            this,
            $"确认从本机保存列表中移除中转记录「{target}」？\n\n仅删除本地记录，不会停止或卸载公网服务器上的 frps-rdp 服务。",
            "移除本地中转记录",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        _store.RemoveRelay(_data, _activeRelayInfo.ServerAddr, _activeRelayInfo.ServerPort);
        _activeRelayInfo = _data.Relays.Count > 0 ? _data.Relays[0] : null;
        RefreshRelayBindings();
        _editingRelayForm = _activeRelayInfo is null;
        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();
        AppendLog("info", $"已从本地列表移除中转记录：{target}。");
    }

    private void OnSavedRelayDeploySelected(object sender, SelectionChangedEventArgs e)
    {
        if (CmbSavedRelaysDeploy.SelectedItem is not RelayServerInfo relay) return;
        _activeRelayInfo = relay;
        TxtDeployHost.Text = relay.ServerAddr;
        int port = relay.ServerPort > 0 ? relay.ServerPort : 7100;
        TxtDeployBindPort.Text = port.ToString();
        TxtDeploySshPort.Text = (relay.SshPort > 0 ? relay.SshPort : 22).ToString();
        TxtDeployUser.Text = string.IsNullOrWhiteSpace(relay.SshUsername) ? "root" : relay.SshUsername;
        _pinnedSshHost = relay.ServerAddr;
        _pinnedSshFingerprint = relay.HostFingerprint;
        if (!string.IsNullOrWhiteSpace(relay.StunServer))
        {
            TxtManualRelayStun.Text = relay.StunServer;
        }
        TxtManualRelayPort.Text = port.ToString();
        if (CmbManualRelayProto is not null)
        {
            CmbManualRelayProto.SelectedIndex = string.Equals(relay.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        }
        TxtManualRelayCaPem.Text = relay.TlsCaCertPem ?? string.Empty;
        _syncingDeployTelemetryUi = true;
        try
        {
            if (ChkDeployTelemetry is not null)
            {
                ChkDeployTelemetry.IsChecked = relay.TelemetryEnabled;
            }
            if (PanelDeployTelemetryPort is not null)
            {
                PanelDeployTelemetryPort.Visibility = relay.TelemetryEnabled ? Visibility.Visible : Visibility.Collapsed;
            }
            if (TxtDeployTelemetryPort is not null)
            {
                int tp = relay.TelemetryPort is >= 1024 and <= 65535
                    ? relay.TelemetryPort
                    : ComputeDefaultTelemetryPort(port);
                TxtDeployTelemetryPort.Text = tp.ToString();
            }
        }
        finally
        {
            _syncingDeployTelemetryUi = false;
        }
        UpdateDeployPortHint(port);
        if (!string.IsNullOrWhiteSpace(relay.SshKeyPath)) TxtKeyPath.Text = relay.SshKeyPath;
        if (string.Equals(relay.SshAuthType, "password", StringComparison.OrdinalIgnoreCase))
            RadAuthPassword.IsChecked = true;
        else
            RadAuthKey.IsChecked = true;

        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();
    }

    private static (int Port1, int Port2) ComputeDefaultStunPorts(int bindPort)
    {
        if (bindPort < 1024 || bindPort > 65535) bindPort = 7100;
        HashSet<int> reserved = [22, 80, 443, 1443, 3389, 8080, 8443, 8444];
        int Pick(int start, params int[] exclude)
        {
            for (int p = start; p <= 65535; p++)
            {
                if (p >= 1024 && !reserved.Contains(p) && !exclude.Contains(p)) return p;
            }
            for (int p = start - 1; p >= 1024; p--)
            {
                if (!reserved.Contains(p) && !exclude.Contains(p)) return p;
            }
            return start;
        }
        int p1 = Pick(bindPort + 1, bindPort);
        int p2 = Pick(p1 + 1, bindPort, p1);
        return (p1, p2);
    }

    private static int ComputeDefaultTelemetryPort(int bindPort)
    {
        if (bindPort < 1024 || bindPort > 65535) bindPort = 7100;
        var (p1, p2) = ComputeDefaultStunPorts(bindPort);
        HashSet<int> reserved = [22, 80, 443, 1443, 3389, 8080, 8443, 8444, bindPort, p1, p2];
        int start = Math.Max(bindPort + 3, p2 + 1);
        for (int p = start; p <= 65535; p++)
        {
            if (p >= 1024 && !reserved.Contains(p)) return p;
        }
        for (int p = start - 1; p >= 1024; p--)
        {
            if (!reserved.Contains(p)) return p;
        }
        return 7103;
    }

    private int ResolveUiTelemetryPort(int bindPort)
    {
        if (TxtDeployTelemetryPort is not null &&
            int.TryParse(TxtDeployTelemetryPort.Text, out int custom) &&
            custom is >= 1024 and <= 65535)
        {
            return custom;
        }
        return ComputeDefaultTelemetryPort(bindPort);
    }

    private void UpdateDeployPortHint(int bindPort)
    {
        if (TxtDeployPortHint is null) return;
        var (p1, p2) = ComputeDefaultStunPorts(bindPort);
        if (ChkDeployTelemetry?.IsChecked == true)
        {
            int tp = ResolveUiTelemetryPort(bindPort);
            TxtDeployPortHint.Text = $"将部署中转 {bindPort} (TCP/QUIC) + 自建 STUN ({p1}/{p2} UDP) + 仅写 HTTPS 日志汇聚 ({tp}/TCP，frps debug)，重部署保留原 Token。";
        }
        else
        {
            TxtDeployPortHint.Text = $"将自动部署中转 {bindPort} (TCP/QUIC) + 独享自建 STUN ({p1}/{p2} UDP)，重部署自动保留原 Token。";
        }
    }

    private void OnDeployBindPortChanged(object sender, TextChangedEventArgs e)
    {
        if (int.TryParse(TxtDeployBindPort.Text, out int newBind) && newBind is >= 1024 and <= 65535)
        {
            if (!_syncingDeployTelemetryUi && TxtDeployTelemetryPort is not null && ChkDeployTelemetry?.IsChecked != true)
            {
                TxtDeployTelemetryPort.Text = ComputeDefaultTelemetryPort(newBind).ToString();
            }
            UpdateDeployPortHint(newBind);
        }
    }

    private void OnDeployTelemetryOptionChanged(object sender, RoutedEventArgs e)
    {
        if (PanelDeployTelemetryPort is null || ChkDeployTelemetry is null) return;
        bool on = ChkDeployTelemetry.IsChecked == true;
        PanelDeployTelemetryPort.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        int bindPort = int.TryParse(TxtDeployBindPort?.Text, out int bp) && bp is >= 1024 and <= 65535 ? bp : 7100;
        if (on && TxtDeployTelemetryPort is not null && string.IsNullOrWhiteSpace(TxtDeployTelemetryPort.Text))
        {
            TxtDeployTelemetryPort.Text = ComputeDefaultTelemetryPort(bindPort).ToString();
        }
        UpdateDeployPortHint(bindPort);
    }

    private void OnDeployTelemetryPortChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncingDeployTelemetryUi) return;
        int bindPort = int.TryParse(TxtDeployBindPort?.Text, out int bp) && bp is >= 1024 and <= 65535 ? bp : 7100;
        UpdateDeployPortHint(bindPort);
    }

    private void OnAuthTypeChanged(object sender, RoutedEventArgs e)
    {
        if (PanelAuthKey is null || PanelAuthPassword is null || PanelManualRelay is null) return;
        bool isKey = RadAuthKey.IsChecked == true;
        bool isPwd = RadAuthPassword.IsChecked == true;
        bool isManual = RadUseExistingRelay.IsChecked == true;

        PanelAuthKey.Visibility = isKey ? Visibility.Visible : Visibility.Collapsed;
        PanelAuthPassword.Visibility = isPwd ? Visibility.Visible : Visibility.Collapsed;
        PanelManualRelay.Visibility = isManual ? Visibility.Visible : Visibility.Collapsed;
        if (PanelKeyPassphrase is not null)
        {
            PanelKeyPassphrase.Visibility = isKey ? Visibility.Visible : Visibility.Collapsed;
        }
        if (TxtDeployPortHint is not null)
        {
            TxtDeployPortHint.Visibility = isManual ? Visibility.Collapsed : Visibility.Visible;
        }

        BtnDeployRelay.Visibility = isManual ? Visibility.Collapsed : Visibility.Visible;
        BtnSaveManualRelay.Visibility = isManual ? Visibility.Visible : Visibility.Collapsed;
        ExpDeployAdvanced.Visibility = isManual ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnBrowseKeyClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择 OpenSSH 私钥文件 (.pem)",
            Filter = "SSH 私钥 (*.pem;id_*;*)|*.pem;id_*;*.*"
        };
        if (dlg.ShowDialog(this) == true) TxtKeyPath.Text = dlg.FileName;
    }

    private void OnBrowseFrpsCustomSourceClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择本地 Linux frps 离线包 (.tar.gz) 或二进制",
            Filter = "FRP 离线包 (*.tar.gz;*.tgz;*)|*.tar.gz;*.tgz;*"
        };
        if (dlg.ShowDialog(this) == true) TxtFrpsCustomSource.Text = dlg.FileName;
    }

    private void OnBrowseManualRelayCaClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择中转服务器 TLS CA 证书 (.crt / .pem)",
            Filter = "TLS CA 证书 (*.crt;*.pem;*.cer)|*.crt;*.pem;*.cer|所有文件 (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            var fi = new FileInfo(dlg.FileName);
            if (fi.Length == 0 || fi.Length > 64 * 1024)
            {
                MessageBox.Show(this, "证书文件为空或体积超过 64 KB，请选择正确的 PEM 证书文件。", "文件无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            TxtManualRelayCaPem.Text = File.ReadAllText(dlg.FileName).Trim();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"读取证书文件失败：{ex.Message}", "读取失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnSaveManualRelayClick(object sender, RoutedEventArgs e)
    {
        string addr = TxtDeployHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(addr) ||
            !int.TryParse(TxtManualRelayPort.Text, out int port) || port < 1 || port > 65535 ||
            string.IsNullOrWhiteSpace(PwdManualRelayToken.Password))
        {
            MessageBox.Show(this, "请完整填写中转服务器 IP、有效端口 (1-65535) 和认证 Token。", "参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string caPem = TxtManualRelayCaPem.Text.Trim();
        if (!IsValidPemCertificateText(caPem))
        {
            MessageBox.Show(this,
                "FRDP v2.0+ 强制校验中转 TLS CA 证书，请粘贴有效的 PEM 证书（服务器 /etc/frp-rdp/ca.crt）或从文件导入。\n\n提示：更简便的方法是先在「远程连接」导入任意一台同中转主机的加密连接码，再点「查看连接信息 → 复用此中转配置到本机」自动带入。",
                "缺少有效 TLS CA 证书",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        string manualStun = TxtManualRelayStun.Text.Trim();
        if (string.IsNullOrWhiteSpace(manualStun))
        {
            manualStun = "stun.miwifi.com:3478";
        }
        bool looksSelfHosted = IsStunOnRelayHost(addr, manualStun, out int parsedStunPort);

        string manualProto = CmbManualRelayProto?.SelectedIndex == 1 ? "tcp" : "quic";
        var relay = new RelayServerInfo
        {
            Id = $"relay-{addr.Replace('.', '-')}-{port}",
            Name = addr,
            ServerAddr = addr,
            ServerPort = port,
            AuthToken = PwdManualRelayToken.Password.Trim(),
            Protocol = manualProto,
            WireProtocol = "v2",
            TlsCaCertPem = caPem + "\n",
            TlsCertFingerprint = ComputeCertSha256Fingerprint(caPem),
            StunServer = manualStun,
            SelfHostedStun = looksSelfHosted,
            StunPort = parsedStunPort,
            DeployedAt = DateTime.Now.ToString("O")
        };
        _store.UpsertRelay(_data, relay);
        RefreshRelayBindings();
        _activeRelayInfo = relay;
        _editingRelayForm = false;
        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();
    }

    private object BuildSshPayload(bool trustOnFirstUse)
    {
        string host = TxtDeployHost.Text.Trim();
        int sshPort = int.TryParse(TxtDeploySshPort.Text, out int sp) && sp is >= 1 and <= 65535 ? sp : 22;
        bool isKey = RadAuthKey.IsChecked == true;
        string pinnedFp = string.Equals(host, _pinnedSshHost, StringComparison.OrdinalIgnoreCase)
            ? _pinnedSshFingerprint
            : string.Empty;
        return new
        {
            host,
            port = sshPort,
            username = string.IsNullOrWhiteSpace(TxtDeployUser.Text) ? "root" : TxtDeployUser.Text.Trim(),
            authType = isKey ? "key" : "password",
            password = isKey ? "" : PwdSshPassword.Password,
            privateKeyPath = isKey ? TxtKeyPath.Text.Trim() : "",
            keyPassphrase = isKey ? PwdKeyPassphrase.Password : "",
            expectedFingerprint = pinnedFp,
            trustOnFirstUse
        };
    }

    private CancellationToken BeginDeployOpCts(TimeSpan timeout)
    {
        EndDeployOpCts(cancelFirst: true);
        _deployOpCts = new CancellationTokenSource(timeout);
        return _deployOpCts.Token;
    }

    private void EndDeployOpCts(bool cancelFirst = false)
    {
        var cts = _deployOpCts;
        _deployOpCts = null;
        if (cts is null) return;
        if (cancelFirst)
        {
            try { cts.Cancel(); } catch { }
        }
        try { cts.Dispose(); } catch { }
    }

    private void OnCancelDeployOpClick(object sender, RoutedEventArgs e)
    {
        if (_deployOpCts is null) return;
        TxtDeployStatus.Text = "正在取消当前操作...";
        BtnCancelDeployOp.IsEnabled = false;
        try { _deployOpCts.Cancel(); } catch { }
    }

    private bool ValidateSshInputsBeforeAction(out string error)
    {
        error = string.Empty;
        string host = TxtDeployHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(host))
        {
            error = "请先填写公网服务器 IP 或域名。";
            TxtDeployHost.Focus();
            return false;
        }
        if (string.IsNullOrWhiteSpace(TxtDeployUser.Text))
        {
            error = "请先填写 SSH 登录账号（通常为 root）。";
            TxtDeployUser.Focus();
            return false;
        }
        if (RadAuthKey.IsChecked == true)
        {
            string keyPath = TxtKeyPath.Text.Trim();
            if (string.IsNullOrWhiteSpace(keyPath) || !File.Exists(keyPath))
            {
                error = "请先选择有效的 OpenSSH 私钥文件 (.pem)。";
                TxtKeyPath.Focus();
                return false;
            }
        }
        else if (RadAuthPassword.IsChecked == true && string.IsNullOrEmpty(PwdSshPassword.Password))
        {
            error = "请输入 SSH 登录密码。";
            PwdSshPassword.Focus();
            return false;
        }
        return true;
    }

    private async Task<EngineCommandResult> RunSshCommandWithTofuAsync(string subCmd, Func<bool, object> payloadBuilder, CancellationToken ct)
    {
        var res = await _engine.RunCommandAsync(subCmd, payloadBuilder(false), OnDeployEngineEvent, ct);
        if (res.ExitCode == 10 && res.UntrustedHostKey is not null)
        {
            var dlg = new HostKeyDialog(res.UntrustedHostKey) { Owner = this };
            if (dlg.ShowDialog() == true)
            {
                _pinnedSshHost = TxtDeployHost.Text.Trim();
                _pinnedSshFingerprint = res.UntrustedHostKey.Fingerprint;
                AppendLog("info", $"已确认并钉住 SSH 指纹: {res.UntrustedHostKey.Fingerprint}");
                res = await _engine.RunCommandAsync(subCmd, payloadBuilder(false), OnDeployEngineEvent, ct);
            }
            else
            {
                PrgDeploy.Value = 0;
                TxtDeployStatus.Text = "已取消服务器 SSH 指纹确认。";
                AppendLog("info", "用户取消了 SSH 主机指纹确认。");
            }
        }
        return res;
    }

    private void OnDeployEngineEvent(EngineEvent ev)
    {
        RunOnUi(() =>
        {
            if (ev.Type == "progress")
            {
                PanelDeployFeedback.Visibility = Visibility.Visible;
                PrgDeploy.Value = ev.Percent;
                TxtDeployStatus.Text = ev.Message;
            }
            AppendLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, ev.Message);
        });
    }

    private void SetDeployBusy(bool busy)
    {
        BtnDeployRelay.IsEnabled = !busy;
        BtnSaveManualRelay.IsEnabled = !busy;
        BtnInspectServer.IsEnabled = !busy;
        BtnProbeRelayQuick.IsEnabled = !busy;
        BtnUndeployRelay.IsEnabled = !busy;
        BtnRemoveLocalRelay.IsEnabled = !busy;
        TxtDeployHost.IsEnabled = !busy;
        TxtDeployUser.IsEnabled = !busy;
        RadAuthKey.IsEnabled = !busy;
        RadAuthPassword.IsEnabled = !busy;
        RadUseExistingRelay.IsEnabled = !busy;
        TxtKeyPath.IsEnabled = !busy;
        PwdSshPassword.IsEnabled = !busy;
        TxtDeployBindPort.IsEnabled = !busy;
        TxtDeploySshPort.IsEnabled = !busy;
        BtnCancelDeployOp.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        BtnCancelDeployOp.IsEnabled = busy;
    }

    private async void OnInspectServerClick(object sender, RoutedEventArgs e)
    {
        if (!ValidateSshInputsBeforeAction(out string sshErr))
        {
            MessageBox.Show(this, sshErr, "SSH 参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        int bindPort = int.TryParse(TxtDeployBindPort.Text, out int bp) && bp is >= 1024 and <= 65535 ? bp : 7100;
        var (stunPort, stunAltPort) = ComputeDefaultStunPorts(bindPort);
        bool wantTelemetry = ChkDeployTelemetry?.IsChecked == true;
        int telemetryPort = wantTelemetry ? ResolveUiTelemetryPort(bindPort) : 0;

        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(90));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 10;
        TxtDeployStatus.Text = "正在只读巡检服务器...";
        try
        {
            var res = await RunSshCommandWithTofuAsync("inspect", tofu => new
            {
                ssh = BuildSshPayload(tofu),
                bindPort,
                deployStun = true,
                deployTelemetry = wantTelemetry,
                telemetryPort
            }, ct);
            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var insp = JsonSerializer.Deserialize<ServerInspection>(el.GetRawText(), JsonOptions);
                if (insp is not null)
                {
                    TxtInspectSummary.Visibility = Visibility.Visible;
                    TxtInspectSummary.Text = FormatInspection(insp, bindPort, stunPort, stunAltPort, telemetryPort);
                    if (!string.IsNullOrWhiteSpace(insp.HostFingerprint))
                    {
                        _pinnedSshHost = TxtDeployHost.Text.Trim();
                        _pinnedSshFingerprint = insp.HostFingerprint;
                    }
                }
            }
            else if (res.ExitCode != 10)
            {
                string msg = res.ErrorEvent?.Message ?? "巡检失败";
                TxtDeployStatus.Text = msg;
                MessageBox.Show(this, msg, "巡检失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "服务器巡检已取消或超时。";
            AppendLog("warn", "服务器巡检已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"服务器巡检异常：{ex.Message}";
            AppendLog("error", $"服务器巡检异常：{ex.Message}");
            MessageBox.Show(this, $"服务器巡检异常：{ex.Message}", "巡检失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private async void OnDeployRelayClick(object sender, RoutedEventArgs e)
    {
        if (!ValidateSshInputsBeforeAction(out string sshErr))
        {
            MessageBox.Show(this, sshErr, "SSH 参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!int.TryParse(TxtDeployBindPort.Text, out int bindPort) || bindPort < 1024 || bindPort > 65535)
        {
            MessageBox.Show(this, "中转端口无效，请输入 1024–65535 范围内的空闲端口（推荐 7100）。", "端口无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string customSource = TxtFrpsCustomSource.Text.Trim();
        string sourceMode = "auto";
        string downloadUrl = string.Empty;
        string localFilePath = string.Empty;
        if (!string.IsNullOrEmpty(customSource))
        {
            if (customSource.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                customSource.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                sourceMode = "download";
                downloadUrl = customSource;
            }
            else
            {
                sourceMode = "sftp_upload";
                localFilePath = customSource;
            }
        }

        string targetHost = TxtDeployHost.Text.Trim();

        // Preserve existing relay auth token when safely re-deploying to the same server:port,
        // so already-connected remote hosts stay online without manual re-pairing.
        string reuseToken = string.Empty;
        if (_activeRelayInfo is not null &&
            !string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken) &&
            string.Equals(_activeRelayInfo.ServerAddr, targetHost, StringComparison.OrdinalIgnoreCase) &&
            _activeRelayInfo.ServerPort == bindPort)
        {
            reuseToken = _activeRelayInfo.AuthToken;
            AppendLog("info", $"覆盖更新同一中转节点 ({targetHost}:{bindPort})，自动保留原有认证 Token 以免已接入主机掉线。");
        }

        bool wantTelemetry = ChkDeployTelemetry?.IsChecked == true;
        int telemetryPort = 0;
        if (wantTelemetry)
        {
            if (!int.TryParse(TxtDeployTelemetryPort?.Text, out telemetryPort) || telemetryPort < 1024 || telemetryPort > 65535)
            {
                MessageBox.Show(this, "日志汇聚端口无效，请输入 1024–65535 范围内的空闲 TCP 端口（推荐 7103）。", "端口无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
        }

        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(300));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 5;
        TxtDeployStatus.Text = wantTelemetry
            ? "正在巡检并同步部署中转、自建 STUN 与仅写 HTTPS 日志汇聚服务..."
            : "正在巡检并同步部署中转与独享自建 STUN 服务...";
        try
        {
            string targetFrpsVer = string.IsNullOrWhiteSpace(_currentFrpVersion) ? "0.72.0" : _currentFrpVersion;
            var res = await RunSshCommandWithTofuAsync("deploy", tofu => new
            {
                ssh = BuildSshPayload(tofu),
                bindPort,
                authToken = reuseToken,
                frpsSourceMode = sourceMode,
                frpsVersion = targetFrpsVer,
                frpsDownloadUrl = downloadUrl,
                frpsLocalFilePath = localFilePath,
                deployStun = true,
                deployTelemetry = wantTelemetry,
                telemetryPort,
                forceReplace = true
            }, ct);

            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var deployRes = JsonSerializer.Deserialize<DeployResult>(el.GetRawText(), JsonOptions);
                if (deployRes is not null)
                {
                    deployRes.Relay.SshPort = int.TryParse(TxtDeploySshPort.Text, out int sp) && sp is >= 1 and <= 65535 ? sp : 22;
                    deployRes.Relay.SshUsername = TxtDeployUser.Text.Trim();
                    deployRes.Relay.SshAuthType = RadAuthKey.IsChecked == true ? "key" : "password";
                    deployRes.Relay.SshKeyPath = RadAuthKey.IsChecked == true ? TxtKeyPath.Text.Trim() : "";

                    _store.UpsertRelay(_data, deployRes.Relay);
                    RefreshRelayBindings();
                    _activeRelayInfo = deployRes.Relay;
                    _pinnedSshHost = deployRes.Relay.ServerAddr;
                    _pinnedSshFingerprint = deployRes.Relay.HostFingerprint;
                    _editingRelayForm = false;
                    SyncHostProtocolFromActiveRelay();
                    UpdateRelayStepView();

                    TxtInspectSummary.Visibility = Visibility.Visible;
                    string stunLine = deployRes.StunDeployed
                        ? $"\n已部署独享自建 STUN：{deployRes.StunServer}（UDP {deployRes.StunPort} / {deployRes.StunAltPort}）"
                        : (!string.IsNullOrWhiteSpace(deployRes.StunMessage) ? $"\nSTUN 状态：{deployRes.StunMessage}" : "");
                    string telemLine = !string.IsNullOrWhiteSpace(deployRes.TelemetryMessage)
                        ? $"\n日志汇聚：{deployRes.TelemetryMessage}"
                        : "";
                    string tlsLine = !string.IsNullOrWhiteSpace(deployRes.Relay.TlsCertFingerprint)
                        ? $"\n中转 TLS CA 指纹：{deployRes.Relay.TlsCertFingerprint}"
                        : "";
                    TxtInspectSummary.Text = FormatInspection(deployRes.Inspection, bindPort, deployRes.StunPort, deployRes.StunAltPort, deployRes.TelemetryPort)
                        + "\n--- 外网探测 ---\n" + FormatProbe(deployRes.Probe, bindPort)
                        + $"\n二进制来源：{deployRes.BinarySource}{tlsLine}{stunLine}{telemLine}";

                    bool allOk = (deployRes.Probe.TcpOk || deployRes.Probe.QuicOk) && (!deployRes.StunDeployed || deployRes.Probe.StunOk);
                    MessageBox.Show(this, deployRes.Message, "第 1 步完成", MessageBoxButton.OK,
                        allOk ? MessageBoxImage.Information : MessageBoxImage.Warning);
                }
            }
            else if (res.ExitCode != 10)
            {
                string msg = res.ErrorEvent?.Message ?? "部署失败";
                TxtDeployStatus.Text = msg;
                MessageBox.Show(this, msg, "部署失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "部署操作已取消或超时。";
            AppendLog("warn", "中转服务器部署已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"部署过程异常：{ex.Message}";
            AppendLog("error", $"中转服务器部署异常：{ex.Message}");
            MessageBox.Show(this, $"部署过程异常：{ex.Message}", "部署失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private async void OnProbeRelayClick(object sender, RoutedEventArgs e)
    {
        if (_activeRelayInfo is null || string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken))
        {
            MessageBox.Show(this, "请先完成第 1 步部署或填入中转服务器信息。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (!IsValidPemCertificateText(_activeRelayInfo.TlsCaCertPem))
        {
            MessageBox.Show(this, "当前中转配置缺少中转 TLS CA 证书（FRDP v2.0+ 强制校验 CA），请先点击「修改 / 重部署」重新部署或补充导入 CA 证书。", "缺少 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(30));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 30;
        TxtDeployStatus.Text = $"正在并行实测 {_activeRelayInfo.ServerAddr}:{_activeRelayInfo.ServerPort} 连通性...";
        try
        {
            var res = await _engine.RunCommandAsync("probe", new
            {
                serverAddr = _activeRelayInfo.ServerAddr,
                serverPort = _activeRelayInfo.ServerPort,
                authToken = _activeRelayInfo.AuthToken,
                wireProtocol = "v2",
                tlsCaCertPem = _activeRelayInfo.TlsCaCertPem ?? "",
                stunServer = _activeRelayInfo.StunServer,
                timeoutSec = 5
            }, OnDeployEngineEvent, ct);

            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var probe = JsonSerializer.Deserialize<ProbeResult>(el.GetRawText(), JsonOptions);
                if (probe is not null)
                {
                    bool relayChanged = false;
                    string syncNote = string.Empty;
                    if (!probe.QuicOk && probe.TcpOk && !string.Equals(_activeRelayInfo.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
                    {
                        _activeRelayInfo.Protocol = "tcp";
                        relayChanged = true;
                        syncNote = "\n\n注：检测到当前网络 QUIC (UDP) 不通而 TCP 已通，已自动将第 2 步默认控制面协议同步为 TCP（运行期亦支持 QUIC → TCP 自动无感回退）。";
                    }
                    if (!string.IsNullOrWhiteSpace(probe.WireProtocol) && string.IsNullOrWhiteSpace(_activeRelayInfo.WireProtocol))
                    {
                        _activeRelayInfo.WireProtocol = probe.WireProtocol;
                        relayChanged = true;
                    }
                    if (relayChanged)
                    {
                        _store.UpsertRelay(_data, _activeRelayInfo);
                        RefreshRelayBindings();
                        SyncHostProtocolFromActiveRelay();
                        UpdateRelayStepView();
                    }

                    bool allOk = (probe.TcpOk || probe.QuicOk) && (!probe.StunTested || probe.StunOk);
                    MessageBox.Show(this,
                        $"目标：{_activeRelayInfo.ServerAddr}:{_activeRelayInfo.ServerPort}\n\n" + FormatProbe(probe, _activeRelayInfo.ServerPort) + syncNote,
                        "外网连通性检测结果",
                        MessageBoxButton.OK,
                        allOk ? MessageBoxImage.Information : MessageBoxImage.Warning);
                }
            }
            else if (res.ExitCode != 0)
            {
                string msg = res.ErrorEvent?.Message ?? "连通性检测失败";
                TxtDeployStatus.Text = msg;
                MessageBox.Show(this, msg, "检测失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "连通性检测已取消或超时。";
            AppendLog("warn", "中转连通性检测已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"连通性检测异常：{ex.Message}";
            AppendLog("error", $"中转连通性检测异常：{ex.Message}");
            MessageBox.Show(this, $"连通性检测异常：{ex.Message}", "检测失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private async void OnUndeployRelayClick(object sender, RoutedEventArgs e)
    {
        if (!ValidateSshInputsBeforeAction(out string sshErr))
        {
            MessageBox.Show(this, sshErr, "SSH 参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!int.TryParse(TxtDeployBindPort.Text, out int bindPort) || bindPort < 1024 || bindPort > 65535)
        {
            MessageBox.Show(this, "中转端口无效，请输入 1024–65535 范围内的已部署端口。", "端口无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var (defaultStunPort, defaultStunAltPort) = ComputeDefaultStunPorts(bindPort);
        string targetHost = TxtDeployHost.Text.Trim();
        bool matchesActive = _activeRelayInfo is not null &&
            string.Equals(_activeRelayInfo.ServerAddr, targetHost, StringComparison.OrdinalIgnoreCase);
        int stunPort = matchesActive && _activeRelayInfo!.StunPort > 0 ? _activeRelayInfo.StunPort : defaultStunPort;
        int stunAltPort = matchesActive && _activeRelayInfo!.StunAltPort > 0 ? _activeRelayInfo.StunAltPort : defaultStunAltPort;
        int telemetryPort = matchesActive && _activeRelayInfo!.TelemetryPort > 0 ? _activeRelayInfo.TelemetryPort : ResolveUiTelemetryPort(bindPort);

        if (MessageBox.Show(this,
                $"确认清理 {targetHost} 上的 frps-rdp、独享 frdp-stun 与日志汇聚隔离服务及对应防火墙规则？\n\n仅清理 FRDP 专属资源，不会影响服务器其他现网业务。",
                "确认卸载", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(90));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 15;
        TxtDeployStatus.Text = $"正在卸载 {targetHost} 上的 frps-rdp 服务...";
        try
        {
            var res = await RunSshCommandWithTofuAsync("undeploy", tofu => new
            {
                ssh = BuildSshPayload(tofu),
                bindPort,
                stunPort,
                stunAltPort,
                telemetryPort
            }, ct);
            if (res.ExitCode == 0)
            {
                UndeployResult? undeployRes = null;
                if (res.ResultEvent?.Data is JsonElement uel)
                {
                    try { undeployRes = JsonSerializer.Deserialize<UndeployResult>(uel.GetRawText(), JsonOptions); } catch { }
                }
                _store.RemoveRelay(_data, targetHost, bindPort);
                RefreshRelayBindings();
                _activeRelayInfo = _relays.Count > 0 ? _relays[0] : null;
                _editingRelayForm = _activeRelayInfo is null;
                SyncHostProtocolFromActiveRelay();
                UpdateRelayStepView();

                string msg = !string.IsNullOrWhiteSpace(undeployRes?.Message)
                    ? undeployRes.Message
                    : "已彻底清理远端 frps-rdp 与独享 frdp-stun 服务及防火墙规则（现网其他服务未受影响）。";
                MessageBox.Show(this, msg, "完成", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            else if (res.ExitCode != 10)
            {
                MessageBox.Show(this, res.ErrorEvent?.Message ?? "卸载失败", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "卸载操作已取消或超时。";
            AppendLog("warn", "卸载远端服务已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"卸载过程异常：{ex.Message}";
            AppendLog("error", $"卸载远端服务异常：{ex.Message}");
            MessageBox.Show(this, $"卸载过程异常：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private void StartHostConfigWatcher()
    {
        _hostConfigWatcher.ConfigChanged += snapshot => RunOnUi(() => _ = OnHostRegistryChangedAsync(snapshot));
        _hostConfigWatcher.Start();
    }

    private async Task OnHostRegistryChangedAsync(HostRegistrySnapshot snapshot)
    {
        if (_hostConfigMutationInProgress || _upgradeExecuting) return;
        string termSvc = snapshot.TermServiceRunning is bool running ? (running ? "Running" : "Stopped") : "未知";
        AppendLog("info", $"检测到本机共享或远程桌面状态变化（forceguest={snapshot.ForceGuest?.ToString() ?? "未设"}，UserAuthentication={snapshot.UserAuthentication?.ToString() ?? "未设"}，fDenyTSConnections={snapshot.DenyTsConnections?.ToString() ?? "未设"}，TermService={termSvc}），正在复核本机被控状态...");
        await RefreshLocalHostStatusAsync(allowConflictPrompt: true);
    }

    private async Task RefreshLocalHostStatusAsync(bool allowConflictPrompt = false)
    {
        var res = await _engine.RunCommandAsync("host-status", null);
        if (res.ExitCode != 0 || res.ResultEvent?.Data is null)
        {
            SetSidebarHostSvc("被动连接：未知", DotNeutral);
            return;
        }

        var st = JsonSerializer.Deserialize<WindowsHostStatus>(res.ResultEvent.Data.Value.GetRawText(), JsonOptions);
        if (st is null) return;

        bool isHostModeActive = st.ServiceInstalled || st.ServiceRunning || st.ConfiguredHost is not null;
        HostConfigIssue issue = HostConfigIssue.None;
        if (isHostModeActive && (!st.RdpEnabled || !st.TermServiceRunning))
        {
            issue = HostConfigIssue.RdpDisabled;
        }
        else if (st.RdpEnabled && st.ForceGuestEnabled && st.NlaEnabled)
        {
            issue = HostConfigIssue.ForceGuestNlaConflict;
        }
        else if (isHostModeActive && st.RdpEnabled && st.TermServiceRunning && !st.ForceGuestEnabled && !st.NlaEnabled)
        {
            issue = HostConfigIssue.ClassicNlaDisabled;
        }

        bool rdpReady = st.RdpEnabled && st.TermServiceRunning && (st.ForceGuestEnabled ? !st.NlaEnabled : st.NlaEnabled);

        if (issue == HostConfigIssue.ForceGuestNlaConflict)
        {
            SetPillWarning(PillRdp, TxtPillRdp, "NLA 与共享冲突");
            BannerForceGuestConflict.Visibility = Visibility.Visible;
            TxtForceGuestConflict.Text = "检测到本机 LSA 处于「仅来宾」局域网共享模式 (forceguest=1)，与强制 NLA 冲突会导致远程连接报「无法连接到本地安全机构 (0x80090304)」。点击右侧按钮将自动关闭 NLA（仍保留 TLS 与 FRP 端到端加密），兼顾局域网免密共享与远程访问。";
            BtnFixHostRdpQuick.Content = "立即自动修复";
        }
        else if (issue == HostConfigIssue.RdpDisabled)
        {
            SetPillWarning(PillRdp, TxtPillRdp, !st.RdpEnabled ? "RDP 已被关闭" : "RDP 服务已停止");
            BannerForceGuestConflict.Visibility = Visibility.Visible;
            TxtForceGuestConflict.Text = !st.RdpEnabled
                ? "检测到本机 Windows 远程桌面已被关闭 (fDenyTSConnections=1)，其他电脑当前无法连入本机。点击右侧按钮可立即重新开启（不中断 FRDPHostService 隧道）。"
                : "检测到 Windows 远程桌面服务 (TermService) 未运行，其他电脑当前无法连入本机。点击右侧按钮可立即修复并启动。";
            BtnFixHostRdpQuick.Content = "立即自动修复";
        }
        else if (issue == HostConfigIssue.ClassicNlaDisabled)
        {
            SetPillWarning(PillRdp, TxtPillRdp, "建议开启 NLA");
            BannerForceGuestConflict.Visibility = Visibility.Visible;
            TxtForceGuestConflict.Text = "检测到本机已切回经典共享模式 (forceguest=0)，但远程桌面 NLA 尚未开启。建议点击右侧按钮恢复强制 NLA，以获得更强安全防护与凭据直通体验。";
            BtnFixHostRdpQuick.Content = "恢复 NLA";
        }
        else if (rdpReady)
        {
            SetPill(PillRdp, TxtPillRdp, st.ForceGuestEnabled ? "RDP 已就绪（共享兼容）" : "RDP + NLA 已就绪", true);
            BannerForceGuestConflict.Visibility = Visibility.Collapsed;
            _lastPromptedHostIssue = HostConfigIssue.None;
        }
        else
        {
            SetPill(PillRdp, TxtPillRdp, "RDP 未开启", false);
            BannerForceGuestConflict.Visibility = Visibility.Collapsed;
            _lastPromptedHostIssue = HostConfigIssue.None;
        }
        _currentHostConfigIssue = issue;
        _hostServiceInstalled = st.ServiceInstalled;
        _hostServiceRunning = st.ServiceRunning;
        _localHostInfo = st.ConfiguredHost;
        SyncLegalNoticeCheckboxUi(st.LegalNoticeEnabled, st.RemoteActivity?.LegalNoticeActive ?? _remoteState.LegalNoticeActive);
        _remoteMonitor?.ApplyExternalSnapshot(st.RemoteActivity);
        UpdateSidebarHostControlUi();
        UpdateHostServicePillUi();

        if (rdpReady && st.ServiceRunning)
        {
            Step2Badge.Background = (Brush)FindResource("SuccessText");
            Step2BadgeText.Text = "✓";
            BtnSetupHost.Content = "更新本机配置";
            BtnSetupHost.Style = (Style)FindResource("SecondaryButton");
            if (BtnGenerateShareCode is not null)
            {
                BtnGenerateShareCode.Style = (Style)FindResource("PrimaryButton");
            }
        }
        else
        {
            Step2Badge.Background = (Brush)FindResource("BrandPrimary");
            Step2BadgeText.Text = "2";
            BtnSetupHost.Content = "一键开启本机远程访问";
            BtnSetupHost.Style = (Style)FindResource("PrimaryButton");
            if (BtnGenerateShareCode is not null)
            {
                BtnGenerateShareCode.Style = (Style)FindResource("SecondaryButton");
            }
        }

        string h264 = st.H264HardwareEnabled ? "已开启" : "未开启";
        string shareModel = st.ForceGuestEnabled ? "仅来宾 (自动免 NLA)" : "经典 (强制 NLA)";
        string lockout = st.LockoutThreshold > 0 ? $"账户锁定 {st.LockoutThreshold} 次" : "建议开启账户防爆破锁定";
        TxtStatExtra.Text = $"计算机名：{st.MachineName} · 共享模型：{shareModel} · H.264 硬编：{h264} · {lockout}";

        _localHostInfo = st.ConfiguredHost;

        if (!_hostFormInitialized)
        {
            _hostFormInitialized = true;
            if (string.IsNullOrWhiteSpace(TxtHostDisplayName.Text))
            {
                TxtHostDisplayName.Text = !string.IsNullOrWhiteSpace(_localHostInfo?.Name)
                    ? _localHostInfo.Name
                    : st.MachineName;
            }
            if (string.IsNullOrWhiteSpace(TxtHostRdpUser.Text))
            {
                TxtHostRdpUser.Text = !string.IsNullOrWhiteSpace(_localHostInfo?.RdpUsername)
                    ? _localHostInfo.RdpUsername
                    : st.CurrentUser;
            }
            if (_localHostInfo is not null)
            {
                CmbHostProto.SelectedIndex = string.Equals(_localHostInfo.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            }
            if (st.ServiceInstalled || st.RdpEnabled)
            {
                ChkEnableH264.IsChecked = st.H264HardwareEnabled;
                ChkEnableAvc444.IsChecked = st.Avc444Enabled;
            }
        }
        else
        {
            if (string.IsNullOrWhiteSpace(TxtHostDisplayName.Text)) TxtHostDisplayName.Text = st.MachineName;
            if (string.IsNullOrWhiteSpace(TxtHostRdpUser.Text)) TxtHostRdpUser.Text = st.CurrentUser;
        }

        _localTunProxyDetected = st.TunProxyDetected;
        if (st.TunProxyDetected)
        {
            BannerTunWarning.Visibility = Visibility.Visible;
            string stunTarget = _activeRelayInfo?.SelfHostedStun == true
                ? $"中转与自建 STUN（{_activeRelayInfo.ServerAddr}）"
                : $"中转服务器 IP、STUN（{(!string.IsNullOrWhiteSpace(_activeRelayInfo?.StunServer) ? _activeRelayInfo.StunServer : "stun.miwifi.com")}）";
            TxtTunWarning.Text = $"检测到虚拟代理网卡（{string.Join(", ", st.TunProxyAdapters)}）：请将{stunTarget}与 frdp-engine.exe 设为直连（DIRECT），否则可能影响 P2P 直连。";
        }
        else
        {
            BannerTunWarning.Visibility = Visibility.Collapsed;
        }

        if (_activeRelayInfo is null && _localHostInfo is not null && !string.IsNullOrWhiteSpace(_localHostInfo.RelayAddr) && !string.IsNullOrWhiteSpace(_localHostInfo.AuthToken))
        {
            string recStun = string.IsNullOrWhiteSpace(_localHostInfo.StunServer) ? "stun.miwifi.com:3478" : _localHostInfo.StunServer;
            bool recSelfHosted = IsStunOnRelayHost(_localHostInfo.RelayAddr, recStun, out int recStunPort);
            var recovered = new RelayServerInfo
            {
                Id = $"relay-{_localHostInfo.RelayAddr.Replace('.', '-')}-{_localHostInfo.RelayPort}",
                Name = _localHostInfo.RelayAddr,
                ServerAddr = _localHostInfo.RelayAddr,
                ServerPort = _localHostInfo.RelayPort,
                AuthToken = _localHostInfo.AuthToken,
                Protocol = string.IsNullOrWhiteSpace(_localHostInfo.Protocol) ? "quic" : _localHostInfo.Protocol,
                WireProtocol = _localHostInfo.WireProtocol,
                TlsCaCertPem = _localHostInfo.TlsCaCertPem,
                StunServer = recStun,
                SelfHostedStun = recSelfHosted,
                StunPort = recStunPort,
                TelemetryEnabled = _localHostInfo.TelemetryEnabled,
                TelemetryPort = _localHostInfo.TelemetryPort,
                StcpBandwidthLimit = _localHostInfo.StcpBandwidthLimit
            };
            _store.UpsertRelay(_data, recovered);
            RefreshRelayBindings();
            _activeRelayInfo = recovered;
            _editingRelayForm = false;
            SyncHostProtocolFromActiveRelay();
            UpdateRelayStepView();
        }
        UpdateShareCard();

        if (allowConflictPrompt && isHostModeActive && !_hostConfigMutationInProgress && !_upgradeExecuting &&
            issue is HostConfigIssue.ForceGuestNlaConflict or HostConfigIssue.RdpDisabled &&
            issue != _lastPromptedHostIssue && !_hostAlertDialogOpen)
        {
            await NotifyAndPromptHostConfigIssueAsync(issue, st);
        }
    }

    private async Task NotifyAndPromptHostConfigIssueAsync(HostConfigIssue issue, WindowsHostStatus st)
    {
        _lastPromptedHostIssue = issue;

        string balloonTitle;
        string balloonText;
        string dlgTitle;
        string dlgSubtitle;
        string dlgDetail;
        string dlgRepairNote;

        if (issue == HostConfigIssue.ForceGuestNlaConflict)
        {
            balloonTitle = "FRDP 检测到 NLA 与共享配置冲突";
            balloonText = "本机「仅来宾」共享 (forceguest=1) 与强制 NLA 冲突，将导致远端连入报 0x80090304，点击查看并一键修复。";
            dlgTitle = "系统共享策略与远程桌面 NLA 发生冲突";
            dlgSubtitle = "本机配置已变动，将影响其他电脑通过 FRDP 远程连入本机";
            dlgDetail = "检测到 Windows LSA 当前处于「仅来宾」局域网共享模式 (forceguest=1)，同时远程桌面开启了强制 NLA (UserAuthentication=1)。在此组合下，其他电脑远程连入本机将直接报错「出现身份验证错误。无法连接到本地安全机构 (0x80090304)」。";
            dlgRepairNote = "点击「立即自动修复」将保留局域网仅来宾免密共享不变，自动关闭 NLA 并保持 TLS 协商与 FRP 端到端加密（不开放公网 3389，不中断后台服务）。";
        }
        else
        {
            balloonTitle = "FRDP 检测到本机远程桌面异常";
            balloonText = !st.RdpEnabled
                ? "本机 Windows 远程桌面已被关闭，其他电脑将无法连入本机，点击立即修复。"
                : "本机 TermService 服务已停止，其他电脑将无法连入本机，点击立即修复。";
            dlgTitle = !st.RdpEnabled ? "本机 Windows 远程桌面已被关闭" : "本机远程桌面服务 (TermService) 已停止";
            dlgSubtitle = "检测到系统配置变动，将导致其他电脑无法通过 FRDP 连入本机";
            dlgDetail = !st.RdpEnabled
                ? "本机已启用 FRDP 被控服务 (FRDPHostService)，但系统远程桌面开关 (fDenyTSConnections) 已被改为关闭状态，远端连接请求将被直接拒绝。"
                : "本机已启用 FRDP 被控服务 (FRDPHostService)，但 Windows 原生远程桌面服务 (TermService) 当前未运行，远端将无法建立桌面会话。";
            dlgRepairNote = "点击「立即自动修复」将重新开启本机 Windows 远程桌面并按当前共享模式自动适配 NLA（不开放公网 3389，不中断后台隧道）。";
        }

        AppendLog("warn", $"[配置监控告警] {dlgTitle}：{dlgDetail}");

        bool mainVisible = IsVisible && WindowState != WindowState.Minimized;
        if (_trayIcon is not null && !mainVisible)
        {
            _balloonAction = TrayBalloonAction.OpenSetup;
            _trayIcon.ShowBalloonTip(6000, balloonTitle, balloonText, Forms.ToolTipIcon.Warning);
        }

        // When minimized to tray, avoid interrupting full-screen apps/meetings with a Topmost modal popup;
        // rely on the clickable tray balloon + sidebar warning dot + Setup quick-fix banner instead.
        if (!mainVisible)
        {
            return;
        }

        _hostAlertDialogOpen = true;
        HostConfigAlertAction action;
        try
        {
            var dlg = new HostConfigAlertDialog(
                dlgTitle,
                dlgSubtitle,
                dlgDetail,
                dlgRepairNote,
                EngineClient.IsCurrentProcessAdmin() ? "立即自动修复" : "提权并自动修复")
            {
                Owner = this,
                WindowStartupLocation = WindowStartupLocation.CenterOwner
            };

            dlg.ShowDialog();
            action = dlg.SelectedAction;
        }
        finally
        {
            _hostAlertDialogOpen = false;
        }

        if (action == HostConfigAlertAction.FixNow)
        {
            RestoreFromTray();
            NavSetup.IsChecked = true;
            await FixHostRdpConfigAsync(showSuccessToast: true);
        }
        else if (action == HostConfigAlertAction.OpenSetup)
        {
            RestoreFromTray();
            NavSetup.IsChecked = true;
        }
    }

    private async void OnFixHostRdpQuickClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await FixHostRdpConfigAsync(showSuccessToast: false);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"自动修复本机 RDP 配置异常: {ex.Message}");
        }
    }

    private async Task FixHostRdpConfigAsync(bool showSuccessToast)
    {
        if (!EngineClient.IsCurrentProcessAdmin())
        {
            if (EngineClient.RestartElevated("--auto-fix-host-rdp"))
            {
                PrepareForceExit();
                Close();
            }
            return;
        }

        if (_hostConfigMutationInProgress) return;
        _hostConfigMutationInProgress = true;
        BtnFixHostRdpQuick.IsEnabled = false;
        BtnSetupHost.IsEnabled = false;
        TxtHostActionStatus.Visibility = Visibility.Visible;
        TxtHostActionStatus.Text = "正在按当前共享模式自动修复本机 RDP / NLA 配置...";

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var res = await _engine.RunCommandAsync("host-fix-rdp", new
            {
                enableH264 = ChkEnableH264.IsChecked == true,
                enableAvc444 = ChkEnableAvc444.IsChecked == true
            }, ev => RunOnUi(() =>
            {
                if (!string.IsNullOrWhiteSpace(ev.Message))
                {
                    TxtHostActionStatus.Text = ev.Message;
                    AppendLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, ev.Message);
                }
            }), cts.Token);

            _hostConfigWatcher.SyncBaseline();

            if (res.ExitCode == 0)
            {
                string okMsg = res.ResultEvent?.Message ?? "已自动修复本机远程桌面配置。";
                await RefreshLocalHostStatusAsync(allowConflictPrompt: false);
                TxtHostActionStatus.Text = okMsg;
                if (showSuccessToast && _trayIcon is not null)
                {
                    _balloonAction = TrayBalloonAction.None;
                    _trayIcon.ShowBalloonTip(3500, "FRDP 配置已自动修复", okMsg, Forms.ToolTipIcon.Info);
                }
            }
            else
            {
                string errMsg = res.ErrorEvent?.Message ?? "自动修复失败，请检查管理员权限或查看运行日志。";
                TxtHostActionStatus.Text = errMsg;
                MessageBox.Show(this, errMsg, "自动修复失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtHostActionStatus.Text = "自动修复操作超时，请重试或查看运行日志。";
            AppendLog("warn", "host-fix-rdp 操作超时。");
        }
        catch (Exception ex)
        {
            TxtHostActionStatus.Text = $"自动修复异常：{ex.Message}";
            AppendLog("error", $"host-fix-rdp 异常：{ex.Message}");
            MessageBox.Show(this, $"自动修复异常：{ex.Message}", "自动修复失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _hostConfigWatcher.SyncBaseline();
            _hostConfigMutationInProgress = false;
            BtnFixHostRdpQuick.IsEnabled = true;
            BtnSetupHost.IsEnabled = true;
        }
    }

    private void SetPill(Border pill, TextBlock tb, string text, bool ok)
    {
        tb.Text = text;
        pill.Background = (Brush)FindResource(ok ? "SuccessBg" : "NeutralPillBg");
        tb.Foreground = (Brush)FindResource(ok ? "SuccessText" : "TextSecondary");
    }

    private void SetPillWarning(Border pill, TextBlock tb, string text)
    {
        tb.Text = text;
        pill.Background = (Brush)FindResource("WarningBg");
        tb.Foreground = (Brush)FindResource("WarningText");
    }

    private async void OnRefreshHostStatusClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await RefreshLocalHostStatusAsync();
        }
        catch (Exception ex)
        {
            AppendLog("warn", $"刷新本机状态异常: {ex.Message}");
        }
    }

    private async void OnSetupHostClick(object sender, RoutedEventArgs e)
    {
        if (_activeRelayInfo is null || string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken))
        {
            MessageBox.Show(this, "请先完成第 1 步「公网中转服务器」部署（或选择填入已有中转 Token 与 TLS CA 证书）。", "请先完成第 1 步", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (!IsValidPemCertificateText(_activeRelayInfo.TlsCaCertPem))
        {
            MessageBox.Show(this, "第 1 步中转配置缺少有效的中转 TLS CA 证书（FRDP v2.0+ 强制校验 CA）。\n\n请点击第 1 步「修改 / 重部署」重新部署中转，或从「远程连接」导入新版连接码后点击「复用此中转配置到本机」。", "缺少 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!EngineClient.IsCurrentProcessAdmin())
        {
            if (MessageBox.Show(this, "开启本机远程桌面与安装后台服务需要管理员权限，是否立即以管理员身份重启？",
                    "需要管理员权限", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes &&
                EngineClient.RestartElevated())
            {
                PrepareForceExit();
                Close();
            }
            return;
        }

        BtnSetupHost.IsEnabled = false;
        BtnFixHostRdpQuick.IsEnabled = false;
        _hostConfigMutationInProgress = true;
        TxtHostActionStatus.Visibility = Visibility.Visible;
        TxtHostActionStatus.Text = "正在配置本机 RDP 并启动后台服务...";

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            var res = await _engine.RunCommandAsync("host-setup", new
            {
                relayAddr = _activeRelayInfo.ServerAddr,
                relayPort = _activeRelayInfo.ServerPort,
                authToken = _activeRelayInfo.AuthToken,
                protocol = CmbHostProto.SelectedIndex == 1 ? "tcp" : "quic",
                wireProtocol = "v2",
                tlsCaCertPem = _activeRelayInfo.TlsCaCertPem ?? "",
                stunServer = string.IsNullOrWhiteSpace(_activeRelayInfo.StunServer) ? "stun.miwifi.com:3478" : _activeRelayInfo.StunServer,
                hostName = TxtHostDisplayName.Text.Trim(),
                hostId = _localHostInfo?.Id ?? "",
                secretKey = _localHostInfo?.SecretKey ?? "",
                rdpUsername = TxtHostRdpUser.Text.Trim(),
                stcpBandwidthLimit = _activeRelayInfo.StcpBandwidthLimit ?? "",
                configureRdp = ChkEnableRdp.IsChecked == true,
                enableH264 = ChkEnableH264.IsChecked == true,
                enableAvc444 = ChkEnableAvc444.IsChecked == true,
                installService = ChkInstallSvc.IsChecked == true,
                legalNoticeEnabled = ChkLegalNoticeOnRemote.IsChecked == true,
                telemetryEnabled = _data.Preferences?.TelemetryUploadEnabled == true,
                telemetryPort = ResolveTelemetryPortForLocalHost(),
                engineExePath = _engine.EnginePath
            }, ev => RunOnUi(() =>
            {
                TxtHostActionStatus.Text = ev.Message;
                AppendLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, ev.Message);
            }), cts.Token);

            _hostConfigWatcher.SyncBaseline();

            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                _localHostInfo = JsonSerializer.Deserialize<HostConnectionInfo>(el.GetRawText(), JsonOptions);
                await RefreshLocalHostStatusAsync(allowConflictPrompt: false);
                TxtHostActionStatus.Text = "配置完成！请点击下方「生成加密连接码」分享给其他 Windows 电脑。";
            }
            else
            {
                string msg = res.ErrorEvent?.Message ?? "开启失败";
                TxtHostActionStatus.Text = msg;
                MessageBox.Show(this, msg, "配置失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtHostActionStatus.Text = "本机服务配置超时，请检查 Windows 服务状态后重试。";
            AppendLog("warn", "host-setup 执行超时。");
        }
        catch (Exception ex)
        {
            TxtHostActionStatus.Text = $"本机服务配置异常：{ex.Message}";
            AppendLog("error", $"host-setup 异常：{ex.Message}");
            MessageBox.Show(this, $"本机服务配置异常：{ex.Message}", "配置失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _hostConfigWatcher.SyncBaseline();
            _hostConfigMutationInProgress = false;
            BtnSetupHost.IsEnabled = true;
            BtnFixHostRdpQuick.IsEnabled = true;
        }
    }

    private async void OnUninstallHostClick(object sender, RoutedEventArgs e)
    {
        if (!EngineClient.IsCurrentProcessAdmin())
        {
            if (MessageBox.Show(this, "卸载系统服务需要管理员权限，是否立即以管理员身份重启 FRDP？",
                    "需要管理员权限", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes &&
                EngineClient.RestartElevated())
            {
                PrepareForceExit();
                Close();
            }
            return;
        }
        if (MessageBox.Show(this, "确认停止并卸载本机后台服务 FRDPHostService？", "确认卸载", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        BtnUninstallHost.IsEnabled = false;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var res = await _engine.RunCommandAsync("host-uninstall", null, ev => RunOnUi(() => AppendLog("info", ev.Message)), cts.Token);
            if (res.ExitCode == 0)
            {
                _localHostInfo = null;
                await RefreshLocalHostStatusAsync();
                TxtHostActionStatus.Visibility = Visibility.Visible;
                TxtHostActionStatus.Text = "本机后台服务已卸载。";
            }
            else
            {
                MessageBox.Show(this, res.ErrorEvent?.Message ?? "卸载失败", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            AppendLog("warn", "卸载本机服务超时。");
            MessageBox.Show(this, "卸载本机服务超时，请检查服务管理器状态。", "超时", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"卸载本机服务异常：{ex.Message}");
            MessageBox.Show(this, $"卸载本机服务异常：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            BtnUninstallHost.IsEnabled = true;
        }
    }

    private void UpdateShareCard()
    {
        if (_localHostInfo is null)
        {
            CardShareHost.Visibility = Visibility.Collapsed;
            return;
        }
        CardShareHost.Visibility = Visibility.Visible;
        TxtShareSummaryLine.Text = $"主机：{_localHostInfo.Name} · 中转：{_localHostInfo.RelayAddr}:{_localHostInfo.RelayPort} · 代理：{_localHostInfo.XtcpProxyName}";
        TxtLocalHostInfo.Text = BuildLocalHostSummary(_localHostInfo, _showHostSecret);
    }

    private void OnToggleDetailsDrawerClick(object sender, RoutedEventArgs e)
    {
        bool show = PanelHostDetailsDrawer.Visibility != Visibility.Visible;
        PanelHostDetailsDrawer.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        BtnToggleDetailsDrawer.Content = show ? "收起连接信息" : "查看连接信息";
    }

    private void OnToggleHostSecretClick(object sender, RoutedEventArgs e)
    {
        _showHostSecret = !_showHostSecret;
        BtnToggleHostSecret.Content = _showHostSecret ? "隐藏密钥" : "显示完整密钥";
        UpdateShareCard();
        if (_showHostSecret) ScheduleSecretAutoHide();
    }

    private void OnCopyHostInfoClick(object sender, RoutedEventArgs e)
    {
        if (_localHostInfo is null) return;
        TxtHostActionStatus.Visibility = Visibility.Visible;
        bool ok = TrySetClipboardText(BuildLocalHostSummary(_localHostInfo, reveal: true), out _, sensitive: true);
        TxtHostActionStatus.Foreground = (Brush)FindResource(ok ? "SuccessText" : "WarningText");
        TxtHostActionStatus.Text = ok
            ? "已安全复制中转与本机完整连接信息（不入历史/云同步，45 秒后自动清空）。"
            : "剪贴板当前被其他程序占用，请稍后重试或手动选中上方文本框复制。";
    }

    private void OnGenerateShareCodeClick(object sender, RoutedEventArgs e)
    {
        if (_localHostInfo is null) return;
        var dlg = new ShareCodeDialog(_engine, _localHostInfo) { Owner = this };
        dlg.ShowDialog();
    }

    // ========================== VIEW 3: SETTINGS ==========================

    private void LoadSettingsUi()
    {
        _loadingSettings = true;
        try
        {
            _data.Preferences ??= new AppPreferences();
            var (enabled, startMin, _) = AutoStartHelper.QueryStatus();

            ChkAutoStart.IsChecked = enabled;
            ChkStartMinimized.IsChecked = enabled ? startMin : _data.Preferences.StartMinimizedOnBoot;
            ChkStartMinimized.IsEnabled = enabled;
            ChkMinimizeToTray.IsChecked = _data.Preferences.MinimizeToTrayOnClose;
            ChkNotifyRemoteOnUnlock.IsChecked = _data.Preferences.NotifyRemoteControlOnUnlock;
            ChkAutoDisconnectOnMstscExit.IsChecked = _data.Preferences.AutoDisconnectOnMstscExit;
            if (ChkTelemetryUpload is not null)
            {
                ChkTelemetryUpload.IsChecked = _data.Preferences.TelemetryUploadEnabled;
            }
            ChkRedirectClipboard.IsChecked = _data.Preferences.RedirectClipboard;
            ChkRedirectPrinters.IsChecked = _data.Preferences.RedirectPrinters;

            CmbDefaultPreset.SelectedIndex = string.Equals(_data.Preferences.DefaultRdpPreset, "relay_lite", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            UpdateAutoStartPill(enabled);

            TxtAppExePath.Text = Environment.ProcessPath ?? string.Empty;
            TxtDataDirPath.Text = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FRDP");
        }
        finally
        {
            _loadingSettings = false;
        }
    }

    private void UpdateAutoStartPill(bool enabled)
    {
        TxtPillAutoStart.Text = enabled ? "已开启开机自启" : "未开启自启";
        PillAutoStart.Background = (Brush)FindResource(enabled ? "SuccessBg" : "NeutralPillBg");
        TxtPillAutoStart.Foreground = (Brush)FindResource(enabled ? "SuccessText" : "TextSecondary");
    }

    private void OnAutoStartOptionChanged(object sender, RoutedEventArgs e)
    {
        if (_loadingSettings || ChkAutoStart is null || ChkStartMinimized is null) return;

        bool enabled = ChkAutoStart.IsChecked == true;
        bool startMin = ChkStartMinimized.IsChecked == true;
        ChkStartMinimized.IsEnabled = enabled;

        try
        {
            AutoStartHelper.SetAutoStart(enabled, startMin);
            _data.Preferences ??= new AppPreferences();
            _data.Preferences.StartMinimizedOnBoot = startMin;
            _store.Save(_data);

            UpdateAutoStartPill(enabled);
            TxtSettingsFeedback.Visibility = Visibility.Visible;
            TxtSettingsFeedback.Foreground = (Brush)FindResource("SuccessText");
            TxtSettingsFeedback.Text = enabled
                ? (startMin ? "已开启开机自启（开机后静默常驻系统托盘）。" : "已开启开机自启（开机后显示主窗口）。")
                : "已关闭客户端开机自启。";
            AppendLog("info", TxtSettingsFeedback.Text);
        }
        catch (Exception ex)
        {
            TxtSettingsFeedback.Visibility = Visibility.Visible;
            TxtSettingsFeedback.Foreground = (Brush)FindResource("DangerText");
            TxtSettingsFeedback.Text = "写入 Windows 启动项失败：" + ex.Message;
            AppendLog("error", TxtSettingsFeedback.Text);
        }
    }

    private void OnPreferenceChanged(object sender, RoutedEventArgs e)
    {
        if (_loadingSettings || ChkMinimizeToTray is null || ChkNotifyRemoteOnUnlock is null ||
            ChkAutoDisconnectOnMstscExit is null || ChkRedirectClipboard is null ||
            ChkRedirectPrinters is null || TxtSettingsFeedback is null) return;
        _data.Preferences ??= new AppPreferences();
        _data.Preferences.MinimizeToTrayOnClose = ChkMinimizeToTray.IsChecked == true;
        _data.Preferences.NotifyRemoteControlOnUnlock = ChkNotifyRemoteOnUnlock.IsChecked == true;
        _data.Preferences.AutoDisconnectOnMstscExit = ChkAutoDisconnectOnMstscExit.IsChecked == true;
        if (ChkTelemetryUpload is not null)
        {
            _data.Preferences.TelemetryUploadEnabled = ChkTelemetryUpload.IsChecked == true;
        }
        _data.Preferences.RedirectClipboard = ChkRedirectClipboard.IsChecked == true;
        _data.Preferences.RedirectPrinters = ChkRedirectPrinters.IsChecked == true;
        _store.Save(_data);

        if (!_data.Preferences.AutoDisconnectOnMstscExit)
        {
            CancelAutoDisconnectTimer();
        }

        TxtSettingsFeedback.Visibility = Visibility.Visible;
        TxtSettingsFeedback.Foreground = (Brush)FindResource("SuccessText");
        if (ReferenceEquals(sender, ChkTelemetryUpload))
        {
            _ = ApplyUnifiedTelemetrySettingAsync(_data.Preferences.TelemetryUploadEnabled, promptElevationIfNeeded: true, showFeedbackBanner: true);
            return;
        }
        else if (ReferenceEquals(sender, ChkNotifyRemoteOnUnlock))
        {
            TxtSettingsFeedback.Text = _data.Preferences.NotifyRemoteControlOnUnlock
                ? "已启用：本地解锁或接管桌面时，将通过系统通知提醒离席期间的被控记录。"
                : "已关闭：本地解锁时不再弹出离席被控提醒（仍可在「本机与部署」查看记录）。";
        }
        else if (ReferenceEquals(sender, ChkAutoDisconnectOnMstscExit))
        {
            TxtSettingsFeedback.Text = _data.Preferences.AutoDisconnectOnMstscExit
                ? $"已启用：关闭远程桌面窗口后将在 {AutoDisconnectGraceSeconds} 秒内自动断开隧道。"
                : "已关闭：远程桌面关闭后隧道将继续在后台保持运行，需手动点击断开。";
        }
        else if (ReferenceEquals(sender, ChkRedirectClipboard) || ReferenceEquals(sender, ChkRedirectPrinters))
        {
            var enabledList = new List<string>();
            if (_data.Preferences.RedirectClipboard) enabledList.Add("剪贴板");
            if (_data.Preferences.RedirectPrinters) enabledList.Add("打印机");
            TxtSettingsFeedback.Text = enabledList.Count > 0
                ? $"已更新本地资源共享：仅共享 {string.Join("、", enabledList)}（下次打开桌面生效）。"
                : "已关闭所有本地资源共享（下次打开桌面生效）。";
        }
        else
        {
            TxtSettingsFeedback.Text = _data.Preferences.MinimizeToTrayOnClose
                ? "已启用：点击关闭按钮时最小化到系统托盘。"
                : "已调整：点击关闭按钮时直接退出客户端。";
        }
    }

    private async Task ApplyUnifiedTelemetrySettingAsync(bool enabled, bool promptElevationIfNeeded, bool showFeedbackBanner)
    {
        _data.Preferences ??= new AppPreferences();
        _data.Preferences.TelemetryUploadEnabled = enabled;
        _store.Save(_data);

        if (ChkTelemetryUpload is not null && ChkTelemetryUpload.IsChecked != enabled)
        {
            _loadingSettings = true;
            try
            {
                ChkTelemetryUpload.IsChecked = enabled;
            }
            finally
            {
                _loadingSettings = false;
            }
        }

        bool hasLocalHost = _hostServiceInstalled || _localHostInfo is not null;
        void ShowTelemetryFeedback(string message, string brushKey)
        {
            if (!showFeedbackBanner) return;
            var target = TxtTelemetryFeedback ?? TxtSettingsFeedback;
            if (target is null) return;
            target.Visibility = Visibility.Visible;
            target.Foreground = (Brush)FindResource(brushKey);
            target.Text = message;
        }

        if (!hasLocalHost)
        {
            string msg = enabled
                ? "已开启排障模式：本机作为主控端时将自动向中转服务端汇聚脱敏诊断日志（若后续开启被控服务也将自动沿用此开关）。"
                : "已关闭排障模式：不再向中转服务端上报，本地仍保留脱敏环形诊断日志。";
            AppendLog("info", msg);
            ShowTelemetryFeedback(msg, "SuccessText");
            return;
        }

        if (!EngineClient.IsCurrentProcessAdmin())
        {
            string partialMsg = enabled
                ? "已为主控端开启排障模式；同步至本机后台被控服务（FRDPHostService）需要管理员权限。"
                : "已为主控端关闭排障模式；同步关闭本机后台被控服务上报需要管理员权限。";
            AppendLog("warn", partialMsg);
            ShowTelemetryFeedback(partialMsg, "WarningText");
            if (promptElevationIfNeeded &&
                MessageBox.Show(
                    this,
                    $"{partialMsg}\n\n是否立即以管理员身份重启并自动热同步给 FRDPHostService（不会中断当前隧道）？",
                    "同步被控服务排障开关",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question) == MessageBoxResult.Yes)
            {
                string flag = enabled ? "--sync-host-telemetry=on" : "--sync-host-telemetry=off";
                if (EngineClient.RestartElevated(flag))
                {
                    PrepareForceExit();
                    Close();
                }
            }
            return;
        }

        int port = ResolveTelemetryPortForLocalHost();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var res = await _engine.RunCommandAsync("host-telemetry", new
            {
                enabled,
                telemetryPort = port
            }, ct: cts.Token);

            if (res.ExitCode == 0)
            {
                HostTelemetryResult? telemRes = null;
                if (res.ResultEvent?.Data is JsonElement telEl)
                {
                    try { telemRes = JsonSerializer.Deserialize<HostTelemetryResult>(telEl.GetRawText(), JsonOptions); } catch { }
                }
                int effectivePort = telemRes?.TelemetryPort > 0 ? telemRes.TelemetryPort : port;
                bool serviceSynced = telemRes?.ServiceSynced ?? true;

                if (_localHostInfo is not null)
                {
                    _localHostInfo.TelemetryEnabled = enabled;
                    if (effectivePort > 0) _localHostInfo.TelemetryPort = effectivePort;
                }
                string okMsg;
                string brushKey;
                if (serviceSynced)
                {
                    okMsg = enabled
                        ? $"已开启统一排障模式（主控端 + 被控后台服务均已热同步生效，汇聚端口 TCP {effectivePort}，不断开当前隧道）。"
                        : "已关闭统一排障模式（主控端 + 被控后台服务均已停止服务端上报，本地环形日志仍保留）。";
                    brushKey = "SuccessText";
                }
                else
                {
                    okMsg = enabled
                        ? $"已开启排障模式并写入本机配置（汇聚端口 TCP {effectivePort}），但 FRDPHostService 当前未运行（服务启动后自动生效）。"
                        : "已关闭排障模式并写入本机配置，FRDPHostService 当前未运行（下次启动时生效）。";
                    brushKey = "WarningText";
                }
                AppendLog(serviceSynced ? "info" : "warn", okMsg);
                ShowTelemetryFeedback(okMsg, brushKey);
            }
            else
            {
                string errMsg = res.ErrorEvent?.Message ?? "同步被控服务排障开关失败";
                AppendLog("warn", $"主控端排障模式已更新，但同步被控服务失败：{errMsg}");
                ShowTelemetryFeedback($"主控端已更新，被控服务同步失败：{errMsg}", "WarningText");
            }
        }
        catch (Exception ex)
        {
            AppendLog("warn", $"同步被控服务排障开关异常：{ex.Message}");
        }
    }

    private async Task CheckAndShowTelemetryPromptIfNeededAsync()
    {
        if (_telemetryPromptOpen || _upgradeExecuting) return;
        _data.Preferences ??= new AppPreferences();

        string currentVer = string.IsNullOrWhiteSpace(_currentEngineVersion)
            ? GetAssemblyVersionString()
            : _currentEngineVersion.Trim();
        string prevPromptVer = (_data.Preferences.LastTelemetryPromptVersion ?? string.Empty).Trim();
        if (string.Equals(prevPromptVer, currentVer, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // Do not interrupt silent boot-to-tray startups; defer until the user first opens the main window.
        if (!IsLoaded || !IsVisible || WindowState == WindowState.Minimized)
        {
            _telemetryPromptDeferred = true;
            return;
        }

        _telemetryPromptOpen = true;
        bool isUpgrade = !string.IsNullOrWhiteSpace(prevPromptVer);
        bool currentlyEnabled = _data.Preferences.TelemetryUploadEnabled;
        bool hasHostService = _hostServiceInstalled || _localHostInfo is not null;
        bool chosen = currentlyEnabled;
        bool confirmed = false;
        try
        {
            var dlg = new TelemetryPromptDialog(currentVer, isUpgrade, currentlyEnabled, hasHostService)
            {
                Owner = this,
                WindowStartupLocation = WindowStartupLocation.CenterOwner
            };
            confirmed = dlg.ShowDialog() == true;
            if (confirmed)
            {
                chosen = dlg.EnableTelemetry;
            }
        }
        catch (Exception ex)
        {
            AppendLog("warn", $"弹出排障模式选择窗口失败：{ex.Message}");
            return;
        }
        finally
        {
            _telemetryPromptOpen = false;
        }

        // Record this version as prompted regardless of choice so the prompt appears only once per version.
        _data.Preferences.LastTelemetryPromptVersion = currentVer;
        if (confirmed)
        {
            _data.Preferences.TelemetryUploadEnabled = chosen;
        }
        _store.Save(_data);

        bool needHostSync = confirmed && (chosen != currentlyEnabled || (hasHostService && _localHostInfo is not null && _localHostInfo.TelemetryEnabled != chosen));
        if (needHostSync)
        {
            await ApplyUnifiedTelemetrySettingAsync(chosen, promptElevationIfNeeded: true, showFeedbackBanner: false);
        }
        else if (confirmed)
        {
            AppendLog("info", chosen
                ? $"已确认保持开启排障模式（v{currentVer}，主控端与被控端统一生效）。"
                : $"已确认暂不开启服务端日志汇聚（v{currentVer}，本地环形诊断日志仍保留）。");
        }
    }

    private void OnDefaultPresetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loadingSettings || CmbDefaultPreset is null || CmbRdpPreset is null) return;
        string preset = (CmbDefaultPreset.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "p2p_hq";
        _data.Preferences ??= new AppPreferences();
        _data.Preferences.DefaultRdpPreset = preset;
        _store.Save(_data);

        // Only update the Connect dropdown without overwriting an existing host's saved PreferredPreset.
        if (LstHosts.SelectedItem is not HostConnectionInfo selected || string.IsNullOrWhiteSpace(selected.PreferredPreset))
        {
            _syncingHostSelection = true;
            try
            {
                CmbRdpPreset.SelectedIndex = preset == "relay_lite" ? 1 : 0;
            }
            finally
            {
                _syncingHostSelection = false;
            }
        }
    }

    private void OnOpenDataDirClick(object sender, RoutedEventArgs e)
    {
        string dir = TxtDataDirPath.Text;
        if (string.IsNullOrWhiteSpace(dir)) return;
        Directory.CreateDirectory(dir);
        Process.Start(new ProcessStartInfo
        {
            FileName = "explorer.exe",
            Arguments = $"\"{dir}\"",
            UseShellExecute = true
        });
    }

    // ========================== VIEW 3B: OFFLINE ZIP SELF-UPGRADE ==========================

    private void CheckPostUpgradeStatus()
    {
        var status = SelfUpdateService.TryConsumeUnacknowledgedStatus();
        if (status is null) return;

        bool isSuccess = string.Equals(status.State, "succeeded", StringComparison.OrdinalIgnoreCase);
        bool isRolledBack = string.Equals(status.State, "rolled_back", StringComparison.OrdinalIgnoreCase);

        BannerUpgradeResult.Visibility = Visibility.Visible;
        if (isSuccess)
        {
            BannerUpgradeResult.Background = (Brush)FindResource("SuccessBg");
            BannerUpgradeResult.BorderBrush = (Brush)FindResource("SuccessBorder");
            TxtUpgradeResultTitle.Foreground = (Brush)FindResource("SuccessText");
        }
        else if (isRolledBack)
        {
            BannerUpgradeResult.Background = (Brush)FindResource("WarningBg");
            BannerUpgradeResult.BorderBrush = (Brush)FindResource("WarningBorder");
            TxtUpgradeResultTitle.Foreground = (Brush)FindResource("WarningText");
        }
        else
        {
            BannerUpgradeResult.Background = (Brush)FindResource("DangerBg");
            BannerUpgradeResult.BorderBrush = (Brush)FindResource("DangerBorder");
            TxtUpgradeResultTitle.Foreground = (Brush)FindResource("DangerText");
        }

        TxtUpgradeResultTitle.Text = string.IsNullOrWhiteSpace(status.Message)
            ? (isSuccess ? "离线升级已完成。" : "离线升级未完成，请查看日志。")
            : status.Message;

        if (!string.IsNullOrWhiteSpace(status.ErrorDetail))
        {
            TxtUpgradeResultDetail.Text = status.ErrorDetail;
            TxtUpgradeResultDetail.Visibility = Visibility.Visible;
        }
        else
        {
            TxtUpgradeResultDetail.Visibility = Visibility.Collapsed;
        }

        AppendLog(isSuccess ? "info" : "warn", $"[离线升级结果] {TxtUpgradeResultTitle.Text}" +
            (string.IsNullOrWhiteSpace(status.ErrorDetail) ? "" : $" ({status.ErrorDetail})"));

        if (App.StartMinimized)
        {
            _balloonAction = TrayBalloonAction.None;
            _trayIcon?.ShowBalloonTip(
                4000,
                isSuccess ? "FRDP 离线升级完成" : "FRDP 离线升级异常",
                TxtUpgradeResultTitle.Text,
                isSuccess ? Forms.ToolTipIcon.Info : Forms.ToolTipIcon.Warning);
        }
        else
        {
            NavSettings.IsChecked = true;
        }
    }

    private async Task ResumePendingUpgradeFromArgsAsync()
    {
        if (string.IsNullOrWhiteSpace(App.PendingUpgradeZip)) return;
        string zipPath = App.PendingUpgradeZip;
        if (!File.Exists(zipPath)) return;

        NavSettings.IsChecked = true;
        if (App.PendingUpgradeSeconds.HasValue)
        {
            ApplyCountdownSecondsSelection(App.PendingUpgradeSeconds.Value);
        }
        TxtUpgradeZipPath.Text = zipPath;
        await InspectUpgradeZipAsync(zipPath);
    }

    private void ApplyCountdownSecondsSelection(int seconds)
    {
        string targetTag = seconds.ToString();
        for (int i = 0; i < CmbUpgradeCountdown.Items.Count; i++)
        {
            if (CmbUpgradeCountdown.Items[i] is ComboBoxItem item &&
                string.Equals(item.Tag?.ToString(), targetTag, StringComparison.OrdinalIgnoreCase))
            {
                CmbUpgradeCountdown.SelectedIndex = i;
                return;
            }
        }
        // Select custom entry
        CmbUpgradeCountdown.SelectedIndex = CmbUpgradeCountdown.Items.Count - 1;
        TxtUpgradeCustomMin.Text = (seconds / 60).ToString();
        TxtUpgradeCustomSec.Text = (seconds % 60).ToString();
    }

    private void SetUpgradePill(string text, string bgKey, string fgKey)
    {
        if (TxtPillUpgradeState is null || PillUpgradeState is null) return;
        TxtPillUpgradeState.Text = text;
        PillUpgradeState.Background = (Brush)FindResource(bgKey);
        TxtPillUpgradeState.Foreground = (Brush)FindResource(fgKey);
    }

    private async void OnBrowseUpgradeZipClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_upgradeCountdownActive || _upgradeInspecting || _upgradeExecuting) return;

            var dlg = new OpenFileDialog
            {
                Title = "选择 FRDP 新版本离线升级压缩包 (.zip)",
                Filter = "ZIP 升级包 (*.zip)|*.zip|所有文件 (*.*)|*.*"
            };
            if (dlg.ShowDialog(this) != true) return;

            TxtUpgradeZipPath.Text = dlg.FileName;
            await InspectUpgradeZipAsync(dlg.FileName);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"选择升级包异常: {ex.Message}");
        }
    }

    private async Task<bool> InspectUpgradeZipAsync(string zipPath)
    {
        if (_upgradeInspecting || _upgradeCountdownActive || _upgradeExecuting) return false;

        _upgradeInspecting = true;
        BtnBrowseUpgradeZip.IsEnabled = false;
        BtnStartUpgrade.IsEnabled = false;
        BorderUpgradePreview.Visibility = Visibility.Collapsed;
        BannerUpgradeAdminNeeded.Visibility = Visibility.Collapsed;
        TxtUpgradeInspectStatus.Visibility = Visibility.Visible;
        TxtUpgradeInspectStatus.Foreground = (Brush)FindResource("TextSecondary");
        TxtUpgradeInspectStatus.Text = "正在安全解压并静态校验新版本压缩包（纯只读验真，不执行未确认程序），请稍候...";
        SetUpgradePill("预检中...", "BrandSoftBg", "BrandPrimary");

        if (_stagedUpgrade is not null)
        {
            SelfUpdateService.CleanupStagingDir(_stagedUpgrade.StagingDir);
            _stagedUpgrade = null;
        }

        string stagingDir = SelfUpdateService.CreateStagingDir();
        string installDir = Path.GetFullPath(AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        try
        {
            var res = await _engine.RunCommandAsync("update-inspect", new
            {
                zipPath,
                stagingDir,
                installDir
            }, ev => RunOnUi(() =>
            {
                if (ev.Type == "progress" && !string.IsNullOrWhiteSpace(ev.Message))
                {
                    TxtUpgradeInspectStatus.Text = ev.Message;
                }
            }));

            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var info = JsonSerializer.Deserialize<UpdateInspectResult>(el.GetRawText(), JsonOptions);
                if (info is not null)
                {
                    _stagedUpgrade = info;
                    TxtUpgradeInspectStatus.Visibility = Visibility.Collapsed;
                    BorderUpgradePreview.Visibility = Visibility.Visible;
                    TxtUpgradePreviewSummary.Text = $"预检通过：{info.Summary}";
                    TxtUpgradePreviewNote.Text = info.WillSyncService
                        ? "覆盖应用目录后将同步替换 C:\\ProgramData\\FRDP\\frdp-engine.exe 并重启 FRDPHostService（约 3–5 秒恢复）；如启动异常将自动回滚至原版。"
                        : "覆盖过程仅更新压缩包清单内文件（保留全部凭据与配置）；如发生异常将自动回滚并重新启动原版。";

                    bool needsElevationNow = info.RequiresAdmin && !info.IsAdmin;
                    BannerUpgradeAdminNeeded.Visibility = needsElevationNow ? Visibility.Visible : Visibility.Collapsed;
                    BtnStartUpgrade.IsEnabled = !needsElevationNow;

                    SetUpgradePill(
                        needsElevationNow ? "需先提权" : $"就绪 · v{info.EngineVersion}",
                        needsElevationNow ? "WarningBg" : "SuccessBg",
                        needsElevationNow ? "WarningText" : "SuccessText");

                    AppendLog("info", $"离线升级包预检通过：{Path.GetFileName(zipPath)} ({info.Summary})");
                    return true;
                }
            }

            SelfUpdateService.CleanupStagingDir(stagingDir);
            string errMsg = res.ErrorEvent?.Message ?? "压缩包预检失败，请确认选择的是完整的 FRDP Windows 发布包。";
            TxtUpgradeInspectStatus.Visibility = Visibility.Visible;
            TxtUpgradeInspectStatus.Foreground = (Brush)FindResource("DangerText");
            TxtUpgradeInspectStatus.Text = "预检未通过：" + errMsg;
            SetUpgradePill("校验失败", "DangerBg", "DangerText");
            AppendLog("error", "离线升级包预检失败：" + errMsg);
            return false;
        }
        catch (Exception ex)
        {
            SelfUpdateService.CleanupStagingDir(stagingDir);
            TxtUpgradeInspectStatus.Visibility = Visibility.Visible;
            TxtUpgradeInspectStatus.Foreground = (Brush)FindResource("DangerText");
            TxtUpgradeInspectStatus.Text = "预检异常：" + ex.Message;
            SetUpgradePill("校验失败", "DangerBg", "DangerText");
            AppendLog("error", "离线升级包预检异常：" + ex.Message);
            return false;
        }
        finally
        {
            _upgradeInspecting = false;
            BtnBrowseUpgradeZip.IsEnabled = !_upgradeCountdownActive && !_upgradeExecuting;
        }
    }

    private void OnUpgradeElevateClick(object sender, RoutedEventArgs e)
    {
        if (_upgradeCountdownActive || _upgradeExecuting) return;

        string zipPath = TxtUpgradeZipPath.Text.Trim();
        string extraArgs = string.Empty;
        if (!string.IsNullOrWhiteSpace(zipPath) && File.Exists(zipPath))
        {
            string safeZip = zipPath.Replace("\"", string.Empty).TrimEnd('\\');
            extraArgs = $"--upgrade-zip \"{safeZip}\"";
            if (TryResolveCountdownSeconds(out int secs, out _))
            {
                extraArgs += $" --upgrade-seconds {secs}";
            }
        }

        if (EngineClient.RestartElevated(extraArgs))
        {
            if (_stagedUpgrade is not null)
            {
                SelfUpdateService.CleanupStagingDir(_stagedUpgrade.StagingDir);
                _stagedUpgrade = null;
            }
            PrepareForceExit();
            Close();
        }
    }

    private void OnUpgradeCountdownPresetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (PanelUpgradeCustomTime is null || CmbUpgradeCountdown is null) return;
        string tag = (CmbUpgradeCountdown.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "300";
        PanelUpgradeCustomTime.Visibility = string.Equals(tag, "custom", StringComparison.OrdinalIgnoreCase)
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private bool TryResolveCountdownSeconds(out int totalSeconds, out string error)
    {
        totalSeconds = 300;
        error = string.Empty;

        string tag = (CmbUpgradeCountdown.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "300";
        if (!string.Equals(tag, "custom", StringComparison.OrdinalIgnoreCase))
        {
            if (int.TryParse(tag, out int preset) && preset >= 0 && preset <= 86400)
            {
                totalSeconds = preset;
                return true;
            }
            totalSeconds = 300;
            return true;
        }

        bool okMin = int.TryParse(TxtUpgradeCustomMin.Text.Trim(), out int mins);
        bool okSec = int.TryParse(TxtUpgradeCustomSec.Text.Trim(), out int secs);
        if (!okMin || !okSec || mins < 0 || secs < 0 || secs > 59)
        {
            error = "自定义倒计时格式无效：分钟须 ≥ 0，秒须在 0–59 之间。";
            return false;
        }
        long total = (long)mins * 60 + secs;
        if (total < 3 || total > 86400)
        {
            error = "自定义倒计时总时长需在 3 秒至 24 小时（1440 分钟）之间。";
            return false;
        }
        totalSeconds = (int)total;
        return true;
    }

    private async void OnStartUpgradeCountdownClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_upgradeCountdownActive || _upgradeInspecting || _upgradeExecuting) return;

            string zipPath = TxtUpgradeZipPath.Text.Trim();
            if (string.IsNullOrWhiteSpace(zipPath) || !File.Exists(zipPath))
            {
                MessageBox.Show(this, "请先选择有效的新版本 .zip 升级压缩包。", "未选择压缩包", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            if (!TryResolveCountdownSeconds(out int seconds, out string durationErr))
            {
                MessageBox.Show(this, durationErr, "倒计时时长无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            // If staging was cleared (e.g. after a previous cancel), re-run pre-flight validation first.
            if (_stagedUpgrade is null || !Directory.Exists(_stagedUpgrade.PayloadDir))
            {
                bool ok = await InspectUpgradeZipAsync(zipPath);
                if (!ok || _stagedUpgrade is null) return;
            }

            if (_stagedUpgrade.RequiresAdmin && !EngineClient.IsCurrentProcessAdmin())
            {
                BannerUpgradeAdminNeeded.Visibility = Visibility.Visible;
                MessageBox.Show(
                    this,
                    "本机需要管理员权限才能同步 FRDPHostService 或覆盖受保护目录。\n请先点击「以管理员身份重启」，避免倒计时结束时被 UAC 弹窗卡住。",
                    "需要提前获取管理员权限",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            StartUpgradeCountdown(TimeSpan.FromSeconds(seconds));
        }
        catch (Exception ex)
        {
            AppendLog("error", $"启动离线升级倒计时异常: {ex.Message}");
        }
    }

    private void StartUpgradeCountdown(TimeSpan duration)
    {
        _upgradeTotalDuration = duration < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : duration;
        _upgradeRemaining = _upgradeTotalDuration;
        _upgradeTargetUtc = DateTime.UtcNow + _upgradeRemaining;
        _upgradeCountdownActive = true;
        _upgradeCountdownPaused = false;
        _upgradeExecuting = false;

        BtnBrowseUpgradeZip.IsEnabled = false;
        CmbUpgradeCountdown.IsEnabled = false;
        TxtUpgradeCustomMin.IsEnabled = false;
        TxtUpgradeCustomSec.IsEnabled = false;

        BtnStartUpgrade.Visibility = Visibility.Collapsed;
        BtnPauseUpgrade.Visibility = Visibility.Visible;
        BtnResumeUpgrade.Visibility = Visibility.Collapsed;
        BtnCancelUpgrade.Visibility = Visibility.Visible;
        BtnExecuteUpgradeNow.Visibility = Visibility.Visible;

        PanelUpgradeCountdown.Visibility = Visibility.Visible;
        if (_trayCancelUpgradeItem is not null)
        {
            _trayCancelUpgradeItem.Visible = true;
        }

        StopUpgradeTimer();
        _upgradeTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _upgradeTimer.Tick += OnUpgradeTimerTick;
        _upgradeTimer.Start();

        UpdateUpgradeCountdownUi();
        AppendLog("info", $"已启动离线升级倒计时（{FormatCountdown(_upgradeRemaining)}），目标版本 v{_stagedUpgrade?.EngineVersion}；期间可随时暂停、继续或取消。");
    }

    private void OnUpgradeTimerTick(object? sender, EventArgs e)
    {
        if (!_upgradeCountdownActive || _upgradeCountdownPaused || _upgradeExecuting) return;

        TimeSpan left = _upgradeTargetUtc - DateTime.UtcNow;
        if (left <= TimeSpan.Zero)
        {
            // Defer execution while modal dialogs, SSH deployments, or host config mutations are active
            // so a nested ShowDialog() message loop never gets yanked out mid-operation.
            bool busyOrModalOpen = OwnedWindows.Count > 0 || _telemetryPromptOpen || _deployOpCts is not null || _hostConfigMutationInProgress;
            if (busyOrModalOpen)
            {
                _upgradeRemaining = TimeSpan.FromSeconds(1);
                TxtUpgradeCountdownHint.Text = "正在等待当前弹窗或部署操作结束后自动执行升级...";
                return;
            }
            _upgradeRemaining = TimeSpan.Zero;
            UpdateUpgradeCountdownUi();
            ExecuteScheduledUpgrade();
            return;
        }

        _upgradeRemaining = left;
        UpdateUpgradeCountdownUi();
    }

    private void OnPauseUpgradeClick(object sender, RoutedEventArgs e)
    {
        if (!_upgradeCountdownActive || _upgradeCountdownPaused || _upgradeExecuting) return;

        TimeSpan left = _upgradeTargetUtc - DateTime.UtcNow;
        _upgradeRemaining = left > TimeSpan.FromSeconds(1) ? left : TimeSpan.FromSeconds(1);
        _upgradeCountdownPaused = true;
        StopUpgradeTimer();

        BtnPauseUpgrade.Visibility = Visibility.Collapsed;
        BtnResumeUpgrade.Visibility = Visibility.Visible;

        UpdateUpgradeCountdownUi();
        AppendLog("info", $"已暂停离线升级倒计时（剩余 {FormatCountdown(_upgradeRemaining)}）。");
    }

    private void OnResumeUpgradeClick(object sender, RoutedEventArgs e)
    {
        if (!_upgradeCountdownActive || !_upgradeCountdownPaused || _upgradeExecuting) return;

        _upgradeCountdownPaused = false;
        _upgradeTargetUtc = DateTime.UtcNow + _upgradeRemaining;

        BtnResumeUpgrade.Visibility = Visibility.Collapsed;
        BtnPauseUpgrade.Visibility = Visibility.Visible;

        StopUpgradeTimer();
        _upgradeTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _upgradeTimer.Tick += OnUpgradeTimerTick;
        _upgradeTimer.Start();

        UpdateUpgradeCountdownUi();
        AppendLog("info", $"已继续离线升级倒计时（剩余 {FormatCountdown(_upgradeRemaining)}）。");
    }

    private void OnCancelUpgradeClick(object sender, RoutedEventArgs e)
    {
        CancelUpgradeCountdown(userCancelled: true);
    }

    private void CancelUpgradeCountdown(bool userCancelled)
    {
        if (!_upgradeCountdownActive || _upgradeExecuting) return;

        StopUpgradeTimer();
        _upgradeCountdownActive = false;
        _upgradeCountdownPaused = false;

        if (_stagedUpgrade is not null)
        {
            SelfUpdateService.CleanupStagingDir(_stagedUpgrade.StagingDir);
            _stagedUpgrade = null;
        }

        PanelUpgradeCountdown.Visibility = Visibility.Collapsed;
        BorderUpgradePreview.Visibility = Visibility.Collapsed;
        BannerUpgradeAdminNeeded.Visibility = Visibility.Collapsed;

        BtnBrowseUpgradeZip.IsEnabled = true;
        CmbUpgradeCountdown.IsEnabled = true;
        TxtUpgradeCustomMin.IsEnabled = true;
        TxtUpgradeCustomSec.IsEnabled = true;

        BtnStartUpgrade.Visibility = Visibility.Visible;
        BtnStartUpgrade.IsEnabled = !string.IsNullOrWhiteSpace(TxtUpgradeZipPath.Text) && File.Exists(TxtUpgradeZipPath.Text.Trim());
        BtnPauseUpgrade.Visibility = Visibility.Collapsed;
        BtnResumeUpgrade.Visibility = Visibility.Collapsed;
        BtnCancelUpgrade.Visibility = Visibility.Collapsed;
        BtnExecuteUpgradeNow.Visibility = Visibility.Collapsed;

        BtnSidebarUpgradeCountdown.Visibility = Visibility.Collapsed;
        if (_trayCancelUpgradeItem is not null)
        {
            _trayCancelUpgradeItem.Visible = false;
        }
        RefreshTrayAppearance();

        SetUpgradePill($"当前 v{_currentEngineVersion}", "NeutralPillBg", "TextSecondary");

        if (userCancelled)
        {
            TxtUpgradeInspectStatus.Visibility = Visibility.Visible;
            TxtUpgradeInspectStatus.Foreground = (Brush)FindResource("TextSecondary");
            TxtUpgradeInspectStatus.Text = "已取消本次升级计划并清理临时解压文件。如需重新升级，可直接点击「开始升级倒计时」再次校验。";
            AppendLog("info", "已取消离线升级倒计时并清理临时解压目录。");
        }
    }

    private void OnExecuteUpgradeNowClick(object sender, RoutedEventArgs e)
    {
        if (!_upgradeCountdownActive || _upgradeExecuting) return;
        var res = MessageBox.Show(
            this,
            "确认跳过剩余倒计时，立即退出当前客户端并执行覆盖与重启？",
            "确认立即升级",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (res != MessageBoxResult.Yes) return;

        ExecuteScheduledUpgrade();
    }

    private void ExecuteScheduledUpgrade()
    {
        if (_upgradeExecuting) return;
        _upgradeExecuting = true;
        StopUpgradeTimer();

        if (_stagedUpgrade is null || !Directory.Exists(_stagedUpgrade.PayloadDir))
        {
            _upgradeExecuting = false;
            CancelUpgradeCountdown(userCancelled: false);
            MessageBox.Show(this, "预解压的升级包目录已失效，请重新选择压缩包校验。", "升级中止", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }

        SetUpgradePill("正在升级...", "BrandSoftBg", "BrandPrimary");
        TxtUpgradeCountdownTitle.Text = "正在启动独立升级进程...";
        TxtUpgradeCountdownHint.Text = "即将退出旧版客户端以释放文件锁，完成后自动重启新版。";
        BtnPauseUpgrade.IsEnabled = false;
        BtnResumeUpgrade.IsEnabled = false;
        BtnCancelUpgrade.IsEnabled = false;
        BtnExecuteUpgradeNow.IsEnabled = false;

        bool updaterLaunched = false;
        try
        {
            bool relaunchMinimized = !IsVisible || WindowState == WindowState.Minimized;
            string planId = SelfUpdateService.LaunchDetachedUpdater(_engine.EnginePath, _stagedUpgrade, relaunchMinimized);
            updaterLaunched = true;
            AppendLog("info", $"已启动独立升级进程 (PlanID={planId})，当前客户端即将退出执行覆盖并重启...");
            PrepareForceExit();
            Close();
        }
        catch (Exception ex)
        {
            if (updaterLaunched)
            {
                // Updater is already running independently and owns StagingDir; exit cleanly without deleting its payload.
                AppendLog("warn", "升级进程已启动，关闭主窗口时出现异常，将强制退出交接升级：" + ex.Message);
                System.Windows.Application.Current.Shutdown();
                return;
            }
            _upgradeExecuting = false;
            BtnPauseUpgrade.IsEnabled = true;
            BtnResumeUpgrade.IsEnabled = true;
            BtnCancelUpgrade.IsEnabled = true;
            BtnExecuteUpgradeNow.IsEnabled = true;
            CancelUpgradeCountdown(userCancelled: false);
            TxtUpgradeInspectStatus.Visibility = Visibility.Visible;
            TxtUpgradeInspectStatus.Foreground = (Brush)FindResource("DangerText");
            TxtUpgradeInspectStatus.Text = "启动独立升级进程失败：" + ex.Message;
            AppendLog("error", "启动独立升级进程失败：" + ex.Message);
            MessageBox.Show(this, "启动独立升级进程失败（原客户端未退出）：\n" + ex.Message, "升级失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void UpdateUpgradeCountdownUi()
    {
        double totalSec = Math.Max(1.0, _upgradeTotalDuration.TotalSeconds);
        double elapsedPct = Math.Clamp((1.0 - _upgradeRemaining.TotalSeconds / totalSec) * 100.0, 0.0, 100.0);
        PrgUpgradeCountdown.Value = elapsedPct;

        string clock = FormatCountdown(_upgradeRemaining);
        bool hasVisitor = _engine.IsVisitorRunning;
        string stateKey = $"{clock}|{_upgradeCountdownPaused}|{hasVisitor}|{_stagedUpgrade?.EngineVersion}";
        if (string.Equals(stateKey, _lastCountdownTrayKey, StringComparison.Ordinal))
        {
            // Progress bar smoothly updates at 4Hz, while text/resource lookups and cross-process
            // Shell_NotifyIconW tray updates are throttled to once per displayed second or state change.
            return;
        }
        _lastCountdownTrayKey = stateKey;

        TxtUpgradeCountdownClock.Text = clock;
        bool willSyncSvc = _stagedUpgrade?.WillSyncService ?? false;

        if (_upgradeCountdownPaused)
        {
            PanelUpgradeCountdown.Background = (Brush)FindResource("WarningBg");
            PanelUpgradeCountdown.BorderBrush = (Brush)FindResource("WarningBorder");
            TxtUpgradeCountdownTitle.Foreground = (Brush)FindResource("WarningText");
            TxtUpgradeCountdownTitle.Text = "升级倒计时已暂停";
            TxtUpgradeCountdownHint.Foreground = (Brush)FindResource("WarningText");
            TxtUpgradeCountdownHint.Text = "在点击「继续倒计时」之前不会触发覆盖或断线；可随时取消本次升级。";
            TxtUpgradeCountdownClock.Foreground = (Brush)FindResource("WarningText");

            SetUpgradePill($"已暂停 · {clock}", "WarningBg", "WarningText");
            BtnSidebarUpgradeCountdown.Content = $"升级已暂停 {clock}";
            BtnSidebarUpgradeCountdown.Foreground = (Brush)FindResource("WarningText");
            BtnSidebarUpgradeCountdown.Visibility = Visibility.Visible;

            RefreshTrayAppearance();
        }
        else
        {
            PanelUpgradeCountdown.Background = (Brush)FindResource("BrandSoftBg");
            PanelUpgradeCountdown.BorderBrush = BrandBorderSoft;
            TxtUpgradeCountdownTitle.Foreground = BrandHeadingDark;
            TxtUpgradeCountdownTitle.Text = $"倒计时结束后将自动升级至 v{_stagedUpgrade?.EngineVersion}";
            TxtUpgradeCountdownHint.Foreground = BrandHintDark;

            string hint = willSyncSvc
                ? "归零后将自动退出客户端、覆盖程序并重启 FRDPHostService（远端短断线约 3–5 秒，失败自动回滚）。"
                : "归零后将自动退出客户端、覆盖程序目录并重启新版（无需重启 FRDPHostService，被控端不断线）。";
            if (hasVisitor)
            {
                hint += " 当前主动连接隧道也将随之断开。";
            }
            TxtUpgradeCountdownHint.Text = hint;
            TxtUpgradeCountdownClock.Foreground = (Brush)FindResource("BrandPrimary");

            SetUpgradePill($"倒计时 {clock}", "BrandSoftBg", "BrandPrimary");
            BtnSidebarUpgradeCountdown.Content = $"升级倒计时 {clock}";
            BtnSidebarUpgradeCountdown.Foreground = (Brush)FindResource("BrandPrimary");
            BtnSidebarUpgradeCountdown.Visibility = Visibility.Visible;

            RefreshTrayAppearance();
        }
    }

    private void StopUpgradeTimer()
    {
        _lastCountdownTrayKey = string.Empty;
        if (_upgradeTimer is null) return;
        _upgradeTimer.Stop();
        _upgradeTimer.Tick -= OnUpgradeTimerTick;
        _upgradeTimer = null;
    }

    private static string FormatCountdown(TimeSpan ts)
    {
        if (ts < TimeSpan.Zero) ts = TimeSpan.Zero;
        int totalSeconds = (int)Math.Ceiling(ts.TotalSeconds);
        int hours = totalSeconds / 3600;
        int mins = (totalSeconds % 3600) / 60;
        int secs = totalSeconds % 60;
        return hours > 0 ? $"{hours:D2}:{mins:D2}:{secs:D2}" : $"{mins:D2}:{secs:D2}";
    }

    private void OnSidebarUpgradeCountdownClick(object sender, RoutedEventArgs e)
    {
        NavSettings.IsChecked = true;
    }

    private void OnOpenUpgradeLogClick(object sender, RoutedEventArgs e)
    {
        try
        {
            SelfUpdateService.OpenLogFileOrDir();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "打开升级日志失败：" + ex.Message, "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnDismissUpgradeResultClick(object sender, RoutedEventArgs e)
    {
        BannerUpgradeResult.Visibility = Visibility.Collapsed;
    }

    // ========================== VIEW 4: LOGS & HELPERS ==========================

    private void AppendLog(string level, string message)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        string normLevel = string.IsNullOrWhiteSpace(level) ? "info" : level.Trim().ToLowerInvariant();
        string formatted = $"[{DateTime.Now:HH:mm:ss}] [{normLevel.ToUpperInvariant()}] {message}\n";

        _logBuffer.Add((normLevel, formatted));
        bool trimmed = false;
        if (_logBuffer.Count > MaxLogBufferLines)
        {
            int removeCount = _logBuffer.Count - (MaxLogBufferLines - 200);
            _logBuffer.RemoveRange(0, removeCount);
            trimmed = true;
        }

        if (trimmed)
        {
            _pendingLogLines.Clear();
            RebuildLogsTextView();
            return;
        }

        _pendingLogLines.Add((normLevel, formatted));
        if (_logFlushTimer is null)
        {
            _logFlushTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
            {
                Interval = TimeSpan.FromMilliseconds(100)
            };
            _logFlushTimer.Tick += (_, _) => FlushPendingLogs();
        }
        if (!_logFlushTimer.IsEnabled)
        {
            _logFlushTimer.Start();
        }
    }

    private bool MatchesCurrentLogFilter(string level)
    {
        string tag = (CmbLogFilter?.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "all";
        if (string.Equals(tag, "warn", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(level, "warn", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(level, "error", StringComparison.OrdinalIgnoreCase);
        }
        return true;
    }

    private void FlushPendingLogs()
    {
        _logFlushTimer?.Stop();
        if (_pendingLogLines.Count == 0 || TxtLogs is null) return;

        var sb = new StringBuilder();
        foreach (var (lvl, line) in _pendingLogLines)
        {
            if (MatchesCurrentLogFilter(lvl))
            {
                sb.Append(line);
            }
        }
        _pendingLogLines.Clear();
        if (sb.Length == 0) return;

        TxtLogs.AppendText(sb.ToString());
        if (ChkLogAutoScroll?.IsChecked != false)
        {
            TxtLogs.ScrollToEnd();
        }
    }

    private void RebuildLogsTextView()
    {
        if (TxtLogs is null) return;
        var sb = new StringBuilder(_logBuffer.Count * 64);
        foreach (var (lvl, line) in _logBuffer)
        {
            if (MatchesCurrentLogFilter(lvl))
            {
                sb.Append(line);
            }
        }
        TxtLogs.Text = sb.ToString();
        if (ChkLogAutoScroll?.IsChecked != false)
        {
            TxtLogs.ScrollToEnd();
        }
    }

    private void OnLogFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        _pendingLogLines.Clear();
        RebuildLogsTextView();
    }

    private void OnCopyLogsClick(object sender, RoutedEventArgs e)
    {
        FlushPendingLogs();
        if (string.IsNullOrEmpty(TxtLogs.Text)) return;
        if (!TrySetClipboardText(TxtLogs.Text, out _, sensitive: false))
        {
            MessageBox.Show(this, "剪贴板当前正被占用，请稍后重试或手动选中日志按 Ctrl+C 复制。", "复制提示", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OnClearLogsClick(object sender, RoutedEventArgs e)
    {
        _logBuffer.Clear();
        _pendingLogLines.Clear();
        TxtLogs.Clear();
    }

    private void OnOpenDiagnosticsLogsClick(object sender, RoutedEventArgs e)
    {
        try
        {
            string logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FRDP",
                "logs");
            Directory.CreateDirectory(logDir);
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{logDir}\"",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "打开诊断日志目录失败：" + ex.Message, "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private static string FormatInspection(ServerInspection insp, int port, int stunPort = 0, int stunAltPort = 0, int telemetryPort = 0)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"系统：{insp.OsPrettyName} ({insp.Arch}) | 可用内存 {insp.MemAvailableMb}/{insp.MemTotalMb} MB | 剩余磁盘 {insp.DiskAvailableGb}");
        sb.AppendLine($"内核：{insp.CongestionControl} + {insp.DefaultQdisc} | 防火墙：{insp.FirewallType}");
        string frpsLogLv = string.IsNullOrWhiteSpace(insp.FrpsRdpLogLevel) ? "-" : insp.FrpsRdpLogLevel;
        sb.AppendLine($"现有系统 frps：{(!string.IsNullOrWhiteSpace(insp.ExistingFrpsPath) ? $"{insp.ExistingFrpsPath} (v{insp.ExistingFrpsVersion})" : "未检测到")} | frps-rdp 日志级别：{frpsLogLv}");
        string pyInfo = !string.IsNullOrWhiteSpace(insp.Python3Path)
            ? $"{insp.Python3Path} ({insp.Python3Version})"
            : "未检测到（将回退外部 STUN）";
        string stunSvc;
        if (insp.FrdpStunActive)
        {
            stunSvc = $"frdp-stun 运行中（PID {insp.FrdpStunPid}，UDP {insp.FrdpStunPort}/{insp.FrdpStunAltPort}）";
        }
        else if (insp.FrdpStunInstalled)
        {
            stunSvc = $"frdp-stun 已安装未运行（UDP {insp.FrdpStunPort}/{insp.FrdpStunAltPort}）";
        }
        else
        {
            stunSvc = "未部署";
        }
        string telemSvc;
        if (insp.FrdpTelemetryActive)
        {
            telemSvc = $"运行中（PID {insp.FrdpTelemetryPid}，TCP {insp.FrdpTelemetryPort}）";
        }
        else if (insp.FrdpTelemetryInstalled)
        {
            telemSvc = $"已安装未运行（TCP {insp.FrdpTelemetryPort}）";
        }
        else
        {
            telemSvc = "未开启";
        }
        sb.AppendLine($"Python3：{pyInfo} | STUN 服务：{stunSvc}");
        sb.AppendLine($"服务端日志汇聚 (frdp-telemetry)：{telemSvc}");
        sb.AppendLine($"控制端口 {port} 冲突：{(insp.PortConflicts.Count > 0 ? string.Join("; ", insp.PortConflicts) : "无冲突")}");
        if (stunPort > 0 && stunAltPort > 0)
        {
            sb.AppendLine($"STUN 端口 {stunPort}/{stunAltPort} (UDP) 冲突：{(insp.StunPortConflicts.Count > 0 ? string.Join("; ", insp.StunPortConflicts) : "无冲突")}");
        }
        if (telemetryPort > 0)
        {
            sb.AppendLine($"日志汇聚端口 {telemetryPort} (TCP) 冲突：{(insp.TelemetryPortConflicts.Count > 0 ? string.Join("; ", insp.TelemetryPortConflicts) : "无冲突")}");
        }
        return sb.ToString();
    }

    private static string FormatProbe(ProbeResult p, int port)
    {
        string tcp = p.TcpOk ? $"✓ 通过 ({p.TcpLatencyMs} ms)" : $"✗ 不通";
        string quic = p.QuicOk ? $"✓ 通过 ({p.QuicLatencyMs} ms)" : $"✗ 不通";
        var sb = new StringBuilder();
        sb.AppendLine($"TCP  {port}：{tcp}");
        sb.AppendLine($"QUIC {port}：{quic}");
        if (!string.IsNullOrWhiteSpace(p.WireProtocol) || p.TlsVerified)
        {
            string wireText = string.IsNullOrWhiteSpace(p.WireProtocol) ? "Wire v2" : $"Wire {p.WireProtocol}";
            string tlsText = p.TlsVerified ? "TLS CA 强校验" : "TLS CA 未配置/校验失败";
            sb.AppendLine($"安全协商：{wireText} · {tlsText}");
        }
        if (p.StunTested)
        {
            string stun = p.StunOk
                ? $"✓ 双端口通过 ({p.StunLatencyMs} ms，辅端口 {p.StunOtherAddr})"
                : $"✗ 不通（{p.StunError}）";
            sb.AppendLine($"STUN {p.StunServer}：{stun}");
        }
        sb.Append($"结论：{p.Summary}");
        return sb.ToString();
    }

    private static string BuildLocalHostSummary(HostConnectionInfo h, bool reveal)
    {
        string tok = reveal ? h.AuthToken : MaskSecret(h.AuthToken);
        string sk = reveal ? h.SecretKey : MaskSecret(h.SecretKey);
        string tlsNote = IsValidPemCertificateText(h.TlsCaCertPem) ? "TLS CA 强校验" : "⚠ 缺少 TLS CA";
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

    private static bool IsStunOnRelayHost(string relayAddr, string stunServer, out int stunPort)
    {
        stunPort = 0;
        if (string.IsNullOrWhiteSpace(relayAddr) || string.IsNullOrWhiteSpace(stunServer)) return false;
        string trimmedRelay = relayAddr.Trim();
        string trimmedStun = stunServer.Trim();
        if (!trimmedStun.StartsWith(trimmedRelay + ":", StringComparison.OrdinalIgnoreCase)) return false;
        return int.TryParse(trimmedStun[(trimmedRelay.Length + 1)..], out stunPort) && stunPort is >= 1024 and <= 65535;
    }

    private static bool IsValidPemCertificateText(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem) ||
            !pem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) ||
            !pem.Contains("-----END CERTIFICATE-----", StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            return cert.RawData.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    private static string ComputeCertSha256Fingerprint(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem)) return string.Empty;
        try
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            byte[] hash = cert.GetCertHash(HashAlgorithmName.SHA256);
            return "SHA256:" + Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string MaskSecret(string secret)
    {
        if (string.IsNullOrEmpty(secret)) return "(未设置)";
        if (secret.Length <= 10) return "******";
        return $"{secret[..6]}...{secret[^4..]}（已脱敏）";
    }
}
