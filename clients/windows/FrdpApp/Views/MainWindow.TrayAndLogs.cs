using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using FrdpApp.Services;
using Forms = System.Windows.Forms;
using MessageBox = System.Windows.MessageBox;

namespace FrdpApp.Views;

/// <summary>
/// System tray lifecycle, dynamic multi-session quick-connect & active-session menus,
/// and View 4 (Logs) buffered log stream with level filtering and auto-scroll.
/// </summary>
public partial class MainWindow
{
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
        _trayActiveSessionsMenu = new Forms.ToolStripMenuItem("已连接会话") { Visible = false };

        _traySwitchP2PItem = new Forms.ToolStripMenuItem("立即切换 P2P 直连（保留桌面）") { Visible = false };
        _traySwitchP2PItem.ForeColor = System.Drawing.Color.FromArgb(5, 150, 105);
        _traySwitchP2PItem.Font = _trayBoldFont;
        _traySwitchP2PItem.Click += (_, _) => RunOnUi(() =>
        {
            var switchable = _sessions.GetActiveSessions().FirstOrDefault(s => s.CanOneClickSwitchP2P);
            if (switchable is not null)
            {
                _sessions.LaunchMstscNow(switchable.HostId, bypassDebounce: true);
            }
        });

        _trayDisconnectItem = new Forms.ToolStripMenuItem("断开当前隧道") { Enabled = false };
        _trayDisconnectItem.Click += (_, _) => RunOnUi(() => _sessions.DisconnectAll("已断开远程隧道。"));

        _trayCancelUpgradeItem = new Forms.ToolStripMenuItem("取消升级倒计时") { Visible = false };
        _trayCancelUpgradeItem.Click += (_, _) => RunOnUi(() => CancelUpgradeCountdown(userCancelled: true));

        var exitItem = new Forms.ToolStripMenuItem("退出 FRDP");
        exitItem.Click += (_, _) => RunOnUi(() =>
        {
            if (_upgrade.IsCountdownActive && !_upgrade.IsExecuting)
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
        menu.Items.Add(_trayActiveSessionsMenu);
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
                SelectSetupSubTab(showRelayTab: false);
                NavSetup.IsChecked = true;
            }
            else if (action == TrayBalloonAction.OpenRemoteActivity)
            {
                NavigateToRemoteActivityCard();
            }
        });
    }

    private void DisposeTrayResources()
    {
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
                if (_sessions.IsHostRunning(captured.Id))
                {
                    _sessions.LaunchMstscNow(captured.Id);
                }
                else
                {
                    _ = StartHostTunnelAsync(captured, autoLaunchMstsc: true);
                }
            });
            _trayQuickConnectMenu.DropDownItems.Add(item);
        }
    }

    private void RebuildTrayActiveSessionsMenu()
    {
        var active = _sessions.GetActiveSessions();
        if (_traySwitchP2PItem is not null)
        {
            var switchable = active.FirstOrDefault(s => s.CanOneClickSwitchP2P);
            _traySwitchP2PItem.Visible = switchable is not null;
            if (switchable is not null)
            {
                _traySwitchP2PItem.Text = active.Count > 1
                    ? $"切换 P2P：{switchable.Host.Name}"
                    : "立即切换 P2P 直连（保留桌面）";
            }
        }

        if (_trayActiveSessionsMenu is null) return;
        _trayActiveSessionsMenu.DropDownItems.Clear();
        if (active.Count == 0)
        {
            _trayActiveSessionsMenu.Visible = false;
            return;
        }

        _trayActiveSessionsMenu.Visible = true;
        _trayActiveSessionsMenu.Text = $"已连接会话 ({active.Count} 台)";
        foreach (var session in active)
        {
            string capturedId = session.HostId;
            var sub = new Forms.ToolStripMenuItem($"{session.Host.Name}（{session.BadgeText}）");

            var openDesktop = new Forms.ToolStripMenuItem(session.CanOneClickSwitchP2P ? "立即切换 P2P（保留桌面）" : "打开远程桌面")
            {
                Enabled = session.CanLaunchMstsc
            };
            openDesktop.Click += (_, _) => RunOnUi(() => _sessions.LaunchMstscNow(capturedId, bypassDebounce: true));

            var disconnectOne = new Forms.ToolStripMenuItem("断开此连接");
            disconnectOne.Click += (_, _) => RunOnUi(() => _sessions.DisconnectHost(capturedId, "已断开远程隧道。"));

            sub.DropDownItems.Add(openDesktop);
            sub.DropDownItems.Add(disconnectOne);
            _trayActiveSessionsMenu.DropDownItems.Add(sub);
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
        if (_upgrade.IsCountdownActive)
        {
            string clock = UpgradeCoordinator.FormatCountdown(_upgrade.Remaining);
            string baseUpgrade = _upgrade.IsPaused ? $"升级已暂停 {clock}" : $"升级倒计时 {clock}";
            tip = isControlled && primary is not null
                ? $"FRDP · 被控:{primary.ClientName} · {baseUpgrade}"
                : $"FRDP · {baseUpgrade}";
        }
        else if (isControlled && primary is not null)
        {
            int activeCount = _sessions.ActiveSessionCount;
            if (activeCount > 1)
            {
                tip = $"FRDP · 正被 {primary.ClientName} 远控 | 已连 {activeCount} 台";
            }
            else if (activeCount == 1 && _sessions.GetPrimaryActiveSession() is { } s)
            {
                tip = $"FRDP · 正被 {primary.ClientName} 远控 | 连向 {s.Host.Name}";
            }
            else
            {
                tip = $"FRDP · 正被 {primary.ClientName} 远程控制";
            }
        }
        else
        {
            tip = _lastTrayBaseTip;
        }
        _trayIcon.Text = tip.Length > 63 ? tip[..63] : tip;
    }

    // ========================== VIEW 4: LOGS ==========================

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
            string logDir = FrdpConstants.LogsDir;
            Directory.CreateDirectory(logDir);
            using var _ = Process.Start(new ProcessStartInfo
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
}
