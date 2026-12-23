using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using FrdpApp.Models;
using FrdpApp.Services;
using Forms = System.Windows.Forms;
using Brush = System.Windows.Media.Brush;
using MessageBox = System.Windows.MessageBox;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;

namespace FrdpApp.Views;

/// <summary>
/// View 3 (Settings &amp; Offline Self-Upgrade): startup/tray preferences, unified diagnostics telemetry,
/// and unattended ZIP self-upgrade UI coordinated by UpgradeCoordinator.
/// </summary>
public partial class MainWindow
{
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
            TxtDataDirPath.Text = FrdpConstants.DefaultAppDataDir;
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
            _sessions.CancelAllAutoDisconnectTimers();
        }

        if (ReferenceEquals(sender, ChkTelemetryUpload))
        {
            _ = ApplyUnifiedTelemetrySettingAsync(_data.Preferences.TelemetryUploadEnabled, promptElevationIfNeeded: true, showFeedbackBanner: true);
            return;
        }

        TxtSettingsFeedback.Visibility = Visibility.Visible;
        TxtSettingsFeedback.Foreground = (Brush)FindResource("SuccessText");
        if (ReferenceEquals(sender, ChkNotifyRemoteOnUnlock))
        {
            TxtSettingsFeedback.Text = _data.Preferences.NotifyRemoteControlOnUnlock
                ? "已启用：本地解锁或接管桌面时，将通过系统通知提醒离席期间的被控记录。"
                : "已关闭：本地解锁时不再弹出离席被控提醒（仍可在「本机与部署」查看记录）。";
        }
        else if (ReferenceEquals(sender, ChkAutoDisconnectOnMstscExit))
        {
            TxtSettingsFeedback.Text = _data.Preferences.AutoDisconnectOnMstscExit
                ? $"已启用：关闭远程桌面窗口后将在 {FrdpConstants.AutoDisconnectGraceSeconds} 秒内自动断开隧道。"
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

    private string ResolveCurrentVersionForTelemetryPrompt() =>
        string.IsNullOrWhiteSpace(_currentEngineVersion)
            ? GetAssemblyVersionString()
            : _currentEngineVersion.Trim();

    private async Task ApplyUnifiedTelemetrySettingAsync(bool enabled, bool promptElevationIfNeeded, bool showFeedbackBanner)
    {
        _data.Preferences ??= new AppPreferences();
        _data.Preferences.TelemetryUploadEnabled = enabled;
        if (enabled)
        {
            _telemetryPromptDeferred = false;
            string currentVer = ResolveCurrentVersionForTelemetryPrompt();
            if (!string.IsNullOrEmpty(currentVer))
            {
                _data.Preferences.LastTelemetryPromptVersion = currentVer;
            }
        }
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
                    try { telemRes = JsonSerializer.Deserialize<HostTelemetryResult>(telEl.GetRawText(), FrdpConstants.JsonOptions); } catch { }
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
        if (_telemetryPromptOpen || _upgrade.IsExecuting) return;
        _data.Preferences ??= new AppPreferences();

        string currentVer = ResolveCurrentVersionForTelemetryPrompt();
        var decision = TelemetryPromptPolicy.Evaluate(
            _data.Preferences.TelemetryUploadEnabled,
            _data.Preferences.LastTelemetryPromptVersion,
            currentVer);

        if (!decision.ShouldPrompt)
        {
            _telemetryPromptDeferred = false;
            if (decision.ShouldRecordVersion)
            {
                _data.Preferences.LastTelemetryPromptVersion = decision.NormalizedCurrentVersion;
                _store.Save(_data);
                if (_data.Preferences.TelemetryUploadEnabled)
                {
                    AppendLog("info", $"当前已开启排障模式（v{decision.NormalizedCurrentVersion}），已跳过版本首次启动弹窗提醒。");
                }
            }
            return;
        }

        if (!IsLoaded || !IsVisible || WindowState == WindowState.Minimized)
        {
            _telemetryPromptDeferred = true;
            return;
        }

        _telemetryPromptOpen = true;
        bool hasHostService = _hostServiceInstalled || _localHostInfo is not null;
        bool chosen = false;
        bool confirmed = false;
        try
        {
            var dlg = new TelemetryPromptDialog(decision.NormalizedCurrentVersion, decision.IsVersionUpgrade, hasHostService)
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

        _data.Preferences.LastTelemetryPromptVersion = decision.NormalizedCurrentVersion;
        if (confirmed)
        {
            _data.Preferences.TelemetryUploadEnabled = chosen;
        }
        _store.Save(_data);

        bool needHostSync = confirmed && (chosen || (hasHostService && _localHostInfo is not null && _localHostInfo.TelemetryEnabled != chosen));
        if (needHostSync)
        {
            await ApplyUnifiedTelemetrySettingAsync(chosen, promptElevationIfNeeded: true, showFeedbackBanner: false);
        }
        else if (confirmed)
        {
            AppendLog("info", $"已确认暂不开启服务端日志汇聚（v{decision.NormalizedCurrentVersion}，本地环形诊断日志仍保留）。");
        }
    }

    private void OnDefaultPresetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loadingSettings || CmbDefaultPreset is null || CmbRdpPreset is null) return;
        string preset = (CmbDefaultPreset.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "p2p_hq";
        _data.Preferences ??= new AppPreferences();
        _data.Preferences.DefaultRdpPreset = preset;
        _store.Save(_data);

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
        using var _ = Process.Start(new ProcessStartInfo
        {
            FileName = "explorer.exe",
            Arguments = $"\"{dir}\"",
            UseShellExecute = true
        });
    }

    // ========================== OFFLINE ZIP SELF-UPGRADE ==========================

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
            if (!_upgrade.CanMutateSelection) return;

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
        if (!_upgrade.CanMutateSelection) return false;

        _upgrade.IsInspecting = true;
        BtnBrowseUpgradeZip.IsEnabled = false;
        BtnStartUpgrade.IsEnabled = false;
        BorderUpgradePreview.Visibility = Visibility.Collapsed;
        BannerUpgradeAdminNeeded.Visibility = Visibility.Collapsed;
        TxtUpgradeInspectStatus.Visibility = Visibility.Visible;
        TxtUpgradeInspectStatus.Foreground = (Brush)FindResource("TextSecondary");
        TxtUpgradeInspectStatus.Text = "正在安全解压并静态校验新版本压缩包（纯只读验真，不执行未确认程序），请稍候...";
        SetUpgradePill("预检中...", "BrandSoftBg", "BrandPrimary");

        _upgrade.SetStagedUpgrade(null, SelfUpdateService.CleanupStagingDir);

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
                var info = JsonSerializer.Deserialize<UpdateInspectResult>(el.GetRawText(), FrdpConstants.JsonOptions);
                if (info is not null)
                {
                    _upgrade.SetStagedUpgrade(info);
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
            _upgrade.IsInspecting = false;
            BtnBrowseUpgradeZip.IsEnabled = !_upgrade.IsCountdownActive && !_upgrade.IsExecuting;
        }
    }

    private void OnUpgradeElevateClick(object sender, RoutedEventArgs e)
    {
        if (_upgrade.IsCountdownActive || _upgrade.IsExecuting) return;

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
            _upgrade.SetStagedUpgrade(null, SelfUpdateService.CleanupStagingDir);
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
        string? tag = (CmbUpgradeCountdown.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        return UpgradeCoordinator.TryParseCountdownSeconds(tag, TxtUpgradeCustomMin.Text, TxtUpgradeCustomSec.Text, out totalSeconds, out error);
    }

    private async void OnStartUpgradeCountdownClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!_upgrade.CanMutateSelection) return;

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

            if (_upgrade.StagedUpgrade is null || !Directory.Exists(_upgrade.StagedUpgrade.PayloadDir))
            {
                bool ok = await InspectUpgradeZipAsync(zipPath);
                if (!ok || _upgrade.StagedUpgrade is null) return;
            }

            if (_upgrade.StagedUpgrade.RequiresAdmin && !EngineClient.IsCurrentProcessAdmin())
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
        _upgrade.BeginCountdown(duration);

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
        AppendLog("info", $"已启动离线升级倒计时（{UpgradeCoordinator.FormatCountdown(_upgrade.Remaining)}），目标版本 v{_upgrade.StagedUpgrade?.EngineVersion}；期间可随时暂停、继续或取消。");
    }

    private void OnUpgradeTimerTick(object? sender, EventArgs e)
    {
        bool busyOrModalOpen = OwnedWindows.Count > 0 || _telemetryPromptOpen || _deployOpCts is not null || _hostConfigMutationInProgress;
        switch (_upgrade.Tick(busyOrModalOpen))
        {
            case UpgradeTickOutcome.NoOp:
                return;
            case UpgradeTickOutcome.DeferredBusy:
                TxtUpgradeCountdownHint.Text = "正在等待当前弹窗或部署操作结束后自动执行升级...";
                return;
            case UpgradeTickOutcome.ReadyToExecute:
                UpdateUpgradeCountdownUi();
                ExecuteScheduledUpgrade();
                return;
            case UpgradeTickOutcome.Updated:
                UpdateUpgradeCountdownUi();
                return;
        }
    }

    private void OnPauseUpgradeClick(object sender, RoutedEventArgs e)
    {
        if (!_upgrade.Pause()) return;
        StopUpgradeTimer();

        BtnPauseUpgrade.Visibility = Visibility.Collapsed;
        BtnResumeUpgrade.Visibility = Visibility.Visible;

        UpdateUpgradeCountdownUi();
        AppendLog("info", $"已暂停离线升级倒计时（剩余 {UpgradeCoordinator.FormatCountdown(_upgrade.Remaining)}）。");
    }

    private void OnResumeUpgradeClick(object sender, RoutedEventArgs e)
    {
        if (!_upgrade.Resume()) return;

        BtnResumeUpgrade.Visibility = Visibility.Collapsed;
        BtnPauseUpgrade.Visibility = Visibility.Visible;

        StopUpgradeTimer();
        _upgradeTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _upgradeTimer.Tick += OnUpgradeTimerTick;
        _upgradeTimer.Start();

        UpdateUpgradeCountdownUi();
        AppendLog("info", $"已继续离线升级倒计时（剩余 {UpgradeCoordinator.FormatCountdown(_upgrade.Remaining)}）。");
    }

    private void OnCancelUpgradeClick(object sender, RoutedEventArgs e)
    {
        CancelUpgradeCountdown(userCancelled: true);
    }

    private void CancelUpgradeCountdown(bool userCancelled)
    {
        if (!_upgrade.Cancel(SelfUpdateService.CleanupStagingDir)) return;
        StopUpgradeTimer();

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
        if (!_upgrade.IsCountdownActive || _upgrade.IsExecuting) return;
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
        if (!_upgrade.TryBeginExecution()) return;
        StopUpgradeTimer();

        if (_upgrade.StagedUpgrade is null || !Directory.Exists(_upgrade.StagedUpgrade.PayloadDir))
        {
            _upgrade.ResetExecutionOnPreLaunchFailure();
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
            string planId = SelfUpdateService.LaunchDetachedUpdater(_engine.EnginePath, _upgrade.StagedUpgrade, relaunchMinimized);
            updaterLaunched = true;
            AppendLog("info", $"已启动独立升级进程 (PlanID={planId})，当前客户端即将退出执行覆盖并重启...");
            PrepareForceExit();
            Close();
        }
        catch (Exception ex)
        {
            if (updaterLaunched)
            {
                AppendLog("warn", "升级进程已启动，关闭主窗口时出现异常，将强制退出交接升级：" + ex.Message);
                System.Windows.Application.Current.Shutdown();
                return;
            }
            _upgrade.ResetExecutionOnPreLaunchFailure();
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
        PrgUpgradeCountdown.Value = _upgrade.ComputeProgressPercent();

        string clock = UpgradeCoordinator.FormatCountdown(_upgrade.Remaining);
        int activeCount = _sessions.ActiveSessionCount;
        string stateKey = $"{clock}|{_upgrade.IsPaused}|{activeCount}|{_upgrade.StagedUpgrade?.EngineVersion}";
        if (string.Equals(stateKey, _lastCountdownTrayKey, StringComparison.Ordinal))
        {
            return;
        }
        _lastCountdownTrayKey = stateKey;

        TxtUpgradeCountdownClock.Text = clock;
        bool willSyncSvc = _upgrade.StagedUpgrade?.WillSyncService ?? false;

        if (_upgrade.IsPaused)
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
            TxtUpgradeCountdownTitle.Text = $"倒计时结束后将自动升级至 v{_upgrade.StagedUpgrade?.EngineVersion}";
            TxtUpgradeCountdownHint.Foreground = BrandHintDark;

            string hint = willSyncSvc
                ? "归零后将自动退出客户端、覆盖程序并重启 FRDPHostService（远端短断线约 3–5 秒，失败自动回滚）。"
                : "归零后将自动退出客户端、覆盖程序目录并重启新版（无需重启 FRDPHostService，被控端不断线）。";
            if (activeCount > 0)
            {
                hint += $" 当前 {activeCount} 条主动连接隧道也将随之断开。";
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
}
