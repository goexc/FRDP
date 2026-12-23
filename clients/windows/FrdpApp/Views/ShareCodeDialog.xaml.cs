using System.Text.Json;
using System.Windows;
using System.Windows.Input;
using FrdpApp.Models;
using FrdpApp.Native;
using FrdpApp.Services;
using Brush = System.Windows.Media.Brush;
using Button = System.Windows.Controls.Button;
using Grid = System.Windows.Controls.Grid;

namespace FrdpApp.Views;

public partial class ShareCodeDialog : Window
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly EngineClient _engine;
    private readonly HostConnectionInfo? _hostToEncode;
    private readonly bool _isEncodeMode;

    private Button ActiveActionButton => _isEncodeMode ? BtnAction : BtnImport;

    public HostConnectionInfo? ImportedHost { get; private set; }

    public ShareCodeDialog(EngineClient engine, HostConnectionInfo? hostToEncode)
    {
        InitializeComponent();
        double maxWorkHeight = Math.Max(340, SystemParameters.WorkArea.Height - 40);
        MaxHeight = maxWorkHeight;
        Height = Math.Min(400, maxWorkHeight);

        _engine = engine;
        _hostToEncode = hostToEncode;
        _isEncodeMode = hostToEncode is not null;

        if (_isEncodeMode)
        {
            Title = "生成加密连接码";
            TxtHeader.Text = $"导出「{hostToEncode!.Name}」加密连接码";
            TxtSub.Text = "输入自定义分享口令，将中转服务器信息与本机连接信息打包为单串 AES-256-GCM 密文连接码。";
            TxtPassphraseLabel.Text = "分享口令（用于 AES-256-GCM 加密保护）";
            BtnAction.Content = "生成连接码";
            BtnAction.IsDefault = true;
            BtnImport.IsDefault = false;
            TxtCode.IsReadOnly = true;
            BtnPasteCode.Visibility = Visibility.Collapsed;
            BtnCopy.Visibility = Visibility.Visible;
            BtnCopy.IsEnabled = false;
            BtnClose.Content = "关闭";
            BtnImport.Visibility = Visibility.Collapsed;

            KeyboardNavigation.SetTabIndex(PnlPassphrase, 0);
            KeyboardNavigation.SetTabIndex(PnlCode, 1);
            KeyboardNavigation.SetTabIndex(PnlFooter, 2);
            BtnCopy.TabIndex = 0;
            BtnClose.TabIndex = 1;
        }
        else
        {
            Title = "导入加密连接码";
            TxtHeader.Text = "通过加密连接码导入远程主机";
            TxtSub.Text = "粘贴对方导出的 frdp://v1.... 单串连接码并输入分享口令，解密后将通过 Windows DPAPI 加密保存。";
            TxtPassphraseLabel.Text = "分享口令（用于 AES-256-GCM 解密校验）";

            // 导入模式下先展示连接码输入框，再展示口令输入框，主操作按钮置于底部操作栏
            RowSlot1.Height = new GridLength(1, GridUnitType.Star);
            RowSlot2.Height = GridLength.Auto;
            Grid.SetRow(PnlCode, 1);
            PnlCode.Margin = new Thickness(0, 0, 0, 12);
            Grid.SetRow(PnlPassphrase, 2);
            PnlPassphrase.Margin = new Thickness(0, 0, 0, 6);

            ColActionSpacer.Width = new GridLength(0);
            BtnAction.Visibility = Visibility.Collapsed;
            BtnAction.IsDefault = false;
            BtnImport.IsDefault = true;
            TxtCode.IsReadOnly = false;
            BtnPasteCode.Visibility = Visibility.Visible;
            BtnCopy.Visibility = Visibility.Collapsed;
            BtnClose.Content = "取消";
            BtnImport.Visibility = Visibility.Visible;

            KeyboardNavigation.SetTabIndex(PnlCode, 0);
            KeyboardNavigation.SetTabIndex(PnlPassphrase, 1);
            KeyboardNavigation.SetTabIndex(PnlFooter, 2);
            BtnImport.TabIndex = 0;
            BtnClose.TabIndex = 1;
        }

        Loaded += (_, _) =>
        {
            if (_isEncodeMode)
            {
                PwdPassphrase.Focus();
            }
            else if (ClipboardHelper.TryGetText(out string clip) &&
                     clip.Trim().StartsWith("frdp://v1.", StringComparison.OrdinalIgnoreCase))
            {
                TxtCode.Text = clip.Trim();
                SetStatus("已自动识别剪贴板中的加密连接码，请输入分享口令后回车导入。", "SuccessText");
                PwdPassphrase.Focus();
            }
            else
            {
                TxtCode.Focus();
            }
        };
    }

    private void OnPasteCodeClick(object sender, RoutedEventArgs e)
    {
        if (!ClipboardHelper.TryGetText(out string clip) || string.IsNullOrWhiteSpace(clip))
        {
            SetStatus("剪贴板为空或当前被其他程序占用，请手动按 Ctrl+V 粘贴。", "WarningText");
            TxtCode.Focus();
            return;
        }
        TxtCode.Text = clip.Trim();
        if (TxtCode.Text.StartsWith("frdp://v1.", StringComparison.OrdinalIgnoreCase))
        {
            SetStatus("已从剪贴板粘贴加密连接码，请输入分享口令。", "SuccessText");
            PwdPassphrase.Focus();
        }
        else
        {
            SetStatus("已粘贴剪贴板内容（未检测到 frdp://v1. 前缀，请核对内容是否完整）。", "WarningText");
            TxtCode.Focus();
        }
    }

    private void SetStatus(string text, string brushKey)
    {
        TxtStatus.Foreground = (Brush)FindResource(brushKey);
        TxtStatus.Text = text;
    }

    private void OnCodeKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (!_isEncodeMode && e.Key == Key.Enter)
        {
            e.Handled = true;
            if (string.IsNullOrWhiteSpace(PwdPassphrase.Password))
            {
                PwdPassphrase.Focus();
            }
            else if (ActiveActionButton.IsEnabled)
            {
                OnActionClick(sender, new RoutedEventArgs());
            }
        }
    }

    private void OnPassphraseKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter && ActiveActionButton.IsEnabled)
        {
            e.Handled = true;
            OnActionClick(sender, new RoutedEventArgs());
        }
    }

    private async void OnActionClick(object sender, RoutedEventArgs e)
    {
        string pass = PwdPassphrase.Password;
        string code = string.Empty;

        if (_isEncodeMode)
        {
            if (string.IsNullOrWhiteSpace(pass))
            {
                SetStatus("请输入口令（建议至少 6 位）。", "WarningText");
                PwdPassphrase.Focus();
                return;
            }
        }
        else
        {
            code = TxtCode.Text.Trim();
            if (string.IsNullOrWhiteSpace(code))
            {
                SetStatus("请先粘贴 frdp://v1.... 连接码。", "WarningText");
                TxtCode.Focus();
                return;
            }
            if (string.IsNullOrWhiteSpace(pass))
            {
                SetStatus("请输入分享口令。", "WarningText");
                PwdPassphrase.Focus();
                return;
            }
        }

        ActiveActionButton.IsEnabled = false;
        SetStatus(_isEncodeMode ? "正在执行 Argon2id 密钥派生与 AES-256-GCM 加密..." : "正在解密与校验连接码...", "TextSecondary");

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            if (_isEncodeMode)
            {
                var res = await _engine.RunCommandAsync("share-encode", new
                {
                    passphrase = pass,
                    host = _hostToEncode
                }, ct: cts.Token);
                if (!IsLoaded) return;
                if (res.ExitCode != 0 || res.ResultEvent?.Data is null)
                {
                    SetStatus(res.ErrorEvent?.Message ?? "生成失败。", "DangerText");
                    return;
                }
                var encoded = JsonSerializer.Deserialize<ShareEncodeResponse>(res.ResultEvent.Data.Value.GetRawText(), JsonOptions);
                TxtCode.Text = encoded?.Code ?? string.Empty;
                BtnCopy.IsEnabled = !string.IsNullOrWhiteSpace(TxtCode.Text);
                SetStatus("加密连接码已生成！可安全复制到另一台 Windows 设备导入。", "SuccessText");
            }
            else
            {
                var res = await _engine.RunCommandAsync("share-decode", new
                {
                    passphrase = pass,
                    code
                }, ct: cts.Token);
                if (!IsLoaded) return;
                if (res.ExitCode != 0 || res.ResultEvent?.Data is null)
                {
                    SetStatus(res.ErrorEvent?.Message ?? "解密失败，请核对口令或连接码。", "DangerText");
                    return;
                }
                var decoded = JsonSerializer.Deserialize<ShareDecodeResponse>(res.ResultEvent.Data.Value.GetRawText(), JsonOptions);
                var host = decoded?.Bundle.Host;
                if (host is null ||
                    string.IsNullOrWhiteSpace(host.RelayAddr) ||
                    host.RelayPort < 1 || host.RelayPort > 65535 ||
                    string.IsNullOrWhiteSpace(host.AuthToken) ||
                    string.IsNullOrWhiteSpace(host.SecretKey) ||
                    string.IsNullOrWhiteSpace(host.XtcpProxyName) ||
                    string.IsNullOrWhiteSpace(host.StcpProxyName))
                {
                    SetStatus("解密结果缺少必要的中转或代理连接参数。", "DangerText");
                    return;
                }
                if (string.IsNullOrWhiteSpace(host.Id))
                {
                    host.Id = Guid.NewGuid().ToString("N")[..10];
                }
                ImportedHost = host;
                DialogResult = true;
                Close();
            }
        }
        catch (OperationCanceledException)
        {
            if (IsLoaded)
            {
                SetStatus("加解密超时，请重试。", "DangerText");
            }
        }
        catch (Exception ex)
        {
            if (IsLoaded)
            {
                SetStatus($"加解密过程异常：{ex.Message}", "DangerText");
            }
        }
        finally
        {
            ActiveActionButton.IsEnabled = true;
        }
    }

    private void OnCopyClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(TxtCode.Text)) return;
        if (ClipboardHelper.TrySetSensitiveText(TxtCode.Text, autoClearSeconds: 45))
        {
            SetStatus("加密连接码已安全复制到剪贴板（不入历史/云同步，45 秒后自动清空）。", "SuccessText");
            return;
        }
        SetStatus("剪贴板当前被远程桌面或其他程序占用，请全选上方文本框手动按 Ctrl+C 复制。", "WarningText");
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
