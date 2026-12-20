using System.Text.Json;
using System.Windows;
using System.Windows.Input;
using FrdpApp.Models;
using FrdpApp.Services;
using Brush = System.Windows.Media.Brush;
using Clipboard = System.Windows.Clipboard;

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

    public HostConnectionInfo? ImportedHost { get; private set; }

    public ShareCodeDialog(EngineClient engine, HostConnectionInfo? hostToEncode)
    {
        InitializeComponent();
        _engine = engine;
        _hostToEncode = hostToEncode;
        _isEncodeMode = hostToEncode is not null;

        if (_isEncodeMode)
        {
            Title = "生成加密连接码";
            TxtHeader.Text = $"导出「{hostToEncode!.Name}」加密连接码";
            TxtSub.Text = "输入自定义分享口令，将中转服务器信息与本机连接信息打包为单串 AES-256-GCM 密文连接码。";
            BtnAction.Content = "生成连接码";
            TxtCode.IsReadOnly = true;
            BtnCopy.Visibility = Visibility.Visible;
            BtnCopy.IsEnabled = false;
        }
        else
        {
            Title = "导入加密连接码";
            TxtHeader.Text = "通过加密连接码导入远程主机";
            TxtSub.Text = "粘贴对方导出的 frdp://v1.... 单串连接码并输入分享口令，解密后将通过 Windows DPAPI 加密保存。";
            BtnAction.Content = "解密并导入";
            TxtCode.IsReadOnly = false;
        }
    }

    private void SetStatus(string text, string brushKey)
    {
        TxtStatus.Foreground = (Brush)FindResource(brushKey);
        TxtStatus.Text = text;
    }

    private void OnPassphraseKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter && BtnAction.IsEnabled)
        {
            e.Handled = true;
            OnActionClick(sender, new RoutedEventArgs());
        }
    }

    private async void OnActionClick(object sender, RoutedEventArgs e)
    {
        string pass = PwdPassphrase.Password;
        if (string.IsNullOrWhiteSpace(pass))
        {
            SetStatus("请输入口令（建议至少 6 位）。", "WarningText");
            return;
        }

        BtnAction.IsEnabled = false;
        SetStatus(_isEncodeMode ? "正在执行 Argon2id 密钥派生与 AES-256-GCM 加密..." : "正在解密与校验连接码...", "TextSecondary");

        try
        {
            if (_isEncodeMode)
            {
                var res = await _engine.RunCommandAsync("share-encode", new
                {
                    passphrase = pass,
                    host = _hostToEncode
                });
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
                string code = TxtCode.Text.Trim();
                if (string.IsNullOrWhiteSpace(code))
                {
                    SetStatus("请先粘贴 frdp://v1.... 连接码。", "WarningText");
                    return;
                }
                var res = await _engine.RunCommandAsync("share-decode", new
                {
                    passphrase = pass,
                    code
                });
                if (res.ExitCode != 0 || res.ResultEvent?.Data is null)
                {
                    SetStatus(res.ErrorEvent?.Message ?? "解密失败，请核对口令或连接码。", "DangerText");
                    return;
                }
                var decoded = JsonSerializer.Deserialize<ShareDecodeResponse>(res.ResultEvent.Data.Value.GetRawText(), JsonOptions);
                if (decoded?.Bundle.Host is null)
                {
                    SetStatus("解密结果格式无效。", "DangerText");
                    return;
                }
                ImportedHost = decoded.Bundle.Host;
                DialogResult = true;
                Close();
            }
        }
        finally
        {
            BtnAction.IsEnabled = true;
        }
    }

    private void OnCopyClick(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtCode.Text))
        {
            Clipboard.SetText(TxtCode.Text);
            SetStatus("加密连接码已复制到剪贴板！", "SuccessText");
        }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
