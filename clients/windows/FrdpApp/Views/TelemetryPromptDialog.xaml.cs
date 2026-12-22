using System.Windows;

namespace FrdpApp.Views;

public partial class TelemetryPromptDialog : Window
{
    public bool EnableTelemetry { get; private set; }

    public TelemetryPromptDialog(string currentVersion, bool isVersionUpgrade, bool currentlyEnabled, bool hasHostService)
    {
        InitializeComponent();
        EnableTelemetry = currentlyEnabled;

        TxtTitle.Text = isVersionUpgrade
            ? $"FRDP 已更新至 v{currentVersion} · 是否开启排障模式？"
            : $"欢迎使用 FRDP v{currentVersion} · 是否开启排障模式？";
        TxtSubtitle.Text = "统一控制本机作为主控端与被控端的协议切换诊断日志汇聚";

        string hostPart = hasHostService
            ? "检测到本机已安装后台被控服务（FRDPHostService），您的选择将同步生效于主控端与被控端。"
            : "无论是否开启服务端汇聚，本机都会保留低占用的本地环形脱敏诊断日志。";
        string curPart = currentlyEnabled
            ? "当前状态：已开启排障模式。"
            : "当前状态：未开启（仅本地记录）。";
        TxtStatusNote.Text = $"{curPart} {hostPart}";

        if (currentlyEnabled)
        {
            BtnEnable.Content = "继续保持开启";
            BtnDisable.Content = "关闭排障模式";
        }
        else
        {
            BtnEnable.Content = "开启排障模式";
            BtnDisable.Content = "暂不开启（仅本地记录）";
        }
    }

    private void OnEnableClick(object sender, RoutedEventArgs e)
    {
        EnableTelemetry = true;
        DialogResult = true;
    }

    private void OnDisableClick(object sender, RoutedEventArgs e)
    {
        EnableTelemetry = false;
        DialogResult = true;
    }
}
