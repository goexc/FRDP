using System.Windows;
using FrdpApp.Models;

namespace FrdpApp.Views;

public partial class HostKeyDialog : Window
{
    public HostKeyDialog(HostKeyUntrustedInfo info)
    {
        InitializeComponent();
        TxtHost.Text = $"目标主机：{info.Host}";
        TxtKeyType.Text = $"密钥类型：{info.KeyType}";
        TxtFingerprint.Text = info.Fingerprint;
    }

    private void OnTrust(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
