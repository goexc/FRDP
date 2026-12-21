using System.Windows;

namespace FrdpApp.Views;

public enum HostConfigAlertAction
{
    Later,
    FixNow,
    OpenSetup
}

public partial class HostConfigAlertDialog : Window
{
    public HostConfigAlertAction SelectedAction { get; private set; } = HostConfigAlertAction.Later;

    public HostConfigAlertDialog(string title, string subtitle, string detail, string repairNote, string fixButtonText = "立即自动修复")
    {
        InitializeComponent();
        TxtTitle.Text = title;
        TxtSubtitle.Text = subtitle;
        TxtDetail.Text = detail;
        TxtRepairNote.Text = repairNote;
        TxtRepairNote.Visibility = string.IsNullOrWhiteSpace(repairNote) ? Visibility.Collapsed : Visibility.Visible;
        BtnFixNow.Content = fixButtonText;
    }

    private void OnFixNow(object sender, RoutedEventArgs e)
    {
        SelectedAction = HostConfigAlertAction.FixNow;
        DialogResult = true;
    }

    private void OnInspectSetup(object sender, RoutedEventArgs e)
    {
        SelectedAction = HostConfigAlertAction.OpenSetup;
        DialogResult = true;
    }

    private void OnLater(object sender, RoutedEventArgs e)
    {
        SelectedAction = HostConfigAlertAction.Later;
        DialogResult = false;
    }
}
