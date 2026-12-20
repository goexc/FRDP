using Microsoft.Win32;

namespace FrdpApp.Services;

/// <summary>
/// Manages per-user Windows auto-start via HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
/// Works cleanly without requiring Administrator elevation.
/// </summary>
public static class AutoStartHelper
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "FRDP";
    public const string MinimizedArg = "--minimized";

    public static (bool Enabled, bool StartMinimized, string RegisteredCommand) QueryStatus()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            string? val = key?.GetValue(ValueName) as string;
            if (string.IsNullOrWhiteSpace(val))
            {
                return (false, true, string.Empty);
            }
            bool minimized = val.Contains(MinimizedArg, StringComparison.OrdinalIgnoreCase);
            return (true, minimized, val);
        }
        catch
        {
            return (false, true, string.Empty);
        }
    }

    public static void SetAutoStart(bool enabled, bool startMinimized)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true)
            ?? Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);

        if (!enabled)
        {
            key.DeleteValue(ValueName, throwOnMissingValue: false);
            return;
        }

        string exePath = Environment.ProcessPath
            ?? throw new InvalidOperationException("无法获取当前 FRDP.exe 路径");

        string cmd = startMinimized
            ? $"\"{exePath}\" {MinimizedArg}"
            : $"\"{exePath}\"";

        key.SetValue(ValueName, cmd, RegistryValueKind.String);
    }
}
