using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using FrdpApp.Views;
using MessageBox = System.Windows.MessageBox;

namespace FrdpApp;

public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = "Local\\FRDP_Desktop_SingleInstance_Mutex_v1";
    private const string ActivateEventName = "Local\\FRDP_Desktop_Activate_Event_v1";
    private const int ClipbrdECantOpen = unchecked((int)0x800401D0);

    public static bool StartMinimized { get; private set; }
    public static string? PendingUpgradeZip { get; private set; }
    public static int? PendingUpgradeSeconds { get; private set; }
    public static bool PendingAutoFixHostRdp { get; private set; }
    public static bool? PendingSyncHostTelemetry { get; private set; }

    private Mutex? _instanceMutex;
    private bool _ownsInstanceMutex;
    private EventWaitHandle? _activateEvent;
    private CancellationTokenSource? _watchCts;

    protected override void OnStartup(StartupEventArgs e)
    {
        bool waitSingleInstance = false;
        for (int i = 0; i < e.Args.Length; i++)
        {
            string arg = e.Args[i];
            if (string.Equals(arg, "--minimized", StringComparison.OrdinalIgnoreCase))
            {
                StartMinimized = true;
            }
            else if (string.Equals(arg, "--wait-single-instance", StringComparison.OrdinalIgnoreCase))
            {
                waitSingleInstance = true;
            }
            else if (string.Equals(arg, "--upgrade-zip", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
            {
                PendingUpgradeZip = e.Args[++i];
            }
            else if (string.Equals(arg, "--auto-fix-host-rdp", StringComparison.OrdinalIgnoreCase))
            {
                PendingAutoFixHostRdp = true;
            }
            else if (string.Equals(arg, "--sync-host-telemetry=on", StringComparison.OrdinalIgnoreCase))
            {
                PendingSyncHostTelemetry = true;
            }
            else if (string.Equals(arg, "--sync-host-telemetry=off", StringComparison.OrdinalIgnoreCase))
            {
                PendingSyncHostTelemetry = false;
            }
            else if (string.Equals(arg, "--upgrade-seconds", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
            {
                if (int.TryParse(e.Args[++i], out int secs) && secs >= 0 && secs <= 86400)
                {
                    PendingUpgradeSeconds = secs;
                }
            }
        }

        bool createdNew;
        _instanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out createdNew);

        if (!createdNew && waitSingleInstance)
        {
            try
            {
                // During elevated restart or post-upgrade relaunch, give the exiting old process enough time to release the mutex.
                createdNew = _instanceMutex.WaitOne(TimeSpan.FromSeconds(12));
            }
            catch (AbandonedMutexException)
            {
                createdNew = true;
            }
            catch { }
        }

        if (!createdNew)
        {
            // Another instance is already resident in tray: signal it to restore and exit quietly.
            try
            {
                using var ev = EventWaitHandle.OpenExisting(ActivateEventName);
                ev.Set();
            }
            catch { }
            try { _instanceMutex?.Dispose(); } catch { }
            _instanceMutex = null;
            Shutdown(0);
            return;
        }
        _ownsInstanceMutex = true;

        _activateEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
        _watchCts = new CancellationTokenSource();
        var token = _watchCts.Token;
        _ = Task.Run(() =>
        {
            var handles = new WaitHandle[] { _activateEvent, token.WaitHandle };
            while (!token.IsCancellationRequested)
            {
                int idx = WaitHandle.WaitAny(handles);
                if (idx != 0) break;
                Dispatcher.Invoke(() =>
                {
                    if (MainWindow is MainWindow mw)
                    {
                        mw.RestoreFromTray();
                    }
                });
            }
        }, token);

        DispatcherUnhandledException += OnDispatcherUnhandledException;

        SessionEnding += (_, _) =>
        {
            if (MainWindow is MainWindow mw)
            {
                mw.PrepareForceExit();
            }
        };

        base.OnStartup(e);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        // Only silently ignore transient Win32 clipboard lock (CLIPBRD_E_CANT_OPEN / 0x800401D0 from rdpclip.exe);
        // other COMExceptions (e.g. D3D/rendering errors) must be logged and surfaced cleanly.
        if (e.Exception is COMException comEx && comEx.HResult == ClipbrdECantOpen)
        {
            e.Handled = true;
            return;
        }

        WriteCrashLog(e.Exception);
        try
        {
            MessageBox.Show(
                $"FRDP 遇到未预期界面异常：{e.Exception.Message}\n\n异常堆栈已记录至本地 logs\\crash.log，建议重启 FRDP。",
                "FRDP 异常提醒",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            e.Handled = true;
        }
        catch { }
    }

    private static void WriteCrashLog(Exception ex)
    {
        try
        {
            string logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FRDP",
                "logs");
            Directory.CreateDirectory(logDir);
            string logPath = Path.Combine(logDir, "crash.log");
            string entry = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] {ex.GetType().FullName}: {ex.Message}\n{ex.StackTrace}\n\n";
            File.AppendAllText(logPath, entry);
        }
        catch { }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _watchCts?.Cancel(); } catch { }
        try { _watchCts?.Dispose(); } catch { }
        try { _activateEvent?.Dispose(); } catch { }
        if (_ownsInstanceMutex)
        {
            try { _instanceMutex?.ReleaseMutex(); } catch { }
            _ownsInstanceMutex = false;
        }
        try { _instanceMutex?.Dispose(); } catch { }
        _instanceMutex = null;
        base.OnExit(e);
    }
}
