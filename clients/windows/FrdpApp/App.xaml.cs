using System.Threading;
using System.Windows;
using FrdpApp.Views;

namespace FrdpApp;

public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = "Local\\FRDP_Desktop_SingleInstance_Mutex_v1";
    private const string ActivateEventName = "Local\\FRDP_Desktop_Activate_Event_v1";

    public static bool StartMinimized { get; private set; }
    public static string? PendingUpgradeZip { get; private set; }
    public static int? PendingUpgradeSeconds { get; private set; }
    public static bool PendingAutoFixHostRdp { get; private set; }

    private Mutex? _instanceMutex;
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
                // During elevated restart or post-upgrade relaunch, give the exiting old process a brief moment to release the mutex.
                createdNew = _instanceMutex.WaitOne(TimeSpan.FromSeconds(5));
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
            Shutdown(0);
            return;
        }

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

        SessionEnding += (_, _) =>
        {
            if (MainWindow is MainWindow mw)
            {
                mw.PrepareForceExit();
            }
        };

        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            _watchCts?.Cancel();
            _activateEvent?.Dispose();
            _instanceMutex?.ReleaseMutex();
            _instanceMutex?.Dispose();
        }
        catch { }
        base.OnExit(e);
    }
}
