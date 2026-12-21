using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace FrdpApp.Native;

public readonly record struct HostRegistrySnapshot(
    int? ForceGuest,
    int? UserAuthentication,
    int? DenyTsConnections)
{
    public static HostRegistrySnapshot Capture()
    {
        return new HostRegistrySnapshot(
            ReadDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "forceguest"),
            ReadDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"),
            ReadDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"));
    }

    private static int? ReadDword(string subKey, string valueName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey, writable: false);
            object? val = key?.GetValue(valueName);
            return val is null ? null : Convert.ToInt32(val);
        }
        catch
        {
            return null;
        }
    }
}

/// <summary>
/// Watches HKLM LSA (forceguest) and Terminal Server (UserAuthentication / fDenyTSConnections)
/// via Win32 RegNotifyChangeKeyValue (zero polling, works without Administrator elevation).
/// Fires ConfigChanged only when one of the three monitored values actually changes, with 500ms debounce.
/// </summary>
public sealed class HostConfigWatcher : IDisposable
{
    private static readonly IntPtr HkeyLocalMachine = new(unchecked((int)0x80000002));
    private const uint KeyQueryValue = 0x0001;
    private const uint KeyNotify = 0x0010;
    private const uint RegNotifyChangeLastSet = 0x00000004;
    private const int DebounceMs = 500;

    private static readonly string[] WatchedSubKeys =
    [
        @"SYSTEM\CurrentControlSet\Control\Lsa",
        @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        @"SYSTEM\CurrentControlSet\Control\Terminal Server"
    ];

    private readonly ManualResetEvent _stopEvent = new(false);
    private readonly object _timerLock = new();
    private System.Threading.Timer? _debounceTimer;
    private Thread? _workerThread;
    private HostRegistrySnapshot _lastSnapshot;
    private bool _disposed;

    public event Action<HostRegistrySnapshot>? ConfigChanged;

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_workerThread is not null) return;

        _lastSnapshot = HostRegistrySnapshot.Capture();
        _workerThread = new Thread(WatchLoop)
        {
            IsBackground = true,
            Name = "FRDP-HostConfigWatcher"
        };
        _workerThread.Start();
    }

    /// <summary>
    /// Refreshes the baseline snapshot (e.g. right after FRDP itself applies host-setup / host-fix-rdp)
    /// so FRDP does not raise a false alert on its own intentional writes.
    /// </summary>
    public void SyncBaseline()
    {
        lock (_timerLock)
        {
            _lastSnapshot = HostRegistrySnapshot.Capture();
        }
    }

    private void WatchLoop()
    {
        var openKeys = new List<IntPtr>(WatchedSubKeys.Length);
        var keyEvents = new List<AutoResetEvent>(WatchedSubKeys.Length);

        try
        {
            foreach (string subKey in WatchedSubKeys)
            {
                if (RegOpenKeyExW(HkeyLocalMachine, subKey, 0, KeyQueryValue | KeyNotify, out IntPtr hKey) == 0 &&
                    hKey != IntPtr.Zero)
                {
                    var ev = new AutoResetEvent(false);
                    if (RegNotifyChangeKeyValue(hKey, false, RegNotifyChangeLastSet, ev.SafeWaitHandle.DangerousGetHandle(), true) == 0)
                    {
                        openKeys.Add(hKey);
                        keyEvents.Add(ev);
                    }
                    else
                    {
                        ev.Dispose();
                        RegCloseKey(hKey);
                    }
                }
            }

            if (openKeys.Count == 0)
            {
                return;
            }

            var waitHandles = new WaitHandle[keyEvents.Count + 1];
            waitHandles[0] = _stopEvent;
            for (int i = 0; i < keyEvents.Count; i++)
            {
                waitHandles[i + 1] = keyEvents[i];
            }

            while (!_stopEvent.WaitOne(0))
            {
                int idx = WaitHandle.WaitAny(waitHandles);
                if (idx == 0)
                {
                    break;
                }

                int keyIdx = idx - 1;
                if (keyIdx >= 0 && keyIdx < openKeys.Count)
                {
                    // Re-arm notification on the same worker thread immediately so no subsequent edits are missed.
                    _ = RegNotifyChangeKeyValue(
                        openKeys[keyIdx],
                        false,
                        RegNotifyChangeLastSet,
                        keyEvents[keyIdx].SafeWaitHandle.DangerousGetHandle(),
                        true);
                    ScheduleDebouncedCheck();
                }
            }
        }
        catch
        {
            // Keep background watcher resilient; never crash the host UI process.
        }
        finally
        {
            foreach (IntPtr hKey in openKeys)
            {
                try { RegCloseKey(hKey); } catch { }
            }
            foreach (var ev in keyEvents)
            {
                try { ev.Dispose(); } catch { }
            }
        }
    }

    private void ScheduleDebouncedCheck()
    {
        lock (_timerLock)
        {
            if (_disposed) return;
            _debounceTimer ??= new System.Threading.Timer(_ => OnDebounceElapsed(), null, Timeout.Infinite, Timeout.Infinite);
            _debounceTimer.Change(DebounceMs, Timeout.Infinite);
        }
    }

    private void OnDebounceElapsed()
    {
        HostRegistrySnapshot current;
        lock (_timerLock)
        {
            if (_disposed) return;
            current = HostRegistrySnapshot.Capture();
            if (current == _lastSnapshot)
            {
                return;
            }
            _lastSnapshot = current;
        }
        ConfigChanged?.Invoke(current);
    }

    public void Dispose()
    {
        if (_disposed) return;
        lock (_timerLock)
        {
            _disposed = true;
            _debounceTimer?.Dispose();
            _debounceTimer = null;
        }
        try { _stopEvent.Set(); } catch { }
        try { _workerThread?.Join(800); } catch { }
        try { _stopEvent.Dispose(); } catch { }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
    private static extern int RegOpenKeyExW(
        IntPtr hKey,
        string lpSubKey,
        uint ulOptions,
        uint samDesired,
        out IntPtr phkResult);

    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern int RegNotifyChangeKeyValue(
        IntPtr hKey,
        bool bWatchSubtree,
        uint dwNotifyFilter,
        IntPtr hEvent,
        bool fAsynchronous);

    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern int RegCloseKey(IntPtr hKey);
}
