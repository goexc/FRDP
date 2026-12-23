using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace FrdpApp.Native;

public readonly record struct HostRegistrySnapshot(
    int? ForceGuest,
    int? UserAuthentication,
    int? DenyTsConnections,
    bool? TermServiceRunning)
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceRunningState = 0x00000004;

    public static HostRegistrySnapshot Capture()
    {
        return new HostRegistrySnapshot(
            ReadDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "forceguest"),
            ReadDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"),
            ReadDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"),
            QueryTermServiceRunning());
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

    private static bool? QueryTermServiceRunning()
    {
        IntPtr scm = IntPtr.Zero;
        IntPtr svc = IntPtr.Zero;
        try
        {
            scm = OpenSCManagerW(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero) return null;

            svc = OpenServiceW(scm, "TermService", ServiceQueryStatus);
            if (svc == IntPtr.Zero) return null;

            if (!QueryServiceStatus(svc, out ServiceStatus status)) return null;
            return status.CurrentState == ServiceRunningState;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = false)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr hService, out ServiceStatus lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);
}

/// <summary>
/// Watches HKLM LSA (forceguest) and Terminal Server (UserAuthentication / fDenyTSConnections)
/// via Win32 RegNotifyChangeKeyValue (instant event-driven, works without Administrator elevation),
/// and checks TermService state periodically (15s) to also detect manual service stops without registry edits.
/// Fires ConfigChanged only when one of the monitored values actually changes, with 500ms debounce.
/// </summary>
public sealed class HostConfigWatcher : IDisposable
{
    private static readonly IntPtr HkeyLocalMachine = new(unchecked((int)0x80000002));
    private const uint KeyQueryValue = 0x0001;
    private const uint KeyNotify = 0x0010;
    private const uint RegNotifyChangeLastSet = 0x00000004;
    private const int DebounceMs = 500;
    private const int TermServiceCheckIntervalMs = 15_000;

    private static readonly string[] WatchedSubKeys =
    [
        @"SYSTEM\CurrentControlSet\Control\Lsa",
        @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        @"SYSTEM\CurrentControlSet\Control\Terminal Server"
    ];

    private sealed class WatchedKeyEntry : IDisposable
    {
        public IntPtr HKey { get; }
        public AutoResetEvent Event { get; }
        public IntPtr RawEventHandle { get; }
        private bool _refAdded;

        public WatchedKeyEntry(IntPtr hKey, AutoResetEvent ev, bool refAdded, IntPtr rawEventHandle)
        {
            HKey = hKey;
            Event = ev;
            _refAdded = refAdded;
            RawEventHandle = rawEventHandle;
        }

        public void Dispose()
        {
            // Close the registry handle FIRST so the kernel cancels any pending async notification
            // referencing the event handle before we release and dispose the AutoResetEvent.
            if (HKey != IntPtr.Zero)
            {
                try { RegCloseKey(HKey); } catch { }
            }
            if (_refAdded)
            {
                _refAdded = false;
                try { Event.SafeWaitHandle.DangerousRelease(); } catch { }
            }
            try { Event.Dispose(); } catch { }
        }
    }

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
        var entries = new List<WatchedKeyEntry>(WatchedSubKeys.Length);

        try
        {
            foreach (string subKey in WatchedSubKeys)
            {
                if (RegOpenKeyExW(HkeyLocalMachine, subKey, 0, KeyQueryValue | KeyNotify, out IntPtr hKey) != 0 ||
                    hKey == IntPtr.Zero)
                {
                    continue;
                }

                var ev = new AutoResetEvent(false);
                bool refAdded = false;
                try
                {
                    ev.SafeWaitHandle.DangerousAddRef(ref refAdded);
                    IntPtr rawHandle = ev.SafeWaitHandle.DangerousGetHandle();
                    if (RegNotifyChangeKeyValue(hKey, false, RegNotifyChangeLastSet, rawHandle, true) == 0)
                    {
                        entries.Add(new WatchedKeyEntry(hKey, ev, refAdded, rawHandle));
                        continue;
                    }
                }
                catch
                {
                    // Fall through to clean release below.
                }

                try { RegCloseKey(hKey); } catch { }
                if (refAdded)
                {
                    try { ev.SafeWaitHandle.DangerousRelease(); } catch { }
                }
                ev.Dispose();
            }

            var waitHandles = new WaitHandle[entries.Count + 1];
            waitHandles[0] = _stopEvent;
            for (int i = 0; i < entries.Count; i++)
            {
                waitHandles[i + 1] = entries[i].Event;
            }

            while (!_stopEvent.WaitOne(0))
            {
                int idx = WaitHandle.WaitAny(waitHandles, TermServiceCheckIntervalMs);
                if (idx == 0)
                {
                    break;
                }
                if (idx == WaitHandle.WaitTimeout)
                {
                    // Periodic lightweight TermService health check (catches manual service stops without registry edits).
                    CheckSnapshotDiffNow();
                    continue;
                }

                int keyIdx = idx - 1;
                if (keyIdx >= 0 && keyIdx < entries.Count)
                {
                    // Re-arm notification on the same worker thread immediately so no subsequent edits are missed.
                    var entry = entries[keyIdx];
                    int rearmErr = RegNotifyChangeKeyValue(
                        entry.HKey,
                        false,
                        RegNotifyChangeLastSet,
                        entry.RawEventHandle,
                        true);
                    if (rearmErr != 0)
                    {
                        // Handle became invalid (e.g. key recreated): drop this watch entry so WaitAny never busy-spins.
                        entry.Dispose();
                        entries.RemoveAt(keyIdx);
                        waitHandles = new WaitHandle[entries.Count + 1];
                        waitHandles[0] = _stopEvent;
                        for (int i = 0; i < entries.Count; i++)
                        {
                            waitHandles[i + 1] = entries[i].Event;
                        }
                    }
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
            foreach (var entry in entries)
            {
                entry.Dispose();
            }
        }
    }

    private void ScheduleDebouncedCheck()
    {
        lock (_timerLock)
        {
            if (_disposed) return;
            _debounceTimer ??= new System.Threading.Timer(_ => CheckSnapshotDiffNow(), null, Timeout.Infinite, Timeout.Infinite);
            _debounceTimer.Change(DebounceMs, Timeout.Infinite);
        }
    }

    private void CheckSnapshotDiffNow()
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
        try { _workerThread?.Join(200); } catch { }
        if (_workerThread is null || !_workerThread.IsAlive)
        {
            try { _stopEvent.Dispose(); } catch { }
        }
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
