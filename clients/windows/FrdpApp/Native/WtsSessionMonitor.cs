using System.Net;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace FrdpApp.Native;

public readonly record struct WtsObservedSession(
    uint SessionId,
    bool IsRemoteRdp,
    string ClientName,
    string UserName,
    string ClientAddr);

/// <summary>
/// Event-driven Win32 WTS session monitor (wtsapi32.dll).
/// Listens for WM_WTSSESSION_CHANGE without spawning child processes and works even when minimized to tray.
/// </summary>
public sealed class WtsSessionMonitor : IDisposable
{
    public const int WmWtsSessionChange = 0x02B1;

    public const int WtsConsoleConnect = 0x1;
    public const int WtsConsoleDisconnect = 0x2;
    public const int WtsRemoteConnect = 0x3;
    public const int WtsRemoteDisconnect = 0x4;
    public const int WtsSessionLogon = 0x5;
    public const int WtsSessionLogoff = 0x6;
    public const int WtsSessionLock = 0x7;
    public const int WtsSessionUnlock = 0x8;

    private const int NotifyForAllSessions = 1;
    private const int WtsCurrentSession = -1;
    private const int WtsActive = 0;
    private const ushort WtsProtocolTypeRdp = 2;

    private const int WtsUserName = 5;
    private const int WtsClientName = 10;
    private const int WtsClientAddress = 14;
    private const int WtsClientProtocolType = 16;

    private const uint AfInet = 2;
    private const uint AfInet6 = 23;

    private IntPtr _hwnd;
    private HwndSource? _hwndSource;
    private Action<int, uint>? _onSessionChange;
    private bool _registered;
    private bool _disposed;

    [StructLayout(LayoutKind.Sequential)]
    private struct WtsSessionInfoW
    {
        public uint SessionId;
        public IntPtr WinStationName;
        public int State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WtsClientAddressStruct
    {
        public uint AddressFamily;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 20)]
        public byte[] Address;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int dwFlags);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSUnRegisterSessionNotification(IntPtr hWnd);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSEnumerateSessionsW(
        IntPtr hServer,
        int reserved,
        int version,
        out IntPtr ppSessionInfo,
        out int pCount);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr hServer,
        int sessionId,
        int wtsInfoClass,
        out IntPtr ppBuffer,
        out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);

    [DllImport("kernel32.dll")]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    public void Attach(Window window, Action<int, uint> onSessionChange)
    {
        if (_disposed || _registered) return;
        _onSessionChange = onSessionChange;

        var helper = new WindowInteropHelper(window);
        _hwnd = helper.EnsureHandle();
        _hwndSource = HwndSource.FromHwnd(_hwnd);
        if (_hwndSource is not null)
        {
            _hwndSource.AddHook(WndProc);
            _registered = WTSRegisterSessionNotification(_hwnd, NotifyForAllSessions);
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmWtsSessionChange)
        {
            int eventCode = unchecked((int)wParam.ToInt64());
            uint sessionId = unchecked((uint)lParam.ToInt64());
            _onSessionChange?.Invoke(eventCode, sessionId);
        }
        return IntPtr.Zero;
    }

    public static WtsObservedSession QueryCurrentSession()
    {
        uint sid = 0;
        try
        {
            ProcessIdToSessionId((uint)Environment.ProcessId, out sid);
        }
        catch { }

        ushort proto = QueryProtocolType(WtsCurrentSession);
        bool isRemote = proto == WtsProtocolTypeRdp;
        string clientName = isRemote ? QueryString(WtsCurrentSession, WtsClientName) : string.Empty;
        string userName = QueryString(WtsCurrentSession, WtsUserName);
        string clientAddr = isRemote ? QueryClientAddress(WtsCurrentSession) : string.Empty;
        return new WtsObservedSession(sid, isRemote, clientName, userName, clientAddr);
    }

    public static List<WtsObservedSession> QueryActiveRemoteSessions()
    {
        var list = new List<WtsObservedSession>();
        if (WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out IntPtr pInfo, out int count) && pInfo != IntPtr.Zero)
        {
            try
            {
                int structSize = Marshal.SizeOf<WtsSessionInfoW>();
                for (int i = 0; i < count; i++)
                {
                    var item = Marshal.PtrToStructure<WtsSessionInfoW>(IntPtr.Add(pInfo, i * structSize));
                    if (item.State != WtsActive) continue;

                    int sid = unchecked((int)item.SessionId);
                    if (QueryProtocolType(sid) != WtsProtocolTypeRdp) continue;

                    list.Add(new WtsObservedSession(
                        item.SessionId,
                        IsRemoteRdp: true,
                        ClientName: QueryString(sid, WtsClientName),
                        UserName: QueryString(sid, WtsUserName),
                        ClientAddr: QueryClientAddress(sid)));
                }
            }
            finally
            {
                WTSFreeMemory(pInfo);
            }
        }

        // Standard users always have full permission to query their own current session.
        var cur = QueryCurrentSession();
        if (cur.IsRemoteRdp && !list.Any(s => s.SessionId == cur.SessionId))
        {
            list.Add(cur);
        }

        list.Sort((a, b) => a.SessionId.CompareTo(b.SessionId));
        return list;
    }

    public static bool IsLoopbackAddress(string? addr)
    {
        if (string.IsNullOrWhiteSpace(addr)) return false;
        return IPAddress.TryParse(addr.Trim(), out var ip) && IPAddress.IsLoopback(ip);
    }

    private static ushort QueryProtocolType(int sessionId)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WtsClientProtocolType, out IntPtr buf, out int bytes) || buf == IntPtr.Zero)
            return 0;
        try
        {
            return bytes >= 2 ? (ushort)Marshal.ReadInt16(buf) : (ushort)0;
        }
        finally
        {
            WTSFreeMemory(buf);
        }
    }

    private static string QueryString(int sessionId, int infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, infoClass, out IntPtr buf, out _) || buf == IntPtr.Zero)
            return string.Empty;
        try
        {
            return (Marshal.PtrToStringUni(buf) ?? string.Empty).Trim();
        }
        finally
        {
            WTSFreeMemory(buf);
        }
    }

    private static string QueryClientAddress(int sessionId)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WtsClientAddress, out IntPtr buf, out int bytes) || buf == IntPtr.Zero)
            return string.Empty;
        try
        {
            if (bytes < Marshal.SizeOf<WtsClientAddressStruct>()) return string.Empty;
            var addr = Marshal.PtrToStructure<WtsClientAddressStruct>(buf);
            if (addr.Address is null || addr.Address.Length < 18) return string.Empty;

            if (addr.AddressFamily == AfInet)
            {
                var ip = new IPAddress(new[] { addr.Address[2], addr.Address[3], addr.Address[4], addr.Address[5] });
                return ip.Equals(IPAddress.Any) ? string.Empty : ip.ToString();
            }
            if (addr.AddressFamily == AfInet6)
            {
                var v6 = new byte[16];
                Array.Copy(addr.Address, 2, v6, 0, 16);
                var ip = new IPAddress(v6);
                return ip.Equals(IPAddress.IPv6Any) ? string.Empty : ip.ToString();
            }
            return string.Empty;
        }
        finally
        {
            WTSFreeMemory(buf);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (_registered && _hwnd != IntPtr.Zero)
            {
                WTSUnRegisterSessionNotification(_hwnd);
            }
        }
        catch { }
        try
        {
            _hwndSource?.RemoveHook(WndProc);
        }
        catch { }
        _registered = false;
        _hwndSource = null;
        _onSessionChange = null;
    }
}
