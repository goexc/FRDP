using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace FrdpApp.Native;

/// <summary>
/// Read-only Win32 IP Helper (iphlpapi.dll GetExtendedTcpTable) lookup to check whether
/// a specific local PID currently holds an Established IPv4 TCP connection to FRDP's
/// local visitor loopback endpoint (127.27.x.y:port).
/// Used during one-click P2P switching to confirm remote RDP session takeover before
/// closing the superseded relay mstsc.exe window.
/// </summary>
public static class TcpConnectionHelper
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const uint MibTcpStateEstab = 5;
    private const uint ErrorInsufficientBuffer = 122;

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved = 0);

    public static bool TryParseIPv4Endpoint(string endpoint, out uint ipNetworkOrder, out int port)
    {
        ipNetworkOrder = 0;
        port = 0;
        if (string.IsNullOrWhiteSpace(endpoint)) return false;

        string trimmed = endpoint.Trim();
        int colon = trimmed.LastIndexOf(':');
        if (colon <= 0 || colon >= trimmed.Length - 1) return false;
        if (!int.TryParse(trimmed[(colon + 1)..], out port) || port <= 0 || port > 65535) return false;
        if (!IPAddress.TryParse(trimmed[..colon], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;

        byte[] bytes = ip.GetAddressBytes();
        ipNetworkOrder = BitConverter.ToUInt32(bytes, 0);
        return true;
    }

    /// <summary>
    /// Returns true if the given PID currently owns at least one Established IPv4 TCP socket
    /// connected to targetEndpoint (e.g. "127.27.194.22:24083").
    /// </summary>
    public static bool HasEstablishedTcpTo(int pid, string targetEndpoint)
    {
        if (pid <= 0 || !TryParseIPv4Endpoint(targetEndpoint, out uint targetIp, out int targetPort))
            return false;

        int bufferSize = 0;
        uint ret = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AfInet, TcpTableOwnerPidAll);
        if (ret != ErrorInsufficientBuffer || bufferSize <= 0)
            return false;

        int allocatedSize = bufferSize + 4096;
        IntPtr buffer = Marshal.AllocHGlobal(allocatedSize);
        try
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                int querySize = allocatedSize;
                ret = GetExtendedTcpTable(buffer, ref querySize, false, AfInet, TcpTableOwnerPidAll);
                if (ret != ErrorInsufficientBuffer || querySize <= 0)
                {
                    break;
                }
                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;
                allocatedSize = querySize + 4096;
                buffer = Marshal.AllocHGlobal(allocatedSize);
            }
            if (ret != 0 || buffer == IntPtr.Zero || allocatedSize < sizeof(int))
                return false;

            int rowCount = Marshal.ReadInt32(buffer);
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            if (rowCount < 0 || sizeof(int) + (long)rowCount * rowSize > allocatedSize)
                return false;

            IntPtr rowPtr = IntPtr.Add(buffer, sizeof(int));

            for (int i = 0; i < rowCount; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                if (row.OwningPid != (uint)pid || row.State != MibTcpStateEstab)
                    continue;

                if (row.RemoteAddr != targetIp)
                    continue;

                int remotePort = ((int)(row.RemotePort & 0xFF) << 8) | ((int)((row.RemotePort >> 8) & 0xFF));
                if (remotePort == targetPort)
                    return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}
