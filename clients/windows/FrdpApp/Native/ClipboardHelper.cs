using System.Runtime.InteropServices;
using System.Text;

namespace FrdpApp.Native;

/// <summary>
/// Win32 clipboard helper with Windows 10/11 privacy formats (blocks Clipboard History,
/// Cloud Clipboard sync, and third-party clipboard monitors) plus automatic sequence-checked clearing
/// so copied tokens, secret keys, and share codes do not linger or leak over RDP redirection.
/// </summary>
public static class ClipboardHelper
{
    private const uint CfUnicodeText = 13;
    private const uint GmemMoveable = 0x0002;

    private static readonly uint FmtExcludeMonitor = RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing");
    private static readonly uint FmtCanIncludeHistory = RegisterClipboardFormatW("CanIncludeInClipboardHistory");
    private static readonly uint FmtCanUploadCloud = RegisterClipboardFormatW("CanUploadToCloudClipboard");

    private static readonly object ClearTimerLock = new();
    private static System.Threading.Timer? _pendingClearTimer;

    /// <summary>
    /// Copies sensitive text (e.g. AuthToken, SecretKey, ShareCode) with privacy markers
    /// and schedules automatic clearing after <paramref name="autoClearSeconds"/> if untouched.
    /// </summary>
    public static bool TrySetSensitiveText(string text, int autoClearSeconds = 45)
    {
        if (!TrySetUnicodeTextCore(text, markSensitive: true, out uint seqAfter))
        {
            return false;
        }

        if (autoClearSeconds > 0 && seqAfter != 0)
        {
            ScheduleAutoClear(seqAfter, TimeSpan.FromSeconds(autoClearSeconds));
        }
        return true;
    }

    /// <summary>
    /// Copies non-sensitive text (e.g. redacted logs) with retry on transient rdpclip.exe lock.
    /// </summary>
    public static bool TrySetText(string text)
    {
        return TrySetUnicodeTextCore(text, markSensitive: false, out _);
    }

    /// <summary>
    /// Reads plain Unicode text from the Windows clipboard safely with retry.
    /// </summary>
    public static bool TryGetText(out string text)
    {
        text = string.Empty;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            if (OpenClipboard(IntPtr.Zero))
            {
                try
                {
                    if (!IsClipboardFormatAvailable(CfUnicodeText))
                    {
                        return false;
                    }
                    IntPtr hData = GetClipboardData(CfUnicodeText);
                    if (hData == IntPtr.Zero) return false;
                    IntPtr pData = GlobalLock(hData);
                    if (pData == IntPtr.Zero) return false;
                    try
                    {
                        text = Marshal.PtrToStringUni(pData) ?? string.Empty;
                        return true;
                    }
                    finally
                    {
                        GlobalUnlock(hData);
                    }
                }
                finally
                {
                    CloseClipboard();
                }
            }
            Thread.Sleep(25);
        }
        return false;
    }

    private static bool TrySetUnicodeTextCore(string text, bool markSensitive, out uint seqAfter)
    {
        seqAfter = 0;
        text ??= string.Empty;

        for (int attempt = 0; attempt < 6; attempt++)
        {
            if (OpenClipboard(IntPtr.Zero))
            {
                try
                {
                    if (!EmptyClipboard())
                    {
                        return false;
                    }

                    byte[] utf16 = Encoding.Unicode.GetBytes(text + "\0");
                    if (!SetGlobalBytes(CfUnicodeText, utf16))
                    {
                        return false;
                    }

                    if (markSensitive)
                    {
                        // Standard Windows privacy metadata formats honored by Clipboard History & Cloud Sync.
                        if (FmtExcludeMonitor != 0)
                        {
                            SetGlobalBytes(FmtExcludeMonitor, BitConverter.GetBytes(1u));
                        }
                        if (FmtCanIncludeHistory != 0)
                        {
                            SetGlobalBytes(FmtCanIncludeHistory, BitConverter.GetBytes(0u));
                        }
                        if (FmtCanUploadCloud != 0)
                        {
                            SetGlobalBytes(FmtCanUploadCloud, BitConverter.GetBytes(0u));
                        }
                    }

                    seqAfter = GetClipboardSequenceNumber();
                    return true;
                }
                finally
                {
                    CloseClipboard();
                }
            }
            Thread.Sleep(25);
        }
        return false;
    }

    private static bool SetGlobalBytes(uint format, byte[] data)
    {
        IntPtr hGlobal = GlobalAlloc(GmemMoveable, (UIntPtr)data.Length);
        if (hGlobal == IntPtr.Zero) return false;

        IntPtr locked = GlobalLock(hGlobal);
        if (locked == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            return false;
        }
        try
        {
            Marshal.Copy(data, 0, locked, data.Length);
        }
        finally
        {
            GlobalUnlock(hGlobal);
        }

        if (SetClipboardData(format, hGlobal) == IntPtr.Zero)
        {
            // OS did not take ownership: free memory ourselves.
            GlobalFree(hGlobal);
            return false;
        }
        return true;
    }

    private static void ScheduleAutoClear(uint expectedSeq, TimeSpan delay)
    {
        lock (ClearTimerLock)
        {
            _pendingClearTimer?.Dispose();
            _pendingClearTimer = new System.Threading.Timer(_ =>
            {
                try
                {
                    if (GetClipboardSequenceNumber() != expectedSeq) return;
                    for (int attempt = 0; attempt < 3; attempt++)
                    {
                        if (OpenClipboard(IntPtr.Zero))
                        {
                            try
                            {
                                if (GetClipboardSequenceNumber() == expectedSeq)
                                {
                                    EmptyClipboard();
                                }
                            }
                            finally
                            {
                                CloseClipboard();
                            }
                            return;
                        }
                        Thread.Sleep(25);
                    }
                }
                catch { }
            }, null, delay, Timeout.InfiniteTimeSpan);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("user32.dll", SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint RegisterClipboardFormatW(string lpszFormat);

    [DllImport("user32.dll", SetLastError = false)]
    private static extern uint GetClipboardSequenceNumber();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);
}
