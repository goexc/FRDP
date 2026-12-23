using System.ComponentModel;
using System.Runtime.InteropServices;

namespace FrdpApp.Native;

/// <summary>
/// Direct Win32 DPAPI (CryptProtectData / CryptUnprotectData) wrapper with zero external NuGet dependencies.
/// </summary>
public static class DpapiCrypto
{
    private const uint CryptProtectUiForbidden = 0x01;
    private const uint CryptProtectLocalMachine = 0x04;
    private static readonly byte[] ZeroChunk = new byte[4096];

    private static void ZeroUnmanaged(IntPtr ptr, int length)
    {
        if (ptr == IntPtr.Zero || length <= 0) return;
        int offset = 0;
        while (offset < length)
        {
            int count = Math.Min(ZeroChunk.Length, length - offset);
            Marshal.Copy(ZeroChunk, 0, IntPtr.Add(ptr, offset), count);
            offset += count;
        }
    }

    public static byte[] Protect(byte[] plaintext, bool localMachine = false)
    {
        ArgumentNullException.ThrowIfNull(plaintext);

        var inBlob = new DATA_BLOB();
        var outBlob = new DATA_BLOB();
        IntPtr inPtr = Marshal.AllocHGlobal(Math.Max(1, plaintext.Length));
        try
        {
            if (plaintext.Length > 0)
            {
                Marshal.Copy(plaintext, 0, inPtr, plaintext.Length);
            }
            inBlob.cbData = (uint)plaintext.Length;
            inBlob.pbData = inPtr;

            uint flags = CryptProtectUiForbidden | (localMachine ? CryptProtectLocalMachine : 0);
            if (!CryptProtectData(ref inBlob, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, flags, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptProtectData failed");
            }

            byte[] result = new byte[outBlob.cbData];
            if (result.Length > 0)
            {
                Marshal.Copy(outBlob.pbData, result, 0, result.Length);
            }
            return result;
        }
        finally
        {
            ZeroUnmanaged(inPtr, plaintext.Length);
            Marshal.FreeHGlobal(inPtr);
            if (outBlob.pbData != IntPtr.Zero)
            {
                LocalFree(outBlob.pbData);
            }
        }
    }

    public static byte[] Unprotect(byte[] ciphertext)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);

        var inBlob = new DATA_BLOB();
        var outBlob = new DATA_BLOB();
        IntPtr inPtr = Marshal.AllocHGlobal(Math.Max(1, ciphertext.Length));
        try
        {
            if (ciphertext.Length > 0)
            {
                Marshal.Copy(ciphertext, 0, inPtr, ciphertext.Length);
            }
            inBlob.cbData = (uint)ciphertext.Length;
            inBlob.pbData = inPtr;

            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptUnprotectData failed");
            }

            byte[] result = new byte[outBlob.cbData];
            if (result.Length > 0)
            {
                Marshal.Copy(outBlob.pbData, result, 0, result.Length);
            }
            return result;
        }
        finally
        {
            Marshal.FreeHGlobal(inPtr);
            if (outBlob.pbData != IntPtr.Zero)
            {
                if (outBlob.cbData > 0 && outBlob.cbData <= int.MaxValue)
                {
                    ZeroUnmanaged(outBlob.pbData, (int)outBlob.cbData);
                }
                LocalFree(outBlob.pbData);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public uint cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
