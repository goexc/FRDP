using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace FrdpApp.Native;

/// <summary>
/// Read-only Win32 Credential Manager lookup (advapi32 CredReadW) to query the saved
/// TERMSRV username for a target endpoint without ever reading or exposing passwords.
/// </summary>
public static class WindowsCredentialHelper
{
    private const uint CredTypeGeneric = 1;
    private const uint CredTypeDomainPassword = 2;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, uint type, uint reservedFlag, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern void CredFree(IntPtr buffer);

    /// <summary>
    /// Looks up whether Windows Credential Manager already holds a saved RDP credential
    /// (TERMSRV/&lt;target&gt;) and returns its exact stored UserName (e.g. "PC\Administrator")
    /// so .rdp username:s: never conflicts with the cached entry.
    /// </summary>
    public static string? TryGetSavedRdpUsername(string targetHostOrEndpoint)
    {
        if (string.IsNullOrWhiteSpace(targetHostOrEndpoint)) return null;

        string target = $"TERMSRV/{targetHostOrEndpoint.Trim()}";
        // mstsc.exe stores saved credentials as CRED_TYPE_DOMAIN_PASSWORD (2);
        // cmdkey /generic stores them as CRED_TYPE_GENERIC (1). Check both.
        return TryReadUserName(target, CredTypeDomainPassword)
            ?? TryReadUserName(target, CredTypeGeneric);
    }

    private static string? TryReadUserName(string target, uint credType)
    {
        if (!CredRead(target, credType, 0, out IntPtr credPtr) || credPtr == IntPtr.Zero)
        {
            return null;
        }
        try
        {
            var cred = Marshal.PtrToStructure<CREDENTIAL>(credPtr);
            if (cred.UserName == IntPtr.Zero) return null;
            string? user = Marshal.PtrToStringUni(cred.UserName);
            return string.IsNullOrWhiteSpace(user) ? null : user.Trim();
        }
        catch
        {
            return null;
        }
        finally
        {
            CredFree(credPtr);
        }
    }
}
