using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FrdpApp.Services;

/// <summary>
/// Centralized PEM TLS CA certificate validation, fingerprinting, and bounded file loading.
/// Rejects private key blocks, malformed certificates, expired certificates, and non-CA certificates.
/// </summary>
public static class PemHelper
{
    public const int MaxPemFileBytes = 64 * 1024;

    public static bool IsValidCaCertificatePem(string? pem, bool requireCaConstraint = true, bool rejectExpired = true)
    {
        if (string.IsNullOrWhiteSpace(pem)) return false;
        if (pem.Contains("PRIVATE KEY", StringComparison.OrdinalIgnoreCase)) return false;
        if (!pem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) ||
            !pem.Contains("-----END CERTIFICATE-----", StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            if (cert.RawData.Length == 0) return false;
            if (rejectExpired && DateTime.UtcNow >= cert.NotAfter.ToUniversalTime())
            {
                return false;
            }
            if (!requireCaConstraint) return true;

            foreach (var ext in cert.Extensions)
            {
                if (ext is X509BasicConstraintsExtension bc)
                {
                    return bc.CertificateAuthority;
                }
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    public static string ComputeCertSha256Fingerprint(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem)) return string.Empty;
        try
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            byte[] hash = cert.GetCertHash(HashAlgorithmName.SHA256);
            return "SHA256:" + Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch
        {
            return string.Empty;
        }
    }

    public static string NormalizePem(string pem)
    {
        return pem.Trim().Replace("\r\n", "\n") + "\n";
    }

    public static bool TryReadPemFile(string filePath, out string pemContent, out string error)
    {
        pemContent = string.Empty;
        error = string.Empty;
        try
        {
            var fi = new FileInfo(filePath);
            if (!fi.Exists || fi.Length == 0 || fi.Length > MaxPemFileBytes)
            {
                error = "证书文件不存在、为空或体积超过 64 KB，请选择正确的 PEM 证书文件。";
                return false;
            }
            pemContent = File.ReadAllText(filePath).Trim();
            return true;
        }
        catch (Exception ex)
        {
            error = $"读取证书文件失败：{ex.Message}";
            return false;
        }
    }
}
