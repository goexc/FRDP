using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FrdpApp.Services;
using Xunit;

namespace FrdpApp.Tests;

public sealed class PemHelperAndConstantsTests
{
    private static string CreateTestCertPem(bool isCa, DateTimeOffset notBefore, DateTimeOffset notAfter, bool appendPrivateKey = false)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=FRDP Test CA", ecdsa, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        using var cert = req.CreateSelfSigned(notBefore, notAfter);
        string pem = cert.ExportCertificatePem();
        if (appendPrivateKey)
        {
            pem += "\n" + ecdsa.ExportPkcs8PrivateKeyPem();
        }
        return pem;
    }

    [Fact]
    public void PemHelper_AcceptsValidCaAndRejectsNonCaExpiredAndPrivateKey()
    {
        string validCa = CreateTestCertPem(isCa: true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
        string leafCert = CreateTestCertPem(isCa: false, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
        string expiredCa = CreateTestCertPem(isCa: true, DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(-1));
        string caWithKey = CreateTestCertPem(isCa: true, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365), appendPrivateKey: true);

        Assert.True(PemHelper.IsValidCaCertificatePem(validCa));
        Assert.False(PemHelper.IsValidCaCertificatePem(leafCert));
        Assert.False(PemHelper.IsValidCaCertificatePem(expiredCa));
        Assert.False(PemHelper.IsValidCaCertificatePem(caWithKey));
        Assert.False(PemHelper.IsValidCaCertificatePem("not a pem"));

        string fp = PemHelper.ComputeCertSha256Fingerprint(validCa);
        Assert.StartsWith("SHA256:", fp);
        Assert.Equal(7 + 64, fp.Length);
    }

    [Fact]
    public void FrdpConstants_PortComputationAvoidsReservedPorts()
    {
        var (s1, s2) = FrdpConstants.ComputeDefaultStunPorts(7100);
        Assert.Equal(7101, s1);
        Assert.Equal(7102, s2);
        Assert.Equal(7103, FrdpConstants.ComputeDefaultTelemetryPort(7100));

        // 8442 -> must skip reserved 8443 and 8444.
        var (r1, r2) = FrdpConstants.ComputeDefaultStunPorts(8442);
        Assert.Equal(8445, r1);
        Assert.Equal(8446, r2);
        Assert.Equal(8447, FrdpConstants.ComputeDefaultTelemetryPort(8442));
    }

    [Fact]
    public void FrdpConstants_StunMatchingAndSecretMaskingWork()
    {
        Assert.True(FrdpConstants.IsStunOnRelayHost("203.0.113.10", "203.0.113.10:7101", out int port));
        Assert.Equal(7101, port);
        Assert.False(FrdpConstants.IsStunOnRelayHost("203.0.113.10", "stun.miwifi.com:3478", out _));

        Assert.Equal("(未设置)", FrdpConstants.MaskSecret(""));
        Assert.Equal("******", FrdpConstants.MaskSecret("short"));
        Assert.Equal("abcdef...7890（已脱敏）", FrdpConstants.MaskSecret("abcdef1234567890"));
        Assert.True(FrdpConstants.ContainsControlChar("line1\nline2"));
        Assert.False(FrdpConstants.ContainsControlChar("clean-value-123"));
    }
}
