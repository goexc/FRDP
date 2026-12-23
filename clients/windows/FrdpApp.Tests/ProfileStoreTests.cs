using System.IO;
using FrdpApp.Models;
using FrdpApp.Services;
using Xunit;

namespace FrdpApp.Tests;

public sealed class ProfileStoreTests : IDisposable
{
    private readonly string _tempDir;

    public ProfileStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "frdp-tests-store-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    [Fact]
    public void SaveAndLoad_RoundTripsEncryptedProfilesAndTelemetryFields()
    {
        var store = new ProfileStore(_tempDir);
        var data = new AppStoreData();
        var host = new HostConnectionInfo
        {
            Id = "host-office",
            Name = "Office PC",
            RelayAddr = "203.0.113.10",
            RelayPort = 7100,
            AuthToken = "tok-super-secret-123456",
            SecretKey = "sk-super-secret-abcdef",
            XtcpProxyName = "rdp-xtcp-office",
            StcpProxyName = "rdp-stcp-office",
            TelemetryEnabled = true,
            TelemetryPort = 7103
        };

        store.UpsertHost(data, host);

        // Verify file on disk does NOT contain plaintext secrets (DPAPI protected).
        string rawBytesAsText = File.ReadAllText(store.StorePath);
        Assert.DoesNotContain("tok-super-secret-123456", rawBytesAsText);
        Assert.DoesNotContain("sk-super-secret-abcdef", rawBytesAsText);
        Assert.True(File.Exists(store.BackupPath));

        var reloadedStore = new ProfileStore(_tempDir);
        var loaded = reloadedStore.Load();
        Assert.Null(reloadedStore.LastLoadWarning);
        Assert.False(reloadedStore.IsReadOnlyProtected);
        var loadedHost = Assert.Single(loaded.Hosts);
        Assert.Equal("Office PC", loadedHost.Name);
        Assert.Equal("tok-super-secret-123456", loadedHost.AuthToken);
        Assert.Equal("sk-super-secret-abcdef", loadedHost.SecretKey);
        Assert.True(loadedHost.TelemetryEnabled);
        Assert.Equal(7103, loadedHost.TelemetryPort);
    }

    [Fact]
    public void Load_RecoversFromLastGoodBackupWhenPrimaryIsCorrupted()
    {
        var store = new ProfileStore(_tempDir);
        var data = new AppStoreData();
        store.UpsertHost(data, new HostConnectionInfo
        {
            Id = "host-home",
            Name = "Home Workstation",
            RelayAddr = "198.51.100.20",
            XtcpProxyName = "rdp-xtcp-home"
        });

        // Corrupt primary profiles.dat while leaving profiles.dat.lastgood.bak intact.
        File.WriteAllBytes(store.StorePath, [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

        var reader = new ProfileStore(_tempDir);
        var recovered = reader.Load();
        Assert.False(reader.IsReadOnlyProtected);
        Assert.NotNull(reader.LastLoadWarning);
        var h = Assert.Single(recovered.Hosts);
        Assert.Equal("Home Workstation", h.Name);
    }

    [Fact]
    public void Load_EnablesWriteGuardWhenBothPrimaryAndBackupAreUnreadable()
    {
        var store = new ProfileStore(_tempDir);
        byte[] corrupt = [0x01, 0x02, 0x03, 0x04, 0x05];
        File.WriteAllBytes(store.StorePath, corrupt);
        File.WriteAllBytes(store.BackupPath, corrupt);

        var loaded = store.Load();
        Assert.Empty(loaded.Hosts);
        Assert.True(store.IsReadOnlyProtected);
        Assert.NotNull(store.LastLoadWarning);

        // Ordinary Save() MUST NOT overwrite the locked/corrupt primary store with empty data.
        store.Save(loaded);
        Assert.Equal(corrupt, File.ReadAllBytes(store.StorePath));
        Assert.True(store.IsReadOnlyProtected);

        // Explicit user action (UpsertHost) is allowed to override the write guard and persist cleanly.
        store.UpsertHost(loaded, new HostConnectionInfo { Id = "h1", Name = "Recovered Host" });
        Assert.False(store.IsReadOnlyProtected);
        Assert.Single(new ProfileStore(_tempDir).Load().Hosts);
    }

    [Fact]
    public void Load_MigratesV1SchemaToV3()
    {
        var store = new ProfileStore(_tempDir);
        var legacy = new AppStoreData
        {
            Version = 1,
            Hosts =
            [
                new HostConnectionInfo { Id = "h1", Name = "Legacy", FallbackTimeoutMs = 2500 }
            ],
            Preferences = new AppPreferences { NotifyRemoteControlOnUnlock = false }
        };
        store.Save(legacy);

        var migrated = new ProfileStore(_tempDir).Load();
        Assert.Equal(3, migrated.Version);
        Assert.Equal(5000, migrated.Hosts[0].FallbackTimeoutMs);
        Assert.True(migrated.Preferences.NotifyRemoteControlOnUnlock);
    }
}
