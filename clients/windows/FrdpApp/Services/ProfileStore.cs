using System.IO;
using System.Text;
using System.Text.Json;
using FrdpApp.Models;
using FrdpApp.Native;

namespace FrdpApp.Services;

/// <summary>
/// Persists relay server credentials and remote host profiles encrypted with Windows DPAPI (CurrentUser).
/// No plaintext tokens or secretKeys are ever written to disk.
/// </summary>
public sealed class ProfileStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _storePath;

    public string? LastLoadWarning { get; private set; }

    public ProfileStore()
    {
        string baseDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "FRDP");
        Directory.CreateDirectory(baseDir);
        _storePath = Path.Combine(baseDir, "profiles.dat");
    }

    public AppStoreData Load()
    {
        LastLoadWarning = null;
        if (!File.Exists(_storePath))
        {
            return new AppStoreData();
        }
        try
        {
            byte[] cipher = File.ReadAllBytes(_storePath);
            byte[] plain = DpapiCrypto.Unprotect(cipher);
            string json = Encoding.UTF8.GetString(plain);
            var data = JsonSerializer.Deserialize<AppStoreData>(json, JsonOptions) ?? new AppStoreData();
            MigrateIfNeeded(data);
            return data;
        }
        catch (Exception ex)
        {
            string? backupPath = TryBackupCorruptStore();
            LastLoadWarning = string.IsNullOrWhiteSpace(backupPath)
                ? $"读取本地加密配置文件失败（{ex.Message}），已暂以空配置启动。"
                : $"读取本地加密配置文件失败（{ex.Message}），原文件已备份至 {backupPath}，当前暂以空配置启动。";
            return new AppStoreData();
        }
    }

    private string? TryBackupCorruptStore()
    {
        try
        {
            if (!File.Exists(_storePath)) return null;
            string backupPath = $"{_storePath}.corrupt-{DateTime.Now:yyyyMMdd-HHmmss}.bak";
            File.Copy(_storePath, backupPath, overwrite: true);
            return backupPath;
        }
        catch
        {
            return null;
        }
    }

    private void MigrateIfNeeded(AppStoreData data)
    {
        bool dirty = false;
        data.Preferences ??= new AppPreferences();

        if (data.Version < 2)
        {
            foreach (var h in data.Hosts)
            {
                if (h.FallbackTimeoutMs <= 0 || h.FallbackTimeoutMs == 2500)
                {
                    h.FallbackTimeoutMs = 5000;
                }
            }
            data.Version = 2;
            dirty = true;
        }

        if (data.Version < 3)
        {
            data.Preferences.NotifyRemoteControlOnUnlock = true;
            data.Preferences.LastSeenRemoteRecordId ??= string.Empty;
            data.Version = 3;
            dirty = true;
        }

        if (dirty)
        {
            try
            {
                Save(data);
            }
            catch { }
        }
    }

    public void Save(AppStoreData data)
    {
        string json = JsonSerializer.Serialize(data, JsonOptions);
        byte[] plain = Encoding.UTF8.GetBytes(json);
        byte[] cipher = DpapiCrypto.Protect(plain, localMachine: false);

        string tmpPath = _storePath + ".tmp";
        File.WriteAllBytes(tmpPath, cipher);
        File.Move(tmpPath, _storePath, overwrite: true);
    }

    public void UpsertRelay(AppStoreData data, RelayServerInfo relay)
    {
        int idx = data.Relays.FindIndex(r =>
            string.Equals(r.Id, relay.Id, StringComparison.OrdinalIgnoreCase) ||
            (string.Equals(r.ServerAddr, relay.ServerAddr, StringComparison.OrdinalIgnoreCase) && r.ServerPort == relay.ServerPort));
        if (idx >= 0)
        {
            data.Relays[idx] = relay;
        }
        else
        {
            data.Relays.Insert(0, relay);
        }
        Save(data);
    }

    public void UpsertHost(AppStoreData data, HostConnectionInfo host)
    {
        int idx = data.Hosts.FindIndex(h =>
            string.Equals(h.Id, host.Id, StringComparison.OrdinalIgnoreCase) ||
            (string.Equals(h.RelayAddr, host.RelayAddr, StringComparison.OrdinalIgnoreCase) &&
             h.RelayPort == host.RelayPort &&
             string.Equals(h.XtcpProxyName, host.XtcpProxyName, StringComparison.OrdinalIgnoreCase)));
        if (idx >= 0)
        {
            data.Hosts[idx] = host;
        }
        else
        {
            data.Hosts.Insert(0, host);
        }
        Save(data);
    }

    public void RemoveRelay(AppStoreData data, string serverAddr, int serverPort)
    {
        data.Relays.RemoveAll(r =>
            string.Equals(r.ServerAddr, serverAddr, StringComparison.OrdinalIgnoreCase) &&
            (serverPort <= 0 || r.ServerPort == serverPort));
        Save(data);
    }

    public void RemoveHost(AppStoreData data, string hostId)
    {
        data.Hosts.RemoveAll(h => string.Equals(h.Id, hostId, StringComparison.OrdinalIgnoreCase));
        Save(data);
    }
}
