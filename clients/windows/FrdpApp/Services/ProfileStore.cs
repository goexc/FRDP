using System.IO;
using System.Security.Cryptography;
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
    private readonly string _lastGoodBackupPath;

    public string? LastLoadWarning { get; private set; }
    public bool IsReadOnlyProtected { get; private set; }
    public string StorePath => _storePath;
    public string BackupPath => _lastGoodBackupPath;

    public ProfileStore() : this(FrdpConstants.DefaultAppDataDir)
    {
    }

    public ProfileStore(string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(baseDirectory))
        {
            throw new ArgumentException("配置目录不能为空。", nameof(baseDirectory));
        }
        Directory.CreateDirectory(baseDirectory);
        _storePath = Path.Combine(baseDirectory, "profiles.dat");
        _lastGoodBackupPath = Path.Combine(baseDirectory, "profiles.dat.lastgood.bak");
    }

    private static AppStoreData ReadAndDecryptWithRetry(string path)
    {
        Exception? lastErr = null;
        int delayMs = 40;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                byte[] cipher;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    cipher = new byte[fs.Length];
                    fs.ReadExactly(cipher);
                }
                byte[] plain = DpapiCrypto.Unprotect(cipher);
                try
                {
                    string json = Encoding.UTF8.GetString(plain);
                    return JsonSerializer.Deserialize<AppStoreData>(json, JsonOptions) ?? new AppStoreData();
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                }
            }
            catch (IOException ex) when (attempt < 4)
            {
                lastErr = ex;
                Thread.Sleep(delayMs);
                delayMs *= 2;
            }
            catch (UnauthorizedAccessException ex) when (attempt < 4)
            {
                lastErr = ex;
                Thread.Sleep(delayMs);
                delayMs *= 2;
            }
        }
        throw lastErr ?? new IOException($"无法读取配置文件 {path}");
    }

    public AppStoreData Load()
    {
        LastLoadWarning = null;
        IsReadOnlyProtected = false;
        if (!File.Exists(_storePath))
        {
            if (File.Exists(_lastGoodBackupPath))
            {
                try
                {
                    var recovered = ReadAndDecryptWithRetry(_lastGoodBackupPath);
                    MigrateIfNeeded(recovered);
                    LastLoadWarning = "检测到主配置文件缺失，已从最近一次完好备份自动恢复配置。";
                    return recovered;
                }
                catch { }
            }
            return new AppStoreData();
        }
        try
        {
            var data = ReadAndDecryptWithRetry(_storePath);
            MigrateIfNeeded(data);
            return data;
        }
        catch (Exception ex)
        {
            // Attempt recovery from the last known good encrypted backup before falling back to read-only empty state.
            if (File.Exists(_lastGoodBackupPath))
            {
                try
                {
                    var recovered = ReadAndDecryptWithRetry(_lastGoodBackupPath);
                    string? corruptBackup = TryBackupCorruptStore();
                    MigrateIfNeeded(recovered);
                    LastLoadWarning = string.IsNullOrWhiteSpace(corruptBackup)
                        ? $"主配置文件读取异常（{ex.Message}），已自动从完好备份恢复。"
                        : $"主配置文件读取异常（{ex.Message}），原文件已备份至 {corruptBackup}，并已从完好备份恢复。";
                    return recovered;
                }
                catch { }
            }

            string? backupPath = TryBackupCorruptStore();
            IsReadOnlyProtected = true;
            LastLoadWarning = string.IsNullOrWhiteSpace(backupPath)
                ? $"读取本地加密配置文件失败（{ex.Message}），已启用防覆写保护（禁止自动保存清空原文件），建议重启 FRDP 或检查杀毒软件占用。"
                : $"读取本地加密配置文件失败（{ex.Message}），原文件已备份至 {backupPath}；已启用防覆写保护以防清空原配置。";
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

    private static void WriteAtomicSynced(string targetPath, byte[] bytes)
    {
        string tmpPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmpPath, targetPath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            throw;
        }
    }

    public void Save(AppStoreData data, bool allowOverrideWriteGuard = false)
    {
        // Guard against silently clobbering an existing profiles.dat with an empty store after a transient AV/file lock.
        if (IsReadOnlyProtected && !allowOverrideWriteGuard)
        {
            return;
        }

        string json = JsonSerializer.Serialize(data, JsonOptions);
        byte[] plain = Encoding.UTF8.GetBytes(json);
        byte[] cipher;
        try
        {
            cipher = DpapiCrypto.Protect(plain, localMachine: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        WriteAtomicSynced(_storePath, cipher);
        IsReadOnlyProtected = false;
        try
        {
            WriteAtomicSynced(_lastGoodBackupPath, cipher);
        }
        catch { }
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
        Save(data, allowOverrideWriteGuard: true);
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
        Save(data, allowOverrideWriteGuard: true);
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
