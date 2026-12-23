using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using FrdpApp.Models;

namespace FrdpApp.Services;

/// <summary>
/// Manages offline ZIP upgrade staging, detached updater launching (outside the Win32 Job Object),
/// and post-restart status/log reporting. When running elevated, staging and detached updater copies
/// are isolated under C:\ProgramData\FRDP\ (Admin/SYSTEM ACL) so medium-IL processes cannot tamper with them.
/// </summary>
public static class SelfUpdateService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static string DataRootDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "FRDP");

    public static string AdminDataRootDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "FRDP");

    public static string UpdaterDir => EngineClient.IsCurrentProcessAdmin()
        ? Path.Combine(AdminDataRootDir, "updater")
        : Path.Combine(DataRootDir, "updater");

    public static string StagingRootDir => EngineClient.IsCurrentProcessAdmin()
        ? Path.Combine(AdminDataRootDir, "update-staging")
        : Path.Combine(DataRootDir, "update-staging");

    public static string UserStagingRootDir => Path.Combine(DataRootDir, "update-staging");
    public static string AdminStagingRootDir => Path.Combine(AdminDataRootDir, "update-staging");
    public static string StatusFilePath => Path.Combine(DataRootDir, "update-status.json");
    public static string LogFilePath => Path.Combine(DataRootDir, "update.log");

    public static string CreateStagingDir()
    {
        string root = StagingRootDir;
        Directory.CreateDirectory(root);
        string id = $"{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
        return Path.Combine(root, id);
    }

    private static bool IsStrictlyUnderDirectory(string candidatePath, string rootDir)
    {
        string fullCandidate = Path.GetFullPath(candidatePath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string fullRoot = Path.GetFullPath(rootDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string rootWithSep = fullRoot + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase) &&
               fullCandidate.Length > rootWithSep.Length;
    }

    public static void CleanupStagingDir(string? stagingDir)
    {
        if (string.IsNullOrWhiteSpace(stagingDir)) return;
        try
        {
            bool allowed = IsStrictlyUnderDirectory(stagingDir, UserStagingRootDir) ||
                           (EngineClient.IsCurrentProcessAdmin() && IsStrictlyUnderDirectory(stagingDir, AdminStagingRootDir));
            if (!allowed) return;
            string fullStaging = Path.GetFullPath(stagingDir);
            if (Directory.Exists(fullStaging))
            {
                Directory.Delete(fullStaging, recursive: true);
            }
        }
        catch { }
    }

    /// <summary>
    /// Best-effort cleanup of stale detached updater copies and old staging directories from prior runs.
    /// </summary>
    public static void CleanupStaleArtifacts()
    {
        CleanupArtifactsInRoot(Path.Combine(DataRootDir, "updater"), UserStagingRootDir);
        if (EngineClient.IsCurrentProcessAdmin())
        {
            CleanupArtifactsInRoot(Path.Combine(AdminDataRootDir, "updater"), AdminStagingRootDir);
        }
    }

    private static void CleanupArtifactsInRoot(string updaterDir, string stagingRoot)
    {
        try
        {
            if (Directory.Exists(updaterDir))
            {
                DateTime cutoff = DateTime.UtcNow.AddSeconds(-15);
                foreach (string file in Directory.GetFiles(updaterDir, "frdp-updater-*.exe"))
                {
                    try
                    {
                        if (File.GetLastWriteTimeUtc(file) < cutoff)
                        {
                            File.Delete(file);
                        }
                    }
                    catch { }
                }
                foreach (string file in Directory.GetFiles(updaterDir, "plan-*.json"))
                {
                    try
                    {
                        if (File.GetLastWriteTimeUtc(file) < cutoff)
                        {
                            File.Delete(file);
                        }
                    }
                    catch { }
                }
            }

            if (Directory.Exists(stagingRoot))
            {
                DateTime stagingCutoff = DateTime.UtcNow.AddHours(-24);
                foreach (string dir in Directory.GetDirectories(stagingRoot))
                {
                    try
                    {
                        if (Directory.GetLastWriteTimeUtc(dir) < stagingCutoff)
                        {
                            Directory.Delete(dir, recursive: true);
                        }
                    }
                    catch { }
                }
            }
        }
        catch { }
    }

    public static SelfUpdateStatus? TryConsumeUnacknowledgedStatus()
    {
        if (!File.Exists(StatusFilePath)) return null;
        try
        {
            string raw = File.ReadAllText(StatusFilePath, Encoding.UTF8);
            var status = JsonSerializer.Deserialize<SelfUpdateStatus>(raw, JsonOptions);
            if (status is null || status.Acknowledged || string.Equals(status.State, "in_progress", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            status.Acknowledged = true;
            string updated = JsonSerializer.Serialize(status, JsonOptions);
            string tmp = StatusFilePath + ".tmp";
            File.WriteAllText(tmp, updated, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmp, StatusFilePath, overwrite: true);
            return status;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Copies the current frdp-engine.exe outside the application directory, writes a secret-free
    /// update plan JSON (including full-file SHA-256 map and parent process identity), and spawns
    /// a completely detached process NOT bound to the app's Job Object.
    /// </summary>
    public static string LaunchDetachedUpdater(
        string currentEnginePath,
        UpdateInspectResult inspect,
        bool relaunchMinimized)
    {
        if (!File.Exists(currentEnginePath))
        {
            throw new FileNotFoundException($"未找到当前核心引擎文件: {currentEnginePath}");
        }
        if (string.IsNullOrWhiteSpace(inspect.PayloadDir) || !Directory.Exists(inspect.PayloadDir))
        {
            throw new DirectoryNotFoundException("预解压的升级包目录不存在，请重新选择并校验压缩包。");
        }

        string updaterDir = UpdaterDir;
        Directory.CreateDirectory(updaterDir);
        string planId = $"{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
        string updaterExe = Path.Combine(updaterDir, $"frdp-updater-{planId}.exe");
        string planPath = Path.Combine(updaterDir, $"plan-{planId}.json");

        File.Copy(currentEnginePath, updaterExe, overwrite: true);

        string installDir = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string exeFullPath = Environment.ProcessPath ?? string.Empty;
        string appExeName = Path.GetFileName(exeFullPath);
        if (string.IsNullOrWhiteSpace(appExeName))
        {
            appExeName = "FRDP.exe";
        }

        long parentStartUnixNano = 0;
        try
        {
            using var cur = Process.GetCurrentProcess();
            var utcStart = cur.StartTime.ToUniversalTime();
            parentStartUnixNano = (utcStart.Ticks - DateTime.UnixEpoch.Ticks) * 100L;
        }
        catch { }

        var plan = new SelfUpdatePlan
        {
            PlanId = planId,
            StagingDir = inspect.StagingDir,
            PayloadDir = inspect.PayloadDir,
            InstallDir = installDir,
            AppExeName = appExeName,
            ParentPid = Environment.ProcessId,
            ParentStartTimeUnixNano = parentStartUnixNano,
            ParentExePath = exeFullPath,
            RelaunchMinimized = relaunchMinimized,
            SyncHostService = inspect.WillSyncService,
            ExpectedEngineSha256 = inspect.StagedEngineSha256,
            ExpectedFileSha256 = inspect.FileSha256 is { Count: > 0 }
                ? new Dictionary<string, string>(inspect.FileSha256)
                : [],
            TargetEngineVersion = inspect.EngineVersion,
            TargetFrpVersion = inspect.FrpVersion,
            StatusFilePath = StatusFilePath,
            LogFilePath = LogFilePath
        };

        string planJson = JsonSerializer.Serialize(plan, JsonOptions);
        File.WriteAllText(planPath, planJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        var psi = new ProcessStartInfo
        {
            FileName = updaterExe,
            Arguments = $"self-update --plan \"{planPath}\"",
            WorkingDirectory = updaterDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = false,
            RedirectStandardOutput = false,
            RedirectStandardError = false
        };

        // Intentionally NOT assigned to EngineClient's JobObject so the updater survives FRDP.exe exiting.
        var proc = Process.Start(psi);
        if (proc is null)
        {
            throw new InvalidOperationException("无法启动独立升级进程 (frdp-updater)。");
        }
        proc.Dispose();
        return planId;
    }

    public static void OpenLogFileOrDir()
    {
        Directory.CreateDirectory(DataRootDir);
        if (File.Exists(LogFilePath))
        {
            using var _ = Process.Start(new ProcessStartInfo
            {
                FileName = LogFilePath,
                UseShellExecute = true
            });
        }
        else
        {
            using var _ = Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{DataRootDir}\"",
                UseShellExecute = true
            });
        }
    }
}
