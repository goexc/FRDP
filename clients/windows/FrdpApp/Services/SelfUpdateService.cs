using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using FrdpApp.Models;

namespace FrdpApp.Services;

/// <summary>
/// Manages offline ZIP upgrade staging, detached updater launching (outside the Win32 Job Object),
/// and post-restart status/log reporting under %LocalAppData%\FRDP.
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

    public static string UpdaterDir => Path.Combine(DataRootDir, "updater");
    public static string StagingRootDir => Path.Combine(DataRootDir, "update-staging");
    public static string StatusFilePath => Path.Combine(DataRootDir, "update-status.json");
    public static string LogFilePath => Path.Combine(DataRootDir, "update.log");

    public static string CreateStagingDir()
    {
        Directory.CreateDirectory(StagingRootDir);
        string id = $"{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
        return Path.Combine(StagingRootDir, id);
    }

    public static void CleanupStagingDir(string? stagingDir)
    {
        if (string.IsNullOrWhiteSpace(stagingDir)) return;
        try
        {
            string fullStaging = Path.GetFullPath(stagingDir);
            string fullRoot = Path.GetFullPath(StagingRootDir);
            if (!fullStaging.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase)) return;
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
        try
        {
            if (Directory.Exists(UpdaterDir))
            {
                DateTime cutoff = DateTime.UtcNow.AddSeconds(-15);
                foreach (string file in Directory.GetFiles(UpdaterDir, "frdp-updater-*.exe"))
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
                foreach (string file in Directory.GetFiles(UpdaterDir, "plan-*.json"))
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

            if (Directory.Exists(StagingRootDir))
            {
                DateTime stagingCutoff = DateTime.UtcNow.AddHours(-24);
                foreach (string dir in Directory.GetDirectories(StagingRootDir))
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
    /// update plan JSON, and spawns a completely detached process NOT bound to the app's Job Object.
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

        Directory.CreateDirectory(UpdaterDir);
        string planId = $"{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
        string updaterExe = Path.Combine(UpdaterDir, $"frdp-updater-{planId}.exe");
        string planPath = Path.Combine(UpdaterDir, $"plan-{planId}.json");

        File.Copy(currentEnginePath, updaterExe, overwrite: true);

        string installDir = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string appExeName = Path.GetFileName(Environment.ProcessPath ?? string.Empty);
        if (string.IsNullOrWhiteSpace(appExeName))
        {
            appExeName = "FRDP.exe";
        }

        var plan = new SelfUpdatePlan
        {
            PlanId = planId,
            StagingDir = inspect.StagingDir,
            PayloadDir = inspect.PayloadDir,
            InstallDir = installDir,
            AppExeName = appExeName,
            ParentPid = Environment.ProcessId,
            RelaunchMinimized = relaunchMinimized,
            SyncHostService = inspect.WillSyncService,
            ExpectedEngineSha256 = inspect.StagedEngineSha256,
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
            WorkingDirectory = UpdaterDir,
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
            Process.Start(new ProcessStartInfo
            {
                FileName = LogFilePath,
                UseShellExecute = true
            });
        }
        else
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{DataRootDir}\"",
                UseShellExecute = true
            });
        }
    }
}
