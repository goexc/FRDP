using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using FrdpApp.Models;
using FrdpApp.Native;

namespace FrdpApp.Services;

public sealed class EngineCommandResult
{
    public int ExitCode { get; init; }
    public EngineEvent? ResultEvent { get; init; }
    public EngineEvent? ErrorEvent { get; init; }
    public HostKeyUntrustedInfo? UntrustedHostKey { get; init; }
    public string RawStderr { get; init; } = string.Empty;
}

public interface IVisitorEngine
{
    bool IsVisitorRunning { get; }
    int ActiveVisitorCount { get; }
    bool IsVisitorRunningForHost(string hostId);
    IReadOnlyList<string> GetActiveVisitorHostIds();
    Task StartVisitorAsync(
        string hostId,
        object visitorRequest,
        Action<EngineEvent> onEvent,
        Action<int> onExited,
        Func<bool>? shouldContinue = null);
    Task StopVisitorAsync(string hostId);
    void StopVisitor(string hostId, bool waitSynchronously = false);
    Task StopAllVisitorsAsync();
    void StopAllVisitors(bool waitSynchronously = false);
    void SendVisitorTelemetryEvent(string hostId, object telemetryEvent);
}

/// <summary>
/// Manages spawning frdp-engine.exe processes bound to a Win32 Job Object so no orphan tunnel processes
/// ever survive exit/crash. Supports concurrent per-host visitor tunnels keyed by hostId.
/// </summary>
public sealed class EngineClient : IVisitorEngine, IDisposable
{
    private const string DefaultVisitorSlotKey = "__default__";
    private const int VisitorGracefulStopTimeoutMs = 3500;

    private sealed class VisitorSlot
    {
        public required Process Proc { get; init; }
        public required StreamWriter Stdin { get; init; }
        public required Task ExitTask { get; init; }
        public object LifecycleLock { get; } = new();
    }

    private readonly JobObject _jobObject = new();
    private readonly Dictionary<string, VisitorSlot> _visitors = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _visitorsLock = new();
    private bool _disposed;

    public string EnginePath { get; }

    public EngineClient()
    {
        EnginePath = ResolveEnginePath();
    }

    internal EngineClient(string enginePath)
    {
        EnginePath = enginePath;
    }

    public static bool IsCurrentProcessAdmin()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static bool RestartElevated(string? extraArgs = null)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string args = string.IsNullOrWhiteSpace(extraArgs)
            ? "--wait-single-instance"
            : $"--wait-single-instance {extraArgs}";
        try
        {
            using var _ = Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = args,
                UseShellExecute = true,
                Verb = "runas"
            });
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static string ResolveEnginePath(string? baseDirOverride = null)
    {
        string baseDir = string.IsNullOrWhiteSpace(baseDirOverride) ? AppContext.BaseDirectory : baseDirOverride;
        string primary = Path.Combine(baseDir, "frdp-engine.exe");
        if (File.Exists(primary)) return primary;

#if DEBUG
        // Parent-directory fallbacks are strictly limited to Debug IDE builds to prevent
        // binary planting from user-writable ancestor folders (e.g. C:\dist) in Release builds.
        string[] devCandidates =
        [
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "..", "dist", "FRDP-Windows-x64", "frdp-engine.exe")),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "dist", "FRDP-Windows-x64", "frdp-engine.exe")),
        ];
        foreach (string c in devCandidates)
        {
            if (File.Exists(c)) return c;
        }
#endif
        return primary;
    }

    public async Task<EngineCommandResult> RunCommandAsync(
        string subCommand,
        object? stdinPayload,
        Action<EngineEvent>? onEvent = null,
        CancellationToken ct = default)
    {
        if (!File.Exists(EnginePath))
        {
            return new EngineCommandResult
            {
                ExitCode = -1,
                ErrorEvent = new EngineEvent
                {
                    Type = "error",
                    Message = $"未找到核心引擎 {EnginePath}，请先运行 scripts/build.ps1 完成构建。"
                }
            };
        }

        var psi = new ProcessStartInfo
        {
            FileName = EnginePath,
            Arguments = subCommand,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        using var proc = new Process { StartInfo = psi };
        proc.Start();
        try
        {
            _jobObject.AddProcess(proc);
        }
        catch
        {
            // Process may already have exited very quickly (e.g., version/host-status).
        }

        if (stdinPayload is not null)
        {
            string json = JsonSerializer.Serialize(stdinPayload, FrdpConstants.JsonOptions);
            await proc.StandardInput.WriteAsync(json);
        }
        proc.StandardInput.Close();

        EngineEvent? resultEvent = null;
        EngineEvent? errorEvent = null;
        HostKeyUntrustedInfo? untrusted = null;

        var stderrTask = proc.StandardError.ReadToEndAsync(ct);

        using var reg = ct.Register(() =>
        {
            try
            {
                if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            }
            catch { }
        });

        while (true)
        {
            string? line = await proc.StandardOutput.ReadLineAsync(ct);
            if (line is null) break;
            if (string.IsNullOrWhiteSpace(line)) continue;

            EngineEvent? ev;
            try
            {
                ev = JsonSerializer.Deserialize<EngineEvent>(line, FrdpConstants.JsonOptions);
            }
            catch
            {
                ev = new EngineEvent { Type = "log", Level = "info", Message = line };
            }
            if (ev is null) continue;

            onEvent?.Invoke(ev);

            if (ev.Type == "result") resultEvent = ev;
            else if (ev.Type == "error") errorEvent = ev;
            else if (ev.Type == "hostkey" && ev.Data.HasValue)
            {
                untrusted = JsonSerializer.Deserialize<HostKeyUntrustedInfo>(ev.Data.Value.GetRawText(), FrdpConstants.JsonOptions);
            }
        }

        await proc.WaitForExitAsync(ct);
        string stderr = await stderrTask;

        return new EngineCommandResult
        {
            ExitCode = proc.ExitCode,
            ResultEvent = resultEvent,
            ErrorEvent = errorEvent,
            UntrustedHostKey = untrusted,
            RawStderr = stderr
        };
    }

    private static string NormalizeKey(string? hostId)
    {
        return string.IsNullOrWhiteSpace(hostId) ? DefaultVisitorSlotKey : hostId.Trim();
    }

    private static bool IsSlotAlive(VisitorSlot slot)
    {
        lock (slot.LifecycleLock)
        {
            try { return !slot.Proc.HasExited; }
            catch { return false; }
        }
    }

    public bool IsVisitorRunning => ActiveVisitorCount > 0;

    public int ActiveVisitorCount
    {
        get
        {
            lock (_visitorsLock)
            {
                int count = 0;
                foreach (var slot in _visitors.Values)
                {
                    if (IsSlotAlive(slot)) count++;
                }
                return count;
            }
        }
    }

    public bool IsVisitorRunningForHost(string hostId)
    {
        string key = NormalizeKey(hostId);
        lock (_visitorsLock)
        {
            return _visitors.TryGetValue(key, out var slot) && IsSlotAlive(slot);
        }
    }

    public IReadOnlyList<string> GetActiveVisitorHostIds()
    {
        lock (_visitorsLock)
        {
            var ids = new List<string>(_visitors.Count);
            foreach (var (id, slot) in _visitors)
            {
                if (IsSlotAlive(slot)) ids.Add(id);
            }
            return ids;
        }
    }

    public async Task StartVisitorAsync(
        string hostId,
        object visitorRequest,
        Action<EngineEvent> onEvent,
        Action<int> onExited,
        Func<bool>? shouldContinue = null)
    {
        string key = NormalizeKey(hostId);
        await StopVisitorAsync(key).ConfigureAwait(false);
        if (_disposed || (shouldContinue is not null && !shouldContinue()))
        {
            return;
        }
        StartVisitorCore(key, visitorRequest, onEvent, onExited);
    }

    private void StartVisitorCore(
        string key,
        object visitorRequest,
        Action<EngineEvent> onEvent,
        Action<int> onExited)
    {
        if (!File.Exists(EnginePath))
        {
            onEvent(new EngineEvent { Type = "error", Message = $"未找到核心引擎: {EnginePath}" });
            onExited(-1);
            return;
        }

        var psi = new ProcessStartInfo
        {
            FileName = EnginePath,
            Arguments = "visitor --watch-stdin",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        try
        {
            proc.Start();
            try
            {
                _jobObject.AddProcess(proc);
            }
            catch
            {
                // Process may have exited immediately; reader task will report its exit code.
            }

            string jsonLine = JsonSerializer.Serialize(visitorRequest, FrdpConstants.JsonOptions)
                .Replace("\r", string.Empty)
                .Replace("\n", string.Empty);
            proc.StandardInput.WriteLine(jsonLine);
            proc.StandardInput.Flush();
        }
        catch (Exception ex)
        {
            try
            {
                if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            }
            catch { }
            proc.Dispose();
            onEvent(new EngineEvent { Type = "error", Message = $"启动隧道引擎失败: {ex.Message}" });
            onExited(-1);
            return;
        }

        VisitorSlot? createdSlot = null;
        Task exitTask = Task.Run(async () =>
        {
            try
            {
                // Drain stderr concurrently from the very beginning so a >4KB stderr burst
                // can never deadlock the child process while stdout is being read.
                var stderrTask = proc.StandardError.ReadToEndAsync();

                while (true)
                {
                    string? line = await proc.StandardOutput.ReadLineAsync();
                    if (line is null) break;
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        var ev = JsonSerializer.Deserialize<EngineEvent>(line, FrdpConstants.JsonOptions);
                        if (ev is not null) onEvent(ev);
                    }
                    catch
                    {
                        onEvent(new EngineEvent { Type = "log", Level = "info", Message = line });
                    }
                }
                string stderr = await stderrTask;
                if (!string.IsNullOrWhiteSpace(stderr))
                {
                    onEvent(new EngineEvent { Type = "log", Level = "warn", Message = stderr.Trim() });
                }
                await proc.WaitForExitAsync();
                onExited(proc.ExitCode);
            }
            catch (Exception ex)
            {
                onEvent(new EngineEvent { Type = "error", Message = ex.Message });
                onExited(-1);
            }
            finally
            {
                VisitorSlot? slotRef;
                lock (_visitorsLock)
                {
                    slotRef = createdSlot;
                    if (_visitors.TryGetValue(key, out var existing) && ReferenceEquals(existing.Proc, proc))
                    {
                        _visitors.Remove(key);
                    }
                }
                if (slotRef is not null)
                {
                    lock (slotRef.LifecycleLock)
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
                else
                {
                    try { proc.Dispose(); } catch { }
                }
            }
        });

        var slot = new VisitorSlot
        {
            Proc = proc,
            Stdin = proc.StandardInput,
            ExitTask = exitTask
        };
        createdSlot = slot;

        lock (_visitorsLock)
        {
            _visitors[key] = slot;
        }
    }

    public void SendVisitorTelemetryEvent(string hostId, object telemetryEvent)
    {
        string key = NormalizeKey(hostId);
        VisitorSlot? slot;
        lock (_visitorsLock)
        {
            if (!_visitors.TryGetValue(key, out slot)) return;
        }
        lock (slot.LifecycleLock)
        {
            try
            {
                if (slot.Proc.HasExited) return;
                string jsonLine = JsonSerializer.Serialize(telemetryEvent, FrdpConstants.JsonOptions)
                    .Replace("\r", string.Empty)
                    .Replace("\n", string.Empty);
                slot.Stdin.WriteLine("event " + jsonLine);
                slot.Stdin.Flush();
            }
            catch { }
        }
    }

    private VisitorSlot? DetachSlot(string key)
    {
        lock (_visitorsLock)
        {
            if (_visitors.Remove(key, out var slot))
            {
                return slot;
            }
            return null;
        }
    }

    private List<VisitorSlot> DetachAllSlots()
    {
        lock (_visitorsLock)
        {
            var list = new List<VisitorSlot>(_visitors.Values);
            _visitors.Clear();
            return list;
        }
    }

    private static void SendStopSignal(VisitorSlot slot)
    {
        lock (slot.LifecycleLock)
        {
            try
            {
                slot.Stdin.WriteLine("stop");
                slot.Stdin.Flush();
                slot.Stdin.Close();
            }
            catch { }
        }
    }

    private static void ForceKillSlotSafe(VisitorSlot slot)
    {
        lock (slot.LifecycleLock)
        {
            try
            {
                if (!slot.Proc.HasExited) slot.Proc.Kill(entireProcessTree: true);
            }
            catch { }
        }
    }

    private static async Task StopSlotAsync(VisitorSlot slot)
    {
        SendStopSignal(slot);
        var completed = await Task.WhenAny(slot.ExitTask, Task.Delay(VisitorGracefulStopTimeoutMs)).ConfigureAwait(false);
        if (!ReferenceEquals(completed, slot.ExitTask))
        {
            ForceKillSlotSafe(slot);
            await Task.WhenAny(slot.ExitTask, Task.Delay(1000)).ConfigureAwait(false);
        }
    }

    public async Task StopVisitorAsync(string hostId)
    {
        var slot = DetachSlot(NormalizeKey(hostId));
        if (slot is null) return;
        await StopSlotAsync(slot).ConfigureAwait(false);
    }

    public void StopVisitor(string hostId, bool waitSynchronously = false)
    {
        var slot = DetachSlot(NormalizeKey(hostId));
        if (slot is null) return;

        SendStopSignal(slot);
        if (waitSynchronously)
        {
            if (!slot.ExitTask.Wait(VisitorGracefulStopTimeoutMs))
            {
                ForceKillSlotSafe(slot);
                try { slot.ExitTask.Wait(1000); } catch { }
            }
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var completed = await Task.WhenAny(slot.ExitTask, Task.Delay(VisitorGracefulStopTimeoutMs)).ConfigureAwait(false);
                if (!ReferenceEquals(completed, slot.ExitTask))
                {
                    ForceKillSlotSafe(slot);
                }
            }
            catch { }
        });
    }

    public async Task StopAllVisitorsAsync()
    {
        var slots = DetachAllSlots();
        if (slots.Count == 0) return;
        await Task.WhenAll(slots.Select(StopSlotAsync)).ConfigureAwait(false);
    }

    public void StopAllVisitors(bool waitSynchronously = false)
    {
        var slots = DetachAllSlots();
        if (slots.Count == 0) return;

        foreach (var slot in slots)
        {
            SendStopSignal(slot);
        }

        if (waitSynchronously)
        {
            var tasks = slots.Select(s => s.ExitTask).ToArray();
            if (!Task.WaitAll(tasks, VisitorGracefulStopTimeoutMs))
            {
                foreach (var slot in slots)
                {
                    if (!slot.ExitTask.IsCompleted)
                    {
                        ForceKillSlotSafe(slot);
                    }
                }
                try { Task.WaitAll(tasks, 1000); } catch { }
            }
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.WhenAll(slots.Select(async slot =>
                {
                    var completed = await Task.WhenAny(slot.ExitTask, Task.Delay(VisitorGracefulStopTimeoutMs)).ConfigureAwait(false);
                    if (!ReferenceEquals(completed, slot.ExitTask))
                    {
                        ForceKillSlotSafe(slot);
                    }
                })).ConfigureAwait(false);
            }
            catch { }
        });
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopAllVisitors(waitSynchronously: true);
        _jobObject.Dispose();
    }
}
