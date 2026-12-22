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

/// <summary>
/// Manages spawning frdp-engine.exe bound to a Win32 Job Object so no orphan tunnel processes ever survive exit/crash.
/// </summary>
public sealed class EngineClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly JobObject _jobObject = new();
    private Process? _activeVisitor;
    private StreamWriter? _visitorStdin;
    private readonly object _visitorLock = new();
    private bool _disposed;

    public string EnginePath { get; }

    public EngineClient()
    {
        EnginePath = ResolveEnginePath();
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
            Process.Start(new ProcessStartInfo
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

    private static string ResolveEnginePath()
    {
        string baseDir = AppContext.BaseDirectory;
        string[] candidates =
        [
            Path.Combine(baseDir, "frdp-engine.exe"),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "..", "..", "dist", "FRDP-Windows-x64", "frdp-engine.exe")),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "dist", "FRDP-Windows-x64", "frdp-engine.exe")),
        ];
        foreach (string c in candidates)
        {
            if (File.Exists(c)) return c;
        }
        return Path.Combine(baseDir, "frdp-engine.exe");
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
            string json = JsonSerializer.Serialize(stdinPayload, JsonOptions);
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

            EngineEvent? ev = null;
            try
            {
                ev = JsonSerializer.Deserialize<EngineEvent>(line, JsonOptions);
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
                untrusted = JsonSerializer.Deserialize<HostKeyUntrustedInfo>(ev.Data.Value.GetRawText(), JsonOptions);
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

    public bool IsVisitorRunning
    {
        get
        {
            lock (_visitorLock)
            {
                return _activeVisitor is not null && !_activeVisitor.HasExited;
            }
        }
    }

    public void StartVisitor(
        object visitorRequest,
        Action<EngineEvent> onEvent,
        Action<int> onExited)
    {
        StopVisitor();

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

            string jsonLine = JsonSerializer.Serialize(visitorRequest, JsonOptions).Replace("\r", "").Replace("\n", "");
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

        lock (_visitorLock)
        {
            _activeVisitor = proc;
            _visitorStdin = proc.StandardInput;
        }

        _ = Task.Run(async () =>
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
                        var ev = JsonSerializer.Deserialize<EngineEvent>(line, JsonOptions);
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
                lock (_visitorLock)
                {
                    if (ReferenceEquals(_activeVisitor, proc))
                    {
                        _activeVisitor = null;
                        _visitorStdin = null;
                    }
                }
                try { proc.Dispose(); } catch { }
            }
        });
    }

    public void SendVisitorTelemetryEvent(object telemetryEvent)
    {
        lock (_visitorLock)
        {
            if (_activeVisitor is null || _activeVisitor.HasExited || _visitorStdin is null)
            {
                return;
            }
            try
            {
                string jsonLine = JsonSerializer.Serialize(telemetryEvent, JsonOptions)
                    .Replace("\r", string.Empty)
                    .Replace("\n", string.Empty);
                _visitorStdin.WriteLine("event " + jsonLine);
                _visitorStdin.Flush();
            }
            catch { }
        }
    }

    public void StopVisitor(bool waitSynchronously = false)
    {
        Process? proc;
        StreamWriter? stdin;
        lock (_visitorLock)
        {
            proc = _activeVisitor;
            stdin = _visitorStdin;
            _activeVisitor = null;
            _visitorStdin = null;
        }

        if (proc is null) return;
        try
        {
            if (stdin is not null)
            {
                stdin.WriteLine("stop");
                stdin.Flush();
                stdin.Close();
            }
        }
        catch { }

        if (waitSynchronously)
        {
            try
            {
                if (!proc.WaitForExit(1500))
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch { }
            return;
        }

        // Wait & fallback-kill off the UI thread so Disconnect / Host switching never freezes WPF.
        // Ownership of proc.Dispose() stays exclusively with the stdout reader task's finally block.
        _ = Task.Run(async () =>
        {
            try
            {
                using var cts = new CancellationTokenSource(1500);
                await proc.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                }
                catch { }
            }
            catch { }
        });
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopVisitor(waitSynchronously: true);
        _jobObject.Dispose();
    }
}
