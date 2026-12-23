using FrdpApp.Models;

namespace FrdpApp.Services;

public enum UpgradeTickOutcome
{
    NoOp,
    Updated,
    DeferredBusy,
    ReadyToExecute
}

/// <summary>
/// Pure, UI-independent state machine for offline ZIP self-upgrade countdowns,
/// preset/custom duration parsing, pause/resume, modal deferral, and staging lifecycle.
/// </summary>
public sealed class UpgradeCoordinator
{
    private readonly Func<DateTime> _utcNow;

    public UpdateInspectResult? StagedUpgrade { get; private set; }
    public bool IsInspecting { get; set; }
    public bool IsCountdownActive { get; private set; }
    public bool IsPaused { get; private set; }
    public bool IsExecuting { get; private set; }
    public TimeSpan TotalDuration { get; private set; } = TimeSpan.FromMinutes(5);
    public TimeSpan Remaining { get; private set; } = TimeSpan.FromMinutes(5);
    public DateTime TargetUtc { get; private set; }

    public bool CanMutateSelection => !IsCountdownActive && !IsInspecting && !IsExecuting;

    public UpgradeCoordinator(Func<DateTime>? utcNow = null)
    {
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    public void SetStagedUpgrade(UpdateInspectResult? staged, Action<string>? cleanupPrevious = null)
    {
        if (StagedUpgrade is not null && !ReferenceEquals(StagedUpgrade, staged))
        {
            cleanupPrevious?.Invoke(StagedUpgrade.StagingDir);
        }
        StagedUpgrade = staged;
    }

    public static bool TryParseCountdownSeconds(
        string? presetTag,
        string? customMinText,
        string? customSecText,
        out int totalSeconds,
        out string error)
    {
        totalSeconds = 300;
        error = string.Empty;

        string tag = string.IsNullOrWhiteSpace(presetTag) ? "300" : presetTag.Trim();
        if (!string.Equals(tag, "custom", StringComparison.OrdinalIgnoreCase))
        {
            if (int.TryParse(tag, out int preset) && preset >= 0 && preset <= 86400)
            {
                totalSeconds = preset;
                return true;
            }
            totalSeconds = 300;
            return true;
        }

        bool okMin = int.TryParse((customMinText ?? string.Empty).Trim(), out int mins);
        bool okSec = int.TryParse((customSecText ?? string.Empty).Trim(), out int secs);
        if (!okMin || !okSec || mins < 0 || secs < 0 || secs > 59)
        {
            error = "自定义倒计时格式无效：分钟须 ≥ 0，秒须在 0–59 之间。";
            return false;
        }
        long total = (long)mins * 60 + secs;
        if (total < 3 || total > 86400)
        {
            error = "自定义倒计时总时长需在 3 秒至 24 小时（1440 分钟）之间。";
            return false;
        }
        totalSeconds = (int)total;
        return true;
    }

    public static string FormatCountdown(TimeSpan ts)
    {
        if (ts < TimeSpan.Zero) ts = TimeSpan.Zero;
        int totalSeconds = (int)Math.Ceiling(ts.TotalSeconds);
        int hours = totalSeconds / 3600;
        int mins = (totalSeconds % 3600) / 60;
        int secs = totalSeconds % 60;
        return hours > 0 ? $"{hours:D2}:{mins:D2}:{secs:D2}" : $"{mins:D2}:{secs:D2}";
    }

    public void BeginCountdown(TimeSpan duration)
    {
        TotalDuration = duration < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : duration;
        Remaining = TotalDuration;
        TargetUtc = _utcNow() + Remaining;
        IsCountdownActive = true;
        IsPaused = false;
        IsExecuting = false;
    }

    public UpgradeTickOutcome Tick(bool busyOrModalOpen)
    {
        if (!IsCountdownActive || IsPaused || IsExecuting)
        {
            return UpgradeTickOutcome.NoOp;
        }

        TimeSpan left = TargetUtc - _utcNow();
        if (left <= TimeSpan.Zero)
        {
            if (busyOrModalOpen)
            {
                Remaining = TimeSpan.FromSeconds(1);
                return UpgradeTickOutcome.DeferredBusy;
            }
            Remaining = TimeSpan.Zero;
            return UpgradeTickOutcome.ReadyToExecute;
        }

        Remaining = left;
        return UpgradeTickOutcome.Updated;
    }

    public bool Pause()
    {
        if (!IsCountdownActive || IsPaused || IsExecuting) return false;
        TimeSpan left = TargetUtc - _utcNow();
        Remaining = left > TimeSpan.FromSeconds(1) ? left : TimeSpan.FromSeconds(1);
        IsPaused = true;
        return true;
    }

    public bool Resume()
    {
        if (!IsCountdownActive || !IsPaused || IsExecuting) return false;
        IsPaused = false;
        TargetUtc = _utcNow() + Remaining;
        return true;
    }

    public bool Cancel(Action<string>? cleanupStaging = null)
    {
        if (!IsCountdownActive || IsExecuting) return false;
        IsCountdownActive = false;
        IsPaused = false;
        if (StagedUpgrade is not null)
        {
            string dir = StagedUpgrade.StagingDir;
            StagedUpgrade = null;
            cleanupStaging?.Invoke(dir);
        }
        return true;
    }

    public bool TryBeginExecution()
    {
        if (IsExecuting) return false;
        IsExecuting = true;
        return true;
    }

    public void ResetExecutionOnPreLaunchFailure()
    {
        IsExecuting = false;
    }

    public void CleanupOnWindowClosing(Action<string> cleanupStaging)
    {
        if (!IsExecuting && StagedUpgrade is not null)
        {
            string dir = StagedUpgrade.StagingDir;
            StagedUpgrade = null;
            cleanupStaging(dir);
        }
    }

    public double ComputeProgressPercent()
    {
        double totalSec = Math.Max(1.0, TotalDuration.TotalSeconds);
        return Math.Clamp((1.0 - Remaining.TotalSeconds / totalSec) * 100.0, 0.0, 100.0);
    }
}
