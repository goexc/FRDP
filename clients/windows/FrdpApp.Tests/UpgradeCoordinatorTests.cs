using FrdpApp.Models;
using FrdpApp.Services;
using Xunit;

namespace FrdpApp.Tests;

public sealed class UpgradeCoordinatorTests
{
    [Theory]
    [InlineData("300", "", "", true, 300)]
    [InlineData("3", "", "", true, 3)]
    [InlineData("custom", "2", "30", true, 150)]
    [InlineData("custom", "0", "3", true, 3)]
    [InlineData("custom", "1440", "0", true, 86400)]
    [InlineData("custom", "0", "2", false, 0)]
    [InlineData("custom", "0", "60", false, 0)]
    [InlineData("custom", "-1", "10", false, 0)]
    [InlineData("custom", "abc", "0", false, 0)]
    [InlineData("custom", "1441", "0", false, 0)]
    public void TryParseCountdownSeconds_ValidatesPresetsAndCustomBounds(
        string presetTag,
        string customMin,
        string customSec,
        bool expectedOk,
        int expectedSeconds)
    {
        bool ok = UpgradeCoordinator.TryParseCountdownSeconds(presetTag, customMin, customSec, out int actualSeconds, out string err);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedSeconds, actualSeconds);
            Assert.Equal(string.Empty, err);
        }
        else
        {
            Assert.NotEmpty(err);
        }
    }

    [Fact]
    public void FormatCountdown_FormatsMinutesHoursAndClampsNegative()
    {
        Assert.Equal("00:00", UpgradeCoordinator.FormatCountdown(TimeSpan.FromSeconds(-5)));
        Assert.Equal("00:05", UpgradeCoordinator.FormatCountdown(TimeSpan.FromSeconds(5)));
        Assert.Equal("05:00", UpgradeCoordinator.FormatCountdown(TimeSpan.FromMinutes(5)));
        Assert.Equal("01:05:09", UpgradeCoordinator.FormatCountdown(new TimeSpan(1, 5, 9)));
    }

    [Fact]
    public void CountdownLifecycle_SupportsPauseResumeModalDeferralAndCleanupGuards()
    {
        DateTime now = new(2026, 12, 23, 12, 0, 0, DateTimeKind.Utc);
        var coord = new UpgradeCoordinator(() => now);
        coord.SetStagedUpgrade(new UpdateInspectResult { StagingDir = @"C:\Temp\stage-1", EngineVersion = "2.5.0" });

        coord.BeginCountdown(TimeSpan.FromSeconds(10));
        Assert.True(coord.IsCountdownActive);
        Assert.False(coord.CanMutateSelection);

        now = now.AddSeconds(4);
        Assert.Equal(UpgradeTickOutcome.Updated, coord.Tick(busyOrModalOpen: false));
        Assert.Equal(TimeSpan.FromSeconds(6), coord.Remaining);
        Assert.InRange(coord.ComputeProgressPercent(), 39.9, 40.1);

        // Pause freezes remaining time even as clock advances.
        Assert.True(coord.Pause());
        now = now.AddSeconds(30);
        Assert.Equal(UpgradeTickOutcome.NoOp, coord.Tick(busyOrModalOpen: false));
        Assert.Equal(TimeSpan.FromSeconds(6), coord.Remaining);

        // Resume shifts targetUtc relative to resumed time.
        Assert.True(coord.Resume());
        now = now.AddSeconds(7);

        // While a modal dialog or SSH deploy is busy, execution is deferred cleanly.
        Assert.Equal(UpgradeTickOutcome.DeferredBusy, coord.Tick(busyOrModalOpen: true));
        Assert.Equal(TimeSpan.FromSeconds(1), coord.Remaining);

        // Once clear, triggers ReadyToExecute.
        Assert.Equal(UpgradeTickOutcome.ReadyToExecute, coord.Tick(busyOrModalOpen: false));
        Assert.Equal(TimeSpan.Zero, coord.Remaining);

        // Once executing, CleanupOnWindowClosing MUST NOT delete the updater's staging directory!
        Assert.True(coord.TryBeginExecution());
        var cleaned = new List<string>();
        coord.CleanupOnWindowClosing(dir => cleaned.Add(dir));
        Assert.Empty(cleaned);

        // If pre-launch failed and execution resets, Cancel cleans up staging cleanly.
        coord.ResetExecutionOnPreLaunchFailure();
        Assert.True(coord.Cancel(dir => cleaned.Add(dir)));
        Assert.Single(cleaned, @"C:\Temp\stage-1");
        Assert.Null(coord.StagedUpgrade);
    }
}
