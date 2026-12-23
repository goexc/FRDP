using FrdpApp.Services;
using Xunit;

namespace FrdpApp.Tests;

public sealed class TelemetryPromptPolicyTests
{
    [Fact]
    public void Evaluate_FirstInstallWhenDisabled_PromptsAsNonUpgrade()
    {
        var decision = TelemetryPromptPolicy.Evaluate(
            telemetryUploadEnabled: false,
            lastPromptedVersion: string.Empty,
            currentVersion: "2.5.2");

        Assert.True(decision.ShouldPrompt);
        Assert.False(decision.IsVersionUpgrade);
        Assert.False(decision.ShouldRecordVersion);
        Assert.Equal("2.5.2", decision.NormalizedCurrentVersion);
    }

    [Fact]
    public void Evaluate_VersionUpgradeWhenDisabled_PromptsAsUpgrade()
    {
        var decision = TelemetryPromptPolicy.Evaluate(
            telemetryUploadEnabled: false,
            lastPromptedVersion: "2.5.1",
            currentVersion: "2.5.2");

        Assert.True(decision.ShouldPrompt);
        Assert.True(decision.IsVersionUpgrade);
        Assert.False(decision.ShouldRecordVersion);
        Assert.Equal("2.5.2", decision.NormalizedCurrentVersion);
    }

    [Theory]
    [InlineData("2.5.2", "2.5.2")]
    [InlineData("  2.5.2  ", "2.5.2")]
    [InlineData("2.5.2-BETA", "2.5.2-beta")]
    public void Evaluate_SameVersionWhenDisabled_DoesNotPromptAgain(string lastVer, string currentVer)
    {
        var decision = TelemetryPromptPolicy.Evaluate(
            telemetryUploadEnabled: false,
            lastPromptedVersion: lastVer,
            currentVersion: currentVer);

        Assert.False(decision.ShouldPrompt);
        Assert.False(decision.ShouldRecordVersion);
    }

    [Fact]
    public void Evaluate_VersionUpgradeWhenEnabled_SkipsPromptAndRecordsNewVersion()
    {
        var decision = TelemetryPromptPolicy.Evaluate(
            telemetryUploadEnabled: true,
            lastPromptedVersion: "2.5.1",
            currentVersion: "2.5.2");

        Assert.False(decision.ShouldPrompt);
        Assert.True(decision.IsVersionUpgrade);
        Assert.True(decision.ShouldRecordVersion);
        Assert.Equal("2.5.2", decision.NormalizedCurrentVersion);
    }

    [Fact]
    public void Evaluate_FirstLaunchWhenAlreadyEnabled_SkipsPromptAndRecordsVersion()
    {
        var decision = TelemetryPromptPolicy.Evaluate(
            telemetryUploadEnabled: true,
            lastPromptedVersion: "",
            currentVersion: "2.5.2");

        Assert.False(decision.ShouldPrompt);
        Assert.False(decision.IsVersionUpgrade);
        Assert.True(decision.ShouldRecordVersion);
        Assert.Equal("2.5.2", decision.NormalizedCurrentVersion);
    }

    [Fact]
    public void Evaluate_SameVersionWhenEnabled_SkipsPromptWithoutRedundantWrite()
    {
        var decision = TelemetryPromptPolicy.Evaluate(
            telemetryUploadEnabled: true,
            lastPromptedVersion: "2.5.2",
            currentVersion: "2.5.2");

        Assert.False(decision.ShouldPrompt);
        Assert.False(decision.ShouldRecordVersion);
    }

    [Theory]
    [InlineData(false, "")]
    [InlineData(false, "   ")]
    [InlineData(true, null)]
    public void Evaluate_BlankCurrentVersion_NeverPromptsOrWrites(bool enabled, string? currentVer)
    {
        var decision = TelemetryPromptPolicy.Evaluate(enabled, "2.5.1", currentVer);

        Assert.False(decision.ShouldPrompt);
        Assert.False(decision.ShouldRecordVersion);
        Assert.Equal(string.Empty, decision.NormalizedCurrentVersion);
    }

    [Fact]
    public void Lifecycle_UpgradeWhileEnabled_ThenDisableInSameVersion_ThenUpgradeAgain()
    {
        // 1. User upgrades 2.5.1 -> 2.5.2 with troubleshooting mode ON: no prompt, silently records 2.5.2.
        var onUpgrade = TelemetryPromptPolicy.Evaluate(true, "2.5.1", "2.5.2");
        Assert.False(onUpgrade.ShouldPrompt);
        Assert.True(onUpgrade.ShouldRecordVersion);
        string recordedVersion = onUpgrade.NormalizedCurrentVersion;

        // 2. User manually disables troubleshooting mode in 2.5.2 and restarts 2.5.2: still no prompt on 2.5.2.
        var afterDisableSameVer = TelemetryPromptPolicy.Evaluate(false, recordedVersion, "2.5.2");
        Assert.False(afterDisableSameVer.ShouldPrompt);

        // 3. User later upgrades 2.5.2 -> 2.5.3 while troubleshooting mode is OFF: prompts once as upgrade.
        var nextUpgradeWhileOff = TelemetryPromptPolicy.Evaluate(false, recordedVersion, "2.5.3");
        Assert.True(nextUpgradeWhileOff.ShouldPrompt);
        Assert.True(nextUpgradeWhileOff.IsVersionUpgrade);
    }
}
