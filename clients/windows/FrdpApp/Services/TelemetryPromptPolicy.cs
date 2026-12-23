namespace FrdpApp.Services;

/// <summary>
/// Result of evaluating whether to display the startup troubleshooting-mode prompt.
/// </summary>
public readonly record struct TelemetryPromptDecision(
    bool ShouldPrompt,
    bool IsVersionUpgrade,
    bool ShouldRecordVersion,
    string NormalizedCurrentVersion);

/// <summary>
/// Encapsulates first-install / post-upgrade troubleshooting-mode prompt rules:
/// - When troubleshooting mode is already enabled, never prompt again (silently record the current version).
/// - When troubleshooting mode is disabled, prompt once on first install or after upgrading to a new version.
/// </summary>
public static class TelemetryPromptPolicy
{
    public static TelemetryPromptDecision Evaluate(
        bool telemetryUploadEnabled,
        string? lastPromptedVersion,
        string? currentVersion)
    {
        string current = (currentVersion ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(current))
        {
            return new TelemetryPromptDecision(
                ShouldPrompt: false,
                IsVersionUpgrade: false,
                ShouldRecordVersion: false,
                NormalizedCurrentVersion: string.Empty);
        }

        string previous = (lastPromptedVersion ?? string.Empty).Trim();
        bool sameVersion = string.Equals(previous, current, StringComparison.OrdinalIgnoreCase);

        if (telemetryUploadEnabled)
        {
            return new TelemetryPromptDecision(
                ShouldPrompt: false,
                IsVersionUpgrade: !sameVersion && !string.IsNullOrEmpty(previous),
                ShouldRecordVersion: !sameVersion,
                NormalizedCurrentVersion: current);
        }

        if (sameVersion)
        {
            return new TelemetryPromptDecision(
                ShouldPrompt: false,
                IsVersionUpgrade: false,
                ShouldRecordVersion: false,
                NormalizedCurrentVersion: current);
        }

        return new TelemetryPromptDecision(
            ShouldPrompt: true,
            IsVersionUpgrade: !string.IsNullOrEmpty(previous),
            ShouldRecordVersion: false,
            NormalizedCurrentVersion: current);
    }
}
