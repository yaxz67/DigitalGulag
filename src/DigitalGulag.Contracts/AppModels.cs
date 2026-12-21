namespace DigitalGulag.Contracts;

/// <summary>
/// Application launch policy enforcement mode.
/// </summary>
public enum AppPolicyMode
{
    Unrestricted = 0,
    Blacklist = 1,
    Whitelist = 2,
    Custom = 3
}

/// <summary>
/// Action applied when an application rule matches.
/// </summary>
public enum AppRuleAction
{
    Allow = 0,
    Deny = 1
}

/// <summary>
/// Criterion used to match a process executable against an <see cref="AppRule"/>.
/// </summary>
public enum AppMatchType
{
    FileName = 0,
    FullPath = 1,
    Sha256 = 2,
    Publisher = 3
}

/// <summary>
/// Defines a single application control rule.
/// </summary>
public sealed class AppRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public AppRuleAction Action { get; set; } = AppRuleAction.Deny;
    public AppMatchType MatchType { get; set; } = AppMatchType.FileName;
    public string MatchValue { get; set; } = string.Empty;
    public int Priority { get; set; }
    public DateTimeOffset? StartsAt { get; set; }
    public DateTimeOffset? EndsAt { get; set; }
    public bool IsEnabled { get; set; } = true;
    public bool PersistAfterReboot { get; set; }
}

/// <summary>
/// Snapshot of an application policy mode and ruleset.
/// </summary>
public sealed class AppPolicySnapshot
{
    public AppPolicyMode Mode { get; set; } = AppPolicyMode.Unrestricted;
    public bool AuditOnly { get; set; }
    public List<AppRule> Rules { get; set; } = [];
}

/// <summary>
/// Current effective state of the application controller.
/// </summary>
public sealed class AppPolicyState
{
    public AppPolicyMode Mode { get; set; }
    public bool AuditOnly { get; set; }
    public bool IsWatcherRunning { get; set; }
    public bool CanRollback { get; set; }
    public int TotalRuleCount { get; set; }
    public int ActiveRuleCount { get; set; }
    public long BlockedEventsCount { get; set; }
    public DateTimeOffset LastUpdatedAt { get; set; }
    public List<AppRule> ActiveRules { get; set; } = [];
}

/// <summary>
/// Result of evaluating an executable against the active application policy.
/// </summary>
public sealed class AppComplianceResult
{
    public bool IsAllowed { get; set; }
    public bool IsProtectedSystemProcess { get; set; }
    public AppPolicyMode Mode { get; set; }
    public Guid? MatchedRuleId { get; set; }
    public string? MatchedRuleName { get; set; }
    public string Reason { get; set; } = string.Empty;
}

/// <summary>
/// Detailed information about a running process.
/// </summary>
public sealed class ProcessInfo
{
    public int ProcessId { get; set; }
    public int? ParentProcessId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? ExecutablePath { get; set; }
    public string? CommandLine { get; set; }
    public string? User { get; set; }
    public DateTimeOffset? StartTime { get; set; }
    public int SessionId { get; set; }
    public bool IsProtected { get; set; }
    public bool IsCompliant { get; set; } = true;
    public string? NonComplianceReason { get; set; }
}

/// <summary>
/// Process hierarchy view containing a process, its parent, and its direct children.
/// </summary>
public sealed class ProcessTreeInfo
{
    public ProcessInfo Process { get; set; } = new();
    public ProcessInfo? Parent { get; set; }
    public List<ProcessInfo> Children { get; set; } = [];
}

/// <summary>
/// Request to start a process.
/// </summary>
public sealed class ProcessStartRequest
{
    public string ExecutablePath { get; set; } = string.Empty;
    public string? Arguments { get; set; }
    public string? WorkingDirectory { get; set; }
    public bool RunInInteractiveUserSession { get; set; } = true;
}

/// <summary>
/// Criteria for terminating a group of processes.
/// </summary>
public sealed class ProcessKillCriteria
{
    public string? NameContains { get; set; }
    public string? ExactFileName { get; set; }
    public string? ExecutablePathPrefix { get; set; }
    public List<int> ProcessIds { get; set; } = [];
    public bool OnlyNonCompliant { get; set; }
    public bool Force { get; set; } = true;
    public int GracefulTimeoutMs { get; set; } = 3000;
}

/// <summary>
/// Metadata about an installed Windows application discovered from the Uninstall registry keys.
/// </summary>
public sealed class InstalledSoftwareInfo
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string? Version { get; set; }
    public string? Publisher { get; set; }
    public string? InstallLocation { get; set; }
    public string? UninstallString { get; set; }
    public string? QuietUninstallString { get; set; }
    public string Scope { get; set; } = string.Empty;
}

/// <summary>
/// Request to install software from a local package (.msi or .exe).
/// </summary>
public sealed class SoftwareInstallRequest
{
    public string PackagePath { get; set; } = string.Empty;
    public string? Arguments { get; set; }
    public bool Silent { get; set; } = true;
    public int TimeoutSeconds { get; set; } = 600;
}

/// <summary>
/// Execution state of a software install or uninstall operation.
/// </summary>
public enum SoftwareOperationState
{
    Pending = 0,
    Running = 1,
    Succeeded = 2,
    Failed = 3,
    Cancelled = 4
}

/// <summary>
/// Status snapshot of a software install or uninstall operation.
/// </summary>
public sealed class SoftwareOperationStatus
{
    public Guid OperationId { get; set; }
    public string OperationType { get; set; } = string.Empty;
    public string Target { get; set; } = string.Empty;
    public SoftwareOperationState State { get; set; }
    public int? ExitCode { get; set; }
    public string? ErrorMessage { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }
}

/// <summary>
/// Event payload for process start and exit notifications.
/// </summary>
public sealed class ProcessEventArgs : EventArgs
{
    public int ProcessId { get; set; }
    public int? ParentProcessId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? ExecutablePath { get; set; }
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Event payload raised when a process violates the active application policy.
/// </summary>
public sealed class AppBlockedEventArgs : EventArgs
{
    public int ProcessId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? ExecutablePath { get; set; }
    public Guid? RuleId { get; set; }
    public string? RuleName { get; set; }
    public string Reason { get; set; } = string.Empty;
    public bool Terminated { get; set; }
    public bool AuditOnly { get; set; }
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
}
