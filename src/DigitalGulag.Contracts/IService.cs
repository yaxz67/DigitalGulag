namespace DigitalGulag.Contracts;

/// <summary>
/// Unified StreamJsonRpc contract exposed by the DigitalGulag Windows Service.
/// Covers application launch control, process management, installed software management,
/// and Windows Firewall network policy enforcement.
/// </summary>
public interface IService
{
    /// <summary>Raised when a new process launch is detected via WMI/WQL.</summary>
    event EventHandler<ProcessEventArgs>? ProcessStarted;

    /// <summary>Raised when a process termination is detected via WMI/WQL.</summary>
    event EventHandler<ProcessEventArgs>? ProcessExited;

    /// <summary>Raised when a process violates the active application policy.</summary>
    event EventHandler<AppBlockedEventArgs>? AppBlocked;

    // --- Lifecycle & diagnostics ---

    /// <summary>Initializes policy state, WMI watchers, and local expiration timer.</summary>
    Task<OperationResult> InitializeAsync(CancellationToken cancellationToken = default);

    /// <summary>Gracefully stops watchers and background timers.</summary>
    Task<OperationResult> ShutdownAsync(CancellationToken cancellationToken = default);

    /// <summary>Returns the current runtime status of the service.</summary>
    Task<ServiceStatus> GetStatusAsync(CancellationToken cancellationToken = default);

    /// <summary>Immediately clears all restrictions managed by this service and restores firewall defaults.</summary>
    Task<OperationResult> EmergencyResetAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Synchronizes local policies with the central server.
    /// Currently throws <see cref="NotImplementedException"/> until the central server is implemented.
    /// </summary>
    Task<OperationResult> SyncWithControlServerAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Reports local enforcement status to the central server.
    /// Currently throws <see cref="NotImplementedException"/> until the central server is implemented.
    /// </summary>
    Task<OperationResult> ReportStatusToControlServerAsync(CancellationToken cancellationToken = default);

    // --- Application policy management ---

    Task<AppPolicyState> GetAppPolicyStateAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<AppRule>> GetAppRulesAsync(CancellationToken cancellationToken = default);
    Task<OperationResult<Guid>> UpsertAppRuleAsync(AppRule rule, CancellationToken cancellationToken = default);
    Task<OperationResult> DeleteAppRuleAsync(Guid ruleId, CancellationToken cancellationToken = default);
    Task<OperationResult> SetAppRuleEnabledAsync(Guid ruleId, bool enabled, CancellationToken cancellationToken = default);
    Task<OperationResult> ApplyAppPolicyAsync(AppPolicySnapshot policy, CancellationToken cancellationToken = default);
    Task<OperationResult> ReplaceAppPolicyAsync(AppPolicySnapshot policy, CancellationToken cancellationToken = default);
    Task<OperationResult<IReadOnlyList<RuleValidationError>>> ValidateAppPolicyAsync(AppPolicySnapshot policy, CancellationToken cancellationToken = default);
    Task<OperationResult> RollbackAppPolicyAsync(CancellationToken cancellationToken = default);
    Task<OperationResult> ResetAppPolicyAsync(CancellationToken cancellationToken = default);
    Task<AppComplianceResult> CheckAppComplianceAsync(string executablePathOrName, CancellationToken cancellationToken = default);

    // --- Process management ---

    Task<IReadOnlyList<ProcessInfo>> GetRunningProcessesAsync(CancellationToken cancellationToken = default);
    Task<ProcessInfo?> GetProcessInfoAsync(int processId, CancellationToken cancellationToken = default);
    Task<ProcessTreeInfo?> GetProcessTreeAsync(int processId, CancellationToken cancellationToken = default);
    Task<OperationResult<ProcessInfo>> StartProcessAsync(ProcessStartRequest request, CancellationToken cancellationToken = default);
    Task<OperationResult> TerminateProcessAsync(int processId, bool force = false, int gracefulTimeoutMs = 3000, CancellationToken cancellationToken = default);
    Task<OperationResult<int>> TerminateProcessesAsync(ProcessKillCriteria criteria, CancellationToken cancellationToken = default);
    Task<OperationResult<ProcessInfo>> RestartProcessAsync(int processId, CancellationToken cancellationToken = default);

    // --- Installed software management ---

    Task<IReadOnlyList<InstalledSoftwareInfo>> GetInstalledSoftwareAsync(CancellationToken cancellationToken = default);
    Task<InstalledSoftwareInfo?> FindInstalledSoftwareAsync(string nameQuery, CancellationToken cancellationToken = default);
    Task<OperationResult<SoftwareOperationStatus>> InstallSoftwareAsync(SoftwareInstallRequest request, CancellationToken cancellationToken = default);
    Task<OperationResult<SoftwareOperationStatus>> UninstallSoftwareAsync(string softwareNameOrId, bool silent = true, CancellationToken cancellationToken = default);
    Task<SoftwareOperationStatus?> GetSoftwareOperationStatusAsync(Guid operationId, CancellationToken cancellationToken = default);

    // --- Network policy management ---

    Task<NetworkPolicyState> GetNetworkPolicyStateAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<NetworkRule>> GetNetworkRulesAsync(CancellationToken cancellationToken = default);
    Task<OperationResult<Guid>> UpsertNetworkRuleAsync(NetworkRule rule, CancellationToken cancellationToken = default);
    Task<OperationResult> DeleteNetworkRuleAsync(Guid ruleId, CancellationToken cancellationToken = default);
    Task<OperationResult> SetNetworkRuleEnabledAsync(Guid ruleId, bool enabled, CancellationToken cancellationToken = default);
    Task<OperationResult> ApplyNetworkPolicyAsync(NetworkPolicySnapshot policy, CancellationToken cancellationToken = default);
    Task<OperationResult> ReplaceNetworkPolicyAsync(NetworkPolicySnapshot policy, CancellationToken cancellationToken = default);
    Task<OperationResult<IReadOnlyList<RuleValidationError>>> ValidateNetworkPolicyAsync(NetworkPolicySnapshot policy, CancellationToken cancellationToken = default);
    Task<OperationResult> RollbackNetworkPolicyAsync(CancellationToken cancellationToken = default);
    Task<OperationResult> ResetNetworkPolicyAsync(CancellationToken cancellationToken = default);
}
