using DigitalGulag.Contracts;
using DigitalGulag.Service.AppControl;
using DigitalGulag.Service.Configuration;
using DigitalGulag.Service.NetworkControl;
using DigitalGulag.Service.Persistence;
using DigitalGulag.Service.Server;
using DigitalGulag.Service.Validation;
using Microsoft.Extensions.Logging;

namespace DigitalGulag.Service.Services;

/// <summary>
/// Thread-safe unified implementation of <see cref="IService"/> exposed via StreamJsonRpc.
/// </summary>
public sealed class DigitalGulagService : IService, IDisposable
{
    private readonly ServiceOptions _options;
    private readonly AppController _appController;
    private readonly ProcessManager _processManager;
    private readonly SoftwareManager _softwareManager;
    private readonly NetworkController _networkController;
    private readonly PolicyStateStore _stateStore;
    private readonly IControlServerClient _controlServerClient;
    private readonly ILogger<DigitalGulagService> _logger;
    private readonly SemaphoreSlim _operationLock = new(1, 1);
    private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow;

    private CancellationTokenSource? _expirationCts;
    private Task? _expirationTask;
    private bool _initialized;
    private string? _lastError;
    private bool _disposed;

    public event EventHandler<ProcessEventArgs>? ProcessStarted;
    public event EventHandler<ProcessEventArgs>? ProcessExited;
    public event EventHandler<AppBlockedEventArgs>? AppBlocked;

    public DigitalGulagService(
        ServiceOptions options,
        AppController appController,
        ProcessManager processManager,
        SoftwareManager softwareManager,
        NetworkController networkController,
        PolicyStateStore stateStore,
        IControlServerClient controlServerClient,
        ILogger<DigitalGulagService> logger)
    {
        _options = options;
        _appController = appController;
        _processManager = processManager;
        _softwareManager = softwareManager;
        _networkController = networkController;
        _stateStore = stateStore;
        _controlServerClient = controlServerClient;
        _logger = logger;

        _appController.ProcessStarted += OnAppProcessStarted;
        _appController.ProcessExited += OnAppProcessExited;
        _appController.AppBlocked += OnAppBlocked;
    }

    // --- Lifecycle & diagnostics ---

    public async Task<OperationResult> InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            if (_initialized)
            {
                return OperationResult.Ok("Service already initialized.");
            }

            var persisted = _stateStore.Load(DateTimeOffset.UtcNow);
            _appController.LoadPersistedPolicy(persisted.AppPolicy);
            await _networkController.LoadPersistedPolicyAsync(
                persisted.NetworkPolicy,
                persisted.HasSavedFirewallDefaults,
                persisted.SavedDefaultOutboundBlocked,
                cancellationToken);

            _appController.StartWatchers();
            StartExpirationLoop();
            _initialized = true;
            _lastError = null;

            _logger.LogInformation("DigitalGulag service initialized (app mode={AppMode}, network mode={NetMode}).",
                persisted.AppPolicy.Mode, persisted.NetworkPolicy.Mode);
            return OperationResult.Ok("Service initialized.");
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
            _logger.LogError(ex, "Failed to initialize DigitalGulag service.");
            return OperationResult.Fail(ErrorCodes.InternalError, ex.Message);
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> ShutdownAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            await StopExpirationLoopAsync();
            _appController.StopWatchers();
            _initialized = false;
            _logger.LogInformation("DigitalGulag service shut down.");
            return OperationResult.Ok("Service shut down.");
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public Task<ServiceStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var appState = _appController.GetState();
        var netState = _networkController.GetState();

        var status = new ServiceStatus
        {
            IsInitialized = _initialized,
            IsAppWatcherRunning = appState.IsWatcherRunning,
            IsRunningAsAdministrator = SoftwareManager.IsRunningAsAdministrator(),
            IsControlServerConfigured = _controlServerClient.IsConfigured,
            AppPolicyMode = appState.Mode,
            ActiveAppRuleCount = appState.ActiveRuleCount,
            NetworkPolicyMode = netState.Mode,
            ActiveNetworkRuleCount = netState.ActiveRuleCount,
            StartedAt = _startedAt,
            LastError = _lastError,
            PipeName = _options.PipeName,
            Version = typeof(DigitalGulagService).Assembly.GetName().Version?.ToString() ?? "1.0.0"
        };

        return Task.FromResult(status);
    }

    public async Task<OperationResult> EmergencyResetAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var appReset = _appController.Reset();
            var netReset = _networkController.Reset();
            _stateStore.Clear();

            if (!appReset.Success || !netReset.Success)
            {
                var message = $"App reset: {appReset.Message}; Network reset: {netReset.Message}";
                _lastError = message;
                return OperationResult.Fail(ErrorCodes.InternalError, message);
            }

            _lastError = null;
            _logger.LogWarning("Emergency reset executed: all app and network restrictions cleared.");
            return OperationResult.Ok("Emergency reset completed. All managed restrictions cleared.");
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public Task<OperationResult> SyncWithControlServerAsync(CancellationToken cancellationToken = default) =>
        _controlServerClient.SyncPoliciesAsync(cancellationToken);

    public async Task<OperationResult> ReportStatusToControlServerAsync(CancellationToken cancellationToken = default)
    {
        var status = await GetStatusAsync(cancellationToken);
        return await _controlServerClient.ReportStatusAsync(status, cancellationToken);
    }

    // --- Application policy management ---

    public Task<AppPolicyState> GetAppPolicyStateAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_appController.GetState());

    public Task<IReadOnlyList<AppRule>> GetAppRulesAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_appController.GetRules());

    public async Task<OperationResult<Guid>> UpsertAppRuleAsync(AppRule rule, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _appController.UpsertRule(rule);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> DeleteAppRuleAsync(Guid ruleId, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _appController.DeleteRule(ruleId);
            if (result.Success) PersistState();
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> SetAppRuleEnabledAsync(Guid ruleId, bool enabled, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _appController.SetRuleEnabled(ruleId, enabled);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> ApplyAppPolicyAsync(AppPolicySnapshot policy, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _appController.ApplyPolicy(policy, replaceExisting: false);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> ReplaceAppPolicyAsync(AppPolicySnapshot policy, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _appController.ApplyPolicy(policy, replaceExisting: true);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public Task<OperationResult<IReadOnlyList<RuleValidationError>>> ValidateAppPolicyAsync(
        AppPolicySnapshot policy,
        CancellationToken cancellationToken = default)
    {
        IReadOnlyList<RuleValidationError> errors = RuleValidator.ValidateAppPolicy(policy);
        return Task.FromResult(errors.Count == 0
            ? OperationResult<IReadOnlyList<RuleValidationError>>.Ok(errors, "App policy is valid.")
            : OperationResult<IReadOnlyList<RuleValidationError>>.Fail(ErrorCodes.ValidationFailed, "App policy validation failed.", errors));
    }

    public async Task<OperationResult> RollbackAppPolicyAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _appController.Rollback();
            if (result.Success) PersistState();
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> ResetAppPolicyAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _appController.Reset();
            if (result.Success) PersistState();
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public Task<AppComplianceResult> CheckAppComplianceAsync(string executablePathOrName, CancellationToken cancellationToken = default) =>
        Task.FromResult(_appController.CheckCompliance(executablePathOrName));

    // --- Process management ---

    public Task<IReadOnlyList<ProcessInfo>> GetRunningProcessesAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_processManager.GetRunningProcesses());

    public Task<ProcessInfo?> GetProcessInfoAsync(int processId, CancellationToken cancellationToken = default) =>
        Task.FromResult(_processManager.GetProcessInfo(processId));

    public Task<ProcessTreeInfo?> GetProcessTreeAsync(int processId, CancellationToken cancellationToken = default) =>
        Task.FromResult(_processManager.GetProcessTree(processId));

    public Task<OperationResult<ProcessInfo>> StartProcessAsync(ProcessStartRequest request, CancellationToken cancellationToken = default) =>
        Task.FromResult(_processManager.StartProcess(request));

    public Task<OperationResult> TerminateProcessAsync(int processId, bool force = false, int gracefulTimeoutMs = 3000, CancellationToken cancellationToken = default) =>
        Task.FromResult(_processManager.TerminateProcess(processId, force, gracefulTimeoutMs));

    public Task<OperationResult<int>> TerminateProcessesAsync(ProcessKillCriteria criteria, CancellationToken cancellationToken = default) =>
        Task.FromResult(_processManager.TerminateProcesses(criteria));

    public Task<OperationResult<ProcessInfo>> RestartProcessAsync(int processId, CancellationToken cancellationToken = default) =>
        Task.FromResult(_processManager.RestartProcess(processId));

    // --- Installed software management ---

    public Task<IReadOnlyList<InstalledSoftwareInfo>> GetInstalledSoftwareAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_softwareManager.GetInstalledSoftware());

    public Task<InstalledSoftwareInfo?> FindInstalledSoftwareAsync(string nameQuery, CancellationToken cancellationToken = default) =>
        Task.FromResult(_softwareManager.FindInstalledSoftware(nameQuery));

    public Task<OperationResult<SoftwareOperationStatus>> InstallSoftwareAsync(SoftwareInstallRequest request, CancellationToken cancellationToken = default) =>
        _softwareManager.InstallAsync(request, cancellationToken);

    public Task<OperationResult<SoftwareOperationStatus>> UninstallSoftwareAsync(string softwareNameOrId, bool silent = true, CancellationToken cancellationToken = default) =>
        _softwareManager.UninstallAsync(softwareNameOrId, silent, cancellationToken);

    public Task<SoftwareOperationStatus?> GetSoftwareOperationStatusAsync(Guid operationId, CancellationToken cancellationToken = default) =>
        Task.FromResult(_softwareManager.GetOperationStatus(operationId));

    // --- Network policy management ---

    public Task<NetworkPolicyState> GetNetworkPolicyStateAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_networkController.GetState());

    public Task<IReadOnlyList<NetworkRule>> GetNetworkRulesAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(_networkController.GetRules());

    public async Task<OperationResult<Guid>> UpsertNetworkRuleAsync(NetworkRule rule, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = await _networkController.UpsertRuleAsync(rule, cancellationToken);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> DeleteNetworkRuleAsync(Guid ruleId, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = await _networkController.DeleteRuleAsync(ruleId, cancellationToken);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> SetNetworkRuleEnabledAsync(Guid ruleId, bool enabled, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = await _networkController.SetRuleEnabledAsync(ruleId, enabled, cancellationToken);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> ApplyNetworkPolicyAsync(NetworkPolicySnapshot policy, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = await _networkController.ApplyPolicyAsync(policy, replaceExisting: false, cancellationToken);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> ReplaceNetworkPolicyAsync(NetworkPolicySnapshot policy, CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = await _networkController.ApplyPolicyAsync(policy, replaceExisting: true, cancellationToken);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public Task<OperationResult<IReadOnlyList<RuleValidationError>>> ValidateNetworkPolicyAsync(
        NetworkPolicySnapshot policy,
        CancellationToken cancellationToken = default)
    {
        IReadOnlyList<RuleValidationError> errors = RuleValidator.ValidateNetworkPolicy(policy);
        return Task.FromResult(errors.Count == 0
            ? OperationResult<IReadOnlyList<RuleValidationError>>.Ok(errors, "Network policy is valid.")
            : OperationResult<IReadOnlyList<RuleValidationError>>.Fail(ErrorCodes.ValidationFailed, "Network policy validation failed.", errors));
    }

    public async Task<OperationResult> RollbackNetworkPolicyAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = await _networkController.RollbackAsync(cancellationToken);
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public async Task<OperationResult> ResetNetworkPolicyAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken);
        try
        {
            var result = _networkController.Reset();
            if (result.Success) PersistState();
            else _lastError = result.Message;
            return result;
        }
        finally
        {
            _operationLock.Release();
        }
    }

    private void StartExpirationLoop()
    {
        if (_expirationTask is not null)
        {
            return;
        }

        _expirationCts = new CancellationTokenSource();
        var token = _expirationCts.Token;
        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.ExpirationCheckIntervalSeconds));

        _expirationTask = Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(interval);
            try
            {
                while (await timer.WaitForNextTickAsync(token))
                {
                    await _operationLock.WaitAsync(token);
                    try
                    {
                        var appChanged = _appController.PruneExpiredRules();
                        var netChanged = await _networkController.PruneExpiredRulesAsync(token);
                        if (appChanged || netChanged)
                        {
                            PersistState();
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "Error during local rule expiration check.");
                    }
                    finally
                    {
                        _operationLock.Release();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Normal shutdown.
            }
        }, token);
    }

    private async Task StopExpirationLoopAsync()
    {
        if (_expirationCts is null)
        {
            return;
        }

        await _expirationCts.CancelAsync();
        if (_expirationTask is not null)
        {
            try { await _expirationTask; } catch (OperationCanceledException) { }
            _expirationTask = null;
        }

        _expirationCts.Dispose();
        _expirationCts = null;
    }

    private void PersistState()
    {
        try
        {
            var (hasDefaults, defaultBlocked) = _networkController.GetSavedFirewallDefaults();
            _stateStore.Save(_appController.GetSnapshot(), _networkController.GetSnapshot(), hasDefaults, defaultBlocked);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to persist policy state.");
        }
    }

    private void OnAppProcessStarted(object? sender, ProcessEventArgs e) => ProcessStarted?.Invoke(this, e);
    private void OnAppProcessExited(object? sender, ProcessEventArgs e) => ProcessExited?.Invoke(this, e);
    private void OnAppBlocked(object? sender, AppBlockedEventArgs e) => AppBlocked?.Invoke(this, e);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;

        _appController.ProcessStarted -= OnAppProcessStarted;
        _appController.ProcessExited -= OnAppProcessExited;
        _appController.AppBlocked -= OnAppBlocked;

        _expirationCts?.Cancel();
        _expirationCts?.Dispose();
        _operationLock.Dispose();
    }
}
