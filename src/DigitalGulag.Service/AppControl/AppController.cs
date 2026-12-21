using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DigitalGulag.Contracts;
using DigitalGulag.Service.Configuration;
using DigitalGulag.Service.Validation;
using Microsoft.Extensions.Logging;

namespace DigitalGulag.Service.AppControl;

/// <summary>
/// Evaluates and enforces application launch policies using WMI/WQL process events.
/// Limitation: WMI __InstanceCreationEvent detects a process after creation and terminates
/// disallowed processes immediately after detection; it cannot block execution pre-launch.
/// </summary>
public sealed class AppController : IDisposable
{
    private readonly ServiceOptions _options;
    private readonly ILogger<AppController> _logger;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<IReadOnlyList<RunningProcessEntry>> _processEnumerator;
    private readonly Func<int, bool> _processKiller;
    private readonly object _stateLock = new();
    private readonly int _selfPid = Environment.ProcessId;
    private readonly string? _selfPath = TryGetSelfPath();
    private readonly HashSet<string> _protectedNames;
    private readonly HashSet<string> _whitelistExceptions;

    private readonly ConcurrentDictionary<string, CachedFileMetadata> _fileCache = new(StringComparer.OrdinalIgnoreCase);

    private AppPolicyMode _mode = AppPolicyMode.Unrestricted;
    private bool _auditOnly;
    private Dictionary<Guid, AppRule> _rules = [];
    private AppPolicySnapshot? _previousSnapshot;
    private DateTimeOffset _lastUpdatedAt = DateTimeOffset.UtcNow;
    private long _blockedEventsCount;

    private ManagementEventWatcher? _startWatcher;
    private ManagementEventWatcher? _stopWatcher;
    private bool _isWatcherRunning;
    private bool _disposed;

    public event EventHandler<ProcessEventArgs>? ProcessStarted;
    public event EventHandler<ProcessEventArgs>? ProcessExited;
    public event EventHandler<AppBlockedEventArgs>? AppBlocked;

    public readonly record struct RunningProcessEntry(int ProcessId, string Name, string? ExecutablePath);

    private readonly record struct CachedFileMetadata(
        long LastWriteUtcTicks,
        long Length,
        string? Sha256,
        string? Publisher);

    public AppController(
        ServiceOptions options,
        ILogger<AppController> logger,
        Func<DateTimeOffset>? clock = null,
        Func<IReadOnlyList<RunningProcessEntry>>? processEnumerator = null,
        Func<int, bool>? processKiller = null)
    {
        _options = options;
        _logger = logger;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _processEnumerator = processEnumerator ?? DefaultEnumerateProcesses;
        _processKiller = processKiller ?? DefaultKillProcess;

        _protectedNames = new HashSet<string>(
            options.ProtectedProcessNames.Select(NormalizeProcessName),
            StringComparer.OrdinalIgnoreCase);

        _whitelistExceptions = new HashSet<string>(
            options.WhitelistSystemExceptions.Select(NormalizeProcessName),
            StringComparer.OrdinalIgnoreCase);
    }

    public bool IsWatcherRunning
    {
        get { lock (_stateLock) return _isWatcherRunning; }
    }

    /// <summary>
    /// Starts WQL event watchers for Win32_Process creation and deletion.
    /// </summary>
    public void StartWatchers()
    {
        lock (_stateLock)
        {
            if (_disposed || _isWatcherRunning)
            {
                return;
            }

            var pollSeconds = Math.Max(1, _options.WmiPollIntervalSeconds);
            try
            {
                var startQuery = new WqlEventQuery(
                    $"SELECT * FROM __InstanceCreationEvent WITHIN {pollSeconds} WHERE TargetInstance ISA 'Win32_Process'");
                _startWatcher = new ManagementEventWatcher(startQuery);
                _startWatcher.EventArrived += OnProcessCreated;
                _startWatcher.Start();

                var stopQuery = new WqlEventQuery(
                    $"SELECT * FROM __InstanceDeletionEvent WITHIN {pollSeconds} WHERE TargetInstance ISA 'Win32_Process'");
                _stopWatcher = new ManagementEventWatcher(stopQuery);
                _stopWatcher.EventArrived += OnProcessDeleted;
                _stopWatcher.Start();

                _isWatcherRunning = true;
                _logger.LogInformation("WMI/WQL process watchers started (poll interval: {Seconds}s).", pollSeconds);
            }
            catch (Exception ex)
            {
                StopWatchersCore();
                _logger.LogWarning(ex, "Failed to start WMI/WQL process watchers. Process event enforcement is degraded.");
            }
        }
    }

    public void StopWatchers()
    {
        lock (_stateLock)
        {
            StopWatchersCore();
        }
    }

    private void StopWatchersCore()
    {
        if (_startWatcher is not null)
        {
            try
            {
                _startWatcher.EventArrived -= OnProcessCreated;
                _startWatcher.Stop();
            }
            catch { /* Ignore watcher stop race */ }
            _startWatcher.Dispose();
            _startWatcher = null;
        }

        if (_stopWatcher is not null)
        {
            try
            {
                _stopWatcher.EventArrived -= OnProcessDeleted;
                _stopWatcher.Stop();
            }
            catch { /* Ignore watcher stop race */ }
            _stopWatcher.Dispose();
            _stopWatcher = null;
        }

        _isWatcherRunning = false;
    }

    public AppPolicySnapshot GetSnapshot()
    {
        lock (_stateLock)
        {
            return CloneSnapshotCore();
        }
    }

    public AppPolicyState GetState()
    {
        var now = _clock();
        lock (_stateLock)
        {
            var activeRules = _rules.Values
                .Where(r => IsRuleActive(r, now))
                .OrderByDescending(r => r.Priority)
                .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .Select(CloneRule)
                .ToList();

            return new AppPolicyState
            {
                Mode = _mode,
                AuditOnly = _auditOnly,
                IsWatcherRunning = _isWatcherRunning,
                CanRollback = _previousSnapshot is not null,
                TotalRuleCount = _rules.Count,
                ActiveRuleCount = activeRules.Count,
                BlockedEventsCount = Interlocked.Read(ref _blockedEventsCount),
                LastUpdatedAt = _lastUpdatedAt,
                ActiveRules = activeRules
            };
        }
    }

    public IReadOnlyList<AppRule> GetRules()
    {
        lock (_stateLock)
        {
            return _rules.Values
                .OrderByDescending(r => r.Priority)
                .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .Select(CloneRule)
                .ToList();
        }
    }

    public bool IsProtectedProcess(int? processId, string? processName, string? executablePath)
    {
        if (processId.HasValue && processId.Value == _selfPid)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(processName))
        {
            var normalized = NormalizeProcessName(processName);
            if (_protectedNames.Contains(normalized))
            {
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            if (_selfPath is not null && string.Equals(NormalizePath(executablePath), _selfPath, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var fileName = NormalizeProcessName(Path.GetFileName(executablePath));
            if (_protectedNames.Contains(fileName))
            {
                return true;
            }
        }

        return false;
    }

    public OperationResult<Guid> UpsertRule(AppRule rule)
    {
        var errors = RuleValidator.ValidateAppRule(rule);
        if (errors.Count > 0)
        {
            return OperationResult<Guid>.Fail(ErrorCodes.ValidationFailed, "App rule validation failed.", errors);
        }

        var copy = CloneRule(rule);
        if (copy.Id == Guid.Empty)
        {
            copy.Id = Guid.NewGuid();
        }

        lock (_stateLock)
        {
            var previous = CloneSnapshotCore();
            _previousSnapshot = previous;
            _rules[copy.Id] = copy;
            _lastUpdatedAt = _clock();

            try
            {
                EnforceRunningProcessesCore();
                return OperationResult<Guid>.Ok(copy.Id, "App rule saved and applied.");
            }
            catch (Exception ex)
            {
                RestoreSnapshotCore(previous);
                _logger.LogError(ex, "Failed to apply app rule {RuleId}; rolled back.", copy.Id);
                return OperationResult<Guid>.Fail(ErrorCodes.ApplyFailed, $"Failed to apply rule, rolled back: {ex.Message}");
            }
        }
    }

    public OperationResult DeleteRule(Guid ruleId)
    {
        lock (_stateLock)
        {
            if (!_rules.ContainsKey(ruleId))
            {
                return OperationResult.Fail(ErrorCodes.NotFound, $"App rule '{ruleId}' not found.");
            }

            _previousSnapshot = CloneSnapshotCore();
            _rules.Remove(ruleId);
            _lastUpdatedAt = _clock();
            return OperationResult.Ok("App rule deleted.");
        }
    }

    public OperationResult SetRuleEnabled(Guid ruleId, bool enabled)
    {
        lock (_stateLock)
        {
            if (!_rules.TryGetValue(ruleId, out var rule))
            {
                return OperationResult.Fail(ErrorCodes.NotFound, $"App rule '{ruleId}' not found.");
            }

            var previous = CloneSnapshotCore();
            _previousSnapshot = previous;
            rule.IsEnabled = enabled;
            _lastUpdatedAt = _clock();

            try
            {
                EnforceRunningProcessesCore();
                return OperationResult.Ok(enabled ? "App rule enabled." : "App rule disabled.");
            }
            catch (Exception ex)
            {
                RestoreSnapshotCore(previous);
                _logger.LogError(ex, "Failed to toggle app rule {RuleId}; rolled back.", ruleId);
                return OperationResult.Fail(ErrorCodes.ApplyFailed, $"Failed to enforce policy, rolled back: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Merges the incoming ruleset (deduplicated by Rule.Id), switches mode, and enforces running processes.
    /// Automatically rolls back on enforcement failure.
    /// </summary>
    public OperationResult ApplyPolicy(AppPolicySnapshot policy, bool replaceExisting)
    {
        var errors = RuleValidator.ValidateAppPolicy(policy);
        if (errors.Count > 0)
        {
            return OperationResult.Fail(ErrorCodes.ValidationFailed, "App policy validation failed.", errors);
        }

        lock (_stateLock)
        {
            var previous = CloneSnapshotCore();
            _previousSnapshot = previous;

            try
            {
                _mode = policy.Mode;
                _auditOnly = policy.AuditOnly;

                if (replaceExisting)
                {
                    _rules = new Dictionary<Guid, AppRule>();
                }

                foreach (var incoming in policy.Rules)
                {
                    var clone = CloneRule(incoming);
                    if (clone.Id == Guid.Empty)
                    {
                        clone.Id = Guid.NewGuid();
                    }
                    _rules[clone.Id] = clone;
                }

                _lastUpdatedAt = _clock();
                EnforceRunningProcessesCore();
                return OperationResult.Ok(replaceExisting ? "App policy replaced." : "App policy applied.");
            }
            catch (Exception ex)
            {
                RestoreSnapshotCore(previous);
                _logger.LogError(ex, "Failed to apply app policy; rolled back to previous state.");
                return OperationResult.Fail(ErrorCodes.ApplyFailed, $"Failed to apply app policy, rolled back: {ex.Message}");
            }
        }
    }

    public OperationResult Rollback()
    {
        lock (_stateLock)
        {
            if (_previousSnapshot is null)
            {
                return OperationResult.Fail(ErrorCodes.RollbackUnavailable, "No previous app policy snapshot available.");
            }

            var target = _previousSnapshot;
            _previousSnapshot = null;
            RestoreSnapshotCore(target);
            _lastUpdatedAt = _clock();
            _logger.LogInformation("App policy rolled back to mode {Mode} with {Count} rules.", _mode, _rules.Count);
            return OperationResult.Ok("App policy rolled back.");
        }
    }

    public OperationResult Reset()
    {
        lock (_stateLock)
        {
            _previousSnapshot = CloneSnapshotCore();
            _mode = AppPolicyMode.Unrestricted;
            _auditOnly = false;
            _rules.Clear();
            _lastUpdatedAt = _clock();
            _logger.LogInformation("App policy reset to Unrestricted.");
            return OperationResult.Ok("App policy reset.");
        }
    }

    /// <summary>
    /// Restores persisted policy state during service startup without saving a rollback entry.
    /// </summary>
    public void LoadPersistedPolicy(AppPolicySnapshot snapshot)
    {
        lock (_stateLock)
        {
            RestoreSnapshotCore(snapshot);
            _lastUpdatedAt = _clock();
            EnforceRunningProcessesCore();
        }
    }

    /// <summary>
    /// Removes expired temporary rules locally. Returns true if state changed.
    /// </summary>
    public bool PruneExpiredRules()
    {
        var now = _clock();
        lock (_stateLock)
        {
            var expiredIds = _rules
                .Where(kvp => kvp.Value.EndsAt.HasValue && kvp.Value.EndsAt.Value <= now)
                .Select(kvp => kvp.Key)
                .ToList();

            if (expiredIds.Count == 0)
            {
                return false;
            }

            foreach (var id in expiredIds)
            {
                _logger.LogInformation("App rule {RuleId} ({Name}) expired and was removed locally.", id, _rules[id].Name);
                _rules.Remove(id);
            }

            _lastUpdatedAt = now;
            return true;
        }
    }

    public AppComplianceResult CheckCompliance(string executablePathOrName, int? processId = null)
    {
        if (string.IsNullOrWhiteSpace(executablePathOrName))
        {
            return new AppComplianceResult
            {
                IsAllowed = false,
                Reason = "Executable path or name is empty."
            };
        }

        string? fullPath = null;
        string name;
        if (Path.IsPathRooted(executablePathOrName))
        {
            fullPath = NormalizePath(executablePathOrName);
            name = Path.GetFileName(executablePathOrName);
        }
        else
        {
            name = executablePathOrName.Trim();
        }

        lock (_stateLock)
        {
            return EvaluateCore(processId, name, fullPath, _clock());
        }
    }

    private AppComplianceResult EvaluateCore(int? processId, string name, string? executablePath, DateTimeOffset now)
    {
        if (IsProtectedProcess(processId, name, executablePath))
        {
            return new AppComplianceResult
            {
                IsAllowed = true,
                IsProtectedSystemProcess = true,
                Mode = _mode,
                Reason = "Protected system or service process."
            };
        }

        if (_mode == AppPolicyMode.Unrestricted)
        {
            return new AppComplianceResult
            {
                IsAllowed = true,
                Mode = _mode,
                Reason = "Policy mode is Unrestricted."
            };
        }

        var normalizedName = NormalizeProcessName(name);
        var normalizedPath = executablePath is null ? null : NormalizePath(executablePath);
        CachedFileMetadata? fileMeta = null;

        var candidates = _rules.Values
            .Where(r => IsRuleActive(r, now))
            .OrderByDescending(r => r.Priority)
            .ThenByDescending(r => r.Action == AppRuleAction.Deny);

        foreach (var rule in candidates)
        {
            var matched = false;
            switch (rule.MatchType)
            {
                case AppMatchType.FileName:
                    matched = string.Equals(normalizedName, NormalizeProcessName(rule.MatchValue), StringComparison.OrdinalIgnoreCase);
                    break;

                case AppMatchType.FullPath:
                    matched = normalizedPath is not null &&
                              string.Equals(normalizedPath, NormalizePath(rule.MatchValue), StringComparison.OrdinalIgnoreCase);
                    break;

                case AppMatchType.Sha256:
                    if (normalizedPath is not null)
                    {
                        fileMeta ??= GetFileMetadata(normalizedPath);
                        if (fileMeta.Value.Sha256 is not null)
                        {
                            matched = string.Equals(
                                fileMeta.Value.Sha256,
                                RuleValidator.NormalizeHex(rule.MatchValue),
                                StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    break;

                case AppMatchType.Publisher:
                    if (normalizedPath is not null)
                    {
                        fileMeta ??= GetFileMetadata(normalizedPath);
                        if (fileMeta.Value.Publisher is not null)
                        {
                            matched = fileMeta.Value.Publisher.Contains(rule.MatchValue.Trim(), StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    break;
            }

            if (matched)
            {
                var allowed = rule.Action == AppRuleAction.Allow;
                return new AppComplianceResult
                {
                    IsAllowed = allowed,
                    Mode = _mode,
                    MatchedRuleId = rule.Id,
                    MatchedRuleName = rule.Name,
                    Reason = allowed
                        ? $"Allowed by rule '{rule.Name}'."
                        : $"Blocked by rule '{rule.Name}' ({rule.MatchType}: {rule.MatchValue})."
                };
            }
        }

        if (_mode == AppPolicyMode.Whitelist)
        {
            if (_whitelistExceptions.Contains(normalizedName))
            {
                return new AppComplianceResult
                {
                    IsAllowed = true,
                    IsProtectedSystemProcess = true,
                    Mode = _mode,
                    Reason = "Allowed by Whitelist system exception."
                };
            }

            return new AppComplianceResult
            {
                IsAllowed = false,
                Mode = _mode,
                Reason = $"Blocked by Whitelist policy: '{name}' is not explicitly allowed."
            };
        }

        return new AppComplianceResult
        {
            IsAllowed = true,
            Mode = _mode,
            Reason = $"No blocking rule matched in {_mode} mode."
        };
    }

    private void EnforceRunningProcessesCore()
    {
        if (_mode == AppPolicyMode.Unrestricted)
        {
            return;
        }

        var now = _clock();
        var processes = _processEnumerator();
        var blockedNotifications = new List<AppBlockedEventArgs>();

        foreach (var proc in processes)
        {
            var compliance = EvaluateCore(proc.ProcessId, proc.Name, proc.ExecutablePath, now);
            if (compliance.IsAllowed)
            {
                continue;
            }

            var terminated = false;
            if (!_auditOnly)
            {
                terminated = _processKiller(proc.ProcessId);
            }

            Interlocked.Increment(ref _blockedEventsCount);
            blockedNotifications.Add(new AppBlockedEventArgs
            {
                ProcessId = proc.ProcessId,
                Name = proc.Name,
                ExecutablePath = proc.ExecutablePath,
                RuleId = compliance.MatchedRuleId,
                RuleName = compliance.MatchedRuleName,
                Reason = compliance.Reason,
                Terminated = terminated,
                AuditOnly = _auditOnly,
                Timestamp = now
            });
        }

        foreach (var evt in blockedNotifications)
        {
            _logger.LogWarning(
                "App policy violation for {Name} (PID {Pid}): {Reason}. AuditOnly={AuditOnly}, Terminated={Terminated}",
                evt.Name, evt.ProcessId, evt.Reason, evt.AuditOnly, evt.Terminated);
            AppBlocked?.Invoke(this, evt);
        }
    }

    private void OnProcessCreated(object sender, EventArrivedEventArgs e)
    {
        try
        {
            if (e.NewEvent["TargetInstance"] is not ManagementBaseObject target)
            {
                return;
            }

            var pid = Convert.ToInt32(target["ProcessId"]);
            var parentPid = target["ParentProcessId"] is null ? (int?)null : Convert.ToInt32(target["ParentProcessId"]);
            var name = target["Name"]?.ToString() ?? string.Empty;
            var executablePath = target["ExecutablePath"]?.ToString();

            var now = _clock();
            ProcessStarted?.Invoke(this, new ProcessEventArgs
            {
                ProcessId = pid,
                ParentProcessId = parentPid,
                Name = name,
                ExecutablePath = executablePath,
                Timestamp = now
            });

            AppComplianceResult compliance;
            bool auditOnly;
            lock (_stateLock)
            {
                if (_mode == AppPolicyMode.Unrestricted)
                {
                    return;
                }

                auditOnly = _auditOnly;
                compliance = EvaluateCore(pid, name, executablePath, now);
            }

            if (compliance.IsAllowed)
            {
                return;
            }

            var terminated = !auditOnly && _processKiller(pid);
            Interlocked.Increment(ref _blockedEventsCount);

            var blockedEvent = new AppBlockedEventArgs
            {
                ProcessId = pid,
                Name = name,
                ExecutablePath = executablePath,
                RuleId = compliance.MatchedRuleId,
                RuleName = compliance.MatchedRuleName,
                Reason = compliance.Reason,
                Terminated = terminated,
                AuditOnly = auditOnly,
                Timestamp = now
            };

            _logger.LogWarning(
                "Blocked launched process {Name} (PID {Pid}): {Reason}. AuditOnly={AuditOnly}, Terminated={Terminated}",
                name, pid, compliance.Reason, auditOnly, terminated);

            AppBlocked?.Invoke(this, blockedEvent);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error processing WMI process creation event.");
        }
    }

    private void OnProcessDeleted(object sender, EventArrivedEventArgs e)
    {
        try
        {
            if (e.NewEvent["TargetInstance"] is not ManagementBaseObject target)
            {
                return;
            }

            var pid = Convert.ToInt32(target["ProcessId"]);
            var parentPid = target["ParentProcessId"] is null ? (int?)null : Convert.ToInt32(target["ParentProcessId"]);
            var name = target["Name"]?.ToString() ?? string.Empty;
            var executablePath = target["ExecutablePath"]?.ToString();

            ProcessExited?.Invoke(this, new ProcessEventArgs
            {
                ProcessId = pid,
                ParentProcessId = parentPid,
                Name = name,
                ExecutablePath = executablePath,
                Timestamp = _clock()
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error processing WMI process deletion event.");
        }
    }

    private CachedFileMetadata GetFileMetadata(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return default;
            }

            var ticks = info.LastWriteTimeUtc.Ticks;
            var length = info.Length;

            if (_fileCache.TryGetValue(path, out var cached) &&
                cached.LastWriteUtcTicks == ticks &&
                cached.Length == length)
            {
                return cached;
            }

            string? sha256 = null;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var hashBytes = SHA256.HashData(stream);
                sha256 = Convert.ToHexString(hashBytes);
            }

            var publisher = TryGetPublisher(path);
            var metadata = new CachedFileMetadata(ticks, length, sha256, publisher);
            _fileCache[path] = metadata;
            return metadata;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not inspect executable metadata for {Path}.", path);
            return default;
        }
    }

    private static string? TryGetPublisher(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // Authenticode PE signature inspection has no X509CertificateLoader equivalent.
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            return cert.Subject;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsRuleActive(AppRule rule, DateTimeOffset now) =>
        rule.IsEnabled &&
        (!rule.StartsAt.HasValue || rule.StartsAt.Value <= now) &&
        (!rule.EndsAt.HasValue || rule.EndsAt.Value > now);

    private AppPolicySnapshot CloneSnapshotCore() => new()
    {
        Mode = _mode,
        AuditOnly = _auditOnly,
        Rules = _rules.Values.Select(CloneRule).ToList()
    };

    private void RestoreSnapshotCore(AppPolicySnapshot snapshot)
    {
        _mode = snapshot.Mode;
        _auditOnly = snapshot.AuditOnly;
        _rules = snapshot.Rules
            .Select(CloneRule)
            .GroupBy(r => r.Id == Guid.Empty ? Guid.NewGuid() : r.Id)
            .ToDictionary(g => g.Key, g => g.Last());
    }

    public static AppRule CloneRule(AppRule rule) => new()
    {
        Id = rule.Id,
        Name = rule.Name,
        Description = rule.Description,
        Action = rule.Action,
        MatchType = rule.MatchType,
        MatchValue = rule.MatchValue,
        Priority = rule.Priority,
        StartsAt = rule.StartsAt,
        EndsAt = rule.EndsAt,
        IsEnabled = rule.IsEnabled,
        PersistAfterReboot = rule.PersistAfterReboot
    };

    public static string NormalizeProcessName(string name)
    {
        var trimmed = name.Trim();
        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed[..^4]
            : trimmed;
    }

    public static string NormalizePath(string path)
    {
        try
        {
            return Path.GetFullPath(path.Trim());
        }
        catch
        {
            return path.Trim();
        }
    }

    private static string? TryGetSelfPath()
    {
        try
        {
            var path = Environment.ProcessPath;
            return string.IsNullOrWhiteSpace(path) ? null : NormalizePath(path);
        }
        catch
        {
            return null;
        }
    }

    private static IReadOnlyList<RunningProcessEntry> DefaultEnumerateProcesses()
    {
        var result = new List<RunningProcessEntry>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT ProcessId, Name, ExecutablePath FROM Win32_Process");
            using var collection = searcher.Get();
            foreach (var obj in collection.Cast<ManagementBaseObject>())
            {
                var pid = Convert.ToInt32(obj["ProcessId"]);
                var name = obj["Name"]?.ToString() ?? string.Empty;
                var path = obj["ExecutablePath"]?.ToString();
                result.Add(new RunningProcessEntry(pid, name, path));
            }
        }
        catch
        {
            foreach (var proc in Process.GetProcesses())
            {
                using (proc)
                {
                    string? path = null;
                    try { path = proc.MainModule?.FileName; } catch { }
                    result.Add(new RunningProcessEntry(proc.Id, proc.ProcessName, path));
                }
            }
        }

        return result;
    }

    private static bool DefaultKillProcess(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            process.Kill(entireProcessTree: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            StopWatchersCore();
        }
    }
}
