using System.Text.Json;
using DigitalGulag.Contracts;
using Microsoft.Extensions.Logging;

namespace DigitalGulag.Service.Persistence;

/// <summary>
/// On-disk persistent state saved between service restarts and OS reboots.
/// </summary>
public sealed class PersistedServiceState
{
    public AppPolicySnapshot AppPolicy { get; set; } = new();
    public NetworkPolicySnapshot NetworkPolicy { get; set; } = new();
    public bool SavedDefaultOutboundBlocked { get; set; }
    public bool HasSavedFirewallDefaults { get; set; }
    public DateTimeOffset SavedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Atomic JSON file store for persisting rules marked with <c>PersistAfterReboot</c>.
/// </summary>
public sealed class PolicyStateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly string _filePath;
    private readonly ILogger<PolicyStateStore> _logger;
    private readonly object _ioLock = new();

    public PolicyStateStore(string filePath, ILogger<PolicyStateStore> logger)
    {
        _filePath = filePath;
        _logger = logger;
    }

    /// <summary>
    /// Loads persisted policy state, filtering out non-persistent and expired rules.
    /// </summary>
    public PersistedServiceState Load(DateTimeOffset now)
    {
        lock (_ioLock)
        {
            if (!File.Exists(_filePath))
            {
                return new PersistedServiceState();
            }

            try
            {
                var json = File.ReadAllText(_filePath);
                var state = JsonSerializer.Deserialize<PersistedServiceState>(json, JsonOptions) ?? new PersistedServiceState();

                state.AppPolicy.Rules = state.AppPolicy.Rules
                    .Where(r => r.PersistAfterReboot && (!r.EndsAt.HasValue || r.EndsAt.Value > now))
                    .ToList();

                state.NetworkPolicy.Rules = state.NetworkPolicy.Rules
                    .Where(r => r.PersistAfterReboot && (!r.EndsAt.HasValue || r.EndsAt.Value > now))
                    .ToList();

                // If no persistent app rules survive and mode wasn't Whitelist, keep mode intact;
                // callers re-apply the loaded snapshots directly.
                return state;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to load persisted state from {Path}; starting with empty state.", _filePath);
                return new PersistedServiceState();
            }
        }
    }

    /// <summary>
    /// Persists only rules marked with <c>PersistAfterReboot</c> using an atomic temp-file swap.
    /// </summary>
    public void Save(AppPolicySnapshot appPolicy, NetworkPolicySnapshot networkPolicy, bool hasSavedDefaults, bool savedDefaultOutboundBlocked)
    {
        var persistentState = new PersistedServiceState
        {
            AppPolicy = new AppPolicySnapshot
            {
                Mode = appPolicy.Mode,
                AuditOnly = appPolicy.AuditOnly,
                Rules = appPolicy.Rules.Where(r => r.PersistAfterReboot).ToList()
            },
            NetworkPolicy = new NetworkPolicySnapshot
            {
                Mode = networkPolicy.Mode,
                BlockInternet = networkPolicy.BlockInternet,
                BlockLocalNetwork = networkPolicy.BlockLocalNetwork,
                ControlServerEndpoints = networkPolicy.ControlServerEndpoints.ToList(),
                ServiceExcludedAddresses = networkPolicy.ServiceExcludedAddresses.ToList(),
                Rules = networkPolicy.Rules.Where(r => r.PersistAfterReboot).ToList()
            },
            HasSavedFirewallDefaults = hasSavedDefaults,
            SavedDefaultOutboundBlocked = savedDefaultOutboundBlocked,
            SavedAt = DateTimeOffset.UtcNow
        };

        lock (_ioLock)
        {
            var directory = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var tempPath = _filePath + ".tmp";
            var json = JsonSerializer.Serialize(persistentState, JsonOptions);
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, _filePath, overwrite: true);
        }
    }

    public void Clear()
    {
        lock (_ioLock)
        {
            if (File.Exists(_filePath))
            {
                File.Delete(_filePath);
            }
        }
    }
}
