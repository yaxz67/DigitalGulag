using System.Net;
using System.Net.Sockets;
using DigitalGulag.Contracts;
using DigitalGulag.Service.Configuration;
using DigitalGulag.Service.Validation;
using Microsoft.Extensions.Logging;

namespace DigitalGulag.Service.NetworkControl;

/// <summary>
/// Manages network filtering policies, priority/conflict resolution, DNS resolution,
/// local expiration, persistence, and automatic rollback using an <see cref="INetworkFirewallBackend"/>.
/// </summary>
public sealed class NetworkController
{
    private readonly ServiceOptions _options;
    private readonly INetworkFirewallBackend _backend;
    private readonly ILogger<NetworkController> _logger;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<string, Task<IPAddress[]>> _dnsResolver;
    private readonly object _stateLock = new();

    private NetworkPolicyMode _mode = NetworkPolicyMode.Unrestricted;
    private bool _blockInternet;
    private bool _blockLocalNetwork;
    private List<string> _controlServerEndpoints;
    private List<string> _serviceExcludedAddresses;
    private Dictionary<Guid, NetworkRule> _rules = [];
    private NetworkPolicySnapshot? _previousSnapshot;
    private bool _hasSavedFirewallDefaults;
    private bool _savedDefaultOutboundBlocked;
    private DateTimeOffset _lastUpdatedAt = DateTimeOffset.UtcNow;

    public NetworkController(
        ServiceOptions options,
        INetworkFirewallBackend backend,
        ILogger<NetworkController> logger,
        Func<DateTimeOffset>? clock = null,
        Func<string, Task<IPAddress[]>>? dnsResolver = null)
    {
        _options = options;
        _backend = backend;
        _logger = logger;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _dnsResolver = dnsResolver ?? (host => Dns.GetHostAddressesAsync(host));

        _controlServerEndpoints = options.ControlServerEndpoints.ToList();
        _serviceExcludedAddresses = options.ServiceExcludedAddresses.ToList();
    }

    public (bool HasSavedDefaults, bool SavedDefaultOutboundBlocked) GetSavedFirewallDefaults()
    {
        lock (_stateLock) return (_hasSavedFirewallDefaults, _savedDefaultOutboundBlocked);
    }

    public NetworkPolicySnapshot GetSnapshot()
    {
        lock (_stateLock) return CloneSnapshotCore();
    }

    public NetworkPolicyState GetState()
    {
        var now = _clock();
        List<AppliedFirewallRuleInfo> applied = [];
        var defaultOutboundBlocked = false;
        try
        {
            applied = _backend.GetManagedRules().ToList();
            defaultOutboundBlocked = _backend.GetDefaultOutboundBlocked();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not read live Windows Firewall state.");
        }

        lock (_stateLock)
        {
            var activeRules = _rules.Values
                .Where(r => IsRuleActive(r, now))
                .OrderByDescending(r => r.Priority)
                .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .Select(CloneRule)
                .ToList();

            return new NetworkPolicyState
            {
                Mode = _mode,
                BlockInternet = _blockInternet,
                BlockLocalNetwork = _blockLocalNetwork,
                DefaultOutboundBlocked = defaultOutboundBlocked,
                CanRollback = _previousSnapshot is not null,
                TotalRuleCount = _rules.Count,
                ActiveRuleCount = activeRules.Count,
                LastUpdatedAt = _lastUpdatedAt,
                ActiveRules = activeRules,
                AppliedFirewallRules = applied
            };
        }
    }

    public IReadOnlyList<NetworkRule> GetRules()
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

    public async Task<OperationResult<Guid>> UpsertRuleAsync(NetworkRule rule, CancellationToken cancellationToken = default)
    {
        var errors = RuleValidator.ValidateNetworkRule(rule);
        if (errors.Count > 0)
        {
            return OperationResult<Guid>.Fail(ErrorCodes.ValidationFailed, "Network rule validation failed.", errors);
        }

        var copy = CloneRule(rule);
        if (copy.Id == Guid.Empty)
        {
            copy.Id = Guid.NewGuid();
        }

        NetworkPolicySnapshot previous;
        NetworkPolicySnapshot candidate;
        lock (_stateLock)
        {
            previous = CloneSnapshotCore();
            candidate = CloneSnapshotCore();
            candidate.Rules.RemoveAll(r => r.Id == copy.Id);
            candidate.Rules.Add(copy);
        }

        var applyResult = await ApplySnapshotInternalAsync(candidate, previous, cancellationToken);
        if (!applyResult.Success)
        {
            return OperationResult<Guid>.Fail(applyResult.ErrorCode ?? ErrorCodes.FirewallError, applyResult.Message ?? "Failed to apply network rule.");
        }

        return OperationResult<Guid>.Ok(copy.Id, "Network rule saved and applied.");
    }

    public async Task<OperationResult> DeleteRuleAsync(Guid ruleId, CancellationToken cancellationToken = default)
    {
        NetworkPolicySnapshot previous;
        NetworkPolicySnapshot candidate;
        lock (_stateLock)
        {
            if (!_rules.ContainsKey(ruleId))
            {
                return OperationResult.Fail(ErrorCodes.NotFound, $"Network rule '{ruleId}' not found.");
            }

            previous = CloneSnapshotCore();
            candidate = CloneSnapshotCore();
            candidate.Rules.RemoveAll(r => r.Id == ruleId);
        }

        return await ApplySnapshotInternalAsync(candidate, previous, cancellationToken);
    }

    public async Task<OperationResult> SetRuleEnabledAsync(Guid ruleId, bool enabled, CancellationToken cancellationToken = default)
    {
        NetworkPolicySnapshot previous;
        NetworkPolicySnapshot candidate;
        lock (_stateLock)
        {
            if (!_rules.ContainsKey(ruleId))
            {
                return OperationResult.Fail(ErrorCodes.NotFound, $"Network rule '{ruleId}' not found.");
            }

            previous = CloneSnapshotCore();
            candidate = CloneSnapshotCore();
            var target = candidate.Rules.First(r => r.Id == ruleId);
            target.IsEnabled = enabled;
        }

        return await ApplySnapshotInternalAsync(candidate, previous, cancellationToken);
    }

    public async Task<OperationResult> ApplyPolicyAsync(NetworkPolicySnapshot policy, bool replaceExisting, CancellationToken cancellationToken = default)
    {
        var errors = RuleValidator.ValidateNetworkPolicy(policy);
        if (errors.Count > 0)
        {
            return OperationResult.Fail(ErrorCodes.ValidationFailed, "Network policy validation failed.", errors);
        }

        NetworkPolicySnapshot previous;
        NetworkPolicySnapshot candidate;
        lock (_stateLock)
        {
            previous = CloneSnapshotCore();
            var mergedRules = replaceExisting
                ? new Dictionary<Guid, NetworkRule>()
                : _rules.ToDictionary(kvp => kvp.Key, kvp => CloneRule(kvp.Value));

            foreach (var incoming in policy.Rules)
            {
                var clone = CloneRule(incoming);
                if (clone.Id == Guid.Empty)
                {
                    clone.Id = Guid.NewGuid();
                }
                mergedRules[clone.Id] = clone;
            }

            candidate = new NetworkPolicySnapshot
            {
                Mode = policy.Mode,
                BlockInternet = policy.BlockInternet,
                BlockLocalNetwork = policy.BlockLocalNetwork,
                ControlServerEndpoints = policy.ControlServerEndpoints.Count > 0
                    ? policy.ControlServerEndpoints.ToList()
                    : _controlServerEndpoints.ToList(),
                ServiceExcludedAddresses = policy.ServiceExcludedAddresses.Count > 0
                    ? policy.ServiceExcludedAddresses.ToList()
                    : _serviceExcludedAddresses.ToList(),
                Rules = mergedRules.Values.ToList()
            };
        }

        return await ApplySnapshotInternalAsync(candidate, previous, cancellationToken);
    }

    public async Task<OperationResult> RollbackAsync(CancellationToken cancellationToken = default)
    {
        NetworkPolicySnapshot target;
        lock (_stateLock)
        {
            if (_previousSnapshot is null)
            {
                return OperationResult.Fail(ErrorCodes.RollbackUnavailable, "No previous network policy snapshot available.");
            }
            target = _previousSnapshot;
            _previousSnapshot = null;
        }

        try
        {
            await SyncSnapshotToBackendAsync(target, cancellationToken);
            lock (_stateLock)
            {
                RestoreSnapshotCore(target);
                _lastUpdatedAt = _clock();
            }
            _logger.LogInformation("Network policy rolled back to mode {Mode}.", target.Mode);
            return OperationResult.Ok("Network policy rolled back.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to rollback network policy.");
            return OperationResult.Fail(ErrorCodes.FirewallError, $"Rollback failed: {ex.Message}");
        }
    }

    public OperationResult Reset()
    {
        try
        {
            bool restoreDefaultBlocked;
            lock (_stateLock)
            {
                _previousSnapshot = CloneSnapshotCore();
                restoreDefaultBlocked = _hasSavedFirewallDefaults && _savedDefaultOutboundBlocked;
            }

            _backend.ClearManagedRules(restoreDefaultBlocked);

            lock (_stateLock)
            {
                _mode = NetworkPolicyMode.Unrestricted;
                _blockInternet = false;
                _blockLocalNetwork = false;
                _rules.Clear();
                _hasSavedFirewallDefaults = false;
                _savedDefaultOutboundBlocked = false;
                _lastUpdatedAt = _clock();
            }

            _logger.LogInformation("Network policy reset to Unrestricted and managed firewall rules cleared.");
            return OperationResult.Ok("Network policy reset.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to reset Windows Firewall rules.");
            return OperationResult.Fail(ErrorCodes.FirewallError, ex.Message);
        }
    }

    public async Task LoadPersistedPolicyAsync(
        NetworkPolicySnapshot snapshot,
        bool hasSavedDefaults,
        bool savedDefaultOutboundBlocked,
        CancellationToken cancellationToken = default)
    {
        lock (_stateLock)
        {
            _hasSavedFirewallDefaults = hasSavedDefaults;
            _savedDefaultOutboundBlocked = savedDefaultOutboundBlocked;
            RestoreSnapshotCore(snapshot);
            _lastUpdatedAt = _clock();
        }

        if (snapshot.Mode == NetworkPolicyMode.Unrestricted &&
            !snapshot.BlockInternet &&
            !snapshot.BlockLocalNetwork &&
            snapshot.Rules.Count == 0)
        {
            return;
        }

        try
        {
            await SyncSnapshotToBackendAsync(snapshot, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to re-apply persisted network policy on startup.");
        }
    }

    public async Task<bool> PruneExpiredRulesAsync(CancellationToken cancellationToken = default)
    {
        var now = _clock();
        NetworkPolicySnapshot? updated = null;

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
                _logger.LogInformation("Network rule {RuleId} ({Name}) expired and was removed locally.", id, _rules[id].Name);
                _rules.Remove(id);
            }

            _lastUpdatedAt = now;
            updated = CloneSnapshotCore();
        }

        if (updated is not null)
        {
            try
            {
                await SyncSnapshotToBackendAsync(updated, cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to sync firewall after expiring network rules.");
            }
        }

        return true;
    }

    private async Task<OperationResult> ApplySnapshotInternalAsync(
        NetworkPolicySnapshot candidate,
        NetworkPolicySnapshot previous,
        CancellationToken cancellationToken)
    {
        try
        {
            CaptureOriginalDefaultsIfNeeded(candidate.Mode);
            await SyncSnapshotToBackendAsync(candidate, cancellationToken);

            lock (_stateLock)
            {
                _previousSnapshot = previous;
                RestoreSnapshotCore(candidate);
                _lastUpdatedAt = _clock();
            }

            return OperationResult.Ok("Network policy applied.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to apply network policy; attempting automatic rollback.");
            try
            {
                await SyncSnapshotToBackendAsync(previous, cancellationToken);
            }
            catch (Exception rollbackEx)
            {
                _logger.LogError(rollbackEx, "Automatic network policy rollback also failed.");
            }

            var code = ex is UnauthorizedAccessException ? ErrorCodes.AccessDenied : ErrorCodes.FirewallError;
            return OperationResult.Fail(code, $"Failed to apply network policy (rolled back): {ex.Message}");
        }
    }

    private void CaptureOriginalDefaultsIfNeeded(NetworkPolicyMode nextMode)
    {
        if (nextMode != NetworkPolicyMode.Whitelist)
        {
            return;
        }

        lock (_stateLock)
        {
            if (_hasSavedFirewallDefaults)
            {
                return;
            }
        }

        try
        {
            var currentBlocked = _backend.GetDefaultOutboundBlocked();
            lock (_stateLock)
            {
                if (!_hasSavedFirewallDefaults)
                {
                    _hasSavedFirewallDefaults = true;
                    _savedDefaultOutboundBlocked = currentBlocked;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not snapshot default outbound firewall action before switching to Whitelist.");
        }
    }

    private async Task SyncSnapshotToBackendAsync(NetworkPolicySnapshot snapshot, CancellationToken cancellationToken)
    {
        var now = _clock();
        var (desiredRules, defaultOutboundBlocked) = await CompileFirewallRulesAsync(snapshot, now, cancellationToken);
        _backend.SyncRules(desiredRules, defaultOutboundBlocked);
    }

    /// <summary>
    /// Compiles a high-level <see cref="NetworkPolicySnapshot"/> into concrete Windows Firewall rules.
    /// Resolves domain names via DNS, preserves control server/service exclusions, and subtracts
    /// higher-priority Allow address ranges from lower-priority Block rules because Windows Firewall
    /// evaluates Block before Allow.
    /// </summary>
    public async Task<(List<AppliedFirewallRuleInfo> Rules, bool DefaultOutboundBlocked)> CompileFirewallRulesAsync(
        NetworkPolicySnapshot snapshot,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        if (snapshot.Mode == NetworkPolicyMode.Unrestricted && !snapshot.BlockInternet && !snapshot.BlockLocalNetwork)
        {
            bool restoreDefault;
            lock (_stateLock) restoreDefault = _hasSavedFirewallDefaults && _savedDefaultOutboundBlocked;
            return ([], restoreDefault);
        }

        var compiled = new List<AppliedFirewallRuleInfo>();
        var excludedCidrs = snapshot.ControlServerEndpoints
            .Concat(snapshot.ServiceExcludedAddresses)
            .Select(IpRangeMath.ExtractAddressOrCidr)
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var activeRules = snapshot.Rules
            .Where(r => IsRuleActive(r, now))
            .OrderByDescending(r => r.Priority)
            .ThenByDescending(r => r.Action == NetworkRuleAction.Block)
            .ToList();

        // Pre-resolve remote addresses (including DNS domains) per rule.
        var resolvedRemoteByRule = new Dictionary<Guid, List<string>>();
        foreach (var rule in activeRules)
        {
            var remotes = rule.RemoteAddresses.ToList();
            foreach (var domain in rule.RemoteDomains)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var ips = await _dnsResolver(domain.Trim());
                    foreach (var ip in ips)
                    {
                        remotes.Add(ip.ToString());
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "DNS resolution failed for domain '{Domain}' in rule '{RuleName}'.", domain, rule.Name);
                }
            }

            if (rule.RemoteDomains.Count > 0 && rule.RemoteAddresses.Count == 0 && remotes.Count == 0)
            {
                // Domain did not resolve right now; skip emitting an unrestricted wildcard block!
                resolvedRemoteByRule[rule.Id] = [];
            }
            else
            {
                resolvedRemoteByRule[rule.Id] = remotes;
            }
        }

        var isWhitelist = snapshot.Mode == NetworkPolicyMode.Whitelist;
        var defaultOutboundBlocked = isWhitelist;

        if (!isWhitelist)
        {
            bool restoreDefault;
            lock (_stateLock) restoreDefault = _hasSavedFirewallDefaults && _savedDefaultOutboundBlocked;
            if (!restoreDefault)
            {
                defaultOutboundBlocked = false;
            }
        }

        // Essential service & control-server allow rules for Whitelist and Isolation.
        if (isWhitelist || snapshot.Mode == NetworkPolicyMode.Isolation || snapshot.BlockInternet || snapshot.BlockLocalNetwork)
        {
            if (isWhitelist)
            {
                AddDirectionalRule(compiled, "sys_allow_loopback", "Allow loopback traffic", NetworkRuleAction.Allow,
                    NetworkDirection.Both, NetworkProtocol.Any, null, null, null, "127.0.0.0/8,::1", null);
                AddDirectionalRule(compiled, "sys_allow_dhcp_v4", "Allow DHCPv4", NetworkRuleAction.Allow,
                    NetworkDirection.Outbound, NetworkProtocol.Udp, "68", "67", null, null, null);
                AddDirectionalRule(compiled, "sys_allow_dhcp_v6", "Allow DHCPv6", NetworkRuleAction.Allow,
                    NetworkDirection.Outbound, NetworkProtocol.Udp, "546", "547", null, null, null);
                AddDirectionalRule(compiled, "sys_allow_dns_udp", "Allow DNS (UDP)", NetworkRuleAction.Allow,
                    NetworkDirection.Outbound, NetworkProtocol.Udp, null, "53", null, null, null);
                AddDirectionalRule(compiled, "sys_allow_dns_tcp", "Allow DNS (TCP)", NetworkRuleAction.Allow,
                    NetworkDirection.Outbound, NetworkProtocol.Tcp, null, "53", null, null, null);
            }

            if (excludedCidrs.Count > 0)
            {
                var excludedList = string.Join(",", excludedCidrs);
                AddDirectionalRule(compiled, "sys_allow_exceptions", "Preserve control server and service exclusions",
                    NetworkRuleAction.Allow, NetworkDirection.Both, NetworkProtocol.Any, null, null, null, excludedList, null);
            }
        }

        // Mode-level Internet blocking (Isolation or explicit BlockInternet flag).
        if (snapshot.Mode == NetworkPolicyMode.Isolation || snapshot.BlockInternet)
        {
            var extraAllowCidrs = activeRules
                .Where(r => r.Action == NetworkRuleAction.Allow && r.RemotePorts is null && r.LocalPorts is null &&
                            r.Protocol == NetworkProtocol.Any && string.IsNullOrWhiteSpace(r.ApplicationPath))
                .SelectMany(r => resolvedRemoteByRule[r.Id])
                .Concat(excludedCidrs)
                .ToList();

            var publicV4 = IpRangeMath.ComputePublicIPv4Ranges(extraAllowCidrs);
            var publicV6 = IpRangeMath.ComputePublicIPv6Ranges(extraAllowCidrs);

            if (publicV4.Count > 0)
            {
                AddDirectionalRule(compiled, "sys_block_internet_v4", "Block internet IPv4 (preserving local & exclusions)",
                    NetworkRuleAction.Block, NetworkDirection.Both, NetworkProtocol.Any,
                    null, null, null, string.Join(",", publicV4.Select(IpRangeMath.FormatIPv4Range)), null);
            }

            if (publicV6.Count > 0)
            {
                AddDirectionalRule(compiled, "sys_block_internet_v6", "Block internet IPv6 (preserving local & exclusions)",
                    NetworkRuleAction.Block, NetworkDirection.Both, NetworkProtocol.Any,
                    null, null, null, string.Join(",", publicV6.Select(IpRangeMath.FormatIPv6Range)), null);
            }
        }

        // Explicit local network (LAN) restriction.
        if (snapshot.BlockLocalNetwork)
        {
            var localV4 = IpRangeMath.ComputeLocalIPv4Ranges(excludedCidrs);
            var localV6 = IpRangeMath.ComputeLocalIPv6Ranges(excludedCidrs);

            if (localV4.Count > 0)
            {
                AddDirectionalRule(compiled, "sys_block_lan_v4", "Block LAN IPv4 (preserving exclusions)",
                    NetworkRuleAction.Block, NetworkDirection.Both, NetworkProtocol.Any,
                    null, null, null, string.Join(",", localV4.Select(IpRangeMath.FormatIPv4Range)), null);
            }

            if (localV6.Count > 0)
            {
                AddDirectionalRule(compiled, "sys_block_lan_v6", "Block LAN IPv6 (preserving exclusions)",
                    NetworkRuleAction.Block, NetworkDirection.Both, NetworkProtocol.Any,
                    null, null, null, string.Join(",", localV6.Select(IpRangeMath.FormatIPv6Range)), null);
            }
        }

        // Emit explicit rules with priority-based Allow-over-Block address subtraction.
        var higherPriorityAllows = new List<NetworkRule>();
        foreach (var rule in activeRules)
        {
            if (rule.RemoteDomains.Count > 0 && resolvedRemoteByRule[rule.Id].Count == 0)
            {
                continue;
            }

            var remoteAddrs = resolvedRemoteByRule[rule.Id];
            if (rule.Action == NetworkRuleAction.Block)
            {
                var exclusions = new List<string>(excludedCidrs);
                foreach (var allowRule in higherPriorityAllows)
                {
                    if (allowRule.Priority > rule.Priority &&
                        RulesCanOverlap(allowRule, rule))
                    {
                        exclusions.AddRange(resolvedRemoteByRule[allowRule.Id]);
                    }
                }

                if (exclusions.Count > 0)
                {
                    var effectiveSource = remoteAddrs.Count > 0 ? remoteAddrs : ["*"];
                    var subtracted = IpRangeMath.SubtractExclusionsFromAddresses(effectiveSource, exclusions);
                    if (subtracted.Count == 0)
                    {
                        continue;
                    }
                    remoteAddrs = subtracted;
                }
            }
            else
            {
                higherPriorityAllows.Add(rule);
            }

            var localAddrSpec = rule.LocalAddresses.Count > 0 ? string.Join(",", rule.LocalAddresses) : null;
            var remoteAddrSpec = remoteAddrs.Count > 0 ? string.Join(",", remoteAddrs) : null;

            AddDirectionalRule(
                compiled,
                $"rule_{rule.Id:N}",
                $"{rule.Name} (P={rule.Priority}): {rule.Description}",
                rule.Action,
                rule.Direction,
                rule.Protocol,
                rule.LocalPorts,
                rule.RemotePorts,
                localAddrSpec,
                remoteAddrSpec,
                rule.ApplicationPath);
        }

        return (compiled, defaultOutboundBlocked);
    }

    private static bool RulesCanOverlap(NetworkRule higherAllow, NetworkRule lowerBlock)
    {
        var dirOverlap = higherAllow.Direction == NetworkDirection.Both ||
                         lowerBlock.Direction == NetworkDirection.Both ||
                         higherAllow.Direction == lowerBlock.Direction;
        if (!dirOverlap)
        {
            return false;
        }

        var protoOverlap = higherAllow.Protocol == NetworkProtocol.Any ||
                           lowerBlock.Protocol == NetworkProtocol.Any ||
                           higherAllow.Protocol == lowerBlock.Protocol;
        if (!protoOverlap)
        {
            return false;
        }

        var appOverlap = string.IsNullOrWhiteSpace(higherAllow.ApplicationPath) ||
                         string.Equals(higherAllow.ApplicationPath, lowerBlock.ApplicationPath, StringComparison.OrdinalIgnoreCase);
        if (!appOverlap)
        {
            return false;
        }

        var portsOverlap = string.IsNullOrWhiteSpace(higherAllow.RemotePorts) &&
                           string.IsNullOrWhiteSpace(higherAllow.LocalPorts);
        return portsOverlap;
    }

    private static void AddDirectionalRule(
        List<AppliedFirewallRuleInfo> list,
        string key,
        string description,
        NetworkRuleAction action,
        NetworkDirection direction,
        NetworkProtocol protocol,
        string? localPorts,
        string? remotePorts,
        string? localAddresses,
        string? remoteAddresses,
        string? appPath)
    {
        if (direction is NetworkDirection.Inbound or NetworkDirection.Both)
        {
            list.Add(new AppliedFirewallRuleInfo
            {
                Name = $"{WindowsFirewallBackend.RulePrefix}{key}_in",
                Description = description,
                Action = action,
                Direction = NetworkDirection.Inbound,
                Protocol = protocol,
                LocalPorts = localPorts,
                RemotePorts = remotePorts,
                LocalAddresses = localAddresses,
                RemoteAddresses = remoteAddresses,
                ApplicationPath = appPath,
                Enabled = true
            });
        }

        if (direction is NetworkDirection.Outbound or NetworkDirection.Both)
        {
            list.Add(new AppliedFirewallRuleInfo
            {
                Name = $"{WindowsFirewallBackend.RulePrefix}{key}_out",
                Description = description,
                Action = action,
                Direction = NetworkDirection.Outbound,
                Protocol = protocol,
                LocalPorts = localPorts,
                RemotePorts = remotePorts,
                LocalAddresses = localAddresses,
                RemoteAddresses = remoteAddresses,
                ApplicationPath = appPath,
                Enabled = true
            });
        }
    }

    private static bool IsRuleActive(NetworkRule rule, DateTimeOffset now) =>
        rule.IsEnabled &&
        (!rule.StartsAt.HasValue || rule.StartsAt.Value <= now) &&
        (!rule.EndsAt.HasValue || rule.EndsAt.Value > now);

    private NetworkPolicySnapshot CloneSnapshotCore() => new()
    {
        Mode = _mode,
        BlockInternet = _blockInternet,
        BlockLocalNetwork = _blockLocalNetwork,
        ControlServerEndpoints = _controlServerEndpoints.ToList(),
        ServiceExcludedAddresses = _serviceExcludedAddresses.ToList(),
        Rules = _rules.Values.Select(CloneRule).ToList()
    };

    private void RestoreSnapshotCore(NetworkPolicySnapshot snapshot)
    {
        _mode = snapshot.Mode;
        _blockInternet = snapshot.BlockInternet;
        _blockLocalNetwork = snapshot.BlockLocalNetwork;
        _controlServerEndpoints = snapshot.ControlServerEndpoints.ToList();
        _serviceExcludedAddresses = snapshot.ServiceExcludedAddresses.ToList();
        _rules = snapshot.Rules
            .Select(CloneRule)
            .GroupBy(r => r.Id == Guid.Empty ? Guid.NewGuid() : r.Id)
            .ToDictionary(g => g.Key, g => g.Last());
    }

    public static NetworkRule CloneRule(NetworkRule rule) => new()
    {
        Id = rule.Id,
        Name = rule.Name,
        Description = rule.Description,
        Action = rule.Action,
        Direction = rule.Direction,
        Protocol = rule.Protocol,
        LocalAddresses = rule.LocalAddresses.ToList(),
        RemoteAddresses = rule.RemoteAddresses.ToList(),
        RemoteDomains = rule.RemoteDomains.ToList(),
        LocalPorts = rule.LocalPorts,
        RemotePorts = rule.RemotePorts,
        ApplicationPath = rule.ApplicationPath,
        Priority = rule.Priority,
        StartsAt = rule.StartsAt,
        EndsAt = rule.EndsAt,
        IsEnabled = rule.IsEnabled,
        PersistAfterReboot = rule.PersistAfterReboot
    };
}
