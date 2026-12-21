using System.Collections;
using System.Runtime.InteropServices;
using DigitalGulag.Contracts;
using Microsoft.Extensions.Logging;

namespace DigitalGulag.Service.NetworkControl;

/// <summary>
/// Abstraction over the Windows Firewall backend to keep network policy logic testable.
/// </summary>
public interface INetworkFirewallBackend
{
    bool GetDefaultOutboundBlocked();
    IReadOnlyList<AppliedFirewallRuleInfo> GetManagedRules();
    void SyncRules(IReadOnlyList<AppliedFirewallRuleInfo> desiredRules, bool setDefaultOutboundBlocked);
    void ClearManagedRules(bool restoreDefaultOutboundBlocked);
}

/// <summary>
/// Windows Firewall COM API backend (HNetCfg.FwPolicy2 / HNetCfg.FWRule).
/// Only creates, modifies, or deletes rules prefixed with "DigitalGulag_" (Grouping "DigitalGulag")
/// so OS and third-party firewall rules are never touched.
/// </summary>
public sealed class WindowsFirewallBackend : INetworkFirewallBackend
{
    public const string RulePrefix = "DigitalGulag_";
    public const string RuleGrouping = "DigitalGulag";

    private const int NetFwProfile2Domain = 1;
    private const int NetFwProfile2Private = 2;
    private const int NetFwProfile2Public = 4;
    private const int NetFwProfile2All = 0x7FFFFFFF;

    private const int NetFwRuleDirIn = 1;
    private const int NetFwRuleDirOut = 2;

    private const int NetFwActionBlock = 0;
    private const int NetFwActionAllow = 1;

    private const int NetFwIpProtocolTcp = 6;
    private const int NetFwIpProtocolUdp = 17;
    private const int NetFwIpProtocolIcmpV4 = 1;
    private const int NetFwIpProtocolIcmpV6 = 58;
    private const int NetFwIpProtocolAny = 256;

    private static readonly int[] IndividualProfiles = [NetFwProfile2Domain, NetFwProfile2Private, NetFwProfile2Public];

    private readonly ILogger<WindowsFirewallBackend> _logger;

    public WindowsFirewallBackend(ILogger<WindowsFirewallBackend> logger)
    {
        _logger = logger;
    }

    public bool GetDefaultOutboundBlocked()
    {
        dynamic? policy = null;
        try
        {
            policy = CreateFwPolicy();
            foreach (var profile in IndividualProfiles)
            {
                int action = policy.DefaultOutboundAction[profile];
                if (action == NetFwActionBlock)
                {
                    return true;
                }
            }
            return false;
        }
        finally
        {
            ReleaseComObject(policy);
        }
    }

    public IReadOnlyList<AppliedFirewallRuleInfo> GetManagedRules()
    {
        dynamic? policy = null;
        dynamic? rules = null;
        try
        {
            policy = CreateFwPolicy();
            rules = policy.Rules;
            var result = new List<AppliedFirewallRuleInfo>();

            foreach (var item in (IEnumerable)rules)
            {
                dynamic rule = item;
                try
                {
                    string? name = rule.Name;
                    string? grouping = rule.Grouping;
                    if (!IsManagedRule(name, grouping))
                    {
                        continue;
                    }

                    result.Add(new AppliedFirewallRuleInfo
                    {
                        Name = name ?? string.Empty,
                        Description = rule.Description,
                        Action = ((int)rule.Action) == NetFwActionAllow ? NetworkRuleAction.Allow : NetworkRuleAction.Block,
                        Direction = ((int)rule.Direction) == NetFwRuleDirIn ? NetworkDirection.Inbound : NetworkDirection.Outbound,
                        Protocol = FromFwProtocol((int)rule.Protocol),
                        LocalAddresses = NullIfWildcard(rule.LocalAddresses as string),
                        RemoteAddresses = NullIfWildcard(rule.RemoteAddresses as string),
                        LocalPorts = NullIfWildcard(rule.LocalPorts as string),
                        RemotePorts = NullIfWildcard(rule.RemotePorts as string),
                        ApplicationPath = rule.ApplicationName as string,
                        Enabled = (bool)rule.Enabled
                    });
                }
                finally
                {
                    ReleaseComObject(rule);
                }
            }

            return result;
        }
        finally
        {
            ReleaseComObject(rules);
            ReleaseComObject(policy);
        }
    }

    public void SyncRules(IReadOnlyList<AppliedFirewallRuleInfo> desiredRules, bool setDefaultOutboundBlocked)
    {
        dynamic? policy = null;
        dynamic? rules = null;
        try
        {
            policy = CreateFwPolicy();
            rules = policy.Rules;

            var existingManagedNames = new List<string>();
            foreach (var item in (IEnumerable)rules)
            {
                dynamic existing = item;
                try
                {
                    string? name = existing.Name;
                    string? grouping = existing.Grouping;
                    if (IsManagedRule(name, grouping) && !string.IsNullOrEmpty(name))
                    {
                        existingManagedNames.Add(name);
                    }
                }
                finally
                {
                    ReleaseComObject(existing);
                }
            }

            var desiredByName = desiredRules
                .GroupBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Last(), StringComparer.OrdinalIgnoreCase);

            // Remove stale or replaced managed rules (exact name match avoids duplicates).
            foreach (var oldName in existingManagedNames.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                rules.Remove(oldName);
            }

            foreach (var desired in desiredByName.Values)
            {
                dynamic fwRule = CreateFwRule();
                try
                {
                    fwRule.Name = desired.Name;
                    fwRule.Description = desired.Description ?? string.Empty;
                    fwRule.Grouping = RuleGrouping;
                    fwRule.Profiles = NetFwProfile2All;
                    fwRule.Enabled = desired.Enabled;
                    fwRule.Action = desired.Action == NetworkRuleAction.Allow ? NetFwActionAllow : NetFwActionBlock;
                    fwRule.Direction = desired.Direction == NetworkDirection.Inbound ? NetFwRuleDirIn : NetFwRuleDirOut;
                    fwRule.Protocol = ToFwProtocol(desired.Protocol);

                    if (!string.IsNullOrWhiteSpace(desired.LocalAddresses))
                    {
                        fwRule.LocalAddresses = desired.LocalAddresses;
                    }

                    if (!string.IsNullOrWhiteSpace(desired.RemoteAddresses))
                    {
                        fwRule.RemoteAddresses = desired.RemoteAddresses;
                    }

                    if (desired.Protocol is NetworkProtocol.Tcp or NetworkProtocol.Udp)
                    {
                        if (!string.IsNullOrWhiteSpace(desired.LocalPorts))
                        {
                            fwRule.LocalPorts = desired.LocalPorts;
                        }

                        if (!string.IsNullOrWhiteSpace(desired.RemotePorts))
                        {
                            fwRule.RemotePorts = desired.RemotePorts;
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(desired.ApplicationPath))
                    {
                        fwRule.ApplicationName = desired.ApplicationPath;
                    }

                    rules.Add(fwRule);
                }
                finally
                {
                    ReleaseComObject(fwRule);
                }
            }

            var targetAction = setDefaultOutboundBlocked ? NetFwActionBlock : NetFwActionAllow;
            foreach (var profile in IndividualProfiles)
            {
                policy.DefaultOutboundAction[profile] = targetAction;
            }

            _logger.LogInformation("Synced {Count} Windows Firewall rules (defaultOutboundBlocked={Blocked}).",
                desiredByName.Count, setDefaultOutboundBlocked);
        }
        finally
        {
            ReleaseComObject(rules);
            ReleaseComObject(policy);
        }
    }

    public void ClearManagedRules(bool restoreDefaultOutboundBlocked)
    {
        SyncRules([], restoreDefaultOutboundBlocked);
    }

    private static bool IsManagedRule(string? name, string? grouping) =>
        (!string.IsNullOrEmpty(name) && name.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase)) ||
        string.Equals(grouping, RuleGrouping, StringComparison.OrdinalIgnoreCase);

    private static int ToFwProtocol(NetworkProtocol protocol) => protocol switch
    {
        NetworkProtocol.Tcp => NetFwIpProtocolTcp,
        NetworkProtocol.Udp => NetFwIpProtocolUdp,
        NetworkProtocol.IcmpV4 => NetFwIpProtocolIcmpV4,
        NetworkProtocol.IcmpV6 => NetFwIpProtocolIcmpV6,
        _ => NetFwIpProtocolAny
    };

    private static NetworkProtocol FromFwProtocol(int protocol) => protocol switch
    {
        NetFwIpProtocolTcp => NetworkProtocol.Tcp,
        NetFwIpProtocolUdp => NetworkProtocol.Udp,
        NetFwIpProtocolIcmpV4 => NetworkProtocol.IcmpV4,
        NetFwIpProtocolIcmpV6 => NetworkProtocol.IcmpV6,
        _ => NetworkProtocol.Any
    };

    private static string? NullIfWildcard(string? value) =>
        string.IsNullOrWhiteSpace(value) || value == "*" ? null : value;

    private static dynamic CreateFwPolicy()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        return Activator.CreateInstance(type)!;
    }

    private static dynamic CreateFwRule()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!;
        return Activator.CreateInstance(type)!;
    }

    private static void ReleaseComObject(object? obj)
    {
        if (obj is not null && Marshal.IsComObject(obj))
        {
            try { Marshal.ReleaseComObject(obj); } catch { }
        }
    }
}
