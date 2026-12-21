namespace DigitalGulag.Contracts;

/// <summary>
/// Network restriction mode applied via Windows Firewall COM API.
/// </summary>
public enum NetworkPolicyMode
{
    Unrestricted = 0,
    Blacklist = 1,
    Whitelist = 2,
    Isolation = 3,
    Custom = 4
}

/// <summary>
/// Action for a network rule.
/// </summary>
public enum NetworkRuleAction
{
    Allow = 0,
    Block = 1
}

/// <summary>
/// Traffic direction covered by a network rule.
/// </summary>
public enum NetworkDirection
{
    Inbound = 0,
    Outbound = 1,
    Both = 2
}

/// <summary>
/// Network protocol covered by a network rule.
/// </summary>
public enum NetworkProtocol
{
    Any = 0,
    Tcp = 1,
    Udp = 2,
    IcmpV4 = 3,
    IcmpV6 = 4
}

/// <summary>
/// Defines a single network filtering rule.
/// </summary>
public sealed class NetworkRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public NetworkRuleAction Action { get; set; } = NetworkRuleAction.Block;
    public NetworkDirection Direction { get; set; } = NetworkDirection.Outbound;
    public NetworkProtocol Protocol { get; set; } = NetworkProtocol.Any;
    public List<string> LocalAddresses { get; set; } = [];
    public List<string> RemoteAddresses { get; set; } = [];
    public List<string> RemoteDomains { get; set; } = [];
    public string? LocalPorts { get; set; }
    public string? RemotePorts { get; set; }
    public string? ApplicationPath { get; set; }
    public int Priority { get; set; }
    public DateTimeOffset? StartsAt { get; set; }
    public DateTimeOffset? EndsAt { get; set; }
    public bool IsEnabled { get; set; } = true;
    public bool PersistAfterReboot { get; set; }
}

/// <summary>
/// Snapshot of a network policy mode and ruleset.
/// </summary>
public sealed class NetworkPolicySnapshot
{
    public NetworkPolicyMode Mode { get; set; } = NetworkPolicyMode.Unrestricted;
    public bool BlockInternet { get; set; }
    public bool BlockLocalNetwork { get; set; }
    public List<string> ControlServerEndpoints { get; set; } = [];
    public List<string> ServiceExcludedAddresses { get; set; } = [];
    public List<NetworkRule> Rules { get; set; } = [];
}

/// <summary>
/// Summary of an actual firewall rule currently managed by this service.
/// </summary>
public sealed class AppliedFirewallRuleInfo
{
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public NetworkRuleAction Action { get; set; }
    public NetworkDirection Direction { get; set; }
    public NetworkProtocol Protocol { get; set; }
    public string? LocalAddresses { get; set; }
    public string? RemoteAddresses { get; set; }
    public string? LocalPorts { get; set; }
    public string? RemotePorts { get; set; }
    public string? ApplicationPath { get; set; }
    public bool Enabled { get; set; }
}

/// <summary>
/// Effective state of the network controller.
/// </summary>
public sealed class NetworkPolicyState
{
    public NetworkPolicyMode Mode { get; set; }
    public bool BlockInternet { get; set; }
    public bool BlockLocalNetwork { get; set; }
    public bool DefaultOutboundBlocked { get; set; }
    public bool CanRollback { get; set; }
    public int TotalRuleCount { get; set; }
    public int ActiveRuleCount { get; set; }
    public DateTimeOffset LastUpdatedAt { get; set; }
    public List<NetworkRule> ActiveRules { get; set; } = [];
    public List<AppliedFirewallRuleInfo> AppliedFirewallRules { get; set; } = [];
}
