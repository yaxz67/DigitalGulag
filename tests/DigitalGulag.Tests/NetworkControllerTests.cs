using System.Net;
using DigitalGulag.Contracts;
using DigitalGulag.Service.Configuration;
using DigitalGulag.Service.NetworkControl;
using Microsoft.Extensions.Logging.Abstractions;

namespace DigitalGulag.Tests;

public sealed class NetworkControllerTests
{
    private sealed class FakeFirewallBackend : INetworkFirewallBackend
    {
        public bool DefaultOutboundBlocked { get; set; }
        public List<AppliedFirewallRuleInfo> Rules { get; set; } = [];
        public bool ThrowOnNextSync { get; set; }
        public int SyncCount { get; private set; }

        public bool GetDefaultOutboundBlocked() => DefaultOutboundBlocked;
        public IReadOnlyList<AppliedFirewallRuleInfo> GetManagedRules() => Rules.ToList();

        public void SyncRules(IReadOnlyList<AppliedFirewallRuleInfo> desiredRules, bool setDefaultOutboundBlocked)
        {
            SyncCount++;
            if (ThrowOnNextSync)
            {
                ThrowOnNextSync = false;
                throw new InvalidOperationException("Simulated firewall COM error");
            }

            Rules = desiredRules.ToList();
            DefaultOutboundBlocked = setDefaultOutboundBlocked;
        }

        public void ClearManagedRules(bool restoreDefaultOutboundBlocked)
        {
            Rules.Clear();
            DefaultOutboundBlocked = restoreDefaultOutboundBlocked;
        }
    }

    [Fact]
    public void IpRangeMath_ComputesPublicComplementExcludingControlServer()
    {
        var ranges = IpRangeMath.ComputePublicIPv4Ranges(["1.1.1.1"]);
        var formatted = ranges.Select(IpRangeMath.FormatIPv4Range).ToList();

        // 1.1.1.1 must NOT fall inside any blocked public range.
        Assert.DoesNotContain(ranges, r =>
        {
            var target = (1u << 24) | (1u << 16) | (1u << 8) | 1u;
            return target >= r.Start && target <= r.End;
        });

        // 8.8.8.8 MUST fall inside a blocked public range.
        Assert.Contains(ranges, r =>
        {
            var target = (8u << 24) | (8u << 16) | (8u << 8) | 8u;
            return target >= r.Start && target <= r.End;
        });

        // Private 192.168.1.10 must NOT be blocked.
        Assert.DoesNotContain(ranges, r =>
        {
            var target = (192u << 24) | (168u << 16) | (1u << 8) | 10u;
            return target >= r.Start && target <= r.End;
        });

        Assert.NotEmpty(formatted);
    }

    [Fact]
    public void IpRangeMath_ComputesPublicIPv6Complement()
    {
        var ranges = IpRangeMath.ComputePublicIPv6Ranges(["2001:4860:4860::8888"]);
        var target = IpRangeMath.ToIPv6Range(IPAddress.Parse("2001:4860:4860::8888"), 128).Start;
        var loopback = IpRangeMath.ToIPv6Range(IPAddress.IPv6Loopback, 128).Start;
        var otherPublic = IpRangeMath.ToIPv6Range(IPAddress.Parse("2606:4700:4700::1111"), 128).Start;

        Assert.DoesNotContain(ranges, r => target >= r.Start && target <= r.End);
        Assert.DoesNotContain(ranges, r => loopback >= r.Start && loopback <= r.End);
        Assert.Contains(ranges, r => otherPublic >= r.Start && otherPublic <= r.End);
    }

    [Fact]
    public async Task Isolation_PreservesControlServerAndDoesNotSetDefaultOutboundBlock()
    {
        var backend = new FakeFirewallBackend();
        var controller = new NetworkController(
            new ServiceOptions { ControlServerEndpoints = ["198.51.100.10:5000"] },
            backend,
            NullLogger<NetworkController>.Instance);

        var res = await controller.ApplyPolicyAsync(new NetworkPolicySnapshot
        {
            Mode = NetworkPolicyMode.Isolation
        }, replaceExisting: true);

        Assert.True(res.Success);
        Assert.False(backend.DefaultOutboundBlocked);
        Assert.Contains(backend.Rules, r => r.Action == NetworkRuleAction.Allow && r.RemoteAddresses == "198.51.100.10");
        Assert.Contains(backend.Rules, r => r.Name.Contains("sys_block_internet_v4"));
        Assert.Contains(backend.Rules, r => r.Name.Contains("sys_block_internet_v6"));
    }

    [Fact]
    public async Task Whitelist_BlocksDefaultOutboundAndAllowsLoopbackDhcpDnsAndResetRestores()
    {
        var backend = new FakeFirewallBackend { DefaultOutboundBlocked = false };
        var controller = new NetworkController(new ServiceOptions(), backend, NullLogger<NetworkController>.Instance);

        var res = await controller.ApplyPolicyAsync(new NetworkPolicySnapshot
        {
            Mode = NetworkPolicyMode.Whitelist,
            Rules =
            [
                new NetworkRule
                {
                    Name = "Allow HTTPS",
                    Action = NetworkRuleAction.Allow,
                    Direction = NetworkDirection.Outbound,
                    Protocol = NetworkProtocol.Tcp,
                    RemotePorts = "443"
                }
            ]
        }, replaceExisting: true);

        Assert.True(res.Success);
        Assert.True(backend.DefaultOutboundBlocked);
        Assert.Contains(backend.Rules, r => r.Name.Contains("sys_allow_loopback") && r.RemoteAddresses == "127.0.0.0/8,::1");
        Assert.Contains(backend.Rules, r => r.Name.Contains("sys_allow_dhcp_v4"));
        Assert.Contains(backend.Rules, r => r.Name.Contains("sys_allow_dns_udp"));

        var reset = controller.Reset();
        Assert.True(reset.Success);
        Assert.False(backend.DefaultOutboundBlocked);
        Assert.Empty(backend.Rules);
    }

    [Fact]
    public async Task PriorityConflictResolution_SubtractsHigherPriorityAllowFromBlock()
    {
        var backend = new FakeFirewallBackend();
        var controller = new NetworkController(new ServiceOptions(), backend, NullLogger<NetworkController>.Instance);

        var res = await controller.ApplyPolicyAsync(new NetworkPolicySnapshot
        {
            Mode = NetworkPolicyMode.Custom,
            Rules =
            [
                new NetworkRule
                {
                    Name = "Block subnet",
                    Action = NetworkRuleAction.Block,
                    Direction = NetworkDirection.Outbound,
                    Protocol = NetworkProtocol.Any,
                    RemoteAddresses = ["10.0.0.0/24"],
                    Priority = 10
                },
                new NetworkRule
                {
                    Name = "Allow host",
                    Action = NetworkRuleAction.Allow,
                    Direction = NetworkDirection.Outbound,
                    Protocol = NetworkProtocol.Any,
                    RemoteAddresses = ["10.0.0.5"],
                    Priority = 100
                }
            ]
        }, replaceExisting: true);

        Assert.True(res.Success);
        var blockRule = Assert.Single(backend.Rules, r => r.Action == NetworkRuleAction.Block);
        Assert.Equal("10.0.0.0-10.0.0.4,10.0.0.6-10.0.0.255", blockRule.RemoteAddresses);
    }

    [Fact]
    public async Task DomainResolution_Deduplication_Rollback_AndExpiration_WorkCorrectly()
    {
        var now = new DateTimeOffset(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
        var backend = new FakeFirewallBackend();
        var controller = new NetworkController(
            new ServiceOptions(),
            backend,
            NullLogger<NetworkController>.Instance,
            clock: () => now,
            dnsResolver: host => Task.FromResult(
                host == "blocked.example"
                    ? new[] { IPAddress.Parse("203.0.113.5") }
                    : throw new InvalidOperationException("Unresolvable")));

        var ruleId = Guid.NewGuid();
        var policy = new NetworkPolicySnapshot
        {
            Mode = NetworkPolicyMode.Blacklist,
            Rules =
            [
                new NetworkRule
                {
                    Id = ruleId,
                    Name = "Block domain",
                    Action = NetworkRuleAction.Block,
                    Direction = NetworkDirection.Outbound,
                    RemoteDomains = ["blocked.example"],
                    EndsAt = now.AddMinutes(10)
                },
                new NetworkRule
                {
                    Name = "Unresolvable domain",
                    Action = NetworkRuleAction.Block,
                    Direction = NetworkDirection.Outbound,
                    RemoteDomains = ["missing.invalid"]
                }
            ]
        };

        Assert.True((await controller.ApplyPolicyAsync(policy, replaceExisting: true)).Success);
        Assert.True((await controller.ApplyPolicyAsync(policy, replaceExisting: false)).Success);

        // No duplicate rule created, unresolvable domain does NOT become a wildcard block.
        var applied = Assert.Single(backend.Rules);
        Assert.Equal("203.0.113.5", applied.RemoteAddresses);

        // Simulate failure -> automatic rollback restores previous policy.
        backend.ThrowOnNextSync = true;
        var failed = await controller.ApplyPolicyAsync(new NetworkPolicySnapshot
        {
            Mode = NetworkPolicyMode.Whitelist
        }, replaceExisting: true);
        Assert.False(failed.Success);
        Assert.Equal(NetworkPolicyMode.Blacklist, controller.GetState().Mode);
        Assert.Single(backend.Rules);

        // Advance time -> expired rule pruned and synced out.
        now = now.AddMinutes(11);
        Assert.True(await controller.PruneExpiredRulesAsync());
        Assert.Empty(backend.Rules);
    }
}
