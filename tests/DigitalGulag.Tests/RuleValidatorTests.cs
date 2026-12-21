using DigitalGulag.Contracts;
using DigitalGulag.Service.Validation;

namespace DigitalGulag.Tests;

public sealed class RuleValidatorTests
{
    [Fact]
    public void ValidateAppRule_AcceptsValidSha256()
    {
        var rule = new AppRule
        {
            Name = "Block bad binary",
            Action = AppRuleAction.Deny,
            MatchType = AppMatchType.Sha256,
            MatchValue = new string('a', 64)
        };

        Assert.Empty(RuleValidator.ValidateAppRule(rule));
    }

    [Fact]
    public void ValidateAppRule_RejectsInvalidSha256AndTimeRange()
    {
        var now = DateTimeOffset.UtcNow;
        var rule = new AppRule
        {
            Name = "",
            MatchType = AppMatchType.Sha256,
            MatchValue = "not-a-hash",
            StartsAt = now,
            EndsAt = now.AddMinutes(-1)
        };

        var errors = RuleValidator.ValidateAppRule(rule);
        Assert.Contains(errors, e => e.Field == nameof(rule.Name));
        Assert.Contains(errors, e => e.Field == nameof(rule.MatchValue));
        Assert.Contains(errors, e => e.Field == nameof(rule.EndsAt));
    }

    [Fact]
    public void ValidateAppPolicy_RejectsDuplicateRuleIds()
    {
        var id = Guid.NewGuid();
        var policy = new AppPolicySnapshot
        {
            Mode = AppPolicyMode.Blacklist,
            Rules =
            [
                new AppRule { Id = id, Name = "A", MatchType = AppMatchType.FileName, MatchValue = "a.exe" },
                new AppRule { Id = id, Name = "B", MatchType = AppMatchType.FileName, MatchValue = "b.exe" }
            ]
        };

        var errors = RuleValidator.ValidateAppPolicy(policy);
        Assert.Contains(errors, e => e.Field == nameof(AppRule.Id));
    }

    [Fact]
    public void ValidateNetworkRule_RejectsPortsWithoutTcpOrUdp()
    {
        var rule = new NetworkRule
        {
            Name = "Bad port rule",
            Protocol = NetworkProtocol.Any,
            RemotePorts = "80,443"
        };

        var errors = RuleValidator.ValidateNetworkRule(rule);
        Assert.Contains(errors, e => e.Field == nameof(rule.Protocol));
    }

    [Fact]
    public void ValidateNetworkRule_AcceptsIPv4IPv6PortsAndDomains()
    {
        var rule = new NetworkRule
        {
            Name = "Valid rule",
            Protocol = NetworkProtocol.Tcp,
            LocalAddresses = ["192.168.1.0/24", "fe80::/10"],
            RemoteAddresses = ["1.1.1.1", "2606:4700:4700::1111"],
            RemoteDomains = ["example.com"],
            RemotePorts = "80,443,8000-8080"
        };

        Assert.Empty(RuleValidator.ValidateNetworkRule(rule));
    }

    [Fact]
    public void ValidateNetworkRule_RejectsInvalidCidrAndPortRange()
    {
        var rule = new NetworkRule
        {
            Name = "Invalid network rule",
            Protocol = NetworkProtocol.Tcp,
            RemoteAddresses = ["192.168.1.1/99"],
            RemotePorts = "9000-8000"
        };

        var errors = RuleValidator.ValidateNetworkRule(rule);
        Assert.Contains(errors, e => e.Field == nameof(rule.RemoteAddresses));
        Assert.Contains(errors, e => e.Field == nameof(rule.RemotePorts));
    }
}
