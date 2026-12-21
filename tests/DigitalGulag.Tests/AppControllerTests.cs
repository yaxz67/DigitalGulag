using System.Security.Cryptography;
using DigitalGulag.Contracts;
using DigitalGulag.Service.AppControl;
using DigitalGulag.Service.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace DigitalGulag.Tests;

public sealed class AppControllerTests
{
    [Fact]
    public void Blacklist_BlocksByFileNameAndFullPath_AndProtectsSystemAndSelf()
    {
        var killed = new List<int>();
        var processes = new List<AppController.RunningProcessEntry>
        {
            new(100, "lsass.exe", @"C:\Windows\System32\lsass.exe"),
            new(200, "notepad.exe", @"C:\Windows\System32\notepad.exe"),
            new(Environment.ProcessId, "testhost.exe", Environment.ProcessPath)
        };

        using var controller = new AppController(
            new ServiceOptions(),
            NullLogger<AppController>.Instance,
            processEnumerator: () => processes,
            processKiller: pid => { killed.Add(pid); return true; });

        var result = controller.ApplyPolicy(new AppPolicySnapshot
        {
            Mode = AppPolicyMode.Blacklist,
            Rules =
            [
                new AppRule { Name = "Block notepad", Action = AppRuleAction.Deny, MatchType = AppMatchType.FileName, MatchValue = "notepad" },
                new AppRule { Name = "Try block lsass", Action = AppRuleAction.Deny, MatchType = AppMatchType.FileName, MatchValue = "lsass.exe" }
            ]
        }, replaceExisting: true);

        Assert.True(result.Success);
        Assert.Equal([200], killed);
        Assert.True(controller.CheckCompliance(@"C:\Windows\System32\lsass.exe", 100).IsAllowed);
        Assert.True(controller.CheckCompliance("testhost.exe", Environment.ProcessId).IsAllowed);
        Assert.False(controller.CheckCompliance(@"C:\Windows\System32\notepad.exe").IsAllowed);
    }

    [Fact]
    public void Blacklist_MatchesBySha256()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(tempFile, "digital-gulag-test-binary"u8.ToArray());
            var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(tempFile)));

            using var controller = new AppController(
                new ServiceOptions(),
                NullLogger<AppController>.Instance,
                processEnumerator: () => [],
                processKiller: _ => true);

            var res = controller.ApplyPolicy(new AppPolicySnapshot
            {
                Mode = AppPolicyMode.Blacklist,
                Rules =
                [
                    new AppRule
                    {
                        Name = "Block hash",
                        Action = AppRuleAction.Deny,
                        MatchType = AppMatchType.Sha256,
                        MatchValue = hash.ToLowerInvariant()
                    }
                ]
            }, replaceExisting: true);

            Assert.True(res.Success);
            Assert.False(controller.CheckCompliance(tempFile).IsAllowed);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public void Whitelist_AllowsExplicitRulesAndSystemExceptions_BlocksOthers()
    {
        using var controller = new AppController(
            new ServiceOptions(),
            NullLogger<AppController>.Instance,
            processEnumerator: () => [],
            processKiller: _ => true);

        controller.ApplyPolicy(new AppPolicySnapshot
        {
            Mode = AppPolicyMode.Whitelist,
            Rules =
            [
                new AppRule { Name = "Allow calc", Action = AppRuleAction.Allow, MatchType = AppMatchType.FileName, MatchValue = "calc.exe" }
            ]
        }, replaceExisting: true);

        Assert.True(controller.CheckCompliance("calc.exe").IsAllowed);
        Assert.True(controller.CheckCompliance("explorer.exe").IsAllowed);
        Assert.False(controller.CheckCompliance("cmd.exe").IsAllowed);
    }

    [Fact]
    public void PriorityAndTieBreaker_HigherPriorityWins_DenyBeatsAllowOnTie()
    {
        using var controller = new AppController(
            new ServiceOptions(),
            NullLogger<AppController>.Instance,
            processEnumerator: () => [],
            processKiller: _ => true);

        controller.ApplyPolicy(new AppPolicySnapshot
        {
            Mode = AppPolicyMode.Custom,
            Rules =
            [
                new AppRule { Name = "Low Deny", Action = AppRuleAction.Deny, MatchType = AppMatchType.FileName, MatchValue = "app1.exe", Priority = 10 },
                new AppRule { Name = "High Allow", Action = AppRuleAction.Allow, MatchType = AppMatchType.FileName, MatchValue = "app1.exe", Priority = 20 },
                new AppRule { Name = "Tie Allow", Action = AppRuleAction.Allow, MatchType = AppMatchType.FileName, MatchValue = "app2.exe", Priority = 50 },
                new AppRule { Name = "Tie Deny", Action = AppRuleAction.Deny, MatchType = AppMatchType.FileName, MatchValue = "app2.exe", Priority = 50 }
            ]
        }, replaceExisting: true);

        Assert.True(controller.CheckCompliance("app1.exe").IsAllowed);
        Assert.False(controller.CheckCompliance("app2.exe").IsAllowed);
    }

    [Fact]
    public void ApplyPolicy_DeduplicatesById_AndRollsBackOnError()
    {
        var shouldFail = false;
        using var controller = new AppController(
            new ServiceOptions(),
            NullLogger<AppController>.Instance,
            processEnumerator: () =>
            {
                if (shouldFail) throw new InvalidOperationException("Boom");
                return [];
            },
            processKiller: _ => true);

        var id = Guid.NewGuid();
        var rule = new AppRule { Id = id, Name = "Block x", Action = AppRuleAction.Deny, MatchType = AppMatchType.FileName, MatchValue = "x.exe" };
        var policy = new AppPolicySnapshot { Mode = AppPolicyMode.Blacklist, Rules = [rule] };

        Assert.True(controller.ApplyPolicy(policy, replaceExisting: false).Success);
        Assert.True(controller.ApplyPolicy(policy, replaceExisting: false).Success);
        Assert.Single(controller.GetRules());

        shouldFail = true;
        var failed = controller.ApplyPolicy(new AppPolicySnapshot
        {
            Mode = AppPolicyMode.Whitelist,
            Rules = [new AppRule { Name = "Allow y", Action = AppRuleAction.Allow, MatchType = AppMatchType.FileName, MatchValue = "y.exe" }]
        }, replaceExisting: true);

        Assert.False(failed.Success);
        Assert.Equal(ErrorCodes.ApplyFailed, failed.ErrorCode);
        Assert.Equal(AppPolicyMode.Blacklist, controller.GetState().Mode);
        Assert.Single(controller.GetRules());
    }

    [Fact]
    public void AuditOnly_RaisesEventWithoutKilling_AndTemporaryRuleExpires()
    {
        var now = new DateTimeOffset(2026, 12, 21, 10, 0, 0, TimeSpan.Zero);
        var killed = new List<int>();
        AppBlockedEventArgs? captured = null;

        using var controller = new AppController(
            new ServiceOptions(),
            NullLogger<AppController>.Instance,
            clock: () => now,
            processEnumerator: () => [new(300, "demo.exe", @"C:\demo.exe")],
            processKiller: pid => { killed.Add(pid); return true; });

        controller.AppBlocked += (_, e) => captured = e;
        controller.ApplyPolicy(new AppPolicySnapshot
        {
            Mode = AppPolicyMode.Blacklist,
            AuditOnly = true,
            Rules =
            [
                new AppRule
                {
                    Name = "Temp block",
                    Action = AppRuleAction.Deny,
                    MatchType = AppMatchType.FileName,
                    MatchValue = "demo.exe",
                    EndsAt = now.AddMinutes(5)
                }
            ]
        }, replaceExisting: true);

        Assert.Empty(killed);
        Assert.NotNull(captured);
        Assert.True(captured!.AuditOnly);
        Assert.False(captured.Terminated);

        now = now.AddMinutes(6);
        Assert.True(controller.PruneExpiredRules());
        Assert.Empty(controller.GetRules());
        Assert.True(controller.CheckCompliance("demo.exe").IsAllowed);
    }
}
