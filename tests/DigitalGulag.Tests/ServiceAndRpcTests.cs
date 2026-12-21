using System.IO.Pipes;
using DigitalGulag.Contracts;
using DigitalGulag.Service.AppControl;
using DigitalGulag.Service.Configuration;
using DigitalGulag.Service.NetworkControl;
using DigitalGulag.Service.Persistence;
using DigitalGulag.Service.Rpc;
using DigitalGulag.Service.Server;
using DigitalGulag.Service.Services;
using Microsoft.Extensions.Logging.Abstractions;
using StreamJsonRpc;

namespace DigitalGulag.Tests;

public sealed class ServiceAndRpcTests
{
    private sealed class NoOpFirewallBackend : INetworkFirewallBackend
    {
        public bool GetDefaultOutboundBlocked() => false;
        public IReadOnlyList<AppliedFirewallRuleInfo> GetManagedRules() => [];
        public void SyncRules(IReadOnlyList<AppliedFirewallRuleInfo> desiredRules, bool setDefaultOutboundBlocked) { }
        public void ClearManagedRules(bool restoreDefaultOutboundBlocked) { }
    }

    [Fact]
    public void PolicyStateStore_PersistsOnlyPersistentUnexpiredRules()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"dg-test-{Guid.NewGuid():N}");
        var statePath = Path.Combine(tempDir, "state.json");
        var now = new DateTimeOffset(2026, 12, 21, 10, 0, 0, TimeSpan.Zero);

        try
        {
            var store = new PolicyStateStore(statePath, NullLogger<PolicyStateStore>.Instance);
            store.Save(
                new AppPolicySnapshot
                {
                    Mode = AppPolicyMode.Blacklist,
                    Rules =
                    [
                        new AppRule { Name = "Persist", MatchValue = "a.exe", PersistAfterReboot = true, EndsAt = now.AddHours(1) },
                        new AppRule { Name = "Expired", MatchValue = "b.exe", PersistAfterReboot = true, EndsAt = now.AddMinutes(-5) },
                        new AppRule { Name = "Transient", MatchValue = "c.exe", PersistAfterReboot = false }
                    ]
                },
                new NetworkPolicySnapshot
                {
                    Mode = NetworkPolicyMode.Isolation,
                    Rules =
                    [
                        new NetworkRule { Name = "NetPersist", PersistAfterReboot = true },
                        new NetworkRule { Name = "NetTransient", PersistAfterReboot = false }
                    ]
                },
                hasSavedDefaults: true,
                savedDefaultOutboundBlocked: false);

            var loaded = store.Load(now);
            Assert.Equal(AppPolicyMode.Blacklist, loaded.AppPolicy.Mode);
            Assert.Single(loaded.AppPolicy.Rules);
            Assert.Equal("Persist", loaded.AppPolicy.Rules[0].Name);

            Assert.Equal(NetworkPolicyMode.Isolation, loaded.NetworkPolicy.Mode);
            Assert.Single(loaded.NetworkPolicy.Rules);
            Assert.Equal("NetPersist", loaded.NetworkPolicy.Rules[0].Name);
            Assert.True(loaded.HasSavedFirewallDefaults);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ControlServerMethods_ThrowNotImplementedException()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"dg-srv-{Guid.NewGuid():N}");
        var options = new ServiceOptions { StateFilePath = Path.Combine(tempDir, "state.json") };
        using var app = new AppController(options, NullLogger<AppController>.Instance, processEnumerator: () => [], processKiller: _ => true);
        var proc = new ProcessManager(app, NullLogger<ProcessManager>.Instance);
        var sw = new SoftwareManager(options, NullLogger<SoftwareManager>.Instance);
        var net = new NetworkController(options, new NoOpFirewallBackend(), NullLogger<NetworkController>.Instance);
        var store = new PolicyStateStore(options.StateFilePath, NullLogger<PolicyStateStore>.Instance);
        using var svc = new DigitalGulagService(options, app, proc, sw, net, store, new NotImplementedControlServerClient(), NullLogger<DigitalGulagService>.Instance);

        await Assert.ThrowsAsync<NotImplementedException>(() => svc.SyncWithControlServerAsync());
        await Assert.ThrowsAsync<NotImplementedException>(() => svc.ReportStatusToControlServerAsync());
    }

    [Fact]
    public async Task StreamJsonRpc_OverNamedPipe_InvokesIServiceAndDeliversEvents()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"dg-rpc-{Guid.NewGuid():N}");
        var pipeName = $"DigitalGulag.Test.{Guid.NewGuid():N}";
        var options = new ServiceOptions
        {
            PipeName = pipeName,
            StateFilePath = Path.Combine(tempDir, "state.json"),
            ExpirationCheckIntervalSeconds = 60
        };

        using var app = new AppController(
            options,
            NullLogger<AppController>.Instance,
            processEnumerator: () => [new(999, "banned.exe", @"C:\banned.exe")],
            processKiller: _ => true);
        var proc = new ProcessManager(app, NullLogger<ProcessManager>.Instance);
        var sw = new SoftwareManager(options, NullLogger<SoftwareManager>.Instance);
        var net = new NetworkController(options, new NoOpFirewallBackend(), NullLogger<NetworkController>.Instance);
        var store = new PolicyStateStore(options.StateFilePath, NullLogger<PolicyStateStore>.Instance);
        using var svc = new DigitalGulagService(options, app, proc, sw, net, store, new NotImplementedControlServerClient(), NullLogger<DigitalGulagService>.Instance);

        var server = new JsonRpcPipeServer(pipeName, svc, NullLogger<JsonRpcPipeServer>.Instance);
        using var serverCts = new CancellationTokenSource();
        var serverTask = server.RunAsync(serverCts.Token);

        try
        {
            await using var clientPipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await clientPipe.ConnectAsync(5000);

            var client = JsonRpc.Attach<IService>(clientPipe);
            var blockedTcs = new TaskCompletionSource<AppBlockedEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.AppBlocked += (_, e) => blockedTcs.TrySetResult(e);

            var status = await client.GetStatusAsync();
            Assert.Equal(pipeName, status.PipeName);

            var apply = await client.ApplyAppPolicyAsync(new AppPolicySnapshot
            {
                Mode = AppPolicyMode.Blacklist,
                Rules =
                [
                    new AppRule
                    {
                        Name = "Block banned",
                        Action = AppRuleAction.Deny,
                        MatchType = AppMatchType.FileName,
                        MatchValue = "banned.exe"
                    }
                ]
            });

            Assert.True(apply.Success);
            var evt = await blockedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal("banned.exe", evt.Name);
            Assert.True(evt.Terminated);

            var compliance = await client.CheckAppComplianceAsync("banned.exe");
            Assert.False(compliance.IsAllowed);

            await Assert.ThrowsAsync<RemoteInvocationException>(() => client.SyncWithControlServerAsync());

            var reset = await client.EmergencyResetAsync();
            Assert.True(reset.Success);
        }
        finally
        {
            await serverCts.CancelAsync();
            try { await serverTask; } catch { }
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}
