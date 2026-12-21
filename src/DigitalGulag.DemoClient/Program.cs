using System.IO.Pipes;
using DigitalGulag.Contracts;
using StreamJsonRpc;

var pipeName = args.Length > 0 ? args[0] : "DigitalGulag.Service";
Console.WriteLine($"Connecting to \\\\.\\pipe\\{pipeName} ...");

await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
await pipe.ConnectAsync(5000);

var rpc = JsonRpc.Attach<IService>(pipe);
rpc.ProcessStarted += (_, e) => Console.WriteLine($"[EVENT] Started: {e.Name} (PID {e.ProcessId})");
rpc.ProcessExited += (_, e) => Console.WriteLine($"[EVENT] Exited:  {e.Name} (PID {e.ProcessId})");
rpc.AppBlocked += (_, e) => Console.WriteLine($"[EVENT] BLOCKED: {e.Name} (PID {e.ProcessId}) - {e.Reason} (Terminated={e.Terminated})");

var status = await rpc.GetStatusAsync();
Console.WriteLine($"Connected. Initialized={status.IsInitialized}, Admin={status.IsRunningAsAdministrator}, AppMode={status.AppPolicyMode}, NetMode={status.NetworkPolicyMode}");
Console.WriteLine("Commands: status | procs | software | check <name> | block-app <name> | reset-app | block-ip <ip/cidr> | isolation | reset-net | sync | emergency-reset | exit");

while (true)
{
    Console.Write("> ");
    var line = Console.ReadLine()?.Trim();
    if (string.IsNullOrEmpty(line)) continue;

    var parts = line.Split(' ', 2, StringSplitOptions.TrimEntries);
    var cmd = parts[0].ToLowerInvariant();
    var arg = parts.Length > 1 ? parts[1] : string.Empty;

    try
    {
        switch (cmd)
        {
            case "status":
                var s = await rpc.GetStatusAsync();
                Console.WriteLine($"Init={s.IsInitialized} Watcher={s.IsAppWatcherRunning} Admin={s.IsRunningAsAdministrator} App={s.AppPolicyMode}({s.ActiveAppRuleCount}) Net={s.NetworkPolicyMode}({s.ActiveNetworkRuleCount}) LastError={s.LastError}");
                break;

            case "procs":
                var procs = await rpc.GetRunningProcessesAsync();
                Console.WriteLine($"Running processes: {procs.Count}");
                foreach (var p in procs.Take(20))
                {
                    Console.WriteLine($"  {p.ProcessId,6}  {p.Name,-28} Protected={p.IsProtected} Compliant={p.IsCompliant}");
                }
                break;

            case "software":
                var sw = await rpc.GetInstalledSoftwareAsync();
                Console.WriteLine($"Installed software: {sw.Count}");
                foreach (var item in sw.Take(20))
                {
                    Console.WriteLine($"  {item.Name} ({item.Version}) - {item.Publisher}");
                }
                break;

            case "check":
                var comp = await rpc.CheckAppComplianceAsync(arg);
                Console.WriteLine($"Allowed={comp.IsAllowed} Protected={comp.IsProtectedSystemProcess} Reason={comp.Reason}");
                break;

            case "block-app":
                var appRes = await rpc.ApplyAppPolicyAsync(new AppPolicySnapshot
                {
                    Mode = AppPolicyMode.Blacklist,
                    Rules =
                    [
                        new AppRule
                        {
                            Name = $"Block {arg}",
                            Action = AppRuleAction.Deny,
                            MatchType = AppMatchType.FileName,
                            MatchValue = arg,
                            Priority = 100
                        }
                    ]
                });
                Console.WriteLine($"Success={appRes.Success} Code={appRes.ErrorCode} Msg={appRes.Message}");
                break;

            case "reset-app":
                var rApp = await rpc.ResetAppPolicyAsync();
                Console.WriteLine($"Success={rApp.Success} Msg={rApp.Message}");
                break;

            case "block-ip":
                var netRes = await rpc.ApplyNetworkPolicyAsync(new NetworkPolicySnapshot
                {
                    Mode = NetworkPolicyMode.Blacklist,
                    Rules =
                    [
                        new NetworkRule
                        {
                            Name = $"Block {arg}",
                            Action = NetworkRuleAction.Block,
                            Direction = NetworkDirection.Both,
                            Protocol = NetworkProtocol.Any,
                            RemoteAddresses = [arg],
                            Priority = 100
                        }
                    ]
                });
                Console.WriteLine($"Success={netRes.Success} Code={netRes.ErrorCode} Msg={netRes.Message}");
                break;

            case "isolation":
                var iso = await rpc.ApplyNetworkPolicyAsync(new NetworkPolicySnapshot
                {
                    Mode = NetworkPolicyMode.Isolation
                });
                Console.WriteLine($"Success={iso.Success} Code={iso.ErrorCode} Msg={iso.Message}");
                break;

            case "reset-net":
                var rNet = await rpc.ResetNetworkPolicyAsync();
                Console.WriteLine($"Success={rNet.Success} Msg={rNet.Message}");
                break;

            case "sync":
                var sync = await rpc.SyncWithControlServerAsync();
                Console.WriteLine($"Success={sync.Success} Msg={sync.Message}");
                break;

            case "emergency-reset":
                var em = await rpc.EmergencyResetAsync();
                Console.WriteLine($"Success={em.Success} Msg={em.Message}");
                break;

            case "exit":
            case "quit":
                return;

            default:
                Console.WriteLine("Unknown command.");
                break;
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"ERROR: {ex.GetType().Name}: {ex.Message}");
    }
}
