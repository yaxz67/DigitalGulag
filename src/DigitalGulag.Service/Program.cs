using DigitalGulag.Contracts;
using DigitalGulag.Service.AppControl;
using DigitalGulag.Service.Configuration;
using DigitalGulag.Service.NetworkControl;
using DigitalGulag.Service.Persistence;
using DigitalGulag.Service.Rpc;
using DigitalGulag.Service.Server;
using DigitalGulag.Service.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory
});

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "DigitalGulagService";
});

var serviceOptions = builder.Configuration
    .GetSection(ServiceOptions.SectionName)
    .Get<ServiceOptions>() ?? new ServiceOptions();

// Support CLI emergency reset for local administrators even if the RPC service is unavailable.
if (args.Contains("--emergency-reset", StringComparer.OrdinalIgnoreCase))
{
    using var loggerFactory = LoggerFactory.Create(l => l.AddConsole());
    var fw = new WindowsFirewallBackend(loggerFactory.CreateLogger<WindowsFirewallBackend>());
    var store = new PolicyStateStore(serviceOptions.StateFilePath, loggerFactory.CreateLogger<PolicyStateStore>());

    try
    {
        var persisted = store.Load(DateTimeOffset.UtcNow);
        fw.ClearManagedRules(persisted.HasSavedFirewallDefaults && persisted.SavedDefaultOutboundBlocked);
        store.Clear();
        Console.WriteLine("Emergency reset complete: cleared managed firewall rules and persisted policy state.");
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Emergency reset failed: {ex.Message}");
        return 1;
    }
}

builder.Services.AddSingleton(serviceOptions);
builder.Services.AddSingleton<PolicyStateStore>(sp =>
    new PolicyStateStore(serviceOptions.StateFilePath, sp.GetRequiredService<ILogger<PolicyStateStore>>()));
builder.Services.AddSingleton<INetworkFirewallBackend, WindowsFirewallBackend>();
builder.Services.AddSingleton<IControlServerClient, NotImplementedControlServerClient>();
builder.Services.AddSingleton<AppController>(sp =>
    new AppController(serviceOptions, sp.GetRequiredService<ILogger<AppController>>()));
builder.Services.AddSingleton<ProcessManager>();
builder.Services.AddSingleton<SoftwareManager>();
builder.Services.AddSingleton<NetworkController>(sp =>
    new NetworkController(
        serviceOptions,
        sp.GetRequiredService<INetworkFirewallBackend>(),
        sp.GetRequiredService<ILogger<NetworkController>>()));
builder.Services.AddSingleton<DigitalGulagService>();
builder.Services.AddSingleton<IService>(sp => sp.GetRequiredService<DigitalGulagService>());
builder.Services.AddSingleton(sp =>
    new JsonRpcPipeServer(
        serviceOptions.PipeName,
        sp.GetRequiredService<IService>(),
        sp.GetRequiredService<ILogger<JsonRpcPipeServer>>()));
builder.Services.AddHostedService<ServiceWorker>();

var host = builder.Build();
await host.RunAsync();
return 0;
