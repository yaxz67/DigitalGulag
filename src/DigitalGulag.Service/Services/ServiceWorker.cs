using DigitalGulag.Contracts;
using DigitalGulag.Service.Rpc;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace DigitalGulag.Service.Services;

/// <summary>
/// Windows Service background host that initializes <see cref="IService"/> and runs the StreamJsonRpc pipe server.
/// </summary>
public sealed class ServiceWorker : BackgroundService
{
    private readonly IService _service;
    private readonly JsonRpcPipeServer _rpcServer;
    private readonly ILogger<ServiceWorker> _logger;

    public ServiceWorker(IService service, JsonRpcPipeServer rpcServer, ILogger<ServiceWorker> logger)
    {
        _service = service;
        _rpcServer = rpcServer;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var initResult = await _service.InitializeAsync(stoppingToken);
        if (!initResult.Success)
        {
            _logger.LogWarning("Service initialized with warning/error: {Message}", initResult.Message);
        }

        try
        {
            await _rpcServer.RunAsync(stoppingToken);
        }
        finally
        {
            await _service.ShutdownAsync(CancellationToken.None);
        }
    }
}
