using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using DigitalGulag.Contracts;
using Microsoft.Extensions.Logging;
using StreamJsonRpc;

namespace DigitalGulag.Service.Rpc;

/// <summary>
/// Hosts a local Named Pipe server exposing <see cref="IService"/> via StreamJsonRpc.
/// Allows concurrent client connections and restricts pipe access to SYSTEM, Administrators,
/// and the current service process user.
/// </summary>
public sealed class JsonRpcPipeServer
{
    private readonly string _pipeName;
    private readonly IService _service;
    private readonly ILogger<JsonRpcPipeServer> _logger;
    private readonly ConcurrentDictionary<Guid, Task> _activeClients = new();

    public JsonRpcPipeServer(string pipeName, IService service, ILogger<JsonRpcPipeServer> logger)
    {
        _pipeName = pipeName;
        _service = service;
        _logger = logger;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Starting StreamJsonRpc Named Pipe server on \\\\.\\pipe\\{PipeName}.", _pipeName);

        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipeStream = null;
            try
            {
                pipeStream = CreateSecuredPipe(_pipeName);
                await pipeStream.WaitForConnectionAsync(cancellationToken);

                var clientId = Guid.NewGuid();
                var streamToHandle = pipeStream;
                pipeStream = null; // Ownership transferred to HandleClientAsync.

                var clientTask = HandleClientAsync(clientId, streamToHandle, cancellationToken);
                _activeClients[clientId] = clientTask;
                _ = clientTask.ContinueWith(_ => _activeClients.TryRemove(clientId, out var _), TaskScheduler.Default);
            }
            catch (OperationCanceledException)
            {
                pipeStream?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                pipeStream?.Dispose();
                _logger.LogError(ex, "Error accepting Named Pipe client connection.");
                await Task.Delay(500, cancellationToken).ConfigureAwait(false);
            }
        }

        var pending = _activeClients.Values.ToArray();
        if (pending.Length > 0)
        {
            try
            {
                await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(3), CancellationToken.None);
            }
            catch { }
        }
    }

    private async Task HandleClientAsync(Guid clientId, NamedPipeServerStream pipeStream, CancellationToken cancellationToken)
    {
        _logger.LogDebug("RPC client {ClientId} connected.", clientId);
        await using (pipeStream)
        using (var cancellationReg = cancellationToken.Register(() =>
        {
            try { pipeStream.Dispose(); } catch { }
        }))
        {
            try
            {
                var formatter = new JsonMessageFormatter();
                var handler = new HeaderDelimitedMessageHandler(pipeStream, pipeStream, formatter);
                using var jsonRpc = new JsonRpc(handler);
                jsonRpc.AddLocalRpcTarget<IService>(_service, new JsonRpcTargetOptions
                {
                    AllowNonPublicInvocation = false
                });
                jsonRpc.StartListening();
                await jsonRpc.Completion;
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                _logger.LogDebug("RPC client {ClientId} disconnected.", clientId);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "RPC client {ClientId} terminated with error.", clientId);
            }
        }
    }

    private static NamedPipeServerStream CreateSecuredPipe(string pipeName)
    {
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is not null &&
            !identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid))
        {
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                identity.User,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
        }

        return NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity);
    }
}
