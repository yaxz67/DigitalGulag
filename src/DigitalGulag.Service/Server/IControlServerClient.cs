using DigitalGulag.Contracts;

namespace DigitalGulag.Service.Server;

/// <summary>
/// Integration point for communicating with the central management server.
/// </summary>
public interface IControlServerClient
{
    bool IsConfigured { get; }
    Task<OperationResult> SyncPoliciesAsync(CancellationToken cancellationToken = default);
    Task<OperationResult> ReportStatusAsync(ServiceStatus status, CancellationToken cancellationToken = default);
}

/// <summary>
/// Placeholder implementation until the central server component is developed.
/// </summary>
public sealed class NotImplementedControlServerClient : IControlServerClient
{
    public bool IsConfigured => false;

    public Task<OperationResult> SyncPoliciesAsync(CancellationToken cancellationToken = default) =>
        throw new NotImplementedException("Central control server integration is not implemented yet.");

    public Task<OperationResult> ReportStatusAsync(ServiceStatus status, CancellationToken cancellationToken = default) =>
        throw new NotImplementedException("Central control server integration is not implemented yet.");
}
