namespace DigitalGulag.Contracts;

/// <summary>
/// Result of a service operation without a payload.
/// </summary>
public class OperationResult
{
    public bool Success { get; set; }
    public string? ErrorCode { get; set; }
    public string? Message { get; set; }
    public List<RuleValidationError> ValidationErrors { get; set; } = [];

    public static OperationResult Ok(string? message = null) =>
        new() { Success = true, Message = message };

    public static OperationResult Fail(string errorCode, string message, IEnumerable<RuleValidationError>? validationErrors = null) =>
        new()
        {
            Success = false,
            ErrorCode = errorCode,
            Message = message,
            ValidationErrors = validationErrors?.ToList() ?? []
        };
}

/// <summary>
/// Result of a service operation returning a payload.
/// </summary>
public sealed class OperationResult<T> : OperationResult
{
    public T? Data { get; set; }

    public static OperationResult<T> Ok(T data, string? message = null) =>
        new() { Success = true, Data = data, Message = message };

    public new static OperationResult<T> Fail(string errorCode, string message, IEnumerable<RuleValidationError>? validationErrors = null) =>
        new()
        {
            Success = false,
            ErrorCode = errorCode,
            Message = message,
            ValidationErrors = validationErrors?.ToList() ?? []
        };
}

/// <summary>
/// Describes a single policy or rule validation error.
/// </summary>
public sealed class RuleValidationError
{
    public Guid? RuleId { get; set; }
    public string Field { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;

    public RuleValidationError() { }

    public RuleValidationError(Guid? ruleId, string field, string message)
    {
        RuleId = ruleId;
        Field = field;
        Message = message;
    }
}

/// <summary>
/// Current runtime status of the service.
/// </summary>
public sealed class ServiceStatus
{
    public bool IsInitialized { get; set; }
    public bool IsAppWatcherRunning { get; set; }
    public bool IsRunningAsAdministrator { get; set; }
    public bool IsControlServerConfigured { get; set; }
    public AppPolicyMode AppPolicyMode { get; set; }
    public int ActiveAppRuleCount { get; set; }
    public NetworkPolicyMode NetworkPolicyMode { get; set; }
    public int ActiveNetworkRuleCount { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public string? LastError { get; set; }
    public string PipeName { get; set; } = string.Empty;
    public string Version { get; set; } = "1.0.0";
}

/// <summary>
/// Known error codes returned by <see cref="OperationResult.ErrorCode"/>.
/// </summary>
public static class ErrorCodes
{
    public const string ValidationFailed = "VALIDATION_FAILED";
    public const string NotFound = "NOT_FOUND";
    public const string AccessDenied = "ACCESS_DENIED";
    public const string ProtectedProcess = "PROTECTED_PROCESS";
    public const string PolicyBlocked = "POLICY_BLOCKED";
    public const string ProcessExited = "PROCESS_EXITED";
    public const string RollbackUnavailable = "ROLLBACK_UNAVAILABLE";
    public const string ApplyFailed = "APPLY_FAILED";
    public const string FirewallError = "FIREWALL_ERROR";
    public const string SoftwareOperationFailed = "SOFTWARE_OPERATION_FAILED";
    public const string NotInitialized = "NOT_INITIALIZED";
    public const string Cancelled = "CANCELLED";
    public const string InternalError = "INTERNAL_ERROR";
}
