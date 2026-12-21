using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;
using DigitalGulag.Contracts;
using DigitalGulag.Service.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace DigitalGulag.Service.AppControl;

/// <summary>
/// Enumerates installed software from Windows Uninstall registry keys and runs local install/uninstall packages.
/// </summary>
public sealed class SoftwareManager
{
    private const string UninstallSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private readonly ServiceOptions _options;
    private readonly ILogger<SoftwareManager> _logger;
    private readonly ConcurrentDictionary<Guid, SoftwareOperationStatus> _operations = new();

    public SoftwareManager(ServiceOptions options, ILogger<SoftwareManager> logger)
    {
        _options = options;
        _logger = logger;
    }

    public IReadOnlyList<InstalledSoftwareInfo> GetInstalledSoftware()
    {
        var results = new List<InstalledSoftwareInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        ReadHive(RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM64", results, seen);
        ReadHive(RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM32", results, seen);
        ReadHive(RegistryHive.CurrentUser, RegistryView.Default, "HKCU", results, seen);

        return results.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public InstalledSoftwareInfo? FindInstalledSoftware(string nameQuery)
    {
        if (string.IsNullOrWhiteSpace(nameQuery))
        {
            return null;
        }

        var query = nameQuery.Trim();
        var all = GetInstalledSoftware();

        return all.FirstOrDefault(s => string.Equals(s.Id, query, StringComparison.OrdinalIgnoreCase))
            ?? all.FirstOrDefault(s => string.Equals(s.Name, query, StringComparison.OrdinalIgnoreCase))
            ?? all.FirstOrDefault(s => s.Name.Contains(query, StringComparison.OrdinalIgnoreCase));
    }

    public SoftwareOperationStatus? GetOperationStatus(Guid operationId) =>
        _operations.TryGetValue(operationId, out var status) ? status : null;

    public async Task<OperationResult<SoftwareOperationStatus>> InstallAsync(
        SoftwareInstallRequest request,
        CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.PackagePath))
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.ValidationFailed, "PackagePath is required.");
        }

        if (_options.RequireAdminForSoftwareOperations && !IsRunningAsAdministrator())
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.AccessDenied,
                "Software installation requires administrator privileges.");
        }

        var fullPath = Path.GetFullPath(request.PackagePath);
        if (!File.Exists(fullPath))
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.NotFound, $"Package file not found: '{fullPath}'.");
        }

        var ext = Path.GetExtension(fullPath);
        string fileName;
        string args;
        if (string.Equals(ext, ".msi", StringComparison.OrdinalIgnoreCase))
        {
            fileName = "msiexec.exe";
            var silentFlags = request.Silent ? " /qn /norestart" : string.Empty;
            var extra = string.IsNullOrWhiteSpace(request.Arguments) ? string.Empty : $" {request.Arguments.Trim()}";
            args = $"/i \"{fullPath}\"{silentFlags}{extra}";
        }
        else if (string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase))
        {
            fileName = fullPath;
            args = request.Arguments?.Trim() ?? string.Empty;
        }
        else
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.ValidationFailed,
                $"Unsupported package extension '{ext}'. Supported formats: .msi, .exe.");
        }

        var timeout = TimeSpan.FromSeconds(Math.Clamp(request.TimeoutSeconds, 10, 3600));
        return await ExecutePackageAsync("Install", fullPath, fileName, args, timeout, cancellationToken);
    }

    public async Task<OperationResult<SoftwareOperationStatus>> UninstallAsync(
        string softwareNameOrId,
        bool silent,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(softwareNameOrId))
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.ValidationFailed, "Software name or ID is required.");
        }

        if (_options.RequireAdminForSoftwareOperations && !IsRunningAsAdministrator())
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.AccessDenied,
                "Software uninstallation requires administrator privileges.");
        }

        var software = FindInstalledSoftware(softwareNameOrId);
        if (software is null)
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.NotFound,
                $"Installed software '{softwareNameOrId}' not found.");
        }

        var command = silent && !string.IsNullOrWhiteSpace(software.QuietUninstallString)
            ? software.QuietUninstallString
            : software.UninstallString;

        if (string.IsNullOrWhiteSpace(command))
        {
            return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.SoftwareOperationFailed,
                $"Software '{software.Name}' has no uninstall command registered.");
        }

        var (fileName, args) = ParseCommandLine(command);
        if (silent && string.IsNullOrWhiteSpace(software.QuietUninstallString) &&
            fileName.Contains("msiexec", StringComparison.OrdinalIgnoreCase))
        {
            args = args.Replace("/I", "/X", StringComparison.OrdinalIgnoreCase);
            if (!args.Contains("/qn", StringComparison.OrdinalIgnoreCase))
            {
                args += " /qn /norestart";
            }
        }

        return await ExecutePackageAsync("Uninstall", software.Name, fileName, args, TimeSpan.FromMinutes(10), cancellationToken);
    }

    private async Task<OperationResult<SoftwareOperationStatus>> ExecutePackageAsync(
        string operationType,
        string target,
        string fileName,
        string arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var status = new SoftwareOperationStatus
        {
            OperationId = Guid.NewGuid(),
            OperationType = operationType,
            Target = target,
            State = SoftwareOperationState.Running,
            StartedAt = DateTimeOffset.UtcNow
        };
        _operations[status.OperationId] = status;

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = Process.Start(startInfo);
            if (process is null)
            {
                status.State = SoftwareOperationState.Failed;
                status.ErrorMessage = "Failed to start installer process.";
                status.CompletedAt = DateTimeOffset.UtcNow;
                return OperationResult<SoftwareOperationStatus>.Fail(ErrorCodes.SoftwareOperationFailed, status.ErrorMessage);
            }

            await process.WaitForExitAsync(timeoutCts.Token);
            status.ExitCode = process.ExitCode;
            status.CompletedAt = DateTimeOffset.UtcNow;

            if (process.ExitCode == 0 || process.ExitCode == 3010 /* ERROR_SUCCESS_REBOOT_REQUIRED */)
            {
                status.State = SoftwareOperationState.Succeeded;
                _logger.LogInformation("{Op} succeeded for '{Target}' (exit code {Code}).", operationType, target, process.ExitCode);
                return OperationResult<SoftwareOperationStatus>.Ok(status, $"{operationType} completed (exit code {process.ExitCode}).");
            }

            status.State = SoftwareOperationState.Failed;
            status.ErrorMessage = $"Process exited with code {process.ExitCode}.";
            return new OperationResult<SoftwareOperationStatus>
            {
                Success = false,
                ErrorCode = ErrorCodes.SoftwareOperationFailed,
                Message = status.ErrorMessage,
                Data = status
            };
        }
        catch (OperationCanceledException)
        {
            status.State = SoftwareOperationState.Cancelled;
            status.ErrorMessage = cancellationToken.IsCancellationRequested
                ? "Operation cancelled by caller."
                : "Operation timed out.";
            status.CompletedAt = DateTimeOffset.UtcNow;
            return new OperationResult<SoftwareOperationStatus>
            {
                Success = false,
                ErrorCode = ErrorCodes.Cancelled,
                Message = status.ErrorMessage,
                Data = status
            };
        }
        catch (Exception ex)
        {
            status.State = SoftwareOperationState.Failed;
            status.ErrorMessage = ex.Message;
            status.CompletedAt = DateTimeOffset.UtcNow;
            _logger.LogError(ex, "{Op} failed for '{Target}'.", operationType, target);
            return new OperationResult<SoftwareOperationStatus>
            {
                Success = false,
                ErrorCode = ErrorCodes.SoftwareOperationFailed,
                Message = ex.Message,
                Data = status
            };
        }
    }

    private void ReadHive(
        RegistryHive hive,
        RegistryView view,
        string scope,
        List<InstalledSoftwareInfo> results,
        HashSet<string> seen)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var uninstallKey = baseKey.OpenSubKey(UninstallSubKey);
            if (uninstallKey is null)
            {
                return;
            }

            foreach (var subKeyName in uninstallKey.GetSubKeyNames())
            {
                try
                {
                    using var subKey = uninstallKey.OpenSubKey(subKeyName);
                    if (subKey is null)
                    {
                        continue;
                    }

                    var systemComponent = subKey.GetValue("SystemComponent");
                    if (systemComponent is int intVal && intVal == 1)
                    {
                        continue;
                    }

                    var displayName = subKey.GetValue("DisplayName")?.ToString()?.Trim();
                    if (string.IsNullOrWhiteSpace(displayName))
                    {
                        continue;
                    }

                    var version = subKey.GetValue("DisplayVersion")?.ToString()?.Trim();
                    var publisher = subKey.GetValue("Publisher")?.ToString()?.Trim();
                    var dedupKey = $"{displayName}|{version}|{publisher}";
                    if (!seen.Add(dedupKey))
                    {
                        continue;
                    }

                    results.Add(new InstalledSoftwareInfo
                    {
                        Id = subKeyName,
                        Name = displayName,
                        Version = version,
                        Publisher = publisher,
                        InstallLocation = subKey.GetValue("InstallLocation")?.ToString()?.Trim(),
                        UninstallString = subKey.GetValue("UninstallString")?.ToString()?.Trim(),
                        QuietUninstallString = subKey.GetValue("QuietUninstallString")?.ToString()?.Trim(),
                        Scope = scope
                    });
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Skipped unreadable uninstall key {Scope}\\{Key}.", scope, subKeyName);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to read uninstall registry hive {Scope}.", scope);
        }
    }

    private static (string FileName, string Arguments) ParseCommandLine(string commandLine)
    {
        var trimmed = commandLine.Trim();
        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
            {
                var file = trimmed[1..endQuote];
                var args = endQuote + 1 < trimmed.Length ? trimmed[(endQuote + 1)..].Trim() : string.Empty;
                return (file, args);
            }
        }

        var firstSpace = trimmed.IndexOf(' ');
        return firstSpace > 0
            ? (trimmed[..firstSpace], trimmed[(firstSpace + 1)..].Trim())
            : (trimmed, string.Empty);
    }

    public static bool IsRunningAsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }
}
