using System.ComponentModel;
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using DigitalGulag.Contracts;
using Microsoft.Extensions.Logging;

namespace DigitalGulag.Service.AppControl;

/// <summary>
/// Manages Windows processes: enumeration, parent/child tree, interactive user session launch,
/// graceful/forced termination, group kill, and restart.
/// </summary>
public sealed class ProcessManager
{
    private readonly AppController _appController;
    private readonly ILogger<ProcessManager> _logger;

    public ProcessManager(AppController appController, ILogger<ProcessManager> logger)
    {
        _appController = appController;
        _logger = logger;
    }

    public IReadOnlyList<ProcessInfo> GetRunningProcesses()
    {
        var list = new List<ProcessInfo>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate, SessionId FROM Win32_Process");
            using var collection = searcher.Get();
            foreach (var obj in collection.Cast<ManagementObject>())
            {
                using (obj)
                {
                    list.Add(MapWmiProcess(obj, includeOwner: false));
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "WMI process enumeration failed; falling back to Process.GetProcesses().");
            foreach (var proc in Process.GetProcesses())
            {
                using (proc)
                {
                    list.Add(MapManagedProcess(proc));
                }
            }
        }

        return list.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.ProcessId).ToList();
    }

    public ProcessInfo? GetProcessInfo(int processId)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate, SessionId FROM Win32_Process WHERE ProcessId = {processId}");
            using var collection = searcher.Get();
            var obj = collection.Cast<ManagementObject>().FirstOrDefault();
            if (obj is null)
            {
                return null;
            }

            using (obj)
            {
                return MapWmiProcess(obj, includeOwner: true);
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to query WMI info for PID {Pid}; trying Process.GetProcessById.", processId);
            try
            {
                using var proc = Process.GetProcessById(processId);
                return MapManagedProcess(proc);
            }
            catch
            {
                return null;
            }
        }
    }

    public ProcessTreeInfo? GetProcessTree(int processId)
    {
        var target = GetProcessInfo(processId);
        if (target is null)
        {
            return null;
        }

        var all = GetRunningProcesses();
        var parent = target.ParentProcessId.HasValue
            ? all.FirstOrDefault(p => p.ProcessId == target.ParentProcessId.Value)
            : null;
        var children = all
            .Where(p => p.ParentProcessId == processId)
            .OrderBy(p => p.ProcessId)
            .ToList();

        return new ProcessTreeInfo
        {
            Process = target,
            Parent = parent,
            Children = children
        };
    }

    public OperationResult<ProcessInfo> StartProcess(ProcessStartRequest request)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.ExecutablePath))
        {
            return OperationResult<ProcessInfo>.Fail(ErrorCodes.ValidationFailed, "ExecutablePath is required.");
        }

        var compliance = _appController.CheckCompliance(request.ExecutablePath);
        if (!compliance.IsAllowed && !_appController.GetSnapshot().AuditOnly)
        {
            return OperationResult<ProcessInfo>.Fail(ErrorCodes.PolicyBlocked, compliance.Reason);
        }

        try
        {
            int pid;
            var currentSession = Process.GetCurrentProcess().SessionId;

            if (request.RunInInteractiveUserSession && currentSession == 0)
            {
                pid = StartInActiveUserSession(request);
            }
            else
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = request.ExecutablePath,
                    Arguments = request.Arguments ?? string.Empty,
                    WorkingDirectory = !string.IsNullOrWhiteSpace(request.WorkingDirectory)
                        ? request.WorkingDirectory
                        : Path.GetDirectoryName(request.ExecutablePath) ?? Environment.CurrentDirectory,
                    UseShellExecute = false
                };

                using var started = Process.Start(startInfo);
                if (started is null)
                {
                    return OperationResult<ProcessInfo>.Fail(ErrorCodes.InternalError, "Process.Start returned null.");
                }
                pid = started.Id;
            }

            var info = GetProcessInfo(pid) ?? new ProcessInfo
            {
                ProcessId = pid,
                Name = Path.GetFileName(request.ExecutablePath),
                ExecutablePath = request.ExecutablePath,
                CommandLine = request.Arguments,
                StartTime = DateTimeOffset.UtcNow,
                IsCompliant = compliance.IsAllowed
            };

            _logger.LogInformation("Started process {Path} (PID {Pid}).", request.ExecutablePath, pid);
            return OperationResult<ProcessInfo>.Ok(info, "Process started.");
        }
        catch (UnauthorizedAccessException ex)
        {
            return OperationResult<ProcessInfo>.Fail(ErrorCodes.AccessDenied, ex.Message);
        }
        catch (Win32Exception ex)
        {
            var code = ex.NativeErrorCode == 5 ? ErrorCodes.AccessDenied : ErrorCodes.InternalError;
            return OperationResult<ProcessInfo>.Fail(code, ex.Message);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to start process {Path}.", request.ExecutablePath);
            return OperationResult<ProcessInfo>.Fail(ErrorCodes.InternalError, ex.Message);
        }
    }

    public OperationResult TerminateProcess(int processId, bool force, int gracefulTimeoutMs)
    {
        if (processId <= 4)
        {
            return OperationResult.Fail(ErrorCodes.ProtectedProcess, $"System process PID {processId} cannot be terminated.");
        }

        Process? proc = null;
        try
        {
            proc = Process.GetProcessById(processId);
            string? path = null;
            try { path = proc.MainModule?.FileName; } catch { }

            if (_appController.IsProtectedProcess(processId, proc.ProcessName, path))
            {
                return OperationResult.Fail(ErrorCodes.ProtectedProcess,
                    $"Process '{proc.ProcessName}' (PID {processId}) is protected and cannot be terminated.");
            }

            if (proc.HasExited)
            {
                return OperationResult.Fail(ErrorCodes.ProcessExited, $"Process {processId} has already exited.");
            }

            var closedGracefully = false;
            if (!force || gracefulTimeoutMs > 0)
            {
                try
                {
                    if (proc.CloseMainWindow())
                    {
                        closedGracefully = proc.WaitForExit(Math.Max(0, gracefulTimeoutMs));
                    }
                }
                catch (InvalidOperationException)
                {
                    return OperationResult.Ok("Process exited during graceful termination.");
                }
            }

            if (closedGracefully)
            {
                return OperationResult.Ok("Process terminated gracefully.");
            }

            if (!force)
            {
                return OperationResult.Fail(ErrorCodes.InternalError,
                    $"Process {processId} did not exit within {gracefulTimeoutMs} ms.");
            }

            proc.Kill(entireProcessTree: true);
            proc.WaitForExit(5000);
            _logger.LogInformation("Forcefully terminated process {Name} (PID {Pid}).", proc.ProcessName, processId);
            return OperationResult.Ok("Process terminated forcefully.");
        }
        catch (ArgumentException)
        {
            return OperationResult.Fail(ErrorCodes.ProcessExited, $"Process {processId} does not exist or already exited.");
        }
        catch (InvalidOperationException)
        {
            return OperationResult.Fail(ErrorCodes.ProcessExited, $"Process {processId} exited during termination.");
        }
        catch (Win32Exception ex)
        {
            return OperationResult.Fail(ErrorCodes.AccessDenied, ex.Message);
        }
        catch (UnauthorizedAccessException ex)
        {
            return OperationResult.Fail(ErrorCodes.AccessDenied, ex.Message);
        }
        finally
        {
            proc?.Dispose();
        }
    }

    public OperationResult<int> TerminateProcesses(ProcessKillCriteria criteria)
    {
        if (criteria is null)
        {
            return OperationResult<int>.Fail(ErrorCodes.ValidationFailed, "Kill criteria cannot be null.");
        }

        var hasFilter = criteria.ProcessIds.Count > 0 ||
                        !string.IsNullOrWhiteSpace(criteria.NameContains) ||
                        !string.IsNullOrWhiteSpace(criteria.ExactFileName) ||
                        !string.IsNullOrWhiteSpace(criteria.ExecutablePathPrefix) ||
                        criteria.OnlyNonCompliant;

        if (!hasFilter)
        {
            return OperationResult<int>.Fail(ErrorCodes.ValidationFailed, "At least one termination criterion must be specified.");
        }

        var running = GetRunningProcesses();
        var pidSet = new HashSet<int>(criteria.ProcessIds);

        var targets = running.Where(p =>
        {
            if (p.IsProtected)
            {
                return false;
            }

            if (pidSet.Count > 0 && !pidSet.Contains(p.ProcessId))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(criteria.NameContains) &&
                !p.Name.Contains(criteria.NameContains, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(criteria.ExactFileName) &&
                !string.Equals(
                    AppController.NormalizeProcessName(p.Name),
                    AppController.NormalizeProcessName(criteria.ExactFileName),
                    StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(criteria.ExecutablePathPrefix) &&
                (p.ExecutablePath is null ||
                 !p.ExecutablePath.StartsWith(criteria.ExecutablePathPrefix, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            if (criteria.OnlyNonCompliant && p.IsCompliant)
            {
                return false;
            }

            return true;
        }).ToList();

        var terminatedCount = 0;
        foreach (var target in targets)
        {
            var result = TerminateProcess(target.ProcessId, criteria.Force, criteria.GracefulTimeoutMs);
            if (result.Success)
            {
                terminatedCount++;
            }
        }

        return OperationResult<int>.Ok(terminatedCount, $"Terminated {terminatedCount} of {targets.Count} matched processes.");
    }

    public OperationResult<ProcessInfo> RestartProcess(int processId)
    {
        var existing = GetProcessInfo(processId);
        if (existing is null)
        {
            return OperationResult<ProcessInfo>.Fail(ErrorCodes.NotFound, $"Process {processId} not found.");
        }

        if (existing.IsProtected)
        {
            return OperationResult<ProcessInfo>.Fail(ErrorCodes.ProtectedProcess,
                $"Process '{existing.Name}' (PID {processId}) is protected and cannot be restarted.");
        }

        if (string.IsNullOrWhiteSpace(existing.ExecutablePath))
        {
            return OperationResult<ProcessInfo>.Fail(ErrorCodes.InternalError,
                $"Cannot determine executable path for process {processId}.");
        }

        var args = ExtractArguments(existing.CommandLine, existing.ExecutablePath);
        var killResult = TerminateProcess(processId, force: true, gracefulTimeoutMs: 2000);
        if (!killResult.Success && killResult.ErrorCode != ErrorCodes.ProcessExited)
        {
            return OperationResult<ProcessInfo>.Fail(killResult.ErrorCode ?? ErrorCodes.InternalError, killResult.Message ?? "Failed to stop process.");
        }

        return StartProcess(new ProcessStartRequest
        {
            ExecutablePath = existing.ExecutablePath,
            Arguments = args,
            WorkingDirectory = Path.GetDirectoryName(existing.ExecutablePath),
            RunInInteractiveUserSession = existing.SessionId > 0
        });
    }

    private ProcessInfo MapWmiProcess(ManagementObject obj, bool includeOwner)
    {
        var pid = Convert.ToInt32(obj["ProcessId"]);
        var parentPid = obj["ParentProcessId"] is null ? (int?)null : Convert.ToInt32(obj["ParentProcessId"]);
        var name = obj["Name"]?.ToString() ?? string.Empty;
        var exePath = obj["ExecutablePath"]?.ToString();
        var cmdLine = obj["CommandLine"]?.ToString();
        var sessionId = obj["SessionId"] is null ? 0 : Convert.ToInt32(obj["SessionId"]);
        DateTimeOffset? startTime = null;

        if (obj["CreationDate"]?.ToString() is string creationRaw && !string.IsNullOrEmpty(creationRaw))
        {
            try { startTime = ManagementDateTimeConverter.ToDateTime(creationRaw); } catch { }
        }

        string? user = null;
        if (includeOwner)
        {
            user = TryGetWmiOwner(obj);
        }

        var target = !string.IsNullOrWhiteSpace(exePath) ? exePath : name;
        var compliance = _appController.CheckCompliance(target, pid);

        return new ProcessInfo
        {
            ProcessId = pid,
            ParentProcessId = parentPid,
            Name = name,
            ExecutablePath = exePath,
            CommandLine = cmdLine,
            User = user,
            StartTime = startTime,
            SessionId = sessionId,
            IsProtected = compliance.IsProtectedSystemProcess,
            IsCompliant = compliance.IsAllowed,
            NonComplianceReason = compliance.IsAllowed ? null : compliance.Reason
        };
    }

    private ProcessInfo MapManagedProcess(Process proc)
    {
        string? exePath = null;
        DateTimeOffset? startTime = null;
        try { exePath = proc.MainModule?.FileName; } catch { }
        try { startTime = proc.StartTime; } catch { }

        var target = !string.IsNullOrWhiteSpace(exePath) ? exePath : proc.ProcessName;
        var compliance = _appController.CheckCompliance(target, proc.Id);

        return new ProcessInfo
        {
            ProcessId = proc.Id,
            Name = proc.ProcessName,
            ExecutablePath = exePath,
            StartTime = startTime,
            SessionId = proc.SessionId,
            IsProtected = compliance.IsProtectedSystemProcess,
            IsCompliant = compliance.IsAllowed,
            NonComplianceReason = compliance.IsAllowed ? null : compliance.Reason
        };
    }

    private static string? TryGetWmiOwner(ManagementObject obj)
    {
        try
        {
            var args = new object?[] { null, null };
            var ret = Convert.ToUInt32(obj.InvokeMethod("GetOwner", args));
            if (ret == 0 && args[0] is string user && !string.IsNullOrWhiteSpace(user))
            {
                var domain = args[1] as string;
                return string.IsNullOrWhiteSpace(domain) ? user : $"{domain}\\{user}";
            }
        }
        catch { }

        return null;
    }

    private static string? ExtractArguments(string? commandLine, string executablePath)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        var trimmed = commandLine.Trim();
        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 0 && endQuote + 1 < trimmed.Length)
            {
                return trimmed[(endQuote + 1)..].Trim();
            }
            return null;
        }

        if (trimmed.StartsWith(executablePath, StringComparison.OrdinalIgnoreCase) &&
            trimmed.Length > executablePath.Length)
        {
            return trimmed[executablePath.Length..].Trim();
        }

        var firstSpace = trimmed.IndexOf(' ');
        return firstSpace > 0 ? trimmed[(firstSpace + 1)..].Trim() : null;
    }

    private static int StartInActiveUserSession(ProcessStartRequest request)
    {
        var sessionId = WTSGetActiveConsoleSessionId();
        if (sessionId == 0xFFFFFFFF)
        {
            throw new InvalidOperationException("No active interactive user session found.");
        }

        if (!WTSQueryUserToken(sessionId, out var userToken))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "WTSQueryUserToken failed.");
        }

        var primaryToken = IntPtr.Zero;
        var environment = IntPtr.Zero;
        try
        {
            if (!DuplicateTokenEx(userToken, 0x02000000 /* MAXIMUM_ALLOWED */, IntPtr.Zero, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out primaryToken))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DuplicateTokenEx failed.");
            }

            if (!CreateEnvironmentBlock(out environment, primaryToken, false))
            {
                environment = IntPtr.Zero;
            }

            var commandLine = string.IsNullOrWhiteSpace(request.Arguments)
                ? $"\"{request.ExecutablePath}\""
                : $"\"{request.ExecutablePath}\" {request.Arguments}";

            var startupInfo = new STARTUPINFO
            {
                cb = Marshal.SizeOf<STARTUPINFO>(),
                lpDesktop = "winsta0\\default"
            };

            var workingDir = !string.IsNullOrWhiteSpace(request.WorkingDirectory)
                ? request.WorkingDirectory
                : Path.GetDirectoryName(request.ExecutablePath);

            const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
            var flags = environment != IntPtr.Zero ? CREATE_UNICODE_ENVIRONMENT : 0;

            if (!CreateProcessAsUser(
                    primaryToken,
                    request.ExecutablePath,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    flags,
                    environment,
                    workingDir,
                    ref startupInfo,
                    out var processInfo))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessAsUser failed.");
            }

            CloseHandle(processInfo.hThread);
            CloseHandle(processInfo.hProcess);
            return processInfo.dwProcessId;
        }
        finally
        {
            if (environment != IntPtr.Zero) DestroyEnvironmentBlock(environment);
            if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            CloseHandle(userToken);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr existingToken,
        uint desiredAccess,
        IntPtr tokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr newToken);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr environment);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUser(
        IntPtr token,
        string? applicationName,
        string commandLine,
        IntPtr processAttributes,
        IntPtr threadAttributes,
        bool inheritHandles,
        uint creationFlags,
        IntPtr environment,
        string? currentDirectory,
        ref STARTUPINFO startupInfo,
        out PROCESS_INFORMATION processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
