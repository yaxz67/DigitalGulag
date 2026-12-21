namespace DigitalGulag.Service.Configuration;

/// <summary>
/// Configuration options bound from the "DigitalGulag" section of appsettings.json.
/// </summary>
public sealed class ServiceOptions
{
    public const string SectionName = "DigitalGulag";

    /// <summary>Local Named Pipe name for the StreamJsonRpc server.</summary>
    public string PipeName { get; set; } = "DigitalGulag.Service";

    /// <summary>Path to the local JSON file storing persistent policy state across reboots.</summary>
    public string StateFilePath { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DigitalGulag", "state.json");

    /// <summary>WQL polling interval (seconds) for __InstanceCreationEvent / __InstanceDeletionEvent.</summary>
    public int WmiPollIntervalSeconds { get; set; } = 1;

    /// <summary>Interval (seconds) for checking temporary rule expiration locally.</summary>
    public int ExpirationCheckIntervalSeconds { get; set; } = 5;

    /// <summary>Optional central server IP/CIDR endpoints that must remain reachable under network restrictions.</summary>
    public List<string> ControlServerEndpoints { get; set; } = [];

    /// <summary>Optional service/LAN IP/CIDR exclusions (e.g. file-transfer hosts).</summary>
    public List<string> ServiceExcludedAddresses { get; set; } = [];

    /// <summary>Optional base URL of the central control server (not yet implemented).</summary>
    public string? ControlServerUrl { get; set; }

    /// <summary>
    /// If true, software install/uninstall operations require the service process to run elevated (Administrator/SYSTEM).
    /// </summary>
    public bool RequireAdminForSoftwareOperations { get; set; } = true;

    /// <summary>
    /// Process names (case-insensitive, with or without .exe) that can never be terminated or blocked.
    /// </summary>
    public List<string> ProtectedProcessNames { get; set; } =
    [
        "System",
        "Idle",
        "Registry",
        "Memory Compression",
        "smss",
        "csrss",
        "wininit",
        "services",
        "lsass",
        "winlogon",
        "svchost",
        "dwm",
        "fontdrvhost",
        "sihost",
        "taskhostw",
        "lsaiso",
        "Secure System",
        "DigitalGulag.Service"
    ];

    /// <summary>
    /// Additional OS shell/host processes implicitly allowed in Whitelist mode so the desktop stays usable.
    /// </summary>
    public List<string> WhitelistSystemExceptions { get; set; } =
    [
        "explorer",
        "conhost",
        "ctfmon",
        "audiodg",
        "RuntimeBroker",
        "ShellExperienceHost",
        "StartMenuExperienceHost",
        "SearchHost",
        "TextInputHost",
        "SecurityHealthService",
        "MsMpEng",
        "dllhost",
        "WmiPrvSE",
        "spoolsv"
    ];
}
