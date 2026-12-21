using System.Net;
using DigitalGulag.Contracts;
using DigitalGulag.Service.NetworkControl;

namespace DigitalGulag.Service.Validation;

/// <summary>
/// Validates application and network rules and policy snapshots before applying them.
/// </summary>
public static class RuleValidator
{
    public static List<RuleValidationError> ValidateAppRule(AppRule? rule)
    {
        var errors = new List<RuleValidationError>();
        if (rule is null)
        {
            errors.Add(new RuleValidationError(null, "rule", "Rule cannot be null."));
            return errors;
        }

        if (string.IsNullOrWhiteSpace(rule.Name))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.Name), "Rule name is required."));
        }

        if (string.IsNullOrWhiteSpace(rule.MatchValue))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.MatchValue), "Match value is required."));
        }
        else
        {
            switch (rule.MatchType)
            {
                case AppMatchType.Sha256:
                    var normalized = NormalizeHex(rule.MatchValue);
                    if (normalized.Length != 64 || !normalized.All(Uri.IsHexDigit))
                    {
                        errors.Add(new RuleValidationError(rule.Id, nameof(rule.MatchValue),
                            "SHA-256 hash must contain exactly 64 hexadecimal characters."));
                    }
                    break;

                case AppMatchType.FullPath:
                    if (!Path.IsPathRooted(rule.MatchValue) || rule.MatchValue.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
                    {
                        errors.Add(new RuleValidationError(rule.Id, nameof(rule.MatchValue),
                            "FullPath must be a valid rooted Windows path."));
                    }
                    break;

                case AppMatchType.FileName:
                    if (rule.MatchValue.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                    {
                        errors.Add(new RuleValidationError(rule.Id, nameof(rule.MatchValue),
                            "FileName contains invalid filename characters."));
                    }
                    break;

                case AppMatchType.Publisher:
                    break;

                default:
                    errors.Add(new RuleValidationError(rule.Id, nameof(rule.MatchType), "Unsupported match type."));
                    break;
            }
        }

        if (rule.StartsAt.HasValue && rule.EndsAt.HasValue && rule.EndsAt.Value <= rule.StartsAt.Value)
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.EndsAt), "EndsAt must be later than StartsAt."));
        }

        return errors;
    }

    public static List<RuleValidationError> ValidateAppPolicy(AppPolicySnapshot? policy)
    {
        var errors = new List<RuleValidationError>();
        if (policy is null)
        {
            errors.Add(new RuleValidationError(null, "policy", "Policy snapshot cannot be null."));
            return errors;
        }

        if (!Enum.IsDefined(policy.Mode))
        {
            errors.Add(new RuleValidationError(null, nameof(policy.Mode), $"Unsupported app policy mode: {policy.Mode}."));
        }

        var seenIds = new HashSet<Guid>();
        foreach (var rule in policy.Rules)
        {
            errors.AddRange(ValidateAppRule(rule));
            if (rule is not null && rule.Id != Guid.Empty && !seenIds.Add(rule.Id))
            {
                errors.Add(new RuleValidationError(rule.Id, nameof(rule.Id), $"Duplicate rule Id: {rule.Id}."));
            }
        }

        return errors;
    }

    public static List<RuleValidationError> ValidateNetworkRule(NetworkRule? rule)
    {
        var errors = new List<RuleValidationError>();
        if (rule is null)
        {
            errors.Add(new RuleValidationError(null, "rule", "Network rule cannot be null."));
            return errors;
        }

        if (string.IsNullOrWhiteSpace(rule.Name))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.Name), "Rule name is required."));
        }

        if (!Enum.IsDefined(rule.Action))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.Action), "Unsupported network rule action."));
        }

        if (!Enum.IsDefined(rule.Direction))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.Direction), "Unsupported network direction."));
        }

        if (!Enum.IsDefined(rule.Protocol))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.Protocol), "Unsupported network protocol."));
        }

        foreach (var addr in rule.LocalAddresses)
        {
            if (!IsValidAddressOrCidr(addr))
            {
                errors.Add(new RuleValidationError(rule.Id, nameof(rule.LocalAddresses),
                    $"Invalid local IP address or CIDR: '{addr}'."));
            }
        }

        foreach (var addr in rule.RemoteAddresses)
        {
            if (!IsValidAddressOrCidr(addr))
            {
                errors.Add(new RuleValidationError(rule.Id, nameof(rule.RemoteAddresses),
                    $"Invalid remote IP address or CIDR: '{addr}'."));
            }
        }

        foreach (var domain in rule.RemoteDomains)
        {
            if (string.IsNullOrWhiteSpace(domain) || Uri.CheckHostName(domain.Trim()) == UriHostNameType.Unknown)
            {
                errors.Add(new RuleValidationError(rule.Id, nameof(rule.RemoteDomains),
                    $"Invalid domain name: '{domain}'."));
            }
        }

        if (!IsValidPortSpec(rule.LocalPorts))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.LocalPorts),
                $"Invalid local port specification: '{rule.LocalPorts}'."));
        }

        if (!IsValidPortSpec(rule.RemotePorts))
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.RemotePorts),
                $"Invalid remote port specification: '{rule.RemotePorts}'."));
        }

        if (!string.IsNullOrWhiteSpace(rule.LocalPorts) || !string.IsNullOrWhiteSpace(rule.RemotePorts))
        {
            if (rule.Protocol is not (NetworkProtocol.Tcp or NetworkProtocol.Udp))
            {
                errors.Add(new RuleValidationError(rule.Id, nameof(rule.Protocol),
                    "Port filters require protocol to be Tcp or Udp."));
            }
        }

        if (!string.IsNullOrWhiteSpace(rule.ApplicationPath))
        {
            if (!Path.IsPathRooted(rule.ApplicationPath) || rule.ApplicationPath.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
            {
                errors.Add(new RuleValidationError(rule.Id, nameof(rule.ApplicationPath),
                    "ApplicationPath must be a valid rooted Windows path."));
            }
        }

        if (rule.StartsAt.HasValue && rule.EndsAt.HasValue && rule.EndsAt.Value <= rule.StartsAt.Value)
        {
            errors.Add(new RuleValidationError(rule.Id, nameof(rule.EndsAt), "EndsAt must be later than StartsAt."));
        }

        return errors;
    }

    public static List<RuleValidationError> ValidateNetworkPolicy(NetworkPolicySnapshot? policy)
    {
        var errors = new List<RuleValidationError>();
        if (policy is null)
        {
            errors.Add(new RuleValidationError(null, "policy", "Network policy snapshot cannot be null."));
            return errors;
        }

        if (!Enum.IsDefined(policy.Mode))
        {
            errors.Add(new RuleValidationError(null, nameof(policy.Mode), $"Unsupported network policy mode: {policy.Mode}."));
        }

        foreach (var endpoint in policy.ControlServerEndpoints)
        {
            if (!IsValidEndpointOrCidr(endpoint))
            {
                errors.Add(new RuleValidationError(null, nameof(policy.ControlServerEndpoints),
                    $"Invalid control server endpoint or CIDR: '{endpoint}'."));
            }
        }

        foreach (var addr in policy.ServiceExcludedAddresses)
        {
            if (!IsValidAddressOrCidr(addr))
            {
                errors.Add(new RuleValidationError(null, nameof(policy.ServiceExcludedAddresses),
                    $"Invalid excluded address or CIDR: '{addr}'."));
            }
        }

        var seenIds = new HashSet<Guid>();
        foreach (var rule in policy.Rules)
        {
            errors.AddRange(ValidateNetworkRule(rule));
            if (rule is not null && rule.Id != Guid.Empty && !seenIds.Add(rule.Id))
            {
                errors.Add(new RuleValidationError(rule.Id, nameof(rule.Id), $"Duplicate rule Id: {rule.Id}."));
            }
        }

        return errors;
    }

    public static bool IsValidAddressOrCidr(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (trimmed == "*")
        {
            return true;
        }

        return IpRangeMath.TryParseCidr(trimmed, out _, out _);
    }

    public static bool IsValidEndpointOrCidr(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (IsValidAddressOrCidr(trimmed))
        {
            return true;
        }

        return IPEndPoint.TryParse(trimmed, out _);
    }

    public static bool IsValidPortSpec(string? spec)
    {
        if (string.IsNullOrWhiteSpace(spec))
        {
            return true;
        }

        if (spec.Trim() == "*")
        {
            return true;
        }

        var parts = spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0)
        {
            return false;
        }

        foreach (var part in parts)
        {
            var range = part.Split('-', StringSplitOptions.TrimEntries);
            if (range.Length == 1)
            {
                if (!ushort.TryParse(range[0], out var port) || port == 0)
                {
                    return false;
                }
            }
            else if (range.Length == 2)
            {
                if (!ushort.TryParse(range[0], out var start) ||
                    !ushort.TryParse(range[1], out var end) ||
                    start == 0 || end == 0 || start > end)
                {
                    return false;
                }
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    public static string NormalizeHex(string value) =>
        new(value.Where(c => !char.IsWhiteSpace(c) && c != '-' && c != ':').ToArray());
}
