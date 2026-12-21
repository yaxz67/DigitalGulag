using System.Net;
using System.Net.Sockets;

namespace DigitalGulag.Service.NetworkControl;

/// <summary>
/// IPv4 (uint) and IPv6 (UInt128) CIDR parsing, complement computation, and Windows Firewall range formatting.
/// </summary>
public static class IpRangeMath
{
    public readonly record struct IPv4Range(uint Start, uint End);
    public readonly record struct IPv6Range(UInt128 Start, UInt128 End);

    /// <summary>Non-internet IPv4 blocks (unspecified, RFC1918, loopback, link-local, multicast, reserved).</summary>
    public static readonly string[] NonPublicIPv4Cidrs =
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4"
    ];

    /// <summary>Local/LAN IPv4 blocks (RFC1918 + link-local).</summary>
    public static readonly string[] LocalIPv4Cidrs =
    [
        "10.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16"
    ];

    /// <summary>Non-internet IPv6 blocks (unspecified, loopback, ULA, link-local, multicast).</summary>
    public static readonly string[] NonPublicIPv6Cidrs =
    [
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8"
    ];

    /// <summary>Local/LAN IPv6 blocks (ULA + link-local).</summary>
    public static readonly string[] LocalIPv6Cidrs =
    [
        "fc00::/7",
        "fe80::/10"
    ];

    public static bool TryParseCidr(string value, out IPAddress address, out int prefixLength)
    {
        address = IPAddress.None;
        prefixLength = 0;

        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        var slashIndex = trimmed.IndexOf('/');
        if (slashIndex < 0)
        {
            if (!IPAddress.TryParse(trimmed, out var parsed))
            {
                return false;
            }

            if (parsed.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            {
                return false;
            }

            address = parsed;
            prefixLength = parsed.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            return true;
        }

        var ipPart = trimmed[..slashIndex];
        var prefixPart = trimmed[(slashIndex + 1)..];
        if (!IPAddress.TryParse(ipPart, out var baseIp) || !int.TryParse(prefixPart, out var prefix))
        {
            return false;
        }

        var maxPrefix = baseIp.AddressFamily switch
        {
            AddressFamily.InterNetwork => 32,
            AddressFamily.InterNetworkV6 => 128,
            _ => -1
        };

        if (maxPrefix < 0 || prefix < 0 || prefix > maxPrefix)
        {
            return false;
        }

        address = baseIp;
        prefixLength = prefix;
        return true;
    }

    /// <summary>
    /// Extracts the IP/CIDR portion from either an IP/CIDR string or an IP:port endpoint string.
    /// </summary>
    public static string? ExtractAddressOrCidr(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return null;
        }

        var trimmed = input.Trim();
        if (TryParseCidr(trimmed, out _, out _))
        {
            return trimmed;
        }

        if (IPEndPoint.TryParse(trimmed, out var endpoint))
        {
            return endpoint.Address.ToString();
        }

        return null;
    }

    public static IPv4Range ToIPv4Range(IPAddress address, int prefixLength)
    {
        var bytes = address.GetAddressBytes();
        uint ip = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        uint mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        uint start = ip & mask;
        uint end = start | ~mask;
        return new IPv4Range(start, end);
    }

    public static IPv6Range ToIPv6Range(IPAddress address, int prefixLength)
    {
        var bytes = address.GetAddressBytes();
        UInt128 ip = UInt128.Zero;
        foreach (var b in bytes)
        {
            ip = (ip << 8) | b;
        }

        UInt128 mask = prefixLength == 0 ? UInt128.Zero : UInt128.MaxValue << (128 - prefixLength);
        UInt128 start = ip & mask;
        UInt128 end = start | ~mask;
        return new IPv6Range(start, end);
    }

    public static List<IPv4Range> SubtractIPv4(IEnumerable<IPv4Range> source, IEnumerable<IPv4Range> exclusions)
    {
        var result = MergeIPv4(source);
        var mergedExclusions = MergeIPv4(exclusions);

        foreach (var ex in mergedExclusions)
        {
            var next = new List<IPv4Range>(result.Count + 1);
            foreach (var r in result)
            {
                if (ex.End < r.Start || ex.Start > r.End)
                {
                    next.Add(r);
                    continue;
                }

                if (ex.Start > r.Start)
                {
                    next.Add(new IPv4Range(r.Start, ex.Start - 1));
                }

                if (ex.End < r.End)
                {
                    next.Add(new IPv4Range(ex.End + 1, r.End));
                }
            }
            result = next;
            if (result.Count == 0)
            {
                break;
            }
        }

        return result;
    }

    public static List<IPv6Range> SubtractIPv6(IEnumerable<IPv6Range> source, IEnumerable<IPv6Range> exclusions)
    {
        var result = MergeIPv6(source);
        var mergedExclusions = MergeIPv6(exclusions);

        foreach (var ex in mergedExclusions)
        {
            var next = new List<IPv6Range>(result.Count + 1);
            foreach (var r in result)
            {
                if (ex.End < r.Start || ex.Start > r.End)
                {
                    next.Add(r);
                    continue;
                }

                if (ex.Start > r.Start)
                {
                    next.Add(new IPv6Range(r.Start, ex.Start - 1));
                }

                if (ex.End < r.End)
                {
                    next.Add(new IPv6Range(ex.End + 1, r.End));
                }
            }
            result = next;
            if (result.Count == 0)
            {
                break;
            }
        }

        return result;
    }

    public static List<IPv4Range> ComputePublicIPv4Ranges(IEnumerable<string> extraExcludedCidrs)
    {
        var exclusions = new List<IPv4Range>();
        foreach (var cidr in NonPublicIPv4Cidrs.Concat(extraExcludedCidrs))
        {
            if (TryParseCidr(cidr, out var ip, out var prefix) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                exclusions.Add(ToIPv4Range(ip, prefix));
            }
        }

        return SubtractIPv4([new IPv4Range(0u, uint.MaxValue)], exclusions);
    }

    public static List<IPv6Range> ComputePublicIPv6Ranges(IEnumerable<string> extraExcludedCidrs)
    {
        var exclusions = new List<IPv6Range>();
        foreach (var cidr in NonPublicIPv6Cidrs.Concat(extraExcludedCidrs))
        {
            if (TryParseCidr(cidr, out var ip, out var prefix) && ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                exclusions.Add(ToIPv6Range(ip, prefix));
            }
        }

        return SubtractIPv6([new IPv6Range(UInt128.Zero, UInt128.MaxValue)], exclusions);
    }

    public static List<IPv4Range> ComputeLocalIPv4Ranges(IEnumerable<string> extraExcludedCidrs)
    {
        var baseRanges = LocalIPv4Cidrs
            .Select(c => TryParseCidr(c, out var ip, out var prefix) ? ToIPv4Range(ip, prefix) : default)
            .ToList();

        var exclusions = new List<IPv4Range>();
        foreach (var cidr in extraExcludedCidrs)
        {
            if (TryParseCidr(cidr, out var ip, out var prefix) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                exclusions.Add(ToIPv4Range(ip, prefix));
            }
        }

        return SubtractIPv4(baseRanges, exclusions);
    }

    public static List<IPv6Range> ComputeLocalIPv6Ranges(IEnumerable<string> extraExcludedCidrs)
    {
        var baseRanges = LocalIPv6Cidrs
            .Select(c => TryParseCidr(c, out var ip, out var prefix) ? ToIPv6Range(ip, prefix) : default)
            .ToList();

        var exclusions = new List<IPv6Range>();
        foreach (var cidr in extraExcludedCidrs)
        {
            if (TryParseCidr(cidr, out var ip, out var prefix) && ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                exclusions.Add(ToIPv6Range(ip, prefix));
            }
        }

        return SubtractIPv6(baseRanges, exclusions);
    }

    public static string FormatIPv4Range(IPv4Range range)
    {
        var start = UIntToIPv4(range.Start).ToString();
        if (range.Start == range.End)
        {
            return start;
        }
        return $"{start}-{UIntToIPv4(range.End)}";
    }

    public static string FormatIPv6Range(IPv6Range range)
    {
        var start = UInt128ToIPv6(range.Start).ToString();
        if (range.Start == range.End)
        {
            return start;
        }
        return $"{start}-{UInt128ToIPv6(range.End)}";
    }

    public static List<string> SubtractExclusionsFromAddresses(IEnumerable<string> addresses, IEnumerable<string> exclusionCidrs)
    {
        var v4Source = new List<IPv4Range>();
        var v6Source = new List<IPv6Range>();
        var hasWildcard = false;

        foreach (var addr in addresses)
        {
            if (addr.Trim() == "*")
            {
                hasWildcard = true;
                break;
            }

            if (TryParseCidr(addr, out var ip, out var prefix))
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    v4Source.Add(ToIPv4Range(ip, prefix));
                }
                else
                {
                    v6Source.Add(ToIPv6Range(ip, prefix));
                }
            }
        }

        if (hasWildcard)
        {
            v4Source = [new IPv4Range(0u, uint.MaxValue)];
            v6Source = [new IPv6Range(UInt128.Zero, UInt128.MaxValue)];
        }

        var v4Ex = new List<IPv4Range>();
        var v6Ex = new List<IPv6Range>();
        foreach (var ex in exclusionCidrs)
        {
            if (TryParseCidr(ex, out var ip, out var prefix))
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    v4Ex.Add(ToIPv4Range(ip, prefix));
                }
                else
                {
                    v6Ex.Add(ToIPv6Range(ip, prefix));
                }
            }
        }

        var result = new List<string>();
        if (v4Source.Count > 0)
        {
            result.AddRange(SubtractIPv4(v4Source, v4Ex).Select(FormatIPv4Range));
        }

        if (v6Source.Count > 0)
        {
            result.AddRange(SubtractIPv6(v6Source, v6Ex).Select(FormatIPv6Range));
        }

        return result;
    }

    private static List<IPv4Range> MergeIPv4(IEnumerable<IPv4Range> ranges)
    {
        var sorted = ranges.OrderBy(r => r.Start).ThenBy(r => r.End).ToList();
        if (sorted.Count == 0)
        {
            return sorted;
        }

        var merged = new List<IPv4Range> { sorted[0] };
        for (var i = 1; i < sorted.Count; i++)
        {
            var last = merged[^1];
            var cur = sorted[i];
            if (cur.Start <= last.End || (last.End < uint.MaxValue && cur.Start == last.End + 1))
            {
                merged[^1] = new IPv4Range(last.Start, Math.Max(last.End, cur.End));
            }
            else
            {
                merged.Add(cur);
            }
        }

        return merged;
    }

    private static List<IPv6Range> MergeIPv6(IEnumerable<IPv6Range> ranges)
    {
        var sorted = ranges.OrderBy(r => r.Start).ThenBy(r => r.End).ToList();
        if (sorted.Count == 0)
        {
            return sorted;
        }

        var merged = new List<IPv6Range> { sorted[0] };
        for (var i = 1; i < sorted.Count; i++)
        {
            var last = merged[^1];
            var cur = sorted[i];
            if (cur.Start <= last.End || (last.End < UInt128.MaxValue && cur.Start == last.End + 1))
            {
                merged[^1] = new IPv6Range(last.Start, cur.End > last.End ? cur.End : last.End);
            }
            else
            {
                merged.Add(cur);
            }
        }

        return merged;
    }

    private static IPAddress UIntToIPv4(uint value) =>
        new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);

    private static IPAddress UInt128ToIPv6(UInt128 value)
    {
        var bytes = new byte[16];
        for (var i = 15; i >= 0; i--)
        {
            bytes[i] = (byte)(value & 0xFF);
            value >>= 8;
        }
        return new IPAddress(bytes);
    }
}
