using System.Globalization;
using System.Net;

namespace EgressGuard;

/// <summary>
/// One allow-list entry: <c>api.example.com</c>, <c>api.example.com:8443</c>, <c>*.example.com</c> or an IP literal
/// (<c>10.0.0.5</c>, <c>[::1]:8080</c>). Never a URL, never a bare <c>*</c>.
/// </summary>
public sealed record HostRule
{
    private static readonly IdnMapping Idn = new();

    private HostRule(string pattern, string host, int? port, bool wildcard, bool allowInternal)
    {
        Pattern = pattern;
        Host = host;
        Port = port;
        IsWildcard = wildcard;
        AllowInternal = allowInternal;
    }

    /// <summary>The entry as written by the application (used in logs and metrics).</summary>
    public string Pattern { get; }

    /// <summary>Lower-case ASCII host (punycode for international names), without the <c>*.</c> prefix.</summary>
    public string Host { get; }

    /// <summary>Explicit port, or <c>null</c> for the scheme default (443, or 80 for plain HTTP when it is enabled).</summary>
    public int? Port { get; }

    /// <summary><c>*.example.com</c>: any subdomain, but not <c>example.com</c> itself.</summary>
    public bool IsWildcard { get; }

    /// <summary>The host may resolve to a private, loopback or unique-local address. Link-local stays blocked.</summary>
    public bool AllowInternal { get; }

    public static HostRule Parse(string entry, bool allowInternal = false)
    {
        if (!TryParse(entry, allowInternal, out var rule, out var error))
        {
            throw new ArgumentException($"Invalid allow-list entry '{entry}': {error}", nameof(entry));
        }

        return rule!;
    }

    public static bool TryParse(string? entry, bool allowInternal, out HostRule? rule, out string? error)
    {
        rule = null;
        error = null;
        var text = entry?.Trim() ?? "";
        if (text.Length == 0)
        {
            error = "empty entry";
            return false;
        }

        if (text.Contains("://", StringComparison.Ordinal) || text.IndexOfAny(['/', '?', '#', '@', ' ', '\\']) >= 0)
        {
            error = "use a host name with an optional port, not a URL";
            return false;
        }

        var wildcard = false;
        var rest = text;
        if (rest.StartsWith("*.", StringComparison.Ordinal))
        {
            wildcard = true;
            rest = rest[2..];
        }

        if (rest.Contains('*', StringComparison.Ordinal))
        {
            error = "a wildcard is only allowed as a leading '*.' (and never '*' alone)";
            return false;
        }

        string hostPart;
        int? port = null;
        if (rest.StartsWith('['))
        {
            var close = rest.IndexOf(']', StringComparison.Ordinal);
            if (close < 0)
            {
                error = "missing ']' in IPv6 literal";
                return false;
            }

            hostPart = rest[1..close];
            var tail = rest[(close + 1)..];
            if (tail.Length > 0)
            {
                if (tail[0] != ':' || !TryParsePort(tail[1..], out var p))
                {
                    error = "invalid port";
                    return false;
                }

                port = p;
            }

            if (!IPAddress.TryParse(hostPart, out var v6) || v6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                error = "invalid IPv6 literal";
                return false;
            }
        }
        else
        {
            var colon = rest.LastIndexOf(':');
            if (colon >= 0 && rest.IndexOf(':', StringComparison.Ordinal) != colon)
            {
                error = "write IPv6 literals in brackets, for example [::1]:8080";
                return false;
            }

            if (colon >= 0)
            {
                if (!TryParsePort(rest[(colon + 1)..], out var p))
                {
                    error = "invalid port";
                    return false;
                }

                port = p;
                rest = rest[..colon];
            }

            hostPart = rest;
        }

        hostPart = hostPart.TrimEnd('.');
        if (hostPart.Length == 0)
        {
            error = "missing host";
            return false;
        }

        string host;
        if (IPAddress.TryParse(hostPart, out var ip))
        {
            if (wildcard)
            {
                error = "a wildcard cannot be combined with an IP address";
                return false;
            }

            host = Normalize(ip);
        }
        else
        {
            try
            {
                host = Idn.GetAscii(hostPart).ToLowerInvariant();
            }
            catch (ArgumentException)
            {
                error = "not a valid host name";
                return false;
            }

            if (Uri.CheckHostName(host) != UriHostNameType.Dns)
            {
                error = "not a valid host name";
                return false;
            }

            if (wildcard && !host.Contains('.', StringComparison.Ordinal))
            {
                error = "a wildcard needs at least a registrable domain, for example *.example.com";
                return false;
            }
        }

        rule = new HostRule(text, host, port, wildcard, allowInternal);
        return true;
    }

    /// <summary>Does this rule cover <paramref name="host"/> (already normalized) on <paramref name="port"/>?</summary>
    public bool Matches(string host, int port, int defaultPort)
    {
        if ((Port ?? defaultPort) != port)
        {
            return false;
        }

        return MatchesHost(host);
    }

    internal bool MatchesHost(string host) => IsWildcard
        ? host.Length > Host.Length + 1 && host.EndsWith(Host, StringComparison.Ordinal) && host[host.Length - Host.Length - 1] == '.'
        : string.Equals(host, Host, StringComparison.Ordinal);

    internal static string Normalize(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        return ip.ToString().ToLowerInvariant();
    }

    private static bool TryParsePort(string text, out int port) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is > 0 and <= 65535;
}
