using System.Net;
using System.Net.Sockets;

namespace EgressGuard;

/// <summary>
/// The decision logic, with no I/O except DNS. Use it directly when a tool does not go through <see cref="HttpClient"/>
/// (a browser, a git clone, a database connection string) and you still want the same answer.
/// </summary>
public sealed class EgressInspector(EgressPolicy policy, IDnsResolver? resolver = null)
{
    private readonly IDnsResolver _resolver = resolver ?? SystemDnsResolver.Instance;

    public EgressPolicy Policy { get; } = Frozen(policy);

    private static EgressPolicy Frozen(EgressPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Freeze();
        return policy;
    }

    /// <summary>Checks that need no network: URL shape, allow-list, scheme, method.</summary>
    public EgressVerdict CheckUrl(Uri? uri, string method = "GET")
    {
        if (uri is null || !uri.IsAbsoluteUri)
        {
            return EgressVerdict.Block(BlockReason.InvalidUrl, "the URL is missing or not absolute");
        }

        var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        if (!isHttp && !isHttps)
        {
            return EgressVerdict.Block(BlockReason.SchemeNotAllowed, $"scheme '{uri.Scheme}' is not http(s)");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return EgressVerdict.Block(BlockReason.UserInfoInUrl, "the URL carries user info before '@'; the real host is the part after it");
        }

        var host = NormalizeHost(uri);
        if (host.Length == 0)
        {
            return EgressVerdict.Block(BlockReason.InvalidUrl, "the URL has no host");
        }

        if (host.Length > 253)
        {
            return EgressVerdict.Block(BlockReason.InvalidUrl, "the host name is longer than DNS allows");
        }

        var rule = Policy.Match(host, uri.Port, uri.Scheme);
        if (rule is null)
        {
            return EgressVerdict.Block(BlockReason.HostNotAllowed, $"{host}:{uri.Port} is not on the allow-list");
        }

        if (isHttp && Policy.RequireHttps)
        {
            return EgressVerdict.Block(BlockReason.SchemeNotAllowed, "plain http is not allowed; use https", rule);
        }

        if (!Policy.AllowedMethods.Contains(method))
        {
            return EgressVerdict.Block(BlockReason.MethodNotAllowed, $"method {method} is not allowed for tools", rule);
        }

        return EgressVerdict.Allow(rule, []);
    }

    /// <summary>The full check: <see cref="CheckUrl"/>, then resolve the host and vet every address it resolves to.</summary>
    public async ValueTask<EgressVerdict> CheckAsync(Uri? uri, string method = "GET", CancellationToken cancellationToken = default)
    {
        var verdict = CheckUrl(uri, method);
        if (!verdict.Allowed)
        {
            return verdict;
        }

        return await CheckEndpointAsync(NormalizeHost(uri!), verdict.Rule!, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Resolve <paramref name="host"/> and vet the addresses against <paramref name="rule"/>.</summary>
    public async ValueTask<EgressVerdict> CheckEndpointAsync(string host, HostRule rule, CancellationToken cancellationToken = default)
    {
        IReadOnlyList<IPAddress> addresses;
        if (IPAddress.TryParse(host, out var literal))
        {
            addresses = [literal];
        }
        else
        {
            try
            {
                addresses = await _resolver.ResolveAsync(host, cancellationToken).ConfigureAwait(false);
            }
            catch (SocketException ex)
            {
                return EgressVerdict.Block(BlockReason.DnsFailure, $"{host} did not resolve ({ex.SocketErrorCode})", rule);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // A resolver that throws anything else must not turn into an unhandled error in an agent loop.
                return EgressVerdict.Block(BlockReason.DnsFailure, $"{host} could not be resolved ({ex.GetType().Name})", rule);
            }
        }

        return CheckAddresses(host, rule, addresses);
    }

    /// <summary>
    /// Every address must be acceptable. One private address in the answer blocks the request:
    /// the client could connect to any of them.
    /// </summary>
    public static EgressVerdict CheckAddresses(string host, HostRule rule, IReadOnlyList<IPAddress> addresses)
    {
        if (addresses.Count == 0)
        {
            return EgressVerdict.Block(BlockReason.DnsFailure, $"{host} resolved to no addresses", rule);
        }

        foreach (var address in addresses)
        {
            var kind = IpRanges.Classify(address);
            if (kind == IpKind.Public)
            {
                continue;
            }

            if (rule.AllowInternal && IpRanges.IsInternalKind(kind))
            {
                continue;
            }

            return EgressVerdict.Block(BlockReason.PrivateAddress, $"{host} resolves to {address}: {IpRanges.Describe(kind)}", rule, addresses);
        }

        return EgressVerdict.Allow(rule, addresses);
    }

    /// <summary>Lower-case ASCII host without a trailing dot; IP literals in their canonical form.</summary>
    public static string NormalizeHost(Uri uri)
    {
        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 && IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var ip))
        {
            return HostRule.Normalize(ip);
        }

        return uri.IdnHost.TrimEnd('.').ToLowerInvariant();
    }
}
