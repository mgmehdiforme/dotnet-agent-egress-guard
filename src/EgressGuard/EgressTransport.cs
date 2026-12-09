using System.Net;
using System.Net.Sockets;

namespace EgressGuard;

/// <summary>
/// The transport half of the guard. Checking a URL and then letting the HTTP stack resolve the name again leaves a gap:
/// the second DNS answer can be different (DNS rebinding). This handler resolves once, vets every address and connects
/// to exactly the address it vetted. It also never follows redirects, stores cookies or uses a system proxy.
/// </summary>
public static class EgressTransport
{
    public static SocketsHttpHandler Create(EgressPolicy policy, IDnsResolver? resolver = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Freeze();
        var dns = resolver ?? SystemDnsResolver.Instance;

        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = policy.Timeout,
            ConnectCallback = (context, ct) => ConnectAsync(policy, dns, context.DnsEndPoint, ct),
        };
    }

    internal static async ValueTask<Stream> ConnectAsync(EgressPolicy policy, IDnsResolver dns, DnsEndPoint endpoint, CancellationToken ct)
    {
        var enforce = policy.Mode == EgressMode.Enforce;
        var isLiteral = IPAddress.TryParse(endpoint.Host, out var literal);
        var host = isLiteral ? HostRule.Normalize(literal!) : endpoint.Host.TrimEnd('.').ToLowerInvariant();

        // Allow-list first: a name that is not on the list is never sent to DNS (a lookup is already an outbound message).
        var rule = policy.MatchEndpoint(host, endpoint.Port);
        if (enforce && rule is null)
        {
            throw new EgressBlockedException(BlockReason.HostNotAllowed, $"{host}:{endpoint.Port} is not on the allow-list");
        }

        IReadOnlyList<IPAddress> addresses;
        try
        {
            addresses = isLiteral ? [literal!] : await dns.ResolveAsync(host, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new EgressBlockedException(BlockReason.DnsFailure, $"{host} could not be resolved ({ex.GetType().Name})");
        }

        if (enforce)
        {
            var verdict = EgressInspector.CheckAddresses(host, rule!, addresses);
            if (!verdict.Allowed)
            {
                throw new EgressBlockedException(verdict.Reason, verdict.Detail);
            }
        }

        Exception? last = null;
        foreach (var address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, endpoint.Port), ct).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception ex)
            {
                socket.Dispose();
                if (ex is not SocketException)
                {
                    throw;
                }

                last = ex;
            }
        }

        throw last ?? new SocketException((int)SocketError.HostNotFound);
    }
}
