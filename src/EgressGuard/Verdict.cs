using System.Net;

namespace EgressGuard;

/// <summary>Why a request was stopped. Stable names: they are used as metric tags and in the message a tool returns.</summary>
public enum BlockReason
{
    None,
    InvalidUrl,
    UserInfoInUrl,
    HostNotAllowed,
    SchemeNotAllowed,
    MethodNotAllowed,
    HostHeaderMismatch,
    DnsFailure,
    PrivateAddress,
    TooManyRedirects,
    ResponseTooLarge,
    Timeout,
}

/// <summary>The result of checking one destination.</summary>
public sealed record EgressVerdict(bool Allowed, BlockReason Reason, string Detail, HostRule? Rule, IReadOnlyList<IPAddress> Addresses)
{
    internal static EgressVerdict Allow(HostRule rule, IReadOnlyList<IPAddress> addresses) => new(true, BlockReason.None, "allowed", rule, addresses);

    internal static EgressVerdict Block(BlockReason reason, string detail, HostRule? rule = null, IReadOnlyList<IPAddress>? addresses = null) =>
        new(false, reason, detail, rule, addresses ?? []);
}

/// <summary>
/// Thrown when the guard stops a request. <see cref="Exception.Message"/> is for operators and logs;
/// <see cref="ToolMessage"/> is what you may hand back to the model: it names the reason, not your network.
/// </summary>
public sealed class EgressBlockedException : HttpRequestException
{
    public EgressBlockedException(BlockReason reason, string detail, Uri? destination = null)
        : base($"Egress blocked ({reason}): {detail}")
    {
        Reason = reason;
        Detail = detail;
        Destination = destination;
    }

    public BlockReason Reason { get; }

    public string Detail { get; }

    public Uri? Destination { get; }

    public string ToolMessage =>
        $"BLOCKED by egress policy ({Reason}). This destination is not available to tools. Do not retry with another address; continue without it.";
}
