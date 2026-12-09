using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace EgressGuard;

/// <summary>
/// Meter <c>EgressGuard</c>: <c>egress_guard.requests</c> (outcome, reason, rule),
/// <c>egress_guard.request.duration</c> (seconds) and <c>egress_guard.response.size</c> (bytes).
/// Tag values are bounded: the rule is an allow-list entry or "none", never a host the model chose.
/// </summary>
public sealed class EgressMetrics : IDisposable
{
    public const string MeterName = "EgressGuard";
    public const string ActivitySourceName = "EgressGuard";

    internal static readonly ActivitySource Activities = new(ActivitySourceName);

    private readonly Meter _meter;
    private readonly Counter<long> _requests;
    private readonly Histogram<double> _duration;
    private readonly Histogram<long> _size;

    public EgressMetrics(IMeterFactory? meterFactory = null)
    {
        _meter = meterFactory?.Create(MeterName) ?? new Meter(MeterName);
        _requests = _meter.CreateCounter<long>("egress_guard.requests", description: "Outbound tool requests seen by the guard.");
        _duration = _meter.CreateHistogram<double>("egress_guard.request.duration", unit: "s", description: "Time from the first check to the last body byte.");
        _size = _meter.CreateHistogram<long>("egress_guard.response.size", unit: "By", description: "Response body bytes handed to the tool.");
    }

    internal void Record(string outcome, BlockReason reason, HostRule? rule, TimeSpan elapsed, long? bytes)
    {
        var tags = new TagList
        {
            { "outcome", outcome },
            { "reason", reason.ToString() },
            { "rule", rule?.Pattern ?? "none" },
        };
        _requests.Add(1, tags);
        _duration.Record(elapsed.TotalSeconds, tags);
        if (bytes is { } b)
        {
            _size.Record(b, tags);
        }
    }

    public void Dispose() => _meter.Dispose();
}
