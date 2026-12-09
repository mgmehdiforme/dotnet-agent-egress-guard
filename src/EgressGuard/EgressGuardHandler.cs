using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace EgressGuard;

/// <summary>
/// The policy enforcement point for an agent's HTTP tools. For every request and every redirect hop it checks the URL,
/// the allow-list, the scheme, the method and the addresses the host resolves to; then it bounds the response size and
/// the total time, and writes one audit record. Put it closest to the transport (add it last) and pair it with
/// <see cref="EgressTransport"/> so the address that was checked is the address that gets connected.
/// </summary>
public sealed class EgressGuardHandler : DelegatingHandler
{
    /// <summary>The only request headers that follow a redirect to a different origin. API keys travel under many names.</summary>
    private static readonly string[] CrossOriginHeaders = ["Accept", "Accept-Language", "User-Agent"];

    /// <summary>Audit-only mode still never buffers more than this, whatever the policy limit is.</summary>
    internal const long AuditOnlyHardCapBytes = 64L * 1024 * 1024;

    private readonly EgressPolicy _policy;
    private readonly EgressInspector _inspector;
    private readonly ILogger _logger;
    private readonly EgressMetrics? _metrics;
    private readonly TimeProvider _time;

    public EgressGuardHandler(
        EgressPolicy policy,
        IDnsResolver? resolver = null,
        ILogger<EgressGuardHandler>? logger = null,
        EgressMetrics? metrics = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Freeze();
        _policy = policy;
        _inspector = new EgressInspector(policy, resolver);
        _logger = logger ?? NullLogger<EgressGuardHandler>.Instance;
        _metrics = metrics;
        _time = timeProvider ?? TimeProvider.System;
    }

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
        throw new NotSupportedException("EgressGuardHandler supports asynchronous requests only. Use SendAsync / GetAsync.");

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var started = _time.GetTimestamp();
        using var activity = EgressMetrics.Activities.StartActivity("egress_guard.request", ActivityKind.Client);
        using var timeout = new CancellationTokenSource(_policy.Timeout, _time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        var ct = linked.Token;

        var current = request;
        var hops = 0;
        var wouldBlock = BlockReason.None;
        HostRule? rule = null;

        try
        {
            while (true)
            {
                var verdict = await CheckAsync(current, ct).ConfigureAwait(false);
                rule = verdict.Rule ?? rule;
                if (!verdict.Allowed)
                {
                    if (_policy.Mode == EgressMode.Enforce)
                    {
                        throw new EgressBlockedException(verdict.Reason, hops == 0 ? verdict.Detail : $"redirect hop {hops}: {verdict.Detail}", current.RequestUri);
                    }

                    wouldBlock = wouldBlock == BlockReason.None ? verdict.Reason : wouldBlock;
                    LogWouldBlock(current.RequestUri, verdict);
                }

                // HTTP/3 does not go through the transport's connect callback, so the pinned address would not apply.
                if (current.Version.Major >= 3)
                {
                    current.Version = System.Net.HttpVersion.Version20;
                }

                if (current.VersionPolicy == HttpVersionPolicy.RequestVersionOrHigher)
                {
                    current.VersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
                }

                HttpResponseMessage response;
                try
                {
                    response = await base.SendAsync(current, ct).ConfigureAwait(false);
                }
                catch (HttpRequestException ex) when (ex is not EgressBlockedException && FindBlocked(ex) is { } inner)
                {
                    // The pinned transport refused the connection (for example DNS changed after the check above).
                    throw new EgressBlockedException(inner.Reason, inner.Detail, current.RequestUri);
                }

                if (IsRedirect(response.StatusCode) && response.Headers.Location is { } location
                    && _policy.MaxRedirects > 0 && IsSafeMethod(current.Method))
                {
                    if (hops >= _policy.MaxRedirects)
                    {
                        response.Dispose();
                        throw new EgressBlockedException(BlockReason.TooManyRedirects, $"more than {_policy.MaxRedirects} redirects", current.RequestUri);
                    }

                    var next = BuildRedirect(current, location);
                    response.Dispose();
                    if (!ReferenceEquals(current, request))
                    {
                        current.Dispose();
                    }

                    current = next;
                    hops++;
                    continue;
                }

                var (bytes, oversize) = await BoundBodyAsync(response, current, ct).ConfigureAwait(false);
                if (oversize)
                {
                    wouldBlock = wouldBlock == BlockReason.None ? BlockReason.ResponseTooLarge : wouldBlock;
                    _logger.LogWarning("Egress would be blocked (audit-only mode): {Destination} reason {Reason} ({Detail})",
                        Describe(current.RequestUri), BlockReason.ResponseTooLarge, $"the body exceeds the {_policy.MaxResponseBytes}-byte limit");
                }

                var elapsed = _time.GetElapsedTime(started);
                var outcome = wouldBlock == BlockReason.None ? "allowed" : "would_block";
                _metrics?.Record(outcome, wouldBlock, rule, elapsed, bytes);
                activity?.SetTag("egress_guard.outcome", outcome);
                activity?.SetTag("egress_guard.redirects", hops);
                _logger.LogInformation(
                    "Egress {Outcome}: {Method} {Destination} -> {StatusCode} ({Bytes} bytes, {Redirects} redirect(s), {ElapsedMs} ms, rule {Rule})",
                    outcome, request.Method.Method, Describe(current.RequestUri), (int)response.StatusCode, bytes ?? 0, hops, (long)elapsed.TotalMilliseconds, rule?.Pattern ?? "none");
                return response;
            }
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            var blocked = new EgressBlockedException(BlockReason.Timeout, $"no complete response within {_policy.Timeout.TotalSeconds:0.#} s", current.RequestUri);
            RecordBlocked(blocked, request, rule, started, activity);
            throw blocked;
        }
        catch (EgressBlockedException blocked)
        {
            RecordBlocked(blocked, request, rule, started, activity);
            throw;
        }
        catch (Exception ex)
        {
            // Not a policy decision (connection refused, reset, caller cancelled), but the audit trail still shows it.
            _metrics?.Record("failed", BlockReason.None, rule, _time.GetElapsedTime(started), null);
            activity?.SetTag("egress_guard.outcome", "failed");
            activity?.SetStatus(ActivityStatusCode.Error, ex.GetType().Name);
            _logger.LogInformation("Egress failed: {Method} {Destination} ({Error}), rule {Rule}",
                request.Method.Method, Describe(current.RequestUri), ex.GetType().Name, rule?.Pattern ?? "none");
            throw;
        }
        finally
        {
            if (!ReferenceEquals(current, request))
            {
                current.Dispose();
            }
        }
    }

    private async ValueTask<EgressVerdict> CheckAsync(HttpRequestMessage message, CancellationToken ct)
    {
        var uri = message.RequestUri;
        var verdict = _inspector.CheckUrl(uri, message.Method.Method);
        if (!verdict.Allowed)
        {
            return verdict;
        }

        if (message.Headers.Host is { Length: > 0 } hostHeader && !HostHeaderMatches(hostHeader, uri!))
        {
            return EgressVerdict.Block(BlockReason.HostHeaderMismatch, "the Host header names a different host than the URL", verdict.Rule);
        }

        return await _inspector.CheckEndpointAsync(EgressInspector.NormalizeHost(uri!), verdict.Rule!, ct).ConfigureAwait(false);
    }

    private async ValueTask<(long? Bytes, bool Oversize)> BoundBodyAsync(HttpResponseMessage response, HttpRequestMessage sent, CancellationToken ct)
    {
        if (sent.Method == HttpMethod.Head || response.Content is null)
        {
            return (null, false);
        }

        // Enforce: the policy limit. Audit-only: report at the policy limit, but still stop at a hard cap.
        var enforce = _policy.Mode == EgressMode.Enforce;
        var reportAt = _policy.MaxResponseBytes;
        var stopAt = enforce ? reportAt : Math.Max(reportAt, AuditOnlyHardCapBytes);
        if (response.Content.Headers.ContentLength is { } declared && declared > stopAt)
        {
            response.Dispose();
            throw new EgressBlockedException(BlockReason.ResponseTooLarge, $"Content-Length {declared} exceeds the {stopAt}-byte limit", sent.RequestUri);
        }

        var buffer = new MemoryStream();
        try
        {
            var source = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            await using (source.ConfigureAwait(false))
            {
                var chunk = new byte[16 * 1024];
                int read;
                while ((read = await source.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
                {
                    if (buffer.Length + read > stopAt)
                    {
                        response.Dispose();
                        throw new EgressBlockedException(BlockReason.ResponseTooLarge, $"the body exceeds the {stopAt}-byte limit", sent.RequestUri);
                    }

                    buffer.Write(chunk, 0, read);
                }
            }
        }
        catch (IOException ex)
        {
            // HttpClient would wrap this; the guard reads the body itself, so it wraps it too.
            response.Dispose();
            throw new HttpRequestException("The response body could not be read completely.", ex);
        }

        var bounded = new ByteArrayContent(buffer.GetBuffer(), 0, (int)buffer.Length);
        foreach (var header in response.Content.Headers)
        {
            if (!string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                bounded.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        response.Content.Dispose();
        response.Content = bounded;
        return (buffer.Length, buffer.Length > reportAt);
    }

    private static HttpRequestMessage BuildRedirect(HttpRequestMessage from, Uri location)
    {
        var target = location.IsAbsoluteUri ? location : new Uri(from.RequestUri!, location);
        var next = new HttpRequestMessage(from.Method, target) { Version = from.Version, VersionPolicy = from.VersionPolicy };
        var sameOrigin = Uri.Compare(from.RequestUri, target, UriComponents.SchemeAndServer, UriFormat.SafeUnescaped, StringComparison.OrdinalIgnoreCase) == 0;
        foreach (var header in from.Headers)
        {
            if (string.Equals(header.Key, "Host", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!sameOrigin && !CrossOriginHeaders.Contains(header.Key, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            next.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        return next;
    }

    private void RecordBlocked(EgressBlockedException blocked, HttpRequestMessage request, HostRule? rule, long started, Activity? activity)
    {
        var elapsed = _time.GetElapsedTime(started);
        _metrics?.Record("blocked", blocked.Reason, rule, elapsed, null);
        activity?.SetTag("egress_guard.outcome", "blocked");
        activity?.SetTag("egress_guard.reason", blocked.Reason.ToString());
        activity?.SetStatus(ActivityStatusCode.Error, blocked.Reason.ToString());
        _logger.LogWarning(
            "Egress blocked: {Method} {Destination} reason {Reason} ({Detail}), rule {Rule}",
            request.Method.Method, Describe(blocked.Destination ?? request.RequestUri), blocked.Reason, blocked.Detail, rule?.Pattern ?? "none");
    }

    private void LogWouldBlock(Uri? uri, EgressVerdict verdict) =>
        _logger.LogWarning("Egress would be blocked (audit-only mode): {Destination} reason {Reason} ({Detail})", Describe(uri), verdict.Reason, verdict.Detail);

    /// <summary>Scheme, host, port and path only: query strings and user info can carry secrets and do not belong in logs.</summary>
    internal static string Describe(Uri? uri)
    {
        if (uri is null || !uri.IsAbsoluteUri)
        {
            return "(invalid url)";
        }

        return uri.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped);
    }

    private static EgressBlockedException? FindBlocked(Exception ex)
    {
        for (var e = ex.InnerException; e is not null; e = e.InnerException)
        {
            if (e is EgressBlockedException blocked)
            {
                return blocked;
            }
        }

        return null;
    }

    private static bool HostHeaderMatches(string header, Uri uri)
    {
        var given = header.Trim();
        // uri.Host keeps the brackets of an IPv6 literal, which is how a correct Host header is written.
        foreach (var host in new[] { uri.Host, uri.IdnHost })
        {
            var name = host.TrimEnd('.');
            if (string.Equals(given, name, StringComparison.OrdinalIgnoreCase)
                || string.Equals(given, $"{name}:{uri.Port}", StringComparison.OrdinalIgnoreCase)
                || string.Equals(given, $"{name}.", StringComparison.OrdinalIgnoreCase)
                || string.Equals(given, $"{name}.:{uri.Port}", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsRedirect(HttpStatusCode status) => (int)status is 301 or 302 or 303 or 307 or 308;

    private static bool IsSafeMethod(HttpMethod method) => method == HttpMethod.Get || method == HttpMethod.Head;
}
