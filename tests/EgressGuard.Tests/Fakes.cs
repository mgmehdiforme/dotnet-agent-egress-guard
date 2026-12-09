using System.Net;

namespace EgressGuard.Tests;

internal sealed class FakeDns : IDnsResolver
{
    private readonly Dictionary<string, Queue<IPAddress[]>> _answers = new(StringComparer.OrdinalIgnoreCase);

    public List<string> Queries { get; } = [];

    /// <summary>Each call consumes one answer; the last answer repeats.</summary>
    public FakeDns Answer(string host, params string[][] answers)
    {
        _answers[host] = new Queue<IPAddress[]>(answers.Select(a => a.Select(IPAddress.Parse).ToArray()));
        return this;
    }

    public FakeDns Answer(string host, string address) => Answer(host, [[address]]);

    public ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        Queries.Add(host);
        if (!_answers.TryGetValue(host, out var queue))
        {
            throw new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.HostNotFound);
        }

        var answer = queue.Count > 1 ? queue.Dequeue() : queue.Peek();
        return ValueTask.FromResult<IReadOnlyList<IPAddress>>(answer);
    }
}

/// <summary>Inner handler that answers from a function and records what reached "the network".</summary>
internal sealed class FakeNetwork(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    public FakeNetwork(Func<HttpRequestMessage, HttpResponseMessage> respond)
        : this((r, _) => Task.FromResult(respond(r)))
    {
    }

    public List<HttpRequestMessage> Seen { get; } = [];

    public static HttpResponseMessage Ok(string body = "ok") => new(HttpStatusCode.OK) { Content = new StringContent(body) };

    public static HttpResponseMessage RedirectTo(string location, HttpStatusCode status = HttpStatusCode.Found)
    {
        var response = new HttpResponseMessage(status) { Content = new ByteArrayContent([]) };
        response.Headers.TryAddWithoutValidation("Location", location);
        return response;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Seen.Add(request);
        return respond(request, cancellationToken);
    }
}
