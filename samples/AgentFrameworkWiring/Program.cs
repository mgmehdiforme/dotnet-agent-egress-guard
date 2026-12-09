using System.Net;
using System.Net.Sockets;
using System.Text;
using EgressGuard;
using Microsoft.Agents.AI.Workflows.Declarative;
using Microsoft.Extensions.DependencyInjection;

// Microsoft Agent Framework 1.29.0: DefaultHttpRequestHandler takes an allowed-host list, an
// IHttpMessageHandlerFactory and a client name. The upgrade post says the list "does not block private IP ranges".
// This sample sends the same request through that handler twice: once over a plain pipeline, once over a pipeline
// registered with AddEgressGuard. The target is an allow-listed NAME that resolves to loopback.
//
// Everything stays on this machine: the "internal admin service" is a socket on 127.0.0.1.

using var listener = new TcpListener(IPAddress.Loopback, 0);
listener.Start();
var port = ((IPEndPoint)listener.LocalEndpoint).Port;
var connections = 0;
using var stop = new CancellationTokenSource();
var server = Task.Run(async () =>
{
    try
    {
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync(stop.Token);
            Interlocked.Increment(ref connections);
            var stream = client.GetStream();
            _ = await stream.ReadAsync(new byte[4096], stop.Token); // one small GET, a single read is enough here
            const string Body = "internal admin console";
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {Body.Length}\r\nConnection: close\r\n\r\n{Body}"), stop.Token);
        }
    }
    catch (OperationCanceledException)
    {
    }
});

var host = $"localhost:{port}";
ServiceCollection services = new();

// 1. The setup from the Agent Framework upgrade post.
services.AddHttpClient("plain").ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
{
    AllowAutoRedirect = false,
    UseCookies = false,
    CheckCertificateRevocationList = true,
});

// 2. The same named client behind EgressGuard. The host is on BOTH allow-lists.
services.AddHttpClient("guarded").AddEgressGuard(policy =>
{
    policy.RequireHttps = false; // the loopback listener speaks plain http
    policy.Allow(host);
});

using var provider = services.BuildServiceProvider();
var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();
var request = new HttpRequestInfo { Method = "GET", Url = $"http://{host}/admin" };

var plain = new DefaultHttpRequestHandler([host], factory, "plain");
var plainResult = await plain.SendAsync(request, CancellationToken.None);
Console.WriteLine($"Agent Framework allow-list only   -> HTTP {plainResult.StatusCode}: \"{plainResult.Body}\"");

var guarded = new DefaultHttpRequestHandler([host], factory, "guarded");
BlockReason? reason = null;
try
{
    var result = await guarded.SendAsync(request, CancellationToken.None);
    Console.WriteLine($"Agent Framework + EgressGuard     -> HTTP {result.StatusCode} (unexpected)");
}
catch (EgressBlockedException blocked)
{
    reason = blocked.Reason;
    Console.WriteLine($"Agent Framework + EgressGuard     -> blocked ({blocked.Reason}): {blocked.Detail}");
}

await stop.CancelAsync();
listener.Stop();
await server;

Console.WriteLine($"Connections that reached the internal service: {connections}");
var ok = plainResult.StatusCode == 200 && reason == BlockReason.PrivateAddress && connections == 1;
Console.WriteLine(ok ? "OK: the allow-list alone reached loopback once; the guarded pipeline never connected." : "UNEXPECTED RESULT");
return ok ? 0 : 1;
