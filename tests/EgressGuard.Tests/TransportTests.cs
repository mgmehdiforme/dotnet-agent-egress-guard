using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.DependencyInjection;

namespace EgressGuard.Tests;

/// <summary>Real sockets on loopback: these prove the address that was vetted is the address that gets connected.</summary>
public class TransportTests
{
    [Fact]
    public async Task An_internal_host_that_is_allowed_on_purpose_connects()
    {
        await using var server = new LoopbackServer("hello from the internal api");
        var policy = new EgressPolicy { RequireHttps = false }.AllowInternal($"svc.test:{server.Port}");
        var dns = new FakeDns().Answer("svc.test", "127.0.0.1");
        using var client = Guarded(policy, dns);

        Assert.Equal("hello from the internal api", await client.GetStringAsync($"http://svc.test:{server.Port}/"));
        Assert.Equal(1, server.Connections);
    }

    [Fact]
    public async Task The_same_host_without_AllowInternal_is_blocked_and_no_connection_is_made()
    {
        await using var server = new LoopbackServer("secret");
        var policy = new EgressPolicy { RequireHttps = false }.Allow($"svc.test:{server.Port}");
        var dns = new FakeDns().Answer("svc.test", "127.0.0.1");
        using var client = Guarded(policy, dns);

        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync($"http://svc.test:{server.Port}/"));
        Assert.Equal(BlockReason.PrivateAddress, blocked.Reason);
        Assert.Equal(0, server.Connections);
    }

    [Fact]
    public async Task Dns_rebinding_a_public_answer_for_the_check_and_loopback_for_the_connect_is_blocked()
    {
        await using var server = new LoopbackServer("secret");
        var policy = new EgressPolicy { RequireHttps = false }.Allow($"rebind.test:{server.Port}");
        // First lookup (the handler's check): a public address. Second lookup (the connect): loopback.
        var dns = new FakeDns().Answer("rebind.test", ["93.184.216.34"], ["127.0.0.1"]);
        using var client = Guarded(policy, dns);

        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync($"http://rebind.test:{server.Port}/"));

        Assert.Equal(BlockReason.PrivateAddress, blocked.Reason);
        Assert.Equal(2, dns.Queries.Count);
        Assert.Equal(0, server.Connections);
    }

    [Fact]
    public async Task Without_the_pinned_transport_the_same_rebinding_trick_connects()
    {
        // The reason EgressTransport exists: a URL check followed by a normal connect resolves the name twice.
        await using var server = new LoopbackServer("secret");
        var policy = new EgressPolicy { RequireHttps = false }.Allow($"rebind.test:{server.Port}");
        var dns = new FakeDns().Answer("rebind.test", ["93.184.216.34"], ["127.0.0.1"]);
        using var plainTransport = new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (context, ct) =>
            {
                var addresses = await dns.ResolveAsync(context.DnsEndPoint.Host, ct);
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(new IPEndPoint(addresses[0], context.DnsEndPoint.Port), ct);
                return new NetworkStream(socket, ownsSocket: true);
            },
        };
        using var client = new HttpClient(new EgressGuardHandler(policy, dns) { InnerHandler = plainTransport });

        Assert.Equal("secret", await client.GetStringAsync($"http://rebind.test:{server.Port}/"));
        Assert.Equal(1, server.Connections);
    }

    [Fact]
    public async Task The_transport_alone_refuses_a_host_that_is_not_on_the_list()
    {
        await using var server = new LoopbackServer("secret");
        var policy = new EgressPolicy { RequireHttps = false }.AllowInternal("other.test");
        var dns = new FakeDns().Answer("svc.test", "127.0.0.1");
        using var client = new HttpClient(EgressTransport.Create(policy, dns));

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync($"http://svc.test:{server.Port}/"));
        var blocked = Assert.IsType<EgressBlockedException>(error.InnerException);
        Assert.Equal(BlockReason.HostNotAllowed, blocked.Reason);
        Assert.Equal(0, server.Connections);
        Assert.Empty(dns.Queries); // a name that is not on the list is not even looked up
    }

    [Fact]
    public async Task A_real_redirect_to_an_ip_literal_on_loopback_is_blocked()
    {
        await using var target = new LoopbackServer("admin console");
        await using var server = new LoopbackServer("", redirectTo: $"http://127.0.0.1:{target.Port}/admin");
        var policy = new EgressPolicy { RequireHttps = false }.AllowInternal($"svc.test:{server.Port}");
        using var client = Guarded(policy, new FakeDns().Answer("svc.test", "127.0.0.1"));

        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync($"http://svc.test:{server.Port}/"));
        Assert.Equal(BlockReason.HostNotAllowed, blocked.Reason);
        Assert.Equal(0, target.Connections);
    }

    [Fact]
    public void The_transport_never_follows_redirects_stores_cookies_or_uses_a_proxy()
    {
        using var transport = EgressTransport.Create(new EgressPolicy().Allow("example.com"));
        Assert.False(transport.AllowAutoRedirect);
        Assert.False(transport.UseCookies);
        Assert.False(transport.UseProxy);
        Assert.NotNull(transport.ConnectCallback);
    }

    [Fact]
    public async Task AddEgressGuard_wires_the_named_client_and_the_handler_factory_pipeline()
    {
        await using var server = new LoopbackServer("ok");
        var services = new ServiceCollection();
        services.AddSingleton<IDnsResolver>(new FakeDns().Answer("svc.test", "127.0.0.1").Answer("docs.example.com", "10.0.0.5"));
        services.AddHttpClient("agent-tools").AddEgressGuard(policy =>
        {
            policy.RequireHttps = false;
            policy.AllowInternal($"svc.test:{server.Port}");
            policy.Allow("docs.example.com");
        });
        await using var provider = services.BuildServiceProvider();

        using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("agent-tools");
        Assert.Equal("ok", await client.GetStringAsync($"http://svc.test:{server.Port}/"));
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("http://169.254.169.254/"));
        Assert.Equal(BlockReason.HostNotAllowed, blocked.Reason);

        // Frameworks that take IHttpMessageHandlerFactory + a name get the same guarded pipeline.
        using var invoker = new HttpMessageInvoker(provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler("agent-tools"), disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://docs.example.com/");
        var viaFactory = await Assert.ThrowsAsync<EgressBlockedException>(() => invoker.SendAsync(request, CancellationToken.None));
        Assert.Equal(BlockReason.PrivateAddress, viaFactory.Reason);
    }

    [Fact]
    public async Task AddEgressGuard_fails_fast_on_an_invalid_policy()
    {
        var services = new ServiceCollection();
        services.AddHttpClient("agent-tools").AddEgressGuard(policy => policy.AllowedHosts.Add("https://a-url-not-a-host/"));
        await using var provider = services.BuildServiceProvider();
        Assert.ThrowsAny<Exception>(() => provider.GetRequiredService<IHttpClientFactory>().CreateClient("agent-tools").GetAsync("https://example.com/").GetAwaiter().GetResult());
    }

    private static HttpClient Guarded(EgressPolicy policy, FakeDns dns) =>
        new(new EgressGuardHandler(policy, dns) { InnerHandler = EgressTransport.Create(policy, dns) });

    /// <summary>Minimal HTTP/1.1 server on 127.0.0.1 that counts accepted connections.</summary>
    private sealed class LoopbackServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _loop;
        private int _connections;

        public LoopbackServer(string body, string? redirectTo = null)
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(async () =>
            {
                try
                {
                    while (!_stop.IsCancellationRequested)
                    {
                        using var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                        Interlocked.Increment(ref _connections);
                        var stream = client.GetStream();
                        var buffer = new byte[4096];
                        var text = new StringBuilder();
                        while (!text.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                        {
                            var read = await stream.ReadAsync(buffer, _stop.Token);
                            if (read == 0)
                            {
                                break;
                            }

                            text.Append(Encoding.ASCII.GetString(buffer, 0, read));
                        }

                        var payload = Encoding.UTF8.GetBytes(body);
                        var head = redirectTo is null
                            ? $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n"
                            : $"HTTP/1.1 302 Found\r\nLocation: {redirectTo}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(head), _stop.Token);
                        if (redirectTo is null)
                        {
                            await stream.WriteAsync(payload, _stop.Token);
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch (SocketException)
                {
                }
            });
        }

        public int Port { get; }

        public int Connections => Volatile.Read(ref _connections);

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _loop;
            _stop.Dispose();
        }
    }
}
