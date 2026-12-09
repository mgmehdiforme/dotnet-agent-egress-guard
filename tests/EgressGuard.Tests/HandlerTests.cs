using System.Net;
using EgressGuard.Demo;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;

namespace EgressGuard.Tests;

public class HandlerTests
{
    private static FakeDns Dns() => new FakeDns()
        .Answer("docs.example.com", "93.184.216.34")
        .Answer("cdn.example.com", "93.184.216.40")
        .Answer("intranet.example.com", "10.0.0.5");

    private static EgressPolicy Policy() => new EgressPolicy().Allow("docs.example.com", "cdn.example.com", "intranet.example.com");

    private static HttpClient Client(FakeNetwork network, EgressPolicy? policy = null, FakeDns? dns = null,
        FakeLogger<EgressGuardHandler>? logger = null, EgressMetrics? metrics = null, TimeProvider? time = null) =>
        new(new EgressGuardHandler(policy ?? Policy(), dns ?? Dns(), logger, metrics, time) { InnerHandler = network });

    [Fact]
    public async Task An_allowed_request_reaches_the_network_and_returns_the_body()
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok("release notes"));
        using var client = Client(network);
        Assert.Equal("release notes", await client.GetStringAsync("https://docs.example.com/release-notes"));
        Assert.Single(network.Seen);
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/", BlockReason.HostNotAllowed)]
    [InlineData("https://docs.example.com@evil.net/", BlockReason.UserInfoInUrl)]
    [InlineData("https://intranet.example.com/", BlockReason.PrivateAddress)]
    [InlineData("https://2130706433/", BlockReason.HostNotAllowed)]
    public async Task A_blocked_request_never_reaches_the_network(string url, BlockReason expected)
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok("secret"));
        using var client = Client(network);
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync(url));
        Assert.Equal(expected, blocked.Reason);
        Assert.Empty(network.Seen);
    }

    [Fact]
    public async Task A_redirect_to_an_internal_address_is_checked_and_blocked_before_it_is_followed()
    {
        var network = new FakeNetwork(_ => FakeNetwork.RedirectTo("http://169.254.169.254/latest/meta-data/"));
        using var client = Client(network);
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://docs.example.com/go"));
        Assert.Equal(BlockReason.HostNotAllowed, blocked.Reason);
        Assert.Contains("redirect hop 1", blocked.Detail);
        Assert.Single(network.Seen);
    }

    [Fact]
    public async Task A_redirect_to_another_allowed_host_is_followed_without_the_credentials()
    {
        var network = new FakeNetwork(r => r.RequestUri!.Host == "docs.example.com"
            ? FakeNetwork.RedirectTo("https://cdn.example.com/file")
            : FakeNetwork.Ok("from cdn"));
        using var client = Client(network);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://docs.example.com/go");
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer docs-token");
        request.Headers.TryAddWithoutValidation("Cookie", "session=1");
        request.Headers.TryAddWithoutValidation("X-Api-Key", "key-under-another-name");
        request.Headers.TryAddWithoutValidation("User-Agent", "my-agent/1.0");

        using var response = await client.SendAsync(request);

        Assert.Equal("from cdn", await response.Content.ReadAsStringAsync());
        var second = network.Seen[1];
        Assert.Equal("cdn.example.com", second.RequestUri!.Host);
        Assert.False(second.Headers.Contains("Authorization"));
        Assert.False(second.Headers.Contains("Cookie"));
        Assert.False(second.Headers.Contains("X-Api-Key"));
        Assert.True(second.Headers.Contains("User-Agent"));
    }

    [Fact]
    public async Task A_same_origin_relative_redirect_keeps_the_credentials()
    {
        var network = new FakeNetwork(r => r.RequestUri!.AbsolutePath == "/old" ? FakeNetwork.RedirectTo("/new", HttpStatusCode.MovedPermanently) : FakeNetwork.Ok("moved"));
        using var client = Client(network);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://docs.example.com/old");
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer docs-token");
        using var response = await client.SendAsync(request);
        Assert.Equal("https://docs.example.com/new", network.Seen[1].RequestUri!.ToString());
        Assert.True(network.Seen[1].Headers.Contains("Authorization"));
    }

    [Fact]
    public async Task A_redirect_from_https_to_http_is_blocked()
    {
        var network = new FakeNetwork(_ => FakeNetwork.RedirectTo("http://docs.example.com/plain"));
        using var client = Client(network);
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://docs.example.com/go"));
        Assert.Equal(BlockReason.SchemeNotAllowed, blocked.Reason);
    }

    [Fact]
    public async Task A_redirect_loop_stops_at_the_limit()
    {
        var network = new FakeNetwork(_ => FakeNetwork.RedirectTo("https://docs.example.com/again"));
        var policy = Policy();
        policy.MaxRedirects = 2;
        using var client = Client(network, policy);
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://docs.example.com/loop"));
        Assert.Equal(BlockReason.TooManyRedirects, blocked.Reason);
        Assert.Equal(3, network.Seen.Count);
    }

    [Fact]
    public async Task With_MaxRedirects_zero_the_redirect_response_is_returned_unfollowed()
    {
        var network = new FakeNetwork(_ => FakeNetwork.RedirectTo("http://169.254.169.254/"));
        var policy = Policy();
        policy.MaxRedirects = 0;
        using var client = Client(network, policy);
        using var response = await client.GetAsync("https://docs.example.com/go");
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Single(network.Seen);
    }

    [Fact]
    public async Task A_redirect_answer_to_a_POST_is_returned_not_followed()
    {
        var network = new FakeNetwork(_ => FakeNetwork.RedirectTo("https://cdn.example.com/elsewhere", HttpStatusCode.TemporaryRedirect));
        var policy = Policy();
        policy.AllowedMethods.Add("POST");
        using var client = Client(network, policy);
        using var response = await client.PostAsync("https://docs.example.com/submit", new StringContent("data"));
        Assert.Equal(HttpStatusCode.TemporaryRedirect, response.StatusCode);
        Assert.Single(network.Seen);
    }

    [Fact]
    public async Task A_body_over_the_limit_is_blocked_by_its_declared_length()
    {
        var network = new FakeNetwork(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[4096]) });
        var policy = Policy();
        policy.MaxResponseBytes = 1024;
        using var client = Client(network, policy);
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://cdn.example.com/big"));
        Assert.Equal(BlockReason.ResponseTooLarge, blocked.Reason);
    }

    [Fact]
    public async Task A_body_over_the_limit_is_blocked_while_streaming_when_no_length_is_declared()
    {
        var network = new FakeNetwork(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new EndlessStream()) });
        var policy = Policy();
        policy.MaxResponseBytes = 64 * 1024;
        using var client = Client(network, policy);
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://cdn.example.com/endless"));
        Assert.Equal(BlockReason.ResponseTooLarge, blocked.Reason);
    }

    [Fact]
    public async Task A_body_exactly_at_the_limit_passes_and_keeps_its_content_type()
    {
        var network = new FakeNetwork(_ =>
        {
            var content = new ByteArrayContent(new byte[1024]);
            content.Headers.ContentType = new("application/json");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });
        var policy = Policy();
        policy.MaxResponseBytes = 1024;
        using var client = Client(network, policy);
        using var response = await client.GetAsync("https://cdn.example.com/exact");
        Assert.Equal(1024, (await response.Content.ReadAsByteArrayAsync()).Length);
        Assert.Equal("application/json", response.Content.Headers.ContentType!.MediaType);
    }

    [Fact]
    public async Task A_slow_response_is_cut_off_by_the_total_time_budget()
    {
        var time = new FakeTimeProvider();
        var network = new FakeNetwork(async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return FakeNetwork.Ok();
        });
        var policy = Policy();
        policy.Timeout = TimeSpan.FromSeconds(5);
        using var client = Client(network, policy, time: time);

        var pending = client.GetAsync("https://docs.example.com/slow");
        await Task.Delay(50);
        time.Advance(TimeSpan.FromSeconds(6));

        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => pending);
        Assert.Equal(BlockReason.Timeout, blocked.Reason);
    }

    [Fact]
    public async Task Cancellation_by_the_caller_is_not_reported_as_a_policy_block()
    {
        var network = new FakeNetwork(async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return FakeNetwork.Ok();
        });
        using var client = Client(network);
        using var cts = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetAsync("https://docs.example.com/slow", cts.Token));
    }

    [Fact]
    public async Task A_Host_header_that_names_another_host_is_blocked()
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok());
        using var client = Client(network);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://docs.example.com/");
        request.Headers.Host = "internal-admin.local";
        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.SendAsync(request));
        Assert.Equal(BlockReason.HostHeaderMismatch, blocked.Reason);
        Assert.Empty(network.Seen);
    }

    [Fact]
    public async Task Audit_only_mode_lets_the_request_through_and_records_what_would_have_been_blocked()
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok("internal"));
        var policy = Policy();
        policy.Mode = EgressMode.AuditOnly;
        var logger = new FakeLogger<EgressGuardHandler>();
        using var meters = new ScopedMeterFactory();
        using var metrics = new EgressMetrics(meters);
        using var collector = new MetricCollector<long>(meters, EgressMetrics.MeterName, "egress_guard.requests");
        using var client = Client(network, policy, logger: logger, metrics: metrics);

        Assert.Equal("internal", await client.GetStringAsync("https://not-listed.example.net/"));

        Assert.Contains(logger.Collector.GetSnapshot(), r => r.Level == LogLevel.Warning && r.Message.Contains("would be blocked"));
        var measurement = Assert.Single(collector.GetMeasurementSnapshot());
        Assert.Equal("would_block", measurement.Tags["outcome"]);
        Assert.Equal("HostNotAllowed", measurement.Tags["reason"]);
    }

    [Fact]
    public async Task Audit_only_mode_reports_an_oversized_body_and_still_has_a_hard_cap()
    {
        var network = new FakeNetwork(r => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = r.RequestUri!.AbsolutePath == "/endless" ? new StreamContent(new EndlessStream()) : new ByteArrayContent(new byte[4096]),
        });
        var policy = Policy();
        policy.Mode = EgressMode.AuditOnly;
        policy.MaxResponseBytes = 1024;
        var logger = new FakeLogger<EgressGuardHandler>();
        using var meters = new ScopedMeterFactory();
        using var metrics = new EgressMetrics(meters);
        using var collector = new MetricCollector<long>(meters, EgressMetrics.MeterName, "egress_guard.requests");
        using var client = Client(network, policy, logger: logger, metrics: metrics);

        using var response = await client.GetAsync("https://cdn.example.com/big");
        Assert.Equal(4096, (await response.Content.ReadAsByteArrayAsync()).Length);
        var measurement = Assert.Single(collector.GetMeasurementSnapshot());
        Assert.Equal("would_block", measurement.Tags["outcome"]);
        Assert.Equal("ResponseTooLarge", measurement.Tags["reason"]);
        Assert.Contains(logger.Collector.GetSnapshot(), r => r.Message.Contains("would be blocked") && r.Message.Contains("ResponseTooLarge"));

        var blocked = await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://cdn.example.com/endless"));
        Assert.Equal(BlockReason.ResponseTooLarge, blocked.Reason);
    }

    [Fact]
    public async Task An_http3_request_is_sent_as_http2_or_lower_so_the_pinned_connect_always_applies()
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok());
        using var client = Client(network);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://docs.example.com/")
        {
            Version = HttpVersion.Version30,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrHigher,
        };
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpVersion.Version20, network.Seen[0].Version);
        Assert.Equal(HttpVersionPolicy.RequestVersionOrLower, network.Seen[0].VersionPolicy);
    }

    [Theory]
    [InlineData("https://docs.example.com/", "docs.example.com")]
    [InlineData("https://docs.example.com/", "DOCS.example.com:443")]
    [InlineData("https://docs.example.com/", "docs.example.com.")]
    [InlineData("https://[2606:4700:4700::1111]:8443/", "[2606:4700:4700::1111]:8443")]
    public async Task A_correct_Host_header_is_accepted(string url, string hostHeader)
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok());
        var policy = Policy().Allow("[2606:4700:4700::1111]:8443");
        using var client = Client(network, policy);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Host = hostHeader;
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_failure_that_is_not_a_policy_block_is_still_in_the_audit_trail()
    {
        var network = new FakeNetwork(_ => throw new HttpRequestException("connection refused"));
        var logger = new FakeLogger<EgressGuardHandler>();
        using var meters = new ScopedMeterFactory();
        using var metrics = new EgressMetrics(meters);
        using var collector = new MetricCollector<long>(meters, EgressMetrics.MeterName, "egress_guard.requests");
        using var client = Client(network, logger: logger, metrics: metrics);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("https://docs.example.com/"));

        Assert.IsNotType<EgressBlockedException>(error);
        Assert.Equal("failed", Assert.Single(collector.GetMeasurementSnapshot()).Tags["outcome"]);
        Assert.Contains("Egress failed", Assert.Single(logger.Collector.GetSnapshot()).Message);
    }

    [Fact]
    public async Task A_body_that_breaks_while_reading_is_an_HttpRequestException_and_the_tool_survives_it()
    {
        var network = new FakeNetwork(r => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = r.RequestUri!.AbsolutePath == "/reset" ? new StreamContent(new BrokenStream()) : BadCharset(),
        });
        using var client = Client(network);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("https://docs.example.com/reset"));

        var tool = new SafeFetchTool(client);
        Assert.Equal("The request failed. Continue without this page.", await tool.FetchUrlAsync("https://docs.example.com/reset"));
        Assert.Equal("hello", await tool.FetchUrlAsync("https://docs.example.com/charset"));

        static HttpContent BadCharset()
        {
            var content = new ByteArrayContent("hello"u8.ToArray());
            content.Headers.TryAddWithoutValidation("Content-Type", "text/html; charset=bogus-9");
            return content;
        }
    }

    [Fact]
    public async Task Every_decision_is_counted_with_bounded_tags()
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok());
        using var meters = new ScopedMeterFactory();
        using var metrics = new EgressMetrics(meters);
        using var collector = new MetricCollector<long>(meters, EgressMetrics.MeterName, "egress_guard.requests");
        using var client = Client(network, metrics: metrics);

        await client.GetStringAsync("https://docs.example.com/");
        await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://attacker-chosen-name-12345.example.net/"));

        var measurements = collector.GetMeasurementSnapshot();
        Assert.Equal(2, measurements.Count);
        Assert.Equal("allowed", measurements[0].Tags["outcome"]);
        Assert.Equal("docs.example.com", measurements[0].Tags["rule"]);
        Assert.Equal("blocked", measurements[1].Tags["outcome"]);
        Assert.Equal("HostNotAllowed", measurements[1].Tags["reason"]);
        Assert.Equal("none", measurements[1].Tags["rule"]);
    }

    [Fact]
    public async Task The_audit_log_never_contains_the_query_string()
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok());
        var logger = new FakeLogger<EgressGuardHandler>();
        using var client = Client(network, logger: logger);

        await client.GetStringAsync("https://docs.example.com/search?api_key=SECRET-VALUE");
        await Assert.ThrowsAsync<EgressBlockedException>(() => client.GetAsync("https://evil.example.net/x?stolen=SECRET-VALUE"));

        var records = logger.Collector.GetSnapshot();
        Assert.Equal(2, records.Count);
        Assert.All(records, r => Assert.DoesNotContain("SECRET-VALUE", r.Message));
        Assert.Contains("https://docs.example.com/search", records[0].Message);
        Assert.Equal(LogLevel.Warning, records[1].Level);
    }

    [Fact]
    public void The_message_for_the_model_does_not_repeat_internal_details()
    {
        var blocked = new EgressBlockedException(BlockReason.PrivateAddress, "intranet.example.com resolves to 10.0.0.5: private network");
        Assert.Contains("PrivateAddress", blocked.ToolMessage);
        Assert.DoesNotContain("10.0.0.5", blocked.ToolMessage);
        Assert.DoesNotContain("intranet", blocked.ToolMessage);
        Assert.Contains("10.0.0.5", blocked.Message);
    }

    [Fact]
    public async Task SafeFetchTool_turns_a_block_into_text_for_the_model()
    {
        var network = new FakeNetwork(_ => FakeNetwork.Ok(new string('x', 50)));
        using var client = Client(network);
        var tool = new SafeFetchTool(client, maxCharacters: 10);

        Assert.StartsWith("BLOCKED by egress policy (HostNotAllowed)", await tool.FetchUrlAsync("http://169.254.169.254/"));
        Assert.StartsWith("BLOCKED by egress policy (InvalidUrl)", await tool.FetchUrlAsync("not a url"));
        Assert.Equal("xxxxxxxxxx\n[truncated]", await tool.FetchUrlAsync("https://docs.example.com/"));
    }

    private sealed class BrokenStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("connection reset by peer");
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class EndlessStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => count;
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
