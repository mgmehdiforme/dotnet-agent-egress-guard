using System.Net;

namespace EgressGuard.Tests;

public class HostRuleTests
{
    [Theory]
    [InlineData("api.example.com", "api.example.com", null, false)]
    [InlineData("API.Example.COM.", "api.example.com", null, false)]
    [InlineData("api.example.com:8443", "api.example.com", 8443, false)]
    [InlineData("*.example.com", "example.com", null, true)]
    [InlineData("[::1]:8080", "::1", 8080, false)]
    [InlineData("10.0.0.5", "10.0.0.5", null, false)]
    [InlineData("bücher.example", "xn--bcher-kva.example", null, false)]
    public void Valid_entries_parse(string entry, string host, int? port, bool wildcard)
    {
        var rule = HostRule.Parse(entry);
        Assert.Equal(host, rule.Host);
        Assert.Equal(port, rule.Port);
        Assert.Equal(wildcard, rule.IsWildcard);
    }

    [Theory]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("*.com")]
    [InlineData("api.*.example.com")]
    [InlineData("https://api.example.com")]
    [InlineData("api.example.com/path")]
    [InlineData("user@api.example.com")]
    [InlineData("api.example.com:0")]
    [InlineData("api.example.com:99999")]
    [InlineData("::1")]
    [InlineData("*.10.0.0.5")]
    [InlineData("exa mple.com")]
    public void Entries_that_would_be_too_wide_or_ambiguous_are_rejected(string entry)
    {
        Assert.False(HostRule.TryParse(entry, false, out _, out var error));
        Assert.NotNull(error);
        Assert.Throws<ArgumentException>(() => HostRule.Parse(entry));
    }

    [Fact]
    public void A_wildcard_covers_subdomains_but_not_the_apex_or_a_lookalike()
    {
        var rule = HostRule.Parse("*.example.com");
        Assert.True(rule.Matches("api.example.com", 443, 443));
        Assert.True(rule.Matches("a.b.example.com", 443, 443));
        Assert.False(rule.Matches("example.com", 443, 443));
        Assert.False(rule.Matches("evilexample.com", 443, 443));
        Assert.False(rule.Matches("example.com.evil.net", 443, 443));
    }

    [Fact]
    public void A_rule_without_a_port_means_the_scheme_default_only()
    {
        var rule = HostRule.Parse("api.example.com");
        Assert.True(rule.Matches("api.example.com", 443, 443));
        Assert.False(rule.Matches("api.example.com", 8443, 443));
        Assert.True(HostRule.Parse("api.example.com:8443").Matches("api.example.com", 8443, 443));
    }
}

public class InspectorTests
{
    private static EgressInspector Inspector(Action<EgressPolicy>? configure = null, FakeDns? dns = null)
    {
        var policy = new EgressPolicy().Allow("docs.example.com", "*.cdn.example.com", "api.example.com:8443");
        configure?.Invoke(policy);
        return new EgressInspector(policy, dns ?? new FakeDns().Answer("docs.example.com", "93.184.216.34"));
    }

    [Theory]
    [InlineData("https://docs.example.com/a?b=c")]
    [InlineData("https://DOCS.example.com./a")]
    [InlineData("https://img.cdn.example.com/logo.png")]
    [InlineData("https://api.example.com:8443/v1")]
    public void Allowed_urls_pass_the_static_check(string url) =>
        Assert.True(Inspector().CheckUrl(new Uri(url)).Allowed);

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data/", BlockReason.HostNotAllowed)]
    [InlineData("https://localhost/admin", BlockReason.HostNotAllowed)]
    [InlineData("https://docs.example.com:8443/", BlockReason.HostNotAllowed)]
    [InlineData("https://api.example.com/", BlockReason.HostNotAllowed)]
    [InlineData("https://cdn.example.com/", BlockReason.HostNotAllowed)]
    [InlineData("https://docs.example.com.evil.net/", BlockReason.HostNotAllowed)]
    [InlineData("https://evil.net/docs.example.com", BlockReason.HostNotAllowed)]
    [InlineData("https://docs.example.com@evil.net/", BlockReason.UserInfoInUrl)]
    [InlineData("https://user:pw@docs.example.com/", BlockReason.UserInfoInUrl)]
    [InlineData("http://docs.example.com/", BlockReason.SchemeNotAllowed)]
    [InlineData("http://docs.example.com:443/", BlockReason.HostNotAllowed)]
    [InlineData("ftp://docs.example.com/file", BlockReason.SchemeNotAllowed)]
    [InlineData("file:///etc/passwd", BlockReason.SchemeNotAllowed)]
    [InlineData("gopher://docs.example.com/", BlockReason.SchemeNotAllowed)]
    public void Everything_else_is_blocked_with_a_reason(string url, BlockReason expected)
    {
        var verdict = Inspector().CheckUrl(new Uri(url));
        Assert.False(verdict.Allowed);
        Assert.Equal(expected, verdict.Reason);
    }

    [Fact]
    public void An_entry_for_port_443_does_not_let_plain_http_through_on_any_port()
    {
        // "docs.example.com" means https on 443. Plain http is refused on 80, on 443 and when 443 is written out.
        Assert.Equal(BlockReason.SchemeNotAllowed, Inspector().CheckUrl(new Uri("http://docs.example.com/")).Reason);
        Assert.False(Inspector().CheckUrl(new Uri("http://docs.example.com:443/")).Allowed);
        Assert.Equal(BlockReason.SchemeNotAllowed, Inspector(p => p.Allow("docs.example.com:443")).CheckUrl(new Uri("http://docs.example.com:443/")).Reason);
        Assert.True(Inspector(p => p.RequireHttps = false).CheckUrl(new Uri("http://docs.example.com/")).Allowed);
    }

    [Theory]
    [InlineData("https://2130706433/", "127.0.0.1")]
    [InlineData("https://0x7f.0.0.1/", "127.0.0.1")]
    [InlineData("https://0177.0.0.1/", "127.0.0.1")]
    [InlineData("https://127.1/", "127.0.0.1")]
    [InlineData("https://[::ffff:127.0.0.1]/", "127.0.0.1")]
    [InlineData("https://[0:0:0:0:0:0:0:1]/", "::1")]
    public void Odd_spellings_of_an_ip_address_are_normalized_before_matching(string url, string expected)
    {
        var uri = new Uri(url);
        Assert.Equal(expected, EgressInspector.NormalizeHost(uri));
        Assert.Equal(BlockReason.HostNotAllowed, Inspector().CheckUrl(uri).Reason);
    }

    [Fact]
    public void A_relative_or_missing_url_is_invalid()
    {
        Assert.Equal(BlockReason.InvalidUrl, Inspector().CheckUrl(null).Reason);
        Assert.Equal(BlockReason.InvalidUrl, Inspector().CheckUrl(new Uri("/relative", UriKind.Relative)).Reason);
    }

    [Fact]
    public void Methods_outside_the_policy_are_blocked()
    {
        Assert.Equal(BlockReason.MethodNotAllowed, Inspector().CheckUrl(new Uri("https://docs.example.com/"), "POST").Reason);
        Assert.True(Inspector(p => p.AllowedMethods.Add("POST")).CheckUrl(new Uri("https://docs.example.com/"), "post").Allowed);
    }

    [Fact]
    public async Task An_allow_listed_name_that_resolves_to_a_private_address_is_blocked()
    {
        var dns = new FakeDns().Answer("docs.example.com", "10.0.0.5");
        var verdict = await Inspector(dns: dns).CheckAsync(new Uri("https://docs.example.com/"));
        Assert.Equal(BlockReason.PrivateAddress, verdict.Reason);
        Assert.Contains("10.0.0.5", verdict.Detail);
    }

    [Fact]
    public async Task One_private_address_among_public_ones_blocks_the_request()
    {
        var dns = new FakeDns().Answer("docs.example.com", [["93.184.216.34", "169.254.169.254"]]);
        Assert.Equal(BlockReason.PrivateAddress, (await Inspector(dns: dns).CheckAsync(new Uri("https://docs.example.com/"))).Reason);
    }

    [Fact]
    public async Task A_name_that_does_not_resolve_is_a_dns_failure_not_an_exception()
    {
        var verdict = await Inspector(p => p.Allow("gone.example.com"), new FakeDns()).CheckAsync(new Uri("https://gone.example.com/"));
        Assert.Equal(BlockReason.DnsFailure, verdict.Reason);
    }

    [Theory]
    [InlineData("169.254.169.254")]
    [InlineData("169.254.10.10")]
    [InlineData("fd00:ec2::254")]
    [InlineData("fd20:ce::254")]
    [InlineData("100.100.100.200")]
    [InlineData("168.63.129.16")]
    public async Task AllowInternal_reaches_private_addresses_but_never_link_local_or_cloud_metadata(string metadata)
    {
        var dns = new FakeDns().Answer("billing.internal", "10.0.0.5").Answer("meta.internal", metadata);
        var inspector = Inspector(p => p.AllowInternal("billing.internal", "meta.internal"), dns);
        Assert.True((await inspector.CheckAsync(new Uri("https://billing.internal/"))).Allowed);
        Assert.Equal(BlockReason.PrivateAddress, (await inspector.CheckAsync(new Uri("https://meta.internal/"))).Reason);
    }

    [Fact]
    public async Task A_public_looking_platform_endpoint_is_blocked_for_a_normal_allow_listed_host()
    {
        var dns = new FakeDns().Answer("docs.example.com", "168.63.129.16");
        var verdict = await Inspector(dns: dns).CheckAsync(new Uri("https://docs.example.com/"));
        Assert.Equal(BlockReason.PrivateAddress, verdict.Reason);
        Assert.Contains("cloud metadata endpoint", verdict.Detail);
    }

    [Fact]
    public async Task A_host_name_longer_than_dns_allows_is_a_block_not_an_exception()
    {
        var label = new string('a', 60);
        var uri = new Uri($"https://{label}.{label}.{label}.{label}.{label}.cdn.example.com/");
        var verdict = await new EgressInspector(new EgressPolicy().Allow("*.cdn.example.com")).CheckAsync(uri);
        Assert.Equal(BlockReason.InvalidUrl, verdict.Reason);
    }

    [Fact]
    public async Task A_resolver_that_throws_something_unexpected_is_a_dns_failure()
    {
        var inspector = new EgressInspector(new EgressPolicy().Allow("docs.example.com"), new ThrowingDns());
        Assert.Equal(BlockReason.DnsFailure, (await inspector.CheckAsync(new Uri("https://docs.example.com/"))).Reason);
    }

    private sealed class ThrowingDns : IDnsResolver
    {
        public ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("resolver is broken");
    }

    [Fact]
    public async Task An_ip_literal_is_only_reachable_when_listed_and_still_range_checked()
    {
        var inspector = Inspector(p => p.Allow("8.8.8.8", "10.0.0.5").AllowInternal("10.0.0.6"));
        Assert.True((await inspector.CheckAsync(new Uri("https://8.8.8.8/"))).Allowed);
        Assert.Equal(BlockReason.PrivateAddress, (await inspector.CheckAsync(new Uri("https://10.0.0.5/"))).Reason);
        Assert.True((await inspector.CheckAsync(new Uri("https://10.0.0.6/"))).Allowed);
    }

    [Fact]
    public void An_empty_allow_list_blocks_everything()
    {
        var inspector = new EgressInspector(new EgressPolicy());
        Assert.Equal(BlockReason.HostNotAllowed, inspector.CheckUrl(new Uri("https://example.com/")).Reason);
    }

    [Fact]
    public void Policy_validation_rejects_settings_that_cannot_be_enforced()
    {
        Assert.Throws<InvalidOperationException>(() => new EgressPolicy { Timeout = TimeSpan.Zero }.Validate());
        Assert.Throws<InvalidOperationException>(() => new EgressPolicy { MaxResponseBytes = 0 }.Validate());
        Assert.Throws<InvalidOperationException>(() => new EgressPolicy { MaxRedirects = -1 }.Validate());
        var policy = new EgressPolicy();
        policy.AllowedHosts.Add("https://not-a-host/");
        Assert.Throws<ArgumentException>(policy.Validate);
        Assert.Throws<ArgumentException>(() => new EgressPolicy().Allow("*"));
    }

    [Fact]
    public void A_policy_in_use_is_frozen_so_requests_never_see_a_half_edited_list()
    {
        var policy = new EgressPolicy().Allow("a.example.com");
        policy.AllowedHosts.Add("b.example.com");
        Assert.False(policy.IsFrozen);

        var inspector = new EgressInspector(policy);

        Assert.True(policy.IsFrozen);
        Assert.True(inspector.CheckUrl(new Uri("https://b.example.com/")).Allowed);
        Assert.Throws<InvalidOperationException>(() => policy.AllowedHosts.Add("c.example.com"));
        Assert.Throws<InvalidOperationException>(() => policy.Allow("c.example.com"));
        Assert.Throws<InvalidOperationException>(() => policy.InternalHosts.Clear());
        Assert.Throws<InvalidOperationException>(() => policy.AllowedHosts.Remove("a.example.com"));
        Assert.False(inspector.CheckUrl(new Uri("https://c.example.com/")).Allowed);
    }

    [Fact]
    public void A_timeout_too_long_to_enforce_is_rejected()
    {
        Assert.Throws<InvalidOperationException>(() => new EgressPolicy { Timeout = TimeSpan.FromDays(60) }.Validate());
    }
}
