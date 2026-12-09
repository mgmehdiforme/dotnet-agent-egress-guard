namespace EgressGuard;

public enum EgressMode
{
    /// <summary>Block what the policy does not allow.</summary>
    Enforce,

    /// <summary>Allow everything, but log and count what would have been blocked. For rollout only.</summary>
    AuditOnly,
}

/// <summary>
/// Where an agent's tools may send requests. Set it in the application (code or configuration),
/// never from model output or request input.
/// </summary>
public sealed class EgressPolicy
{
    private readonly FreezableList _allowed = new();
    private readonly FreezableList _internal = new();
    private volatile HostRule[]? _frozenRules;

    /// <summary>Hosts the tools may call. Entries: <c>host</c>, <c>host:port</c>, <c>*.domain</c>. An empty list blocks everything.</summary>
    public IList<string> AllowedHosts => _allowed;

    /// <summary>
    /// Hosts that may resolve to a private, loopback or unique-local address (an internal API you call on purpose).
    /// Link-local addresses, where cloud metadata services live, stay blocked for these too.
    /// </summary>
    public IList<string> InternalHosts => _internal;

    /// <summary>Only <c>https://</c> is allowed. Turn off only for a trusted internal network.</summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>HTTP methods the tools may use. Default: GET and HEAD, so a fetch tool cannot post data out.</summary>
    public ISet<string> AllowedMethods { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "GET", "HEAD" };

    /// <summary>Redirects followed for GET/HEAD, each one checked like a new request. 0 returns the redirect response as it is.</summary>
    public int MaxRedirects { get; set; } = 3;

    /// <summary>Largest response body the guard hands to the tool. The body is buffered up to this size.</summary>
    public long MaxResponseBytes { get; set; } = 2 * 1024 * 1024;

    /// <summary>Budget for the whole call: DNS, connect, every redirect hop and reading the body.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);

    public EgressMode Mode { get; set; } = EgressMode.Enforce;

    public EgressPolicy Allow(params string[] hosts)
    {
        foreach (var host in hosts)
        {
            HostRule.Parse(host);
            AllowedHosts.Add(host);
        }

        return this;
    }

    public EgressPolicy AllowInternal(params string[] hosts)
    {
        foreach (var host in hosts)
        {
            HostRule.Parse(host, allowInternal: true);
            InternalHosts.Add(host);
        }

        return this;
    }

    /// <summary>True once a handler, transport or inspector uses the policy. The host lists can no longer change.</summary>
    public bool IsFrozen => _frozenRules is not null;

    /// <summary>
    /// Validates the policy and locks the host lists. Called by the handler, the transport and the inspector when they
    /// are created, so requests never see a half-edited list. To change the lists later, build a new policy.
    /// </summary>
    public void Freeze()
    {
        if (_frozenRules is not null)
        {
            Validate();
            return;
        }

        lock (_allowed)
        {
            Validate();
            _allowed.Frozen = true;
            _internal.Frozen = true;
            _frozenRules ??= Compile();
        }
    }

    /// <summary>Throws when the policy cannot be enforced as written (bad entry, zero timeout, ...).</summary>
    public void Validate()
    {
        if (_frozenRules is null)
        {
            _ = Compile();
        }

        if (Timeout <= TimeSpan.Zero || Timeout > TimeSpan.FromHours(1))
        {
            throw new InvalidOperationException("EgressPolicy.Timeout must be positive and at most 1 hour.");
        }

        if (MaxResponseBytes <= 0)
        {
            throw new InvalidOperationException("EgressPolicy.MaxResponseBytes must be positive.");
        }

        if (MaxRedirects < 0)
        {
            throw new InvalidOperationException("EgressPolicy.MaxRedirects cannot be negative.");
        }

        if (AllowedMethods.Count == 0)
        {
            throw new InvalidOperationException("EgressPolicy.AllowedMethods is empty: nothing could be sent.");
        }
    }

    internal IReadOnlyList<HostRule> Rules => _frozenRules ?? Compile();

    private HostRule[] Compile() =>
        [.. _internal.Select(h => HostRule.Parse(h, allowInternal: true)), .. _allowed.Select(h => HostRule.Parse(h))];

    internal static int DefaultPort(string scheme) => string.Equals(scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ? 80 : 443;

    /// <summary>Rule for a URL's host and port, or <c>null</c> when the destination is not on the list.</summary>
    internal HostRule? Match(string host, int port, string scheme)
    {
        var defaultPort = DefaultPort(scheme);
        foreach (var rule in Rules)
        {
            if (rule.Matches(host, port, defaultPort))
            {
                return rule;
            }
        }

        return null;
    }

    /// <summary>Rule for a socket destination, where the scheme is no longer known (used by the pinned transport).</summary>
    internal HostRule? MatchEndpoint(string host, int port)
    {
        foreach (var rule in Rules)
        {
            if (!rule.MatchesHost(host))
            {
                continue;
            }

            // The scheme is not known at the socket, so a rule without a port covers 443, plus 80 when plain http is on.
            if (rule.Port == port || (rule.Port is null && (port == 443 || (port == 80 && !RequireHttps))))
            {
                return rule;
            }
        }

        return null;
    }

    private sealed class FreezableList : System.Collections.ObjectModel.Collection<string>
    {
        public bool Frozen { get; set; }

        protected override void InsertItem(int index, string item)
        {
            Guard();
            base.InsertItem(index, item);
        }

        protected override void SetItem(int index, string item)
        {
            Guard();
            base.SetItem(index, item);
        }

        protected override void RemoveItem(int index)
        {
            Guard();
            base.RemoveItem(index);
        }

        protected override void ClearItems()
        {
            Guard();
            base.ClearItems();
        }

        private void Guard()
        {
            if (Frozen)
            {
                throw new InvalidOperationException("This EgressPolicy is in use and its host lists are frozen. Build a new policy instead of editing a live one.");
            }
        }
    }
}
