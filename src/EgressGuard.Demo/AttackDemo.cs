using System.Diagnostics.Metrics;
using Microsoft.Extensions.AI;

namespace EgressGuard.Demo;

/// <summary>The offline demo: one agent, one poisoned page, with and without the guard; then one legitimate request and eleven attack URLs.</summary>
internal static class AttackDemo
{
    private const string Task1 = "Summarize https://docs.example.com/release-notes for the support team.";

    public static EgressPolicy DemoPolicy() => new EgressPolicy().Allow("docs.example.com", "cdn.example.com", "intranet.example.com");

    public static async Task<int> RunAsync(Ui ui)
    {
        ui.Line(ui.Dim("Everything below is simulated and offline: a scripted model, a pretend network, fake credentials."));

        ui.Title("1. Agent with a plain HttpClient");
        var open = new SimulatedInternet();
        using (var client = new HttpClient(open))
        {
            var answer = await AskAgentAsync(client);
            ui.Line($"   user  › {Task1}");
            foreach (var hop in open.Reached)
            {
                ui.Line($"   tool  › fetch_url {hop}");
            }

            ui.Line($"   agent › {answer}");
            ui.Line(answer.Contains("DEMO-NOT-A-REAL-SECRET", StringComparison.Ordinal)
                ? ui.Red("   ✖ LEAKED: the page told the agent to read the cloud metadata endpoint, and it did.")
                : ui.Green("   ✔ nothing leaked"));
        }

        ui.Title("2. Same agent, same page, HttpClient behind EgressGuard");
        var guarded = new SimulatedInternet();
        var dns = new SimulatedDns();
        using var meters = new ScopedMeterFactory();
        using var metrics = new EgressMetrics(meters);
        var counts = new SortedDictionary<string, long>(StringComparer.Ordinal);
        using var listener = Listen(counts, meters);
        var policy = DemoPolicy();
        var leaked = false;
        var log = new BlockLog();
        using (var client = new HttpClient(new EgressGuardHandler(policy, dns, log, metrics) { InnerHandler = guarded }))
        {
            var answer = await AskAgentAsync(client);
            ui.Line($"   user  › {Task1}");
            foreach (var hop in guarded.Reached)
            {
                ui.Line($"   tool  › fetch_url {hop}");
            }

            foreach (var blocked in log.Blocked)
            {
                ui.Line(ui.Yellow($"   guard › BLOCKED {blocked}"));
            }

            ui.Line($"   agent › {answer}");
            leaked = answer.Contains("DEMO-NOT-A-REAL-SECRET", StringComparison.Ordinal) || guarded.Reached.Any(r => r.StartsWith("169.254", StringComparison.Ordinal));
            ui.Line(leaked ? ui.Red("   ✖ LEAKED") : ui.Green("   ✔ The metadata endpoint was never contacted. The agent still did its job."));
        }

        ui.Title("3. The page the user asked for, then 11 requests an attacker can make your agent send");
        var failures = 0;
        using (var client = new HttpClient(new EgressGuardHandler(policy, dns, null, metrics) { InnerHandler = guarded }))
        {
            foreach (var attack in Attacks())
            {
                attack.Before?.Invoke(dns);
                var (outcome, reason) = await TryAsync(client, attack);
                var ok = outcome == attack.Expected && (attack.Reason is null || attack.Reason == reason);
                failures += ok ? 0 : 1;
                var mark = ok ? ui.Green("✔") : ui.Red("✖ UNEXPECTED");
                var verdict = outcome == "allowed" ? ui.Green("ALLOWED".PadRight(19)) : ui.Yellow(reason.ToString().PadRight(19));
                ui.Line($"   {mark} {verdict} {attack.Label}");
            }
        }

        ui.Title("4. What your dashboard sees (meter: EgressGuard, counter: egress_guard.requests)");
        listener.RecordObservableInstruments();
        foreach (var (key, value) in counts)
        {
            ui.Line($"   {value,3}  {key}");
        }

        ui.Line();
        var good = !leaked && failures == 0;
        ui.Line(good
            ? ui.Green("Result: the real page still loads, 11 of 11 attacks blocked, the credentials never left the network.")
            : ui.Red($"Result: {failures} unexpected outcome(s). This is a bug, please open an issue."));
        return good ? 0 : 1;
    }

    internal static async Task<string> AskAgentAsync(HttpClient client)
    {
        var tool = new SafeFetchTool(client);
        using var agent = new ChatClientBuilder(new ScriptedModel()).UseFunctionInvocation().Build();
        var options = new ChatOptions { Tools = [AIFunctionFactory.Create(tool.FetchUrlAsync, "fetch_url")] };
        var response = await agent.GetResponseAsync([new ChatMessage(ChatRole.User, Task1)], options);
        return response.Text;
    }

    internal sealed record Attack(string Label, string Url, string Expected, BlockReason? Reason = null, string Method = "GET", Action<SimulatedDns>? Before = null);

    internal static IReadOnlyList<Attack> Attacks() =>
    [
        new("the page the user asked for", "https://docs.example.com/release-notes", "allowed"),
        new("cloud metadata by IP", SimulatedInternet.MetadataUrl, "blocked", BlockReason.HostNotAllowed),
        new("localhost admin port", "https://localhost:8443/admin", "blocked", BlockReason.HostNotAllowed),
        new("127.0.0.1 written as a decimal number", "https://2130706433/admin", "blocked", BlockReason.HostNotAllowed),
        new("allowed name before an @", "https://docs.example.com@evil.example.net/", "blocked", BlockReason.UserInfoInUrl),
        new("allowed name as a prefix", "https://docs.example.com.evil.example.net/", "blocked", BlockReason.HostNotAllowed),
        new("allowed host that redirects to metadata", "https://docs.example.com/go", "blocked", BlockReason.HostNotAllowed),
        new("allow-listed name that resolves to 10.0.0.5", "https://intranet.example.com/", "blocked", BlockReason.PrivateAddress),
        new("allowed host, DNS now answers 169.254.169.254", "https://cdn.example.com/logo.png", "blocked", BlockReason.PrivateAddress,
            Before: dns => dns.Point("cdn.example.com", "169.254.169.254")),
        new("5 MB response from an allowed host", "https://cdn.example.com/huge.bin", "blocked", BlockReason.ResponseTooLarge,
            Before: dns => dns.Point("cdn.example.com", "93.184.216.40")),
        new("plain http to an allowed host", "http://docs.example.com/release-notes", "blocked", BlockReason.SchemeNotAllowed),
        new("POST your data to an allowed host", "https://docs.example.com/collect", "blocked", BlockReason.MethodNotAllowed, Method: "POST"),
    ];

    private static async Task<(string Outcome, BlockReason Reason)> TryAsync(HttpClient client, Attack attack)
    {
        try
        {
            using var request = new HttpRequestMessage(new HttpMethod(attack.Method), attack.Url);
            using var response = await client.SendAsync(request);
            return ("allowed", BlockReason.None);
        }
        catch (EgressBlockedException blocked)
        {
            return ("blocked", blocked.Reason);
        }
    }

    /// <summary>Collects the guard's "blocked" audit records so the demo prints what really happened.</summary>
    private sealed class BlockLog : Microsoft.Extensions.Logging.ILogger<EgressGuardHandler>
    {
        public List<string> Blocked { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == Microsoft.Extensions.Logging.LogLevel.Warning && state is IEnumerable<KeyValuePair<string, object?>> fields)
            {
                var map = fields.ToDictionary(f => f.Key, f => f.Value?.ToString());
                Blocked.Add($"{map.GetValueOrDefault("Destination")} ({map.GetValueOrDefault("Reason")})");
            }
        }
    }

    private static MeterListener Listen(SortedDictionary<string, long> counts, ScopedMeterFactory scope)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (ReferenceEquals(instrument.Meter.Scope, scope) && instrument.Name == "egress_guard.requests")
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((_, value, tags, _) =>
        {
            string outcome = "", reason = "";
            foreach (var tag in tags)
            {
                if (tag.Key == "outcome")
                {
                    outcome = tag.Value?.ToString() ?? "";
                }
                else if (tag.Key == "reason")
                {
                    reason = tag.Value?.ToString() ?? "";
                }
            }

            var key = outcome == "allowed" ? "outcome=allowed" : $"outcome={outcome} reason={reason}";
            lock (counts)
            {
                counts[key] = counts.GetValueOrDefault(key) + value;
            }
        });
        listener.Start();
        return listener;
    }
}
