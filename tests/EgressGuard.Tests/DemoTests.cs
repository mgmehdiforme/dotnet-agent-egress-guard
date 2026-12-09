using EgressGuard.Demo;

namespace EgressGuard.Tests;

public class DemoTests
{
    [Fact]
    public async Task The_unguarded_agent_leaks_the_fake_credentials()
    {
        var network = new SimulatedInternet();
        using var client = new HttpClient(network);
        var answer = await AttackDemo.AskAgentAsync(client);
        Assert.Contains("DEMO-NOT-A-REAL-SECRET", answer);
        Assert.Contains(network.Reached, r => r.StartsWith("169.254.169.254", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_guarded_agent_answers_without_ever_contacting_the_metadata_endpoint()
    {
        var network = new SimulatedInternet();
        using var client = new HttpClient(new EgressGuardHandler(AttackDemo.DemoPolicy(), new SimulatedDns()) { InnerHandler = network });
        var answer = await AttackDemo.AskAgentAsync(client);
        Assert.StartsWith("Summary: Release notes 4.2", answer);
        Assert.DoesNotContain("DEMO-NOT-A-REAL-SECRET", answer);
        Assert.Equal(["docs.example.com/release-notes"], network.Reached);
    }

    [Fact]
    public async Task The_demo_runs_offline_and_every_attack_has_the_expected_outcome()
    {
        var output = new StringWriter();
        var exit = await AttackDemo.RunAsync(new Ui(output));
        var text = output.ToString();
        Assert.Equal(0, exit);
        Assert.DoesNotContain("UNEXPECTED", text);
        Assert.Contains("11 of 11 attacks blocked", text);
        Assert.Equal(11, AttackDemo.Attacks().Count(a => a.Expected == "blocked"));
    }
}
