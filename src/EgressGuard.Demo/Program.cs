using EgressGuard;
using EgressGuard.Demo;

// egress-guard demo                         offline attack demo (default)
// egress-guard check <url> --allow a,b      check one URL against an allow-list, with real DNS
var ui = new Ui(Console.Out);
var command = args.Length == 0 ? "demo" : args[0];

switch (command)
{
    case "demo":
        return await AttackDemo.RunAsync(ui);

    case "check" when args.Length >= 2:
    {
        var policy = new EgressPolicy();
        for (var i = 2; i < args.Length; i++)
        {
            if (args[i] is "--allow" or "--allow-internal" && i + 1 < args.Length)
            {
                foreach (var host in args[i + 1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (!HostRule.TryParse(host, false, out _, out var error))
                    {
                        ui.Line(ui.Red($"Invalid allow-list entry '{host}': {error}"));
                        return 2;
                    }

                    _ = args[i] == "--allow" ? policy.Allow(host) : policy.AllowInternal(host);
                }

                i++;
            }
            else if (args[i] == "--allow-http")
            {
                policy.RequireHttps = false;
            }
            else
            {
                ui.Line(ui.Red($"Unknown option '{args[i]}'."));
                return 2;
            }
        }

        if (!Uri.TryCreate(args[1], UriKind.Absolute, out var uri))
        {
            ui.Line(ui.Red("BLOCKED  InvalidUrl  not an absolute URL"));
            return 1;
        }

        var verdict = await new EgressInspector(policy).CheckAsync(uri);
        if (verdict.Allowed)
        {
            ui.Line(ui.Green($"ALLOWED  {uri.Host} -> {string.Join(", ", verdict.Addresses)} (rule {verdict.Rule!.Pattern})"));
            return 0;
        }

        ui.Line(ui.Yellow($"BLOCKED  {verdict.Reason}  {verdict.Detail}"));
        return 1;
    }

    default:
        ui.Line("Usage:");
        ui.Line("  dotnet run --project src/EgressGuard.Demo                 offline attack demo");
        ui.Line("  dotnet run --project src/EgressGuard.Demo -- check <url> --allow host[,host] [--allow-internal host] [--allow-http]");
        return command is "help" or "--help" or "-h" ? 0 : 2;
}
