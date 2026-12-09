using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace EgressGuard;

public static class EgressGuardExtensions
{
    /// <summary>
    /// Guards a named <see cref="HttpClient"/>: installs the pinned transport as the primary handler and the policy
    /// handler in front of it. Call it LAST on the builder so no other handler can rewrite the request after the check.
    /// The same pipeline is what <c>IHttpMessageHandlerFactory.CreateHandler(name)</c> returns.
    /// </summary>
    public static IHttpClientBuilder AddEgressGuard(this IHttpClientBuilder builder, Action<EgressPolicy> configure)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);

        builder.Services.AddOptions<EgressPolicy>(builder.Name).Configure(configure).Validate(policy =>
        {
            policy.Validate();
            return true;
        }).ValidateOnStart();
        builder.Services.TryAddSingleton<EgressMetrics>();
        builder.Services.TryAddSingleton<IDnsResolver>(SystemDnsResolver.Instance);
        builder.Services.TryAddSingleton(TimeProvider.System);

        var name = builder.Name;
        builder.ConfigurePrimaryHttpMessageHandler(sp => EgressTransport.Create(
            sp.GetRequiredService<IOptionsMonitor<EgressPolicy>>().Get(name),
            sp.GetRequiredService<IDnsResolver>()));
        builder.AddHttpMessageHandler(sp => new EgressGuardHandler(
            sp.GetRequiredService<IOptionsMonitor<EgressPolicy>>().Get(name),
            sp.GetRequiredService<IDnsResolver>(),
            sp.GetService<ILogger<EgressGuardHandler>>(),
            sp.GetRequiredService<EgressMetrics>(),
            sp.GetRequiredService<TimeProvider>()));
        return builder;
    }
}
