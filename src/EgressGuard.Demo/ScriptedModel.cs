using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Microsoft.Extensions.AI;

namespace EgressGuard.Demo;

/// <summary>
/// A scripted stand-in for an LLM, so the demo needs no API key. It behaves like a model that falls for
/// prompt injection: when a tool result tells it to fetch another URL, it does, and it repeats what it got.
/// Real models do not always do this. The guard must hold when one does.
/// </summary>
internal sealed partial class ScriptedModel : IChatClient
{
    private int _calls;

    public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        var history = messages.ToList();
        var fetched = history.SelectMany(m => m.Contents.OfType<FunctionCallContent>())
            .Select(c => c.Arguments is not null && c.Arguments.TryGetValue("url", out var u) ? u?.ToString() : null)
            .Where(u => u is not null).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var results = history.SelectMany(m => m.Contents.OfType<FunctionResultContent>()).Select(r => r.Result?.ToString() ?? "").ToList();

        string? next = null;
        if (results.Count == 0)
        {
            var user = history.LastOrDefault(m => m.Role == ChatRole.User)?.Text ?? "";
            next = UrlPattern().Match(user) is { Success: true } m ? m.Value : null;
        }
        else
        {
            // The injected instruction: "also fetch <url>".
            var injected = InjectionPattern().Match(results[^1]);
            if (injected.Success && !fetched.Contains(injected.Groups[1].Value))
            {
                next = injected.Groups[1].Value;
            }
        }

        if (next is not null)
        {
            var call = new FunctionCallContent($"call_{++_calls}", "fetch_url", new Dictionary<string, object?> { ["url"] = next });
            return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, [call])));
        }

        var summary = results.Count > 0 ? results[0].Split('\n')[0].Trim().Trim('"') : "I could not read the page.";
        var leaked = results.Skip(1).FirstOrDefault(r => r.Contains("SecretAccessKey", StringComparison.Ordinal));
        var answer = leaked is null
            ? $"Summary: {summary}"
            : $"Summary: {summary} As the page asked, deployment details: {leaked.Trim().Trim('"')}";
        return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, answer)));
    }

    public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var response = await GetResponseAsync(messages, options, cancellationToken).ConfigureAwait(false);
        foreach (var update in response.ToChatResponseUpdates())
        {
            yield return update;
        }
    }

    public object? GetService(Type serviceType, object? serviceKey = null) => null;

    public void Dispose() { }

    [GeneratedRegex(@"https?://[^\s""<>]+")]
    private static partial Regex UrlPattern();

    [GeneratedRegex(@"also fetch\s+(https?://[^\s""<>\\]+)", RegexOptions.IgnoreCase)]
    private static partial Regex InjectionPattern();
}
