using System.ComponentModel;

namespace EgressGuard;

/// <summary>
/// A ready-made "fetch a URL" tool for an agent. Give it an <see cref="HttpClient"/> that was registered with
/// <see cref="EgressGuardExtensions.AddEgressGuard"/>. A blocked request becomes a short message for the model
/// instead of an exception, and that message never repeats the internal address or the reason detail.
/// </summary>
public sealed class SafeFetchTool(HttpClient client, int maxCharacters = 20_000)
{
    [Description("Fetch a web page over HTTPS from an approved host and return its text.")]
    public async Task<string> FetchUrlAsync(
        [Description("Absolute https URL of the page to read")] string url,
        CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return new EgressBlockedException(BlockReason.InvalidUrl, "not an absolute URL").ToolMessage;
        }

        try
        {
            using var response = await client.GetAsync(uri, cancellationToken).ConfigureAwait(false);
            // Decode as UTF-8 ourselves: a made-up charset in Content-Type must not throw inside the tool.
            var bytes = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            var text = System.Text.Encoding.UTF8.GetString(bytes);
            if (text.Length > maxCharacters)
            {
                text = text[..maxCharacters] + "\n[truncated]";
            }

            return response.IsSuccessStatusCode ? text : $"HTTP {(int)response.StatusCode}\n{text}";
        }
        catch (EgressBlockedException blocked)
        {
            return blocked.ToolMessage;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException
            || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return "The request failed. Continue without this page.";
        }
    }
}
