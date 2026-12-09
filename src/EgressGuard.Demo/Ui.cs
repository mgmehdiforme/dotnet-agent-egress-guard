namespace EgressGuard.Demo;

/// <summary>Console output with optional colour (NO_COLOR disables it, FORCE_COLOR forces it).</summary>
internal sealed class Ui(TextWriter output)
{
    private readonly bool _color = Environment.GetEnvironmentVariable("FORCE_COLOR") is { Length: > 0 }
        || (Environment.GetEnvironmentVariable("NO_COLOR") is null && ReferenceEquals(output, Console.Out) && !Console.IsOutputRedirected);

    public TextWriter Out => output;

    public string Red(string s) => Paint("91", s);
    public string Yellow(string s) => Paint("93", s);
    public string Green(string s) => Paint("92", s);
    public string Cyan(string s) => Paint("96", s);
    public string Dim(string s) => Paint("90", s);

    public void Title(string text)
    {
        output.WriteLine();
        output.WriteLine(Cyan(text));
    }

    public void Line(string text = "") => output.WriteLine(text);

    private string Paint(string code, string s) => _color ? $"\u001b[{code}m{s}\u001b[0m" : s;
}
