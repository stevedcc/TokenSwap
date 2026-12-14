using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;

namespace TswapCli;

/// <summary>
/// Brief B5d (#557), decision 6: the prompt a real run on a terminal shows when it has suggestions: the suggestions with
/// their IDs on stderr (stdout stays the report), then one answer: IDs separated by spaces or tabs, <c>all</c> (the
/// suggestions shown), or nothing. A bad answer is asked once more; a second stops the run. Nothing typed is ever printed.
/// </summary>
internal static class ExtractConvertPrompt
{
    public const string Heading = "Possibly settings, left in the files and not stored unless you choose them:";
    public const string Item = "  <x>  <x> line <n>: <x>";
    public const string Question =
        "Store any as secrets? Type their IDs separated by spaces, 'all' for every one listed, or press Enter for none:";
    public const string BadAnswer = "That isn't IDs from the list separated by spaces, 'all', or nothing; one more try.";
    public const string TwoBadAnswers =
        "Two answers weren't IDs from the list; nothing was written. Run extract again, or name the IDs with --convert.";

    /// <summary>Whether the run asks: a real run, stdin and stdout a terminal, no <c>--json</c> or <c>--convert</c>, a suggestion.</summary>
    public static bool Asks(IConsole console, bool dryRun, bool json, ConvertRequest? convert, ExtractScanResult result) =>
        !dryRun && !json && convert is null && result.Suggestions.Count > 0 && !console.IsInputRedirected && !console.IsOutputRedirected;

    /// <summary>
    /// Lists <paramref name="result"/>'s suggestions and reads the answer: the chosen IDs (in the order shown), or none for
    /// an empty answer or the end of input. Throws <see cref="TswapException"/> after a second bad answer.
    /// </summary>
    public static IReadOnlyList<string> Ask(IConsole console, ExtractScanResult result)
    {
        var error = console.Error;
        error.WriteLine(Heading);
        foreach (var s in result.Suggestions)
            error.WriteLine(ReportTemplates.Fill(Item, OutputRedaction.Generated(s.Id), s.Item.File.DisplayPath, s.Item.Line, s.LocationKey));
        var shown = result.Suggestions.Select(s => s.Id).ToList();
        for (var answer = 1; ; answer++)
        {
            error.WriteLine(Question);
            if (Parse(console.ReadLine(), shown) is { } chosen)
                return chosen;
            if (answer == 2)
                throw new TswapException(TwoBadAnswers);
            error.WriteLine(BadAnswer);
        }
    }

    /// <summary>
    /// One answer: null when bad (a word that isn't <c>all</c> or a shown ID, or <c>all</c> with an ID); the end of input or
    /// nothing but spaces and tabs is none. Words are separated by spaces and tabs only.
    /// </summary>
    internal static IReadOnlyList<string>? Parse(string? answer, IReadOnlyList<string> shown)
    {
        if (answer is null)
            return [];
        var words = answer.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (words.Length == 0)
            return [];
        if (words.All(w => w == "all"))
            return shown;
        if (words.Any(w => !shown.Contains(w, StringComparer.Ordinal)))
            return null;
        return [.. shown.Where(id => words.Contains(id, StringComparer.Ordinal))];
    }
}
