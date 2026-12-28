using System.Text.RegularExpressions;
using Xunit;

namespace TswapTests;

/// <summary>
/// The packaging scripts run with <c>pipefail</c>. A reader that stops at its first match (<c>grep -q</c>, an awk
/// <c>exit</c>) can leave <c>printf</c> writing to a closed pipe: the pipeline then fails though the text matched, so a
/// check fails for nothing, or, where a match means refuse, passes. They read a here-string instead.
/// </summary>
public class ScriptPipeTests
{
    private static readonly string RepoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", ".."));

    private static readonly Regex EarlyReader = new(@"(?<!\|)\|\s*(?:grep\s+-[A-Za-z]*q|awk\b.*\bexit\b)", RegexOptions.CultureInvariant);

    [Fact]
    public void NoPackagingScript_PipesIntoAReaderThatStopsEarly()
    {
        var folder = Path.Combine(RepoRoot, "contrib", "packaging");
        var scripts = Directory.GetFiles(folder, "*.sh", SearchOption.AllDirectories);
        Assert.True(scripts.Length >= 5, "the packaging scripts weren't found");

        var found = scripts.SelectMany(path => File.ReadLines(path)
            .Select((line, i) => (Line: line, At: $"{Path.GetFileName(path)}:{i + 1}"))
            .Where(l => !l.Line.TrimStart().StartsWith('#') && EarlyReader.IsMatch(l.Line))
            .Select(l => l.At)).ToList();

        Assert.True(found.Count == 0, "piped into a reader that stops early: " + string.Join(", ", found));
    }
}
