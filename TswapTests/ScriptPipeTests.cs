using System.Text.RegularExpressions;
using Xunit;

namespace TswapTests;

/// <summary>
/// The packaging scripts run with <c>pipefail</c>. A reader that stops at its first match (<c>grep -q</c> or <c>-m</c>, an awk
/// <c>exit</c>, jq's <c>first(</c> or <c>limit(</c>) can leave <c>printf</c> writing to a closed pipe: the pipeline then
/// fails though the text matched, so a check fails for nothing, or, where a match means refuse, passes. They read a
/// here-string instead. This finds those readers, not every program that may stop early.
/// </summary>
public class ScriptPipeTests
{
    private static readonly string RepoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", ".."));

    // After a pipe, on the same line or the next: the program's options, then for awk and jq the quoted program, which
    // may span lines.
    private static readonly Regex EarlyReader = new(
        @"(?<!\|)\|&?(?:\s|\\\n)*(?:grep(?:\s+-[^\s|]+)*?\s+(?:-[A-Za-z]*[qm]|--quiet|--silent)|awk\s[^'|\n]*'[^']*\bexit\b|jq\s[^'|\n]*'[^']*\b(?:first|limit)\()",
        RegexOptions.CultureInvariant);

    [Fact]
    public void NoPackagingScript_PipesIntoGrepQuietOrAnEarlyExit()
    {
        var folder = Path.Combine(RepoRoot, "contrib", "packaging");
        var scripts = Directory.GetFiles(folder, "*.sh", SearchOption.AllDirectories);
        Assert.True(scripts.Length >= 5, "the packaging scripts weren't found");

        var found = scripts.SelectMany(path => Lines(File.ReadAllText(path)).Select(line => $"{Path.GetFileName(path)}:{line}")).ToList();

        Assert.True(found.Count == 0, "piped into a reader that stops early: " + string.Join(", ", found));
    }

    [Theory]
    [InlineData("printf x | grep -q a", true)]
    [InlineData("printf x | grep -i -qE a", true)]
    [InlineData("printf x | grep --quiet a", true)]
    [InlineData("printf x | grep -m1 a", true)]
    [InlineData("printf x |& grep -q a", true)]
    [InlineData("printf x |\n  grep -q a", true)]
    [InlineData("printf x \\\n  | grep -q a", true)]
    [InlineData("printf x | awk '/a/ { print; exit }'", true)]
    [InlineData("printf x | awk '/a/ {\n  exit\n}'", true)]
    [InlineData("printf x | jq -rn --arg a \"$b\" '\n  first(inputs)'", true)]
    [InlineData("grep -q a <<<\"$x\"", false)]
    [InlineData("check || grep -q a file", false)]
    [InlineData("[ \"$(printf x | grep -c a)\" -eq 1 ]", false)]
    [InlineData("printf x | jq -r '.id'", false)]
    [InlineData("  # printf x | grep -q a", false)]
    public void TheCheck_FindsThem(string script, bool found) => Assert.Equal(found, Lines(script).Any());

    /// <summary>The lines with such a pipe; whole-line comments don't count.</summary>
    private static IEnumerable<int> Lines(string script)
    {
        var code = Regex.Replace(script.ReplaceLineEndings("\n"), @"(?m)^[ \t]*#.*$", "");
        return EarlyReader.Matches(code).Select(m => code.AsSpan(0, m.Index).Count('\n') + 1);
    }
}
