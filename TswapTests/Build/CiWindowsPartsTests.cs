using System.Reflection;
using System.Text.RegularExpressions;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Build;

/// <summary>
/// ci.yml runs the Windows unit tests in parallel parts, each a <c>dotnet test</c> filter on the test's full name. These hold
/// that every test is in exactly one part, and that the check a merge needs fails when a part does.
/// </summary>
public partial class CiWindowsPartsTests
{
    private static readonly string Ci = File.ReadAllText(Path.Combine(MarkdownLinks.RepoRoot(), ".github", "workflows", "ci.yml")).ReplaceLineEndings("\n");

    [GeneratedRegex(@"^          - part: (?<part>\S+)\n            filter: (?<filter>\S+)$", RegexOptions.Multiline)]
    private static partial Regex Part();

    /// <summary>
    /// Whether <paramref name="filter"/> selects <paramref name="name"/>: terms of <c>FullyQualifiedName~</c> or <c>!~</c>
    /// joined by only <c>|</c> or only <c>&amp;</c>. vstest compares without regard to case.
    /// </summary>
    private static bool Selects(string filter, string name)
    {
        Assert.False(filter.Contains('|') && filter.Contains('&'), $"'{filter}' mixes | and &, which this test doesn't read");
        bool Term(string term)
        {
            var m = Regex.Match(term, @"^FullyQualifiedName(?<not>!?)~(?<text>[\w.]+)$");
            Assert.True(m.Success, $"'{term}' is not a term this test reads");
            return name.Contains(m.Groups["text"].Value, StringComparison.OrdinalIgnoreCase) != (m.Groups["not"].Length > 0);
        }
        return filter.Contains('|') ? filter.Split('|').Any(Term) : filter.Split('&').All(Term);
    }

    private static List<string> TestNames() =>
        [.. typeof(CiWindowsPartsTests).Assembly.GetTypes().Where(t => t is { IsClass: true, IsAbstract: false })
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static)
                .Where(m => m.GetCustomAttributes<FactAttribute>(inherit: true).Any())
                .Select(m => $"{t.FullName}.{m.Name}"))];

    private static List<string> Problems(IReadOnlyList<(string Part, string Filter)> parts, IEnumerable<string> tests) =>
        [.. tests.Select(t => (Test: t, In: parts.Where(p => Selects(p.Filter, t)).Select(p => p.Part).ToList()))
            .Where(x => x.In.Count != 1).Select(x => $"{x.Test}: in [{string.Join(", ", x.In)}]")];

    private static List<(string Part, string Filter)> Parts() =>
        [.. Part().Matches(Ci).Select(m => (m.Groups["part"].Value, m.Groups["filter"].Value))];

    [Fact]
    public void EveryTest_IsInExactlyOnePart()
    {
        var (parts, tests) = (Parts(), TestNames());

        Assert.True(parts.Count > 1, "ci.yml has no Windows parts this test can read");
        Assert.Equal(Regex.Count(Ci, @"^\s*- part:", RegexOptions.Multiline), parts.Count);
        Assert.True(tests.Count > 3000, $"only {tests.Count} test methods found");
        var problems = Problems(parts, tests);
        Assert.True(problems.Count == 0, $"{problems.Count} tests not in exactly one part:\n{string.Join('\n', problems.Take(20))}");
        Assert.All(parts, p => Assert.Contains(tests, t => Selects(p.Filter, t)));
        // The brackets matter: & binds tighter than |, so without them a part with | would run the excluded categories.
        Assert.Contains("&Category!=Perf&(${{ matrix.filter }})\"\n", Ci);

        // Break it once: a part removed, and a part twice.
        Assert.NotEmpty(Problems(parts[1..], tests));
        Assert.NotEmpty(Problems([.. parts, parts[0]], tests));
    }

    /// <summary>
    /// The required check runs whatever its needs did (GitHub counts a skipped one as passed), reads the results of the
    /// Windows jobs only, and nothing lets a failure through: no other <c>if:</c>, no <c>continue-on-error</c>.
    /// </summary>
    [Fact]
    public void TheRequiredWindowsCheck_NeedsEveryPart()
    {
        var at = Ci.IndexOf("\n  windows:\n", StringComparison.Ordinal);
        Assert.True(at > 0, "no windows job");
        var job = Ci[at..Ci.IndexOf("\n  macos-older:\n", at, StringComparison.Ordinal)];

        foreach (var line in new[]
                 {
                     "    name: build-test-publish (windows-latest)", "    if: always()", "    needs: [build-test-publish, windows-unit-tests]",
                     "          UNIT: ${{ needs.windows-unit-tests.result }}",
                     "          [ \"$publish\" = success ] && [ \"$UNIT\" = success ]",
                 })
            Assert.Contains(line + "\n", job);
        Assert.Contains("select(.name == \"windows-publish-e2e\") | .conclusion", job);
        Assert.Contains("    name: ${{ matrix.os == 'windows-latest' && 'windows-publish-e2e' || format('build-test-publish ({0})', matrix.os) }}\n", Ci);
        Assert.DoesNotContain("needs.build-test-publish.result", Ci);
        Assert.Single(Regex.Matches(job, @"^\s*(- )?if:", RegexOptions.Multiline));
        Assert.DoesNotContain("continue-on-error", Ci);
    }
}
