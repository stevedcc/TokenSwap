using Xunit;

namespace SecretLocator.Tests;

/// <summary>
/// docs/secretlocator-decision-table.md (written by hand) against the code: the cell table (<c>id | row | hit | cell |
/// source</c>), the override table (<c>id | facts read | output | source</c>) and the facts (<c>name | meaning</c>): ids and
/// order everywhere, and the cell, facts-read and source columns.
/// </summary>
public class DesignDocTableTests
{
    private static List<string> Section() =>
        [.. File.ReadAllLines(Path.Combine(Repository.Root(), "docs", "secretlocator-decision-table.md"))];

    /// <summary>The rows of the section's table whose header is <paramref name="header"/>, as trimmed cells.</summary>
    private static List<string[]> Table(string header)
    {
        var section = Section();
        var at = section.IndexOf(header);
        Assert.True(at >= 0, "no table with the header " + header);
        Assert.Matches(@"^\|(-+\|)+$", section[at + 1]);
        return [.. section.Skip(at + 2).TakeWhile(l => l.StartsWith('|'))
            .Select(l => l.Trim('|').Split('|').Select(c => c.Trim()).ToArray())];
    }

    [Fact]
    public void TheCellTable_IsTheCodes()
    {
        var doc = Table("| id | row | hit | cell | source |");
        Assert.Equal(36, doc.Count);
        Assert.All(doc, r => Assert.Equal(5, r.Length));
        Assert.Equal(DecisionTable.Cells.Select(c => c.Id), doc.Select(r => r[0]));
        Assert.Equal(DecisionTable.Cells.Select(c => (c.Row.ToString(), c.Hit.ToString(), c.Cell.ToString(), c.Source)),
            doc.Select(r => (r[1], r[2], r[3], r[4])));
    }

    [Fact]
    public void TheOverrideTable_IsTheCodes_InOrder()
    {
        var doc = Table("| id | facts read | output | source |");
        Assert.All(doc, r => Assert.Equal(4, r.Length));
        Assert.Equal(DecisionTable.Overrides.Select(o => o.Id), doc.Select(r => r[0]));
        static string Reads(DecisionTable.OverrideRow o) =>
            o.Reads.Count + o.RunReads.Count == 0 ? "(none)"
                : string.Join(", ", o.Reads.Select(f => DecisionTable.FactName(f.ToString())).Concat(o.RunReads.Select(f => DecisionTable.FactName(f.ToString()))));
        Assert.Equal(DecisionTable.Overrides.Select(o => (Reads(o), o.Source)), doc.Select(r => (r[1], r[3])));
    }

    [Fact]
    public void TheFacts_AreTheCodes_ScalarFirst()
    {
        var doc = Table("| name | meaning |");
        Assert.All(doc, r => Assert.True(r.Length == 2 && r[1].Length > 0, "a fact without its meaning: " + r[0]));
        var code = Enum.GetValues<ScalarFacts>().Where(f => f is not ScalarFacts.None).Select(f => DecisionTable.FactName(f.ToString()))
            .Concat(Enum.GetValues<RunFacts>().Where(f => f is not RunFacts.None).Select(f => DecisionTable.FactName(f.ToString())));
        Assert.Equal(code, doc.Select(r => r[0]));
    }

    [Fact]
    public void TheSection_NamesEmbeddedConfigsValueCounts_AsAQuirk()
    {
        var text = string.Join("\n", Section());
        Assert.Contains("`EmbeddedConfig.ValueCounts`", text);
        Assert.Contains("A quirk outside the table", text);
    }
}
