using System.Reflection;
using SecretLocator;
using TswapCore.Extract;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6b-3 (#580), item 3: the design doc's "The decision table" section (written by hand, under <c>## Detection</c>)
/// against the code: the cell table (<c>id | row | hit | cell | source</c>), the override table
/// (<c>id | facts read | output | source</c>), the facts (<c>name | meaning</c>) and the passes and judges
/// (<c>id | why it is outside the table</c>): ids and order everywhere, and the cell, facts-read and source columns.
/// </summary>
public class DesignDocTableTests
{
    private const string Heading = "### The decision table (brief B6b-3, #580)";

    /// <summary>The section's lines: from its heading to the next heading of level 2 or 3.</summary>
    private static List<string> Section()
    {
        var lines = File.ReadAllLines(Path.Combine(MarkdownLinks.RepoRoot(), "docs", "design", "2026-12-171-bootstrap-design.md"));
        var detection = Array.IndexOf(lines, "## Detection");
        Assert.True(detection >= 0, "the design doc has no ## Detection");
        var start = Array.IndexOf(lines, Heading, detection);
        Assert.True(start > detection, "no decision-table section under ## Detection");
        var end = Array.FindIndex(lines, start + 1, l => l.StartsWith("## ", StringComparison.Ordinal) || l.StartsWith("### ", StringComparison.Ordinal));
        var next = Array.FindIndex(lines, detection + 1, l => l.StartsWith("## ", StringComparison.Ordinal));
        Assert.True(next < 0 || start < next, "the decision-table section is not inside ## Detection");
        return [.. lines[start..(end < 0 ? lines.Length : end)]];
    }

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
    public void ThePassesAndJudges_AreTheDecidersIds()
    {
        var doc = Table("| id | why it is outside the table |");
        Assert.All(doc, r => Assert.True(r.Length == 2 && r[1].Length > 0, "an id without its reason: " + r[0]));
        Assert.Equal(Deciders.Ids, doc.Select(r => r[0]));
        // Every id Deciders.Of can choose is one of its constants, and every constant is in Ids.
        var constants = typeof(Deciders).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string)).Select(f => (string)f.GetRawConstantValue()!);
        Assert.Equal(constants.Order(StringComparer.Ordinal), Deciders.Ids.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void TheSection_NamesEmbeddedConfigsValueCounts_AsAQuirk()
    {
        var text = string.Join("\n", Section());
        Assert.Contains("`EmbeddedConfig.ValueCounts`", text);
        Assert.Contains("A quirk outside the table", text);
    }
}
