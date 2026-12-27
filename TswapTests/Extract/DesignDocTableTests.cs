using System.Reflection;
using SecretLocator;
using TswapCore.Extract;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6b-3 (#580), item 3: the design doc's "The decision table" section (written by hand, under <c>## Detection</c>)
/// against the code: the passes and judges (<c>id | why it is outside the table</c>). The library's own tables are in
/// docs/secretlocator-decision-table.md, compared by SecretLocator.Tests.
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
}
