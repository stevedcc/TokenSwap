using TswapTests.Docs;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6b-1 (#580), item 1: the frozen copy is the frozen files at its base (nine since brief B6c's re-freeze) with only
/// the allowed edits, and the shared
/// declarations it binds to are still the base's, verbatim. Both read the base with git, so they skip (with the reason) only
/// in a clone without the base commit (a depth-1 checkout).
/// </summary>
public sealed class FrozenCopyTests(ITestOutputHelper output)
{
    /// <summary>
    /// Each frozen file's copy equals the edits of <see cref="FrozenCopy.Files"/> replayed on the live file at the base, and
    /// the copy's folder holds nothing else (FROZEN.md aside). A failure names the copy's file and line.
    /// </summary>
    [FrozenBaseFact]
    public void TheFrozenCopy_DiffersFromItsBaseOnlyByTheAllowedEdits()
    {
        var root = MarkdownLinks.RepoRoot();
        var failures = new List<string>();
        foreach (var file in FrozenCopy.Files)
        {
            var expected = FrozenCopy.Replay(file, FrozenCopy.BaseText($"{FrozenCopy.LiveFolder}/{file.Name}"));
            var path = Path.Combine(root, FrozenCopy.CopyFolder, file.Name);
            if (!File.Exists(path))
            {
                failures.Add($"{FrozenCopy.CopyFolder}/{file.Name}: missing");
                continue;
            }
            var actual = MarkdownLinks.ReadText(path);
            if (FirstDifference(expected, actual) is { } difference)
                failures.Add($"{FrozenCopy.CopyFolder}/{file.Name}:{difference}");
            else
                output.WriteLine($"{file.Name}: the base with {file.Usings.Count} using lines and {file.Qualified.Count} qualified lines, " +
                                 $"{FrozenCopy.Shared.Count(d => d.File == file.Name)} shared declarations removed: equal");
        }
        var names = FrozenCopy.Files.Select(f => f.Name).Append("FROZEN.md").ToHashSet(StringComparer.Ordinal);
        foreach (var extra in Directory.EnumerateFileSystemEntries(Path.Combine(root, FrozenCopy.CopyFolder)).Select(Path.GetFileName)
                     .Where(n => !names.Contains(n!)))
            failures.Add($"{FrozenCopy.CopyFolder}/{extra}: not a frozen file");
        Assert.True(failures.Count == 0, "the frozen copy differs from its base by more than the allowed edits:\n" + string.Join("\n", failures));
    }

    /// <summary>
    /// Every shared declaration's text at the base is still present, verbatim, in a file under TswapCore/: a move passes, an
    /// edit (which would move the copy and the live path together) fails, naming the declaration.
    /// </summary>
    [FrozenBaseFact]
    public void TheSharedDeclarations_AreUnchanged()
    {
        var root = MarkdownLinks.RepoRoot();
        var live = Directory.EnumerateFiles(Path.Combine(root, "TswapCore"), "*.cs", SearchOption.AllDirectories)
            .Where(p => !p.Split(Path.DirectorySeparatorChar).Any(s => s is "bin" or "obj"))
            .Select(MarkdownLinks.ReadText).ToList();
        var failures = new List<string>();
        foreach (var group in FrozenCopy.Shared.GroupBy(d => d.File))
        {
            var baseText = FrozenCopy.BaseText($"{FrozenCopy.LiveFolder}/{group.Key}");
            foreach (var d in group)
            {
                var text = FrozenCopy.SharedText(d, baseText);
                if (!live.Any(l => l.Contains(text, StringComparison.Ordinal)))
                    failures.Add($"{d.Name} ({d.File}:{d.First}-{d.Last} at the base) is no longer present verbatim under TswapCore/");
            }
        }
        output.WriteLine($"{FrozenCopy.Shared.Count} shared declarations checked");
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>
    /// The 27 shared declarations, by name: brief B6b-1's 22 and the five of <c>DecisionTable.cs</c> that brief B6c's re-freeze
    /// added (FROZEN.md says why). <see cref="FrozenCopy.Shared"/> is the one source of both tests above,
    /// so a changed list must fail here: a name added or dropped against this fixed list, or a file or range that differs
    /// from FROZEN.md's table.
    /// </summary>
    private static readonly string[] SharedNames =
    [
        "RuleHits", "TableRow", "TableCell", "ItemAction", "Silencers", "ItemReasons", "Judgement", "ScalarContext", "CommentJudgement",
        "ExtractRequest", "ScannedFile", "ItemSource", "ExtractItem", "ProvisionalItem", "ExtractNote", "ExtractSuggestion", "WouldAttach",
        "ExtractScanResult", "ExtractScan.JudgedFile", "ExtractScan.ScalarJudgement", "SettingShapes.Target", "SettingShapes.AttachVerdict",
        "ScalarFacts", "RunFacts", "ScalarDecision", "DecisionTable.CellRow", "DecisionTable.OverrideRow",
    ];

    /// <summary>
    /// MiMo's final review M2: the shared list is pinned. Exactly the 27 declarations of <see cref="SharedNames"/>, in that
    /// order, and FROZEN.md's shared table names the same files, declarations and lines as <see cref="FrozenCopy.Shared"/>.
    /// </summary>
    [Fact]
    public void TheSharedList_IsTheTwentySeven_AndFrozenMdsTable()
    {
        Assert.Equal(27, FrozenCopy.Shared.Count);
        Assert.Equal(SharedNames, FrozenCopy.Shared.Select(d => d.Name));
        var md = MarkdownLinks.ReadText(Path.Combine(MarkdownLinks.RepoRoot(), FrozenCopy.CopyFolder, "FROZEN.md"));
        var section = md[md.IndexOf("## Shared declarations", StringComparison.Ordinal)..];
        section = section[..section.IndexOf("\n## ", 3, StringComparison.Ordinal)];
        var rows = System.Text.RegularExpressions.Regex.Matches(section, @"^\| (\S+\.cs) \| `([^`]+)`[^|]*\| (\d+)-(\d+) \|$",
                System.Text.RegularExpressions.RegexOptions.Multiline)
            .Select(m => new SharedDeclaration(m.Groups[1].Value, m.Groups[2].Value, int.Parse(m.Groups[3].Value), int.Parse(m.Groups[4].Value)))
            .ToList();
        Assert.Equal(FrozenCopy.Shared, rows);
    }

    /// <summary>
    /// MiMo's final review M2: each shared range is exactly one declaration at the base: its first line starts its doc
    /// comment after a blank line, the line after its last is blank, and its text declares its name. A range widened into a
    /// neighbour (or narrowed off its doc comment or closing brace) fails, naming it.
    /// </summary>
    [FrozenBaseFact]
    public void EachSharedRange_IsExactlyItsDeclaration_AtTheBase()
    {
        var failures = new List<string>();
        foreach (var group in FrozenCopy.Shared.GroupBy(d => d.File))
        {
            var lines = FrozenCopy.BaseText($"{FrozenCopy.LiveFolder}/{group.Key}").Split('\n');
            foreach (var d in group)
            {
                var first = lines[d.First - 1];
                var indent = first[..(first.Length - first.TrimStart().Length)];
                var name = d.Name[(d.Name.LastIndexOf('.') + 1)..];
                var body = lines[(d.First - 1)..d.Last];
                var declares = body.Count(l => System.Text.RegularExpressions.Regex.IsMatch(l,
                    $@"^{indent}(public|internal)\b[\w ]*\b(class|record|enum|record struct)\s+{name}\b"));
                var opens = body.Count(l => l.StartsWith(indent, StringComparison.Ordinal) && l.Length > indent.Length && !char.IsWhiteSpace(l[indent.Length])
                    && !l.TrimStart().StartsWith("///", StringComparison.Ordinal) && !l.TrimStart().StartsWith('[') && !l.TrimStart().StartsWith('{')
                    && !l.TrimStart().StartsWith('}'));
                if (!first.TrimStart().StartsWith("///", StringComparison.Ordinal) || lines[d.First - 2].Trim().Length != 0
                    || lines[d.Last].Trim().Length != 0 || declares != 1 || opens != 1)
                    failures.Add($"{d}: not exactly one declaration (doc comment first {first.TrimStart().StartsWith("///", StringComparison.Ordinal)}, " +
                                 $"blank before {lines[d.First - 2].Trim().Length == 0}, blank after {lines[d.Last].Trim().Length == 0}, declares {declares}, top-level lines {opens})");
            }
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>The first differing line (1-based, in the copy) and both texts, or null when equal.</summary>
    private static string? FirstDifference(string expected, string actual)
    {
        if (expected == actual)
            return null;
        var e = expected.Split('\n');
        var a = actual.Split('\n');
        var n = 0;
        while (n < e.Length && n < a.Length && e[n] == a[n])
            n++;
        var want = n < e.Length ? e[n] : "(end of file)";
        var have = n < a.Length ? a[n] : "(end of file)";
        return $"{n + 1}: expected [{want}], the copy has [{have}]";
    }
}
