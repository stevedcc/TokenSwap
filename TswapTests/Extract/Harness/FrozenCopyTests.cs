using TswapTests.Docs;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6b-1 (#580), item 1: the frozen copy is the eight files at its base with only the allowed edits, and the shared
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
