using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6b-1 (#580): the frozen copy of extract's decision path (<c>Frozen/</c>, namespace
/// <c>TswapTests.Extract.Harness.Frozen</c>) as a list of edits to the nine files at <see cref="Base"/> (eight until brief
/// B6c's re-freeze added <c>DecisionTable.cs</c>). Replaying the edits on each file's text at the base gives the copy,
/// exactly (<see cref="FrozenCopyTests"/>). Only the brief's allowed edits
/// can be written here: the namespace line, inserted <c>using</c> lines, the removal of the shared declarations
/// (<see cref="Shared"/>) and the qualification of a reference to a shared nested declaration. Frozen/FROZEN.md says why.
/// </summary>
internal static class FrozenCopy
{
    /// <summary>
    /// The commit the copy was made from: brief B6d's item 1 (re-frozen at its item 3; brief B6c's re-freeze made it from its
    /// final-review fix commit 7aef586a, B6c's item 6 from item 5's 490cedb0, and brief B6b-1 from e3b454c2, the branch
    /// point of brief B6b-1).
    /// </summary>
    public const string Base = "1059f4200c97ddfb34febe70d2e5aa043c648154";

    /// <summary>
    /// The live files' folder at <see cref="Base"/> (repository-relative). Stage B of
    /// docs/design/2026-12-secretlocator-plan.md has since moved five of them to <c>SecretLocator/Extract</c>.
    /// </summary>
    public const string LiveFolder = "TswapCore/Extract";

    /// <summary>The copy's folder (repository-relative).</summary>
    public const string CopyFolder = "TswapTests/Extract/Harness/Frozen";

    public const string LiveNamespaceLine = "namespace TswapCore.Extract;";

    public const string CopyNamespaceLine = "namespace TswapTests.Extract.Harness.Frozen;";

    /// <summary>
    /// The shared declarations inside the frozen files, by file, name (an outer type's name and a dot for a nested one) and
    /// their lines at <see cref="Base"/>, the doc comment included. The copy binds to the live ones; removing one from the
    /// copy also removes the one blank line after it.
    /// </summary>
    public static readonly IReadOnlyList<SharedDeclaration> Shared =
    [
        new("Detection.cs", "RuleHits", 6, 25),
        new("Detection.cs", "TableRow", 27, 28),
        new("Detection.cs", "TableCell", 30, 31),
        new("Detection.cs", "ItemAction", 33, 39),
        new("Detection.cs", "Silencers", 41, 51),
        new("Detection.cs", "ItemReasons", 53, 72),
        new("Detection.cs", "Judgement", 74, 100),
        new("Detection.cs", "ScalarContext", 102, 106),
        new("Detection.cs", "CommentJudgement", 108, 118),
        new("ExtractScan.cs", "ExtractRequest", 5, 40),
        new("ExtractScan.cs", "ScannedFile", 42, 51),
        new("ExtractScan.cs", "ItemSource", 53, 54),
        new("ExtractScan.cs", "ExtractItem", 56, 130),
        new("ExtractScan.cs", "ProvisionalItem", 132, 136),
        new("ExtractScan.cs", "ExtractNote", 138, 155),
        new("ExtractScan.cs", "ExtractSuggestion", 157, 168),
        new("ExtractScan.cs", "WouldAttach", 170, 174),
        new("ExtractScan.cs", "ExtractScanResult", 176, 197),
        new("ExtractScan.cs", "ExtractScan.JudgedFile", 216, 221),
        new("ExtractScan.cs", "ExtractScan.ScalarJudgement", 730, 768),
        new("SettingShapes.cs", "SettingShapes.Target", 184, 194),
        new("SettingShapes.cs", "SettingShapes.AttachVerdict", 196, 204),
        new("DecisionTable.cs", "ScalarFacts", 3, 38),
        new("DecisionTable.cs", "RunFacts", 40, 58),
        new("DecisionTable.cs", "ScalarDecision", 60, 70),
        new("DecisionTable.cs", "DecisionTable.CellRow", 81, 82),
        new("DecisionTable.cs", "DecisionTable.OverrideRow", 84, 93),
    ];

    private const string Core = "using TswapCore;";
    private const string Extract = "using TswapCore.Extract;";
    private const string ScalarJudgement = "ExtractScan.ScalarJudgement";
    private const string AttachVerdict = "SettingShapes.AttachVerdict";
    private const string CellRow = "DecisionTable.CellRow";

    /// <summary>The nine frozen files and each one's edits beyond the namespace line and the shared declarations' removal.</summary>
    public static readonly IReadOnlyList<FrozenFile> Files =
    [
        new("Detection.cs", Usings: [Core, Extract],
            Qualified: [(151, CellRow), (189, ScalarJudgement), (192, ScalarJudgement), (200, ScalarJudgement)]),
        new("Exclusions.cs", Usings: [Extract], Qualified: []),
        new("SettingShapes.cs", Usings: [Core, Extract,
            "using Target = global::TswapCore.Extract.SettingShapes.Target;",
            "using AttachVerdict = global::TswapCore.Extract.SettingShapes.AttachVerdict;"], Qualified: []),
        new("ExtractScan.cs", Usings: [Core, Extract,
            "using JudgedFile = global::TswapCore.Extract.ExtractScan.JudgedFile;",
            "using ScalarJudgement = global::TswapCore.Extract.ExtractScan.ScalarJudgement;"],
            Qualified: [(655, AttachVerdict), (669, AttachVerdict)]),
        new("ExtractConversion.cs", Usings: [Core, Extract],
            Qualified: [(19, ScalarJudgement), (25, ScalarJudgement), (41, ScalarJudgement), (45, ScalarJudgement), (49, ScalarJudgement),
                (118, AttachVerdict), (142, ScalarJudgement), (210, ScalarJudgement)]),
        new("EnvEntries.cs", Usings: [Extract], Qualified: [(113, ScalarJudgement)]),
        new("ElsewhereScan.cs", Usings: [Core, Extract], Qualified: []),
        new("EmbeddedConfig.cs", Usings: [Extract], Qualified: []),
        new("DecisionTable.cs", Usings: [Extract,
            "using CellRow = global::TswapCore.Extract.DecisionTable.CellRow;",
            "using OverrideRow = global::TswapCore.Extract.DecisionTable.OverrideRow;"], Qualified: []),
    ];

    /// <summary>An inserted using: a namespace of TswapCore, or an alias of one, or of a shared nested declaration.</summary>
    private static readonly Regex AllowedUsing = new(@"\Ausing (?:TswapCore(?:\.[A-Za-z]+)*|[A-Za-z]+ = global::TswapCore(?:\.[A-Za-z]+)+);\z",
        RegexOptions.CultureInvariant);

    /// <summary>
    /// The copy's text: <paramref name="baseText"/> (the live file at <see cref="Base"/>, LF line ends) with
    /// <paramref name="file"/>'s edits replayed. Throws when an edit is not one the brief allows or doesn't apply.
    /// </summary>
    public static string Replay(FrozenFile file, string baseText)
    {
        var lines = baseText.Split('\n');
        var namespaceLines = lines.Select((l, i) => (l, i)).Where(x => x.l == LiveNamespaceLine).Select(x => x.i).ToList();
        if (namespaceLines.Count != 1)
            throw new InvalidOperationException($"{file.Name}: {namespaceLines.Count} lines '{LiveNamespaceLine}' at the base");
        foreach (var u in file.Usings)
            if (!AllowedUsing.IsMatch(u) || (u.Contains(" = ", StringComparison.Ordinal) && !IsSharedAlias(u)))
                throw new InvalidOperationException($"{file.Name}: '{u}' is not an allowed using line");

        var removed = new HashSet<int>();
        foreach (var d in Shared.Where(d => d.File == file.Name))
        {
            for (var n = d.First; n <= d.Last; n++)
                removed.Add(n - 1);
            if (d.Last < lines.Length && lines[d.Last].Length == 0)
                removed.Add(d.Last);
        }

        var replaced = new Dictionary<int, string>();
        foreach (var (line, reference) in file.Qualified)
        {
            var index = line - 1;
            if (!SharedNested.Contains(reference))
                throw new InvalidOperationException($"{file.Name}:{line}: '{reference}' is not a shared nested declaration");
            if (removed.Contains(index))
                throw new InvalidOperationException($"{file.Name}:{line}: the line is a shared declaration's, removed");
            var text = replaced.GetValueOrDefault(index, lines[index]);
            var pattern = new Regex(@"(?<![\w.:])" + Regex.Escape(reference) + @"\b", RegexOptions.CultureInvariant);
            if (!pattern.IsMatch(text))
                throw new InvalidOperationException($"{file.Name}:{line}: '{reference}' is not on the line");
            replaced[index] = pattern.Replace(text, "global::TswapCore.Extract." + reference);
        }

        var copy = new List<string>();
        for (var i = 0; i < lines.Length; i++)
        {
            if (removed.Contains(i))
                continue;
            if (i == namespaceLines[0])
            {
                copy.Add(CopyNamespaceLine);
                if (file.Usings.Count > 0)
                {
                    copy.Add("");
                    copy.AddRange(file.Usings);
                }
                continue;
            }
            copy.Add(replaced.GetValueOrDefault(i, lines[i]));
        }
        return string.Join('\n', copy);
    }

    /// <summary>The shared nested declarations (<c>Outer.Nested</c>), the only references a qualification may name.</summary>
    private static readonly IReadOnlySet<string> SharedNested = Shared.Select(d => d.Name).Where(n => n.Contains('.')).ToHashSet(StringComparer.Ordinal);

    /// <summary>An alias line naming a shared nested declaration by its own name (<c>using X = global::TswapCore.Extract.Outer.X;</c>).</summary>
    private static bool IsSharedAlias(string line)
    {
        var m = Regex.Match(line, @"\Ausing ([A-Za-z]+) = global::TswapCore\.Extract\.([A-Za-z]+\.([A-Za-z]+));\z", RegexOptions.CultureInvariant);
        return m.Success && m.Groups[1].Value == m.Groups[3].Value && SharedNested.Contains(m.Groups[2].Value);
    }

    /// <summary>A shared declaration's text at <see cref="Base"/> (its lines, LF-joined).</summary>
    public static string SharedText(SharedDeclaration d, string baseText) =>
        string.Join('\n', baseText.Split('\n')[(d.First - 1)..d.Last]);

    /// <summary>A file's text at <see cref="Base"/> (UTF-8, CRLF normalised to LF), read with <c>git show</c>; never fetches.</summary>
    public static string BaseText(string relativePath)
    {
        var (exit, stdout, stderr) = Git("show", $"{Base}:{relativePath}");
        if (exit != 0)
            throw new InvalidOperationException($"git show {Base}:{relativePath} failed: {stderr}");
        return stdout.Replace("\r\n", "\n").Replace('\r', '\n');
    }

    /// <summary>
    /// Why the fidelity checks skip here: only when the base commit is not in this clone (a depth-1 checkout). A missing git
    /// or repository is no reason: the test then runs and fails.
    /// </summary>
    public static string? SkipReason => SkipReasonLazy.Value;

    private static readonly Lazy<string?> SkipReasonLazy = new(() =>
    {
        try
        {
            return Git("cat-file", "-e", Base + "^{commit}").Exit == 0 ? null
                : $"The frozen copy's base commit {Base} is not in this clone (a shallow checkout, such as release.yml's depth-1 " +
                  "test job): the fidelity checks read the nine files at the base. ci.yml's test job checks out the full history.";
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            return null;
        }
    });

    private static (int Exit, string Stdout, string Stderr) Git(params string[] args)
    {
        var psi = new ProcessStartInfo("git")
        {
            WorkingDirectory = MarkdownLinks.RepoRoot(),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false, true),
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);
        using var p = Process.Start(psi)!;
        var stderrTask = p.StandardError.ReadToEndAsync();
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = stderrTask.GetAwaiter().GetResult();
        p.WaitForExit();
        return (p.ExitCode, stdout, stderr);
    }
}

/// <summary>A shared declaration inside a frozen file: its file, name and lines at <see cref="FrozenCopy.Base"/>.</summary>
internal sealed record SharedDeclaration(string File, string Name, int First, int Last)
{
    public override string ToString() => $"{File}:{First}-{Last} {Name}";
}

/// <summary>
/// One frozen file's edits: the using lines inserted after the namespace line, and the references qualified so they name a
/// shared nested declaration (each a base line and the reference, every occurrence on the line).
/// </summary>
internal sealed record FrozenFile(string Name, IReadOnlyList<string> Usings, IReadOnlyList<(int Line, string Reference)> Qualified)
{
    public override string ToString() => Name;
}

/// <summary>A fact that skips, with its reason, only when the frozen copy's base commit is not in this clone.</summary>
public sealed class FrozenBaseFactAttribute : FactAttribute
{
    public FrozenBaseFactAttribute() => Skip = FrozenCopy.SkipReason;
}
