using System.Text.RegularExpressions;
using SecretLocator;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3c (#171): <see cref="ReportTemplates.AttachRuleLines"/>, the texts rule add|move attach-setting print or throw
/// after the vault opens, is a pinned copy; each template is produced here through the command (Tasks 4 and 5's harness),
/// and the list holds no template no path produced. A location is a marked hole (<c>&lt;x&gt;</c>); a not-read reason is
/// <c>&lt;reason&gt;</c> once checked to be one of <see cref="ReportTemplates.FileReason"/>'s texts.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachRuleTemplatesTests
{
    private const string Url = AttachRunTests.Url;
    private const string Chart = AttachRunTests.Chart;

    private static readonly Regex NotReadReason = new(@"'s file isn't one extract reads \((?<r>[^)]*)\); its entry would never act",
        RegexOptions.CultureInvariant);

    private static readonly string[] Reasons =
    [
        InputReasons.GitFolder, InputReasons.Symlink, InputReasons.Excluded, InputReasons.CrashTemporary, InputReasons.HelmTemplate,
        InputReasons.ConfigLike, InputReasons.UnsupportedType, InputReasons.HardLink, InputReasons.NotOwner, InputReasons.ReadOnly,
        InputReasons.TooLarge, InputReasons.Unreadable, InputReasons.NotUtf8, "parse-error", "too-deep", "internal-error",
    ];

    /// <summary>One line in template form; a not-read reason must be one of FileReason's texts.</summary>
    private static string Form(string line)
    {
        var known = Reasons.SelectMany(r => new[] { ReportTemplates.FileReason(r, InputFormat.Yaml), ReportTemplates.FileReason(r, InputFormat.Json) })
            .ToHashSet(StringComparer.Ordinal);
        line = NotReadReason.Replace(line, m =>
        {
            Assert.True(known.Contains(m.Groups["r"].Value), "an unknown not-read reason");
            return "'s file isn't one extract reads (<reason>); its entry would never act";
        });
        return TemplateForm.Exception(line);
    }

    /// <summary>Each producer: a set-up and a run of rule add or move; what it printed or threw (stderr's message, stdout's line).</summary>
    internal static IEnumerable<(string Name, Func<AddFixture, (TswapException? Error, string Out)> Run)> AddProducers()
    {
        yield return ("cancel", f => { f.Write("a.yaml", Chart); return f.Dispatch("add", "attach-setting", f.Location()); });
        yield return ("taken-over", f =>
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answers.Enqueue(new TerminalAnswer(AnswerOutcome.TakenOver, null));
            return f.Dispatch("add", "attach-setting", f.Location());
        });
        yield return ("not-foreground", f =>
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answers.Enqueue(new TerminalAnswer(AnswerOutcome.NotForeground, null));
            return f.Dispatch("add", "attach-setting", f.Location());
        });
        yield return ("pasted", f => { f.Write("a.yaml", Chart); f.Terminal.AnswerBytes(0x09); return f.Dispatch("add", "attach-setting", f.Location()); });
        yield return ("mismatch", f => { f.Write("a.yaml", Chart); f.Terminal.Answer("x"); return f.Dispatch("add", "attach-setting", f.Location()); });
        yield return ("recorded-not-shown", f =>
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answer(Url);
            ExtractAttachRule.AfterRename = () => throw new IOException("x");
            return f.Dispatch("add", "attach-setting", f.Location());
        });
        yield return ("not-real-path", f =>
        {
            f.Write("real.yaml", Chart);
            File.CreateSymbolicLink(Path.Combine(f.Root, "a.yaml"), Path.Combine(f.Root, "real.yaml"));
            return f.Dispatch("add", "attach-setting", f.Location());
        });
        yield return ("not-regular", f => { Directory.CreateDirectory(Path.Combine(f.Root, "a.yaml")); return f.Dispatch("add", "attach-setting", f.Location()); });
        yield return ("not-read", f => { f.Write("a.yaml.orig", Chart); return f.Dispatch("add", "attach-setting", f.Location("a.yaml.orig")); });
        yield return ("marker", f => { f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: \"\"  # tswap: x\n"); return f.Dispatch("add", "attach-setting", f.Location()); });
        yield return ("not-in-file", f => { f.Write("a.yaml", Chart); return f.Dispatch("add", "attach-setting", f.Location("a.yaml", "nothing@1")); });
        yield return ("not-a-setting-key", f => { f.Write("a.yaml", "home_url: " + Url + "\n"); return f.Dispatch("add", "attach-setting", f.Location("a.yaml", "home_url@1")); });
        yield return ("never-suggest", f =>
        {
            f.Write("a.yaml", Chart + "password: " + Url + "\n");
            return f.Dispatch("add", "attach-setting", f.Location());
        });
        yield return ("no-shape", f => { f.Write("a.yaml", "token_url: not a url\n"); return f.Dispatch("add", "attach-setting", f.Location()); });
        yield return ("field-value", f =>
        {
            f.Write("a.yaml", Chart);
            AttachLocationRead.ValidateValue = _ => "x";
            return f.Dispatch("add", "attach-setting", f.Location());
        });
        yield return ("added", f => { f.Write("a.yaml", Chart); f.Terminal.Answer(Url); return f.Dispatch("add", "attach-setting", f.Location()); });
        yield return ("already-holds", f =>
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answer(Url);
            f.Dispatch("add", "attach-setting", f.Location());
            f.Terminal.Answer(Url);
            return f.Dispatch("add", "attach-setting", f.Location());
        });
    }

    /// <summary>rule move's producers (Task 5): an entry at L1, the clone at L2.</summary>
    internal static IEnumerable<(string Name, Func<AddFixture, (TswapException? Error, string Out)> Run)> MoveProducers()
    {
        static (string L1, string L2) Clone(AddFixture f, string second = Chart)
        {
            f.Write("a/a.yaml", Chart);
            f.Write("b/a.yaml", second);
            f.Terminal.Answer(Url);
            Assert.Null(f.Dispatch("add", "attach-setting", f.Location("a/a.yaml")).Error);
            return (f.Location("a/a.yaml"), f.Location("b/a.yaml"));
        }
        yield return ("moved", f =>
        {
            var (l1, l2) = Clone(f);
            f.Terminal.Answer(Url);
            return f.Dispatch("move", "attach-setting", l1, l2);
        });
        yield return ("mac-mismatch", f =>
        {
            var (l1, l2) = Clone(f, Chart.Replace(Url, "https://auth.example.com/oauth/other", StringComparison.Ordinal));
            f.Terminal.Answer("https://auth.example.com/oauth/other");
            return f.Dispatch("move", "attach-setting", l1, l2);
        });
        yield return ("rules-changed", f =>
        {
            var (l1, l2) = Clone(f);
            f.Terminal.OnRead = () => f.Rules.WithFile("{}");
            f.Terminal.Answer(Url);
            return f.Dispatch("move", "attach-setting", l1, l2);
        });
    }

    [LinuxFact]
    public void EachProduced_NoneExtra()
    {
        var produced = new HashSet<string>(StringComparer.Ordinal);
        OutputRedaction.MarkForTests = true;
        try
        {
            foreach (var (name, run) in AddProducers().Concat(MoveProducers()))
            {
                using var f = new AddFixture();
                var (error, stdout) = run(f);
                var line = error?.Message ?? stdout.TrimEnd('\n').Split('\n')[^1];
                Assert.True(line.Length > 0, $"{name}: nothing produced");
                produced.Add(Form(line));
            }
        }
        finally
        {
            OutputRedaction.MarkForTests = false;
        }
        var expected = ReportTemplates.AttachRuleLines.Select(TemplateForm.Template).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(expected.Order(), produced.Order());
    }
}
