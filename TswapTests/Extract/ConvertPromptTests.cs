using System.Text.Json;
using SecretLocator;
using TswapCli;
using TswapCli.Commands;
using TswapCore.Extract;
using Xunit;
using static TswapTests.Extract.ConvertTests;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5d (#557), decision 6: the prompt a real run on a terminal shows (a scripted console that reports a terminal), and
/// every case that never reads stdin. Every value is a marker; nothing typed may reach any output.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ConvertPromptTests : IDisposable
{
    public void Dispose()
    {
        ExtractCommand.AfterPromptForTests = null;
        ExtractCommand.ResultObserverForTests = null;
        SuggestionIds.HashForTests = null;
    }

    private sealed record Run(int Exit, string Out, string Err, int Reads)
    {
        public (int, string, string) Plain => (Exit, Out, Err);
    }

    /// <summary>A real run of a.yaml on a console that plays a terminal, answering <paramref name="answers"/>.</summary>
    private static Run Terminal(ScanFixture f, string answers, params string[] args)
    {
        var console = new FakeConsole(answers) { IsInputRedirected = false };
        var (exit, stdout, stderr) = f.RunOn(console, args.Length > 0 ? args : ["a.yaml"]);
        return new Run(exit, stdout, stderr, console.Reads);
    }

    private static Dictionary<string, string> DryIds(ScanFixture f) => Ids(Report(f.Run("--dry-run", "--json", "a.yaml")));

    private static int Count(string text, string part) => text.Split('\n').Count(l => l.Contains(part, StringComparison.Ordinal));

    private static void Converted(Run run, string row, params string[] keys)
    {
        foreach (var key in keys)
            Assert.True(run.Out.Contains($"  {key} -> a-{key} (new)\n", StringComparison.Ordinal), $"{row}: {key} isn't converted");
    }

    [Fact]
    public void TwoIds_WithExtraSpacesAndATab_BothConverted()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", Chart);
        var ids = DryIds(f);

        var run = Terminal(f, $"{ids["token_url"]}  \t {ids["token_ttl"]}  \n");

        Assert.True(run.Exit == 0, "exit");
        Assert.True(run.Reads == 1, "reads");
        Assert.True(Count(run.Err, ExtractConvertPrompt.Heading) == 1, "no heading");
        foreach (var id in ids.Values)
            Assert.True(run.Err.Contains($"\n  {id}  a.yaml line ", StringComparison.Ordinal), "a suggestion isn't listed with its ID");
        Assert.True(run.Out.IndexOf(ExtractConvertPrompt.Heading, StringComparison.Ordinal) < 0, "the prompt is on stdout");
        Converted(run, "two ids", "token_url", "token_ttl");
        Assert.Contains("a-token_url", AttachRunTests.Names(f));
        Assert.True(!File.ReadAllText(path).Contains(Url, StringComparison.Ordinal), "token_url is still in the file");
        Assert.True(TextIds(run.Out).SequenceEqual([ids["token_type"]]), "token_type isn't the one suggestion left");
        NoValue(run.Plain, "two ids");
    }

    [UnixFact(AttachRunTests.Unix)]
    public void All_IsTheShownOnes_AnAttachedSettingStaysAttached_AndItsIdIsRefused()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        AttachRunTests.Plant(f, Url);
        var ids = DryIds(f);

        var run = Terminal(f, "all\n");

        Assert.True(run.Exit == 0, "exit");
        Assert.True(!run.Err.Contains(ids["token_url"], StringComparison.Ordinal), "the attached setting is listed");
        Converted(run, "all", "token_ttl", "token_type");
        Assert.True(run.Out.Contains(AttachRunTests.AttachedLine, StringComparison.Ordinal), "token_url isn't attached");
        Assert.True(AttachRunTests.Field(f, "a-client_secret", "token_url") == Url, "the field isn't written");
        Assert.DoesNotContain("a-token_url", AttachRunTests.Names(f));
        NoValue(run.Plain, "all");

        using var g = new ScanFixture();
        g.Write("a.yaml", Chart);
        AttachRunTests.Plant(g, Url);
        var refused = Terminal(g, ids["token_url"] + "\n\n");
        Assert.True(refused.Exit == 0 && refused.Reads == 2, "the attached setting's ID wasn't refused once");
        Assert.True(Count(refused.Err, ExtractConvertPrompt.BadAnswer) == 1, "no bad-answer line");
        Assert.True(refused.Out.Contains(AttachRunTests.AttachedLine, StringComparison.Ordinal), "token_url isn't attached");
        Assert.True(TextIds(refused.Out).Count == 2, "something was converted");
        NoValue(refused.Plain, "attached id");
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("  \t \n")]
    [InlineData("")]
    public void EnterOrEndOfInput_ConvertsNone(string answer)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);

        var run = Terminal(f, answer);

        Assert.True(run.Exit == 0 && run.Reads == 1, "exit or reads");
        Assert.True(TextIds(run.Out).Count == 3, "a suggestion was converted");
        Assert.DoesNotContain("a-token_url", AttachRunTests.Names(f));
        NoValue(run.Plain, "none");
    }

    /// <summary>Round 1 (MiMo M2, kept by the owner): repeats of all count once at the prompt, as with --convert.</summary>
    [Fact]
    public void AllTwice_IsAll()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);

        var run = Terminal(f, "all \tall\n");

        Assert.True(run.Exit == 0 && run.Reads == 1, "exit or reads");
        Assert.True(Count(run.Err, ExtractConvertPrompt.BadAnswer) == 0, "asked again");
        Converted(run, "all twice", "token_url", "token_ttl", "token_type");
        Assert.True(TextIds(run.Out).Count == 0, "a suggestion is left");
        NoValue(run.Plain, "all twice");
    }

    [Fact]
    public void ATypedMarkerThenAValidId_ConvertedAfterOneReAsk()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", Chart);
        var ids = DryIds(f);

        var run = Terminal(f, Typed + "\n" + ids["token_ttl"] + "\n");

        Assert.True(run.Exit == 0 && run.Reads == 2, "exit or reads");
        Assert.True(Count(run.Err, ExtractConvertPrompt.BadAnswer) == 1 && Count(run.Err, ExtractConvertPrompt.Question) == 2, "not asked once more");
        Converted(run, "re-ask", "token_ttl");
        NoValue(run.Plain, "re-ask", Typed);
    }

    [Theory]
    [InlineData(Typed + "\nB5D-TYPED-second\n")]
    [InlineData("s-aaaa,s-bbbb\nall s-cccc\n")]
    public void TwoBadAnswers_ExitOne_NothingWritten(string answers)
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", Chart);
        var names = AttachRunTests.Names(f);

        var run = Terminal(f, answers);

        Assert.True(run.Exit == 1 && run.Reads == 2, "exit or reads");
        Assert.True(run.Out == "", "stdout isn't empty");
        Assert.True(run.Err.Contains(ExtractConvertPrompt.TwoBadAnswers, StringComparison.Ordinal), "the message");
        Assert.True(File.ReadAllText(path) == Chart, "the file changed");
        Assert.True(AttachRunTests.Names(f).SequenceEqual(names), "the vault changed");
        NoValue(run.Plain, "two bad", Typed, "B5D-TYPED-second");
    }

    [Fact]
    public void AKeyRenamedWhileChoosing_IsTheStaleError_NothingWritten()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", Chart);
        var ids = DryIds(f);
        var names = AttachRunTests.Names(f);
        var renamed = Chart.Replace("token_url:", "token_uri:", StringComparison.Ordinal);
        ExtractCommand.AfterPromptForTests = () => File.WriteAllText(path, renamed);

        var run = Terminal(f, ids["token_url"] + "\n");

        Assert.True(run.Exit == 1, "exit");
        Assert.True(run.Err.Contains(ConvertRequest.ChangedWhileChoosing, StringComparison.Ordinal), "the message");
        Assert.True(!run.Err.Contains("is an ID this run doesn't have", StringComparison.Ordinal), "the --convert error");
        Assert.True(File.ReadAllText(path) == renamed, "the file was written");
        Assert.True(AttachRunTests.Names(f).SequenceEqual(names), "the vault changed");
        NoValue(run.Plain, "stale at the prompt");
    }

    [UnixFact(AttachRunTests.Unix)]
    public void RuleWarningsAndHeldLines_AppearOnce_TheObserverSeesTheFinalResultOnce()
    {
        using var f = new ScanFixture();
        ExtractVaultTests.StaleCopy(f, "held-key");
        f.Rules.WithFile("{}");
        f.Calls = new FakeNamespaceCalls { MountInode = 1 };
        f.Write("a.yaml", Chart);
        var ids = DryIds(f);
        var seen = new List<ExtractScanResult>();
        ExtractCommand.ResultObserverForTests = seen.Add;

        var run = Terminal(f, ids["token_url"] + "\n");

        Assert.True(Count(run.Err, "has a Syncthing conflicted copy") == 1, "the held line isn't printed once");
        Assert.True(Count(run.Err, "Warning: tswap's operator detection rules") == 1, "the rules warning isn't printed once");
        var result = Assert.Single(seen);
        Assert.True(result.Items.Any(i => i.Action is ItemAction.Converted && i.KeyPathText.Text == "token_url"), "the observer saw the first result");
        Converted(run, "once", "token_url");
        NoValue(run.Plain, "once", "rotated-Zq9-value", "v0-marker-value");
    }

    public static TheoryData<string> NoPromptRows() => ["stdin redirected", "stdout redirected", "json", "convert", "dry run", "no suggestions"];

    [Theory]
    [MemberData(nameof(NoPromptRows))]
    public void NoPrompt_NoRead(string row)
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", row == "no suggestions" ? "client_secret: " + Secret + "\n" : Chart);
        var id = row == "convert" ? DryIds(f)["token_ttl"] : "";
        var console = new FakeConsole("all\n") { IsInputRedirected = row == "stdin redirected", IsOutputRedirected = row == "stdout redirected" };
        string[] args = row switch
        {
            "json" => ["--json", "a.yaml"],
            "convert" => ["--convert", id, "a.yaml"],
            "dry run" => ["--dry-run", "a.yaml"],
            _ => ["a.yaml"],
        };

        var run = f.RunOn(console, args);

        Assert.True(console.Reads == 0, row + ": stdin was read");
        Assert.True(!run.Err.Contains(ExtractConvertPrompt.Heading, StringComparison.Ordinal), row + ": the prompt was shown");
        Assert.True(run.Exit == 0, row + ": exit");
        NoValue(run, row);
    }
}
