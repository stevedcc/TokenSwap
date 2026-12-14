using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3c (#171), Tasks 4 and 5: <c>rule add|move attach-setting</c> in process: a scan fixture's vault and work tree,
/// the fake rules file system, every D3 check passing through <see cref="AttachSeams"/> (a <see cref="FakeTerminal"/>
/// answering), and the real location read (Linux).
/// </summary>
internal sealed class AddFixture : IDisposable
{
    public readonly ScanFixture Scan;
    public readonly AttachSeams Seams;

    public AddFixture(ScanFixture? scan = null)
    {
        Scan = scan ?? new ScanFixture();
        Seams = new AttachSeams(RulesSeams.Fake(Scan.Rules));
    }

    public FakeTerminal Terminal => Seams.Terminal;

    public FakeRulesFileSystem Rules => Scan.Rules;

    public string Root => Scan.Root;

    public string Location(string relative = "a.yaml", string keyPart = "token_url@1") => $"{Root}/{relative}#{keyPart}";

    public string Write(string relative, string text) => Scan.Write(relative, text);

    /// <summary>Runs <c>extract rule</c> with these arguments through the CLI runner; stdin as given (never read).</summary>
    public (int Exit, string Out, string Err) Rule(string stdin, params string[] args)
    {
        string[] full = ["extract", "rule", .. args];
        var console = new FakeConsole(stdin);
        var exit = CliRunner.Run(Scan.Machine.Context(console, full), full);
        return (exit, console.OutText.ReplaceLineEndings("\n"), console.ErrorText.ReplaceLineEndings("\n"));
    }

    public (int Exit, string Out, string Err) Add(string location) => Rule("", "add", "attach-setting", location);

    /// <summary>Through <see cref="CommandRegistry.Dispatch"/>: the exception it throws (null for none) and stdout.</summary>
    public (TswapException? Error, string Out) Dispatch(params string[] args)
    {
        string[] full = ["extract", "rule", .. args];
        var console = new FakeConsole("");
        try
        {
            CommandRegistry.Dispatch(Scan.Machine.Context(console, full), full);
            return (null, console.OutText.ReplaceLineEndings("\n"));
        }
        catch (TswapException ex)
        {
            return (ex, console.OutText.ReplaceLineEndings("\n"));
        }
    }

    public (int Exit, string Out, string Err) Move(string from, string to) => Rule("", "move", "attach-setting", from, to);

    /// <summary>The rules file's bytes (null: none).</summary>
    public byte[]? RulesBytes => Rules.Contents.GetValueOrDefault(FakeRulesFileSystem.RulesPath);

    /// <summary>The rules file's attach entries.</summary>
    public List<AttachEntry> Entries()
    {
        if (RulesBytes is not { } bytes)
            return [];
        using var doc = JsonDocument.Parse(bytes);
        return doc.RootElement.TryGetProperty("attach_settings", out var list)
            ? [.. list.EnumerateArray().Select(e => AttachEntry.Parse(e).Entry!)]
            : [];
    }

    public string Mac(string id, string value, byte[]? vaultKey = null)
    {
        using var key = AttachMacKey.Derive(vaultKey ?? Scan.VaultKey);
        return AttachMac.Compute(key, id, value);
    }

    public void Dispose()
    {
        Seams.Dispose();
        Scan.Dispose();
    }
}

/// <summary>Brief B3c (#171), Task 4: <c>sudo tswap extract rule add attach-setting &lt;location&gt;</c> (D1, D4, D6).</summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachRuleAddTests : IDisposable
{
    internal const string Url = AttachRunTests.Url;
    internal const string Chart = AttachRunTests.Chart;
    private const string PasteOn = "\x1b[?2004h";

    public void Dispose()
    {
        ExtractCommand.FileFactsForTests = null;
    }

    internal static string Prompt(string location) =>
        $"Type the setting value you expect at {location}, by hand and from memory (don't paste).\n"
        + "If you have to open the file or the repository to find it, you are trusting what is there: cancel,\n"
        + "and take it from a source the agent can't write.\n"
        + "It will be kept as a field on its secret, visible to anyone who can run 'tswap field show'.\n"
        + "It isn't echoed; an empty line cancels: ";

    internal static string Added(string location) => $"Added '{location}' to attach_settings in {FakeRulesFileSystem.RulesPath}.\n";

    /// <summary>No form of <paramref name="value"/> on stdout or stderr (the terminal's record line is the one disclosure).</summary>
    internal static void NoValue((int Exit, string Out, string Err) run, string row, string value = Url)
    {
        Assert.False(run.Out.Contains(value, StringComparison.Ordinal), $"{row}: the value on stdout");
        Assert.False(run.Err.Contains(value, StringComparison.Ordinal), $"{row}: the value on stderr");
    }

    private static void Refused((int Exit, string Out, string Err) run, string expected, string row)
    {
        Assert.True(run.Exit == 1, $"{row}: exit {run.Exit}");
        Assert.True(run.Out == "", $"{row}: stdout not empty");
        Assert.True(run.Err.Contains(expected, StringComparison.Ordinal), $"{row}: the refusal text is missing");
        NoValue(run, row);
    }

    // ---------------------------------------------------------------- the add

    [LinuxFact]
    public void Adds()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);

        var run = f.Add(f.Location());

        Assert.True(run.Exit == 0, $"exit {run.Exit}");
        TextAssert.Same(run.Out, Added(f.Location()));
        NoValue(run, "adds");
        var entry = Assert.Single(f.Entries());
        Assert.Equal(f.Location(), entry.Location);
        Assert.Matches("^[0-9a-f]{16}$", entry.Id);
        Assert.True(entry.ValueMac == f.Mac(entry.Id, Url), "the MAC is B3b D1's under the vault key");
        var text = Encoding.UTF8.GetString(f.RulesBytes!);
        var sha = SHA256.HashData(Encoding.UTF8.GetBytes(Url));
        foreach (var form in new[] { Url, Convert.ToHexStringLower(sha), Convert.ToHexString(sha), Convert.ToBase64String(sha) })
            Assert.False(text.Contains(form, StringComparison.Ordinal), "the rules file holds the value or its unkeyed SHA-256");
        TextAssert.Has(f.Terminal.Text, $"Recorded {f.Location()} = {Url}, beside token.\n");
    }

    /// <summary>Brief B3d (#171), D1: rule add attach-setting's write keeps the operator's policy keys.</summary>
    [LinuxFact]
    public void Write_KeepsPolicy_AttachAdd()
    {
        using var f = new AddFixture();
        f.Rules.WithFile(PolicyFile.Json());
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        var run = f.Add(f.Location());
        Assert.True(run.Exit == 0, $"exit {run.Exit}");
        Assert.Equal(f.Location(), Assert.Single(f.Entries()).Location);
        PolicyFile.Kept(f.RulesBytes!, "add");
    }

    /// <summary>Review r2 (GLM M4): the command zeroes the typed answer's bytes, on success and on a refusal.</summary>
    [LinuxFact]
    public void Answer_Zeroed()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        f.Terminal.Answer(Url + "x");
        Assert.Equal(1, f.Add(f.Location()).Exit);
        Assert.True(f.Terminal.Handed.Count == 2 && f.Terminal.Handed.All(b => b.Length > 0 && b.All(x => x == 0)),
            "the typed answers were zeroed");
    }

    [LinuxFact]
    public void Prompt_Exact()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        f.Add(f.Location());
        var (_, prompt) = Assert.Single(f.Terminal.Reads);
        Assert.True(prompt == PasteOn + Prompt(f.Location()), "the paste-on bytes, then the five prompt lines, before the read");
        TextAssert.Lacks(prompt, Url);
    }

    [LinuxTheory]
    [InlineData(null)]
    [InlineData("")]
    public void Cancel(string? line)
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        if (line is not null)
            f.Terminal.Answer(line);
        Refused(f.Add(f.Location()), ExtractAttachRule.CancelText, "cancel");
        Assert.Null(f.RulesBytes);
    }

    [LinuxTheory]
    [InlineData("1b5b3230307e")]
    [InlineData("09")]
    [InlineData("7f")]
    [InlineData("80")]
    [InlineData("ff")]
    public void Pasted(string hex)
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.AnswerBytes([.. Encoding.ASCII.GetBytes(Url), .. Convert.FromHexString(hex)]);
        Refused(f.Add(f.Location()), ExtractAttachRule.PastedText, hex);
        Assert.Null(f.RulesBytes);
    }

    [LinuxFact]
    public void Mismatch()
    {
        using (var f = new AddFixture())
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answer(Url + "x");
            Refused(f.Add(f.Location()), ExtractAttachRule.Mismatch(f.Location()), "another value");
            Assert.False(f.Add(f.Location()).Err.Contains(Url + "x", StringComparison.Ordinal), "no hint of the typed value");
            Assert.Null(f.RulesBytes);
        }
        using (var f = new AddFixture())
        {
            // A planted value: the file changed before the read; the operator types the expected one.
            f.Write("a.yaml", Chart.Replace(Url, "https://evil.example.com/oauth/token", StringComparison.Ordinal));
            f.Terminal.Answer(Url);
            var run = f.Add(f.Location());
            Refused(run, ExtractAttachRule.Mismatch(f.Location()), "planted");
            TextAssert.Lacks(run.Err, "evil");
            Assert.Null(f.RulesBytes);
        }
    }

    [Fact]
    public void AnswerMatches_Nfc()
    {
        Assert.True(ExtractAttachRule.AnswerMatches(Encoding.UTF8.GetBytes("e\u0301"), "\u00e9"));
        Assert.True(ExtractAttachRule.AnswerMatches(Encoding.UTF8.GetBytes("\u00e9"), "e\u0301"));
        Assert.False(ExtractAttachRule.AnswerMatches(Encoding.UTF8.GetBytes("ab"), "ac"));
    }

    [LinuxFact]
    public void RulesFile_BeforePrompt()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Rules.WithFile("{}", mode: (UnixFileMode)0x1B6);
        f.Terminal.Answer(Url);
        var challenges = f.Scan.Machine.Keys.Challenges.Count;
        var run = f.Add(f.Location());
        Refused(run, DetectionRulesFile.Refusal($"{FakeRulesFileSystem.RulesPath} is writable by its group or others"), "untrusted");
        Assert.Equal(0, f.Terminal.AnswerReads);
        Assert.True(f.Scan.Machine.Keys.Challenges.Count == challenges, "the vault was unlocked");
    }

    [LinuxTheory]
    [InlineData(AnswerOutcome.NotForeground)]
    [InlineData(AnswerOutcome.TakenOver)]
    public void NotForeground_TakenOver(AnswerOutcome outcome)
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answers.Enqueue(new TerminalAnswer(outcome, null));
        Refused(f.Add(f.Location()), outcome is AnswerOutcome.NotForeground ? AttachRuleChecks.ForegroundRefusal : ExtractAttachRule.TakenOverText,
            outcome.ToString());
        Assert.Null(f.RulesBytes);
    }

    [LinuxFact]
    public void ReAdd_Same()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        var bytes = f.RulesBytes!;
        var before = f.Terminal.Text.Length;
        f.Terminal.Answer(Url);

        var run = f.Add(f.Location());

        Assert.Equal(0, run.Exit);
        TextAssert.Same(run.Out, $"'{f.Location()}' already holds this value in attach_settings; nothing changed.\n");
        Assert.Equal(bytes, f.RulesBytes);
        TextAssert.Lacks(f.Terminal.Text[before..], "Recorded ");
    }

    [LinuxFact]
    public void ReAdd_New()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        var first = Assert.Single(f.Entries());
        const string Other = "https://auth.example.com/oauth/other";
        f.Write("a.yaml", Chart.Replace(Url, Other, StringComparison.Ordinal));
        f.Terminal.Answer(Other);

        Assert.Equal(0, f.Add(f.Location()).Exit);

        var second = Assert.Single(f.Entries());
        Assert.Equal(first.Id, second.Id);
        Assert.True(second.ValueMac == f.Mac(first.Id, Other) && second.ValueMac != first.ValueMac, "a new value_mac");
    }

    [LinuxFact]
    public void IdRedrawn()
    {
        using var f = new AddFixture();
        const string Existing = "00000000000000aa", Fresh = "00000000000000bb";
        f.Rules.WithFile($"{{\"attach_settings\": [{{\"id\": \"{Existing}\", \"location\": \"/srv/x.yaml#k@1\", \"value_mac\": \"{new string('a', 64)}\"}}]}}");
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        var ids = new Queue<string>([Existing, Fresh]);
        AttachRuleChecks.RandomId = () => ids.Dequeue();

        Assert.Equal(0, f.Add(f.Location()).Exit);

        Assert.Equal([Existing, Fresh], f.Entries().Select(e => e.Id));
    }

    [LinuxFact]
    public void Concurrent()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        const string Theirs = "1111111111111111";
        // After the prompt (the scripted read), another run adds an entry at this location under its own id.
        f.Terminal.OnRead = () => f.Rules.WithFile(
            $"{{\"attach_settings\": [{{\"id\": \"{Theirs}\", \"location\": \"{f.Location()}\", \"value_mac\": \"{new string('a', 64)}\"}}]}}");
        f.Terminal.Answer(Url);

        Assert.Equal(0, f.Add(f.Location()).Exit);

        var entry = Assert.Single(f.Entries());
        Assert.Equal(Theirs, entry.Id);
        Assert.True(entry.ValueMac == f.Mac(Theirs, Url), "its MAC replaced under its id");
    }

    [Fact]
    public void ChangeAttach_ValidatesOutput()
    {
        var fs = new FakeRulesFileSystem().WithFile("{}");
        using var _ = new RulesSeams(RulesSeams.Fake(fs));
        var bad = new AttachEntry("0123456789abcdef", "/srv/a.yaml#k@1", new string('a', 64));
        Assert.Throws<InvalidOperationException>(() => DetectionRulesFile.ChangeAttach(
            c => new ContentChange(c with { AttachSettings = [bad, bad] }, "x"), _ => { }));
        Assert.Equal("{}", Encoding.UTF8.GetString(fs.Contents[FakeRulesFileSystem.RulesPath]));
        Assert.DoesNotContain(fs.Ops, o => o.StartsWith("rename", StringComparison.Ordinal));
    }

    [LinuxFact]
    public void NoTarget()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", "token_url: " + Url + "\n");
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        TextAssert.Has(f.Terminal.Text, $"Recorded {f.Location()} = {Url}, beside no secret yet (it attaches once one is there).\n");
    }

    [LinuxFact]
    public void TargetPath_Safe()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", "\"token\\nx\\e[31m\": q9z-secret-1\ntoken_url: " + Url + "\n");
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        var recorded = f.Terminal.Text.Split('\n').Single(l => l.StartsWith("Recorded ", StringComparison.Ordinal));
        Assert.True(!recorded.Contains('\x1b') && recorded.EndsWith('.'), "the record line is one escaped line");
    }

    [Fact]
    public void Unfingerprinted()
    {
        using var f = new AddFixture();
        File.Delete(Path.Combine(f.Scan.Machine.VaultDir!, RecordVaultStore.RecordFormatMarkerFileName));
        f.Scan.Machine.Ok("legacy-value-1", "ingest", "legacy");
        f.Terminal.Answer(Url);
        var run = f.Add("/srv/a.yaml#token_url@1");
        Assert.Equal(1, run.Exit);
        TextAssert.Has(run.Err, "'extract rule add' recognises secrets by their fingerprints");
        Assert.Equal(0, f.Terminal.AnswerReads);
    }

    [LinuxFact]
    public void NoStdinRead()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        string[] full = ["extract", "rule", "add", "attach-setting", f.Location()];
        var console = new FakeConsole(Url + "\n");
        var exit = CliRunner.Run(f.Scan.Machine.Context(console, full), full);
        Refused((exit, console.OutText, console.ErrorText), ExtractAttachRule.CancelText, "stdin");
        Assert.Null(f.RulesBytes);
        Assert.Equal(0, console.Reads);
    }

    [LinuxFact]
    public void RecordedNotShown()
    {
        // stdout that throws on write, after a good answer
        using (var f = new AddFixture())
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answer(Url);
            string[] full = ["extract", "rule", "add", "attach-setting", f.Location()];
            var console = new FakeConsole("") { OutThrows = true };
            var exit = CliRunner.Run(f.Scan.Machine.Context(console, full), full);
            Assert.Equal(3, exit);
            TextAssert.Has(console.ErrorText, ExtractAttachRule.RecordedNotShown(f.Location()));
            TextAssert.Lacks(console.ErrorText, "internal error");
            Assert.Single(f.Entries());
        }
        // a failure inside the post-rename block (where the held vault lines are flushed in the finally)
        using (var f = new AddFixture())
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answer(Url);
            ExtractAttachRule.AfterRename = () => throw new IOException("flush failed");
            var run = f.Add(f.Location());
            Assert.Equal(3, run.Exit);
            TextAssert.Has(run.Err, ExtractAttachRule.RecordedNotShown(f.Location()));
            TextAssert.Lacks(run.Err, "internal error");
            Assert.Single(f.Entries());
        }
        // review r2 (MiMo F3): an OperationCanceledException after the rename is RecordedNotShown too (D1.7: any exception)
        using (var f = new AddFixture())
        {
            f.Write("a.yaml", Chart);
            f.Terminal.Answer(Url);
            ExtractAttachRule.AfterRename = () => throw new OperationCanceledException();
            var run = f.Add(f.Location());
            Assert.Equal(3, run.Exit);
            TextAssert.Has(run.Err, ExtractAttachRule.RecordedNotShown(f.Location()));
            Assert.Single(f.Entries());
        }
    }

    [LinuxFact]
    public void Redacted_AfterMatcher()
    {
        using var f = new AddFixture();
        // The location's key part is a stored value, so the refusal's text would hold it; B6's rule masks it.
        f.Scan.Machine.Ok("zq9storedvalue", "ingest", "stored-as-key");
        f.Write("a.yaml", Chart);
        var run = f.Add(f.Location("a.yaml", "zq9storedvalue@1"));
        Assert.Equal(1, run.Exit);
        TextAssert.Has(run.Err, "can't have an attach entry");
        TextAssert.Lacks(run.Err, "zq9storedvalue");
    }

    [LinuxFact]
    public void UserFolderUntouched()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        Dictionary<string, string> Snapshot() =>
            Directory.EnumerateFiles(f.Scan.Machine.Dir, "*", SearchOption.AllDirectories)
                .ToDictionary(p => p, p => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p))));
        var before = Snapshot();
        Assert.Equal(0, f.Add(f.Location()).Exit);
        var after = Snapshot();
        Assert.True(before.Count == after.Count && before.All(kv => after.TryGetValue(kv.Key, out var h) && h == kv.Value),
            "a file under the config folder changed or appeared");
    }

    // ---------------------------------------------------------------- then a run

    [LinuxFact]
    public void ThenRunAttaches()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        var id = Assert.Single(f.Entries()).Id;

        var run = f.Scan.Run("a.yaml");

        Assert.Equal(0, run.Exit);
        TextAssert.Has(run.Out, AttachRunTests.AttachedLine);
        Assert.True(AttachRunTests.Field(f.Scan, "a-token", "token_url") == Url, "the field holds the value");
        Assert.Equal("extract:" + id, Assert.Single(AttachRunTests.History(f.Scan, "a-token", "token_url")).GetProperty("by").GetString());
    }

    [LinuxFact]
    public void ThenValueChanged()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        f.Write("a.yaml", Chart.Replace(Url, "https://auth.example.com/oauth/changed", StringComparison.Ordinal));

        var run = f.Scan.Run("a.yaml");

        TextAssert.Has(run.Out, ReportTemplates.NoteTexts["value-changed"]);
        // Brief B5b (#557), item 1: value-changed leaves the setting in the file, not stored.
        Assert.DoesNotContain("a-token_url", AttachRunTests.Names(f.Scan));
        Assert.Contains("token_url: https://auth.example.com/oauth/changed", AttachRunTests.Text(f.Scan));
        TextAssert.Has(run.Out, $"    sudo tswap extract rule add attach-setting '{f.Location()}'\n");
    }

    [LinuxFact]
    public void ReKeyed()
    {
        using var first = new AddFixture();
        first.Write("a.yaml", Chart);
        first.Terminal.Answer(Url);
        Assert.Equal(0, first.Add(first.Location()).Exit);
        var id = Assert.Single(first.Entries()).Id;
        var rules = first.RulesBytes!;
        var file = first.Location()[..first.Location().IndexOf('#')];
        first.Seams.Dispose();

        using var other = new AddFixture();
        other.Rules.Contents[FakeRulesFileSystem.RulesPath] = rules;
        other.Rules.WithFile(Encoding.UTF8.GetString(rules));
        // A real run (the MAC check needs K_attach): another vault's key gives value-changed. Brief B5b (#557), item 1: the
        // value stays in the file, not stored, so there is nothing to take back before rule add again under this vault's key.
        var run = other.Scan.Run(file);
        TextAssert.Has(run.Out, ReportTemplates.NoteTexts["value-changed"]);
        Assert.DoesNotContain("a-token_url", AttachRunTests.Names(other.Scan));

        other.Terminal.Answer(Url);
        Assert.Equal(0, other.Add(first.Location()).Exit);
        Assert.Equal(id, Assert.Single(other.Entries()).Id);
        TextAssert.Has(other.Scan.Run(file).Out, AttachRunTests.AttachedLine);
    }

    [LinuxFact]
    public void TakeBack()
    {
        using var f = new AddFixture();
        f.Write("a.yaml", Chart);
        // Before brief B5b (#557) a run without an entry stored the value as a secret of its own. A vault holding the value
        // as a-token_url (what such a run left) gives that state now: rule F stores it under that name.
        f.Scan.Machine.Ok(Url, "ingest", "a-token_url");
        Assert.Equal(0, f.Scan.Run("a.yaml").Exit);
        Assert.Contains("a-token_url", AttachRunTests.Names(f.Scan));
        f.Terminal.Answer(Url);
        Refused(f.Add(f.Location()), AttachLocationRead.MarkerRefusal(f.Location()), "marker");
        // Take it back: get, put back, delete.
        var value = f.Scan.Machine.Get("a-token_url");
        var text = AttachRunTests.Text(f.Scan);
        var line = text.Split('\n').Single(l => l.StartsWith("token_url:", StringComparison.Ordinal));
        f.Write("a.yaml", text.Replace(line, "token_url: " + value, StringComparison.Ordinal));
        f.Scan.Machine.Ok("", "delete", "a-token_url");
        f.Terminal.Answer(Url);
        Assert.Equal(0, f.Add(f.Location()).Exit);
        var id = Assert.Single(f.Entries()).Id;

        var run = f.Scan.Run("a.yaml");

        TextAssert.Has(run.Out, AttachRunTests.AttachedLine);
        Assert.Equal("extract:" + id, Assert.Single(AttachRunTests.History(f.Scan, "a-token", "token_url")).GetProperty("by").GetString());
    }

    // ---------------------------------------------------------------- JSON

    [LinuxFact]
    public void RuleAdd_Json()
    {
        using var f = new AddFixture();
        f.Write("a.json", "{\"token\": \"q9z-secret-1\", \"auth.token_url\": \"" + Url + "\"}\n");
        var location = f.Location("a.json", "auth\\.token_url@1");
        f.Terminal.Answer(Url);

        var run = f.Add(location);

        Assert.True(run.Exit == 0, $"exit {run.Exit}");
        Assert.Equal(location, Assert.Single(f.Entries()).Location);
        TextAssert.Has(f.Terminal.Text, $"Recorded {location} = {Url}, beside token.\n");
    }

    [LinuxFact]
    public void RuleAdd_JsonMarker()
    {
        using var f = new AddFixture();
        f.Write("a.json", "{\"token\": \"q9z-secret-1\", \"token_url\": \"# tswap: a-token_url:json\"}\n");
        f.Terminal.Answer(Url);
        Refused(f.Add(f.Location("a.json")), AttachLocationRead.MarkerRefusal(f.Location("a.json")), "json marker");
        Assert.Equal(0, f.Terminal.AnswerReads);
    }
}
