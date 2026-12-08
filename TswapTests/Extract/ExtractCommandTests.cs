using System.Text.Json;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Runs extract on a machine with its output's line endings made LF (Windows writes CRLF).</summary>
internal static class ExtractTestText
{
    public static (int Exit, string Out, string Err) Run(FleetMachine m, params string[] args)
    {
        var (exit, stdout, stderr) = m.Run("", args);
        return (exit, stdout.ReplaceLineEndings("\n"), stderr.ReplaceLineEndings("\n"));
    }
}

/// <summary>
/// A scan in process: a machine, a work-tree folder of its own, the hardening recorder, a proved probe and a fake rules
/// file system (no operator file unless a test writes one).
/// </summary>
internal sealed class ScanFixture : IDisposable
{
    public readonly FleetMachine Machine = new("extract", SimulatedYubiKeyService.WithKeys(RecordVaultTestSupport.SerialA));
    public readonly string Root;
    public readonly List<string> Hardened = [];
    public FakeRulesFileSystem Rules = new();
    public INamespaceCalls Calls = FakeNamespaceCalls.Proved();
    public ProcessHardening.Platform Platform = ProcessHardening.Platform.Linux;
    public bool Privileged;
    public bool WorkTree = true;
    private readonly Action<Action<string>> _harden = ExtractCommand.Harden;

    /// <summary>Brief B3a (#171): the fixed time every scan's vault sees (setup, not an assertion).</summary>
    public static readonly DateTimeOffset Now = new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);

    /// <summary>Brief B3a: the vault key (null without a vault), for tests that read or plant records.</summary>
    public readonly byte[] VaultKey = null!;

    /// <param name="vault">Brief B3a: false leaves the machine without a vault (a row that can't unlock).</param>
    public ScanFixture(bool vault = true)
    {
        // Brief B3a (#171), D1.4: every scan opens the vault, so the machine has a record vault and a fixed clock.
        Machine.Clock = () => Now;
        if (vault)
        {
            VaultKey = RecordVaultTestSupport.VaultKey(Machine, RecordVaultTestSupport.InitRecordVault(Machine));
            // Unlocked once, as a user's vault has been: the first unlock on a machine writes its remembered slots and seen state.
            Machine.Ok("", "names");
        }
        Root = ExtractFileFacts.Instance.RealPath(Directory.CreateTempSubdirectory("tswap-scan-").FullName)!;
        Directory.CreateDirectory(Path.Combine(Root, ".git"));
        Machine.CurrentDirectory = () => Root;
        ExtractCommand.Harden = warn => Hardened.Add("harden");
    }

    public string Write(string relative, string text)
    {
        var path = Path.Combine(Root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    public (int Exit, string Out, string Err) Run(params string[] args)
    {
        using var _ = new RulesSeams(RulesSeams.Fake(Rules, Platform), Calls);
        string[] full = ["extract", .. args];
        var console = new FakeConsole("");
        var exit = CliRunner.Run(Machine.Context(console, full) with { ElevationLookup = () => Privileged }, full);
        return (exit, console.OutText.ReplaceLineEndings("\n"), console.ErrorText.ReplaceLineEndings("\n"));
    }

    public JsonElement Json(params string[] args)
    {
        var (_, stdout, _) = Run(["--dry-run", "--json", .. args]);
        return JsonDocument.Parse(stdout).RootElement.Clone();
    }

    /// <summary>The items of a JSON report.</summary>
    public static List<JsonElement> Items(JsonElement report) => report.GetProperty("items").EnumerateArray().ToList();

    public void Dispose()
    {
        ExtractCommand.Harden = _harden;
        Machine.Dispose();
        Directory.Delete(Root, true);
    }
}

/// <summary>Brief T72b (#171), Task 6: the dry run through the command: refusals, the report, --json, exit codes, R5, D7.</summary>
[Collection(StaticSeamCollection.Name)]
public class ExtractCommandTests
{
    private static readonly string Ghp = DetectionTests.Ghp;

    [Fact]
    public void Privileged_Refuses()
    {
        using var f = new ScanFixture { Privileged = true };
        f.Write("a.yaml", "password: x\n");
        var (exit, stdout, stderr) = f.Run("--dry-run", ".");
        Assert.Equal((1, ""), (exit, stdout));
        Assert.Contains(ExtractCommand.PrivilegeRefusal, stderr);
        Assert.Empty(f.Hardened);
        Assert.Empty(f.Rules.Asked);
    }

    [Fact]
    public void WithoutDryRun_RefusesInThisVersion()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: x\n");
        foreach (string[] args in new[] { new[] { "." }, ["--json", "."] })
        {
            var calls = new FakeNamespaceCalls();
            f.Calls = calls;
            var (exit, stdout, stderr) = f.Run(args);
            Assert.Equal((1, ""), (exit, stdout));
            Assert.Contains(ExtractCommand.DryRunOnly, stderr);
            Assert.Equal(0, calls.Calls);
        }
        Assert.Empty(f.Hardened);
    }

    [Theory]
    [InlineData("--dry-run")]
    [InlineData("--dry-run", "--dry-run", "a.yaml")]
    [InlineData("--dry-run", "--json", "--json", "a.yaml")]
    [InlineData("--dry-run", "--prefix")]
    [InlineData("--dry-run", "--prefix", "a", "--prefix", "b", "a.yaml")]
    [InlineData("--dry-run", "-x", "a.yaml")]
    public void UsageErrors(params string[] args)
    {
        using var f = new ScanFixture();
        var (exit, stdout, stderr) = f.Run(args);
        Assert.Equal((1, ""), (exit, stdout));
        Assert.Contains($"Usage: tswap {new ExtractCommand().HelpUsage}", stderr);
    }

    [Fact]
    public void APrefixThatLeavesNothing_Refuses()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "k: v\n");
        var (exit, _, stderr) = f.Run("--dry-run", "--prefix", "!!", "a.yaml");
        Assert.Equal(1, exit);
        Assert.Contains(ExtractCommand.PrefixEmpty, stderr);
    }

    [Fact]
    public void JsonAfterDoubleDash_IsAPath_AndAMissingPathRefuses()
    {
        using var f = new ScanFixture();
        f.Write("--json", "k: v\n");
        var (exit, stdout, _) = f.Run("--dry-run", "--", "--json");
        Assert.Equal(2, exit); // --json has no YAML extension: unsupported-type, listed
        Assert.Contains("--json: not read (extract reads YAML and JSON only; check it by hand)", stdout);
        var missing = f.Run("--dry-run", "nosuch.yaml");
        Assert.Equal((1, ""), (missing.Exit, missing.Out));
        Assert.Contains("nosuch.yaml: no such file or folder; nothing was read.", missing.Err);
    }

    [Fact]
    public void Hardening_RunsBeforeAnyRead_AndItsWarningReachesStderr()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "k: v\n");
        var order = new List<string>();
        ExtractCommand.Harden = warn => { order.Add("harden"); warn(ProcessHardening.ExtractNonDumpableWarning); };
        ExtractInputs.BufferObserverForTests = _ => order.Add("read");
        try
        {
            var (_, _, stderr) = f.Run("--dry-run", "a.yaml");
            Assert.Equal(["harden", "read"], order);
            Assert.Contains(ProcessHardening.ExtractNonDumpableWarning, stderr);
        }
        finally
        {
            ExtractInputs.BufferObserverForTests = null;
        }
    }

    // ---------------------------------------------------------------- the fixed folder

    private static void FixedFolder(ScanFixture f)
    {
        f.Write("app/values.yaml", $"""
            db:
              password: hunter2
              again: x
              note: |
                {Ghp}
              existingSecret: {Ghp}x
            backup_password: hunter2
            alerts: https://ntfy.sh/our-team
            note: aB3dE6gH9jK2mN5pQ8rS
            # old: {Ghp}y
            pass_hunter2: v
            """);
        f.Write("b.json", "{\"password\": \"\\ud800\"}");
        f.Write("chart/templates/x.tpl", "a");
        f.Write("c.toml", "a = 1");
        f.Write("bad.yaml", "a: [\n");
        f.Write("n.txt", "x");
        f.Write(".git/config.yaml", "password: x\n");
    }

    /// <summary>
    /// Brief B3a (owner-sanctioned 2026-12-07): every consumers line holds the planned value v (of pass_hunter2) inside
    /// "values", and D6's check matches stored values at any length, so each carrying item gets a consumers-skipped note.
    /// Round 2's sanction: the comment on line 10 holds db.note's planned value, so it is an elsewhere item.
    /// </summary>
    [Fact]
    public void TheFixedFolder_TextReport()
    {
        using var f = new ScanFixture();
        FixedFolder(f);
        var (exit, stdout, stderr) = f.Run("--dry-run", ".");
        Assert.Equal("", stderr);
        Assert.Equal(3, exit);
        Assert.Equal("""
            app/values.yaml:
              ✓ line 2  db.password -> app-values-db-password (new): would convert
              · line 2  db.password: not recorded in app-values-db-password's consumers field (too long, a character a field can't hold, or a stored value in it)
              ⚠ line 4  db.note -> app-values-db-note: plaintext secret would be left in place (would be stored). A literal or folded block tswap can't write back yet. Edit that value to a marker by hand (note: ""  # tswap: app-values-db-note) or move it out, before anything else reads this file.
              · line 4  db.note: not recorded in app-values-db-note's consumers field (too long, a character a field can't hold, or a stored value in it)
              ⚠ line 6  db.existingSecret -> app-values-db-existingsecret: plaintext secret would be left in place (would be stored). It has a secret's shape, a stored secret's value or a place in a Kubernetes Secret, but sits where tswap doesn't convert values. Edit that value to a marker by hand (existingSecret: ""  # tswap: app-values-db-existingsecret) or move it out, before anything else reads this file.
              · line 6  db.existingSecret: not recorded in app-values-db-existingsecret's consumers field (too long, a character a field can't hold, or a stored value in it)
              ✓ line 7  backup_password -> app-values-db-password (same value as earlier in this run): would convert
              · line 7  backup_password: not recorded in app-values-db-password's consumers field (too long, a character a field can't hold, or a stored value in it)
              ✓ line 8  alerts -> app-values-alerts (new; a capability URL): would convert
              · line 8  alerts: not recorded in app-values-alerts's consumers field (too long, a character a field can't hold, or a stored value in it)
              ? line 9  note: may be a secret; would not be stored. If it is one, store it with 'tswap ingest' and replace it by hand.
              ⚠ line 10  (comment) -> app-values-db-note: plaintext secret would be left in place (would be stored). It is a stored value inside a comment, a key or a larger value, which a marker can't name. Move it out by hand, before anything else reads this file.
              ✓ line 11  [key] -> app-values-key (new): would convert
              · line 11  [key]: not recorded in app-values-key's consumers field (too long, a character a field can't hold, or a stored value in it)
            b.json:
              ⚠ line 1  password: plaintext secret would be left in place, not stored: tswap can't store this value exactly. Move it out by hand, before anything else reads this file.
            bad.yaml: not read (not valid YAML, line 2, column 1)
            c.toml: not read (extract reads YAML and JSON only; check it by hand)
            chart/templates/x.tpl: not read (a Helm template)

            Summary (dry run): 4 would be converted (3 new, 1 same value as earlier in this run), 4 plaintext secrets would be left in place (1 not stored), 1 suspicious value would not be stored, 3 files not read, 1 other file not read (extract reads YAML and JSON only).
            Warning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.
            Nothing was changed: these files still hold every value listed.

            """.Replace("\r\n", "\n"), stdout);
        Assert.DoesNotContain("hunter2", stdout);
    }

    [Fact]
    public void TheFixedFolder_Json()
    {
        using var f = new ScanFixture();
        FixedFolder(f);
        var report = f.Json(".");
        Assert.True(report.GetProperty("dryRun").GetBoolean());
        Assert.True(report.GetProperty("gitWorkTree").GetBoolean());
        Assert.Equal("none", report.GetProperty("operatorRules").GetString());
        Assert.Equal(["app/values.yaml:converted", "b.json:unchanged", "bad.yaml:not-read", "c.toml:not-read", "chart/templates/x.tpl:not-read"],
            report.GetProperty("files").EnumerateArray().Select(x => x.GetProperty("path").GetString() + ":" + x.GetProperty("status").GetString()));
        var items = ScanFixture.Items(report);
        // Brief B3a (owner-sanctioned 2026-12-07, round 2): the comment's planned value makes items[6] an elsewhere item.
        Assert.Equal(["converted", "left-in-place", "left-in-place", "converted", "converted", "suspicious", "left-in-place", "converted", "left-in-place"],
            items.Select(i => i.GetProperty("action").GetString()));
        Assert.Equal("capability-url", items[4].GetProperty("cause").GetString());
        Assert.Equal("run", items[3].GetProperty("reused").GetString());
        Assert.Equal("block", items[1].GetProperty("reason").GetString());
        Assert.Equal("not-storable", items[8].GetProperty("reason").GetString());
        Assert.Equal("[key]", items[7].GetProperty("keyPath").GetString());
        Assert.False(items[5].TryGetProperty("reason", out _));
        Assert.Equal(("elsewhere", "app-values-db-note"), (items[6].GetProperty("reason").GetString(), items[6].GetProperty("name").GetString()));
        var summary = report.GetProperty("summary");
        Assert.Equal([4, 3, 1, 4, 1, 1, 2, 3, 1], new[] { "converted", "new", "reused", "leftInPlace", "notStored", "suspicious", "filesRead",
            "filesNotRead", "otherFilesNotRead" }.Select(p => summary.GetProperty(p).GetInt32()));
        Assert.Equal(3, report.GetProperty("files").EnumerateArray().Count(x => x.GetProperty("status").GetString() == "not-read"));
        Assert.Equal(["parse-error", "config-like", "helm-template"], report.GetProperty("files").EnumerateArray()
            .Where(x => x.TryGetProperty("reason", out _)).Select(x => x.GetProperty("reason").GetString()));
        // Brief B3a (owner-sanctioned 2026-12-07): D6's consumers-skipped notes (the planned value v is in every line).
        Assert.Equal(["consumers-skipped:2:db.password:app-values-db-password", "consumers-skipped:4:db.note:app-values-db-note",
                "consumers-skipped:6:db.existingSecret:app-values-db-existingsecret", "consumers-skipped:7:backup_password:app-values-db-password",
                "consumers-skipped:8:alerts:app-values-alerts", "consumers-skipped:11:[key]:app-values-key"],
            report.GetProperty("notes").EnumerateArray().Select(n => $"{n.GetProperty("code").GetString()}:{n.GetProperty("line").GetInt32()}:" +
                $"{n.GetProperty("keyPath").GetString()}:{n.GetProperty("name").GetString()}"));
        Assert.Empty(report.GetProperty("possiblySettings").EnumerateArray());
        Assert.DoesNotContain("hunter2", report.GetRawText());
    }

    // ---------------------------------------------------------------- exit codes

    [Fact]
    public void ExitCodes()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: hunter2\n");
        Assert.Equal(0, f.Run("--dry-run", "a.yaml").Exit);
        f.Write("b.yaml", "note: aB3dE6gH9jK2mN5pQ8rS\n");
        Assert.Equal(2, f.Run("--dry-run", "a.yaml", "b.yaml").Exit);
        f.Write("p.yaml", "a: [\n");
        Assert.Equal(2, f.Run("--dry-run", "a.yaml", "p.yaml").Exit);
        f.Write("c.toml", "x");
        Assert.Equal(2, f.Run("--dry-run", "a.yaml", "c.toml").Exit);
        f.Write("sub/a.yaml", "password: hunter2\n");
        f.Write("sub/n.txt", "x");
        Assert.Equal(0, f.Run("--dry-run", "sub").Exit);
        f.Write("l.yaml", "password: |\n  x\n");
        Assert.Equal(3, f.Run("--dry-run", "a.yaml", "l.yaml").Exit);
    }

    [Fact]
    public void AnInvalidRepositoryFile_IsExit1_StdoutEmpty_StderrItsLine()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: x\n");
        f.Write(".tswap/detection.json", "[]");
        var (exit, stdout, stderr) = f.Run("--dry-run", "a.yaml");
        Assert.Equal((1, ""), (exit, stdout));
        Assert.Equal($"\n❌ Error: {DetectionRulesFile.RepositoryPath(f.Root)}: the top level must be a JSON object.\n", stderr);
    }

    [Fact]
    public void AnInvalidOperatorFile_IsExit1()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("[]");
        f.Write("a.yaml", "password: x\n");
        Assert.Equal(1, f.Run("--dry-run", "a.yaml").Exit);
    }

    // ---------------------------------------------------------------- R5 through the scan

    public static TheoryData<string> Unproved() => ["foreign-user", "foreign-mount", "kernel", "catch-all"];

    private static FakeNamespaceCalls Fake(string row) => row switch
    {
        "foreign-user" => FakeNamespaceCalls.ForeignUser(),
        "foreign-mount" => new FakeNamespaceCalls { MountInode = 1 },
        "kernel" => new FakeNamespaceCalls { OpenErrno = 38 },
        _ => new FakeNamespaceCalls { UserIoctlErrno = 1 },
    };

    [Theory]
    [MemberData(nameof(Unproved))]
    public void R5_Unproved_AppliesNoOperatorRule_AndNeverReachesTheFile(string row)
    {
        using var f = new ScanFixture { Calls = Fake(row) };
        f.Rules.WithFile("{\"value_prefixes\": [\"acme_\"], \"exclude_keys\": [\"token\"]}");
        f.Write("a.yaml", "note: acme_abcdefghij\ntoken: hunter2\n");
        var (exit, stdout, stderr) = f.Run("--dry-run", "a.yaml");
        var reason = NamespaceProbe.Probe(Fake(row)).Reason!;
        using var seams = new RulesSeams(RulesSeams.Fake(new FakeRulesFileSystem()));
        var warning = DetectionRulesFile.NotAppliedWarning(reason);
        Assert.Equal(warning + "\n", stderr);
        Assert.EndsWith(warning + "\n", stdout);
        Assert.DoesNotContain("note", stdout); // the operator prefix doesn't detect
        Assert.Contains("token -> a-token (new)", stdout); // the operator exclusion doesn't silence
        Assert.True(exit >= 2);
        Assert.Empty(f.Rules.Asked);
        f.Calls = Fake(row);
        var json = f.Json("a.yaml");
        Assert.Equal(("unverified", reason), (json.GetProperty("operatorRules").GetString(), json.GetProperty("operatorRulesReason").GetString()));
    }

    [Fact]
    public void R5_Proved_AppliesTheFile()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{\"value_prefixes\": [\"acme_\"], \"exclude_keys\": [\"token\"]}");
        f.Write("a.yaml", "note: acme_abcdefghij\ntoken: hunter2\n");
        var json = f.Json("a.yaml");
        Assert.Equal("applied", json.GetProperty("operatorRules").GetString());
        var items = ScanFixture.Items(json);
        Assert.Equal(["note"], items.Select(i => i.GetProperty("keyPath").GetString()));
    }

    [Fact]
    public void MacOs_AppliesOnTheFileChecks_Windows_IsUnsupported()
    {
        using var f = new ScanFixture { Platform = ProcessHardening.Platform.MacOs, Calls = FakeNamespaceCalls.ForeignUser() };
        f.Rules.WithFile("{\"value_prefixes\": [\"acme_\"]}");
        f.Write("a.yaml", "note: acme_abcdefghij\n");
        Assert.Equal("applied", f.Json("a.yaml").GetProperty("operatorRules").GetString());
        f.Platform = ProcessHardening.Platform.Windows;
        f.Write("clean.yaml", "k: v\n");
        var (exit, _, _) = f.Run("--dry-run", "clean.yaml");
        Assert.Equal(0, exit);
        Assert.Equal("unsupported", f.Json("clean.yaml").GetProperty("operatorRules").GetString());
    }

    [Fact]
    public void AnIgnoredFile_Warns_RepeatsTheLine_ExitAtLeast2()
    {
        using var f = new ScanFixture();
        f.Rules.WithFile("{}", mode: (UnixFileMode)0x1B6);
        f.Write("clean.yaml", "k: v\n");
        var (exit, stdout, stderr) = f.Run("--dry-run", "clean.yaml");
        Assert.Contains("is ignored:", stderr);
        Assert.EndsWith(stderr, stdout);
        Assert.Equal(2, exit);
    }

    // ---------------------------------------------------------------- the output rule (D7)

    /// <summary>The key path and name of the item at <paramref name="line"/>, in the text report and in --json (they must agree).</summary>
    private static (string KeyPath, string? Name) At(ScanFixture f, string file, int line)
    {
        var json = ScanFixture.Items(f.Json(file)).Single(i => i.GetProperty("line").GetInt32() == line);
        var keyPath = json.GetProperty("keyPath").GetString()!;
        var name = json.TryGetProperty("name", out var n) ? n.GetString() : null;
        var (_, text, _) = f.Run("--dry-run", file);
        Assert.Contains($"line {line}  {keyPath}{(name is null ? ":" : $" -> {name}")}", text);
        return (keyPath, name);
    }

    private static (string KeyPath, string? Name) Row(string yaml, int line)
    {
        using var f = new ScanFixture();
        f.Write("r.yaml", yaml);
        return At(f, "r.yaml", line);
    }

    [Fact]
    public void OutputRule_ALineFeedInAKey_PrintsAsAQuestionMark() =>
        Assert.Equal("a?b.password", Row("\"a\\nb\":\n  password: x\n", 2).KeyPath);

    [Theory]
    [InlineData("pin: äöü\nÄÖÜ:\n  password: zq9\n", "[key].password")]
    [InlineData("pin: 1234\ndb1234:\n  password: zq9\n", "[key].password")]
    [InlineData("pin: 123\ndb123:\n  password: zq9\n", "[key].password")]
    [InlineData("pin: 1\na1b:\n  password: zq9\n", "[key].password")]
    [InlineData("existing_password: hunter2\ndb.hunter2:\n  password: zq9\n", "[key].password")]
    [InlineData("existing_pin: 123\ndb123:\n  password: zq9\n", "[key].password")]
    [InlineData("replicas: 3\nv3:\n  password: zq9\n", "v3.password")]
    [InlineData("replicas: 3\nx: {3: {password: zq9}}\n", "x.[key].password")]
    [InlineData("kind: Secret\nclient_secret:\n  password: zq9\n", "client_secret.password")]
    [InlineData("user: root\nmysql_root_password:\n  password: zq9\n", "mysql_root_password.password")]
    [InlineData("note: hunter2\nxhunter2y:\n  password: zq9\n", "xhunter2y.password")]
    [InlineData("note: hunter2\nhunter2:\n  password: zq9\n", "[key].password")]
    [InlineData("note: db-password\nDB.Password:\n  password: zq9\n", "[key].password")]
    [InlineData("password: auth\nauth:\n  token: zq9\n", "[key].token")]
    [InlineData("pin: 3\nitems:\n  - token: x\n  - token: y\n  - token: z\n  - token: w\n", "items[3].token")]
    [InlineData("password: \"\"\nv1:\n  password: zq9\n", "v1.password")]
    [InlineData("note: hunter2hunter2\nxhunter2hunter2y:\n  password: zq9\n", "xhunter2hunter2y.password")]
    [InlineData("note: hunter2hunter2\nhunter2hunter2:\n  password: zq9\n", "[key].password")]
    [InlineData("pin: s3cr3t-pw\nczNjcjN0LXB3:\n  password: zq9\n", "[key].password")]
    [InlineData("pin: s3cr3t-pw\n7333637233742d7077:\n  password: zq9\n", "7333637233742d7077.password")]
    [InlineData("pin: '>>>a'\nPj4-YQ:\n  pin: zq9\n", "[key].pin")]
    [InlineData("pin: '>>>a'\nPj4-YQ==:\n  pin: zq9\n", "[key].pin")]
    [InlineData("pin: '>>>a'\nPj4+YQ:\n  pin: zq9\n", "[key].pin")]
    [InlineData("pin: '>>>a'\npj4.yq:\n  pin: zq9\n", "[key].pin")]
    [InlineData("password: 'ab?de'\nYWI_ZGU:\n  pin: x\n", "[key].pin")]
    [InlineData("password: 'ab?de'\nYWI_ZGU=:\n  pin: x\n", "[key].pin")]
    [InlineData("password: 'ab?de'\nYWI/ZGU:\n  pin: x\n", "[key].pin")]
    [InlineData("password: 'ab?de'\nYWI/ZGU=:\n  pin: x\n", "[key].pin")]
    [InlineData("kind: Secret\ndata: {a: czNjcjN0LXB3}\ns3cr3t-pw:\n  password: zq9\n", "[key].password")]
    [InlineData("pin: hunter2\nhunter%32:\n  password: zq9\n", "[key].password")]
    [InlineData("pin: hunter2\n\"hun\\u200Cter2\":\n  password: zq9\n", "[key].password")]
    public void OutputRule_KeyPaths(string yaml, string expected)
    {
        var line = yaml.Split('\n').Select((l, i) => (l, i)).Last(x => x.l.Contains(": zq9") || x.l.Contains("token: w")
            || x.l.Contains("pin: x")).i + 1;
        Assert.Equal(expected, Row(yaml, line).KeyPath);
    }

    [Fact]
    public void OutputRule_NotStorableValue_RedactsAKeyHoldingIt()
    {
        var value = new string('q', 69_990) + "zz9";
        Assert.Equal("[key].pin", Row($"password: {value}\n? k{value}\n:\n  pin: zq9\n", 4).KeyPath);
    }

    [Fact]
    public void OutputRule_CaseAndNameForms()
    {
        var secret = Row("Secret: secret\n", 1);
        Assert.Equal(("[key]", "r-key"), (secret.KeyPath, secret.Name));
        Assert.Equal("[key]", Row("Api_key: api_key\n", 1).KeyPath);
        Assert.Equal("services.[key].environment.POSTGRES_PASSWORD",
            Row("depends_on: [db]\nservices:\n  db:\n    environment:\n      POSTGRES_PASSWORD: x\n", 5).KeyPath);
    }

    [Fact]
    public void OutputRule_PerPart_ThenWhole()
    {
        Assert.Equal("[key]", Row("note: a.b\na:\n  b:\n    password: x\n", 4).KeyPath);
        Assert.Equal(("[key]", "r-key"), Row("pin: x-y\nx:\n  y:\n    password: q\n", 4));
        Assert.Equal(("items[3].token", "r-items-3-token"), Row("pin: 3\nitems:\n  - a\n  - b\n  - c\n  - token: x\n", 6));
    }

    [Fact]
    public void OutputRule_TwoNamesThatRenderAlike()
    {
        using var f = new ScanFixture();
        f.Write("r.yaml", $"pin: hunter2\nnote: {Ghp}\na:\n  hunter2: {{password: p1}}\n  {Ghp}: {{password: p2}}\n");
        var names = ScanFixture.Items(f.Json("r.yaml")).Where(i => i.TryGetProperty("name", out _))
            .Select(i => i.GetProperty("name").GetString()).ToList();
        Assert.Contains("r-a-key-password", names);
        Assert.Contains("r-a-key-password-2", names);
    }

    [Fact]
    public void Names_CollisionsAndReuse()
    {
        using var f = new ScanFixture();
        f.Write("r.json", "{\"token-2\": \"zq3\", \"token\": \"zq1\", \"token\": \"zq2\", \"pin\": \"zq1\"}");
        var items = ScanFixture.Items(f.Json("r.json"));
        Assert.Equal(["r-token-2:new", "r-token:new", "r-token-3:new", "r-token:run"],
            items.Select(i => i.GetProperty("name").GetString() + ":" + i.GetProperty("reused").GetString()));
        Assert.Equal([1, 1, 2, 1], items.Select(i => i.GetProperty("duplicate").GetInt32()));
    }

    [Fact]
    public void OutputRule_CommentsCountOnlyTheirMatches()
    {
        using var f = new ScanFixture();
        f.Write("r.yaml", $"# Password=hunter2\n# old: {Ghp}\n# see https://docs.ntfy.sh/\nhunter2: {{token: zq1}}\n{Ghp}x: {{token: zq2}}\nx-docs.ntfy.sh: {{token: zq3}}\ndocs_url: {{token: zq4}}\n");
        var all = ScanFixture.Items(f.Json("r.yaml"));
        var paths = all.Where(i => i.GetProperty("keyPath").GetString() != "(comment)")
            .Select(i => i.GetProperty("keyPath").GetString()).ToList();
        Assert.True(paths.Contains("docs_url.token"), string.Join(" | ", paths));
        Assert.Contains("[key].token", paths);
        Assert.Equal(3, paths.Count(p => p == "[key].token"));
    }

    [Fact]
    public void OutputRule_TheShorteningHash_IsNeverJudged()
    {
        ExtractNaming.HashForTests = _ => "1a2b3c4d";
        try
        {
            var key = string.Concat(Enumerable.Repeat("segment", 10));
            var (_, name) = Row($"pin: 1a2b\n{key}:\n  password: x\n", 3);
            Assert.EndsWith("-1a2b3c4d", name);
            Assert.Equal(64, name!.Length);
        }
        finally
        {
            ExtractNaming.HashForTests = null;
        }
    }

    // ---------------------------------------------------------------- the advice's <k>

    private static string Advice(string file, string text)
    {
        using var f = new ScanFixture();
        f.Write(file, text);
        var (_, stdout, _) = f.Run("--dry-run", file);
        return stdout.Split('\n').Single(l => l.Contains('⚠'));
    }

    [Fact]
    public void TheAdvicesKey()
    {
        Assert.Contains("(db.password: \"\"  # tswap: r-db-password)", Advice("r.yaml", "db.password: |\n  x\n"));
        Assert.Contains("(\"a: password\": \"\"  # tswap: r-a-password)", Advice("r.yaml", "\"a: password\": |\n  x\n"));
        Assert.Contains("(\"db.password\": \"# tswap: r-db-password:json\")", Advice("r.json", "{\"db.password\": \"${" + Ghp + "}\"}"));
        Assert.Contains("Move it out by hand", Advice("r.yaml", "é_password: |\n  x\n"));
        // Break-it-once (j)'s row: a flow value whose key holds a hit value gets the move-it-out advice.
        var flow = Advice("r.yaml", "pin: hunter2\n{hunter2_password: x}\n".Replace("{", "f: {"));
        Assert.Contains("A value inside a flow collection", flow);
        Assert.Contains("Move it out by hand", flow);
    }

    // ---------------------------------------------------------------- the rest

    [Fact]
    public void AFailingParse_PrintsNoFormOfTheValue()
    {
        using var f = new ScanFixture();
        var value = EvilValues.Get("all-shell-characters").Value;
        f.Write("p.yaml", "password: \"" + value + "\n  : [\n");
        f.Write("p.json", "{\"password\": \"" + value + "\" ");
        var (_, stdout, stderr) = f.Run("--dry-run", "p.yaml", "p.json");
        Assert.Contains("p.yaml: not read (not valid YAML", stdout);
        Assert.Contains("p.json: not read (not valid JSON", stdout);
        Assert.DoesNotContain(value, stdout + stderr);
        Assert.DoesNotContain(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(value)), stdout + stderr);
    }

    [Fact]
    public void Oracle_AnOperatorPrefix_ChangesNothingWhereKAlreadyMatched()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: acme_abcdefghij\ntoken: https://ntfy.sh/x\n");
        var (_, without, _) = f.Run("--dry-run", "--json", "a.yaml");
        f.Rules.WithFile("{\"value_prefixes\": [\"acme_\"]}");
        var (_, with, _) = f.Run("--dry-run", "--json", "a.yaml");
        Assert.Equal(without.Replace("\"none\"", "\"applied\""), with);
        foreach (var rule in new[] { "\"k\"", "vendor", "entropy", "\"v\"", "kubernetes", "assignment" })
            Assert.DoesNotContain(rule, with, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class ThrowingFacts : IExtractFileFacts
    {
        public long? LinkCount(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        public uint? Owner(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        public uint EffectiveUid => 0;
        public UnixFileMode? Mode(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        public bool IsReadOnlyAttribute(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        public bool IsLink(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        public ExtractEntryType? EntryType(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        public string? RealPath(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
        public Stream OpenRead(string path) => throw new InvalidOperationException("SECRET-IN-MESSAGE");
    }

    [Fact]
    public void InternalError_PrintsNoMessage()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "k: v\n");
        ExtractCommand.FileFactsForTests = new ThrowingFacts();
        try
        {
            var (exit, stdout, stderr) = f.Run("--dry-run", "a.yaml");
            Assert.Equal((1, ""), (exit, stdout));
            Assert.Contains("extract stopped on an internal error (InvalidOperationException); nothing was changed.", stderr);
            Assert.DoesNotContain("SECRET-IN-MESSAGE", stdout + stderr);
        }
        finally
        {
            ExtractCommand.FileFactsForTests = null;
        }
    }

    [Fact]
    public void NothingWritten()
    {
        using var f = new ScanFixture();
        FixedFolder(f);
        static Dictionary<string, string> Snap(string dir) => Directory.EnumerateFileSystemEntries(dir, "*", SearchOption.AllDirectories)
            .ToDictionary(p => p, p => File.Exists(p) ? Convert.ToHexString(File.ReadAllBytes(p)) : "dir");
        var before = Snap(f.Root);
        var config = Snap(f.Machine.Dir);
        f.Run("--dry-run", ".");
        f.Run("--dry-run", "--json", ".");
        Assert.Equal(before, Snap(f.Root));
        Assert.Equal(config, Snap(f.Machine.Dir));
    }
}
