using System.Diagnostics;
using System.Text;
using System.Text.Json;
using SecretLocator;
using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Extract;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), Task 7: the real run (D1, D9, D10, D11, D12): the vault write, the file writes, the outcomes and
/// their report, the after-commit path, and the exit codes. Every row asserts that no output holds a value (I4).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ExtractRealRunTests : IDisposable
{
    public void Dispose()
    {
        ExtractWrite.WriterForTests = null;
        ExtractWrite.BeforeOpenForTests = null;
        ExtractWrite.BeforeRereadForTests = null;
        ExtractWrite.WriteObserverForTests = null;
        ExtractCommand.FileFactsForTests = null;
        ExtractInputs.BufferObserverForTests = null;
        ReportTemplates.RenderFaultForTests = null;
        DirectoryOwnerMatcher.ReplaceCallsForTests = null;
        UnixGroups.NameForTests = null;
    }

    private const string Pw = "hunter2-Zq9";

    private static void NoValue((int Exit, string Out, string Err) run, string row, params string[] values) =>
        ExtractVaultTests.NoValue(run, row, [Pw, .. values]);

    private static string Read(ScanFixture f, string name) => File.ReadAllText(Path.Combine(f.Root, name));

    private static List<string> Names(ScanFixture f) =>
        [.. f.Machine.Ok("", "names").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split(' ')[0])];

    private static int Records(ScanFixture f) => f.Machine.RecordFiles.Length;

    /// <summary>A real run with --json, its report.</summary>
    private static JsonElement Json(ScanFixture f, params string[] args)
    {
        var (_, stdout, _) = f.Run(["--json", .. args]);
        return JsonDocument.Parse(stdout).RootElement.Clone();
    }

    private static List<(string Action, string? Reason)> Items(JsonElement report) =>
        [.. ScanFixture.Items(report).Select(i => (i.GetProperty("action").GetString()!, i.TryGetProperty("reason", out var r) ? r.GetString() : null))];

    private const string Chart =
        "db:\n  password: hunter2-Zq9\n  token: 'single-Zq9-value'\n  secret: \"double\\tZq9\"\n" +
        "api_key: ghp_abcdefghijklmnopqrstuvwxyz0123456789\nalerts: https://ntfy.sh/our-team-Zq9\npin: 1234\n";

    [Fact]
    public void Converts_AndFillsBack()
    {
        using var f = new ScanFixture();
        var path = f.Write(Path.Combine("charts", "app", "values-prod.yaml"), Chart);
        var order = new List<string>();
        f.Machine.Keys.OnChallenge = _ => { if (!order.Contains("unlock")) order.Add("unlock"); };
        ExtractCommand.Harden = _ => order.Add("harden");
        ExtractInputs.BufferObserverForTests = _ => { if (!order.Contains("read")) order.Add("read"); };
        var run = f.Run(Path.Combine("charts", "app", "values-prod.yaml"));
        f.Machine.Keys.OnChallenge = null;

        Assert.Equal(0, run.Exit);
        Assert.Equal(["unlock", "harden", "read"], order);
        var written = File.ReadAllText(path);
        foreach (var v in new[] { "hunter2-Zq9", "single-Zq9-value", "double", "ghp_", "ntfy.sh", "1234" })
            Assert.True(!written.Contains(v, StringComparison.Ordinal), "a value is left in the file");
        var filled = f.Machine.Ok("", "apply", path);
        var before = YamlScalarReader.Read(Chart).Scalars;
        var after = YamlScalarReader.Read(filled).Scalars;
        Assert.Equal(before.Count, after.Count);
        for (var i = 0; i < before.Count; i++)
            Assert.True(before[i].Value == after[i].Value && before[i].Style == after[i].Style
                && (before[i].Style is not ScannedStyle.Plain || SecretLocator.Yaml.YamlTypes.PlainTypeOf(before[i].Value!) == SecretLocator.Yaml.YamlTypes.PlainTypeOf(after[i].Value!)),
                $"scalar {i} differs after the fill");
        Assert.Contains("  ✓ line 2  db.password -> app-values-prod-db-password (new)\n", run.Out);
        Assert.DoesNotContain("would", run.Out);
        NoValue(run, "converts", "single-Zq9-value", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "https://ntfy.sh/our-team-Zq9");
    }

    /// <summary>#536: a new secret never takes the name of a marker already in the inputs, so a dangling one stays dangling.</summary>
    [Theory]
    [InlineData("a.yaml", "old: \"\"  # tswap: a-password\npassword: hunter2-Zq9\n", null)]
    [InlineData("a.yaml", "old: \"\"  # tswap: a-password:plain\npassword: hunter2-Zq9\n", null)]
    [InlineData("a.yaml", "old: \"\"  # tswap: a-password.user\npassword: hunter2-Zq9\n", null)]
    [InlineData("a.yaml", "password: hunter2-Zq9\n", "old: \"\"  #tswap:a-password\n")]
    [InlineData("a.json", "{\"old\": \"# tswap: a-password:json\", \"password\": \"hunter2-Zq9\"}", null)]
    [InlineData("a.json", "{\"old\": \"\\u0023 tswap: a-password:json\", \"password\": \"hunter2-Zq9\"}", null)]
    [InlineData("a.json", "{\"old\": \"# tswap\\u000d: a-password:json\", \"password\": \"hunter2-Zq9\"}", null)]
    [InlineData("a.json", "{\"old\": \"\\u0023\\n tswap: a-password:json\", \"password\": \"hunter2-Zq9\"}", null)]
    [InlineData("a.yaml", "password: hunter2-Zq9\n", "old: \"\"  #\rtswap: a-password\n")]
    public void ANewName_IsNeverADanglingMarkersName(string file, string content, string? other)
    {
        using var f = new ScanFixture();
        var path = f.Write(file, content);
        string[] files = [file];
        if (other is not null)
        {
            f.Write("z.yaml", other);
            files = [file, "z.yaml"];
        }

        var run = f.Run(files);

        Assert.True(run.Exit == 0, run.Err);
        Assert.Equal(["a-password-2"], Names(f));
        Assert.Contains("# tswap: a-password-2", File.ReadAllText(path));
        NoValue(run, "dangling");
        // A field marker is a bad marker, not a missing one.
        if (other is null && !content.Contains(".user", StringComparison.Ordinal))
        {
            var check = f.Machine.Run("", "check", path);
            Assert.Equal(1, check.Exit);
            Assert.Contains("a-password", check.Out);
            Assert.Contains("NOT FOUND", check.Out);
            Assert.Contains("1 ok, 0 warning(s), 1 missing", check.Out);
        }
    }

    [Fact]
    public void Rerun_IsIdempotent()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", Chart);
        Assert.Equal(0, f.Run("a.yaml").Exit);
        var bytes = File.ReadAllBytes(path);
        var records = Records(f);
        var consumers = f.Machine.Ok("", "field", "show", "a-db-password");

        var again = f.Run("a.yaml");

        Assert.Equal(0, again.Exit);
        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.Equal(records, Records(f));
        Assert.Equal(consumers, f.Machine.Ok("", "field", "show", "a-db-password"));
    }

    [Fact]
    public void Rerun_AfterACopy()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", Chart);
        f.Run("a.yaml");
        var markers = File.ReadAllBytes(path);
        File.WriteAllText(path, Chart);

        var report = Json(f, "a.yaml");

        Assert.All(ScanFixture.Items(report).Where(i => i.GetProperty("action").GetString() == "converted"),
            i => Assert.Equal("vault", i.GetProperty("reused").GetString()));
        Assert.Equal(markers, File.ReadAllBytes(path));
    }

    private static void AttachRules(ScanFixture f) =>
        f.Rules.WithFile($"{{\"attach_settings\": [{{\"id\": \"0123456789abcdef\", \"location\": \"{f.Root}/a.yaml#token_url@1\", " +
            $"\"value_mac\": \"{new string('a', 64)}\"}}]}}");

    [UnixFact("the operator rules file is POSIX (D9): there is none on Windows")]
    public void AttachEntries_DryRunReports()
    {
        using var f = new ScanFixture();
        AttachRules(f);
        f.Write("a.yaml", "token: q9z\ntoken_url: https://auth.example.com/token\n");

        var run = f.Run("--dry-run", "a.yaml");

        // PR #530 r1 (MiMo I4): T72b's lines exactly, and the exit the counts give (one converted, nothing else: 0). Brief
        // B5b (#557), item 1: token_url is a setting, printed under its suggestion with its would-attach line.
        Assert.Equal(0, run.Exit);
        Assert.Contains("a.yaml:\n  ✓ line 1  token -> a-token (new): would convert\n", run.Out);
        Assert.Contains("  a.yaml line 2: token_url@1 (url)\n    sudo tswap extract rule add attach-setting '" + f.Root + "/a.yaml#token_url@1'\n" +
            "      would attach (if the value is the one typed at rule add) to a-token as field token_url\n", run.Out);
        Assert.Empty(run.Err);
        NoValue(run, "attach dry run", "https://auth.example.com/token");
    }

    [Fact]
    public void ChangedDuringRun()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, "other: 1\n");

        var run = f.Run("a.yaml");
        var report = Json(f, "a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Contains("a.yaml: not rewritten (it changed while extract ran)\n", run.Out);
        Assert.Contains("  ⚠ line 1  password -> a-password: plaintext secret left in place (stored). The file changed while extract ran, so it wasn't rewritten; run extract again.\n", run.Out);
        Assert.Equal([("left-in-place", "changed")], Items(report));
        Assert.Equal("changed", report.GetProperty("files")[0].GetProperty("reason").GetString());
        Assert.Contains("a-password", Names(f));
        NoValue(run, "changed");
    }

    [Fact]
    public void ReReadOverCap()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        var sizes = new List<int>();
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, "# " + new string('x', (int)ExtractInputs.MaxFileBytes) + "\n");
        ExtractInputs.BufferObserverForTests = b => sizes.Add(b.Length);

        var run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Contains("a.yaml: not rewritten (it changed while extract ran)", run.Out);
        Assert.Equal((int)ExtractInputs.MaxFileBytes + 1, sizes[^1]);
    }

    [Fact]
    public void ReReadFails()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        ExtractWrite.BeforeRereadForTests = _ => File.Delete(path);

        var run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Contains("a.yaml: not rewritten (the write failed)", run.Out);
        Assert.Contains("The file couldn't be rewritten.", run.Out);
        Assert.Contains("a-password", Names(f));
    }

    private static (uint Gid, UnixFileMode Mode) Stat(string path) => UnixStat.Of(path)!.Value;

    private static uint[] Groups()
    {
        var psi = new ProcessStartInfo("id", "-G") { RedirectStandardOutput = true };
        using var p = Process.Start(psi)!;
        var text = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return [.. text.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(uint.Parse)];
    }

    private static void Chgrp(string path, uint gid)
    {
        using var p = Process.Start(new ProcessStartInfo("chgrp", [gid.ToString(System.Globalization.CultureInfo.InvariantCulture), path]))!;
        p.WaitForExit();
        Assert.Equal(0, p.ExitCode);
    }

    [SupplementaryGroupFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void GroupKept()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        var found = SupplementaryGroupFactAttribute.OtherGroup(Stat(path).Gid);
        Assert.True(found is not null, "the fact found a supplementary group, the row must too");
        var other = found.Value;
        Chgrp(path, other);

        Assert.Equal(0, f.Run("a.yaml").Exit);
        Assert.Equal(other, Stat(path).Gid);
    }

    [SetGidFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void SetGidModeKept()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        var mode = UnixFileMode.SetGroup | UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead
            | UnixFileMode.GroupExecute;
        File.SetUnixFileMode(path, mode);
        var gid = Stat(path).Gid;
        Assert.Equal(mode, Stat(path).Mode);
        Assert.Equal(0, f.Run("a.yaml").Exit);
        Assert.Equal((gid, mode), Stat(path));
    }

    [UnixFact]
    public void ModeKept()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        Assert.Equal(0, f.Run("a.yaml").Exit);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(path));
    }

    [UnixFact]
    public void GroupNotMember_AndGroupNameRedacted()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-groupname", "ingest", "grp");
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        UnixGroups.NameForTests = _ => "Zq9-groupname";
        using var seam = FakeReplaceCalls.Arm(new FakeReplaceCalls { OnFstat = (_, _) => (4242u, UnixFileMode.UserRead), OnFchown = () => 1 });

        var run = f.Run("a.yaml");
        var (jsonExit, raw, err) = f.Run("--json", "a.yaml");
        var report = JsonDocument.Parse(raw).RootElement;
        Assert.Equal(3, jsonExit);
        NoValue((jsonExit, raw, err), "group json", "Zq9-groupname");

        Assert.Equal(3, run.Exit);
        Assert.Contains("a.yaml: not rewritten (tswap can't set this file's group back to [REDACTED: grp], so it didn't rewrite it)", run.Out);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
        Assert.Equal(["a.yaml"], Directory.GetFiles(f.Root).Select(Path.GetFileName));
        Assert.Contains(report.GetProperty("notes").EnumerateArray(), n => n.GetProperty("code").GetString() == "group-not-kept" && !n.TryGetProperty("copies", out _));
        NoValue(run, "group", "Zq9-groupname");
    }

    [UnixFact]
    public void ModeDidntStick()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        // The first fstat is the real one; the second (after the chmod) reports a mode that didn't stick.
        using var seam = FakeReplaceCalls.Arm(new FakeReplaceCalls { OnFstat = (stream, n) => n == 1 ? ReplaceCalls.Real.Fstat(stream) : (0u, UnixFileMode.UserRead) });

        var run = f.Run("a.yaml");
        var (jsonExit, raw, err) = f.Run("--json", "a.yaml");
        var report = JsonDocument.Parse(raw).RootElement;

        Assert.Equal(3, run.Exit);
        Assert.Contains("a.yaml: not rewritten (tswap can't keep this file's mode, so it didn't rewrite it)", run.Out);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
        // PR #530 r1 (MiMo I6): mode-not-kept carries no copies, and I4 holds over the JSON.
        Assert.Contains(report.GetProperty("notes").EnumerateArray(), n => n.GetProperty("code").GetString() == "mode-not-kept" && !n.TryGetProperty("copies", out _));
        NoValue(run, "mode");
        Assert.Equal(3, jsonExit);
        NoValue((jsonExit, raw, err), "mode json");
    }

    [UnixFact]
    public void RenameFails_TargetGone_Unknown()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        var temp = path + ".000000000001.tmp";
        using var seam = FakeReplaceCalls.Arm(new FakeReplaceCalls { OnRename = () => { File.Move(path, path + ".gone"); return 5; } });

        var run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        // PR #530 r1 (MiMo I5, GLM M7): the whole line, both paths in order.
        Assert.Contains($"a.yaml: not rewritten (the replace failed and tswap couldn't tell which copy is where; it deleted nothing. Check {path} and {temp}.)\n",
            run.Out);
        Assert.True(File.Exists(temp), "the temporary file was deleted");
        Assert.Single(Directory.GetFiles(f.Root, "a.yaml.*.tmp"));
        // OutcomeNotes_Json: replace-unknown with the target and the temporary copy.
        foreach (var tmp in Directory.GetFiles(f.Root, "a.yaml.*"))
            File.Delete(tmp);
        File.WriteAllText(path, "password: Zq9-other-value\n");
        var (jsonExit, raw, err) = f.Run("--json", "a.yaml");
        Assert.Equal(3, jsonExit);
        NoValue((jsonExit, raw, err), "replace-unknown json", "Zq9-other-value");
        var note = Assert.Single(JsonDocument.Parse(raw).RootElement.GetProperty("notes").EnumerateArray(), n => n.GetProperty("code").GetString() == "replace-unknown");
        var copies = note.GetProperty("copies");
        Assert.Equal((path, path + ".000000000002.tmp"), (copies.GetProperty("target").GetString(), copies.GetProperty("temporary").GetString()));
        Assert.False(copies.TryGetProperty("backup", out _));
    }

    [UnixFact("the Unix rename seam; Windows' File.Replace rows are ReplaceUserFileTests'")]
    public void RenameFails_ThenRerun()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        using (FakeReplaceCalls.Arm(new FakeReplaceCalls { OnRename = () => 5 }))
        {
            var run = f.Run("a.yaml");
            Assert.Equal(3, run.Exit);
            Assert.Contains("a.yaml: not rewritten (the write failed)", run.Out);
        }
        var again = Json(f, "a.yaml");
        Assert.Equal("vault", ScanFixture.Items(again)[0].GetProperty("reused").GetString());
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(path));
    }

    [Fact]
    public void Replace_1177_ReportNamesEveryCopy()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        FakeReplaceCalls Calls() => new()
        {
            WindowsPath = true,
            OnReplace = (_, target, backup) =>
            {
                File.Move(target, backup);
                throw new IOException("1177", unchecked((int)0x80070499));
            },
        };
        var (temp, backup) = (path + ".000000000001.tmp", path + ".000000000002.tmp");

        // PR #530 r1 (MiMo I5, GLM M7): the whole text line, every copy named in order.
        using (FakeReplaceCalls.Arm(Calls()))
        {
            var run = f.Run("a.yaml");
            Assert.Equal(3, run.Exit);
            Assert.Contains($"a.yaml: not rewritten (Windows couldn't finish replacing it: the original is now {backup} and the rewritten copy {temp}. " +
                $"Rename {backup} back to {path}; tswap deleted neither.)\n", run.Out);
            Assert.True(File.Exists(backup) && File.Exists(temp) && !File.Exists(path), "a copy was deleted");
            NoValue(run, "1177");
        }
        File.Delete(temp);
        File.Move(backup, path);

        using (FakeReplaceCalls.Arm(Calls()))
        {
            var (jsonExit, raw, err) = f.Run("--json", "a.yaml");
            Assert.Equal(3, jsonExit);
            NoValue((jsonExit, raw, err), "1177 json");
            var note = Assert.Single(JsonDocument.Parse(raw).RootElement.GetProperty("notes").EnumerateArray(),
                n => n.GetProperty("code").GetString() == "original-at-backup");
            var copies = note.GetProperty("copies");
            Assert.Equal((path, temp, backup), (copies.GetProperty("target").GetString(), copies.GetProperty("temporary").GetString(),
                copies.GetProperty("backup").GetString()));
            Assert.True(File.Exists(backup) && File.Exists(temp) && !File.Exists(path), "a copy was deleted");
        }
    }

    [Fact]
    public void Replace_BackupLeft_Exit3()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        using var seam = FakeReplaceCalls.Arm(new FakeReplaceCalls { WindowsPath = true, OnDelete = p => p.EndsWith(".tmp", StringComparison.Ordinal) ? false : null });

        var run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Contains("a.yaml: rewritten, but tswap couldn't delete ", run.Out);
        Assert.Contains(", which still holds the original with its secrets: delete it.", run.Out);
        // OutcomeNotes_Json: the backup-left note with the target and the backup; I4 over it.
        File.WriteAllText(Path.Combine(f.Root, "a.yaml"), "password: " + Pw + "\n");
        var (jsonExit, raw, err) = f.Run("--json", "a.yaml");
        Assert.Equal(3, jsonExit);
        NoValue((jsonExit, raw, err), "backup-left json");
        var note = Assert.Single(JsonDocument.Parse(raw).RootElement.GetProperty("notes").EnumerateArray(), n => n.GetProperty("code").GetString() == "backup-left");
        Assert.True(note.GetProperty("copies").TryGetProperty("backup", out _) && note.GetProperty("copies").TryGetProperty("target", out _));
    }

    [Fact]
    public void TemporaryNotDeleted()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        // PR #530 r2 (Windows CI): one seam per run, so each run names its copies from 000000000001 (a Windows replace
        // names two, the temporary and the backup; a Unix one names the temporary only).
        static FakeReplaceCalls Calls() => OperatingSystem.IsWindows()
            ? new FakeReplaceCalls { OnReplace = (_, _, _) => throw new IOException("x"), OnDelete = p => p.EndsWith(".tmp", StringComparison.Ordinal) ? false : null }
            : new FakeReplaceCalls { OnRename = () => 5, OnDelete = p => p.EndsWith(".tmp", StringComparison.Ordinal) ? false : null };
        var path = Path.Combine(f.Root, "a.yaml");
        var temp = path + ".000000000001.tmp";

        (int Exit, string Out, string Err) run;
        using (FakeReplaceCalls.Arm(Calls()))
            run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        // PR #530 r1 (MiMo M7): the write failed (the outcome), and the line names the temporary copy left.
        Assert.Contains("a.yaml: not rewritten (the write failed)\n", run.Out);
        Assert.Contains($"a.yaml: tswap couldn't delete its temporary copy {temp}, which holds this file's values left in place: delete it by hand.\n",
            run.Out);
        Assert.True(File.Exists(temp), "the temporary copy is gone");

        File.Delete(temp);
        (int Exit, string Out, string Err) json;
        using (FakeReplaceCalls.Arm(Calls()))
            json = f.Run("--json", "a.yaml");
        Assert.Equal(3, json.Exit);
        NoValue(json, "temporary-left json");
        var note = Assert.Single(JsonDocument.Parse(json.Out).RootElement.GetProperty("notes").EnumerateArray(),
            n => n.GetProperty("code").GetString() == "temporary-left");
        Assert.Equal(temp, note.GetProperty("copies").GetProperty("temporary").GetString());
    }

    [Fact]
    public void RewrittenBytesZeroed()
    {
        foreach (var row in new[] { "success", "failure", "cancel" })
        {
            using var f = new ScanFixture();
            f.Write("a.yaml", "password: " + Pw + "\n");
            var seen = new List<byte[]>();
            ExtractWrite.WriteObserverForTests = (_, bytes) =>
            {
                seen.Add(bytes);
                if (row == "cancel")
                    throw new OperationCanceledException();
            };
            using var seam = row == "failure" ? FakeReplaceCalls.Arm(OperatingSystem.IsWindows()
                ? new FakeReplaceCalls { OnReplace = (_, _, _) => throw new IOException("x") } : new FakeReplaceCalls { OnRename = () => 5 }) : null;

            var run = f.Run("a.yaml");

            Assert.True(row == "success" ? run.Exit == 0 : run.Exit == 3, $"{row}: exit {run.Exit}");
            var bytes = Assert.Single(seen);
            Assert.True(bytes.Length > 0 && bytes.All(b => b == 0), $"{row}: the rewritten bytes weren't zeroed");
            ExtractWrite.WriteObserverForTests = null;
        }
    }

    [Fact]
    public void CrashTemporaryText()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "x: 1\n");
        f.Write("a.yaml.0123456789AB.tmp", "password: " + Pw + "\n");

        var run = f.Run("--dry-run", ".");

        Assert.Contains("a.yaml.0123456789AB.tmp: not read (a temporary file a crashed tswap write left; it may hold a file's original plaintext secrets: check it, then delete it by hand)", run.Out);
        NoValue(run, "crash");
    }

    /// <summary>The real file facts, with a fixed file ID for every file (two files that are not one).</summary>
    private sealed class SameId : IExtractFileFacts
    {
        private readonly IExtractFileFacts _real = ExtractFileFacts.Instance;
        public long? LinkCount(string path) => _real.LinkCount(path);
        public uint? Owner(string path) => _real.Owner(path);
        public uint EffectiveUid => _real.EffectiveUid;
        public UnixFileMode? Mode(string path) => _real.Mode(path);
        public bool IsReadOnlyAttribute(string path) => _real.IsReadOnlyAttribute(path);
        public bool IsLink(string path) => _real.IsLink(path);
        public ExtractEntryType? EntryType(string path) => _real.EntryType(path);
        public string? RealPath(string path) => _real.RealPath(path);
        public Stream OpenRead(string path) => _real.OpenRead(path);
        public (ulong Volume, ulong Index)? FileId(string path) => (1, 1);
    }

    [Fact]
    public void SameFileIdOtherPath()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: Zq9-first\n");
        f.Write("b.yaml", "password: Zq9-second\n");
        ExtractCommand.FileFactsForTests = new SameId();

        var report = Json(f, "--dry-run", "a.yaml", "b.yaml");

        Assert.Equal(2, ScanFixture.Items(report).Count);
    }

    [CaseInsensitiveFact]
    public void CaseSpellings_PlannedOnce()
    {
        using var f = new ScanFixture();
        f.Write("values.yaml", "password: " + Pw + "\n");
        Assert.True(File.Exists(Path.Combine(f.Root, "Values.yaml")), "both spellings name the file");

        var run = f.Run("values.yaml", "Values.yaml");

        Assert.Equal(0, run.Exit);
        Assert.Single(Directory.GetFiles(f.Root, "*.yaml"));
        Assert.Contains("Summary: 1 converted", run.Out);
    }

    [Fact]
    public void RawHit_OnATokenWithAnItem()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("...", "ingest", "dots");
        f.Write("a.yaml", "password: !!str hunter2-long\n...\n");

        var report = Json(f, "--dry-run", "a.yaml");

        var items = ScanFixture.Items(report);
        Assert.Equal(2, items.Count);
        Assert.All(items, i => Assert.Equal(1, i.GetProperty("line").GetInt32()));
        Assert.Equal(["position", "elsewhere"], items.Select(i => i.GetProperty("reason").GetString()));
    }

    [Fact]
    public void RawHit_OnItsOwnConversion()
    {
        using var f = new ScanFixture();
        // The stored value spans the converted value and what follows it; the raw hit maps to the converted token itself.
        f.Machine.Ok("hunter2-long\n", "ingest", "pw");
        f.Write("a.yaml", "password: hunter2-long\n");

        var report = Json(f, "--dry-run", "a.yaml");

        Assert.Single(ScanFixture.Items(report));
    }

    [UnixFact]
    public void WritesTheRealPath()
    {
        using var f = new ScanFixture();
        var real = f.Write(Path.Combine("real", "a.yaml"), "password: " + Pw + "\n");
        Directory.CreateSymbolicLink(Path.Combine(f.Root, "link"), Path.Combine(f.Root, "real"));

        var run = f.Run(Path.Combine("link", "a.yaml"));

        Assert.Equal(0, run.Exit);
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(real));
        Assert.True(new FileInfo(Path.Combine(f.Root, "link")).LinkTarget is not null, "the link was replaced");
    }

    private sealed class ThrowingOut : TextWriter
    {
        public override Encoding Encoding => Encoding.UTF8;
        public override void Write(char value) => throw new IOException("closed pipe");
        public override void Write(string? value) => throw new IOException("closed pipe");
        public override void WriteLine(string? value) => throw new IOException("closed pipe");
    }

    private sealed class BrokenStdout(FakeConsole inner) : IConsole
    {
        public TextWriter Out { get; } = new ThrowingOut();
        public TextWriter Error => inner.Error;
        public TextReader In => inner.In;
        public bool IsInputRedirected => inner.IsInputRedirected;
        public bool IsOutputRedirected => inner.IsOutputRedirected;
        public string? ReadLine() => inner.ReadLine();
        public string ReadPassword(TextWriter? echo = null) => inner.ReadPassword(echo);
        public string? ReadLineWithoutEcho() => inner.ReadLineWithoutEcho();
        public void ResetColor() => inner.ResetColor();
        public void SetForeground(ConsoleColor colour) => inner.SetForeground(colour);
    }

    /// <summary>A console whose stderr throws once <see cref="Closed"/>.</summary>
    private sealed class StderrClosedAfterCommit(FakeConsole inner, string file) : IConsole
    {
        public bool Closed { get; set; }
        /// <summary>The file's text when stderr was first used after closing.</summary>
        public string? FileAtFirstUse { get; private set; }
        public TextWriter Out => inner.Out;
        public TextWriter Error
        {
            get
            {
                if (!Closed)
                    return inner.Error;
                FileAtFirstUse ??= File.ReadAllText(file);
                return new ThrowingOut();
            }
        }
        public TextReader In => inner.In;
        public bool IsInputRedirected => inner.IsInputRedirected;
        public bool IsOutputRedirected => inner.IsOutputRedirected;
        public string? ReadLine() => inner.ReadLine();
        public string ReadPassword(TextWriter? echo = null) => inner.ReadPassword(echo);
        public string? ReadLineWithoutEcho() => inner.ReadLineWithoutEcho();
        public void ResetColor() => inner.ResetColor();
        public void SetForeground(ConsoleColor colour) => inner.SetForeground(colour);
    }

    [Fact]
    public void StdoutFails_AfterCommit()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        using var seam = new RulesSeams(RulesSeams.Fake(f.Rules, f.Platform), f.Calls);
        var console = new FakeConsole("");
        string[] args = ["extract", "a.yaml"];
        var exit = CliRunner.Run(f.Machine.Context(console, args) with { Console = new BrokenStdout(console), ElevationLookup = () => false }, args);

        Assert.Equal(3, exit);
        Assert.Contains(ExtractWrite.PartialLine(1, 1, 1), console.ErrorText.ReplaceLineEndings("\n"));
        Assert.DoesNotContain("nothing was changed", console.ErrorText);
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(path));
    }

    /// <summary>#532: stderr closed after the commit: the held notice can't be shown, but the file is still rewritten.</summary>
    [Fact]
    public void StderrFails_AfterCommit_TheFilesAreStillWritten()
    {
        using var f = new ScanFixture();
        ExtractVaultTests.SetAsideOn(f, "db-pass", aside: "hunter2-aside", current: "hunter2-current"); // a notice to flush
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        using var seam = new RulesSeams(RulesSeams.Fake(f.Rules, f.Platform), f.Calls);
        var console = new FakeConsole("");
        var broken = new StderrClosedAfterCommit(console, path);
        string[] args = ["extract", "a.yaml"];
        int exit;
        using (FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { AfterCommit = () => broken.Closed = true }))
            exit = CliRunner.Run(f.Machine.Context(console, args) with { Console = broken, ElevationLookup = () => false }, args);

        Assert.Equal("password: " + Pw + "\n", broken.FileAtFirstUse); // the flush failed, before any file was written
        Assert.Equal(3, exit);
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(path));
        Assert.Contains("password -> a-password (new)", console.OutText);
    }

    [Fact]
    public void SecondRenderFails_AfterCommit()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        ReportTemplates.RenderFaultForTests = n => { if (n == 2) throw new InvalidOperationException("render"); };

        var run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Contains(ExtractWrite.PartialLine(1, 1, 1), run.Err);
        Assert.Contains("  ✓ line 1  password -> a-password (new)\n", run.Out);
        NoValue(run, "second render");
    }

    [Fact]
    public void SecondRenderFails_AfterAFailedWrite()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        ReportTemplates.RenderFaultForTests = n => { if (n == 2) throw new InvalidOperationException("render"); };
        using var seam = FakeReplaceCalls.Arm(OperatingSystem.IsWindows()
            ? new FakeReplaceCalls { OnReplace = (_, _, _) => throw new IOException("x") } : new FakeReplaceCalls { OnRename = () => 5 });

        var run = f.Run("a.yaml");

        Assert.Equal((3, ""), (run.Exit, run.Out));
        Assert.Contains(ExtractWrite.PartialLine(1, 0, 1), run.Err);
    }

    [Fact]
    public void SecondRenderFails_AfterAChangedFile()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        ReportTemplates.RenderFaultForTests = n => { if (n == 2) throw new InvalidOperationException("render"); };
        ExtractWrite.BeforeRereadForTests = _ => File.AppendAllText(path, "other: 1\n");

        var run = f.Run("a.yaml");

        Assert.Equal((3, ""), (run.Exit, run.Out));
        Assert.Contains(ExtractWrite.PartialLine(1, 0, 1), run.Err);
    }

    [Fact]
    public void CancelAfterCommit()
    {
        using var f = new ScanFixture();
        var a = f.Write("a.yaml", "password: Zq9-first\n");
        var b = f.Write("b.yaml", "password: Zq9-second\n");
        ExtractWrite.WriteObserverForTests = (_, _) => throw new OperationCanceledException();

        var run = f.Run("a.yaml", "b.yaml");

        Assert.Equal((3, ""), (run.Exit, run.Out));
        Assert.Contains(ExtractWrite.PartialLine(2, 0, 2), run.Err);
        Assert.Equal("password: Zq9-first\n", File.ReadAllText(a));
        Assert.Equal("password: Zq9-second\n", File.ReadAllText(b));
    }

    [Fact]
    public void FailureAfterFirstWrite()
    {
        using var f = new ScanFixture();
        var a = f.Write("a.yaml", "password: Zq9-first\n");
        var b = f.Write("b.yaml", "password: Zq9-second\n");
        ExtractWrite.WriteObserverForTests = (path, _) =>
        {
            if (Path.GetFileName(path) == "b.yaml")
                throw new InvalidOperationException("second");
        };

        var run = f.Run("a.yaml", "b.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(a));
        Assert.Equal("password: Zq9-second\n", File.ReadAllText(b));
        Assert.Contains("b.yaml: not rewritten (the write failed)", run.Out);
        Assert.Contains("Summary: 1 converted", run.Out);
    }

    [Fact]
    public void PreviousAndCurrent_OneRun()
    {
        foreach (var swapped in new[] { false, true })
        {
            using var f = new ScanFixture();
            f.Machine.Ok("1234", "ingest", "s");
            f.Machine.Ok("abcd", "ingest", "--rotate", "s");
            var text = swapped ? "token: abcd\npassword: 1234\n" : "password: 1234\ntoken: abcd\n";
            for (var pass = 0; pass < 2; pass++)
            {
                f.Write("a.yaml", text);
                var report = Json(f, "a.yaml");
                var byKey = ScanFixture.Items(report).ToDictionary(i => i.GetProperty("keyPath").GetString()!,
                    i => (i.GetProperty("action").GetString(), i.TryGetProperty("reason", out var r) ? r.GetString() : null));
                Assert.True(byKey["token"] == ("converted", null), $"swapped {swapped} pass {pass}: token {byKey["token"]}");
                // PR #530 r1 (MiMo M9): the current value's occurrence names s, with :plain.
                var token = ScanFixture.Items(report).Single(i => i.GetProperty("keyPath").GetString() == "token");
                Assert.Equal(("s", "vault"), (token.GetProperty("name").GetString(), token.GetProperty("reused").GetString()));
                Assert.Contains("token: \"\"  # tswap: s:plain\n", File.ReadAllText(Path.Combine(f.Root, "a.yaml")));
                Assert.True(byKey["password"] == ("left-in-place", "type-conflict"), $"swapped {swapped} pass {pass}: password {byKey["password"]}");
                Assert.Contains("str/str", f.Machine.Ok("", "field", "show", "s"));
            }
        }
    }

    [Fact]
    public void StageFails_Text()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        using var seam = FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnSetValue = () => new IOException("x") });

        var run = f.Run("a.yaml");

        Assert.Equal((1, ""), (run.Exit, run.Out));
        Assert.Contains(ExtractWrite.VaultStageFailed, run.Err);
        Assert.DoesNotContain("a-password", Names(f));
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [Fact]
    public void WriterRefusal_PassesThrough()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-in-text", "ingest", "other");
        f.Write("a.yaml", "password: " + Pw + "\n");
        using var seam = FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnCommit = () => new TswapException("The vault changed on disk (Zq9-in-text).") });

        var run = f.Run("a.yaml");

        Assert.Equal(1, run.Exit);
        var err = run.Err;
        var own = err.IndexOf("The vault changed on disk ([REDACTED: other]).", StringComparison.Ordinal);
        Assert.True(own >= 0, "the writer's text, redacted");
        Assert.True(err.IndexOf(ExtractWrite.VaultWriteFailed, StringComparison.Ordinal) > own, "then VaultWriteFailed");
        NoValue(run, "writer refusal", "Zq9-in-text");
    }

    [Fact]
    public void VaultWriteFailed_Text()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        using (FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnCommit = () => new IOException("disk") }))
        {
            var run = f.Run("a.yaml");
            Assert.Equal((1, ""), (run.Exit, run.Out));
            Assert.Contains(ExtractWrite.VaultWriteFailed, run.Err);
            Assert.DoesNotContain("nothing was changed", run.Err);
            Assert.DoesNotContain("disk", run.Err);
            Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
        }
        // VaultWriteFails: a rerun then converts.
        Assert.Equal(0, f.Run("a.yaml").Exit);
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(path));
    }

    [Fact]
    public void CancelInCommit()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        using var seam = FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnCommit = () => new OperationCanceledException() });

        var run = f.Run("a.yaml");

        Assert.Equal(1, run.Exit);
        Assert.Contains(ExtractWrite.VaultWriteFailed, run.Err);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [Fact]
    public void CommitFailsPartWay()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: Zq9-first\ntoken: Zq9-second\n");
        // The commit writes (the records are on disk) and then throws: exit 1, no file written.
        using (FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { AfterCommit = () => throw new IOException("after") }))
        {
            var run = f.Run("a.yaml");
            Assert.Equal(1, run.Exit);
            Assert.Equal("password: Zq9-first\ntoken: Zq9-second\n", File.ReadAllText(path));
        }
        var report = Json(f, "a.yaml");
        Assert.All(ScanFixture.Items(report), i => Assert.Equal("vault", i.GetProperty("reused").GetString()));
        Assert.Equal(0, f.Run("a.yaml").Exit);
    }

    [Fact]
    public void DisposeThrows_AfterCommit()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        using var seam = FakeVaultWriter.Arm(w => new FakeVaultWriter(w) { OnDispose = () => new IOException("dispose") });

        var run = f.Run("a.yaml");

        Assert.Equal((3, ""), (run.Exit, run.Out));
        Assert.Contains(ExtractWrite.PartialLine(1, 0, 1), run.Err);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [Fact]
    public void ConcurrentFieldChange()
    {
        using var f = new ScanFixture();
        f.Machine.Ok(Pw, "ingest", "s");
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        ExtractWrite.BeforeOpenForTests = () => f.Machine.Ok("", "field", "set", "s", "consumers=x");

        var run = f.Run("a.yaml");

        Assert.Equal((1, ""), (run.Exit, run.Out));
        Assert.Contains("The vault changed while extract ran ('s'); nothing was written. Run extract again.", run.Err);
        Assert.Contains("consumers = \"x\"", f.Machine.Ok("", "field", "show", "s"));
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [Fact]
    public void NameAppeared()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        ExtractWrite.BeforeOpenForTests = () => f.Machine.Ok("Zq9-appeared", "ingest", "a-password");

        var run = f.Run("a.yaml");

        Assert.Equal(1, run.Exit);
        Assert.Contains("The vault changed while extract ran ('a-password'); nothing was written. Run extract again.", run.Err);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [Fact]
    public void ReusedDeleted_InWindow()
    {
        using var f = new ScanFixture();
        f.Machine.Ok(Pw, "ingest", "s");
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        ExtractWrite.BeforeOpenForTests = () => f.Machine.Ok("", "delete", "s");

        var run = f.Run("a.yaml");

        Assert.Equal(1, run.Exit);
        Assert.Contains("The vault changed while extract ran ('s')", run.Err);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [Fact]
    public void DeletedName_RealRun()
    {
        using var f = new ScanFixture();
        f.Machine.Ok("Zq9-old-value", "ingest", "a-password");
        f.Machine.Ok("", "delete", "a-password");
        var path = f.Write("a.yaml", "password: x\n");

        Assert.Equal(0, f.Run("a.yaml").Exit);
        Assert.Equal("x", f.Machine.Get("a-password"));
        Assert.Equal("password: \"\"  # tswap: a-password:plain\n", File.ReadAllText(path));
        Assert.Equal(0, f.Run("a.yaml").Exit);
    }

    [Fact]
    public void TwoRunsAtOnce()
    {
        using var f = new ScanFixture();
        // Both runs plan the same new name (one prefix); the second commits first, inside the first's window.
        f.Write("a.yaml", "password: Zq9-mine\n");
        f.Write("b.yaml", "password: Zq9-theirs\n");
        (int Exit, string Out, string Err)? other = null;
        using var seam = FakeVaultWriter.Arm(w => new FakeVaultWriter(w)
        {
            BeforeCommit = _ =>
            {
                if (other is not null)
                    return;
                ExtractWrite.WriterForTests = null;
                other = f.Run("--prefix", "p", "b.yaml");
            },
        });

        var run = f.Run("--prefix", "p", "a.yaml");

        Assert.Equal(0, other!.Value.Exit);
        Assert.Equal(1, run.Exit);
        Assert.Contains(ExtractWrite.VaultWriteFailed, run.Err);
        Assert.Equal("password: Zq9-mine\n", Read(f, "a.yaml"));
        Assert.Equal("Zq9-theirs", f.Machine.Get("p-password"));
    }

    [Fact]
    public void Exit3_LeftInPlace()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: |\n  " + Pw + "\n");

        var run = f.Run("a.yaml");

        Assert.Equal(3, run.Exit);
        Assert.Equal("password: |\n  " + Pw + "\n", File.ReadAllText(path));
        Assert.Contains("a-password", Names(f));
    }

    [Fact]
    public void DryRun_SameExit()
    {
        foreach (var text in new[] { "password: " + Pw + "\n", "password: |\n  " + Pw + "\n", "note: aB3dE6gH9jK2mN5pQ8rS\n", "password: 1,000\n" })
        {
            using var f = new ScanFixture();
            var path = f.Write("a.yaml", text);
            var dry = f.Run("--dry-run", "a.yaml");
            Assert.Equal(text, File.ReadAllText(path));
            var real = f.Run("a.yaml");
            Assert.True(dry.Exit == real.Exit, $"dry run exit {dry.Exit}, real run {real.Exit}");
        }
    }

    [Fact]
    public void NoBackup()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        Assert.Equal(0, f.Run("a.yaml").Exit);
        Assert.Equal(["a.yaml"], Directory.GetFiles(f.Root).Select(Path.GetFileName));
    }

    [Fact]
    public void CrashTemporary()
    {
        using var f = new ScanFixture();
        f.Write("values.yaml", "x: 1\n");
        f.Write("values.yaml.0123456789AB.tmp", "x: 1\n");
        var report = Json(f, "--dry-run", ".");
        Assert.Contains(report.GetProperty("files").EnumerateArray(), x => x.TryGetProperty("reason", out var r) && r.GetString() == "crash-temporary");
    }

    [Fact]
    public void GitWarning()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        Assert.Contains(ReportTemplates.GitWarning, f.Run("a.yaml").Out);
        using var g = new ScanFixture();
        Directory.Delete(Path.Combine(g.Root, ".git"));
        g.Write("a.yaml", "password: " + Pw + "\n");
        Assert.DoesNotContain(ReportTemplates.GitWarning, g.Run("a.yaml").Out);
    }

    [Fact]
    public void JsonDryRunFalse()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        Assert.False(Json(f, "a.yaml").GetProperty("dryRun").GetBoolean());
    }

    [Fact]
    public void Who_LabelIsExtract()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", "password: " + Pw + "\n");
        Assert.Equal(0, f.Run("a.yaml").Exit);
        Assert.Contains("by extract)", f.Machine.Ok("", "field", "show", "a-password", "--history"));
    }

    [Fact]
    public void Caps_AtStaging()
    {
        using var f = new ScanFixture();
        f.Machine.Ok(Pw, "ingest", "s");
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        // The record gains fields between the plan and the stage: the planning window refuses.
        ExtractWrite.BeforeOpenForTests = () => f.Machine.Ok("", "field", "set", "s", "note=late");

        var run = f.Run("a.yaml");

        Assert.Equal(1, run.Exit);
        Assert.Contains("The vault changed while extract ran ('s'); nothing was written. Run extract again.", run.Err);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [WindowsFact]
    public void HardLink_NotRead()
    {
        using var f = new ScanFixture();
        var path = f.Write("a.yaml", "password: " + Pw + "\n");
        CreateHardLink(Path.Combine(f.Root, "b.txt"), path, 0);

        var run = f.Run("a.yaml");

        Assert.Equal(2, run.Exit);
        Assert.Contains("a.yaml: not read (it has more than one hard link)", run.Out);
        Assert.Equal("password: " + Pw + "\n", File.ReadAllText(path));
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateHardLink(string newName, string existing, nint security);
}

/// <summary>
/// PR #530 r1 (MiMo M8): a Unix fact that needs a supplementary group of this user; skipped, with the reason, otherwise. The
/// probe runs once (Lazy), and a probe that can't run skips the row with its reason.
/// </summary>
public sealed class SupplementaryGroupFactAttribute : FactAttribute
{
    private static readonly Lazy<string?> Reason = new(() =>
    {
        if (OperatingSystem.IsWindows())
            return "Unix only (groups)";
        var primary = Id("-g");
        if (primary is not [var gid])
            return "'id -g' couldn't be read";
        return OtherGroup(gid) is null ? "this user belongs to no supplementary group" : null;
    });

    public SupplementaryGroupFactAttribute() => Skip = Reason.Value;

    /// <summary>One of this user's groups other than <paramref name="not"/> (gid 0 included), or null when there is none.</summary>
    public static uint? OtherGroup(uint not)
    {
        foreach (var gid in Id("-G") ?? [])
            if (gid != not)
                return gid;
        return null;
    }

    private static uint[]? Id(string flag)
    {
        try
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("id", flag) { RedirectStandardOutput = true });
            if (p is null)
                return null;
            var text = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return [.. text.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(t => uint.Parse(t, System.Globalization.CultureInfo.InvariantCulture))];
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or FormatException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

/// <summary>
/// PR #530 r1 (MiMo M8): a Unix fact that needs a set-gid bit to stick on a file this user owns; skipped, with the reason,
/// otherwise. The probe runs once (Lazy); one that can't run skips with its reason.
/// </summary>
public sealed class SetGidFactAttribute : FactAttribute
{
    private static readonly Lazy<string?> Reason = new(Probe);

    public SetGidFactAttribute() => Skip = Reason.Value;

    private static string? Probe()
    {
        if (OperatingSystem.IsWindows())
            return "Unix only (modes)";
        var path = Path.Combine(Path.GetTempPath(), "tswap-setgid-" + Guid.NewGuid().ToString("N"));
        try
        {
            File.WriteAllText(path, "x");
            var mode = UnixFileMode.SetGroup | UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
            File.SetUnixFileMode(path, mode);
            return File.GetUnixFileMode(path) == mode ? null : "this file system drops set-gid for this user";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "the set-gid probe couldn't run: " + ex.GetType().Name;
        }
        finally
        {
            try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }
}

/// <summary>
/// PR #530 r1 (MiMo M8): a fact that needs a case-insensitive temporary folder (Windows' NTFS, macOS's default APFS). The
/// probe runs once (Lazy); one that can't run skips with its reason.
/// </summary>
public sealed class CaseInsensitiveFactAttribute : FactAttribute
{
    private static readonly Lazy<string?> Reason = new(Probe);

    public CaseInsensitiveFactAttribute() => Skip = Reason.Value;

    private static string? Probe()
    {
        DirectoryInfo? dir = null;
        try
        {
            dir = Directory.CreateTempSubdirectory("tswap-case-");
            File.WriteAllText(Path.Combine(dir.FullName, "a.yaml"), "x");
            return File.Exists(Path.Combine(dir.FullName, "A.yaml")) ? null : "the temporary folder is case-sensitive";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "the case probe couldn't run: " + ex.GetType().Name;
        }
        finally
        {
            try { dir?.Delete(true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }
}
