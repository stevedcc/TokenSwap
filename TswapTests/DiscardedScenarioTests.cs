using System.Text;
using System.Text.Json;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.DiscardedFleet;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 5: multi-machine scenarios for <c>restore --discarded</c>, <c>conflicts</c> and
/// <c>{{name:discarded}}</c>; the newer-format, unreadable and format 2 arrangements <c>conflicts</c> must not call
/// "none"; ruling R23's fold warning on the entry commands; and the absence sweep. Values are inert markers.
/// </summary>
public sealed class DiscardedScenarioTests : IDisposable
{
    private readonly DiscardedFleet _f = new();

    public void Dispose() => _f.Dispose();

    private FleetMachine A => _f.A;
    private FleetMachine B => _f.B;

    private static string Lf(string text) => text.ReplaceLineEndings("\n");

    private static int Count(string text, string part) => text.Split(part).Length - 1;

    private void Folded(string name = X)
    {
        _f.Conflict(name);
        _f.FoldOnB(name);
    }

    private byte[] Origin(FleetMachine machine) => Convert.FromBase64String(machine.Config.OriginId!);

    /// <summary>An entry of <paramref name="name"/> holding <paramref name="value"/>, sealed for its record.</summary>
    private DiscardedValue Entry(string name, Stamp version, string value)
    {
        var id = FilenameHasher.ComputeRecordId(RecordKeyDerivation.DeriveNamesKey(_f.Key), name);
        return new DiscardedValue(version, null, [], RecordVaultTestSupport.Fingerprints(_f.Key, Encoding.UTF8.GetBytes(value)),
            SecretRecordCodec.SealValue(id, version, Encoding.UTF8.GetBytes(value), _f.Key));
    }

    // ── restore --discarded ─────────────────────────────────────────────────────────

    [Fact]
    public void RestoreDiscarded_TheIssuesCase_PutsItBack_PreviousIsTheReplacedValue_NoEntry_NoWarningOnB()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();

        var (exit, stdout, stderr) = A.Run("", "restore", X, "--discarded");

        Assert.True(exit == 0, stderr);
        Assert.Equal(
            $"\n✓ Secret '{X}' restored to the value machine {Short(A)} wrote at {ConflictsTime(entry.Version)}, which a merge had set aside " +
            "(a new version; the value it replaced is now the previous one).\n  Remember to update the external system that uses it.\n",
            Lf(stdout));
        Assert.Equal("from-a", A.Get(X));
        Assert.Empty(_f.LineageOf(X).Discarded);
        var previous = _f.Run(B, "tool", $"{{{{{X}:previous}}}}");
        Assert.Equal(["tool", "from-b"], _f.Pty.Argv!);
        Assert.DoesNotContain("⚠", previous.Err + B.Run("", "get", X).Err);
    }

    private static string ConflictsTime(Stamp stamp) =>
        Hlc.ToDisplayDate(stamp.Hlc.PhysicalMs).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);

    [Theory]
    [InlineData("--stamp 1.2@abcdef01")]
    [InlineData("--discarded --discarded")]
    [InlineData("--discarded --stamp")]
    [InlineData("--bogus")]
    [InlineData("--discarded --stamp --discarded")]
    public void RestoreDiscarded_UsageErrors_GiveTheUsageLineAsItWas_NothingWritten(string options)
    {
        Folded();
        var before = _f.Snapshot();

        var (exit, stdout, stderr) = A.Run("", ["restore", X, .. options.Split(' ')]);

        Assert.Equal(1, exit);
        Assert.Equal("", stdout);
        Assert.Equal("\n❌ Error: Usage: sudo tswap restore <name>\n", Lf(stderr));
        AssertUnchanged(before, _f.Snapshot());
    }

    /// <summary>Code review t5r1 (GLM Minor 3, MiMo Minor 4): the accepted forms start with NAME; a flag before it is a usage error.</summary>
    [Theory]
    [InlineData("--discarded x")]
    [InlineData("--stamp 1.2@abcdef01 x --discarded")]
    public void RestoreDiscarded_AFlagBeforeTheName_IsAUsageError(string args)
    {
        Folded();
        var before = _f.Snapshot();

        var (exit, _, stderr) = A.Run("", ["restore", .. args.Split(' ')]);

        Assert.Equal(1, exit);
        Assert.Equal("\n❌ Error: Usage: sudo tswap restore <name>\n", Lf(stderr));
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void RestoreDiscarded_TheStampBeforeTheFlag_IsAccepted()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();

        var (exit, _, stderr) = A.Run("", "restore", X, "--stamp", entry.Version.ToString(), "--discarded");

        Assert.True(exit == 0, stderr);
        Assert.Equal("from-a", A.Get(X));
    }

    [Fact]
    public void RestoreDiscarded_ThenBurn_ThenRestore_TheDiscardedValueIsBurnedAndKeptAsThePrevious()
    {
        Folded();
        A.Ok("", "restore", X, "--discarded");
        A.Ok("", "burn", X, "seen");

        A.Ok("", "restore", X);

        Assert.Equal("from-b", A.Get(X));
        var run = _f.Run(A, "tool", $"{{{{{X}:previous}}}}");
        Assert.Equal(["tool", "from-a"], _f.Pty.Argv!);
        Assert.Contains($"Warning: '{X}:previous' is a burned value", run.Err);
    }

    [Fact]
    public void RestoreDiscarded_OnATombstone_SaysTheSecretIsBack()
    {
        _f.Conflict();
        var aBytes = File.ReadAllBytes(_f.Path(X) + Copy);
        File.Delete(_f.Path(X) + Copy);
        _f.SetNow(B, T0.AddSeconds(30));
        B.Ok("", "delete", X);
        File.WriteAllBytes(_f.Path(X) + Copy, aBytes);

        var (exit, stdout, stderr) = A.Run("", "restore", X, "--discarded");

        Assert.True(exit == 0, stderr);
        Assert.Contains("which a merge had set aside (the secret is back).", stdout);
        Assert.Equal("from-a", A.Get(X));
    }

    // ── scenarios ───────────────────────────────────────────────────────────────────

    [Fact]
    public void ARotatesAgainBeforeItsFolderMerges_BRotates_FullSync_BothOfAsValuesAreEntries_OnBothMachines()
    {
        // A and B rotate from v0; B folds A's value in (an entry).
        _f.Conflict();
        var aFirst = File.ReadAllBytes(_f.Path(X) + Copy);
        _f.FoldOnB();
        var bMain = File.ReadAllBytes(_f.Path(X));
        // A, holding only its own file (its folder never merged), rotates again.
        File.WriteAllBytes(_f.Path(X), aFirst);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("from-a2", "ingest", "--rotate", X);
        var aSecond = File.ReadAllBytes(_f.Path(X));
        File.WriteAllBytes(_f.Path(X), bMain);
        _f.SetNow(B, T0.AddMinutes(3));
        B.Ok("from-b2", "ingest", "--rotate", X);
        File.WriteAllBytes(_f.Path(X) + Copy, aSecond);

        foreach (var machine in new[] { A, B })
        {
            var json = machine.Run("", "conflicts", X, "--json");
            using var doc = JsonDocument.Parse(json.Out);
            var discarded = doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded");
            Assert.Equal(2, discarded.GetArrayLength());
            Assert.All(discarded.EnumerateArray(), d => Assert.Equal(Short(A), d.GetProperty("machine").GetString()));
        }
    }

    [Fact]
    public void BClearsA_AUnmergedRotatesAToA2_FullSync_AIsThePrevious_BIsAnEntry_ListedOnBothMachines()
    {
        _f.Conflict(a: "value-a", b: "value-b");
        var aFile = File.ReadAllBytes(_f.Path(X) + Copy);
        _f.FoldOnB();
        Assert.Equal(0, B.Run("", "conflicts", "--clear", X).Exit);
        var bMain = File.ReadAllBytes(_f.Path(X));
        File.WriteAllBytes(_f.Path(X), aFile);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("value-a2", "ingest", "--rotate", X);
        var aSecond = File.ReadAllBytes(_f.Path(X));
        File.WriteAllBytes(_f.Path(X), bMain);
        File.WriteAllBytes(_f.Path(X) + Copy, aSecond);

        var run = _f.Run(A, "tool", $"{{{{{X}:previous}}}}");
        Assert.True(run.Exit == 0, run.Err);
        Assert.Equal(["tool", "value-a"], _f.Pty.Argv!);
        foreach (var machine in new[] { A, B })
        {
            var json = machine.Run("", "conflicts", X, "--json");
            using var doc = JsonDocument.Parse(json.Out);
            var discarded = doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded").EnumerateArray().Single();
            Assert.Equal(Short(B), discarded.GetProperty("machine").GetString());
        }
        _f.SetNow(A, T0.AddMinutes(5));
        A.Ok("", "field", "set", X, "note=synced");
        var restored = _f.Run(A, "tool", $"{{{{{X}:discarded}}}}");
        Assert.True(restored.Exit == 0, restored.Err);
        Assert.Equal(["tool", "value-b"], _f.Pty.Argv!);
    }

    [Fact]
    public void AnEarlierLifeEntry_InTheListing_AndJson_AndGetsWarning()
    {
        _f.SetNow(A, T0);
        A.Ok("v0-marker", "ingest", X);
        A.Ok("", "burn", X, "test");
        var before = File.ReadAllBytes(_f.Path(X));
        _f.SetNow(A, T0.AddSeconds(16));
        A.Ok("from-a", "ingest", "--rotate", X);
        var aBytes = File.ReadAllBytes(_f.Path(X));
        File.WriteAllBytes(_f.Path(X), before);
        _f.SetNow(B, T0.AddSeconds(20));
        B.Ok("", "delete", X);
        _f.SetNow(B, T0.AddSeconds(30));
        B.Ok("new-life-marker", "ingest", X);
        File.WriteAllBytes(_f.Path(X) + Copy, aBytes);

        var get = A.Run("", "get", X);
        var text = A.Run("", "conflicts", X);
        var json = A.Run("", "conflicts", X, "--json");

        Assert.Contains("may be from before", get.Err);
        Assert.Contains($"  (open) (may be from before '{X}' was deleted or created again elsewhere)\n", Lf(text.Out));
        using var doc = JsonDocument.Parse(json.Out);
        Assert.True(doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0].GetProperty("earlierLife").GetBoolean());
    }

    [Fact]
    public void ARecordWithoutFields_HoldingAnEntryFromBeforeADelete_IsTreatedAsCurrentLife()
    {
        Folded();
        // As v0.3.0 re-created it: no Fields extension, so no Since to compare with.
        var record = _f.Record(X);
        Older032.Plant(A, _f.Key, record with { Extensions = [.. record.Extensions.Where(e => e.Type != TswapCore.Fields.FieldsExtension.Type)] });

        var run = _f.Run(A, "tool", $"{{{{{X}:discarded}}}}");
        var json = A.Run("", "conflicts", X, "--json");

        Assert.True(run.Exit == 0, run.Err);
        Assert.Equal(["tool", "from-a"], _f.Pty.Argv!);
        using var doc = JsonDocument.Parse(json.Out);
        Assert.False(doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0].GetProperty("earlierLife").GetBoolean());
    }

    [Fact]
    public void C1_InAFormatTwoFolder_ADeleteAndANewLife_BesideABurnFromBefore_TheOldValueIsAnEarlierLifeEntry_TheTokenRefuses()
    {
        using var f = new DiscardedFleet(formatTwo: true);
        f.A.Ok("p-marker", "ingest", "x");
        f.SetNow(f.A, T0.AddSeconds(10));
        f.A.Ok("c-marker", "ingest", "--rotate", "x");
        var shared = File.ReadAllBytes(f.Path("x"));
        // B, offline, burns x.
        f.SetNow(f.B, T0.AddSeconds(20));
        f.B.Ok("", "burn", "x", "seen");
        var bBytes = File.ReadAllBytes(f.Path("x"));
        File.WriteAllBytes(f.Path("x"), shared);
        // A deletes x and creates it again.
        f.SetNow(f.A, T0.AddSeconds(30));
        f.A.Ok("", "delete", "x");
        f.SetNow(f.A, T0.AddSeconds(40));
        f.A.Ok("n-marker", "ingest", "x");
        Assert.Equal((byte?)3, SecretRecordCodec.FormatVersionOf(File.ReadAllBytes(f.Path("x"))));
        var since = TswapCore.Fields.FieldsCodec.TryGet(f.Record("x").Extensions)!.Since;
        Assert.Equal(f.Record("x").Version, since);
        File.WriteAllBytes(f.Path("x") + Copy, bBytes);
        f.SetAll(T0.AddMinutes(1));
        f.A.Ok("", "vault", "reindex"); // the fold

        var entry = f.LineageOf("x").Discarded.Single();
        var run = f.Run(f.A, "tool", "{{x:discarded}}");

        Assert.True(entry.Version.CompareTo(since) < 0);
        Assert.Equal(1, run.Exit);
        Assert.Contains("may be before it was deleted or created again elsewhere", run.Err);
        Assert.Equal(0, f.Pty.Starts);
    }

    [Fact]
    public void DeleteThenCreateAgain_AStaleCopyHoldingTheEntry_DoesntBringItBack_TheTokenSaysNone()
    {
        Folded();
        var stale = File.ReadAllBytes(_f.Path(X));
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "delete", X);
        _f.SetNow(A, T0.AddMinutes(3));
        A.Ok("again-marker", "create", X);
        File.WriteAllBytes(_f.Path(X) + Copy, stale);

        var run = _f.Run(A, "tool", $"{{{{{X}:discarded}}}}");

        Assert.Equal(1, run.Exit);
        Assert.Contains($"'{{{{{X}:discarded}}}}': secret '{X}' has no value a merge set aside.", run.Err);
    }

    // ── ruling R23: the fold warning on the entry commands ──────────────────────────

    /// <summary>
    /// X is folded with A's entry; then C rotated concurrently with B again: the next load creates C's entry, which the
    /// command didn't know about when it was typed.
    /// </summary>
    private DiscardedValue NewEntryOnLoad()
    {
        Folded();
        var first = _f.LineageOf(X).Discarded.Single();
        var c = _f.Add("discarded-c");
        var folded = File.ReadAllBytes(_f.Path(X));
        _f.SetNow(c, T0.AddMinutes(2));
        c.Ok("from-c", "ingest", "--rotate", X);
        var cBytes = File.ReadAllBytes(_f.Path(X));
        File.WriteAllBytes(_f.Path(X), folded);
        _f.SetNow(B, T0.AddMinutes(3));
        B.Ok("from-b2", "ingest", "--rotate", X);
        File.WriteAllBytes(_f.Path(X) + Copy, cBytes);
        _f.SetAll(T0.AddMinutes(4));
        return first;
    }

    [Fact]
    public void R23_AckWithAStamp_AndRestoreDiscardedWithAStamp_StillWarnAboutAnEntryTheirLoadCreated()
    {
        var first = NewEntryOnLoad();

        var ack = A.Run("", "conflicts", "--ack", X, "--stamp", first.Version.ToString());

        Assert.True(ack.Exit == 0, ack.Err);
        // The hook's warning (one line per entry that warns: the one acknowledged in this command was still open at the load).
        Assert.Contains($"⚠ {X}: ", ack.Err);
        Assert.Equal(2, _f.LineageOf(X).Discarded.Count);

        var second = NewEntryOnLoadAgain();
        var restore = A.Run("", "restore", X, "--discarded", "--stamp", second.ToString());
        Assert.True(restore.Exit == 0, restore.Err);
        Assert.Contains($"⚠ {X}: ", restore.Err);
    }

    /// <summary>One more concurrent rotation (D) on top of the current main file; returns the first remaining entry's stamp.</summary>
    private Stamp NewEntryOnLoadAgain()
    {
        var keep = _f.LineageOf(X).Discarded[0].Version;
        var d = _f.Add("discarded-d");
        var main = File.ReadAllBytes(_f.Path(X));
        _f.SetNow(d, T0.AddMinutes(5));
        d.Ok("from-d", "ingest", "--rotate", X);
        var dBytes = File.ReadAllBytes(_f.Path(X));
        File.WriteAllBytes(_f.Path(X), main);
        _f.SetNow(B, T0.AddMinutes(6));
        B.Ok("from-b3", "ingest", "--rotate", X);
        File.WriteAllBytes(_f.Path(X) + Copy, dBytes);
        _f.SetAll(T0.AddMinutes(7));
        return keep;
    }

    // ── what conflicts must not call "none" ─────────────────────────────────────────

    private const string LeftOut = "No value conflicts in the records this tswap could read; see the warnings above.";

    private string NewerText(string name) =>
        $"'{name}' carries value lineage written by a newer tswap, so this one can't list the values a merge set aside for it. Upgrade tswap.";

    private string R8Warning(string name) =>
        $"Warning: record {_f.FileOf(name)} carries value lineage written by a newer tswap; this one keeps it as it is but can't keep, " +
        "list, use or mask the values a merge set aside for that secret ('tswap conflicts' can't show them and redact and run don't " +
        "mask them). Upgrade tswap.";

    private static readonly RecordExtension Newer = new(ValueLineageCodec.Type, [2, 0xAB]);

    [Fact]
    public void ANewerFormatCopy_BesideAFormatOneMainHoldingAnEntry_ConflictsLeavesItOut_AndSaysSo()
    {
        Folded();
        var record = _f.Record(X);
        Older032.Plant(A, _f.Key, record with
        {
            Write = new Stamp(record.Write.Hlc with { PhysicalMs = record.Write.Hlc.PhysicalMs - 1 }, record.Write.Origin),
            Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), Newer],
        }, Copy);
        var before = _f.Snapshot();

        var named = A.Run("", "conflicts", X);
        var all = A.Run("", "conflicts");
        var json = A.Run("", "conflicts", "--json");

        Assert.Equal((1, ""), (named.Exit, named.Out));
        Assert.Contains(NewerText(X) + Environment.NewLine, named.Err);
        foreach (var (exit, _, err) in new[] { named, all, json })
        {
            Assert.Equal(1, exit);
            Assert.Equal(1, Count(err, R8Warning(X)));
        }
        Assert.Equal(LeftOut + "\n", Lf(all.Out));
        using var doc = JsonDocument.Parse(json.Out);
        Assert.Empty(doc.RootElement.GetProperty("conflicts").EnumerateArray());
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void AnUnreadableRecord_BesideAnOpenEntry_IsWarned_TheEntryListed_ExitOne()
    {
        Folded();
        A.Ok("plain-marker", "ingest", "broken");
        File.WriteAllBytes(_f.Path("broken"), [1, 2, 3, 4]);

        var text = A.Run("", "conflicts");
        var json = A.Run("", "conflicts", "--json");

        Assert.Equal(1, text.Exit);
        Assert.StartsWith(X + "\n", Lf(text.Out));
        Assert.Contains("unreadable record(s)", text.Err);
        Assert.Equal(1, json.Exit);
        using var doc = JsonDocument.Parse(json.Out);
        Assert.Equal(1, doc.RootElement.GetProperty("open").GetInt32());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AFormatTwoMain_WithAFormatThreeCopyCarryingANewerLineage_ConflictsLeavesItOut_InBothArrangements(bool copyWins)
    {
        A.Ok("plain-marker", "ingest", X);
        var record = _f.Record(X);
        var write = new Stamp(record.Write.Hlc with { PhysicalMs = record.Write.Hlc.PhysicalMs + (copyWins ? 1 : -1) }, record.Write.Origin);
        Older032.Plant(A, _f.Key, record with { Write = write, Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), Newer] }, Copy);
        File.WriteAllBytes(_f.Path(X), SecretRecordCodec.Encode(record with { Extensions = [], Sealed = null }, _f.Key, 2));

        var all = A.Run("", "conflicts");
        var json = A.Run("", "conflicts", "--json");
        var named = A.Run("", "conflicts", X);

        Assert.Equal((1, LeftOut + "\n"), (all.Exit, Lf(all.Out)));
        Assert.Equal(1, json.Exit);
        using (var doc = JsonDocument.Parse(json.Out))
            Assert.Empty(doc.RootElement.GetProperty("conflicts").EnumerateArray());
        Assert.True((1, "") == (named.Exit, named.Out), named.Err);
        Assert.True(named.Err.Contains(NewerText(X), StringComparison.Ordinal), named.Err);
        foreach (var err in new[] { all.Err, json.Err, named.Err })
            Assert.Equal(1, Count(err, R8Warning(X)));
    }

    [Fact]
    public void ATombstoneWithANewerFormatLineage_IsNeverNotFound()
    {
        A.Ok("plain-marker", "ingest", "z");
        A.Ok("", "delete", "z");
        var record = _f.Record("z");
        Older032.Plant(A, _f.Key, record with { Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), Newer] });
        var before = _f.Snapshot();
        var r8 = $"Refused: record {_f.FileOf("z")} of 'z' carries value lineage written by a newer tswap, and this change would have to " +
            "update it. Upgrade tswap on this machine. Nothing was written.";

        var named = A.Run("", "conflicts", "z");

        Assert.Equal((1, ""), (named.Exit, named.Out));
        Assert.Contains(NewerText("z"), named.Err);
        foreach (var args in new[] { new[] { "conflicts", "--ack", "z" }, ["conflicts", "--clear", "z"], ["restore", "z", "--discarded"] })
        {
            var (exit, _, err) = A.Run("", args);
            Assert.Equal(1, exit);
            Assert.Contains(r8, err);
            Assert.DoesNotContain("Secret 'z' not found", err);
        }
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void R27_ASharedFolder_ConflictsPrintsTheLoadLineOnce_ThenWithTheCopyMovedOut_ListsTheEntry()
    {
        A.Ok("v0", "ingest", "x");
        _f.SetNow(A, T0.AddSeconds(5));
        A.Ok("current", "ingest", "--rotate", "x");
        var s = new Stamp(new Hlc(T0.AddSeconds(3).ToUnixTimeMilliseconds(), 0), Origin(B));
        var main = _f.Record("x");
        var lineage = ValueLineageCodec.Read(main.Extensions).Lineage ?? ValueLineage.None;
        Older032.Plant(A, _f.Key, main with { Extensions = ValueLineageCodec.With(main.Extensions, lineage with { Discarded = [Entry("x", s, "set-aside")] }) });
        var holding = new SecretRecord(main.RecordId, s, RecordType.Value, s, "x", main.CreatedMs, "set-aside"u8.ToArray(), []);
        File.WriteAllBytes(_f.Path("x") + Copy, SecretRecordCodec.Encode(holding, _f.Key, 2));
        var before = _f.Snapshot();
        var line = $"Warning: record {_f.FileOf("x")} ('x') can't be read: a format 2 file (written by tswap 0.3.2 or older, or in a folder " +
            $"that holds no format 3 file) holds the version {s}, which another copy keeps as a value a merge set aside";

        var all = A.Run("", "conflicts");
        var named = A.Run("", "conflicts", "x");

        foreach (var err in new[] { all.Err, named.Err })
        {
            Assert.Equal(1, Count(err, line));
            // Code review t5r1 (MiMo Minor 6): no warning line at all carries the old UnreadableText way out.
            Assert.All(err.Split('\n').Where(l => l.StartsWith("Warning:", StringComparison.Ordinal)),
                l => Assert.DoesNotContain("Restore the file from a backup or another copy, or wait", l));
        }
        Assert.Equal(1, all.Exit);
        Assert.Equal(1, named.Exit);
        Assert.Contains(SecretsDb.UnreadableRecordText("x", _f.FileOf("x")), named.Err);
        AssertUnchanged(before, _f.Snapshot());

        File.Move(_f.Path("x") + Copy, Path.Combine(A.Dir, "moved-out"));
        var after = A.Run("", "conflicts", "x");
        Assert.Equal(0, after.Exit);
        Assert.Contains($"stamp {s}", after.Out);
    }

    // ── the absence sweep ───────────────────────────────────────────────────────────

    [Fact]
    public void AbsenceSweep_NoNewCommandModeWarningOrRefusal_PrintsAValueInAnyForm()
    {
        Folded();
        _f.Conflict("t", a: Totp.OtpNetContractTests.Sha1Uri, b: "plain-b-marker");
        _f.FoldOnB("t");
        var entry = _f.LineageOf(X).Discarded.Single();
        var file = A.PathOf("f.yaml");
        File.WriteAllText(file, $"k: \"\"  # tswap: {X}:discarded\n");
        List<string> outputs = [];
        void Add((int Exit, string Out, string Err) r) => outputs.AddRange([r.Out, r.Err]);

        Add(A.Run("", "conflicts"));
        Add(A.Run("", "conflicts", X));
        Add(A.Run("", "conflicts", "--json"));
        Add(A.Run("", "conflicts", "--ack", X, "--stamp", "1.2@abcdef01"));
        Add(A.Run("", "conflicts", "--ack", X, "--stamp", "nonsense"));
        Add(A.Run("", "check", file));
        Add(A.Run("", "restore", "nothing", "--discarded"));
        Add(A.Run("", "field", "adopt", "n", "f", "--from", X));
        Add(_f.Run(A, "tool", "{{nothing:discarded}}"));
        Add(_f.Run(A, "tool", "{{t:discarded:totp}}"));
        outputs.Add(A.Run("", "get", X).Err); // get's stdout is the current value, by design
        Add(A.Run("pass\npass\n", "export", A.PathOf("backup.json")));
        Add(A.Run("", "conflicts", "--ack", X));
        Add(A.Run("", "restore", X, "--discarded", "--stamp", entry.Version.ToString()));
        Add(A.Run("", "restore", "t", "--discarded"));
        Add(A.Run("", "conflicts", "--clear", "t"));
        Add(A.Run("", "delete", X));

        foreach (var value in new[] { "from-a", "from-b", "v0-marker", "plain-b-marker", Totp.OtpNetContractTests.Sha1Uri, Totp.OtpNetContractTests.Sha1Seed })
            foreach (var form in Redaction.Variants(value))
                foreach (var output in outputs)
                    Assert.DoesNotContain(form, output, StringComparison.Ordinal);
    }
}
