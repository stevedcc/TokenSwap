using System.Globalization;
using System.Text;
using System.Text.Json;
using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.DiscardedFleet;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 5: <c>tswap conflicts</c> (the listing, <c>--json</c>, <c>--ack</c>, <c>--clear</c>),
/// <c>restore --discarded</c>, <c>delete</c>'s line, and what the other commands keep doing on a record with values a
/// merge set aside. Machines share one folder (<see cref="DiscardedFleet"/>); values are inert markers.
/// </summary>
public sealed class ConflictsCommandTests : IDisposable
{
    private readonly DiscardedFleet _f = new();

    public void Dispose() => _f.Dispose();

    private FleetMachine A => _f.A;
    private FleetMachine B => _f.B;

    private static readonly bool Windows = OperatingSystem.IsWindows();

    private static string Elevated(string command) =>
        Windows ? $"'tswap {command}' (from an elevated command prompt)" : $"'sudo tswap {command}'";

    private static string HintElevated(string command) =>
        Windows ? $"tswap {command}   (from an elevated command prompt)" : $"sudo tswap {command}";

    private static string Time(Stamp stamp) =>
        Hlc.ToDisplayDate(stamp.Hlc.PhysicalMs).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string Full(Stamp stamp) => $"{stamp.Hlc}@{Convert.ToHexStringLower(stamp.Origin)}";

    private static int Count(string text, string part) => text.Split(part).Length - 1;

    private static string Hints(string name) =>
        $"  Use it once:  tswap run … '{{{{{name}:discarded}}}}'\n" +
        $"  Put it back:  {HintElevated($"restore {name} --discarded")}\n" +
        $"  Keep it, stop the warning:  tswap conflicts --ack {name}\n" +
        $"  Drop it:      {HintElevated($"conflicts --clear {name}")}\n";

    private static string Lf(string text) => text.ReplaceLineEndings("\n");

    private void Folded(string name = X)
    {
        _f.Conflict(name);
        _f.FoldOnB(name);
    }

    /// <summary>B deletes <paramref name="name"/> while A's rotation was in flight; a fold keeps A's value on the tombstone.</summary>
    private void DeletedWhileRotated(string name = X)
    {
        _f.Conflict(name);
        var aBytes = File.ReadAllBytes(_f.Path(name) + Copy);
        File.Delete(_f.Path(name) + Copy);
        _f.SetNow(B, T0.AddSeconds(30));
        B.Ok("", "delete", name);
        File.WriteAllBytes(_f.Path(name) + Copy, aBytes);
        _f.SetAll(T0.AddMinutes(1));
        B.Ok("", "vault", "reindex");
        Assert.False(File.Exists(_f.Path(name) + Copy));
    }

    /// <summary>Rewrites <paramref name="name"/>'s main file with its lineage changed by <paramref name="edit"/>.</summary>
    private void EditLineage(string name, Func<ValueLineage, ValueLineage> edit)
    {
        var record = _f.Record(name);
        var lineage = ValueLineageCodec.Read(record.Extensions).Lineage!;
        Older032.Plant(A, _f.Key, record with { Extensions = ValueLineageCodec.With(record.Extensions, edit(lineage)) });
    }

    // ── the listing ─────────────────────────────────────────────────────────────────

    [Fact]
    public void Listing_TheIssuesCase_PrintsTheBlock_TheCount_AndTheHints_DecryptingNothing()
    {
        Folded();
        var record = _f.Record(X);
        var entry = _f.LineageOf(X).Discarded.Single();

        var (exit, stdout, stderr) = _f.Cli(A, "", "conflicts");

        Assert.True(exit == 0, stderr);
        Assert.Equal(
            $"{X}\n" +
            $"  current    {Time(record.Version)}  machine {Short(B)}\n" +
            $"  discarded  {Time(entry.Version)}  machine {Short(A)} (this machine)  stamp {entry.Version}  (open)\n" +
            "\n1 open conflict.\n" + Hints(X),
            Lf(stdout));
        Assert.Empty(_f.Values);
        Assert.Empty(_f.RecordsDecrypted.Where(f => f.Contains(_f.FileOf(X), StringComparison.Ordinal)).Skip(1));
        Assert.DoesNotContain("from-", stdout + stderr);
    }

    [Fact]
    public void Json_OnB_TheIssuesCase_OpenOne_TheEntryIsAsFromMachineA_FullStamps()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        var record = _f.Record(X);

        var (exit, stdout, stderr) = B.Run("", "conflicts", "--json");

        Assert.True(exit == 0, stderr);
        using var doc = JsonDocument.Parse(stdout);
        var root = doc.RootElement;
        Assert.Equal(1, root.GetProperty("open").GetInt32());
        var conflict = root.GetProperty("conflicts").EnumerateArray().Single();
        Assert.Equal(X, conflict.GetProperty("name").GetString());
        Assert.False(conflict.GetProperty("deleted").GetBoolean());
        var current = conflict.GetProperty("current");
        Assert.Equal(Full(record.Version), current.GetProperty("stamp").GetString());
        Assert.True(current.GetProperty("thisMachine").GetBoolean());
        var discarded = conflict.GetProperty("discarded").EnumerateArray().Single();
        Assert.Equal(Full(entry.Version), discarded.GetProperty("stamp").GetString());
        Assert.Equal(Short(A), discarded.GetProperty("machine").GetString());
        Assert.False(discarded.GetProperty("thisMachine").GetBoolean());
        Assert.Equal(Time(entry.Version), discarded.GetProperty("time").GetString());
        Assert.True(discarded.GetProperty("open").GetBoolean());
        Assert.True(discarded.GetProperty("fingerprinted").GetBoolean());
        Assert.False(discarded.GetProperty("earlierLife").GetBoolean());
        Assert.False(discarded.GetProperty("burned").GetBoolean());
        Assert.Equal(JsonValueKind.Null, discarded.GetProperty("burn").ValueKind);
        Assert.Equal(JsonValueKind.Null, discarded.GetProperty("sameAs").ValueKind);
        Assert.Empty(discarded.GetProperty("acknowledged").EnumerateArray());
    }

    [Fact]
    public void Listing_NoEntries_SaysSo_ExitZero_AndANameWithNone()
    {
        A.Ok("plain-marker", "ingest", "x");

        var all = A.Run("", "conflicts");
        var named = A.Run("", "conflicts", "x");
        var json = A.Run("", "conflicts", "--json");

        Assert.Equal((0, "No value conflicts.\n"), (all.Exit, Lf(all.Out)));
        Assert.Equal((0, "No value conflicts for 'x'.\n"), (named.Exit, Lf(named.Out)));
        Assert.Equal(0, json.Exit);
        using var doc = JsonDocument.Parse(json.Out);
        Assert.Equal(0, doc.RootElement.GetProperty("open").GetInt32());
        Assert.Empty(doc.RootElement.GetProperty("conflicts").EnumerateArray());
    }

    [Fact]
    public void Listing_ANameWithNoRecord_OrATombstoneWithoutEntries_IsNotFound_ExitOne()
    {
        A.Ok("plain-marker", "ingest", "z");
        A.Ok("", "delete", "z");

        var y = A.Run("", "conflicts", "y");
        var z = A.Run("", "conflicts", "z");
        var bad = A.Run("", "conflicts", "bad name");

        Assert.Equal((1, "\n❌ Error: Secret 'y' not found\n"), (y.Exit, Lf(y.Err)));
        Assert.Equal((1, "\n❌ Error: Secret 'z' not found\n"), (z.Exit, Lf(z.Err)));
        Assert.Equal(1, bad.Exit);
        Assert.Contains("Invalid secret name 'bad name'. Names must contain only letters, digits, underscores, and hyphens", bad.Err);
        Assert.Empty(y.Out + z.Out + bad.Out);
    }

    [Fact]
    public void Listing_OneOpenAndOneAcknowledgedEntry_EachStatusAtTheEndOfItsLine_TheHeaderTheNameOnly()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        // A second entry of another origin, acknowledged by B with a label.
        var other = new Stamp(new Hlc(entry.Version.Hlc.PhysicalMs + 1, 0), Convert.FromBase64String(B.Config.OriginId!));
        var ack = new Stamp(new Hlc(entry.Version.Hlc.PhysicalMs + 1000, 0), Convert.FromBase64String(B.Config.OriginId!));
        EditLineage(X, l => l with
        {
            Discarded = [entry, entry with { Version = other, Acknowledgements = [new Acknowledgement(ack, "owner")] }],
        });
        var record = _f.Record(X);

        var (exit, stdout, stderr) = A.Run("", "conflicts", X);

        Assert.True(exit == 0, stderr);
        var lines = Lf(stdout).Split('\n');
        Assert.Equal(X, lines[0]);
        Assert.Equal($"  current    {Time(record.Version)}  machine {Short(B)}", lines[1]);
        Assert.Equal($"  discarded  {Time(entry.Version)}  machine {Short(A)} (this machine)  stamp {entry.Version}  (open)", lines[2]);
        Assert.Equal(
            $"  discarded  {Time(other)}  machine {Short(B)}  stamp {other}  (acknowledged {Time(ack)}, machine {Short(B)}, by owner)",
            lines[3]);
        Assert.Equal("1 open conflict.", lines[5]);
    }

    [Fact]
    public void Listing_TwoAcknowledgementsElsewhere_OfThisMachinesEntry_NamesTheNewer()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        var c = Convert.FromHexString("c7cad1d5" + new string('0', 24));
        var d = Convert.FromHexString("d1d1d1d1" + new string('0', 24));
        var older = new Stamp(new Hlc(entry.Version.Hlc.PhysicalMs + 1000, 0), d);
        var newer = new Stamp(new Hlc(entry.Version.Hlc.PhysicalMs + 2000, 0), c);
        EditLineage(X, l => l with { Discarded = [entry with { Acknowledgements = [new Acknowledgement(older, null), new Acknowledgement(newer, null)] }] });

        var (_, stdout, _) = A.Run("", "conflicts", X);

        Assert.Contains($"stamp {entry.Version}  (open on this machine; acknowledged on machine c7cad1d5 at {Time(newer)})\n", Lf(stdout));
    }

    [Fact]
    public void Listing_OnlySilentEntries_AreListedWithTheirReason_ZeroOpen()
    {
        Folded();
        var record = _f.Record(X);
        var entry = _f.LineageOf(X).Discarded.Single();
        EditLineage(X, l => l with { Discarded = [entry with { Fingerprints = record.Fingerprints }] });

        var text = A.Run("", "conflicts", X);
        var json = A.Run("", "conflicts", X, "--json");

        Assert.Equal(0, text.Exit);
        Assert.Contains($"stamp {entry.Version} (same value as the current value)\n", Lf(text.Out));
        Assert.Contains("\n0 open conflicts.\n", Lf(text.Out));
        using var doc = JsonDocument.Parse(json.Out);
        Assert.Equal(0, doc.RootElement.GetProperty("open").GetInt32());
        var discarded = doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0];
        Assert.False(discarded.GetProperty("open").GetBoolean());
        Assert.Equal("current", discarded.GetProperty("sameAs").GetString());
    }

    /// <summary>Code review t5r1 (GLM Minor 2): a silent entry shows no "open" status, also when it is forgotten.</summary>
    [Fact]
    public void Listing_ASilentForgottenEntry_ShowsItsReason_AndNoOpenStatus()
    {
        Folded();
        var record = _f.Record(X);
        var entry = _f.LineageOf(X).Discarded.Single();
        EditLineage(X, l => l with { Forgotten = entry.Version, Discarded = [entry with { Fingerprints = record.Fingerprints }] });

        var (exit, stdout, _) = A.Run("", "conflicts", X);

        Assert.Equal(0, exit);
        Assert.Contains($"stamp {entry.Version} (same value as the current value)\n", Lf(stdout));
        Assert.DoesNotContain("(open", stdout);
        Assert.Contains("\n0 open conflicts.\n", Lf(stdout));
    }

    /// <summary>
    /// Whole-feature review r1 (GLM Important 2): a fold made by a load marks its new entries as merged in memory only; the
    /// store's write of that record clears the mark.
    /// </summary>
    [Fact]
    public void AFoldInMemory_MarksTheEntryAsMergedInMemoryOnly_UntilTheRecordIsWritten()
    {
        _f.Conflict();
        var store = new RecordVaultStore(A.Dir, time: new FuncTimeProvider(() => T0.AddMinutes(2)));
        RecordMetadata record;
        using (var view = new VaultView(store, _f.Key, TextWriter.Null))
            record = view.Record(X)!;
        var entry = ValueLineageCodec.Read(record.Extensions).Lineage!.Discarded.Single();
        Assert.True(store.MergedInMemoryOnly(record, entry.Version));

        using (var writer = new VaultWriter(store, _f.Key, TextWriter.Null))
        {
            writer.Burn(X, "written");
            writer.Commit();
        }

        Assert.False(store.MergedInMemoryOnly(record, entry.Version));
        Assert.False(File.Exists(_f.Path(X) + Copy));
    }

    /// <summary>Whole-feature review r1 (GLM Minor, helpers): a planted far-future stamp prints "far future", as names does.</summary>
    [Fact]
    public void Listing_AndTheWarning_OfAFarFutureEntry_SayFarFuture()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        var far = new Stamp(new Hlc(Hlc.MaxDisplayableMs + 1000, 0), entry.Version.Origin);
        EditLineage(X, l => l with { Discarded = [entry with { Version = far }] });

        var listing = A.Run("", "conflicts", X);
        var get = A.Run("", "get", X);

        Assert.Contains($"  discarded  far future  machine {Short(A)} (this machine)  stamp {far}", Lf(listing.Out));
        Assert.Contains("wrote at far future", get.Err);
        Assert.DoesNotContain("9999-12-31", listing.Out + get.Err);
        // Whole-feature review r2 (MiMo M-2): --json keeps an ISO time (the clamped maximum), so it stays parseable.
        var json = A.Run("", "conflicts", X, "--json");
        using var doc = JsonDocument.Parse(json.Out);
        var time = doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0].GetProperty("time").GetString();
        Assert.Equal("9999-12-31T23:59:59Z", time);
    }

    /// <summary>
    /// Whole-feature review r1 (GLM Minor, older-variant entry sets): a value write refreshes an entry whose set is of an
    /// older variant set (not current), as it fills a missing one, opening that one section.
    /// </summary>
    [Fact]
    public void AValueWrite_RefreshesAnEntrysOlderVariantSet()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        var older = new TswapCore.Fingerprints.FingerprintSet(1, [.. entry.Fingerprints!.Entries.Where(e => e.Kind == TswapCore.Fingerprints.VariantKind.Plain)]);
        Assert.False(TswapCore.Fingerprints.SecretVariants.IsCurrent(older));
        EditLineage(X, l => l with { Discarded = [entry with { Fingerprints = older }] });
        _f.SetNow(A, T0.AddMinutes(5));

        var (exit, _, err) = _f.Cli(A, "next-marker", "ingest", "--rotate", X);

        Assert.True(exit == 0, err);
        var refreshed = _f.LineageOf(X).Discarded.Single().Fingerprints!;
        Assert.Equal(TswapCore.Fingerprints.SecretVariants.CurrentSetVersion, refreshed.VariantSetVersion);
        Assert.Contains(_f.Values, v => v.Version.Equals(entry.Version));
    }

    [Fact]
    public void Listing_ASetLessEntry_IsNotFingerprinted_AndClearWorks()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        EditLineage(X, l => l with { Discarded = [entry with { Fingerprints = null }] });

        var text = A.Run("", "conflicts", X);
        var json = A.Run("", "conflicts", X, "--json");

        Assert.Contains($"stamp {entry.Version} [not fingerprinted]  (open)\n", Lf(text.Out));
        using var doc = JsonDocument.Parse(json.Out);
        Assert.False(doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0].GetProperty("fingerprinted").GetBoolean());
        Assert.Equal(0, A.Run("", "conflicts", "--clear", X).Exit);
        Assert.Empty(_f.LineageOf(X).Discarded);
    }

    [Fact]
    public void Listing_ATombstoneWithAnEntry_IsDeleted_NoCurrentLine()
    {
        DeletedWhileRotated();
        var entry = _f.LineageOf(X).Discarded.Single();

        var text = A.Run("", "conflicts");
        var json = A.Run("", "conflicts", "--json");

        Assert.Equal(0, text.Exit);
        Assert.StartsWith($"{X} (deleted)\n  discarded  {Time(entry.Version)}", Lf(text.Out));
        Assert.DoesNotContain("current", text.Out);
        using var doc = JsonDocument.Parse(json.Out);
        var conflict = doc.RootElement.GetProperty("conflicts")[0];
        Assert.True(conflict.GetProperty("deleted").GetBoolean());
        Assert.Equal(JsonValueKind.Null, conflict.GetProperty("current").ValueKind);
    }

    [Fact]
    public void Listing_TwoSecrets_NameTheHintsLiterally()
    {
        Folded("a");
        Folded("b");

        var (exit, stdout, _) = A.Run("", "conflicts");

        Assert.Equal(0, exit);
        var text = Lf(stdout);
        Assert.StartsWith("a\n", text);
        Assert.Contains("\n\nb\n", text);
        Assert.EndsWith("\n2 open conflicts.\n" + Hints("NAME"), text);
    }

    [Fact]
    public void ABurnedEntry_IsShownWithItsBurn_InTextAndJson_AndTheTokensWarningNamesIt()
    {
        BurnedConflict("x", "seen it");
        var entry = _f.LineageOf("x").Discarded.Single();

        var text = A.Run("", "conflicts", "x");
        var json = A.Run("", "conflicts", "x", "--json");
        var run = _f.Run(A, "tool", "{{x:discarded}}");

        Assert.Contains($"stamp {entry.Version} [BURNED {Time(entry.Burn!.Stamp)}: seen it]  (open)\n", Lf(text.Out));
        using var doc = JsonDocument.Parse(json.Out);
        var discarded = doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0];
        Assert.True(discarded.GetProperty("burned").GetBoolean());
        Assert.Equal("seen it", discarded.GetProperty("burn").GetProperty("reason").GetString());
        Assert.Equal(Time(entry.Burn.Stamp), discarded.GetProperty("burn").GetProperty("time").GetString());
        Assert.True(run.Exit == 0, run.Err);
        Assert.Contains("Warning: 'x:discarded' is a burned value", run.Err);
    }

    /// <summary>A burns its rotated value before the sync; B's value wins; B folds, so the entry is burned.</summary>
    private void BurnedConflict(string name, string reason)
    {
        _f.SetNow(A, T0);
        A.Ok("v0-marker", "ingest", name);
        A.Ok("", "burn", name, "test");
        var before = File.ReadAllBytes(_f.Path(name));
        _f.SetNow(A, T0.AddSeconds(16));
        A.Ok("from-a", "ingest", "--rotate", name);
        _f.SetNow(A, T0.AddSeconds(17));
        A.Ok("", "burn", name, reason);
        var aBytes = File.ReadAllBytes(_f.Path(name));
        File.WriteAllBytes(_f.Path(name), before);
        _f.SetNow(B, T0.AddSeconds(20));
        B.Ok("from-b", "ingest", "--rotate", name);
        File.WriteAllBytes(_f.Path(name) + Copy, aBytes);
        _f.SetAll(T0.AddMinutes(1));
        _f.FoldOnB(name);
    }

    [Fact]
    public void ADiscardedBurn_PushedOutOfTheRecordsBurnList_StaysOnTheEntry_AndStillWarns()
    {
        BurnedConflict("x", "seen");
        for (var i = 0; i < 16; i++)
        {
            _f.SetNow(B, T0.AddMinutes(2 + i));
            B.Ok("", "burn", "x", "again");
            _f.SetNow(B, T0.AddMinutes(2 + i).AddSeconds(30));
            B.Ok($"rotated-{i}-marker", "ingest", "--rotate", "x");
        }

        var entry = _f.LineageOf("x").Discarded.Single();
        // Code review t5r1 (MiMo Minor 6): the precondition, the entry's burn is no longer in the record's own burn list.
        Assert.Equal(RecordMerge.MaxBurns, _f.Record("x").Burns.Count);
        Assert.DoesNotContain(_f.Record("x").Burns, b => b.Version.Equals(entry.Version));

        var run = _f.Run(A, "tool", "{{x:discarded}}");

        Assert.NotNull(entry.Burn);
        Assert.True(run.Exit == 0, run.Err);
        Assert.Contains("Warning: 'x:discarded' is a burned value", run.Err);
    }

    [Theory]
    [InlineData("a\nb", "a b")]
    [InlineData("\u001b[2J", " [2J")]
    [InlineData("left‮right", "left right")]
    public void AHostileBurnReason_IsShownOnOneLine_JsonKeepsIt_RestoreToo(string reason, string shown)
    {
        BurnedConflict("x", reason);
        var entry = _f.LineageOf("x").Discarded.Single();

        var text = A.Run("", "conflicts");
        var json = A.Run("", "conflicts", "--json");
        var restore = A.Run("", "restore", "x", "--discarded", "--stamp", entry.Version.ToString());

        Assert.Contains($"[BURNED {Time(entry.Burn!.Stamp)}: {shown}]", text.Out);
        foreach (var output in new[] { text.Out, restore.Out })
        {
            Assert.DoesNotContain("\u001b", output, StringComparison.Ordinal);
            Assert.DoesNotContain("\u202E", output, StringComparison.Ordinal);
            Assert.DoesNotContain("a\nb", output.ReplaceLineEndings("\n"), StringComparison.Ordinal);
        }
        using var doc = JsonDocument.Parse(json.Out);
        Assert.Equal(reason, doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0].GetProperty("burn").GetProperty("reason").GetString());
        Assert.True(restore.Exit == 0, restore.Err);
        Assert.Contains($"That value was burned ({shown})", restore.Out);
    }

    [Fact]
    public void Burned_OfAReasonWithABidiOverrideAndAnEmoji_ShowsTheOverrideAsASpace_KeepsTheEmoji()
    {
        A.Ok("plain-marker", "ingest", "x");
        A.Ok("", "burn", "x", "a‮b 🔥");

        var (exit, stdout, _) = A.Run("", "burned");

        Assert.Equal(0, exit);
        Assert.Contains("a b 🔥", stdout);
        Assert.DoesNotContain("\u202E", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void AHostileAckLabel_IsShownEscapedAsFieldShowsIt()
    {
        Folded();
        // A label --by refuses here, as another build or a crafted file could store it.
        var entry = _f.LineageOf(X).Discarded.Single();
        var ack = new Stamp(new Hlc(entry.Version.Hlc.PhysicalMs + 1000, 0), Convert.FromBase64String(A.Config.OriginId!));
        EditLineage(X, l => l with { Discarded = [entry with { Acknowledgements = [new Acknowledgement(ack, "a\u001b[2Jb\tc")] }] });

        var (_, stdout, _) = A.Run("", "conflicts", X);

        Assert.Contains(", by a\\u001B[2Jb\\tc)", stdout);
        Assert.DoesNotContain("\u001b", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("\t", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void AHostileStoredName_IsPrintedWithQuestionMarks_InEveryNewText_JsonKeepsIt()
    {
        var name = "db\n  discarded  x  (open)\u001b[2K";
        var namesKey = RecordKeyDerivation.DeriveNamesKey(_f.Key);
        var recordId = FilenameHasher.ComputeRecordId(namesKey, name);
        var a = Convert.FromBase64String(A.Config.OriginId!);
        var b = Convert.FromBase64String(B.Config.OriginId!);
        var created = T0.UtcDateTime;
        var mine = Older032.ValueWrite(null, recordId, name, "hostile-a-marker"u8.ToArray(), new Stamp(new Hlc(T0.ToUnixTimeMilliseconds() + 1, 0), a), created);
        var theirs = Older032.ValueWrite(null, recordId, name, "hostile-b-marker"u8.ToArray(), new Stamp(new Hlc(T0.ToUnixTimeMilliseconds() + 2, 0), b), created);
        A.Ok("plain-marker", "ingest", "other");
        Older032.Plant(A, _f.Key, theirs with { Fingerprints = RecordVaultTestSupport.Fingerprints(_f.Key, theirs.Value) });
        Older032.Plant(A, _f.Key, mine with { Fingerprints = RecordVaultTestSupport.Fingerprints(_f.Key, mine.Value) }, Copy);
        // Code review t5r1 (GLM Minor 4): a second copy that loses nothing (the winner, written earlier), so its note prints.
        var earlier = new Stamp(new Hlc(theirs.Write.Hlc.PhysicalMs, 0), theirs.Write.Origin);
        Older032.Plant(A, _f.Key, theirs with { Fingerprints = RecordVaultTestSupport.Fingerprints(_f.Key, theirs.Value), Write = earlier },
            ".sync-conflict-20261114-162021-CCCCCC");
        var printable = Validation.Printable(name);

        var conflicts = A.Run("", "conflicts");
        var json = A.Run("", "conflicts", "--json");
        var names = A.Run("", "names");
        var file = A.PathOf("f.txt");
        File.WriteAllText(file, "key: hostile-a-marker\n");
        var tocomment = A.Run("", "tocomment", file);
        var get = A.Run("", "get", "other");
        var export = A.Run("pass\npass\n", "export", A.PathOf("backup.json"));

        Assert.Equal(0, conflicts.Exit);
        var text = Lf(conflicts.Out);
        Assert.StartsWith(printable + "\n", text);
        Assert.Equal(1, Count(text, "1 open conflict."));
        Assert.Contains($"tswap conflicts --ack {printable}\n", text);
        foreach (var output in new[] { conflicts.Out, conflicts.Err, names.Err, tocomment.Err, get.Err, export.Err })
            Assert.DoesNotContain("\u001b", output, StringComparison.Ordinal);
        Assert.Contains(printable, names.Err);
        Assert.Contains($"Note: record {_f.FileOf(name)} ('{printable}') has a ", names.Err);
        Assert.Contains($"({printable})", export.Err);
        Assert.Contains($"x:discarded", tocomment.Err.Replace(printable, "x", StringComparison.Ordinal));
        using var doc = JsonDocument.Parse(json.Out);
        Assert.Equal(name, doc.RootElement.GetProperty("conflicts")[0].GetProperty("name").GetString());
    }

    [Fact]
    public void FieldAdopt_FromASecretHoldingAnEntry_IsRefused_NothingWritten()
    {
        _f.Conflict("s");
        B.Ok("", "vault", "reindex"); // folds the copy without giving s a field of its own
        A.Ok("plain-marker", "ingest", "n");
        var before = _f.Snapshot();

        var (exit, _, stderr) = A.Run("", "field", "adopt", "n", "f", "--from", "s");

        Assert.Equal(1, exit);
        Assert.Contains("'s' has 1 value(s) a merge set aside; see 'tswap conflicts s', then clear or restore them before adopting it.", stderr);
        AssertUnchanged(before, _f.Snapshot());
        Assert.Equal("from-b", A.Get("s"));
    }

    // ── --ack ───────────────────────────────────────────────────────────────────────

    [Fact]
    public void Ack_WithALabel_QuietensItOnBothMachines_AndTheListingShowsIt()
    {
        Folded();

        var ack = A.Run("", "conflicts", "--ack", X, "--by", "owner");
        var getA = A.Run("", "get", X);
        var getB = B.Run("", "get", X);
        var listing = B.Run("", "conflicts", X);

        Assert.True(ack.Exit == 0, ack.Err);
        Assert.Equal(
            $"✓ Acknowledged 1 value of '{X}' that a merge set aside. It is kept until {Elevated($"conflicts --clear {X}")} or " +
            $"{Elevated($"restore {X} --discarded")}.\n", Lf(ack.Out));
        Assert.DoesNotContain("⚠", getA.Err + getB.Err);
        var ackStamp = _f.LineageOf(X).Discarded.Single().Acknowledgements.Single().Stamp;
        Assert.Contains($"(acknowledged {Time(ackStamp)}, machine {Short(A)}, by owner)", listing.Out);
    }

    [Fact]
    public void AckTwice_AndClearTwice_TheSecondWritesNothing()
    {
        Folded();
        Assert.Equal(0, A.Run("", "conflicts", "--ack", X).Exit);
        var afterAck = _f.Snapshot();

        var secondAck = A.Run("", "conflicts", "--ack", X);

        Assert.Equal((0, $"No open value conflicts for '{X}'.\n"), (secondAck.Exit, Lf(secondAck.Out)));
        AssertUnchanged(afterAck, _f.Snapshot());
        Assert.Equal(0, A.Run("", "conflicts", "--clear", X).Exit);
        var afterClear = _f.Snapshot();
        var secondClear = A.Run("", "conflicts", "--clear", X);
        Assert.Equal((0, $"No value conflicts for '{X}'.\n"), (secondClear.Exit, Lf(secondClear.Out)));
        AssertUnchanged(afterClear, _f.Snapshot());
    }

    [Fact]
    public void Ack_WithAStamp_OfAnEntryAcknowledgedElsewhere_OrSilent_AddsThisMachinesAcknowledgement()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        Assert.Equal(0, B.Run("", "conflicts", "--ack", X).Exit);

        var again = A.Run("", "conflicts", "--ack", X, "--stamp", entry.Version.ToString());

        Assert.True(again.Exit == 0, again.Err);
        Assert.StartsWith($"✓ Acknowledged 1 value of '{X}'", again.Out);
        Assert.Equal(2, _f.LineageOf(X).Discarded.Single().Acknowledgements.Count);

        // A silent entry (the current value's set) is acknowledged by its stamp too.
        var record = _f.Record(X);
        EditLineage(X, l => l with { Discarded = [l.Discarded.Single() with { Fingerprints = record.Fingerprints }] });
        var silent = A.Run("", "conflicts", "--ack", X, "--stamp", entry.Version.ToString());
        Assert.True(silent.Exit == 0, silent.Err);
        Assert.Equal(3, _f.LineageOf(X).Discarded.Single().Acknowledgements.Count);
    }

    [Fact]
    public void Ack_OfAnEntryAtOrBelowForgotten_IsNotAcknowledged_NothingWritten_BesideAnOpenOneThatOneIs()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        // 65 retirements raised Forgotten above the entry; then a stale copy brought it back.
        EditLineage(X, l => l with { Forgotten = entry.Version });
        var before = _f.Snapshot();
        var notAck =
            $"Not acknowledged: the value of '{X}' set aside at {Time(entry.Version)} (stamp {entry.Version}) may have had its retirement " +
            "forgotten (more than 64 drops on this secret), so an acknowledgement can't quieten it. Drop it with " +
            $"{Elevated($"conflicts --clear {X} --stamp {entry.Version}")} or put it back with {Elevated($"restore {X} --discarded --stamp {entry.Version}")}.";

        var plain = A.Run("", "conflicts", "--ack", X);
        var stamped = A.Run("", "conflicts", "--ack", X, "--stamp", entry.Version.ToString());

        foreach (var (exit, stdout, stderr) in new[] { plain, stamped })
        {
            Assert.Equal(0, exit);
            Assert.Contains(notAck, stderr);
            Assert.Empty(stdout);
        }
        AssertUnchanged(before, _f.Snapshot());
        Assert.Contains("(open: its retirement may have been forgotten)", A.Run("", "conflicts", X).Out);

        var open = new Stamp(new Hlc(entry.Version.Hlc.PhysicalMs + 1, 0), Convert.FromBase64String(B.Config.OriginId!));
        EditLineage(X, l => l with { Discarded = [entry, entry with { Version = open }] });
        var beside = A.Run("", "conflicts", "--ack", X);
        Assert.Equal(0, beside.Exit);
        Assert.Contains(notAck, beside.Err);
        Assert.StartsWith($"✓ Acknowledged 1 value of '{X}'", beside.Out);
        Assert.Single(_f.LineageOf(X).Discarded.Single(e => e.Version.Equals(open)).Acknowledgements);
        Assert.Empty(_f.LineageOf(X).Discarded.Single(e => e.Version.Equals(entry.Version)).Acknowledgements);
    }

    [Fact]
    public void Ack_ByRules_TheFieldsText_RFiveText_AndAnEmptyLabelIsNone()
    {
        Folded();
        var before = _f.Snapshot();

        var long65 = A.Run("", "conflicts", "--ack", X, "--by", new string('a', 65));
        var bytes = A.Run("", "conflicts", "--ack", X, "--by", string.Concat(Enumerable.Repeat("😀", 64)));

        Assert.Equal(1, long65.Exit);
        Assert.Contains("--by: a label is at most 64 characters.", long65.Err);
        Assert.Equal(1, bytes.Exit);
        Assert.Contains("--by: a label is at most 255 bytes in UTF-8.", bytes.Err);
        // A lone surrogate can't be encoded: refused by the label rules before anything is opened (GLM t3r2 Minor 3).
        var lone = A.Run("", "conflicts", "--ack", X, "--by", "a\uD800b");
        Assert.Equal(1, lone.Exit);
        Assert.Contains("--by: ", lone.Err);
        Assert.DoesNotContain("ArgumentException", lone.Err);
        AssertUnchanged(before, _f.Snapshot());
        var empty = A.Run("", "conflicts", "--ack", X, "--by", "");
        Assert.True(empty.Exit == 0, empty.Err);
        Assert.Null(_f.LineageOf(X).Discarded.Single().Acknowledgements.Single().By);
        var listing = A.Run("", "conflicts", X);
        Assert.DoesNotContain(", by", listing.Out);
        using var doc = JsonDocument.Parse(A.Run("", "conflicts", X, "--json").Out);
        Assert.Equal(JsonValueKind.Null,
            doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0].GetProperty("acknowledged")[0].GetProperty("by").ValueKind);
    }

    [Fact]
    public void AckAndClear_OnAMissingRecord_OrATombstoneWithoutEntries_AreNotFound_NothingWritten()
    {
        A.Ok("plain-marker", "ingest", "z");
        A.Ok("", "delete", "z");
        var before = _f.Snapshot();

        foreach (var args in new[] { new[] { "conflicts", "--ack", "y" }, ["conflicts", "--clear", "y"], ["conflicts", "--ack", "z"], ["conflicts", "--clear", "z"] })
        {
            var (exit, stdout, stderr) = A.Run("", args);
            Assert.Equal(1, exit);
            Assert.Contains($"Secret '{args[2]}' not found", stderr);
            Assert.DoesNotContain("No ", stdout);
        }
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void AckAndClear_OnATombstone_BothWork()
    {
        DeletedWhileRotated();

        Assert.Equal(0, A.Run("", "conflicts", "--ack", X).Exit);
        Assert.Single(_f.LineageOf(X).Discarded.Single().Acknowledgements);
        Assert.Equal(0, A.Run("", "conflicts", "--clear", X).Exit);
        Assert.Empty(_f.LineageOf(X).Discarded);
    }

    // ── --clear ─────────────────────────────────────────────────────────────────────

    [Fact]
    public void Clear_WithoutSudo_IsRefused_TheFileUnchanged()
    {
        if (Environment.IsPrivilegedProcess)
            return; // only meaningful when this process is unprivileged (Windows CI runs elevated; see SlotCommandTests)
        Folded();
        var before = _f.Snapshot();
        A.Sudo = false;

        var (exit, _, stderr) = A.Run("", "conflicts", "--clear", X);

        Assert.Equal(1, exit);
        // Platform-neutral (AGENTS.md): Windows says "requires an administrator prompt".
        Assert.Contains("The 'conflicts --clear' command requires", stderr);
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void Clear_PrintsTheDroppedText_AndTheEntryIsGone()
    {
        Folded();

        var (exit, stdout, stderr) = A.Run("", "conflicts", "--clear", X);

        Assert.True(exit == 0, stderr);
        Assert.Equal(
            $"✓ Dropped 1 value of '{X}' that a merge set aside, for good: a copy on another machine that still holds the same value " +
            "doesn't bring it back. Only an older file put back from before this clear (a sync restore) can, as any rolled-back change " +
            "can, or a stale copy after 64 later drops on this secret, or a merge done by an older tswap; in those cases tswap warns " +
            "about it again. A machine that still holds this value as its current value (it hasn't merged yet) loses it too, with no " +
            $"warning there: check 'tswap conflicts {X} --json' on each machine before clearing. If that machine rotates first, it " +
            "keeps the value as its previous value until its next rotation after that.\n",
            Lf(stdout));
        Assert.Empty(_f.LineageOf(X).Discarded);
    }

    [Fact]
    public void BClearsA_AMachineThatNeverMergedHoldsAAsCurrent_FullSync_AIsGone_NoWarning_AlsoAfterABurn()
    {
        foreach (var burnFirst in new[] { false, true })
        {
            var name = burnFirst ? "burned-x" : "x";
            _f.Conflict(name);
            var aCopy = File.ReadAllBytes(_f.Path(name) + Copy);
            _f.FoldOnB(name);
            Assert.Equal(0, B.Run("", "conflicts", "--clear", name).Exit);
            if (burnFirst)
            {
                // A burned its value before it ever merged.
                var main = File.ReadAllBytes(_f.Path(name));
                File.WriteAllBytes(_f.Path(name), aCopy);
                A.Ok("", "burn", name, "seen");
                aCopy = File.ReadAllBytes(_f.Path(name));
                File.WriteAllBytes(_f.Path(name), main);
            }
            File.WriteAllBytes(_f.Path(name) + Copy, aCopy);

            var get = A.Run("", "get", name);
            B.Ok("", "field", "set", name, "note=synced");

            Assert.DoesNotContain("⚠", get.Err);
            Assert.Empty(_f.LineageOf(name).Discarded);
        }
    }

    [Fact]
    public void ThreeMachines_CAcknowledges_BClears_AUnchanged_InEveryOrder_TheEntryIsGone()
    {
        var c = _f.Add("discarded-c");
        _f.Conflict();
        var aCopy = File.ReadAllBytes(_f.Path(X) + Copy);
        _f.FoldOnB();
        Assert.Equal(0, c.Run("", "conflicts", "--ack", X).Exit);
        Assert.Equal(0, B.Run("", "conflicts", "--clear", X).Exit);
        var cleared = File.ReadAllBytes(_f.Path(X));
        var retired = _f.LineageOf(X).Retired;

        foreach (var order in new[] { new[] { A, B, c }, [A, c, B], [B, A, c], [B, c, A], [c, A, B], [c, B, A] })
        {
            // Brief T61: every machine saw the previous order's field sets, so writing the cleared record back is a
            // rollback on all three; each pass replays the same starting state on every machine, which no second machine
            // can play, so the machines forget what they saw (their seen-records) first. No assertion changed.
            foreach (var machine in new[] { A, B, c })
                foreach (var seen in Directory.GetFiles(machine.Dir, "seen-records-*"))
                    File.Delete(seen);
            File.WriteAllBytes(_f.Path(X), cleared);
            File.WriteAllBytes(_f.Path(X) + Copy, aCopy);
            foreach (var machine in order)
                machine.Ok("", "field", "set", X, "note=" + Short(machine));
            Assert.Empty(_f.LineageOf(X).Discarded);
            Assert.Equal(retired.Select(s => s.ToString()), _f.LineageOf(X).Retired.Select(s => s.ToString()));
        }
    }

    [Fact]
    public void AClearOnAFirstValueRecord_ThenAStaleCopyHoldingTheEntry_DoesntBringItBack_AndRestoreLikewise()
    {
        foreach (var restore in new[] { false, true })
        {
            var name = restore ? "r" : "c";
            _f.SetNow(A, T0.AddSeconds(10));
            A.Ok("first-a", "ingest", name);
            var aBytes = File.ReadAllBytes(_f.Path(name));
            File.Delete(_f.Path(name));
            _f.SetNow(B, T0.AddSeconds(20));
            B.Ok("first-b", "ingest", name);
            File.WriteAllBytes(_f.Path(name) + Copy, aBytes);
            _f.SetAll(T0.AddMinutes(1));
            _f.FoldOnB(name);
            var stale = File.ReadAllBytes(_f.Path(name));
            Assert.Single(_f.LineageOf(name).Discarded);

            Assert.Equal(0, (restore ? B.Run("", "restore", name, "--discarded") : B.Run("", "conflicts", "--clear", name)).Exit);
            File.WriteAllBytes(_f.Path(name) + Copy, stale);
            B.Ok("", "field", "set", name, "note=synced");

            Assert.Empty(_f.LineageOf(name).Discarded);
        }
    }

    // ── --stamp ─────────────────────────────────────────────────────────────────────

    /// <summary>Two entries at one HLC whose origins share their first 8 hex digits (the second's section is the first's).</summary>
    private (DiscardedValue Real, DiscardedValue Twin) Twins()
    {
        Folded();
        var real = _f.LineageOf(X).Discarded.Single();
        var origin = (byte[])real.Version.Origin.Clone();
        origin[^1] ^= 0x01;
        var twin = real with { Version = new Stamp(real.Version.Hlc, origin) };
        var both = new[] { real, twin }.OrderBy(e => e.Version).ToList();
        EditLineage(X, l => l with { Discarded = both });
        return (real, twin);
    }

    [Fact]
    public void Stamp_TwoEntriesSharingTheShortForm_AreAmbiguous_TheFullFormPicksOne()
    {
        var (real, _) = Twins();
        var shortForm = real.Version.ToString();
        var ambiguous = $"Two values of '{X}' match the stamp {shortForm}; give it in full, as 'tswap conflicts {X} --json' shows it.";

        foreach (var args in new[]
                 {
                     new[] { "restore", X, "--discarded", "--stamp", shortForm }, ["conflicts", "--ack", X, "--stamp", shortForm],
                     ["conflicts", "--clear", X, "--stamp", shortForm],
                 })
        {
            var (exit, _, stderr) = A.Run("", args);
            Assert.Equal(1, exit);
            Assert.Contains(ambiguous, stderr);
        }

        Assert.Equal(0, A.Run("", "conflicts", "--ack", X, "--stamp", Full(real.Version)).Exit);
        Assert.Single(_f.LineageOf(X).Discarded.Single(e => e.Version.Equals(real.Version)).Acknowledgements);
        var restored = A.Run("", "restore", X, "--discarded", "--stamp", Full(real.Version));
        Assert.True(restored.Exit == 0, restored.Err);
        Assert.Equal("from-a", A.Get(X));
        Assert.Equal(0, A.Run("", "conflicts", "--clear", X, "--stamp", Full(_f.LineageOf(X).Discarded.Single().Version)).Exit);
        Assert.Empty(_f.LineageOf(X).Discarded);
    }

    [Theory]
    [InlineData("1.2@abcdef01\n")]
    [InlineData("+1.2@abcdef01")]
    [InlineData("99999999999999999999.0@aaaaaaaa")]
    [InlineData("1.99999999999@aaaaaaaa")]
    [InlineData("1.2@abcdef0")]
    [InlineData("nonsense")]
    public void Stamp_NotAStamp_GivesTheNotAStampText_ForEachCommand(string stamp)
    {
        Folded();
        var before = _f.Snapshot();
        var text = $"'--stamp {Validation.Printable(stamp)}' is not a stamp: give it as 'tswap conflicts {X}' prints it " +
            "(<ms>.<logical>@<8 hex digits>) or in full (@<32 hex digits>).";

        foreach (var args in new[]
                 {
                     new[] { "restore", X, "--discarded", "--stamp", stamp }, ["conflicts", "--ack", X, "--stamp", stamp],
                     ["conflicts", "--clear", X, "--stamp", stamp],
                 })
        {
            var (exit, _, stderr) = A.Run("", args);
            Assert.Equal(1, exit);
            Assert.Contains(text, stderr);
        }
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void Stamp_MatchingNoEntry_GivesTheNoneText_AndHexCaseAndLeadingZerosDontMatter()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();
        var unknown = $"{entry.Version.Hlc.PhysicalMs + 5}.0@{Short(A)}";

        var none = A.Run("", "conflicts", "--ack", X, "--stamp", unknown);
        var upper = A.Run("", "conflicts", "--ack", X, "--stamp", $"0{entry.Version.Hlc}@{Short(A).ToUpperInvariant()}");

        Assert.Equal(1, none.Exit);
        Assert.Contains($"No discarded value of '{X}' has the stamp {unknown}; see 'tswap conflicts {X}'.", none.Err);
        Assert.True(upper.Exit == 0, upper.Err);
    }

    // ── usage ───────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("--ack x --json")]
    [InlineData("--clear x --json")]
    [InlineData("--ack x --clear x")]
    [InlineData("y --ack x")]
    [InlineData("x y")]
    [InlineData("--ack")]
    [InlineData("--ack --by me")]
    [InlineData("--stamp 1.2@abcdef01")]
    [InlineData("x --stamp 1.2@abcdef01")]
    [InlineData("--clear x --by me")]
    [InlineData("--ack x --stamp 1.2@abcdef01 --stamp 1.2@abcdef01")]
    [InlineData("--bogus")]
    [InlineData("--clear --x")]
    [InlineData("--json --json")]
    [InlineData("--ack x --by")]
    [InlineData("--stamp 1.2@abcdef01 --ack x")]
    [InlineData("--by me --ack x")]
    [InlineData("--stamp 1.2@abcdef01 --clear x")]
    public void Usage_Errors_ExitOne_TheUsageLine_NothingOpened_AlsoWithoutSudo(string args)
    {
        Folded();
        var before = _f.Snapshot();
        A.Sudo = false;

        var (exit, stdout, stderr) = _f.Cli(A, "", ["conflicts", .. args.Split(' ')]);

        Assert.Equal(1, exit);
        Assert.Equal(
            "Usage: tswap conflicts [name] [--json] | tswap conflicts --ack <name> [--stamp S] [--by LABEL] | " +
            "sudo tswap conflicts --clear <name> [--stamp S]",
            stderr.Trim().Replace("❌ Error: ", "", StringComparison.Ordinal));
        Assert.Empty(stdout);
        Assert.Empty(_f.RecordsDecrypted);
        Assert.DoesNotContain("command requires", stderr); // platform-neutral: no sudo refusal on any OS
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void Usage_OptionsInTheOtherOrder_AreAccepted()
    {
        Folded();
        var entry = _f.LineageOf(X).Discarded.Single();

        var json = A.Run("", "conflicts", "--json", X);
        var ack = A.Run("", "conflicts", "--ack", X, "--by", "me", "--stamp", entry.Version.ToString());

        Assert.Equal(0, json.Exit);
        using (JsonDocument.Parse(json.Out)) { }
        Assert.True(ack.Exit == 0, ack.Err);
        Assert.Equal("me", _f.LineageOf(X).Discarded.Single().Acknowledgements.Single().By);
    }
}
