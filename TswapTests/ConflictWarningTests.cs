using System.Text;
using System.Text.Json;
using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 4: what a person sees of a value a merge set aside: the per-secret warning
/// (<c>ConflictWarnings.ForSecret</c>), the summary line (<c>ConflictWarnings.Summary</c>), <c>names</c>' mark, the fold
/// notes and the hook (<c>RecordVaultStore.ConflictCreated</c>), ruling R8's load warning. Machines A and B share one
/// vault folder; a sync tool's conflict is a <c>&lt;hash&gt;.sync-conflict-20261114-162020-ABCDEF</c> copy. Values are
/// inert markers, and no row prints one.
/// </summary>
public sealed class ConflictWarningTests : IDisposable
{
    private const string Copy = ".sync-conflict-20261114-162020-ABCDEF";
    private const string X = "sync-conflict-test";
    private static readonly DateTimeOffset T0 = DateTimeOffset.Parse("2026-11-14T16:20:00Z", System.Globalization.CultureInfo.InvariantCulture);

    private readonly SimulatedYubiKeyService _keys = SimulatedYubiKeyService.WithKeys(SerialA);
    private readonly FleetMachine _a;
    private readonly FleetMachine _b;
    private readonly byte[] _key;
    private DateTimeOffset _nowA = T0;
    private DateTimeOffset _nowB = T0;

    public ConflictWarningTests()
    {
        _a = new FleetMachine("conflict-a", _keys) { Clock = () => _nowA };
        _key = VaultKey(_a, InitRecordVault(_a));
        _b = new FleetMachine("conflict-b", _keys) { Clock = () => _nowB };
        // B shares A's vault folder, with an origin of its own.
        File.WriteAllText(_b.ConfigPath, JsonSerializer.Serialize(
            _a.Config with { OriginId = RecordVaultStore.NewOriginId(), LastHlc = null }, TswapJsonContext.Default.Config));
    }

    public void Dispose()
    {
        _a.Dispose();
        _b.Dispose();
    }

    private static string Short(FleetMachine machine) => Convert.ToHexStringLower(Convert.FromBase64String(machine.Config.OriginId!))[..8];

    private string Path(string name) => RecordFile(_a, _key, name);

    private string FileOf(string name) => System.IO.Path.GetFileName(Path(name));

    private ValueLineage LineageOf(string name) =>
        ValueLineageCodec.Read(ReadRecord(_a, _key, name).Extensions).Lineage ?? ValueLineage.None;

    /// <summary>
    /// Burned <paramref name="name"/> (so rotating needs no sudo); A rotates it to <paramref name="a"/> at 16:20:16 and B to
    /// <paramref name="b"/> at 16:20:20, concurrently: B's write is the main file, A's a sync-conflict copy (or the reverse).
    /// </summary>
    private void Conflict(string name = X, string a = "from-a", string b = "from-b", bool reversed = false)
    {
        _nowA = T0;
        _a.Ok("v0-marker", "ingest", name);
        _a.Ok("", "burn", name, "test");
        var v0 = File.ReadAllBytes(Path(name));
        _nowA = T0.AddSeconds(16);
        _a.Ok(a, "ingest", "--rotate", name);
        var aBytes = File.ReadAllBytes(Path(name));
        File.WriteAllBytes(Path(name), v0);
        _nowB = T0.AddSeconds(20);
        _b.Ok(b, "ingest", "--rotate", name);
        if (reversed)
        {
            File.WriteAllBytes(Path(name) + Copy, File.ReadAllBytes(Path(name)));
            File.WriteAllBytes(Path(name), aBytes);
        }
        else
            File.WriteAllBytes(Path(name) + Copy, aBytes);
        _nowA = _nowB = T0.AddMinutes(1);
    }

    /// <summary>B writes the folded record (a field set: no value changes), so the entry is in the main file.</summary>
    private void FoldOnB(string name = X)
    {
        _b.Ok("", "field", "set", name, "note=folded");
        Assert.False(File.Exists(Path(name) + Copy));
    }

    private string Replaced(string name = X) =>
        $"⚠ {name}: two machines changed its value at the same time. The value machine {Short(_a)} (this machine) wrote at " +
        $"2026-11-14T16:20:16Z was replaced by the one machine {Short(_b)} wrote at 2026-11-14T16:20:20Z. tswap kept the replaced " +
        $"value. If a service was updated with it, see 'tswap conflicts {name}'.";

    private static int Count(string text, string part) => text.Split(part).Length - 1;

    /// <summary>
    /// A warning line for an entry a load's fold made in memory only: until the record is next written, the set-aside value
    /// is in one of the record's files (the main file or a conflicted copy, whichever lost), so every one must survive.
    /// </summary>
    private static string InMemoryOnly(string line, string name = X) =>
        line[..^1] + $" (the merge is in memory only until '{name}' is next written; don't delete any of its files).";

    // ── names ───────────────────────────────────────────────────────────────────────

    [Fact]
    public void Names_OfAFoldedConflict_PrintsTheSummary_MarksItConflict_AndNoValue()
    {
        Conflict();
        FoldOnB();
        _a.Ok("plain-marker", "ingest", "other");

        var (exit, stdout, stderr) = _a.Run("", "names");
        var (_, json, _) = _a.Run("", "names", "--json");

        Assert.Equal(0, exit);
        Assert.Contains($"⚠ 1 secret has a value a merge set aside: {X}. See 'tswap conflicts'.", stderr);
        Assert.Matches($@"(?m)^{X}  \S+ \S+ \[CONFLICT\]\r?$", stdout);
        Assert.DoesNotContain("[CONFLICT]", stdout.Split('\n').Single(l => l.StartsWith("other", StringComparison.Ordinal)));
        using var doc = JsonDocument.Parse(json);
        var entries = doc.RootElement.EnumerateArray().ToDictionary(e => e.GetProperty("name").GetString()!);
        Assert.True(entries[X].GetProperty("conflict").GetBoolean());
        Assert.False(entries["other"].TryGetProperty("conflict", out _));
        foreach (var text in new[] { stdout, stderr, json })
            Assert.DoesNotContain("from-", text);
    }

    [Fact]
    public void Names_WithTwoAndWithSevenSecretsThatWarn_PrintsTheSummaryExactly()
    {
        foreach (var n in new[] { "a", "b" })
            Conflict(n);
        foreach (var n in new[] { "a", "b" })
            FoldOnB(n);
        Assert.Contains("⚠ 2 secrets have values a merge set aside: a, b. See 'tswap conflicts'." + Environment.NewLine, _a.Run("", "names").Err);

        foreach (var n in new[] { "c", "d", "e", "f", "g" })
            Conflict(n);
        foreach (var n in new[] { "c", "d", "e", "f", "g" })
            FoldOnB(n);
        Assert.Contains("⚠ 7 secrets have values a merge set aside: a, b, c, d, e and 2 more. See 'tswap conflicts'." + Environment.NewLine,
            _a.Run("", "names").Err);
    }

    /// <summary>B deletes x while A's rotation was in flight: the fold keeps A's value on the tombstone.</summary>
    private void DeletedWhileRotated()
    {
        Conflict();
        var aBytes = File.ReadAllBytes(Path(X) + Copy);
        File.Delete(Path(X) + Copy);
        _nowB = T0.AddSeconds(30);
        _b.Ok("", "delete", X);
        File.WriteAllBytes(Path(X) + Copy, aBytes);
    }

    [Fact]
    public void Names_OfATombstoneWithAnEntry_NamesItDeleted()
    {
        DeletedWhileRotated();
        _a.Ok("", "vault", "reindex");
        Assert.False(File.Exists(Path(X) + Copy));
        Assert.Single(LineageOf(X).Discarded);

        var stderr = _a.Run("", "names").Err;

        Assert.Contains($"⚠ 1 secret has a value a merge set aside: {X} (deleted). See 'tswap conflicts'.", stderr);
    }

    // ── the per-secret warning ──────────────────────────────────────────────────────

    [Fact]
    public void Get_WarnsTheReplacedForm_BeforeTheFold_AndAfterIt()
    {
        Conflict();

        var before = _a.Run("", "get", X);
        FoldOnB();
        var after = _a.Run("", "get", X);

        foreach (var (exit, stdout, stderr) in new[] { before, after })
        {
            Assert.Equal(0, exit);
            Assert.Equal("from-b", stdout.Trim());
            Assert.Equal(1, Count(stderr, "⚠"));
        }
        // Whole-feature review r1 (GLM Important 2), r2 (GLM I-1): before any write the merge is in memory only, and the
        // line says so; once the fold is written, it doesn't.
        Assert.Contains(InMemoryOnly(Replaced()) + Environment.NewLine, before.Err);
        Assert.Contains(Replaced() + Environment.NewLine, after.Err);
        Assert.DoesNotContain("in memory only", after.Err);
    }

    [Fact]
    public void Get_WithTheCopyAsMainAndTheNewerAsCopy_GivesTheSameWarning()
    {
        Conflict(reversed: true);

        var (exit, _, stderr) = _a.Run("", "get", X);

        Assert.Equal(0, exit);
        Assert.Equal(1, Count(stderr, InMemoryOnly(Replaced())));
    }

    [Fact]
    public void TwoMachinesRotatingToTheSameValue_WarnNothing_AndNamesHasNoMark()
    {
        Conflict(a: "same-marker", b: "same-marker");

        var get = _a.Run("", "get", X);
        FoldOnB();
        var names = _a.Run("", "names");

        Assert.DoesNotContain("⚠", get.Err + names.Err);
        Assert.DoesNotContain("[CONFLICT]", names.Out);
        Assert.Single(LineageOf(X).Discarded);
    }

    [Fact]
    public void AnEntryThatIsAlsoThePreviousValue_IsSilent_AndNotInNamesJson()
    {
        Conflict();
        FoldOnB();
        // The entry's set is the previous value's (as when the value a merge set aside is the one the winner replaced).
        var record = ReadRecord(_a, _key, X);
        var lineage = ValueLineageCodec.Read(record.Extensions).Lineage!;
        var entry = lineage.Discarded.Single() with { Fingerprints = record.Previous!.Fingerprints };
        Older032.Plant(_a, _key, record with { Extensions = ValueLineageCodec.With(record.Extensions, lineage with { Discarded = [entry] }) });

        var get = _a.Run("", "get", X);
        var names = _a.Run("", "names", "--json");

        Assert.DoesNotContain("⚠", get.Err + names.Err);
        Assert.DoesNotContain("\"conflict\"", names.Out);
    }

    [Fact]
    public void Get_AfterTheCurrentValueMovedOn_WarnsTheMovedOnForm()
    {
        Conflict();
        FoldOnB();
        _nowB = T0.AddMinutes(5);
        _b.Ok("from-b-2", "ingest", "--rotate", X);

        var (_, _, stderr) = _a.Run("", "get", X);

        Assert.Contains(
            $"⚠ {X}: two machines changed its value at the same time. The value machine {Short(_a)} (this machine) wrote at " +
            $"2026-11-14T16:20:16Z was set aside by a merge; the current value is the one machine {Short(_b)} wrote at " +
            $"2026-11-14T16:25:00Z. tswap kept the replaced value. If a service was updated with it, see 'tswap conflicts {X}'.", stderr);
    }

    [Fact]
    public void ATombstoneWithAnEntry_WarnsTheTombstoneForm()
    {
        DeletedWhileRotated();

        var (_, _, stderr) = _a.Run("", "names");

        Assert.Contains(InMemoryOnly(
            $"⚠ {X}: it was deleted while machine {Short(_a)} (this machine) changed its value (at 2026-11-14T16:20:16Z). " +
            $"tswap kept that value. See 'tswap conflicts {X}'."), stderr);
    }

    [Fact]
    public void AnEarlierLifeEntry_WarnsTheEarlierLifeForm()
    {
        _a.Ok("v0-marker", "ingest", X);
        _a.Ok("", "burn", X, "test");
        var v0 = File.ReadAllBytes(Path(X));
        _nowA = T0.AddSeconds(16);
        _a.Ok("from-a", "ingest", "--rotate", X);
        var aBytes = File.ReadAllBytes(Path(X));
        File.WriteAllBytes(Path(X), v0);
        // B deletes x and creates it again while A's rotation was in flight.
        _nowB = T0.AddSeconds(20);
        _b.Ok("", "delete", X);
        _nowB = T0.AddSeconds(30);
        _b.Ok("new-life-marker", "ingest", X);
        File.WriteAllBytes(Path(X) + Copy, aBytes);
        _nowA = T0.AddMinutes(1);

        var (_, _, stderr) = _a.Run("", "get", X);

        Assert.Contains(InMemoryOnly(
            $"⚠ {X}: tswap kept a value machine {Short(_a)} (this machine) wrote at 2026-11-14T16:20:16Z that may be from before " +
            $"'{X}' was deleted or created again elsewhere. See 'tswap conflicts {X}'."), stderr);
    }

    [Fact]
    public void Run_OfAnotherSecret_PrintsNoWarning()
    {
        Conflict();
        FoldOnB();
        _a.Ok("plain-marker", "ingest", "other");

        var (exit, _, stderr) = RunChild(_ => "", "psql", "{{other}}");

        Assert.Equal(0, exit);
        Assert.DoesNotContain("⚠", stderr);
    }

    [Fact]
    public void Run_OfTheSecret_WarnsOnce()
    {
        Conflict();
        FoldOnB();

        var (exit, _, stderr) = RunChild(_ => "", "psql", $"{{{{{X}}}}}", $"{{{{{X}:previous}}}}");

        Assert.Equal(0, exit);
        Assert.Equal(1, Count(stderr, Replaced()));
    }

    [Fact]
    public void Import_OfABackupNamingTheSecret_WarnsOnce_BesideItsSkippedLine_AndImportsTheNewOne()
    {
        Conflict();
        FoldOnB();
        var backup = System.IO.Path.Combine(_a.Dir, "backup.enc");
        _a.Ok("plain-marker", "ingest", "new-one");
        _a.Ok("pass\npass\n", "export", backup);
        _a.Ok("", "delete", "new-one");

        var (exit, stdout, stderr) = _a.Run("pass\n", "import", backup);

        Assert.Equal(0, exit);
        Assert.Equal(1, Count(stderr, Replaced()));
        Assert.Contains($"⚠ Skipped '{X}' (already exists)", stdout);
        Assert.Equal("plain-marker", _a.Get("new-one"));
    }

    // ── the fold hook and its notes ─────────────────────────────────────────────────

    [Fact]
    public void AFoldThatCreatesAnEntry_OnNames_WarnsInFull_AndTheSummaryNamesOnlyTheOthers()
    {
        // x's conflict first, so its times are the ones Replaced() names; y's fold is written, x's is not.
        Conflict();
        Conflict("y");
        FoldOnB("y");

        var withY = _a.Run("", "names").Err;
        Assert.Equal(1, Count(withY, InMemoryOnly(Replaced())));
        Assert.Contains("⚠ 1 secret has a value a merge set aside: y. See 'tswap conflicts'.", withY);

        _a.Ok("", "delete", "y");
        var alone = _a.Run("", "names").Err;
        Assert.Equal(1, Count(alone, InMemoryOnly(Replaced())));
        Assert.DoesNotContain("set aside: ", alone);
    }

    [Fact]
    public void TheFoldOfAConflict_OnARun_PrintsTheWarningInsteadOfTheCopysNote()
    {
        Conflict();

        var (_, _, stderr) = RunChild(_ => "", "psql", $"{{{{{X}}}}}");

        Assert.Equal(1, Count(stderr, InMemoryOnly(Replaced())));
        Assert.DoesNotContain("Note: record", stderr);
    }

    [Fact]
    public void ACopyThatLostNothing_KeepsItsNote_WithTheName()
    {
        _a.Ok("v0-marker", "ingest", X);
        _a.Ok("", "burn", X, "test");
        var v0 = File.ReadAllBytes(Path(X));
        _nowA = T0.AddSeconds(16);
        _a.Ok("from-a", "ingest", "--rotate", X);
        // The stale copy holds v0, which the main file's rotation replaced: nothing is set aside.
        File.WriteAllBytes(Path(X) + Copy, v0);

        var (exit, _, stderr) = _a.Run("from-a-2", "ingest", "--rotate", X);

        Assert.Equal(0, exit);
        Assert.Contains($"Note: record {FileOf(X)} ('{X}') has a Syncthing conflicted copy ({FileOf(X)}{Copy}): version ", stderr);
        Assert.DoesNotContain("⚠", stderr);
    }

    [Fact]
    public void AFoldOnDelete_ThatCreatesAnEntry_WarnsOnce()
    {
        Conflict();

        var (exit, _, stderr) = _a.Run("", "delete", X);

        Assert.Equal(0, exit);
        Assert.Equal(1, Count(stderr, InMemoryOnly(Replaced())));
    }

    // ── acknowledgements, clears and Forgotten, through the vault ────────────────────

    private RecordVaultStore StoreOf(FleetMachine machine) => new(machine.Dir, time: new FuncTimeProvider(machine.Clock!));

    private void Write(FleetMachine machine, Action<VaultWriter> stage)
    {
        using var writer = new VaultWriter(StoreOf(machine), _key, TextWriter.Null);
        stage(writer);
        writer.Commit();
    }

    /// <summary>Rewrites <paramref name="name"/>'s main file with its lineage edited.</summary>
    private void PlantLineage(string name, Func<ValueLineage, ValueLineage> edit)
    {
        var record = ReadRecord(_a, _key, name);
        Older032.Plant(_a, _key, record with { Extensions = ValueLineageCodec.With(record.Extensions, edit(ValueLineageCodec.Read(record.Extensions).Lineage!)) });
    }

    [Fact]
    public void AnEntryAcknowledgedOnB_IsOpenOnA_TheWritersMachine_AndAcknowledgedOnB()
    {
        Conflict();
        FoldOnB();
        Write(_b, w => w.Acknowledge(X, null, null, Convert.FromBase64String(_b.Config.OriginId!)));

        Assert.Equal(1, Count(_a.Run("", "get", X).Err, Replaced()));
        Assert.DoesNotContain("⚠", _b.Run("", "get", X).Err);
    }

    [Fact]
    public void NineAcknowledgements_TheEightKeptAllFromOtherMachines_AreOpenOnTheWritersMachine_AcknowledgedElsewhere()
    {
        Conflict();
        FoldOnB();
        Write(_a, w => w.Acknowledge(X, null, null, Convert.FromBase64String(_a.Config.OriginId!)));
        Assert.DoesNotContain("⚠", _a.Run("", "get", X).Err);
        for (var i = 1; i <= 8; i++)
        {
            _nowB = T0.AddMinutes(1 + i);
            Write(_b, w => w.Acknowledge(X, LineageOf(X).Discarded.Single().Version.ToString(), $"b{i}", Convert.FromBase64String(_b.Config.OriginId!)));
        }
        var acks = LineageOf(X).Discarded.Single().Acknowledgements;
        Assert.Equal(8, acks.Count);
        Assert.All(acks, a => Assert.StartsWith("b", a.By));

        Assert.Equal(1, Count(_a.Run("", "get", X).Err, Replaced()));
        Assert.DoesNotContain("⚠", _b.Run("", "get", X).Err);
    }

    [Fact]
    public void BClearsTheEntry_AndAsCopy_StillHoldingItAsCurrent_FoldsOnA_WithNoWarning()
    {
        Conflict();
        var aBytes = File.ReadAllBytes(Path(X) + Copy);
        FoldOnB();
        Write(_b, w => w.ClearDiscarded(X, null));
        Assert.Empty(LineageOf(X).Discarded);
        File.WriteAllBytes(Path(X) + Copy, aBytes);

        var get = _a.Run("", "get", X);
        var names = _a.Run("", "names");

        Assert.DoesNotContain("⚠", get.Err + names.Err);
        Assert.DoesNotContain("[CONFLICT]", names.Out);
    }

    [Fact]
    public void AStaleAcknowledgedEntry_AtOrBelowForgotten_ComesBack_AndWarns()
    {
        Conflict();
        FoldOnB();
        Write(_a, w => w.Acknowledge(X, null, null, Convert.FromBase64String(_a.Config.OriginId!)));
        Assert.DoesNotContain("⚠", _a.Run("", "get", X).Err);
        // As after 65 retirements pushed the entry's stamp out of Retired: Forgotten at or above it.
        PlantLineage(X, l => l with { Forgotten = l.Discarded.Single().Version });

        Assert.Equal(1, Count(_a.Run("", "get", X).Err, Replaced()));
    }

    /// <summary>
    /// M holds an entry under C's current version c whose value is M's current value (silent as "current", as after a
    /// merge of two rotations to one value). C, unmerged, rotates twice (c joins its Superseded); after the merge the entry
    /// is silent as "superseded". The same two rotations on M itself make it warn after the second (c is then neither the
    /// current, the previous nor superseded).
    /// </summary>
    [Fact]
    public void ASameValueEntry_UnderACopysCurrentVersion_IsSilentBySupersededAfterTheMerge_ButWarnsWhenTheRotationsRunOnTheMergedRecord()
    {
        _a.Ok("same-marker", "ingest", X);
        _a.Ok("", "burn", X, "test");
        var c = ReadRecord(_a, _key, X);
        _nowA = T0.AddSeconds(10);
        _a.Ok("same-marker", "ingest", "--rotate", X);
        var rotated = ReadRecord(_a, _key, X);
        var lineage = ValueLineageCodec.Read(rotated.Extensions).Lineage!;
        // M: the current value m, no previous, and c as an entry.
        var mRecord = rotated with
        {
            Previous = null,
            Sealed = new Dictionary<Stamp, byte[]> { [rotated.Version] = rotated.Sealed![rotated.Version] },
            Extensions = ValueLineageCodec.With(rotated.Extensions, lineage with
            {
                Discarded = [new DiscardedValue(c.Version, null, [], c.Fingerprints, c.Sealed![c.Version])],
            }),
        };
        Older032.Plant(_a, _key, mRecord);
        var m = File.ReadAllBytes(Path(X));
        Assert.DoesNotContain("⚠", _a.Run("", "get", X).Err);

        // C rotates twice before the merge (B, from the record as it was at c).
        File.WriteAllBytes(Path(X), SecretRecordCodec.Encode(c, _key, 3));
        _nowB = T0.AddSeconds(20);
        _b.Ok("c1-marker", "ingest", "--rotate", X);
        _nowB = T0.AddSeconds(30);
        _b.Ok("c2-marker", "ingest", "--rotate", X);
        File.WriteAllBytes(Path(X) + Copy, m);
        _nowA = T0.AddMinutes(1);
        using (var merged = StoreOf(_a).OpenSecret(X, _key))
        {
            var view = ConflictDisplay.Of(merged!.Metadata, Convert.FromBase64String(_a.Config.OriginId!)).Single(v => v.Entry.Version.Equals(c.Version));
            Assert.Equal("superseded", view.SameAs);
        }
        Assert.DoesNotContain("wrote at 2026-11-14T16:20:00Z", _a.Run("", "get", X).Err);

        // The same two rotations on M itself.
        File.Delete(Path(X) + Copy);
        // Brief T61: A saw C's later versions (the merge above), so writing m back is a rollback on A. No second machine can
        // play "M itself", so A forgets what it saw (its seen-records) before the reset; no assertion changed.
        foreach (var seen in Directory.GetFiles(_a.Dir, "seen-records-*"))
            File.Delete(seen);
        File.WriteAllBytes(Path(X), m);
        _nowA = T0.AddMinutes(2);
        _a.Ok("m1-marker", "ingest", "--rotate", X);
        Assert.DoesNotContain("⚠", _a.Run("", "get", X).Err);
        _nowA = T0.AddMinutes(3);
        _a.Ok("m2-marker", "ingest", "--rotate", X);
        Assert.Contains($"⚠ {X}: two machines changed its value at the same time. The value machine {Short(_a)} (this machine) wrote at " +
            "2026-11-14T16:20:00Z was set aside by a merge;", _a.Run("", "get", X).Err);
    }

    // ── a set-less entry (row 1333) ─────────────────────────────────────────────────

    /// <summary>x's one entry loses its fingerprint set (as a format 2 loser sealed without one, or a damaged section).</summary>
    private void SetLessEntry()
    {
        Conflict();
        FoldOnB();
        PlantLineage(X, l => l with { Discarded = [l.Discarded.Single() with { Fingerprints = null }] });
        _a.Ok("other-marker", "ingest", "s");
    }

    [Fact]
    public void ASetLessEntry_MakesItsRecordNotFingerprinted_FieldValueWritesAndAdoptRefused_TheOthersWritten()
    {
        SetLessEntry();
        var before = Directory.GetFiles(_a.RecordsDir).ToDictionary(f => f, f => Convert.ToHexString(File.ReadAllBytes(f)));
        var refusal = (string command) =>
            TswapCli.Commands.FieldCommand.NotFingerprintedRefusal("tswap", command, 1);

        var set = _a.Run("", "field", "set", X, "k=v");
        var rotate = _a.Run("v-next", "ingest", "--rotate", X, "--field", "k=v");
        var adopt = _a.Run("", "field", "adopt", X, "username", "--from", "s");

        Assert.Equal(1, set.Exit);
        Assert.Contains(refusal("field set"), set.Err);
        Assert.Contains(refusal("ingest --rotate"), rotate.Err);
        Assert.Contains(refusal("field adopt"), adopt.Err);
        Assert.Equal(before, Directory.GetFiles(_a.RecordsDir).ToDictionary(f => f, f => Convert.ToHexString(File.ReadAllBytes(f))));

        _a.Ok("", "field", "unset", X, "note");
        _nowA = T0.AddMinutes(5);
        _a.Ok("v-next", "ingest", "--rotate", X);
        _a.Ok("", "burn", X, "seen");
        Assert.Equal("v-next", _a.Get(X));
    }

    [Fact]
    public void ASetLessEntry_RefusesRedact_AsNotFullyFingerprinted()
    {
        SetLessEntry();
        var file = System.IO.Path.Combine(_a.Dir, "input.txt");
        File.WriteAllText(file, "nothing here\n");

        var (exit, _, stderr) = _a.Run("", "redact", file);

        Assert.Equal(1, exit);
        Assert.Contains(TswapCli.FingerprintTexts.Refusal("tswap", "redact", 1, changesFile: false), stderr);
    }

    // ── ruling R8's load warning ────────────────────────────────────────────────────

    private string R8Warning(string name = X) =>
        $"Warning: record {FileOf(name)} carries value lineage written by a newer tswap; this one keeps it as it is but can't keep, " +
        "list, use or mask the values a merge set aside for that secret ('tswap conflicts' can't show them and redact and run don't " +
        "mask them). Upgrade tswap.";

    private void PlantNewer(string name, Stamp? write = null, string? suffix = null)
    {
        var record = ReadRecord(_a, _key, name);
        Older032.Plant(_a, _key, record with
        {
            Write = write ?? record.Write,
            Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), new RecordExtension(ValueLineageCodec.Type, [2, 0xAB])],
        }, suffix);
    }

    [Theory]
    [InlineData("names")]
    [InlineData("get")]
    [InlineData("burned")]
    public void ANewerFormatLineage_WarnsOnce_OnEveryPath(string command)
    {
        _a.Ok("v0-marker", "ingest", X);
        PlantNewer(X);
        string[] args = command == "get" ? ["get", X] : [command];

        var (exit, _, stderr) = _a.Run("", args);

        Assert.Equal(0, exit);
        Assert.Equal(1, Count(stderr, R8Warning()));
    }

    /// <summary>
    /// Code review t4r1 (GLM M5): a load whose writer is TextWriter.Null (as export's metadata view) prints nothing and so
    /// silences nothing: a later load on the same store with a real writer prints the R8 line, once.
    /// </summary>
    [Fact]
    public void ANewerFormatLineage_ALineNobodySaw_SilencesNothing()
    {
        _a.Ok("v0-marker", "ingest", X);
        PlantNewer(X);
        var store = StoreOf(_a);
        var seen = new StringWriter();

        store.LoadMetadata(_key, TextWriter.Null);
        store.LoadMetadata(_key, seen);
        store.LoadMetadata(_key, seen);

        Assert.Equal(1, Count(seen.ToString(), R8Warning()));
    }

    [Fact]
    public void ANewerFormatLineage_OnARunThatReadsItOnTwoPaths_WarnsOnce()
    {
        _a.Ok("v0-marker", "ingest", X);
        PlantNewer(X);

        // run loads every record's metadata, then opens x alone to resolve its token.
        var (exit, _, stderr) = RunChild(_ => "", "psql", $"{{{{{X}}}}}");

        Assert.Equal(0, exit);
        Assert.Equal(1, Count(stderr, R8Warning()));
    }

    [Fact]
    public void ANewerFormatLineage_OnTheCopyWithTheSmallerWriteStamp_SetsNothingAside_AndWarnsOnce()
    {
        _a.Ok("v0-marker", "ingest", X);
        var record = ReadRecord(_a, _key, X);
        _nowA = T0.AddSeconds(30);
        _a.Ok("v1-marker", "ingest", "--rotate", X);
        _a.Ok("", "burn", X, "seen");
        // The older life of x, under a newer build's lineage, as a sync conflict copy with the smaller write stamp.
        var version = new Stamp(new Hlc(record.Version.Hlc.PhysicalMs + 1, 0), Convert.FromBase64String(_b.Config.OriginId!));
        Older032.Plant(_a, _key, record with
        {
            Value = "other-marker"u8.ToArray(),
            Version = version,
            Write = version,
            Previous = null,
            Sealed = null,
            Fingerprints = Fingerprints(_key, "other-marker"u8.ToArray()),
            Extensions = [new RecordExtension(ValueLineageCodec.Type, [2, 0xAB])],
        }, Copy);

        var (exit, _, stderr) = _a.Run("", "names");

        Assert.Equal(0, exit);
        Assert.Equal(1, Count(stderr, R8Warning()));
        Assert.DoesNotContain("⚠", stderr);
    }

    [Fact]
    public void LoadMetadata_ListsANewerLineagesRecord_InNewerLineageFiles_AlsoBesideAFormatTwoFile()
    {
        _a.Ok("v0-marker", "ingest", X);
        _a.Ok("v0-marker", "ingest", "plain");
        PlantNewer(X);
        Assert.Equal([FileOf(X)], StoreOf(_a).LoadMetadata(_key, TextWriter.Null).NewerLineageFiles);

        // A format 2 copy beside it sends the record down DecodeFormatTwo (the fold refuses or merges: listed either way).
        var record = ReadRecord(_a, _key, X);
        File.WriteAllBytes(Path(X) + Copy, SecretRecordCodec.Encode(record with { Extensions = [], Write = record.Version }, _key, 2));
        Assert.Equal([FileOf(X)], StoreOf(_a).LoadMetadata(_key, TextWriter.Null, FormatTwoRecords.Decode).NewerLineageFiles);
    }

    // ── masking ─────────────────────────────────────────────────────────────────────

    private const string Shared = "shared-value-1234";

    [Fact]
    public void Run_TheChildPrintsAnEntrysValue_ItIsMaskedAsDiscarded()
    {
        Conflict();
        FoldOnB();
        _a.Ok("plain-marker", "ingest", "other");

        var (exit, output, _) = RunChild(_ => "out: from-a\n", "psql", "{{other}}");

        Assert.Equal(0, exit);
        Assert.Equal($"out: [REDACTED: {X}:discarded]\n", output);
    }

    [Fact]
    public void Run_TheChildPrintsAValueThatIsAnotherSecretsAndAnEntrys_ItIsMaskedAsThatSecret()
    {
        Conflict(a: Shared);
        FoldOnB();
        _a.Ok(Shared, "ingest", "y");
        _a.Ok("plain-marker", "ingest", "other");

        var (_, output, _) = RunChild(_ => $"out: {Shared}\n", "psql", "{{other}}");

        Assert.Equal("out: [REDACTED: y]\n", output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Redact_AndRun_OfAValueThatIsDbusersAndAnEntryOfDb_MaskAsDbuser(bool burned)
    {
        // "db:discarded" sorts before "dbuser": the non-discarded name must win all the same.
        Conflict("db", a: Shared);
        FoldOnB("db");
        _a.Ok(Shared, "ingest", "dbuser");
        if (burned)
            _a.Ok("", "burn", "dbuser", "seen");
        _a.Ok("plain-marker", "ingest", "other");
        var file = System.IO.Path.Combine(_a.Dir, "input.txt");
        File.WriteAllText(file, $"password: {Shared}\n");

        var redacted = _a.Ok("", "redact", file);
        var (_, output, _) = RunChild(_ => $"out: {Shared}\n", "psql", "{{other}}");

        Assert.Equal("password: [REDACTED: dbuser]\n", redacted);
        Assert.Equal("out: [REDACTED: dbuser]\n", output);
    }

    [Fact]
    public void Redact_OfAFileHoldingOnlyAnEntrysValue_MasksItAsDiscarded()
    {
        Conflict();
        FoldOnB();
        var file = System.IO.Path.Combine(_a.Dir, "input.txt");
        File.WriteAllText(file, "key: from-a\n");

        Assert.Equal($"key: [REDACTED: {X}:discarded]\n", _a.Ok("", "redact", file));
    }

    [Fact]
    public void FindMatches_OverASharedValue_GivesExactlyOneMatch_AsTheNonDiscardedName()
    {
        Conflict("db", a: Shared);
        FoldOnB("db");
        _a.Ok(Shared, "ingest", "dbuser");
        var metadata = StoreOf(_a).LoadMetadata(_key);
        using var keys = TswapCore.Fingerprints.FingerprintKeys.Derive(_key);
        using var matcher = FingerprintStreamMatcher.For(metadata, keys);
        List<RedactingPty.StreamMatch> matches = [];

        matcher.FindMatches($"say {Shared} now", matches);

        var match = Assert.Single(matches);
        Assert.Equal((4, Shared.Length, "[REDACTED: dbuser]"), (match.Start, match.Length, match.Replacement));
    }

    [Fact]
    public void FindMatches_WhereTheSharedValueIsShort_AShortFormAndAnEntrysScanHit_GiveOneMatch_AsTheNonDiscardedName()
    {
        Conflict("db", a: "abc12");
        FoldOnB("db");
        // Only db's record is scanned; dbuser's value comes as run's short form, at the same start and length.
        var all = StoreOf(_a).LoadMetadata(_key);
        var metadata = all with { Records = [.. all.Records.Where(r => r.Name == "db")] };
        using var keys = TswapCore.Fingerprints.FingerprintKeys.Derive(_key);
        using var matcher = FingerprintStreamMatcher.For(metadata, keys, new Dictionary<string, string> { ["abc12"] = "[REDACTED: dbuser]" });
        List<RedactingPty.StreamMatch> matches = [];

        matcher.FindMatches("say abc12 now", matches);

        var match = Assert.Single(matches);
        Assert.Equal((4, 5, "[REDACTED: dbuser]"), (match.Start, match.Length, match.Replacement));
    }

    // ── tocomment (R22, R26) and field adopt ────────────────────────────────────────

    private static string SetAsideWarning(string where, string name = X) =>
        $"Warning: {where}: the value of '{name}:discarded' (or an encoded form of it) was left in place: it is a value a merge " +
        $"set aside, and tocomment writes no marker for one. If it is the secret there, move it out by hand; see 'tswap conflicts {name}'.";

    [Theory]
    [InlineData("contact from-a for help\n", "line 1")]
    [InlineData("key: from-a\n", "line 1")]
    [InlineData("block: |\n  from-a\nnext: 1\n", "line 2")]
    public void ToComment_OfAFileHoldingOnlyAnEntrysValue_WarnsAndLeavesTheFileUnchanged(string text, string where)
    {
        Conflict();
        FoldOnB();
        var file = System.IO.Path.Combine(_a.Dir, "input.yaml");
        File.WriteAllText(file, text);

        var (exit, _, stderr) = _a.Run("", "tocomment", file);

        Assert.Equal(0, exit);
        Assert.Contains(SetAsideWarning(where) + Environment.NewLine, stderr);
        Assert.Contains("File unchanged.", stderr);
        Assert.DoesNotContain("No secrets found.", stderr);
        Assert.Equal(text, File.ReadAllText(file));
    }

    /// <summary>
    /// Controller ruling (T60 Task 4 r6): a block whose header tswap doesn't read, and one it refuses to read, are reported,
    /// so a file holding only such a block never gets "No secrets found."
    /// </summary>
    [Theory]
    [InlineData("key: >\n  some folded text\n", "Warning: line 1: a YAML block there uses a header form tswap doesn't read (an indentation indicator, a tag or an anchor, a comment, a folded '>' or a bare '- |'); values in it were not checked or converted as a whole. Check it by hand.")]
    [InlineData("key: |\n  some text\n \tmore text\n", "Warning: line 1: a YAML literal block there has a tab in its indentation, or a first blank line longer than its indentation, which YAML refuses; values in it were not checked or converted as a whole. Check it by hand.")]
    public void ToComment_OfABlockTswapDoesntRead_WarnsAndNeverSaysNoSecretsFound(string text, string warning)
    {
        var file = System.IO.Path.Combine(_a.Dir, "input.yaml");
        File.WriteAllText(file, text);

        var (exit, _, stderr) = _a.Run("", "tocomment", file);

        Assert.Equal(0, exit);
        Assert.Contains(warning + Environment.NewLine, stderr);
        Assert.Contains("File unchanged.", stderr);
        Assert.DoesNotContain("No secrets found.", stderr);
        Assert.Equal(text, File.ReadAllText(file));
    }

    /// <summary>
    /// Controller ruling (T60 Task 4 r7): end to end, a multi-line value in a block tswap can't read (a comment glued to
    /// its header) is reported by the safety net; the file is unchanged and "No secrets found." is never printed.
    /// </summary>
    [Fact]
    public void ToComment_OfAStoredMultiLineValueInABlockTswapCantRead_Warns()
    {
        _a.Ok("LineOne-aaaa\nLineTwo-bbbb", "ingest", "pem");
        var file = System.IO.Path.Combine(_a.Dir, "input.yaml");
        const string text = "key: |#note\n  LineOne-aaaa\n  LineTwo-bbbb\n";
        File.WriteAllText(file, text);

        var (exit, _, stderr) = _a.Run("", "tocomment", file);

        Assert.Equal(0, exit);
        Assert.Contains("Warning: lines 2-3 hold a value tswap has ('pem') that it couldn't convert. Check it by hand."
            + Environment.NewLine, stderr);
        Assert.Contains("File unchanged.", stderr);
        Assert.DoesNotContain("No secrets found.", stderr);
        Assert.Equal(text, File.ReadAllText(file));
    }

    [Fact]
    public void ToComment_OfAnEntrysValueBesideAnotherSecret_ReplacesTheOther_WarnsForTheEntry()
    {
        Conflict();
        FoldOnB();
        _a.Ok("ycurrent-R4t8Kd3s", "ingest", "y");
        var file = System.IO.Path.Combine(_a.Dir, "input.yaml");
        File.WriteAllText(file, "a: ycurrent-R4t8Kd3s\nb: from-a\n");

        var (exit, _, stderr) = _a.Run("", "tocomment", file);

        Assert.Equal(0, exit);
        Assert.Contains(SetAsideWarning("line 2"), stderr);
        Assert.Equal("a: \"\"  # tswap: y\nb: from-a\n", File.ReadAllText(file));
    }

    [Fact]
    public void FieldAdopt_OfAValueThatIsAnEntrysValue_IsRefused_NamingTheHolderDiscarded()
    {
        Conflict();
        FoldOnB();
        _a.Ok("from-a", "ingest", "s");
        _a.Ok("plain-marker", "ingest", "n");
        var before = Directory.GetFiles(_a.RecordsDir).ToDictionary(f => f, f => Convert.ToHexString(File.ReadAllBytes(f)));

        var (exit, _, stderr) = _a.Run("", "field", "adopt", "n", "f", "--from", "s");

        Assert.Equal(1, exit);
        Assert.Contains($"It contains the value of '{X}:discarded'.", stderr);
        Assert.Equal(before, Directory.GetFiles(_a.RecordsDir).ToDictionary(f => f, f => Convert.ToHexString(File.ReadAllBytes(f))));
    }

    // ── helpers ─────────────────────────────────────────────────────────────────────

    private (int Exit, string Out, string Err) RunChild(Func<string[], string> child, params string[] args)
    {
        var pty = new RecordingPty { Child = child };
        var console = new FakeConsole("");
        string[] command = ["run", .. args];
        var ctx = _a.Context(console, command) with { PtyRunner = () => pty };
        var exit = CliRunner.Run(ctx, command);
        return (exit, pty.Output.ToString(), console.ErrorText);
    }

    // ── Brief B6: check --plaintext (D8a, D11) ─────────────────────────────────────────────

    /// <summary>A value stored as db, used as a secret's name below (a name can be a stored value).</summary>
    private const string ValueName = "Kv8-moth-Rain-27";
    private const string RedactedName = "[REDACTED: db]";

    /// <summary><c>check --plaintext</c> on a file holding no value, on A; output with line endings normalised.</summary>
    private (int Exit, string Out, string Err) CheckPlaintextOnA()
    {
        var file = System.IO.Path.Combine(_a.Dir, "clean.yaml");
        File.WriteAllBytes(file, "x: 1\n"u8.ToArray());
        var (exit, stdout, stderr) = _a.Run("", "check", "--plaintext", file);
        return (exit, stdout.ReplaceLineEndings("\n"), stderr.ReplaceLineEndings("\n"));
    }

    private static void NoValueName((int Exit, string Out, string Err) run, string row)
    {
        var base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(ValueName));
        foreach (var text in new[] { run.Out, run.Err })
        {
            Assert.True(!text.Contains(ValueName, StringComparison.Ordinal), row + ": the value printed");
            Assert.True(!text.Contains(base64, StringComparison.Ordinal), row + ": the value's base64 printed");
        }
    }

    [Fact]
    public void CheckPlaintext_ASecretNamedLikeAValue_IsRedactedInTheSummary()
    {
        _a.Ok(ValueName, "ingest", "db");
        Conflict(name: ValueName);
        FoldOnB(ValueName);

        var run = CheckPlaintextOnA();

        Assert.Equal(0, run.Exit);
        Assert.True(run.Err.Contains($"⚠ 1 secret has a value a merge set aside: {RedactedName}. See 'tswap conflicts'.", StringComparison.Ordinal), "expected text");
        NoValueName(run, "collision");

        // Reference (no assertion change): plain check still names the secret in its summary, as it does today.
        var marker = System.IO.Path.Combine(_a.Dir, "marker.yaml");
        File.WriteAllBytes(marker, "x: \"\"  # tswap: db\n"u8.ToArray());
        Assert.True(_a.Run("", "check", marker).Err.Contains($"set aside: {ValueName}.", StringComparison.Ordinal), "plain check names it");
    }

    [Fact]
    public void CheckPlaintext_HoldsAConflictLine_AndPrintsItRedacted_Once()
    {
        _a.Ok(ValueName, "ingest", "db");
        Conflict(name: ValueName);

        var run = CheckPlaintextOnA();

        Assert.Equal(0, run.Exit);
        Assert.Equal(1, Count(run.Err, InMemoryOnly(Replaced(RedactedName), RedactedName)));
        Assert.True(!run.Err.Contains("set aside: ", StringComparison.Ordinal), "unexpected text");
        NoValueName(run, "held conflict");
    }

    [Fact]
    public void CheckPlaintext_HoldsACopyNote_AndPrintsItRedacted()
    {
        _a.Ok(ValueName, "ingest", "db");
        _a.Ok("v0-marker", "ingest", ValueName);
        _a.Ok("", "burn", ValueName, "test");
        var v0 = File.ReadAllBytes(Path(ValueName));
        _nowA = T0.AddSeconds(16);
        _a.Ok("from-a", "ingest", "--rotate", ValueName);
        // The stale copy holds v0, which the main file's rotation replaced: nothing is set aside, so the note prints.
        File.WriteAllBytes(Path(ValueName) + Copy, v0);

        var run = CheckPlaintextOnA();

        Assert.Equal(0, run.Exit);
        Assert.True(run.Err.Contains(
            $"Note: record {FileOf(ValueName)} ('{RedactedName}') has a Syncthing conflicted copy ({FileOf(ValueName)}{Copy}): version ",
            StringComparison.Ordinal), "the copy note");
        NoValueName(run, "copy note");
    }

    [Fact]
    public void CheckPlaintext_WithoutAMatcher_WithholdsTheVaultsLines()
    {
        _a.Ok(ValueName, "ingest", "db");
        _a.Ok("other-value-9", "ingest", "other");
        Conflict(name: ValueName);
        // A truncated record: ThrowIfAnyUnreadable refuses before the matcher exists.
        var other = Path("other");
        File.WriteAllBytes(other, File.ReadAllBytes(other)[..10]);

        var run = CheckPlaintextOnA();

        Assert.Equal(1, run.Exit);
        var withheld = System.Text.RegularExpressions.Regex.Match(run.Err, @"⚠ (\d+) vault notice\(s\) withheld: tswap couldn't check them for stored values\. ");
        Assert.True(withheld.Success, "the withheld line");
        Assert.True(int.Parse(withheld.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) >= 2, "withheld count");
        Assert.True(run.Err.Contains("'check --plaintext' covers every secret, but 1 record(s) can't be read", StringComparison.Ordinal), "expected text");
        Assert.True(!run.Err.Contains("two machines changed its value", StringComparison.Ordinal), "unexpected text");
        Assert.True(!run.Err.Contains("Warning: record ", StringComparison.Ordinal), "unexpected text");
        NoValueName(run, "withheld");
    }
}
