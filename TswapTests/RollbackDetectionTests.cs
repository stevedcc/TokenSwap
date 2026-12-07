using System.Globalization;
using System.Text.Json;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.DiscardedFleet;
using static TswapTests.RollbackTexts;

namespace TswapTests;

/// <summary>
/// Brief T61 (#197), Task 2: the record checks through the store and the CLI. Machines share one vault folder
/// (<see cref="DiscardedFleet"/>), each with its own config folder (so its own seen files); a "put back" writes an older
/// file's bytes over the record; every clock is fixed and set per step; values are inert markers.
/// </summary>
public sealed class RollbackDetectionTests : IDisposable
{
    private const string Name = "rb-x";
    private const string Other = "rb-y";
    private readonly DiscardedFleet _f = new();

    public void Dispose() => _f.Dispose();

    private FleetMachine A => _f.A;
    private FleetMachine B => _f.B;

    private static string T(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string Short(string file) => $"{file[..4]}…{file[^2..]}";

    private string Machine(FleetMachine m) => DiscardedFleet.Short(m);

    /// <summary>A writes <paramref name="name"/> at <paramref name="at"/> (a value: marker-&lt;n&gt;).</summary>
    private void Write(FleetMachine m, string name, string value, DateTimeOffset at, bool rotate = false)
    {
        _f.SetNow(m, at);
        if (rotate)
            m.Ok(value, "ingest", "--rotate", name);
        else
            m.Ok(value, "ingest", name);
    }

    private byte[] Bytes(string name) => File.ReadAllBytes(_f.Path(name));

    /// <summary>The current value of <paramref name="name"/>'s main file, decoded directly (no command, no merge).</summary>
    private string ValueSecret(string name) => System.Text.Encoding.UTF8.GetString(_f.Record(name).Value);

    private void PutBack(string name, byte[] bytes) => File.WriteAllBytes(_f.Path(name), bytes);

    private string SeenRecordsPath(FleetMachine m) =>
        Path.Combine(m.Dir, $"seen-records-{Convert.ToHexStringLower(Convert.FromBase64String(m.Config.VaultId!))[..16]}.json");

    private (byte[] Saved, DateTimeOffset V1, DateTimeOffset V2) RolledBackValue(FleetMachine m, string name = Name)
    {
        var v1 = T0.AddMinutes(1);
        var v2 = T0.AddMinutes(2);
        Write(m, name, "marker-v1", v1);
        var saved = Bytes(name);
        Write(m, name, "marker-v2", v2, rotate: true);
        PutBack(name, saved);
        _f.SetAll(T0.AddMinutes(3));
        return (saved, v1, v2);
    }

    // ── R1 ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void OlderValuePutBack_Names_PrintsR1_AndKeepsTheFloor()
    {
        var (_, v1, v2) = RolledBackValue(A);
        var floorBefore = File.ReadAllBytes(SeenRecordsPath(A));

        var (exit, _, err) = A.Run("", "names");

        Assert.Equal(0, exit);
        var file = _f.FileOf(Name);
        Assert.Contains(
            $"⚠ Record {Short(file)} (secret '{Name}') is older than the copy this machine saw on {T(v2)}: then its value was from machine " +
            $"{Machine(A)} at {T(v2)}; now it holds an older value from machine {Machine(A)} at {T(v1)}" + OlderTail(Name), err);
        Assert.Equal(floorBefore, File.ReadAllBytes(SeenRecordsPath(A)));
    }

    [Fact]
    public void R1_RotateRefused_FileUnchanged()
    {
        RolledBackValue(A);
        var before = Bytes(Name);

        var (exit, _, err) = A.Run("marker-v3", "ingest", "--rotate", Name);

        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name) + " Nothing was written.", err);
        Assert.Equal(before, Bytes(Name));
    }

    [Fact]
    public void R1_BurnWrites_AndR1Stays()
    {
        RolledBackValue(A);
        var before = Bytes(Name);

        Assert.Equal(0, A.Run("", "burn", Name, "seen").Exit);

        Assert.NotEqual(before, Bytes(Name));
        Assert.Contains("is older than the copy this machine saw", A.Run("", "names").Err);
    }

    [Fact]
    public void R1_VaultMergeOfANewerCopy_Repairs()
    {
        var v1 = T0.AddMinutes(1);
        Write(A, Name, "marker-v1", v1);
        var saved = Bytes(Name);
        Write(A, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        var newer = Path.Combine(A.Dir, "newer-copy");
        RecordVaultTestSupport.CopyFolder(A.VaultDir!, newer);
        PutBack(Name, saved);
        _f.SetAll(T0.AddMinutes(3));

        var merge = A.Run("", "vault", "merge", newer, "--yes");

        Assert.True(merge.Exit == 0, merge.Err);
        var names = A.Run("", "names");
        Assert.DoesNotContain("is older than", names.Err);
        Assert.Equal(0, A.Run("marker-v3", "ingest", "--rotate", Name).Exit);
    }

    [Fact]
    public void DeletePutBack_SaysItWasDeleted_AndNamesListsIt()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "delete", Name);
        PutBack(Name, saved);
        _f.SetAll(T0.AddMinutes(3));

        var (_, output, err) = A.Run("", "names");

        Assert.Contains("and it was deleted; now it holds a value from machine", err);
        Assert.Contains(Name, output);
    }

    [Fact]
    public void BurnPutBack_SaysTheBurnIsGone()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "burn", Name, "seen");
        PutBack(Name, saved);
        _f.SetAll(T0.AddMinutes(3));

        Assert.Contains($"it was burned on {T(T0.AddMinutes(2))}; now the burn is gone", A.Run("", "names").Err);
    }

    [Fact]
    public void FieldSetPutBack_SaysAChangeIsMissing()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "field", "set", Name, "note=n");
        PutBack(Name, saved);
        _f.SetAll(T0.AddMinutes(3));

        Assert.Contains($"a change made at {T(T0.AddMinutes(2))} by machine {Machine(A)} is missing", A.Run("", "names").Err);
    }

    [Fact]
    public void OlderDeletePutBack_SaysAnOlderDelete()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "delete", Name);
        var deleted = Bytes(Name);
        Write(A, Name, "marker-v2", T0.AddMinutes(3));
        PutBack(Name, deleted);
        _f.SetAll(T0.AddMinutes(4));

        Assert.Contains("now it holds an older delete from machine", A.Run("", "names").Err);
    }

    [Fact]
    public void TwoRolledBack_Names_OneSummaryLine()
    {
        RolledBackValue(A, Name);
        Write(A, Other, "marker-o1", T0.AddMinutes(4));
        var saved = Bytes(Other);
        Write(A, Other, "marker-o2", T0.AddMinutes(5), rotate: true);
        PutBack(Other, saved);

        var err = A.Run("", "names").Err;

        Assert.Contains($"⚠ 2 records are older than this machine saw: ", err);
        Assert.Contains($"'{Name}'", err);
        Assert.Contains($"'{Other}'", err);
        Assert.DoesNotContain("is older than the copy this machine saw", err);
    }

    [Fact]
    public void AfterTheSummary_ARunOfTheRecord_PrintsItsFullTextOnce()
    {
        RolledBackValue(A, Name);
        Write(A, Other, "marker-o1", T0.AddMinutes(4));
        var saved = Bytes(Other);
        Write(A, Other, "marker-o2", T0.AddMinutes(5), rotate: true);
        PutBack(Other, saved);
        A.Run("", "names");

        var (_, _, err) = _f.Run(A, "probe", $"{{{{{Name}}}}}");

        Assert.Equal(1, err.Split("is older than the copy this machine saw").Length - 1);
    }

    // ── R2 ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void FileDeleted_Names_FullR2_ThenCreateRefused()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var file = _f.FileOf(Name);
        File.Delete(_f.Path(Name));

        var err = A.Run("", "names").Err;
        Assert.Contains(Missing(file, T(T0.AddMinutes(1))), err);

        var create = A.Run("marker-new", "ingest", Name);
        Assert.Equal(1, create.Exit);
        Assert.Contains(MissingRefusal(Name) + " Nothing was written.", create.Err);
        Assert.False(File.Exists(_f.Path(Name)));
    }

    [Fact]
    public void RecordsFolderRemoved_Names_R2_CreateRefused()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        Directory.Delete(A.RecordsDir, recursive: true);

        Assert.Contains(Missing(_f.FileOf(Name), T(T0.AddMinutes(1))), A.Run("", "names").Err);
        var create = A.Run("marker-new", "ingest", Name);
        Assert.Equal(1, create.Exit);
        Assert.Contains(MissingRefusal(Name), create.Err);
    }

    [Fact]
    public void Delete_OfAnR2Name_RefusedWithTheGoneLine()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        File.Delete(_f.Path(Name));

        var (exit, _, err) = A.Run("", "delete", Name);

        Assert.Equal(1, exit);
        Assert.Contains(MissingRefusal(Name) + GoneLine(Name) + " Nothing was written.", err);
        Assert.DoesNotContain("not found", err);
    }

    [Fact]
    public void Delete_OfANameNeverSeen_NotFound()
    {
        var (exit, _, err) = A.Run("", "delete", Other);
        Assert.Equal(1, exit);
        Assert.Contains($"Secret '{Other}' not found", err);
    }

    [Fact]
    public void Delete_OfAnR1Record_RefusedWithTheDeleteLine()
    {
        RolledBackValue(A);
        var (exit, _, err) = A.Run("", "delete", Name);
        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name) + DeleteLine(Name) + " Nothing was written.", err);
    }

    [Fact]
    public void Restore_OfAnR2Name_MissingRefusal_NothingDecrypted()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        File.Delete(_f.Path(Name));
        var (exit, _, err) = _f.Cli(A, "", "restore", Name);
        Assert.Equal(1, exit);
        Assert.Contains(MissingRefusal(Name), err);
        Assert.Empty(_f.Values);
    }

    [Fact]
    public void Restore_OfAnR1RecordWithNoPrevious_OlderRefusal()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "field", "set", Name, "note=n");
        PutBack(Name, saved);
        var (exit, _, err) = _f.Cli(A, "", "restore", Name);
        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name), err);
        Assert.Empty(_f.Values);
    }

    // ── normal sync and conflicts: silent ────────────────────────────────────────────

    [Fact]
    public void NormalSync_NoWarning_FloorRaised()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var before = File.ReadAllBytes(SeenRecordsPath(A));
        Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);

        var err = A.Run("", "names").Err;

        Assert.DoesNotContain("⚠", err);
        Assert.NotEqual(before, File.ReadAllBytes(SeenRecordsPath(A)));
        // Code review r1 M-4: the floor is B's rotation exactly.
        var floor = Floors(SeenRecordsPath(A))[_f.FileOf(Name)];
        Assert.Equal((_f.Record(Name).Write, _f.Record(Name).Version), (floor.Write, floor.Version));
    }

    [Theory]
    [InlineData(".sync-conflict-20261114-162020-ABCDEF")]
    [InlineData(" (conflicted copy 2026-11-14)")]
    [InlineData(" (1)")]
    [InlineData("-DESKTOP-ABC123")]
    public void Conflict_OlderMain_NewerCopy_NoWarning(string suffix)
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var older = Bytes(Name);
        Write(A, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        var newer = Bytes(Name);
        PutBack(Name, older);
        File.WriteAllBytes(_f.Path(Name) + suffix, newer);

        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    [Fact]
    public void TheIssuesConflict_OnBothMachines_NoRollbackWarning()
    {
        _f.Conflict(Name);
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
        Assert.DoesNotContain("is older than", B.Run("", "names").Err);
    }

    [Fact]
    public void ConcurrentBurnAndRotate_NoWarning_RotateWorks()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "burn", Name, "seen");
        Write(B, Name, "marker-v2", T0.AddMinutes(3), rotate: true);
        _f.SetAll(T0.AddMinutes(4));
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
        Assert.Equal(0, A.Run("marker-v3", "ingest", "--rotate", Name).Exit);
    }

    [Fact]
    public void ClockBehind_WritesAfterSeeing_NoR1()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(5));
        A.Ok("", "names");
        Write(B, Name, "marker-v2", T0.AddMinutes(1), rotate: true); // B's clock is behind; its HLC isn't
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    // ── a sync tool deletes a copy; waiting; repairs ─────────────────────────────────

    [Fact]
    public void CopyRemovalBeforeTheNewMain_R1WithWait_ThenSilent()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var older = Bytes(Name);
        Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        var newer = Bytes(Name);
        PutBack(Name, older);
        File.WriteAllBytes(_f.Path(Name) + Copy, newer);
        A.Ok("", "names"); // A floors the newer copy
        File.Delete(_f.Path(Name) + Copy);

        Assert.Contains("If a sync is in progress, wait for it to finish and run again.", A.Run("", "names").Err);
        PutBack(Name, newer);
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    // ── write sessions: the save-time check ──────────────────────────────────────────

    /// <summary>A command on <paramref name="m"/> whose store gets <paramref name="arm"/> before it runs.</summary>
    private (int Exit, string Out, string Err) WithStore(FleetMachine m, Action<RecordVaultStore> arm, string stdin, params string[] args)
    {
        m.StoreOpened = arm;
        try
        {
            return m.Run(stdin, args);
        }
        finally
        {
            m.StoreOpened = null;
        }
    }

    [Fact]
    public void SaveTimeCheck_FloorRaisedAndOlderPutBack_PrintsR1ThenRefuses()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var opened = Bytes(Name);
        _f.SetAll(T0.AddMinutes(2));

        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () =>
        {
            // P2: another machine's newer file folded on this machine, then the older file P1 opened put back.
            Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
            A.Ok("", "names");
            PutBack(Name, opened);
        }, "marker-v3", "ingest", "--rotate", Name);

        Assert.Equal(1, exit);
        var warning = err.IndexOf("is older than the copy this machine saw", StringComparison.Ordinal);
        var refusal = err.IndexOf(OlderRefusal(Name), StringComparison.Ordinal);
        Assert.True(warning >= 0 && refusal > warning, err);
        Assert.Equal(1, err.Split("⚠ Record").Length - 1);
        Assert.Equal(opened, Bytes(Name));
    }

    [Fact]
    public void SaveTimeCheck_Delete_RefusalCarriesTheDeleteLine()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var opened = Bytes(Name);
        _f.SetAll(T0.AddMinutes(2));

        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () =>
        {
            Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
            A.Ok("", "names");
            PutBack(Name, opened);
        }, "", "delete", Name);

        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name) + DeleteLine(Name) + " Nothing was written.", err);
    }

    [Fact]
    public void SaveTimeCheck_NewerCopyArrivesAndIsFloored_WriteGoesOn()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var opened = Bytes(Name);
        _f.SetAll(T0.AddMinutes(2));

        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () =>
        {
            Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
            var newer = Bytes(Name);
            PutBack(Name, opened);
            File.WriteAllBytes(_f.Path(Name) + Copy, newer);
            A.Ok("", "names");
        }, "marker-v3", "ingest", "--rotate", Name);

        Assert.True(exit == 0, err);
        Assert.True(File.Exists(_f.Path(Name) + Copy));
    }

    [Fact]
    public void SaveTimeCheck_MainReplacedByANewerWrite_StaleWriteRefusal()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        _f.SetAll(T0.AddMinutes(2));

        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () => Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true),
            "marker-v3", "ingest", "--rotate", Name);

        Assert.Equal(1, exit);
        Assert.DoesNotContain("older than the copy", err);
        Assert.DoesNotContain("Refused: the record of", err);
    }

    // ── entries (T60's value lineage) ───────────────────────────────────────────────

    private byte[] RecordId(string name) => FilenameHasher.ComputeRecordId(RecordKeyDerivation.DeriveNamesKey(_f.Key), name);

    private DiscardedValue Entry(string name, Stamp version, string value, DiscardedBurn? burn = null) =>
        new(version, burn, [], RecordVaultTestSupport.Fingerprints(_f.Key, System.Text.Encoding.UTF8.GetBytes(value)),
            SecretRecordCodec.SealValue(RecordId(name), version, System.Text.Encoding.UTF8.GetBytes(value), _f.Key));

    /// <summary>The record as it is now, with <paramref name="entries"/> as its lineage's entries (and no retirements).</summary>
    private SecretRecord WithEntries(string name, IReadOnlyList<DiscardedValue> entries, IReadOnlyList<Stamp>? retired = null)
    {
        var record = _f.Record(name);
        var lineage = (ValueLineageCodec.Read(record.Extensions).Lineage ?? ValueLineage.None with { AsOf = record.Version, ExactFrom = record.Version })
            with { Discarded = entries, Retired = retired ?? [] };
        return record with { Extensions = ValueLineageCodec.With(record.Extensions, lineage) };
    }

    private static Stamp At(DateTimeOffset at, byte origin = 0xC3) => new(new Hlc(at.ToUnixTimeMilliseconds(), 0), Enumerable.Repeat(origin, 16).ToArray());

    [Fact]
    public void SaveTimeCheck_PlantedCopyCarryingAnEntry_IsFloored_R4WhenItGoes()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var entry = At(T0.AddSeconds(30));
        var copy = WithEntries(Name, [Entry(Name, entry, "marker-e")]);
        _f.SetAll(T0.AddMinutes(2));

        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () => Older032.Plant(A, _f.Key, copy, Copy),
            "marker-v2", "ingest", "--rotate", Name);
        Assert.True(exit == 0, err);
        Assert.True(File.Exists(_f.Path(Name) + Copy));
        File.Delete(_f.Path(Name) + Copy);

        Assert.Contains($"⚠ {Name}: a value a merge had set aside (machine {SeenFloor.Machine(entry)}, {T(T0.AddSeconds(30))}) is gone from its record",
            A.Run("", "names").Err);
    }

    [Fact]
    public void SaveTimeMerge_IsSilent_NoHook_NothingFoldedInMemory()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        _f.SetAll(T0.AddMinutes(2));
        // B's rotation of x from the base A opens: concurrent with the main file's version, so a merge sets one aside.
        var opened = Bytes(Name);
        Write(B, Name, "marker-b", T0.AddMinutes(2), rotate: true);
        var bCopy = Bytes(Name);
        PutBack(Name, opened);
        Write(A, Name, "marker-a2", T0.AddMinutes(2).AddSeconds(5), rotate: true); // A's own rotation, concurrent with B's
        _f.SetAll(T0.AddMinutes(3));
        var warnings = new StringWriter();
        var store = new RecordVaultStore(A.Dir, time: new FuncTimeProvider(() => T0.AddMinutes(3)), warnings: warnings);
        store.LoadConfig();
        var created = 0;
        store.ConflictCreated = _ => created++;
        bool? inMemory = null;
        var e = SecretRecordCodec.DecodeMetadataAndSections(bCopy, _f.Key)!.Value.Metadata.Version;
        using (var writer = new VaultWriter(store, _f.Key, warnings))
        {
            writer.SetValue("rb-a", "marker-a", DateTime.UnixEpoch);
            writer.SetValue(Name, "marker-v3", DateTime.UnixEpoch, always: true);
            store.BeforeSaveCheck = () => File.WriteAllBytes(_f.Path(Name) + Copy, bCopy);
            store.AfterRecordWritten = () => inMemory ??= store.MergedInMemoryOnly(_f.Record(Name) is { } r ? RecordVaultStore.MetadataOf(r) : null!, e);
            writer.Commit();
        }
        Assert.True(File.Exists(_f.Path("rb-a")));
        Assert.Equal(0, created);
        Assert.False(inMemory);
        Assert.DoesNotContain("conflicted copy", warnings.ToString());
        Assert.DoesNotContain("two machines changed its value", warnings.ToString());
    }

    [Fact]
    public void AnInMemoryFold_FloorsNoEntry_NoR4WhenTheCopyGoes()
    {
        _f.Conflict(Name);
        Assert.Equal(0, A.Run("", "names").Exit); // the fold sets A's value aside in memory only
        File.Delete(_f.Path(Name) + Copy);
        Assert.DoesNotContain("a value a merge had set aside", A.Run("", "names").Err);
    }

    [Fact]
    public void AnEntryDroppedByA032Merge_R4IsGone_WritesWork()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "names"); // A floors the entry, held in the main file
        var entry = _f.LineageOf(Name).Discarded.Single().Version;
        var stale = _f.Record(Name) with { Extensions = ValueLineageCodec.With(_f.Record(Name).Extensions, null) };
        var merged = Older032.MergeAll([_f.Record(Name), Older032.Burn(stale, At(T0.AddMinutes(5), 0xD4), "o")]) with { Write = At(T0.AddMinutes(6), 0xD4) };
        Older032.Plant(A, _f.Key, merged);
        _f.SetAll(T0.AddMinutes(7));

        var err = A.Run("", "names").Err;
        Assert.Contains($"⚠ {Name}: a value a merge had set aside (machine {SeenFloor.Machine(entry)}, ", err);
        Assert.DoesNotContain("is older than", err);
        Assert.Equal(0, A.Run("marker-v9", "ingest", "--rotate", Name).Exit);
    }

    [Fact]
    public void ARetiredStampBack_R4RetiredBack()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        var withEntry = _f.Record(Name);
        Assert.Equal(0, A.Run("", "conflicts", "--clear", Name).Exit);
        // A 0.3.2-shaped merge keeps an older copy's list: the entry back, no T.
        var back = withEntry with { Write = At(T0.AddMinutes(5), 0xD4) };
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(Name), back]) with { Write = At(T0.AddMinutes(6), 0xD4) });
        _f.SetAll(T0.AddMinutes(7));

        Assert.Contains($"was dropped on purpose (here or on another machine), but an older tswap's merge, a rolled-back file, or 64 later drops on " +
            $"this secret brought it back. Drop it again with {Sudo($"conflicts --clear {Name}")}.", A.Run("", "names").Err);
    }

    [Fact]
    public void AnEntrysBurnRolledBack_R4BurnText_AndDiscardedStillWarnsBurned()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var entry = At(T0.AddSeconds(90));
        var unburned = WithEntries(Name, [Entry(Name, entry, "marker-e")]);
        Older032.Plant(A, _f.Key, WithEntries(Name, [Entry(Name, entry, "marker-e", new DiscardedBurn(At(T0.AddSeconds(100)), "r"))]));
        A.Ok("", "names");
        Older032.Plant(A, _f.Key, unburned);

        Assert.Contains($"was burned when this machine last saw it; its burn is gone. It is still compromised.", A.Run("", "names").Err);
        var run = _f.Run(A, "probe", $"{{{{{Name}:discarded}}}}");
        Assert.True(run.Err.Contains("is a burned value"), run.Err);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("damaged")]
    [InlineData("newer")]
    [InlineData("unreadable")]
    public void AnEntrysBurnRolledBack_SeenRecordsNotPresent_DiscardedNotBurned(string state)
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var entry = At(T0.AddSeconds(90));
        var unburned = WithEntries(Name, [Entry(Name, entry, "marker-e")]);
        Older032.Plant(A, _f.Key, WithEntries(Name, [Entry(Name, entry, "marker-e", new DiscardedBurn(At(T0.AddSeconds(100)), "r"))]));
        A.Ok("", "names");
        Older032.Plant(A, _f.Key, unburned);
        var path = SeenRecordsPath(A);
        switch (state)
        {
            case "missing": File.Delete(path); break;
            case "damaged": File.WriteAllText(path, "not json"); break;
            case "newer": File.WriteAllText(path, "{\"Format\":2}"); break;
        }
        // The unreadable case: the platform-neutral Read seam (code review r1 I-3), on every OS.
        Action<RecordVaultStore>? arm = state == "unreadable"
            ? store => store.Seen!.Read = p => p == path ? throw new IOException("EIO") : File.ReadAllBytes(p)
            : null;

        var (exit, _, err) = _f.Run(A, arm, "probe", $"{{{{{Name}:discarded}}}}");

        Assert.True(exit == 0, err);
        Assert.Equal(["probe", "marker-e"], _f.Pty.Argv);
        Assert.DoesNotContain("is a burned value", err);
        switch (state)
        {
            case "damaged": Assert.Contains($"{path} can't be read (it is not valid JSON)", err); break;
            case "newer": Assert.Contains($"{path} was written by a newer tswap", err); break;
            case "unreadable": Assert.Contains($"{path} can't be read now (EIO)", err); break;
            default: Assert.DoesNotContain(path, err); break;
        }
    }

    [Fact]
    public void ANewerFormatLineage_NoR4_OneWarning_ListsKept()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "names");
        var before = Floors(SeenRecordsPath(A))[_f.FileOf(Name)];
        var record = _f.Record(Name);
        var data = record.Extensions.Single(e => e.Type == ValueLineageCodec.Type).Data.ToArray();
        data[0] = 2;
        var newer = record with { Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), new RecordExtension(ValueLineageCodec.Type, data)] };
        Older032.Plant(A, _f.Key, newer with { Write = At(T0.AddMinutes(5)) }, Copy);
        File.Delete(_f.Path(Name));
        _f.SetAll(T0.AddMinutes(6));

        var err = A.Run("", "names").Err;
        Assert.DoesNotContain($"⚠ {Name}:", err);
        Assert.Equal(1, err.Split("this one can't tell whether a value a merge set aside is missing from it.").Length - 1);
        var after = Floors(SeenRecordsPath(A))[_f.FileOf(Name)];
        Assert.Equal(before.Discarded, after.Discarded);
        Assert.Equal(before.Retired, after.Retired);
    }

    // ── conflicts --ack / --clear / restore --discarded (round 13, ruling d) ─────────

    [Theory]
    [InlineData("--ack")]
    [InlineData("--clear")]
    public void ConflictsOnAnR2Name_MissingRefusal_NotNotFound(string flag)
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        File.Delete(_f.Path(Name));
        var before = _f.Snapshot();
        var (exit, _, err) = A.Run("", "conflicts", flag, Name);
        Assert.Equal(1, exit);
        Assert.Contains(MissingRefusal(Name), err);
        Assert.DoesNotContain("not found", err);
        Assert.DoesNotContain("No value conflicts", err);
        AssertUnchanged(before, _f.Snapshot());
    }

    [Theory]
    [InlineData("conflicts", "--ack")]
    [InlineData("conflicts", "--clear")]
    [InlineData("restore", "--discarded")]
    public void EntryCommandsOnAnR1Record_OlderRefusal(string command, string flag)
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "names");
        var record = _f.Record(Name);
        Older032.Plant(A, _f.Key, record with { Write = At(T0.AddSeconds(1)) }); // the write stamp put back
        var before = Bytes(Name);
        var (exit, _, err) = command == "restore" ? A.Run("", command, Name, flag) : A.Run("", command, flag, Name);
        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name), err);
        Assert.DoesNotContain("✓", err);
        Assert.Equal(before, Bytes(Name));
    }

    // ── the cap (round 13) ──────────────────────────────────────────────────────────

    /// <summary><paramref name="name"/> holding 64 entries (A's), its floor taken by A, then its write stamp rolled back.</summary>
    private (string Other, SecretRecord Full) AtTheCap(bool rolledBack)
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var entries = Enumerable.Range(1, 64).Select(i => Entry(Name, At(T0.AddSeconds(i)), $"marker-e{i}")).ToList();
        Older032.Plant(A, _f.Key, WithEntries(Name, entries) with { Write = At(T0.AddMinutes(2), 0xA0) });
        A.Ok("", "names");
        var full = _f.Record(Name);
        // The other folder: one more entry, so the merge would hold 65.
        var other = Path.Combine(A.Dir, "other-folder");
        RecordVaultTestSupport.CopyFolder(A.VaultDir!, other);
        var plus = WithEntries(Name, [.. entries, Entry(Name, At(T0.AddSeconds(65)), "marker-e65")]) with { Write = At(T0.AddMinutes(2), 0xA0) };
        File.WriteAllBytes(Path.Combine(other, "records", _f.FileOf(Name)), SecretRecordCodec.Encode(plus, _f.Key, 3));
        if (rolledBack)
            Older032.Plant(A, _f.Key, full with { Write = At(T0.AddMinutes(1).AddSeconds(30), 0xA0) });
        _f.SetAll(T0.AddMinutes(3));
        return (other, full);
    }

    [Fact]
    public void RolledBackAt64_VaultMerge_TheRollbackVariant_ClearTheOlderRefusalWithTheOrderSentence()
    {
        var (other, _) = AtTheCap(rolledBack: true);
        var before = _f.Snapshot();
        var merge = A.Run("", "vault", "merge", other, "--yes");
        Assert.Equal(1, merge.Exit);
        Assert.Contains(MergeCap(Name, rolledBack: true), merge.Err);
        AssertUnchanged(before, _f.Snapshot());
        var clear = A.Run("", "conflicts", "--clear", Name);
        Assert.Equal(1, clear.Exit);
        Assert.Contains(OlderRefusal(Name) + " " + OrderSentence(Name) + " Nothing was written.", clear.Err);
    }

    [Fact]
    public void NotRolledBackAt64_VaultMerge_ThePlainText()
    {
        var (other, _) = AtTheCap(rolledBack: false);
        var merge = A.Run("", "vault", "merge", other, "--yes");
        Assert.Equal(1, merge.Exit);
        Assert.Contains(MergeCap(Name, rolledBack: false), merge.Err);
    }

    [Fact]
    public void CapRefusal_TheRollbackVariant_AndThePlainOne()
    {
        Assert.Equal(Cap("x", rolledBack: true), RecordVaultStore.CapRefusal("x", rolledBack: true));
        Assert.Equal(Cap("x", rolledBack: false), RecordVaultStore.CapRefusal("x"));
        Assert.Equal(MergeCap("x", rolledBack: true), RecordVaultStore.MergeCapRefusal("x", rolledBack: true));
    }

    [Fact]
    public void CapLookupTswapException_CommandFails_NothingWritten()
    {
        var (other, _) = AtTheCap(rolledBack: true);
        var before = _f.Snapshot();
        var config = File.ReadAllBytes(A.ConfigPath);
        var path = SeenRecordsPath(A);
        var (exit, _, err) = WithStore(A, store => store.BeforeCapLookup = () =>
        {
            var thrown = false;
            store.Seen!.Read = p =>
            {
                if (p == path && !thrown)
                {
                    thrown = true;
                    throw new TswapException("owner can't read it");
                }
                return File.ReadAllBytes(p);
            };
        }, "", "vault", "merge", other, "--yes");
        Assert.Equal(1, exit);
        Assert.Contains("owner can't read it", err);
        Assert.DoesNotContain("Refused: after this merge", err);
        AssertUnchanged(before, _f.Snapshot());
        Assert.Equal(config, File.ReadAllBytes(A.ConfigPath));
    }

    [Fact]
    public void SaveTimeCheck_ACopyWhoseMergeThrows_WrittenAnyway()
    {
        // Code review r1 M-8: the row's second shape: a copy that decodes but whose merge with the rest throws.
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        _f.SetAll(T0.AddMinutes(2));
        var conflicting = _f.Record(Name) with { CreatedMs = 1 }; // the same version, other content
        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () => Older032.Plant(A, _f.Key, conflicting, Copy),
            "marker-v2", "ingest", "--rotate", Name);
        Assert.True(exit == 0, err);
        Assert.True(File.Exists(_f.Path(Name) + Copy));
        Assert.Equal("marker-v2", ValueSecret(Name)); // written (code review re-check M-5)
    }

    [Fact]
    public void SaveTimeCheck_UndecodableOrUnmergeableCopy_WrittenAnyway()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        _f.SetAll(T0.AddMinutes(2));
        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () => File.WriteAllBytes(_f.Path(Name) + Copy, [3, 1, 2, 3]),
            "marker-v2", "ingest", "--rotate", Name);
        Assert.True(exit == 0, err);
        Assert.True(File.Exists(_f.Path(Name) + Copy));
        Assert.Equal("marker-v2", A.Get(Name)); // written (code review re-check M-5)
        Assert.Contains($"conflicted copy of record {_f.FileOf(Name)}) can't be used (", A.Run("", "names").Err);
    }

    [Fact]
    public void SaveTimeCheck_DecryptsOnlyTheNewCopy()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        var newer = Bytes(Name);
        Write(A, Name, "marker-v3", T0.AddMinutes(3), rotate: true);
        _f.SetAll(T0.AddMinutes(4));
        List<string> decrypted = [];

        var (exit, _, err) = WithStore(A, store =>
        {
            store.RecordDecrypted = decrypted.Add;
            store.BeforeSaveCheck = () => File.WriteAllBytes(_f.Path(Name) + Copy, newer);
        }, "marker-v4", "ingest", "--rotate", Name);

        Assert.True(exit == 0, err);
        Assert.Equal([_f.FileOf(Name), _f.FileOf(Name) + Copy], decrypted);
    }

    [Fact]
    public void FloorEverywhere_AddAndFormatTwoRotate_DecryptAsWithoutT61()
    {
        // Code review r1 M-7: `add a` of a new value over a floored format 3 record (WriteCommandDecryptionTests'
        // Add_ChangedValue_DecryptsNoValue: a's file once, no value), and `rotate b` of a floored format 2 record (b's file once in each).
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        List<string> records = [];
        List<string> values = [];
        void Arm(RecordVaultStore store)
        {
            store.RecordDecrypted = records.Add;
            store.ValueDecrypted = (file, _) => values.Add(file);
        }
        var (exit, _, err) = WithStore(A, Arm, "marker-new\nmarker-new\n", "add", Name);
        Assert.True(exit == 0, err);
        Assert.Equal([_f.FileOf(Name)], records);
        Assert.Empty(values);

        using var f2 = new DiscardedFleet(formatTwo: true);
        f2.SetNow(f2.A, T0.AddMinutes(1));
        f2.A.Ok("marker-b1", "ingest", Other);
        f2.A.Ok("", "names");
        records.Clear();
        values.Clear();
        f2.A.StoreOpened = Arm;
        (exit, _, err) = f2.A.Run("marker-b2", "ingest", "--rotate", Other);
        f2.A.StoreOpened = null;
        Assert.True(exit == 0, err);
        Assert.Equal([f2.FileOf(Other)], records);
        Assert.Equal([f2.FileOf(Other)], values);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FullDecodePath_AnUnusableCopy_IsDecryptedOnce_NotAgainAtSave(bool anotherCopyArrives)
    {
        using var f2 = new DiscardedFleet(formatTwo: true);
        f2.SetNow(f2.A, T0.AddMinutes(1));
        f2.A.Ok("marker-v1", "ingest", Name);
        File.WriteAllBytes(f2.Path(Name) + Copy, [2, 9, 9, 9]); // a format 2 byte, then garbage: unusable
        f2.SetAll(T0.AddMinutes(2));
        List<string> records = [];
        List<string> values = [];
        f2.A.StoreOpened = store =>
        {
            store.RecordDecrypted = records.Add;
            store.ValueDecrypted = (file, _) => values.Add(file);
            // With another (new) copy arriving the state on disk has changed, so the save decodes: the unchanged
            // unusable copy must still be skipped (the Decoded branch's skip rule).
            if (anotherCopyArrives)
                store.BeforeSaveCheck = () => File.WriteAllBytes(f2.Path(Name) + " (1)", [2, 7, 7]);
        };
        var (exit, _, err) = f2.A.Run("marker-v2", "ingest", "--rotate", Name);
        f2.A.StoreOpened = null;
        Assert.True(exit == 0, err);
        Assert.Equal(1, records.Count(r => r == f2.FileOf(Name) + Copy));
        Assert.Equal(1, records.Count(r => r == f2.FileOf(Name)));
        Assert.DoesNotContain(f2.FileOf(Name) + Copy, values);
    }

    [Fact]
    public void ConcurrentBurns_OfOneVersion_NoWarning()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var before = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "burn", Name, "a");
        var aBurn = Bytes(Name);
        PutBack(Name, before);
        _f.SetNow(B, T0.AddMinutes(2).AddSeconds(5));
        B.Ok("", "burn", Name, "b");
        File.WriteAllBytes(_f.Path(Name) + Copy, aBurn);
        _f.SetAll(T0.AddMinutes(3));
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
        Assert.DoesNotContain("⚠", B.Run("", "names").Err);
    }

    [Fact]
    public void R2WithOnlyAnUnusableCopy_NeverSeen_OnlyTheCopyWarning()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        foreach (var seen in Directory.GetFiles(A.Dir, "seen-records-*"))
            File.Delete(seen); // never seen
        File.Move(_f.Path(Name), _f.Path(Name) + Copy);
        File.WriteAllBytes(_f.Path(Name) + Copy, [3, 1, 2]);
        var err = A.Run("", "names").Err;
        // Code review re-check M-1: only the copy's own warning.
        Assert.Contains($"Warning: {_f.FileOf(Name)}{Copy} (Syncthing conflicted copy of record {_f.FileOf(Name)}) can't be used (", err);
        Assert.Equal(1, err.Split("Warning: ").Length - 1);
        Assert.DoesNotContain("⚠", err);
    }

    [Fact]
    public void P1At64Entries_FloorRaisedAtSave_TheOlderRefusalWithTheOrderSentence()
    {
        AtTheCap(rolledBack: false);
        var opened = Bytes(Name);
        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () =>
        {
            Write(B, Name, "marker-b", T0.AddMinutes(4), rotate: true);
            A.Ok("", "names");
            File.WriteAllBytes(_f.Path(Name), opened);
        }, "marker-v9", "ingest", "--rotate", Name);
        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name) + " " + OrderSentence(Name) + " Nothing was written.", err);
        Assert.Equal(opened, Bytes(Name));
    }

    [Fact]
    public void RolledBackAt64_TheRepairSequenceWorks()
    {
        var (other, _) = AtTheCap(rolledBack: true);
        Assert.Equal(1, A.Run("", "vault", "merge", other, "--yes").Exit);
        Assert.Equal(1, A.Run("", "conflicts", "--clear", Name).Exit);
        Assert.Equal(0, A.Run("", "vault", "accept-rollback", Name).Exit);
        Assert.Equal(0, A.Run("", "conflicts", "--clear", Name).Exit);
        var merge = A.Run("", "vault", "merge", other, "--yes");
        Assert.True(merge.Exit == 0, merge.Err);
    }

    /// <summary>Round 13 (c): the cap lookup in CheckEntryCaps, for both callers, through every state.</summary>
    [Theory]
    [InlineData(false, "older")]
    [InlineData(true, "older")]
    [InlineData(false, "no-floor")]
    [InlineData(true, "none")]
    [InlineData(false, "missing-state")]
    [InlineData(true, "no-vault-id")]
    [InlineData(false, "seen-missing")]
    [InlineData(true, "seen-damaged")]
    [InlineData(false, "seen-newer")]
    [InlineData(true, "seen-unreadable")]
    [InlineData(true, "no-floor")]
    [InlineData(false, "none")]
    [InlineData(true, "missing-state")]
    [InlineData(false, "no-vault-id")]
    [InlineData(true, "seen-missing")]
    [InlineData(false, "seen-damaged")]
    [InlineData(true, "seen-newer")]
    [InlineData(false, "seen-unreadable")]
    public void CheckEntryCaps_TheLookup(bool merge, string state)
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var file = _f.FileOf(Name);
        var path = SeenRecordsPath(A);
        var store = new RecordVaultStore(A.Dir, time: new FuncTimeProvider(() => T0.AddMinutes(2)));
        store.LoadConfig();
        var vaultId = Convert.FromBase64String(A.Config.VaultId!);
        var floors = Floors(path);
        var current = SeenFloor.Observe(_f.Record(Name));
        var session = new RecordVaultStore.SeenSession(vaultId, new SeenRecordsFile(SeenFileState.Present, floors), notice: false);
        switch (state)
        {
            case "older": session.AsLoaded[file] = current with { Write = At(T0, 0x01) }; break;
            case "no-floor": floors.Remove(file); WriteFloors(path, floors); session.AsLoaded[file] = current; break;
            case "none": session.AsLoaded[file] = current; break;
            case "missing-state": break;
            case "seen-missing": File.Delete(path); session.AsLoaded[file] = current with { Write = At(T0, 0x01) }; break;
            case "seen-damaged": File.WriteAllText(path, "not json"); session.AsLoaded[file] = current with { Write = At(T0, 0x01) }; break;
            case "seen-newer": File.WriteAllText(path, "{\"Format\":2}"); session.AsLoaded[file] = current with { Write = At(T0, 0x01) }; break;
            case "seen-unreadable":
                store.Seen!.Read = p => p == path ? throw new IOException("EIO") : File.ReadAllBytes(p);
                session.AsLoaded[file] = current with { Write = At(T0, 0x01) };
                break;
        }
        var entries = Enumerable.Range(1, 65).Select(i => Entry(Name, At(T0.AddSeconds(i)), $"marker-e{i}")).ToList();
        var extensions = WithEntries(Name, entries).Extensions;
        var ex = Assert.Throws<TswapException>(() => store.CheckEntryCaps([(file, Name, extensions, CapExemption.None)], merge,
            state == "no-vault-id" ? null : session));
        var rolledBack = state == "older";
        Assert.Equal(merge ? MergeCap(Name, rolledBack) : Cap(Name, rolledBack), ex.Message);
    }

    // ── concurrent saves through the seams ───────────────────────────────────────────

    [Fact]
    public void ConcurrentSave_LargerWrite_PairFromTheLargerVersion()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var file = _f.FileOf(Name);
        var path = SeenRecordsPath(A);
        var big = new Stamp(new Hlc(T0.AddMinutes(9).ToUnixTimeMilliseconds(), 0), new byte[16]);

        var smaller = new Stamp(new Hlc(T0.ToUnixTimeMilliseconds(), 0), new byte[16]);
        WithStore(A, store => store.BeforeSeenSave = () =>
        {
            var floors = Floors(path);
            var f = floors[file];
            // Code review r1 M-3: a larger Write and a smaller pair (an older version, a burn) on disk.
            floors[file] = f with { Write = big, Version = smaller, Burn = smaller };
            WriteFloors(path, floors);
        }, "", "names");

        var after = Floors(path)[file];
        Assert.Equal(big, after.Write);
        Assert.Equal(_f.Record(Name).Version, after.Version); // the pair whole from P1's larger version
        Assert.Null(after.Burn);
    }

    private static Dictionary<string, RecordFloor> Floors(string path)
    {
        var vault = Path.GetFileName(path)["seen-records-".Length..][..16];
        var (_, floors, _) = SeenState.Parse(File.ReadAllBytes(path), vault);
        return new Dictionary<string, RecordFloor>(floors!, StringComparer.Ordinal);
    }

    private static void WriteFloors(string path, IReadOnlyDictionary<string, RecordFloor> floors)
    {
        var vault = Path.GetFileName(path)["seen-records-".Length..][..16];
        File.WriteAllBytes(path, SeenState.Serialize(vault, floors));
    }

    [Fact]
    public void ConcurrentSave_FloorsAreNotWrittenBackFromTheStart()
    {
        RolledBackValue(A);
        var file = _f.FileOf(Name);
        var path = SeenRecordsPath(A);
        // P1 loads the flagged record; another process removes its floor (as an accept would); P1 saves.
        WithStore(A, store => store.BeforeSeenSave = () =>
        {
            var floors = Floors(path);
            floors.Remove(file);
            WriteFloors(path, floors);
        }, "", "names");
        var floor = Floors(path).GetValueOrDefault(file);
        // P1 flagged it, so it raised nothing: the removal (accept) stays, then the next load baselines.
        Assert.Null(floor);
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
    }

    // ── what doesn't change ─────────────────────────────────────────────────────────

    [Fact]
    public void ACommandOnAnUnchangedVault_LeavesSeenRecordsAlone()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var path = SeenRecordsPath(A);
        var bytes = File.ReadAllBytes(path);
        var mtime = File.GetLastWriteTimeUtc(path);
        A.Ok("", "names");
        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.Equal(mtime, File.GetLastWriteTimeUtc(path));
    }

    /// <summary>R2's premise (code review r1 M-8): no write command removes a main record file.</summary>
    [Theory]
    [InlineData("create")]
    [InlineData("ingest")]
    [InlineData("add")]
    [InlineData("rotate")]
    [InlineData("ingest-rotate")]
    [InlineData("burn")]
    [InlineData("restore")]
    [InlineData("field-set")]
    [InlineData("field-unset")]
    [InlineData("delete")]
    public void EachWriteCommand_KeepsEveryMainFile(string command)
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        Write(A, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        _f.SetNow(A, T0.AddMinutes(3));
        A.Ok("", "field", "set", Name, "note=n");
        var before = Directory.GetFiles(A.RecordsDir);
        Assert.NotEmpty(before); // code review re-check M-3: the fixture's writes landed
        _f.SetNow(A, T0.AddMinutes(4));
        var (exit, _, err) = command switch
        {
            "create" => A.Run("", "create", Other),
            "ingest" => A.Run("marker-o", "ingest", Other),
            "add" => A.Run("marker-o\nmarker-o\n", "add", Other),
            "rotate" => A.Run("", "rotate", Name),
            "ingest-rotate" => A.Run("marker-v3", "ingest", "--rotate", Name),
            "burn" => A.Run("", "burn", Name, "seen"),
            "restore" => A.Run("", "restore", Name),
            "field-set" => A.Run("", "field", "set", Name, "k=v"),
            "field-unset" => A.Run("", "field", "unset", Name, "note"),
            _ => A.Run("", "delete", Name),
        };
        Assert.True(exit == 0, err);
        foreach (var file in before)
            Assert.True(File.Exists(file), $"{command} removed {file}");
    }

    [Fact]
    public void DetachedFolders_GetNoSeenFile_AndThisMachinesFilesStayInItsConfigFolder()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var other = Path.Combine(A.Dir, "other-copy");
        RecordVaultTestSupport.CopyFolder(A.VaultDir!, other);
        Assert.Equal(0, A.Run("", "vault", "merge", other, "--yes").Exit);
        var target = Path.Combine(Path.GetTempPath(), "tswap-t61-move-" + Guid.NewGuid().ToString("N"));
        try
        {
            A.Sudo = false;
            var move = A.Run("", "vault", "move", target, "--yes");
            Assert.True(move.Exit == 0, move.Err);
            Assert.Empty(Directory.GetFiles(other, "seen-*", SearchOption.AllDirectories));
            Assert.Empty(Directory.GetFiles(target, "seen-*", SearchOption.AllDirectories));
            Assert.NotEmpty(Directory.GetFiles(A.Dir, "seen-records-*"));
            Assert.NotNull(A.Config.VaultId);
        }
        finally
        {
            if (Directory.Exists(target))
                Directory.Delete(target, recursive: true);
        }
    }

    [Fact]
    public void BareRecordVault_NoKeyring_NothingOfT61()
    {
        using var vault = BareRecordVault.Create("t61-bare", marked: true, startMs: T0.ToUnixTimeMilliseconds());
        File.WriteAllText(vault.ConfigPath, JsonSerializer.Serialize(JsonSerializer.Deserialize(File.ReadAllText(vault.ConfigPath),
            TswapJsonContext.Default.Config)! with { LastHlc = "1.0" }, TswapJsonContext.Default.Config));
        var warnings = new StringWriter();
        var store = new RecordVaultStore(vault.Dir, warnings: warnings);
        store.LoadSecrets(BareRecordVault.Key);
        using (var writer = new VaultWriter(store, BareRecordVault.Key, warnings))
        {
            writer.SetValue("bare", "marker-v1", DateTime.UnixEpoch);
            writer.Commit();
        }
        store.SaveSecrets(store.LoadSecrets(BareRecordVault.Key), BareRecordVault.Key);
        Assert.Empty(Directory.GetFiles(vault.Dir, "seen-*"));
        Assert.DoesNotContain("Notice: this machine", warnings.ToString());
        Assert.DoesNotContain("⚠", warnings.ToString());
        Assert.DoesNotContain("seen-", warnings.ToString());
        Assert.DoesNotContain("VaultId", File.ReadAllText(vault.ConfigPath));
    }

    // ── the notice ──────────────────────────────────────────────────────────────────

    private void OldConfig(FleetMachine m)
    {
        File.WriteAllText(m.ConfigPath, JsonSerializer.Serialize(m.Config with { VaultId = null, LastHlc = "1.0" }, TswapJsonContext.Default.Config));
        foreach (var seen in Directory.GetFiles(m.Dir, "seen-*"))
            File.Delete(seen);
    }

    [Fact]
    public void Notice_OnceOnAnOlderConfig_ThenVaultIdWritten()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        OldConfig(A);
        Assert.Contains(SeenFloor.Notice, A.Run("", "names").Err);
        Assert.NotNull(A.Config.VaultId);
        Assert.DoesNotContain("Notice:", A.Run("", "names").Err);
    }

    [Fact]
    public void Notice_OnAnEmptyVault_OnceToo()
    {
        A.Ok("", "names");
        OldConfig(A);
        Assert.Contains(SeenFloor.Notice, A.Run("", "names").Err);
        Assert.NotNull(A.Config.VaultId);
        Assert.DoesNotContain("Notice:", A.Run("", "names").Err);
    }

    [Fact]
    public void Notice_NotWithAVaultId() => Assert.DoesNotContain("Notice:", A.Run("", "names").Err);

    [Fact]
    public void AnotherVaultsVaultId_CorrectedByAnAuthenticatedLoad()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var right = A.Config.VaultId;
        var wrong = A.Config with { VaultId = Convert.ToBase64String(new byte[16]) };
        File.WriteAllText(A.ConfigPath, JsonSerializer.Serialize(wrong, TswapJsonContext.Default.Config));
        A.Ok("", "names");
        Assert.Equal(right, A.Config.VaultId);
        Assert.Equal(wrong with { VaultId = right }, A.Config with { YubiKeySerials = wrong.YubiKeySerials, ApprovedSlots = wrong.ApprovedSlots, AcknowledgedTouch = wrong.AcknowledgedTouch });
    }

    // ── seen-records states ─────────────────────────────────────────────────────────

    [Fact]
    public void SeenRecordsMissing_Baseline_NoText_NothingRefused()
    {
        RolledBackValue(A);
        File.Delete(SeenRecordsPath(A));
        var err = A.Run("", "names").Err;
        Assert.DoesNotContain("⚠", err);
        Assert.DoesNotContain("Warning", err);
        Assert.True(File.Exists(SeenRecordsPath(A)));
        Assert.Equal(0, A.Run("marker-v3", "ingest", "--rotate", Name).Exit);
    }

    [Fact]
    public void RestoreDiscarded_OnAnR1RecordWithNoEntry_OlderRefusal_NothingDecrypted()
    {
        RolledBackValue(A);
        var (exit, _, err) = _f.Cli(A, "", "restore", Name, "--discarded");
        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name), err);
        Assert.Empty(_f.Values);
    }

    [Fact]
    public void SeenRecordsDamaged_Missing_Baseline_NothingRefused()
    {
        RolledBackValue(A);
        File.WriteAllText(SeenRecordsPath(A), "not json");
        var err = A.Run("", "names").Err;
        Assert.Contains("can't be read (it is not valid JSON); this machine starts tracking record versions again from now.", err);
        Assert.Equal(0, A.Run("marker-v3", "ingest", "--rotate", Name).Exit);
    }

    [Fact]
    public void SeenRecordsUnreadableAtSave_WriteGoesOn_FileUnchanged()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var path = SeenRecordsPath(A);
        var bytes = File.ReadAllBytes(path);
        var reads = 0;
        var (exit, _, err) = WithStore(A, store => store.Seen!.Read = p =>
            p == path && ++reads > 1 ? throw new IOException("EIO") : File.ReadAllBytes(p), "marker-v2", "ingest", "--rotate", Name);
        Assert.True(exit == 0, err);
        Assert.Contains("can't be read now (EIO); rollback detection skips this command.", err);
        Assert.Equal(bytes, File.ReadAllBytes(path));
    }

    [Fact]
    public void SeenRecordsTswapExceptionAtStart_CommandFails()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var path = SeenRecordsPath(A);
        var bytes = File.ReadAllBytes(path);
        var (exit, _, err) = WithStore(A, store => store.Seen!.Read = p =>
            p == path ? throw new TswapException($"{p} can't be read by its folder's owner (uid 1000)") : File.ReadAllBytes(p), "", "names");
        Assert.Equal(1, exit);
        Assert.Contains("can't be read by its folder's owner", err);
        Assert.DoesNotContain("can't be read now", err);
        Assert.Equal(bytes, File.ReadAllBytes(path));
    }

    [Fact]
    public void SeenRecordsTswapExceptionAtTheEndSave_Warning_WriteIntact()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var path = SeenRecordsPath(A);
        var bytes = File.ReadAllBytes(path);
        var (exit, _, err) = WithStore(A, store =>
        {
            store.BeforeSeenSave = () => store.Seen!.Read = p =>
                p == path ? throw new TswapException("owner can't read it") : File.ReadAllBytes(p);
        }, "marker-v2", "ingest", "--rotate", Name);
        Assert.True(exit == 0, err);
        Assert.Contains($"Warning: {path} can't be written (owner can't read it); rollback detection goes on from what was saved before.", err);
        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.Equal("marker-v2", A.Get(Name));
    }

    [Fact]
    public void SeenRecordsTswapExceptionAtTheSaveTimeCheck_CommandFails_NothingWritten()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var path = SeenRecordsPath(A);
        var seen = File.ReadAllBytes(path);
        var record = Bytes(Name);
        var config = File.ReadAllBytes(A.ConfigPath);
        var (exit, _, err) = WithStore(A, store => store.BeforeSaveCheck = () =>
        {
            var thrown = false;
            store.Seen!.Read = p =>
            {
                if (p == path && !thrown)
                {
                    thrown = true;
                    throw new TswapException("owner can't read it");
                }
                return File.ReadAllBytes(p);
            };
        }, "marker-v2", "ingest", "--rotate", Name);
        Assert.Equal(1, exit);
        Assert.Contains("owner can't read it", err);
        Assert.DoesNotContain("can't be written", err);
        Assert.Equal(record, Bytes(Name));
        Assert.Equal(config, File.ReadAllBytes(A.ConfigPath));
        Assert.Equal(seen, File.ReadAllBytes(path));
    }

    /// <summary>
    /// Code review r1 M-2: a write session whose write already threw (the save-time refusal; a vault write that fails),
    /// and the end save then fails (its re-read throws a TswapException, or its write an OwnerSwitchException): the original
    /// error and exit code stand, and the write-failure warning is printed.
    /// </summary>
    [Theory]
    [InlineData("read")]
    [InlineData("write")]
    public void WriteThrewAndTheSaveFails_TheOriginalErrorStands(string failing)
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var opened = Bytes(Name);
        _f.SetAll(T0.AddMinutes(2));
        var path = SeenRecordsPath(A);
        var armed = false;
        var (exit, _, err) = WithStore(A, store =>
        {
            if (armed)
                return; // the nested `names` below runs on A too: arm only the rotate's store
            armed = true;
            store.BeforeSaveCheck = () =>
            {
                Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
                A.Ok("", "names");
                File.WriteAllBytes(_f.Path(Name), opened);
            };
            store.BeforeSeenSave = () =>
            {
                if (failing == "read")
                    store.Seen!.Read = p => p == path ? throw new TswapException("owner can't read it") : File.ReadAllBytes(p);
                else
                {
                    File.Delete(path); // the save then has a floor to write
                    store.Seen!.Write = (_, _) => throw new OwnerSwitchException("switch failed", 7);
                }
            };
        }, "marker-v3", "ingest", "--rotate", Name);
        Assert.Equal(1, exit);
        Assert.Contains(OlderRefusal(Name), err);
        Assert.Contains(failing == "read" ? "can't be written (owner can't read it)" : "can't be written (switch failed)", err);
    }

    [UnixFact("a read-only records folder")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AVaultWriteThatFails_AndTheSaveFails_TheOriginalErrorStands()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        foreach (var seen in Directory.GetFiles(A.Dir, "seen-records-*"))
            File.Delete(seen); // so the end save has something to write
        var mode = File.GetUnixFileMode(A.RecordsDir);
        File.SetUnixFileMode(A.RecordsDir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var (exit, _, err) = WithStore(A, store => store.BeforeSeenSave = () => store.Seen!.Write = (_, _) =>
                throw new OwnerSwitchException("switch failed", 7), "marker-v2", "ingest", "--rotate", Name);
            Assert.NotEqual(0, exit);
            Assert.NotEqual(7, exit);
            Assert.Contains("can't be written (switch failed)", err);
            // Code review re-check M-4: the vault write's own failure is the error that stands.
            Assert.Contains($"Error: Access to the path '{A.RecordsDir}{Path.DirectorySeparatorChar}{_f.FileOf(Name)}.", err);
            Assert.Contains("is denied.", err);
        }
        finally
        {
            File.SetUnixFileMode(A.RecordsDir, mode);
        }
    }

    [Fact]
    public void OwnerSwitchExceptionFromASeenWrite_NoneInFlight_HardStop()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        foreach (var seen in Directory.GetFiles(A.Dir, "seen-records-*"))
            File.Delete(seen);
        var (exit, _, err) = WithStore(A, store => store.Seen!.Write = (_, _) => throw new OwnerSwitchException("switch failed", 7), "", "names");
        Assert.Equal(7, exit);
        Assert.Contains("switch failed", err);
        Assert.DoesNotContain("can't be written", err);
    }

    [UnixFact("a read-only folder")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void ReadOnlyConfigFolder_Names_OneWarning_Exit0()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        foreach (var seen in Directory.GetFiles(A.Dir, "seen-*"))
            File.Delete(seen);
        var mode = File.GetUnixFileMode(A.Dir);
        File.SetUnixFileMode(A.Dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var (exit, _, err) = A.Run("", "names");
            Assert.Equal(0, exit);
            Assert.Equal(1, err.Split("can't be written").Length - 1);
        }
        finally
        {
            File.SetUnixFileMode(A.Dir, mode);
        }
    }

    // ── reindex and merge ───────────────────────────────────────────────────────────

    [Fact]
    public void Reindex_WithAnR1Record_Refused_NothingWritten()
    {
        RolledBackValue(A);
        var before = _f.Snapshot();
        var (exit, _, err) = A.Run("", "vault", "reindex");
        Assert.Equal(1, exit);
        Assert.Contains($"Refusing to reindex: 1 record(s) are older than this machine saw ({_f.FileOf(Name)}). Repair each first: ", err);
        AssertUnchanged(before, _f.Snapshot());
    }

    [Fact]
    public void VaultMerge_OfAnOlderCopy_StillFlagged()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var older = Path.Combine(A.Dir, "older-copy");
        RecordVaultTestSupport.CopyFolder(A.VaultDir!, older);
        var saved = Bytes(Name);
        Write(A, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        PutBack(Name, saved);
        _f.SetAll(T0.AddMinutes(3));
        A.Run("", "vault", "merge", older, "--yes");
        Assert.Contains("is older than", A.Run("", "names").Err);
    }

    // ── unreadable records (R3) and a far-future floor ───────────────────────────────

    [Fact]
    public void R3_RaisesNothing_AfterTheDamagedCopyGoes_NoR1()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var floor = Floors(SeenRecordsPath(A))[_f.FileOf(Name)];
        // A copy with the same version but other content: the merge refuses (R3).
        var record = _f.Record(Name);
        Older032.Plant(A, _f.Key, record with { Write = new Stamp(new Hlc(T0.AddMinutes(5).ToUnixTimeMilliseconds(), 0), record.Write.Origin), CreatedMs = 1 }, Copy);
        A.Run("", "names");
        Assert.Equal(floor.Write, Floors(SeenRecordsPath(A))[_f.FileOf(Name)].Write);
        File.Delete(_f.Path(Name) + Copy);
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
    }

    [Fact]
    public void R2WithOnlyACopy_ThroughAnOpen_IsR3()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        File.Move(_f.Path(Name), _f.Path(Name) + Copy);
        File.WriteAllBytes(_f.Path(Name) + Copy, [3, 1, 2]);
        var (_, _, err) = _f.Run(A, "probe", $"{{{{{Name}}}}}");
        Assert.Contains("can't be read", err);
        Assert.DoesNotContain("is missing from the vault folder", err);
    }

    [Fact]
    public void R2WithOnlyAnUnusableCopy_ThroughNames_R2AndTheCopyWarning()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        File.Move(_f.Path(Name), _f.Path(Name) + Copy);
        File.WriteAllBytes(_f.Path(Name) + Copy, [3, 1, 2]);
        var (_, output, err) = A.Run("", "names");
        Assert.Contains($"⚠ Record {_f.FileOf(Name)}, which this machine saw on", err);
        Assert.DoesNotContain(Name, output);
    }

    [Fact]
    public void FloorInTheFarFuture_SaysFarFuture()
    {
        RolledBackValue(A);
        var path = SeenRecordsPath(A);
        var floors = Floors(path);
        var file = _f.FileOf(Name);
        floors[file] = floors[file] with { Write = new Stamp(new Hlc(Hlc.MaxDisplayableMs + 5, 0), new byte[16]) };
        WriteFloors(path, floors);
        Assert.Contains("is older than the copy this machine saw on far future:", A.Run("", "names").Err);
    }

    // ── remaining Task 2 rows ───────────────────────────────────────────────────────

    [Fact]
    public void ABrokerStore_WarnsAgainWhenTheRecordRollsBackAgain()
    {
        var (saved, _, _) = RolledBackValue(A);
        var warnings = new StringWriter();
        var store = new RecordVaultStore(A.Dir, time: new FuncTimeProvider(() => T0.AddMinutes(3)), warnings: warnings);
        store.LoadConfig();
        using (store.OpenSecret(Name, _f.Key)) { }
        Assert.Equal(1, warnings.ToString().Split("⚠ Record").Length - 1);
        Write(B, Name, "marker-v4", T0.AddMinutes(4), rotate: true); // repaired: a newer write from another machine
        var newer = Bytes(Name);
        using (store.OpenSecret(Name, _f.Key)) { }
        Write(B, Name, "marker-v5", T0.AddMinutes(5), rotate: true);
        using (store.OpenSecret(Name, _f.Key)) { }
        Assert.Equal(1, warnings.ToString().Split("⚠ Record").Length - 1);
        PutBack(Name, newer); // rolled back again
        using (store.OpenSecret(Name, _f.Key)) { }
        Assert.Equal(2, warnings.ToString().Split("⚠ Record").Length - 1);
        _ = saved;
    }

    [Fact]
    public void ClearOnB_SyncedToA_NoR4()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "names");
        B.Ok("", "conflicts", "--clear", Name);
        Assert.DoesNotContain($"⚠ {Name}:", A.Run("", "names").Err);
    }

    [Fact]
    public void ClearOnA_ThenA032MergeDropsTheLineage_NoR4()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "conflicts", "--clear", Name);
        var stale = _f.Record(Name) with { Extensions = ValueLineageCodec.With(_f.Record(Name).Extensions, null) };
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(Name), Older032.Burn(stale, At(T0.AddMinutes(5), 0xD4), "o")]) with { Write = At(T0.AddMinutes(6), 0xD4) });
        _f.SetAll(T0.AddMinutes(7));
        Assert.DoesNotContain($"⚠ {Name}:", A.Run("", "names").Err);
    }

    [Fact]
    public void CFirstSeesAnAcknowledgedEntry_ThenA032MergeWithoutIt_R4OnC()
    {
        var c = _f.Add("rb-c");
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        B.Ok("", "conflicts", "--ack", Name);
        c.Ok("", "names");
        var stale = _f.Record(Name) with { Extensions = ValueLineageCodec.With(_f.Record(Name).Extensions, null) };
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(Name), Older032.Burn(stale, At(T0.AddMinutes(5), 0xD4), "o")]) with { Write = At(T0.AddMinutes(6), 0xD4) });
        _f.SetAll(T0.AddMinutes(7));
        Assert.Contains($"⚠ {Name}: a value a merge had set aside", c.Run("", "names").Err);
    }

    [Fact]
    public void CFirstSeesAnAcknowledgedEntry_ThenTheFilePutBackFromBeforeIt_R1AndR4OnC()
    {
        var c = _f.Add("rb-c");
        _f.Conflict(Name);
        var beforeEntry = Bytes(Name);
        _f.FoldOnB(Name);
        B.Ok("", "conflicts", "--ack", Name);
        c.Ok("", "names");
        PutBack(Name, beforeEntry);
        File.Delete(_f.Path(Name) + Copy);
        var err = c.Run("", "names").Err;
        Assert.Contains("is older than the copy this machine saw", err);
        Assert.Contains($"⚠ {Name}: a value a merge had set aside", err);
    }

    [Fact]
    public void ClearOnA_PreClearFilePutBack_EntryBack_R1AndRetiredBack()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        var preClear = Bytes(Name);
        A.Ok("", "conflicts", "--clear", Name);
        PutBack(Name, preClear);
        var err = A.Run("", "names").Err;
        Assert.Single(_f.LineageOf(Name).Discarded);
        Assert.Contains("is older than the copy this machine saw", err);
        Assert.Contains("was dropped on purpose (here or on another machine)", err);
    }

    [Fact]
    public void ClearOnA_PreClearFilePutBack_OnBWhichNeverSawTheClear_NoR4()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        var preClear = Bytes(Name);
        B.Ok("", "names");
        A.Ok("", "conflicts", "--clear", Name);
        PutBack(Name, preClear);
        var err = B.Run("", "names").Err;
        Assert.DoesNotContain("was dropped on purpose", err);
        Assert.DoesNotContain("is older than", err); // B's floor never saw the clear's write
    }

    [Fact]
    public void ClearThenPreClearPutBack_WhileACopyCarryingTSurvives_NoEntry()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        var preClear = Bytes(Name);
        A.Ok("", "conflicts", "--clear", Name);
        var cleared = Bytes(Name);
        PutBack(Name, preClear);
        File.WriteAllBytes(_f.Path(Name) + Copy, cleared);
        A.Run("", "names");
        using var entry = RecordVaultTestSupport.Store(A).OpenSecret(Name, _f.Key);
        Assert.Empty(ValueLineageCodec.Read(entry!.Metadata.Extensions).Lineage?.Discarded ?? []);
    }

    [Fact]
    public void ClearOnA_PreClearPutBack_AStaleMachineWritesOverIt_NoR1_ButRetiredBackOnA()
    {
        var stale = _f.Add("rb-stale");
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        var preClear = Bytes(Name);
        A.Ok("", "conflicts", "--clear", Name);
        PutBack(Name, preClear);
        _f.SetNow(stale, T0.AddMinutes(30));
        stale.Ok("", "field", "set", Name, "note=stale");
        _f.SetAll(T0.AddMinutes(31));
        var err = A.Run("", "names").Err;
        Assert.DoesNotContain("is older than", err);
        Assert.Contains("was dropped on purpose (here or on another machine)", err);
    }

    [Fact]
    public void AMachineAYearAheadWrites_ItsCopyLost_R1WithTheFutureTime_AndTheYearAheadWarning()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var older = Bytes(Name);
        var ahead = T0.AddDays(400);
        Write(B, Name, "marker-v2", ahead, rotate: true);
        var err1 = A.Run("", "names").Err;
        Assert.Contains("more than a year ahead", err1);
        PutBack(Name, older);
        Assert.Contains($"saw on {T(ahead)}", A.Run("", "names").Err);
    }

    [Fact]
    public void APlainValuePutBackOlder_ThenRotatedAboveTheFloor_SilentAfter()
    {
        var (_, _, _) = RolledBackValue(A);
        Assert.Contains("is older than", A.Run("", "names").Err);
        var stale = _f.Add("rb-stale");
        _f.SetNow(stale, T0.AddMinutes(30));
        stale.Ok("marker-s", "ingest", "--rotate", Name);
        _f.SetAll(T0.AddMinutes(31));
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
    }

    [Fact]
    public void ADeletePutBackOlder_ThenAStaleMachineWritesANewerValue_NoR1()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "delete", Name);
        PutBack(Name, saved);
        var stale = _f.Add("rb-stale");
        _f.SetNow(stale, T0.AddMinutes(30));
        stale.Ok("marker-s", "ingest", "--rotate", Name);
        _f.SetAll(T0.AddMinutes(31));
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
    }

    [Fact]
    public void ASyncToolDeletesTheCopyThatRaisedTheFloor_R1Stays_VaultMergeClearsIt()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var older = Bytes(Name);
        Write(B, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        var newer = Path.Combine(A.Dir, "writer-folder");
        RecordVaultTestSupport.CopyFolder(A.VaultDir!, newer);
        var newerBytes = Bytes(Name);
        PutBack(Name, older);
        File.WriteAllBytes(_f.Path(Name) + Copy, newerBytes);
        A.Ok("", "names");
        File.Delete(_f.Path(Name) + Copy);
        _f.SetAll(T0.AddMinutes(10));
        Assert.Contains("is older than", A.Run("", "names").Err);
        Assert.Contains("is older than", A.Run("", "names").Err); // waiting doesn't clear it
        Assert.Equal(0, A.Run("", "vault", "merge", newer, "--yes").Exit);
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
    }

    [Fact]
    public void ARollbackSeenOnlyInTheWriteStamp_ThenVaultMerge_NoLongerReported()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "field", "set", Name, "note=n");
        var older = Path.Combine(A.Dir, "older-copy");
        PutBack(Name, saved);
        RecordVaultTestSupport.CopyFolder(A.VaultDir!, older);
        File.WriteAllBytes(_f.Path(Name) + Copy, saved); // a folded copy makes the merge write (a new write stamp)
        _f.SetAll(T0.AddMinutes(3));
        Assert.Contains("is older than", A.Run("", "names").Err);
        Assert.Equal(0, A.Run("", "vault", "merge", older, "--yes").Exit);
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
    }

    [Fact]
    public void AVaultMergeRefusedByTheStaleWriteGuard_FloorsEqualThisFolder()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var other = Path.Combine(A.Dir, "other-copy");
        RecordVaultTestSupport.CopyFolder(A.VaultDir!, other);
        File.WriteAllBytes(Path.Combine(other, "records", _f.FileOf(Name)),
            SecretRecordCodec.Encode(Older032.Burn(_f.Record(Name), At(T0.AddMinutes(9)), "o"), _f.Key, 3));
        var store = new RecordVaultStore(A.Dir, time: new FuncTimeProvider(() => T0.AddMinutes(3)));
        store.LoadConfig();
        store.LoadSecrets(_f.Key);
        var path = SeenRecordsPath(A);
        var floorsAfterLoad = File.ReadAllBytes(path);
        var incoming = RecordVaultStore.ForFolder(other, A.Config).LoadRecordStates(_f.Key).States;
        Older032.Plant(A, _f.Key, _f.Record(Name)); // the main file's bytes change under the merge (same state, new nonces)
        Assert.Throws<TswapException>(() => store.MergeRecords(incoming, _f.Key, incomingReadFormat3: true));
        Assert.Equal(floorsAfterLoad, File.ReadAllBytes(path));
    }

    [Fact]
    public void AnR4Warning_ThenANewerWrite_WriteAndPairStillRise()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "names");
        var stale = _f.Record(Name) with { Extensions = ValueLineageCodec.With(_f.Record(Name).Extensions, null) };
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(Name), Older032.Burn(stale, At(T0.AddMinutes(5), 0xD4), "o")]) with { Write = At(T0.AddMinutes(6), 0xD4) });
        _f.SetAll(T0.AddMinutes(7));
        Assert.Contains($"⚠ {Name}:", A.Run("", "names").Err);
        Write(A, Name, "marker-v9", T0.AddMinutes(8), rotate: true);
        var floor = Floors(SeenRecordsPath(A))[_f.FileOf(Name)];
        Assert.Equal(_f.Record(Name).Version, floor.Version);
        Assert.Equal(_f.Record(Name).Write, floor.Write);
    }

    [Fact]
    public void AFloorEntryTheRecordRetires_MovesToRetiredAtTheNextSave()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "names");
        var entry = _f.LineageOf(Name).Discarded.Single().Version;
        B.Ok("", "conflicts", "--clear", Name);
        A.Ok("", "names");
        var floor = Floors(SeenRecordsPath(A))[_f.FileOf(Name)];
        Assert.DoesNotContain(floor.Discarded, e => e.Stamp.Equals(entry));
        Assert.Contains(entry, floor.Retired);
    }

    [Fact]
    public void Clear_ThenALaterCopyWrittenAfterABurnMerges_NoEntryReforms_R4Silent()
    {
        _f.Conflict(Name);
        var aCopy = File.ReadAllBytes(_f.Path(Name) + Copy);
        _f.FoldOnB(Name);
        A.Ok("", "conflicts", "--clear", Name);
        File.WriteAllBytes(_f.Path(Name) + Copy, aCopy);
        var err = A.Run("", "names").Err;
        Assert.DoesNotContain($"⚠ {Name}:", err);
        Assert.Empty(_f.LineageOf(Name).Discarded);
    }

    [Fact]
    public void BWritesItsFoldBeforeCsMain_TheEntryIsFloored_R4OnlyIfDroppedWithoutARetirement()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name); // B writes its fold: the entry is persisted
        B.Ok("", "names");
        Assert.Single(Floors(SeenRecordsPath(B))[_f.FileOf(Name)].Discarded);
        Assert.DoesNotContain($"⚠ {Name}:", B.Run("", "names").Err);
    }

    [Fact]
    public void AnInMemoryFold_ThenA032FoldWritesTheMergedState_NoEntryNoR4NoConflict()
    {
        _f.Conflict(Name);
        A.Ok("", "names"); // A's fold sets a value aside in memory only
        var main = _f.Record(Name);
        var copy = SecretRecordCodec.Decode(File.ReadAllBytes(_f.Path(Name) + Copy), _f.Key);
        Older032.Plant(A, _f.Key, Older032.MergeAll([main, copy]) with { Write = At(T0.AddMinutes(5), 0xD4) });
        File.Delete(_f.Path(Name) + Copy);
        _f.SetAll(T0.AddMinutes(6));
        var (_, output, err) = A.Run("", "names");
        Assert.DoesNotContain($"⚠ {Name}:", err);
        Assert.DoesNotContain("[CONFLICT]", output);
    }

    [Fact]
    public void AnInMemoryFold_ButABurnPersistsTheEntryFirst_ThenA032Fold_R4IsGone()
    {
        _f.Conflict(Name);
        A.Ok("", "burn", Name, "seen"); // writes the fold: the entry persisted
        A.Ok("", "names");
        var stale = SecretRecordCodec.Decode(SecretRecordCodec.Encode(_f.Record(Name) with { Extensions = ValueLineageCodec.With(_f.Record(Name).Extensions, null) }, _f.Key, 3), _f.Key);
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(Name), Older032.Burn(stale, At(T0.AddMinutes(5), 0xD4), "o")]) with { Write = At(T0.AddMinutes(6), 0xD4) });
        _f.SetAll(T0.AddMinutes(7));
        Assert.Contains($"⚠ {Name}: a value a merge had set aside", A.Run("", "names").Err);
    }

    [Fact]
    public void SomeoneDeletesTheNewerCopyOfAnR3Record_NoR1_Undetected()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var record = _f.Record(Name);
        Older032.Plant(A, _f.Key, record with { Write = At(T0.AddMinutes(5)), CreatedMs = 1 }, Copy);
        A.Run("", "names"); // R3: raises nothing
        File.Delete(_f.Path(Name) + Copy);
        Assert.DoesNotContain("is older than", A.Run("", "names").Err);
    }

    [Fact]
    public void Discarded_OnAnR1Record_TheValueIsGiven_AndTheR1Text()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        A.Ok("", "names");
        Older032.Plant(A, _f.Key, _f.Record(Name) with { Write = At(T0.AddSeconds(1)) });
        var (exit, _, err) = _f.Run(A, "probe", $"{{{{{Name}:discarded}}}}");
        Assert.Equal(0, exit);
        Assert.Equal(["probe", "from-a"], _f.Pty.Argv); // the value a merge set aside (A's), given to the child
        Assert.Contains("is older than the copy this machine saw", err);
    }

    [Fact]
    public void SeenRecordsOfAnotherVaultOnly_Baseline_NoText()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var path = SeenRecordsPath(A);
        File.Move(path, Path.Combine(A.Dir, "seen-records-ffffffffffffffff.json"));
        var err = A.Run("", "names").Err;
        Assert.DoesNotContain("Warning", err);
        Assert.True(File.Exists(path));
    }

    [Fact]
    public void SeenRecordsNamingAnotherVault_DamagedWarning_NoFloor_NothingRefused()
    {
        RolledBackValue(A);
        var path = SeenRecordsPath(A);
        File.WriteAllText(path, File.ReadAllText(path).Replace(Path.GetFileName(path)["seen-records-".Length..][..16], "ffffffffffffffff"));
        Assert.Contains("it names another vault (ffffffffffffffff)", A.Run("", "names").Err);
        Assert.Equal(0, A.Run("marker-v3", "ingest", "--rotate", Name).Exit);
    }

    [Fact]
    public void TwoOperationsEntryListsInterleaved_TheUnionByStamp_BurnedOred()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        Older032.Plant(A, _f.Key, WithEntries(Name, [Entry(Name, At(T0.AddSeconds(90)), "marker-e")]));
        var path = SeenRecordsPath(A);
        var file = _f.FileOf(Name);
        var other = At(T0.AddSeconds(95), 0xB7);
        WithStore(A, store => store.BeforeSeenSave = () =>
        {
            var floors = Floors(path);
            floors[file] = floors[file] with { Discarded = [.. floors[file].Discarded, new FloorEntry(other, true)] };
            WriteFloors(path, floors);
        }, "", "names");
        var floor = Floors(path)[file];
        Assert.Contains(floor.Discarded, e => e.Stamp.Equals(other) && e.Burned);
        Assert.Contains(floor.Discarded, e => e.Stamp.Equals(At(T0.AddSeconds(90))));
    }

    [Fact]
    public void ConcurrentSave_EarlierBurnOnDisk_TheEarlierBurnStays()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "burn", Name, "seen");
        var path = SeenRecordsPath(A);
        var file = _f.FileOf(Name);
        var earlier = At(T0.AddSeconds(70), 0x01);
        WithStore(A, store => store.BeforeSeenSave = () =>
        {
            var floors = Floors(path);
            floors[file] = floors[file] with { Burn = earlier };
            WriteFloors(path, floors);
        }, "", "names");
        Assert.Equal(earlier, Floors(path)[file].Burn);
    }

    // ── the cap (round 13) ──────────────────────────────────────────────────────────

    [Fact]
    public void RunOfAnotherSecret_NoWarningAboutX()
    {
        RolledBackValue(A);
        Write(A, Other, "marker-o", T0.AddMinutes(4));
        var (exit, _, err) = _f.Run(A, "probe", $"{{{{{Other}}}}}");
        Assert.DoesNotContain(Name, err);
        Assert.Equal(0, exit); // as y's command exits (the played child exits 0)
    }

    [Fact]
    public void NewTexts_HoldNoMarker()
    {
        RolledBackValue(A);
        // Code review r1 M-5: both streams.
        var all = string.Concat(new[] { A.Run("", "names"), A.Run("marker-v3", "ingest", "--rotate", Name), A.Run("", "delete", Name) }
            .Select(r => r.Out + r.Err));
        foreach (var marker in new[] { "marker-v1", "marker-v2", "marker-v3" })
            foreach (var form in Redaction.Variants(marker))
                Assert.DoesNotContain(form, all);
    }

    [Fact]
    public void WindowsTexts_ElevatedForms()
    {
        var floor = new RecordFloor(new Stamp(new Hlc(1, 0), new byte[16]), new Stamp(new Hlc(1, 0), new byte[16]), false, null, [], []);
        var merged = new SeenRecord("x", floor.Write, floor.Version, false, null, [], new HashSet<Stamp>());
        var texts = string.Join("\n", SeenFloor.OlderWarning(new string('a', 64), floor, merged, true),
            SeenFloor.MissingWarning(new string('a', 64), floor, true), SeenFloor.Summary([("a", "x"), ("b", null)], true),
            SeenFloor.Refusal("x", Rollback.Older, true, true, true), SeenFloor.Refusal("x", Rollback.Missing, true, false, true),
            SeenFloor.ReindexRefusal(["f"], true),
            string.Join("\n", SeenFloor.R4Lines("x", new FloorCheck(Rollback.None, [new FloorEntry(floor.Write, false)],
                [new FloorEntry(floor.Write, true)], [new FloorEntry(floor.Write, false)]), true)));
        Assert.DoesNotContain("sudo", texts);
        Assert.DoesNotContain("&&", texts);
        Assert.Contains("'tswap vault merge <a newer copy>' (from an elevated command prompt)", texts);
        Assert.Contains(DeleteLine("x", windows: true), texts);
    }

    // ── Brief B6: check --plaintext holds the rollback reports and prints them redacted (D8a) ──

    /// <summary>A value stored as db, used as the rolled-back secret's name.</summary>
    private const string ValueName = "Kv8-moth-Rain-27";
    private const string RedactedName = "[REDACTED: db]";

    private string CheckPlaintextErr(FleetMachine m)
    {
        var file = Path.Combine(m.Dir, "clean.yaml");
        File.WriteAllBytes(file, "x: 1\n"u8.ToArray());
        var (exit, _, err) = m.Run("", "check", "--plaintext", file);
        Assert.Equal(0, exit);
        err = err.ReplaceLineEndings("\n");
        var base64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(ValueName));
        Assert.True(!err.Contains(ValueName, StringComparison.Ordinal) && !err.Contains(base64, StringComparison.Ordinal), "the value printed");
        return err;
    }

    [Fact]
    public void CheckPlaintext_PrintsR1_WithTheNameRedacted()
    {
        Write(A, "db", ValueName, T0);
        var (_, v1, v2) = RolledBackValue(A, ValueName);

        var err = CheckPlaintextErr(A);

        var file = _f.FileOf(ValueName);
        Assert.True(err.Contains(
            $"⚠ Record {Short(file)} (secret '{RedactedName}') is older than the copy this machine saw on {T(v2)}: then its value was from " +
            $"machine {Machine(A)} at {T(v2)}; now it holds an older value from machine {Machine(A)} at {T(v1)}" + OlderTail(RedactedName),
            StringComparison.Ordinal), "R1 redacted");
    }

    [Fact]
    public void CheckPlaintext_PrintsTheRollbackSummary_WithTheNameRedacted()
    {
        Write(A, "db", ValueName, T0);
        RolledBackValue(A, ValueName);
        Write(A, Other, "marker-o1", T0.AddMinutes(4));
        var saved = Bytes(Other);
        Write(A, Other, "marker-o2", T0.AddMinutes(5), rotate: true);
        PutBack(Other, saved);

        var err = CheckPlaintextErr(A);

        Assert.True(err.Contains("⚠ 2 records are older than this machine saw: ", StringComparison.Ordinal), "expected text");
        Assert.True(err.Contains($"'{RedactedName}'", StringComparison.Ordinal), "expected text");
        Assert.True(err.Contains($"'{Other}'", StringComparison.Ordinal), "expected text");
    }
}
