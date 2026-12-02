using System.Text;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 3: the store's writes of the value lineage: the format 3 forcing, the sealing of unsealed
/// entries and the entry sets (<c>PrepareDiscarded</c>), the entry caps (in <c>WriteAll</c> and before
/// <c>vault merge</c>'s keyring save), ruling R8's refusals and ruling R27's texts. Every row checks what was written
/// (or that every file stayed byte-identical); values are inert markers.
/// </summary>
public sealed class ValueLineageStoreWriteTests
{
    private static readonly byte[] OriginB = [.. Enumerable.Repeat((byte)0xB2, 16)];
    private const string Copy = ".sync-conflict-20261107-120000-ABCDEFG";
    // R16: the elevation words as this platform gives them (Windows CI runs the suite too).
    private static string Elevated(string command) => ConflictDisplay.Elevated(command, OperatingSystem.IsWindows());

    private static readonly string CapText =
        "Refused: 'x' holds more values a merge set aside than a record can store (64, or 256 KiB). Drop some first with " +
        $"{Elevated("conflicts --clear x")}. Nothing was written.";
    private static readonly string MergeCapText =
        "Refused: after this merge 'x' would hold more values a merge set aside than a record can store (64, or 256 KiB). Drop some " +
        $"first with {Elevated("conflicts --clear x")} on the machine whose folder holds them (this one, or the one the other folder came " +
        "from), or remove the stale conflicted copies of 'x' that hold them (the only way when no machine holds them: a backup, or values " +
        "only this merge would set aside), then merge again. Nothing was written.";
    private static readonly FieldWho Who = new("b2b2b2b2", "u", Elevated: false, Terminal: false, By: null);

    /// <summary>One machine's vault (format 3, or format 2 with no format 3 file) and the seams the rows watch.</summary>
    private sealed class Vault : IDisposable
    {
        private DateTimeOffset _now = DateTimeOffset.FromUnixTimeMilliseconds(1_800_000_000_000);

        public Vault(bool formatTwo = false, string name = "lineage-write")
        {
            M = new FleetMachine(name, SimulatedYubiKeyService.WithKeys(SerialA)) { Clock = () => _now };
            Key = VaultKey(M, formatTwo ? InitFormatTwoVault(M) : InitRecordVault(M));
            // Brief T61: the concurrent writer of Concurrent, a second machine on the same folder (its own origin and
            // seen files), as a real sync conflict has; M writing older bytes back itself would be a rollback.
            N = new FleetMachine(name + "-n", M.Keys) { Clock = () => _now };
            File.WriteAllText(N.ConfigPath, System.Text.Json.JsonSerializer.Serialize(
                M.Config with { OriginId = RecordVaultStore.NewOriginId(), LastHlc = null }, TswapJsonContext.Default.Config));
        }

        /// <summary>Brief T61: the second machine sharing <see cref="M"/>'s vault folder.</summary>
        public FleetMachine N { get; }

        public FleetMachine M { get; }

        public byte[] Key { get; }

        public StringWriter Warnings { get; } = new();

        public List<(string File, Stamp Version)> Decrypted { get; } = [];

        public void Dispose()
        {
            M.Dispose();
            N.Dispose();
        }

        public void Tick() => _now = _now.AddSeconds(1);

        public string Path(string name) => RecordFile(M, Key, name);

        public string FileOf(string name) => System.IO.Path.GetFileName(Path(name));

        public SecretRecord Rec(string name) => ReadRecord(M, Key, name);

        public ValueLineage LineageOf(string name) => ValueLineageCodec.Read(Rec(name).Extensions).Lineage ?? ValueLineage.None;

        public byte[] Id(string name) => FilenameHasher.ComputeRecordId(RecordKeyDerivation.DeriveNamesKey(Key), name);

        public RecordVaultStore Store() => new(M.Dir, time: new FuncTimeProvider(() => _now), warnings: Warnings)
        {
            ValueDecrypted = (file, version) => Decrypted.Add((file, version)),
        };

        /// <summary>An entry of <paramref name="name"/> holding <paramref name="value"/>, sealed for its record.</summary>
        public DiscardedValue Entry(string name, Stamp version, string value, bool set = true, DiscardedBurn? burn = null) =>
            new(version, burn, [], set ? Fingerprints(Key, Encoding.UTF8.GetBytes(value)) : null,
                SecretRecordCodec.SealValue(Id(name), version, Encoding.UTF8.GetBytes(value), Key));

        /// <summary>Rewrites <paramref name="name"/>'s main file (or a copy) with its lineage edited.</summary>
        public void Plant(string name, Func<ValueLineage, ValueLineage> edit, string? suffix = null, Func<SecretRecord, SecretRecord>? change = null)
        {
            var record = Rec(name);
            var lineage = edit(ValueLineageCodec.Read(record.Extensions).Lineage ?? ValueLineage.None with { AsOf = record.Version });
            Older032.Plant(M, Key, (change ?? (r => r))(record with { Extensions = ValueLineageCodec.With(record.Extensions, lineage) }), suffix);
        }

        /// <summary>Every file of the vault folder (records, keyring, marker) and config.json, as bytes.</summary>
        public Dictionary<string, string> Snapshot()
        {
            var files = Directory.GetFiles(M.VaultDir!, "*", SearchOption.AllDirectories)
                .ToDictionary(f => System.IO.Path.GetRelativePath(M.VaultDir!, f), f => Convert.ToHexString(File.ReadAllBytes(f)));
            files["config.json"] = Convert.ToHexString(File.ReadAllBytes(M.ConfigPath));
            return files;
        }

        public T Write<T>(Func<VaultWriter, T> stage)
        {
            using var writer = new VaultWriter(Store(), Key, Warnings);
            var result = stage(writer);
            writer.Commit();
            return result;
        }

        public string Refused(Action<VaultWriter> stage)
        {
            using var writer = new VaultWriter(Store(), Key, Warnings);
            return Assert.Throws<TswapException>(() =>
            {
                stage(writer);
                writer.Commit();
            }).Message;
        }

        /// <summary>
        /// <paramref name="name"/> created at <c>v0</c>; A rotates it to <paramref name="a"/>, B (later) to <paramref name="b"/>,
        /// concurrently: B's write is the main file, A's a sync-conflict copy (both in this folder's format).
        /// </summary>
        public void Concurrent(string name, string a, string b)
        {
            M.Ok("v0", "ingest", name);
            var v0 = File.ReadAllBytes(Path(name));
            Tick();
            M.Ok(a, "ingest", "--rotate", name);
            var aBytes = File.ReadAllBytes(Path(name));
            Tick();
            File.WriteAllBytes(Path(name), v0);
            N.Ok(b, "ingest", "--rotate", name);
            File.WriteAllBytes(Path(name) + Copy, aBytes);
            Tick();
        }
    }

    private static Stamp B(long ms) => new(new Hlc(1_799_000_000_000 + ms, 0), OriginB);

    private static byte[] EntryBytes(DiscardedValue entry) => ValueLineageCodec.Encode(ValueLineage.None with { Discarded = [entry] });

    private static byte[] LineageBytes(SecretRecord record) =>
        record.Extensions.Single(e => e.Type == ValueLineageCodec.Type).Data;

    private static int Count(string text, string part) => text.Split(part).Length - 1;

    // ── format 3 forcing (design §1.4 rule 4, C-1) ─────────────────────────────────

    [Fact]
    public void AFormatTwoLoser_FoldedByAWrite_InAFormatTwoFolder_IsSealedUnderItsOwnStamp_InFormatThree()
    {
        using var v = new Vault(formatTwo: true);
        v.Concurrent("x", "from-a", "from-b");

        v.M.Ok("next", "ingest", "--rotate", "x");

        Assert.Equal((byte?)3, SecretRecordCodec.FormatVersionOf(File.ReadAllBytes(v.Path("x"))));
        Assert.False(File.Exists(v.Path("x") + Copy));
        var entry = Assert.Single(v.LineageOf("x").Discarded);
        Assert.True(entry.Section.Length > ValueLineageCodec.SectionOverhead);
        Assert.Equal("from-a", Encoding.UTF8.GetString(SecretRecordCodec.OpenSealed(v.Id("x"), entry.Version, entry.Section, v.Key)));
        Assert.True(entry.Fingerprints!.SameBaseEntries(Fingerprints(v.Key, "from-a"u8.ToArray())));
        Assert.Equal("next", v.M.Get("x"));
    }

    [Fact]
    public void Clear_InAFolderThatWritesFormatTwo_IsWrittenInFormatThree_RetiredKept()
    {
        using var v = new Vault(formatTwo: true);
        v.Concurrent("x", "from-a", "from-b");

        var cleared = v.Write(w => w.ClearDiscarded("x", null));

        Assert.Equal(1, cleared);
        Assert.Equal((byte?)3, SecretRecordCodec.FormatVersionOf(File.ReadAllBytes(v.Path("x"))));
        var lineage = v.LineageOf("x");
        Assert.Empty(lineage.Discarded);
        Assert.Single(lineage.Retired);
    }

    [Fact]
    public void InAFolderWithNoFormatThreeFile_ARotationOfARecordWithOnlySuperseded_IsFormatTwo_TheExtensionDropped()
    {
        using var v = new Vault(formatTwo: true);
        v.M.Ok("v0", "ingest", "x");
        v.M.Ok("v1", "ingest", "--rotate", "x");

        v.M.Ok("v2", "ingest", "--rotate", "x");

        Assert.Equal((byte?)2, SecretRecordCodec.FormatVersionOf(File.ReadAllBytes(v.Path("x"))));
        Assert.Empty(v.Rec("x").Extensions);
    }

    [Fact]
    public void InAFolderWithNoFormatThreeFile_AValueWriteOverATombstone_IsFormatThree_WithFieldsSince()
    {
        using var v = new Vault(formatTwo: true);
        v.M.Ok("v0", "ingest", "x");
        v.M.Ok("", "delete", "x");

        v.M.Ok("again", "ingest", "x");

        Assert.Equal((byte?)3, SecretRecordCodec.FormatVersionOf(File.ReadAllBytes(v.Path("x"))));
        var record = v.Rec("x");
        Assert.Equal(record.Version, FieldsCodec.TryGet(record.Extensions)!.Since);
    }

    /// <summary>Owner ruling 2026-12-01 (C-1): SaveSecrets writes a new life in format 3 too, so its Fields keeps Since (R14).</summary>
    [Fact]
    public void InAFolderWithNoFormatThreeFile_SaveSecrets_OfANewLife_IsFormatThree_WithFieldsSince()
    {
        using var v = new Vault(formatTwo: true);
        v.M.Ok("v0", "ingest", "x");
        v.M.Ok("", "delete", "x");
        var store = v.Store();
        var db = store.LoadSecrets(v.Key);
        db.Secrets["x"] = new Secret("again", DateTime.UnixEpoch.AddDays(1), DateTime.UnixEpoch.AddDays(1));

        store.SaveSecrets(db, v.Key);

        Assert.Equal((byte?)3, SecretRecordCodec.FormatVersionOf(File.ReadAllBytes(v.Path("x"))));
        var record = v.Rec("x");
        Assert.Equal("again", Encoding.UTF8.GetString(record.Value));
        Assert.Equal(record.Version, FieldsCodec.TryGet(record.Extensions)!.Since);
    }

    // ── entry sets ──────────────────────────────────────────────────────────────────

    /// <summary>A format 3 record <c>x</c> whose one entry has no fingerprint set; returns that entry.</summary>
    private static DiscardedValue SetLessEntry(Vault v)
    {
        v.M.Ok("v0", "ingest", "x");
        var entry = v.Entry("x", B(1), "set-aside", set: false);
        v.Plant("x", l => l with { Discarded = [entry] });
        v.Tick();
        return entry;
    }

    [Fact]
    public void BurnFieldSetAckAndClear_OnASetLessEntry_OpenNoEntrySection_TheSetStillMissing()
    {
        using var v = new Vault();
        var entry = SetLessEntry(v);

        v.Write(w => { w.Burn("x", "seen"); return 0; });
        v.Write(w => { w.SetFields("x", [new FieldEdit("k", "v")], Who); return 0; });
        v.Write(w => w.Acknowledge("x", null, null, OriginB));

        Assert.DoesNotContain(v.Decrypted, d => d.Version.Equals(entry.Version));
        Assert.Null(Assert.Single(v.LineageOf("x").Discarded).Fingerprints);
        Assert.Single(Assert.Single(v.LineageOf("x").Discarded).Acknowledgements);
        Assert.Equal(1, v.Write(w => w.ClearDiscarded("x", null)));
        Assert.DoesNotContain(v.Decrypted, d => d.Version.Equals(entry.Version));
    }

    [Fact]
    public void AValueWrite_OnASetLessEntry_FillsTheSetFromItsSection_DecryptingItOnce()
    {
        using var v = new Vault();
        var entry = SetLessEntry(v);

        v.Write(w => { w.SetValue("x", "v1", DateTime.UnixEpoch, always: true); return 0; });

        Assert.Single(v.Decrypted, d => d.Version.Equals(entry.Version));
        var written = Assert.Single(v.LineageOf("x").Discarded);
        Assert.True(written.Fingerprints!.SameBaseEntries(Fingerprints(v.Key, "set-aside"u8.ToArray())));
        Assert.Equal(entry.Section, written.Section);
    }

    [Fact]
    public void AValueWrite_OnASetLessEntry_DecodedWhole_FillsTheSet_DecryptingItOnce_AndBurnOpensNone()
    {
        using var v = new Vault();
        var entry = SetLessEntry(v);
        // A format 2 copy of an older state sends the record down the whole-record path.
        var older = v.Rec("x");
        File.WriteAllBytes(v.Path("x") + Copy, SecretRecordCodec.Encode(older with { Extensions = [], Write = older.Version }, v.Key, 2));

        v.Write(w => { w.Burn("x", "seen"); return 0; });
        Assert.DoesNotContain(v.Decrypted, d => d.Version.Equals(entry.Version));
        Assert.Null(Assert.Single(v.LineageOf("x").Discarded).Fingerprints);

        v.Write(w => { w.SetValue("x", "v1", DateTime.UnixEpoch, always: true); return 0; });
        Assert.Single(v.Decrypted, d => d.Version.Equals(entry.Version));
        Assert.NotNull(Assert.Single(v.LineageOf("x").Discarded).Fingerprints);
    }

    [Fact]
    public void Reindex_FillsAnEntrysMissingSet_DecryptingItOnce_AndASecondRunRewritesNothing()
    {
        using var v = new Vault();
        var entry = SetLessEntry(v);

        var first = v.Store().Reindex(v.Key);
        var second = v.Store().Reindex(v.Key);

        Assert.Equal(1, first.Rewritten);
        Assert.Single(v.Decrypted, d => d.Version.Equals(entry.Version));
        Assert.True(Assert.Single(v.LineageOf("x").Discarded).Fingerprints!.SameBaseEntries(Fingerprints(v.Key, "set-aside"u8.ToArray())));
        Assert.Equal(0, second.Rewritten);
    }

    [Fact]
    public void AValueWrite_OnASetLessEntryWhoseSectionWontOpen_IsWritten_TheEntryKeptWithoutASet_WarnedOnce_AndClearThenWorks()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var broken = new DiscardedValue(B(1), null, [], null, [.. Enumerable.Repeat((byte)7, 44)]);
        v.Plant("x", l => l with { Discarded = [broken] });

        v.Write(w => { w.SetValue("x", "v1", DateTime.UnixEpoch, always: true); return 0; });

        Assert.Equal("v1", v.M.Get("x"));
        Assert.Equal(EntryBytes(broken), EntryBytes(Assert.Single(v.LineageOf("x").Discarded)));
        Assert.Equal(1, Count(v.Warnings.ToString(), "holds a value version that can't be decrypted"));
        Assert.Equal(1, v.Write(w => w.ClearDiscarded("x", null)));
        Assert.Empty(v.LineageOf("x").Discarded);
    }

    // ── the entry caps ──────────────────────────────────────────────────────────────

    private static List<DiscardedValue> Entries(Vault v, int count) =>
        [.. Enumerable.Range(1, count).Select(i => v.Entry("x", B(i), $"e{i}"))];

    [Fact]
    public void ARecordAt65Entries_FieldSetRotateAndAck_AreRefused_BurnIsWritten_ThenClearAndRestoreDiscarded()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        // One entry without a set, so vault reindex has something to rewrite.
        var entries = Entries(v, 65);
        entries[0] = entries[0] with { Fingerprints = null };
        v.Plant("x", l => l with { Discarded = entries });
        var before = v.Snapshot();

        // Store-level, since from Task 4 the CLI's field set refuses a record with a set-less entry vault-wide (row 1333).
        var field = v.Refused(w => w.SetFields("x", [new FieldEdit("k", "v")], Who));
        var (rotateExit, _, rotateErr) = v.M.Run("v1", "ingest", "--rotate", "x");
        var ack = v.Refused(w => w.Acknowledge("x", null, null, OriginB));
        var reindex = Assert.Throws<TswapException>(() => v.Store().Reindex(v.Key)).Message;

        Assert.Equal(1, rotateExit);
        Assert.Equal(CapText, field);
        Assert.Contains(CapText, rotateErr);
        Assert.Equal(CapText, ack);
        Assert.Equal(CapText, reindex);
        Assert.Equal(before, v.Snapshot());

        v.M.Ok("", "burn", "x", "seen");
        Assert.Equal(65, v.LineageOf("x").Discarded.Count);
        Assert.Equal(1, v.Write(w => w.ClearDiscarded("x", entries[0].Version.ToString())));
        Assert.Equal(entries[1].Version, v.Write(w => w.RestoreDiscarded("x", entries[1].Version.ToString(), DateTime.UnixEpoch)));
        Assert.Equal("e2", v.M.Get("x"));
        Assert.Equal(63, v.LineageOf("x").Discarded.Count);
    }

    [Fact]
    public void ARecordAt65Entries_Delete_IsWritten_TheStampsPushedThroughRetired_ForgottenRaised()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var entries = Entries(v, 65);
        v.Plant("x", l => l with { Discarded = entries });

        v.M.Ok("", "delete", "x");

        var lineage = v.LineageOf("x");
        Assert.Empty(lineage.Discarded);
        Assert.Equal(entries.Skip(1).Select(e => e.Version), lineage.Retired);
        Assert.Equal(entries[0].Version, lineage.Forgotten);
    }

    [Fact]
    public void ARecordCreatedByThisRelease_With64Entries_Delete_IsWritten_The64StampsRetired()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var entries = Entries(v, 64);
        v.Plant("x", l => l with { Discarded = entries });

        v.M.Ok("", "delete", "x");

        var lineage = v.LineageOf("x");
        Assert.Empty(lineage.Discarded);
        Assert.Equal(entries.Select(e => e.Version), lineage.Retired);
        Assert.Equal(Stamp.Zero, lineage.Forgotten);
    }

    /// <summary>Entries whose encoded lengths total <paramref name="total"/> bytes, padded with burn reasons.</summary>
    private static List<DiscardedValue> EntriesTotalling(Vault v, long total, int count = 5, bool sets = false)
    {
        var entries = Enumerable.Range(1, count).Select(i => v.Entry("x", B(i), $"e{i}", set: sets, burn: new DiscardedBurn(B(100 + i), ""))).ToList();
        var bare = entries.Sum(e => (long)ValueLineageCodec.EncodedEntryLength(e));
        var pad = total - bare;
        for (var i = 0; i < count; i++)
        {
            var share = (int)(pad / count + (i < pad % count ? 1 : 0));
            entries[i] = entries[i] with { Burn = entries[i].Burn! with { Reason = new string('r', share) } };
        }
        Assert.Equal(total, entries.Sum(e => (long)ValueLineageCodec.EncodedEntryLength(e)));
        return entries;
    }

    [Theory]
    [InlineData(262_144, true)] // 256 KiB, the brief's figure (never the constant: a test against it would move with it)
    [InlineData(262_145, false)]
    public void ABurn_OfARecordWhoseEntriesTotalTheCap_IsWritten_OneByteMore_IsRefused(int total, bool written)
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        v.Plant("x", l => l with { Discarded = EntriesTotalling(v, total) });
        var before = v.Snapshot();

        var (exit, _, err) = v.M.Run("", "burn", "x", "seen");

        if (written)
        {
            Assert.Equal(0, exit);
            Assert.NotNull(v.Rec("x").OutstandingBurn);
        }
        else
        {
            Assert.Equal(1, exit);
            Assert.Contains(CapText, err);
            Assert.Equal(before, v.Snapshot());
        }
    }

    [Fact]
    public void EntriesUnderTheCapWithoutOneSet_AndOverItWithIt_RotateAndReindexRefused_BurnWritten()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var setLess = v.Entry("x", B(50), "set-less", set: false);
        var set = Fingerprints(v.Key, "set-less"u8.ToArray());
        var setBytes = ValueLineageCodec.EncodedEntryLength(setLess with { Fingerprints = set }) - ValueLineageCodec.EncodedEntryLength(setLess);
        var others = EntriesTotalling(v, ValueLineageCodec.MaxEntryBytes - ValueLineageCodec.EncodedEntryLength(setLess) - setBytes + 1);
        v.Plant("x", l => l with { Discarded = [.. others, setLess] });
        var before = v.Snapshot();

        var (rotateExit, _, rotateErr) = v.M.Run("v1", "ingest", "--rotate", "x");
        var reindex = Assert.Throws<TswapException>(() => v.Store().Reindex(v.Key)).Message;

        Assert.Equal(1, rotateExit);
        Assert.Contains(CapText, rotateErr);
        Assert.Equal(CapText, reindex);
        Assert.Equal(before, v.Snapshot());
        v.M.Ok("", "burn", "x", "seen");
        Assert.Null(v.LineageOf("x").Discarded.Single(e => e.Version.Equals(setLess.Version)).Fingerprints);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AFormatTwoLoser_FoldedByAWrite_PassingTheCapOnlyOnceSealed_IsRefused_JustUnderIsWritten_AndALaterBurnToo(bool over)
    {
        using var v = new Vault();
        v.Concurrent("x", "from-a", "from-b");
        // The loser copy in format 2; the main file in format 3 with entries padded towards the cap.
        var copy = SecretRecordCodec.Decode(File.ReadAllBytes(v.Path("x") + Copy), v.Key);
        File.WriteAllBytes(v.Path("x") + Copy, SecretRecordCodec.Encode(copy with { Extensions = [] }, v.Key, 2));
        var sealedLoser = v.Entry("x", copy.Version, "from-a");
        // With their sets, so the value write's FillMissing opens none of them.
        var others = EntriesTotalling(v, ValueLineageCodec.MaxEntryBytes - ValueLineageCodec.EncodedEntryLength(sealedLoser) + (over ? 1 : 0),
            sets: true);
        v.Plant("x", l => l with { Discarded = others });
        var before = v.Snapshot();

        var (exit, _, err) = v.M.Run("next", "ingest", "--rotate", "x");
        Assert.True(over || exit == 0, err);

        if (over)
        {
            Assert.Equal(1, exit);
            Assert.Contains(CapText, err);
            Assert.Equal(before, v.Snapshot());
            return;
        }
        Assert.Equal(0, exit);
        Assert.Equal(6, v.LineageOf("x").Discarded.Count);
        v.M.Ok("", "burn", "x", "seen");
        Assert.NotNull(v.Rec("x").OutstandingBurn);
    }

    [Fact]
    public void AWrite_OnARecordWhoseFoldWouldHold65Entries_IsRefusedOnce_TheCopiesKept_ThenClearWrites()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var entries = Entries(v, 65);
        v.Plant("x", l => l with { Discarded = entries[..64] });
        v.Plant("x", l => l with { Discarded = [.. entries[..63], entries[64]] }, Copy);

        var (exit, _, err) = v.M.Run("v1", "ingest", "--rotate", "x");

        Assert.Equal(1, exit);
        Assert.Equal(1, Count(err, CapText));
        Assert.True(File.Exists(v.Path("x") + Copy));
        Assert.Equal(65, v.Write(w => w.ClearDiscarded("x", null)));
        Assert.False(File.Exists(v.Path("x") + Copy));
    }

    // ── vault merge: caps and R8 before the keyring save ───────────────────────────

    /// <summary>A copy of <paramref name="v"/>'s vault folder, as another machine's (its own <c>x</c> planted by <paramref name="plant"/>).</summary>
    private static string OtherFolder(Vault v, Action<string> plant)
    {
        var other = System.IO.Path.Combine(v.M.Dir, "other-vault");
        CopyFolder(v.M.VaultDir!, other);
        plant(System.IO.Path.Combine(other, "records", v.FileOf("x")));
        return other;
    }

    private static (int Written, bool BeforeWriteRan, string? Refusal) Merge(Vault v, string other)
    {
        var states = RecordVaultStore.ForFolder(other, v.M.Config).LoadRecordStates(v.Key);
        var store = v.Store();
        store.LoadSecrets(v.Key);
        var ran = false;
        try
        {
            return (store.MergeRecords(states.States, v.Key, incomingReadFormat3: true, beforeWrite: () => ran = true), ran, null);
        }
        catch (TswapException ex)
        {
            return (0, ran, ex.Message);
        }
    }

    [Fact]
    public void VaultMerge_WhereOnlyTheOtherFolderHolds65Entries_IsRefusedWithItsOwnText_BeforeTheKeyringSave()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var entries = Entries(v, 65);
        var record = v.Rec("x");
        var other = OtherFolder(v, path => File.WriteAllBytes(path, SecretRecordCodec.Encode(record with
        {
            Write = B(1_000_000_000),
            Extensions = ValueLineageCodec.With(record.Extensions, (ValueLineageCodec.Read(record.Extensions).Lineage!) with { Discarded = entries }),
        }, v.Key, 3)));
        var before = v.Snapshot();

        var (_, ran, refusal) = Merge(v, other);

        Assert.Equal(MergeCapText, refusal);
        Assert.False(ran);
        Assert.Equal(before, v.Snapshot());
    }

    /// <summary>
    /// Code review t4r1 (GLM M2): a vault merge that sets this folder's value aside but is then refused (here by the entry
    /// cap) raises no ConflictCreated: nothing was kept, so nothing may say "tswap kept the replaced value". Accepted,
    /// it raises the hook once.
    /// </summary>
    [Theory]
    [InlineData(64, false)]
    [InlineData(63, true)]
    public void VaultMerge_ThatSetsAValueAside_RaisesConflictCreated_OnlyWhenItsChecksPassAndItIsWritten(int otherEntries, bool written)
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var record0 = v.Rec("x");
        v.Tick();
        v.M.Ok("mine-marker", "ingest", "--rotate", "x");
        // The other folder's x: the same v0 rotated elsewhere to another value, later, holding otherEntries entries.
        var theirs = B(5_000);
        var other = OtherFolder(v, path => File.WriteAllBytes(path, SecretRecordCodec.Encode(record0 with
        {
            Version = theirs,
            Write = B(1_000_000_000),
            Value = "theirs-marker"u8.ToArray(),
            Fingerprints = Fingerprints(v.Key, "theirs-marker"u8.ToArray()),
            Previous = new PreviousValue(record0.Version, record0.Value, record0.Fingerprints),
            Sealed = null,
            Extensions = ValueLineageCodec.With(record0.Extensions, ValueLineage.None with { AsOf = theirs, ExactFrom = record0.Version, Discarded = Entries(v, otherEntries) }),
        }, v.Key, 3)));
        var states = RecordVaultStore.ForFolder(other, v.M.Config).LoadRecordStates(v.Key);
        var store = v.Store();
        store.LoadSecrets(v.Key);
        List<string> raised = [];
        store.ConflictCreated = record => raised.Add(record.Name);
        var before = v.Snapshot();

        var refusal = Record.Exception(() => store.MergeRecords(states.States, v.Key, incomingReadFormat3: true));

        if (written)
        {
            Assert.Null(refusal);
            Assert.Equal(["x"], raised);
            Assert.Equal(otherEntries + 1, v.LineageOf("x").Discarded.Count);
        }
        else
        {
            Assert.Equal(MergeCapText, Assert.IsType<TswapException>(refusal).Message);
            Assert.Empty(raised);
            Assert.Equal(before, v.Snapshot());
        }
    }

    /// <summary>
    /// Code review t4r2 (GLM Minor 3): a vault merge refused after every check, by the write itself (here
    /// <c>beforeWrite</c>, the keyring save, throws), raises no ConflictCreated: nothing was kept.
    /// </summary>
    [Fact]
    public void VaultMerge_ThatSetsAValueAside_ButWhoseWriteFails_RaisesNoConflictCreated()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var record0 = v.Rec("x");
        v.Tick();
        v.M.Ok("mine-marker", "ingest", "--rotate", "x");
        var theirs = B(5_000);
        var other = OtherFolder(v, path => File.WriteAllBytes(path, SecretRecordCodec.Encode(record0 with
        {
            Version = theirs,
            Write = B(1_000_000_000),
            Value = "theirs-marker"u8.ToArray(),
            Fingerprints = Fingerprints(v.Key, "theirs-marker"u8.ToArray()),
            Previous = new PreviousValue(record0.Version, record0.Value, record0.Fingerprints),
            Sealed = null,
        }, v.Key, 3)));
        var states = RecordVaultStore.ForFolder(other, v.M.Config).LoadRecordStates(v.Key);
        var store = v.Store();
        store.LoadSecrets(v.Key);
        List<string> raised = [];
        store.ConflictCreated = record => raised.Add(record.Name);
        var before = v.Snapshot();

        var refusal = Assert.Throws<TswapException>(() => store.MergeRecords(states.States, v.Key, incomingReadFormat3: true,
            beforeWrite: () => throw new TswapException("keyring save failed")));

        Assert.Equal("keyring save failed", refusal.Message);
        Assert.Empty(raised);
        Assert.Equal(before, v.Snapshot());
    }

    [Theory]
    [InlineData(false)] // under the cap with the sealed section alone, over it only with the set sealing computes
    [InlineData(true)] // under the cap unsealed (sectionLength 0), over it once sealed
    public void VaultMerge_OfAnIncomingFormatTwoValue_PassingTheCapOnlyOnceSealed_IsRefused_BeforeTheKeyringSave(bool withoutSet)
    {
        using var v = new Vault();
        v.Concurrent("x", "from-a", "from-b");
        var loserFile = v.Path("x") + Copy;
        var loser = SecretRecordCodec.Decode(File.ReadAllBytes(loserFile), v.Key);
        File.Delete(loserFile);
        var sealedWithSet = v.Entry("x", loser.Version, "from-a");
        var withSet = ValueLineageCodec.EncodedEntryLength(sealedWithSet);
        var withoutSetLength = ValueLineageCodec.EncodedEntryLength(sealedWithSet with { Fingerprints = null });
        var others = EntriesTotalling(v, ValueLineageCodec.MaxEntryBytes - (withoutSet ? withoutSetLength : withSet) + 1);
        v.Plant("x", l => l with { Discarded = others });
        // The other folder holds only A's value, in format 2 (no format 3 file there).
        var other = OtherFolder(v, path => File.WriteAllBytes(path, SecretRecordCodec.Encode(loser with { Extensions = [] }, v.Key, 2)));
        File.Delete(System.IO.Path.Combine(other, RecordVaultStore.RecordFormatMarkerFileName));
        var before = v.Snapshot();

        var (_, ran, refusal) = Merge(v, other);

        Assert.Equal(MergeCapText, refusal);
        Assert.False(ran);
        Assert.Equal(before, v.Snapshot());
    }

    // ── ruling R8: a newer build's value lineage ───────────────────────────────────

    private static readonly byte[] Newer = [2, 0xAB, 0xCD, 0xEF];

    private static RecordExtension NewerLineage => new(ValueLineageCodec.Type, Newer);

    /// <summary><c>x</c>'s main file (or a copy) with a newer-format <c>0x0103</c> and the given write stamp.</summary>
    private static void PlantNewer(Vault v, Stamp write, string? suffix = null)
    {
        var record = v.Rec("x");
        Older032.Plant(v.M, v.Key, record with
        {
            Write = write,
            Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), NewerLineage],
        }, suffix);
    }

    private static string R8(Vault v, string name = "x") =>
        $"Refused: record {v.FileOf(name)} of '{name}' carries value lineage written by a newer tswap, and this change would have to " +
        "update it. Upgrade tswap on this machine. Nothing was written.";

    [Fact]
    public void ANewerFormatLineage_RotateDeleteAckClearAndRestoreDiscarded_AreRefused_BurnAndFieldSet_KeepItsBytes()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        PlantNewer(v, v.Rec("x").Write);
        var before = v.Snapshot();

        var (rotateExit, _, rotateErr) = v.M.Run("v1", "ingest", "--rotate", "x");
        var (deleteExit, _, deleteErr) = v.M.Run("", "delete", "x");
        var ack = v.Refused(w => w.Acknowledge("x", null, null, OriginB));
        var clear = v.Refused(w => w.ClearDiscarded("x", null));
        var restore = v.Refused(w => w.RestoreDiscarded("x", null, DateTime.UnixEpoch));

        Assert.Equal((1, 1), (rotateExit, deleteExit));
        Assert.Contains(R8(v), rotateErr);
        Assert.Contains(R8(v), deleteErr);
        Assert.Equal([R8(v), R8(v), R8(v)], [ack, clear, restore]);
        Assert.Equal(before, v.Snapshot());

        v.M.Ok("", "burn", "x", "seen");
        v.M.Ok("", "field", "set", "x", "k=v");
        Assert.Equal(Newer, LineageBytes(v.Rec("x")));
        Assert.NotNull(v.Rec("x").OutstandingBurn);
    }

    [Fact]
    public void ANewerBuildsCopy_WithTheSmallerWriteStamp_RotateAndBurn_AreRefused_BothFilesByteIdentical()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        PlantNewer(v, B(0), Copy);
        var before = v.Snapshot();

        var (rotateExit, _, rotateErr) = v.M.Run("v1", "ingest", "--rotate", "x");
        var (burnExit, _, burnErr) = v.M.Run("", "burn", "x", "seen");

        Assert.Equal((1, 1), (rotateExit, burnExit));
        Assert.Contains(R8(v), rotateErr);
        Assert.Contains(R8(v), burnErr);
        Assert.Equal(before, v.Snapshot());
    }

    [Fact]
    public void ANewerLineageInTheMainFile_AFormatOneCopyWithTheLargerWriteStamp_BurnAndFieldSet_AreRefused()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var record = v.Rec("x");
        Older032.Plant(v.M, v.Key, record with { Write = new Stamp(new Hlc(record.Write.Hlc.PhysicalMs + 10, 0), OriginB) }, Copy);
        PlantNewer(v, record.Write);
        var before = v.Snapshot();

        var (burnExit, _, burnErr) = v.M.Run("", "burn", "x", "seen");
        var (fieldExit, _, fieldErr) = v.M.Run("", "field", "set", "x", "k=v");

        Assert.Equal((1, 1), (burnExit, fieldExit));
        Assert.Contains(R8(v), burnErr);
        Assert.Contains(R8(v), fieldErr);
        Assert.Equal(before, v.Snapshot());
    }

    [Fact]
    public void ANewerLineageInTheFileWithTheLargerWriteStamp_Burn_IsWritten_TheNewerBytesKept_TheCopyRemoved()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var record = v.Rec("x");
        Older032.Plant(v.M, v.Key, record with { Write = B(0) }, Copy);
        PlantNewer(v, record.Write);

        v.M.Ok("", "burn", "x", "seen");

        Assert.Equal(Newer, LineageBytes(v.Rec("x")));
        Assert.False(File.Exists(v.Path("x") + Copy));
    }

    [Fact]
    public void ATombstoneWithANewerFormatLineage_TheEntryCommands_GiveR8sText_NeverNotFound()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        v.M.Ok("", "delete", "x");
        PlantNewer(v, v.Rec("x").Write);
        var before = v.Snapshot();

        var refusals = new[]
        {
            v.Refused(w => w.Acknowledge("x", null, null, OriginB)),
            v.Refused(w => w.ClearDiscarded("x", null)),
            v.Refused(w => w.RestoreDiscarded("x", null, DateTime.UnixEpoch)),
        };

        Assert.All(refusals, r => Assert.Equal(R8(v), r));
        Assert.Equal(before, v.Snapshot());
    }

    [Fact]
    public void Reindex_OfANewerLineageAlone_KeepsItsBytes_WithAFormatOneCopyWithTheLargerWriteStamp_IsRefused()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        PlantNewer(v, v.Rec("x").Write);
        // Not current (its value has no set), so reindex rewrites it.
        Older032.Plant(v.M, v.Key, v.Rec("x") with { Fingerprints = null });

        Assert.Equal(1, v.Store().Reindex(v.Key).Rewritten);
        Assert.Equal(Newer, LineageBytes(v.Rec("x")));
        Assert.NotNull(v.Rec("x").Fingerprints);

        var record = v.Rec("x");
        Older032.Plant(v.M, v.Key, record with
        {
            Write = new Stamp(new Hlc(record.Write.Hlc.PhysicalMs + 10, 0), OriginB),
            Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type)],
        }, Copy);
        var before = v.Snapshot();
        Assert.Equal(R8(v), Assert.Throws<TswapException>(() => v.Store().Reindex(v.Key)).Message);
        Assert.Equal(before, v.Snapshot());
    }

    [Fact]
    public void SaveSecrets_OfABurn_OverANewerLineageAlone_KeepsItsBytes_WithAFormatOneCopyWithTheLargerWriteStamp_IsRefused()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        PlantNewer(v, v.Rec("x").Write);

        void Burn()
        {
            var store = v.Store();
            var db = store.LoadSecrets(v.Key);
            db.Secrets["x"] = db.Secrets["x"] with { BurnedAt = DateTime.UnixEpoch.AddDays(1), BurnReason = "seen" };
            store.SaveSecrets(db, v.Key);
        }

        Burn();
        Assert.Equal(Newer, LineageBytes(v.Rec("x")));

        v.M.Ok("v1", "ingest", "y"); // keeps the save's other records honest
        var record = v.Rec("x");
        Older032.Plant(v.M, v.Key, record with
        {
            Write = new Stamp(new Hlc(record.Write.Hlc.PhysicalMs + 10, 0), OriginB),
            Burns = [],
            Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type)],
        }, Copy);
        File.WriteAllBytes(v.Path("x"), SecretRecordCodec.Encode(record with { Burns = [] }, v.Key, 3));
        var before = v.Snapshot();
        Assert.Equal(R8(v), Assert.Throws<TswapException>(Burn).Message);
        Assert.Equal(before, v.Snapshot());
    }

    [Fact]
    public void VaultMerge_OfAFolderWhoseCopyCarriesANewerLineage_WithTheSmallerWriteStamp_IsRefused_BeforeTheKeyringSave()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var record = v.Rec("x");
        var other = OtherFolder(v, path =>
        {
            File.WriteAllBytes(path, SecretRecordCodec.Encode(record with { Write = new Stamp(new Hlc(record.Write.Hlc.PhysicalMs + 10, 0), OriginB) },
                v.Key, 3));
            File.WriteAllBytes(path + Copy, SecretRecordCodec.Encode(record with
            {
                Write = B(0), Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), NewerLineage],
            }, v.Key, 3));
        });
        // The incoming merged record carries its newer input's bytes only when that input wins; here it doesn't, so this
        // folder's own copy carries them.
        PlantNewer(v, B(0), Copy);
        var before = v.Snapshot();

        var (_, ran, refusal) = Merge(v, other);

        Assert.Equal(R8(v), refusal);
        Assert.False(ran);
        Assert.Equal(before, v.Snapshot());
    }

    [Fact]
    public void VaultMerge_WhereTheIncomingMergedRecordCarriesANewerLineage_ThatThisFoldersLargerWriteWouldDrop_IsRefused()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        var record = v.Rec("x");
        // The other folder's merged record carries newer bytes (they won there); this folder's main file has a format 1
        // lineage and the larger write stamp, so the merged list would drop them.
        // A burn there makes the merged record differ, so this merge would write it.
        var other = OtherFolder(v, path => File.WriteAllBytes(path, SecretRecordCodec.Encode(record with
        {
            Write = B(0), Burns = [new BurnEntry(record.Version, B(0), "seen")],
            Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), NewerLineage],
        }, v.Key, 3)));
        Older032.Plant(v.M, v.Key, record with { Write = new Stamp(new Hlc(record.Write.Hlc.PhysicalMs + 10, 0), OriginB) });
        var before = v.Snapshot();

        var (_, ran, refusal) = Merge(v, other);

        Assert.Equal(R8(v), refusal);
        Assert.False(ran);
        Assert.Equal(before, v.Snapshot());
    }

    [Fact]
    public void VaultMerge_OfARecordWithASetLessEntry_OpensNoEntrySection_TheSetStillMissing()
    {
        using var v = new Vault();
        var entry = SetLessEntry(v);
        var record = v.Rec("x");
        // The other folder holds a later burn of the same version, so the merge writes this record.
        var other = OtherFolder(v, path => File.WriteAllBytes(path, SecretRecordCodec.Encode(record with
        {
            Write = new Stamp(new Hlc(record.Write.Hlc.PhysicalMs + 10, 0), OriginB),
            Burns = [new BurnEntry(record.Version, new Stamp(new Hlc(record.Write.Hlc.PhysicalMs + 10, 0), OriginB), "seen")],
        }, v.Key, 3)));

        var (written, _, refusal) = Merge(v, other);

        Assert.Null(refusal);
        Assert.Equal(1, written);
        Assert.NotNull(v.Rec("x").OutstandingBurn);
        Assert.DoesNotContain(v.Decrypted, d => d.Version.Equals(entry.Version));
        Assert.Null(Assert.Single(v.LineageOf("x").Discarded).Fingerprints);
    }

    // ── VaultWriter.Acknowledge's label (R5) ───────────────────────────────────────

    [Fact]
    public void Acknowledge_WithALabelOver255Utf8Bytes_IsRefused_AndAnEmptyLabelIsNoLabel()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        v.Plant("x", l => l with { Discarded = [v.Entry("x", B(1), "set-aside")] });
        var before = v.Snapshot();

        var refused = v.Refused(w => w.Acknowledge("x", null, new string('é', 128), OriginB));

        Assert.Equal("--by: a label is at most 255 bytes in UTF-8.", refused);
        Assert.Equal(before, v.Snapshot());
        Assert.Equal(1, v.Write(w => w.Acknowledge("x", null, "", OriginB)).Acknowledged);
        Assert.Null(Assert.Single(Assert.Single(v.LineageOf("x").Discarded).Acknowledgements).By);
        Assert.Equal(1, v.Write(w => w.Acknowledge("x", B(1).ToString(), new string('é', 127) + "a", OriginB)).Acknowledged);
        Assert.Equal(new string('é', 127) + "a", Assert.Single(v.LineageOf("x").Discarded).Acknowledgements[^1].By);
    }

    // ── the cap's arithmetic at its extremes (rows 1328, 1329) ─────────────────────

    /// <summary>
    /// Row 1328: A and B rotate x concurrently from v0, A to 65,536 characters of U+20AC (196,608 UTF-8 bytes), B to a
    /// short value that wins; then rotate (the fold), burn, field set and --ack on A.
    /// </summary>
    [Fact]
    public void AMaximalValue_SetAsideByAFold_IsWritten_AndNeverReSealedOrMeasuredLarger_ThroughRotateBurnFieldSetAndAck()
    {
        using var v = new Vault();
        var big = new string('€', 65_536);
        v.Concurrent("x", big, "short");
        // A's value as the copy holds it, sealed under its own version: the fold must keep this section, never re-seal it.
        var copy = SecretRecordCodec.DecodeMetadataAndSections(File.ReadAllBytes(v.Path("x") + Copy), v.Key)!.Value;
        var copySection = copy.Sealed[copy.Metadata.Version];

        v.M.Ok("next", "ingest", "--rotate", "x");
        var entry = Assert.Single(v.LineageOf("x").Discarded);
        Assert.Equal(copySection, entry.Section);
        // The brief's 197,277 assumes a full 12-variant set; this value has two variants (plain and base64: no
        // whitespace, its base64url is its base64, and NFC and NFD are the value itself), so the entry is
        // 37 + 2 × 29 + 196,892 = 196,987 bytes, the section being BucketSize(4 + 196,608) + 28.
        Assert.Equal(196_892, entry.Section.Length);
        Assert.True(entry.Fingerprints!.SameBaseEntries(Fingerprints(v.Key, Encoding.UTF8.GetBytes(big))));
        Assert.Equal([TswapCore.Fingerprints.VariantKind.Plain, TswapCore.Fingerprints.VariantKind.Base64],
            entry.Fingerprints.Entries.Select(e => e.Kind));
        var length = 196_987;
        Assert.Equal(length, ValueLineageCodec.EncodedEntryLength(entry));
        var bytes = EntryBytes(entry);

        v.M.Ok("next-2", "ingest", "--rotate", "x");
        Assert.Equal(bytes, EntryBytes(Assert.Single(v.LineageOf("x").Discarded)));
        v.M.Ok("", "burn", "x", "seen");
        Assert.Equal(bytes, EntryBytes(Assert.Single(v.LineageOf("x").Discarded)));
        v.Write(w => { w.SetFields("x", [new FieldEdit("k", "v")], Who); return 0; });
        Assert.Equal(bytes, EntryBytes(Assert.Single(v.LineageOf("x").Discarded)));

        Assert.Equal(1, v.Write(w => w.Acknowledge("x", null, null, OriginB)).Acknowledged);
        var acked = Assert.Single(v.LineageOf("x").Discarded);
        Assert.Equal(length + 29, ValueLineageCodec.EncodedEntryLength(acked));
        Assert.Single(acked.Acknowledgements);
        Assert.Equal(bytes, EntryBytes(acked with { Acknowledgements = [] }));
    }

    /// <summary>
    /// Row 1329: that maximal entry (197,277 bytes) with 8 acknowledgements whose labels are 255 UTF-8 bytes each and a
    /// burn whose reason is 62,565 bytes totals exactly 262,144 (the lineage header not counted): a burn is written; with a
    /// 62,566-byte reason it is refused.
    /// </summary>
    [Theory]
    [InlineData(62_565, true)]
    [InlineData(62_566, false)]
    public void TheMaximalEntry_WithEightFullLabelsAndABurnReason_AtTheCap_IsWritten_OneByteMore_IsRefused(int reasonBytes, bool written)
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        // Built through the codec: the longest value's section (196,892 bytes) with a full set of the 12 variant kinds.
        var fullSet = new TswapCore.Fingerprints.FingerprintSet(TswapCore.Fingerprints.SecretVariants.CurrentSetVersion, [.. Enumerable.Range(0, 12).Select(k =>
            new TswapCore.Fingerprints.FingerprintEntry((TswapCore.Fingerprints.VariantKind)k, 65_536, (ulong)k, new byte[16]))]);
        var maximal = v.Entry("x", B(1), new string('€', 65_536)) with { Fingerprints = fullSet };
        Assert.Equal(196_892, maximal.Section.Length);
        Assert.Equal(197_277, ValueLineageCodec.EncodedEntryLength(maximal));
        var entry = maximal with
        {
            Acknowledgements = [.. Enumerable.Range(1, 8).Select(i => new Acknowledgement(B(10 + i), new string('l', 255)))],
            Burn = new DiscardedBurn(B(5), new string('r', reasonBytes)),
        };
        Assert.Equal(262_144 + (written ? 0 : 1), ValueLineageCodec.EncodedEntryLength(entry));
        v.Plant("x", l => l with { Discarded = [entry] });
        var before = v.Snapshot();

        if (written)
        {
            v.Write(w => { w.Burn("x", "seen"); return 0; });
            Assert.NotNull(v.Rec("x").OutstandingBurn);
            Assert.Equal(EntryBytes(entry), EntryBytes(Assert.Single(v.LineageOf("x").Discarded)));
            return;
        }
        Assert.Equal(CapText, v.Refused(w => w.Burn("x", "seen")));
        Assert.Equal(before, v.Snapshot());
    }

    // ── ruling R27: R2's false conflict ────────────────────────────────────────────

    /// <summary>
    /// A's main file holds <c>x</c> with entry <c>S</c> (sealed, with its set); a format 2 sync-conflict copy holds
    /// <c>S</c> as its current value (the same plaintext). Returns <c>S</c>.
    /// </summary>
    private static Stamp SharedFolderWithAFormatTwoHolding(Vault v)
    {
        v.M.Ok("v0", "ingest", "x");
        v.Tick();
        v.M.Ok("current", "ingest", "--rotate", "x");
        var s = B(5);
        v.Plant("x", l => l with { Discarded = [v.Entry("x", s, "set-aside")] });
        var main = v.Rec("x");
        var holding = new SecretRecord(main.RecordId, s, RecordType.Value, s, "x", main.CreatedMs, "set-aside"u8.ToArray(), []);
        File.WriteAllBytes(v.Path("x") + Copy, SecretRecordCodec.Encode(holding, v.Key, 2));
        return s;
    }

    private static string R27Line(Vault v, Stamp s) =>
        $"Warning: record {v.FileOf("x")} ('x') can't be read: a format 2 file (written by tswap 0.3.2 or older, or in a folder that holds " +
        $"no format 3 file) holds the version {s}, which another copy keeps as a value a merge set aside, and a merge never decrypts such a " +
        "value to compare them. This is not damage, and nothing was changed. Upgrade tswap on every machine that shares this folder, then " +
        $"move {v.FileOf("x")}{Copy} out of the records folder; keep it until you know it holds nothing you need (it may hold the only copy " +
        "of a value: to read one, swap it back in for the record's other file for a while and change nothing until you swap back, since " +
        "tswap reads a record whose only file is a conflicted copy). Until then commands that need 'x' stop.";

    [Fact]
    public void R27_ASharedFolder_EveryCommandPrintsTheLoadLineOnce_NoDamageText_ThenWithTheCopyMovedOut_GetWorks()
    {
        using var v = new Vault();
        var s = SharedFolderWithAFormatTwoHolding(v);
        var line = R27Line(v, s);
        var before = v.Snapshot();

        var get = v.M.Run("", "get", "x");
        var rotate = v.M.Run("v1", "ingest", "--rotate", "x");
        var reindex = v.M.Run("", "vault", "reindex");
        var names = v.M.Run("", "names");
        var list = v.M.Run("", "list");
        var burned = v.M.Run("", "burned");

        foreach (var (what, (exit, _, err)) in new[] { ("get", get), ("rotate", rotate), ("reindex", reindex), ("names", names), ("list", list), ("burned", burned) })
        {
            Assert.True(Count(err, line) == 1, $"{what}: {err}");
            Assert.DoesNotContain("damaged conflicted copy", err);
            Assert.DoesNotContain("Restore the file from a backup or another copy", err);
        }
        Assert.Contains(SecretsDb.UnreadableRecordText("x", v.FileOf("x")), get.Err);
        Assert.Contains(SecretsDb.UnreadableRecordText("x", v.FileOf("x")), rotate.Err);
        Assert.Contains("Refusing to reindex: 1 record(s) can't be read", reindex.Err);
        Assert.Equal(1, list.Exit);
        Assert.Contains(SecretsDb.AnyUnreadableText("list", [v.FileOf("x")]), list.Err);
        Assert.Equal(0, burned.Exit);
        Assert.DoesNotContain("x", burned.Out.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Select(l => l.Split(' ')[0]));
        Assert.Equal(before, v.Snapshot());

        File.Move(v.Path("x") + Copy, System.IO.Path.Combine(v.M.Dir, "moved-out"));
        Assert.Equal("current", v.M.Get("x"));
    }

    [Fact]
    public void R27_ALineNobodySaw_DoesNotSilenceALaterSiteWithARealWriter()
    {
        using var v = new Vault();
        var s = SharedFolderWithAFormatTwoHolding(v);
        var line = R27Line(v, s);

        var store = v.Store();
        store.LoadMetadata(v.Key, TextWriter.Null, FormatTwoRecords.Decode);
        var seen = new StringWriter();
        store.LoadSecrets(v.Key, seen);

        var silent = new RecordVaultStore(v.M.Dir);
        silent.LoadMetadata(v.Key, null, FormatTwoRecords.Decode);
        var seenToo = new StringWriter();
        silent.LoadSecrets(v.Key, seenToo);

        Assert.Equal(1, Count(seen.ToString(), line));
        Assert.Equal(1, Count(seenToo.ToString(), line));
    }

    [Fact]
    public void R27_VaultMerge_OfAFormatTwoHolding_IsSkippedWithItsText_ThenAfterAReindexInBothFolders_Merges()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        v.Tick();
        v.M.Ok("current", "ingest", "--rotate", "x");
        var s = B(5);
        v.Plant("x", l => l with { Discarded = [v.Entry("x", s, "set-aside")] });
        var main = v.Rec("x");
        var holding = new SecretRecord(main.RecordId, s, RecordType.Value, s, "x", main.CreatedMs, "set-aside"u8.ToArray(), []);
        var other = OtherFolder(v, path => File.WriteAllBytes(path, SecretRecordCodec.Encode(holding, v.Key, 2)));
        File.Delete(System.IO.Path.Combine(other, RecordVaultStore.RecordFormatMarkerFileName));
        var before = v.Snapshot();

        var (written, _, refusal) = Merge(v, other);

        Assert.Null(refusal);
        Assert.Equal(0, written);
        Assert.Contains(
            $"Warning: record {v.FileOf("x")} can't be merged with the other copy's version (a format 2 file (written by tswap 0.3.2 or older, " +
            $"or in a folder that holds no format 3 file) holds the version {s}, which another copy keeps as a value a merge set aside, and a " +
            "merge never decrypts such a value to compare them); it was skipped and left as it is. This is not damage: upgrade tswap on every " +
            $"machine that uses either folder, then run {Elevated("vault reindex")} with this release or later in both folders (it rewrites a " +
            "format 2 record in format 3 and fills missing fingerprint sets, so the merge can compare the two; after it the folder writes only " +
            "format 3, which tswap 0.1 can't read), then merge again. Until then every merge skips this record.",
            v.Warnings.ToString());
        Assert.Equal(before, v.Snapshot());

        RecordVaultStore.ForFolder(other, v.M.Config).Reindex(v.Key);
        v.Store().Reindex(v.Key);
        var warningsBefore = v.Warnings.ToString().Length;
        var (_, _, again) = Merge(v, other);

        Assert.Null(again);
        Assert.DoesNotContain("can't be merged", v.Warnings.ToString()[warningsBefore..]);
        Assert.Equal([s], v.LineageOf("x").Discarded.Select(e => e.Version));
    }

    // ── restore --discarded ─────────────────────────────────────────────────────────

    [Fact]
    public void RestoreDiscarded_OfABurnedEntry_WritesTheValue_BurnedWithTheEntrysBurn_NotThePreviousValues()
    {
        using var v = new Vault();
        v.M.Ok("v0", "ingest", "x");
        v.M.Ok("", "burn", "x", "old burn");
        v.Tick();
        v.M.Ok("v1", "ingest", "--rotate", "x");
        var entry = v.Entry("x", B(5), "set-aside", burn: new DiscardedBurn(B(6), "leaked"));
        v.Plant("x", l => l with { Discarded = [entry] });

        var restored = v.Write(w => w.RestoreDiscarded("x", null, DateTime.UnixEpoch));

        Assert.Equal(entry.Version, restored);
        Assert.Equal("set-aside", v.M.Get("x"));
        var record = v.Rec("x");
        Assert.Equal(new BurnEntry(record.Version, B(6), "leaked"), record.OutstandingBurn);
        Assert.Empty(v.LineageOf("x").Discarded);
        Assert.Equal([entry.Version], v.LineageOf("x").Retired);
    }
}
