using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 3: the value lineage on writes (design §1.5), through both write paths
/// (<see cref="RecordVaultStore.NextRecord"/> and <see cref="RecordWrites"/>, compared by their encoded extension lists),
/// and the pure rules of <see cref="ValueLineageWrites"/>. The store-level rows are in <see cref="ValueLineageStoreWriteTests"/>.
/// </summary>
public sealed class ValueLineageWriteTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly byte[] OriginA = [.. Enumerable.Repeat((byte)0xA1, 16)];
    private static readonly byte[] OriginB = [.. Enumerable.Repeat((byte)0xB2, 16)];
    private static readonly byte[] Id = FilenameHasher.ComputeRecordId(RecordKeyDerivation.DeriveNamesKey(Key), "x");
    private static readonly DateTime Created = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static Stamp S(long ms, byte[]? origin = null) => new(new Hlc(ms, 0), origin ?? OriginA);

    private static FingerprintSet Fp(string value) => RecordVaultTestSupport.Fingerprints(Key, Encoding.UTF8.GetBytes(value));

    private static byte[] Sec(Stamp stamp, string value) =>
        [.. SHA256.HashData(Encoding.UTF8.GetBytes($"{stamp}|{value}")), .. new byte[12]];

    private static DiscardedValue E(Stamp version, string value, DiscardedBurn? burn = null, IEnumerable<Acknowledgement>? acks = null,
        bool set = true) =>
        new(version, burn, [.. (acks ?? []).OrderBy(a => a.Stamp)], set ? Fp(value) : null, Sec(version, value));

    private static ValueLineage L(Stamp asOf, Stamp? exactFrom = null, IEnumerable<Stamp>? superseded = null,
        IEnumerable<Stamp>? retired = null, Stamp? forgotten = null, IEnumerable<DiscardedValue>? entries = null) =>
        new(asOf, exactFrom ?? Stamp.Zero, [.. (superseded ?? []).Distinct().Order()], [.. (retired ?? []).Distinct().Order()],
            forgotten ?? Stamp.Zero, [.. (entries ?? []).OrderBy(e => e.Version)]);

    /// <summary>A format 3 record holding <paramref name="value"/> under <paramref name="version"/>, with sections and sets.</summary>
    private static SecretRecord Val(Stamp version, string value, (Stamp Version, string Value)? previous = null, ValueLineage? lineage = null,
        IEnumerable<BurnEntry>? burns = null, IReadOnlyList<RecordExtension>? extensions = null)
    {
        var sections = new Dictionary<Stamp, byte[]> { [version] = Sec(version, value) };
        if (previous is { } p)
            sections[p.Version] = Sec(p.Version, p.Value);
        return RecordMerge.Normalize(new SecretRecord(Id, version, RecordType.Value, version, "x", 1, Encoding.UTF8.GetBytes(value),
            [.. burns ?? []], previous is { } q ? new PreviousValue(q.Version, Encoding.UTF8.GetBytes(q.Value), Fp(q.Value)) : null)
        {
            Fingerprints = Fp(value),
            Sealed = sections,
            Extensions = ValueLineageCodec.With(extensions ?? [], lineage),
        });
    }

    private static SecretRecord Tomb(Stamp version, ValueLineage? lineage, IReadOnlyList<RecordExtension>? extensions = null) =>
        RecordMerge.Normalize(new SecretRecord(Id, version, RecordType.Tombstone, version, "x", 1, [], [])
        {
            Extensions = ValueLineageCodec.With(extensions ?? [], lineage),
        });

    private static RecordMetadata Meta(SecretRecord r) =>
        new(r.RecordId, r.Write, r.Type, r.Version, r.Name, r.CreatedMs, r.Burns, r.Fingerprints, r.Previous?.Version, r.Previous?.Fingerprints,
            r.Extensions);

    private static ValueLineage LineageOf(IReadOnlyList<RecordExtension> extensions) => ValueLineageCodec.Read(extensions).Lineage ?? ValueLineage.None;

    private static byte[] Bytes(IReadOnlyList<RecordExtension> extensions) =>
        extensions.FirstOrDefault(e => e.Type == ValueLineageCodec.Type)?.Data ?? [];

    private static Func<Stamp> Stamps(long first)
    {
        var next = first;
        return () => S(next++);
    }

    /// <summary>A new version on both paths; asserts both give the same extension list and burns, and returns it.</summary>
    private static SecretRecord NewVersion(SecretRecord? state, Stamp version, string value, bool restored = false, Stamp? restoredDiscarded = null)
    {
        var stamps = new Queue<Stamp>([version]);
        var full = RecordVaultStore.NextRecord(state, Id, "x", Encoding.UTF8.GetBytes(value), rotated: true, restored, Created, null, null,
            OriginA, stamps.Dequeue, restoredDiscarded: restoredDiscarded)!;
        var (meta, _) = RecordWrites.NewVersion(state is null ? null : Meta(state), state?.Sealed ?? new Dictionary<Stamp, byte[]>(), Id, "x",
            version, Sec(version, value), Fp(value), restored, Created, null, null, OriginA, newKind: TswapCore.Totp.ValueKinds.Classify(Encoding.UTF8.GetBytes(value)),
            restoredDiscarded: restoredDiscarded);
        Assert.Equal(full.Extensions, meta.Extensions);
        Assert.Equal(full.Burns, meta.Burns);
        return full;
    }

    private static SecretRecord Delete(SecretRecord state, Stamp version)
    {
        var full = RecordVaultStore.Tombstone(state, version);
        var meta = RecordWrites.Tombstone(Meta(state), version);
        Assert.Equal(full.Extensions, meta.Extensions);
        return full;
    }

    private static SecretRecord? Edit(SecretRecord state, Func<ValueLineage, ValueLineage> edit)
    {
        var full = RecordVaultStore.EditLineageRecord(state, edit);
        var meta = RecordWrites.EditLineage(Meta(state), edit);
        Assert.Equal(full is null, meta is null);
        if (full is not null)
            Assert.Equal(full.Extensions, meta!.Extensions);
        return full;
    }

    // ── value writes ────────────────────────────────────────────────────────────────

    [Fact]
    public void Rotate_ARecordHoldingAnEntry_KeepsTheEntryByteForByte_SupersedesTheDroppedPrevious()
    {
        var entry = E(S(1_500, OriginB), "b", burn: new DiscardedBurn(S(1_600), "seen"), acks: [new Acknowledgement(S(1_700), "me")]);
        var state = Val(S(2_000), "c", (S(1_000), "a"), L(S(2_000), S(500), [S(400)], entries: [entry]));

        var written = NewVersion(state, S(3_000), "d");

        var lineage = LineageOf(written.Extensions);
        Assert.Equal(S(3_000), lineage.AsOf);
        Assert.Equal(S(500), lineage.ExactFrom);
        Assert.Equal([S(400), S(1_000)], lineage.Superseded);
        Assert.Equal(ValueLineageCodec.Encode(L(S(3_000), entries: [entry])),
            ValueLineageCodec.Encode(lineage with { ExactFrom = Stamp.Zero, Superseded = [] }));
    }

    [Fact]
    public void Rotate_A032WrittenRecord_CreatesTheExtension_ExactFromItsPrevious()
    {
        var state = Val(S(2_000), "c", (S(1_000), "p"));

        var lineage = LineageOf(NewVersion(state, S(3_000), "d").Extensions);

        Assert.Equal(S(3_000), lineage.AsOf);
        Assert.Equal(S(1_000), lineage.ExactFrom);
        Assert.Equal([S(1_000)], lineage.Superseded);
    }

    [Fact]
    public void Rotate_OverAStaleAsOf_ExactFromTheOldPrevious_OrTheOldVersionWhenNone()
    {
        var stale = Val(S(2_000), "c", (S(1_000), "p"), L(S(900), S(100)));
        var first = Val(S(2_000), "c", lineage: L(S(900), S(100)));

        Assert.Equal(S(1_000), LineageOf(NewVersion(stale, S(3_000), "d").Extensions).ExactFrom);
        Assert.Equal(S(2_000), LineageOf(NewVersion(first, S(3_000), "d").Extensions).ExactFrom);
    }

    [Fact]
    public void ANewVersionWithNoRecord_IsExactFromZero_WithNoEntries()
    {
        var lineage = LineageOf(NewVersion(null, S(3_000), "d").Extensions);

        Assert.Equal(ValueLineageCodec.Encode(L(S(3_000))), ValueLineageCodec.Encode(lineage));
    }

    [Fact]
    public void ANewLife_OverATombstone_KeepsItsListsAndEntries_ExactFromTheTombstoneWhenNotExact()
    {
        var entry = E(S(1_500, OriginB), "b");
        var exact = Tomb(S(2_000), L(S(2_000), S(700), [S(1_000)], [S(1_200)], S(50), [entry]));
        var stale = Tomb(S(2_000), L(S(1_900), S(700), [S(1_000)], [S(1_200)], S(50), [entry]));

        var fromExact = LineageOf(NewVersion(exact, S(3_000), "d").Extensions);
        var fromStale = LineageOf(NewVersion(stale, S(3_000), "d").Extensions);

        Assert.Equal(ValueLineageCodec.Encode(L(S(3_000), S(700), [S(1_000)], [S(1_200)], S(50), [entry])), ValueLineageCodec.Encode(fromExact));
        Assert.Equal(ValueLineageCodec.Encode(L(S(3_000), S(2_000), [S(1_000)], [S(1_200)], S(50), [entry])), ValueLineageCodec.Encode(fromStale));
    }

    [Fact]
    public void RestoreDiscarded_OfABurnedEntry_BurnsTheNewVersionWithTheEntrysBurn_NotThePreviousValues_AndRetiresIt()
    {
        var entry = E(S(1_500, OriginB), "b", burn: new DiscardedBurn(S(1_600, OriginB), "leaked"));
        var other = E(S(1_550, OriginB), "b2");
        var state = Val(S(2_000), "c", (S(1_000), "a"), L(S(2_000), entries: [entry, other]),
            burns: [new BurnEntry(S(1_000), S(1_100), "old")]);

        var written = NewVersion(state, S(3_000), "b", restoredDiscarded: entry.Version);

        Assert.Equal(new BurnEntry(S(3_000), S(1_600, OriginB), "leaked"), Assert.Single(written.Burns, b => b.Version.Equals(S(3_000))));
        var lineage = LineageOf(written.Extensions);
        Assert.Equal([other.Version], lineage.Discarded.Select(e => e.Version));
        Assert.Equal([entry.Version], lineage.Retired);
    }

    // ── deletes ─────────────────────────────────────────────────────────────────────

    [Fact]
    public void Delete_RetiresEveryEntry_SupersedesCurrentAndPrevious_AsOfTheTombstone()
    {
        var a = E(S(1_500, OriginB), "b");
        var b = E(S(1_600, OriginB), "b2");
        var state = Val(S(2_000), "c", (S(1_000), "p"), L(S(2_000), S(300), [S(500)], [S(200)], entries: [a, b]));

        var lineage = LineageOf(Delete(state, S(3_000)).Extensions);

        Assert.Equal(ValueLineageCodec.Encode(L(S(3_000), S(300), [S(500), S(1_000), S(2_000)], [S(200), a.Version, b.Version])),
            ValueLineageCodec.Encode(lineage));
    }

    [Fact]
    public void Delete_At65Entries_PushesThemThroughRetired_KeepingThe64Largest_AndRaisingForgotten()
    {
        var entries = Enumerable.Range(1, 65).Select(i => E(S(1_000 + i, OriginB), $"e{i}", set: false)).ToList();
        var state = Val(S(2_000), "c", lineage: L(S(2_000), entries: entries));

        var lineage = LineageOf(Delete(state, S(3_000)).Extensions);

        Assert.Empty(lineage.Discarded);
        Assert.Equal(entries.Skip(1).Select(e => e.Version), lineage.Retired);
        Assert.Equal(S(1_001, OriginB), lineage.Forgotten);
    }

    // ── lineage edits ───────────────────────────────────────────────────────────────

    [Fact]
    public void Acknowledge_AddsOneAcknowledgement_KeepsThe8Largest_ChangesNothingElse()
    {
        var acks = Enumerable.Range(1, 8).Select(i => new Acknowledgement(S(1_700 + i), $"by{i}")).ToList();
        var full = E(S(1_500, OriginB), "b", acks: acks);
        var bare = E(S(1_600, OriginB), "b2");
        var state = Val(S(2_000), "c", lineage: L(S(2_000), retired: [S(100)], forgotten: S(10), entries: [full, bare]));

        var lineage = LineageOf(Edit(state, l => ValueLineageWrites.Acknowledge(l, [full.Version, bare.Version], S(5_000), null))!.Extensions);

        Assert.Equal([.. acks.Skip(1).Select(a => a.Stamp), S(5_000)], lineage.Discarded[0].Acknowledgements.Select(a => a.Stamp));
        Assert.Equal([new Acknowledgement(S(5_000), null)], lineage.Discarded[1].Acknowledgements);
        Assert.Equal(ValueLineageCodec.Encode(L(S(2_000), retired: [S(100)], forgotten: S(10),
                entries: [full with { Acknowledgements = lineage.Discarded[0].Acknowledgements },
                    bare with { Acknowledgements = lineage.Discarded[1].Acknowledgements }])),
            ValueLineageCodec.Encode(lineage));
    }

    [Fact]
    public void Clear_RetiresTheNamedEntries_AndTheWriteThatPushesOutOfRetired_RaisesForgotten()
    {
        var retired = Enumerable.Range(1, 64).Select(i => S(100 + i)).ToList();
        var a = E(S(1_500, OriginB), "b");
        var b = E(S(1_600, OriginB), "b2");
        var state = Val(S(2_000), "c", lineage: L(S(2_000), retired: retired, entries: [a, b]));

        var lineage = LineageOf(Edit(state, l => ValueLineageWrites.Clear(l, [a.Version]))!.Extensions);

        Assert.Equal([b.Version], lineage.Discarded.Select(e => e.Version));
        Assert.Equal([.. retired.Skip(1), a.Version], lineage.Retired);
        Assert.Equal(S(101), lineage.Forgotten);
    }

    [Fact]
    public void EditLineage_ThatChangesNothing_IsNull_OnBothPaths()
    {
        var state = Val(S(2_000), "c", lineage: L(S(2_000), entries: [E(S(1_500, OriginB), "b")]));

        Assert.Null(RecordVaultStore.EditLineageRecord(state, l => ValueLineageWrites.Clear(l, [])));
        Assert.Null(RecordWrites.EditLineage(Meta(state), l => ValueLineageWrites.Clear(l, [])));
    }

    // ── carried unchanged ───────────────────────────────────────────────────────────

    [Fact]
    public void EveryWrite_CarriesRetiredAndForgotten_UnlessItAddsToRetired()
    {
        var entry = E(S(1_500, OriginB), "b");
        var lineage = L(S(2_000), retired: [S(150), S(160)], forgotten: S(120), entries: [entry]);
        var state = Val(S(2_000), "c", (S(1_000), "p"), lineage);
        FieldWho who = new("a1a1a1a1", "u", Elevated: false, Terminal: false, By: null);

        var rotated = NewVersion(state, S(3_000), "d");
        var burned = RecordVaultStore.NextRecord(state, Id, "x", state.Value, rotated: false, restored: false, Created, Created, "r", OriginA, Stamps(3_000))!;
        var fields = RecordVaultStore.SetFieldsRecord(state, [new FieldEdit("k", "v")], who, Stamps(3_000));
        var acked = Edit(state, l => ValueLineageWrites.Acknowledge(l, [entry.Version], S(3_000), null))!;
        var newLife = NewVersion(Delete(state, S(3_000)), S(4_000), "e");

        foreach (var written in new[] { rotated, burned, fields, acked })
        {
            Assert.Equal([S(150), S(160)], LineageOf(written.Extensions).Retired);
            Assert.Equal(S(120), LineageOf(written.Extensions).Forgotten);
        }
        Assert.Equal(Bytes(state.Extensions), Bytes(burned.Extensions));
        Assert.Equal(Bytes(state.Extensions), Bytes(fields.Extensions));
        Assert.Equal([S(150), S(160), entry.Version], LineageOf(newLife.Extensions).Retired);
        Assert.Equal(S(120), LineageOf(newLife.Extensions).Forgotten);
    }

    [Fact]
    public void BurnAndFieldSet_OnARecordWithNoExtension_WriteNoLineage_R7()
    {
        var state = Val(S(2_000), "c", (S(1_000), "p"));
        FieldWho who = new("a1a1a1a1", "u", Elevated: false, Terminal: false, By: null);

        var burned = RecordVaultStore.NextRecord(state, Id, "x", state.Value, rotated: false, restored: false, Created, Created, "r", OriginA, Stamps(3_000))!;
        var fields = RecordVaultStore.SetFieldsRecord(state, [new FieldEdit("k", "v")], who, Stamps(3_000));

        Assert.DoesNotContain(burned.Extensions, e => e.Type == ValueLineageCodec.Type);
        Assert.DoesNotContain(fields.Extensions, e => e.Type == ValueLineageCodec.Type);
        Assert.DoesNotContain(RecordWrites.Burn(Meta(state), S(3_000), "r")!.Extensions, e => e.Type == ValueLineageCodec.Type);
    }

    [Fact]
    public void BurnOverAStaleAsOf_LeavesAsOfUnchanged()
    {
        var state = Val(S(2_000), "c", lineage: L(S(1_000)));

        var burned = RecordWrites.Burn(Meta(state), S(3_000), "r")!;

        Assert.Equal(S(1_000), LineageOf(burned.Extensions).AsOf);
    }

    [Fact]
    public void A032ShapedValueWrite_OverARecordWithEntries_KeepsThem_WithAStaleAsOf()
    {
        var entry = E(S(1_500, OriginB), "b");
        var state = Val(S(2_000), "c", lineage: L(S(2_000), entries: [entry]));

        var written = Older032.ValueWrite(state, Id, "x", "d"u8.ToArray(), S(3_000), Created);

        Assert.Equal(Bytes(state.Extensions), Bytes(written.Extensions));
        Assert.Equal(S(2_000), LineageOf(written.Extensions).AsOf);
    }

    [Fact]
    public void DeleteThenCreateAgain_ANewLifeCarriesRetired_SoAStaleCopysEntryDoesNotComeBack()
    {
        var a = E(S(1_500, OriginB), "a");
        var state = Val(S(2_000), "c", lineage: L(S(2_000), entries: [a]));
        var recreated = NewVersion(Delete(state, S(3_000)), S(4_000), "new");
        // A stale copy still holding the entry a, from before the delete.
        var stale = Val(S(2_000), "c", lineage: L(S(2_000), entries: [a])) with { Write = S(2_500) };

        var merged = RecordMerge.MergeAll([recreated, stale]);

        Assert.Empty(LineageOf(merged.Extensions).Discarded);
    }

    [Fact]
    public void Elevated_GivesTheUnixAndTheWindowsForm_R16()
    {
        Assert.Equal("'sudo tswap conflicts --clear x'", ConflictDisplay.Elevated("conflicts --clear x", windows: false));
        Assert.Equal("'tswap conflicts --clear x' (from an elevated command prompt)", ConflictDisplay.Elevated("conflicts --clear x", windows: true));
    }

    // ── parity of the two write paths ───────────────────────────────────────────────

    /// <summary>
    /// Both write paths give the same lineage (extension list) and burns, on random states with random lineages (stale,
    /// absent, exact, with entries, retirements and acknowledgements), over every operation: new versions (with and
    /// without <c>restoredDiscarded</c>), deletes, burns and lineage edits; as
    /// <c>RecordWritesTests.RecordWrites_MatchNextRecord_OnRandomStates</c> compares.
    /// </summary>
    [Fact]
    public void RecordWrites_MatchNextRecord_WithLineage_OnRandomStates()
    {
        var random = new Random(3_12);
        int withEntries = 0, restoredEntries = 0, tombstones = 0, edits = 0, newLives = 0, stale = 0, absent = 0;
        for (var round = 0; round < 400; round++)
        {
            var baseMs = 10_000L * (round + 1);
            var entries = Enumerable.Range(0, random.Next(4))
                .Select(i => E(S(baseMs + 100 + i, OriginB), $"e{round}-{i}",
                    burn: random.Next(3) == 0 ? new DiscardedBurn(S(baseMs + 200 + i, OriginB), random.Next(2) == 0 ? null : "r") : null,
                    acks: random.Next(3) == 0 ? [new Acknowledgement(S(baseMs + 300 + i), null)] : null,
                    set: random.Next(4) != 0))
                .ToList();
            var current = S(baseMs + 1_000);
            Stamp? previous = random.Next(3) == 0 ? null : S(baseMs + 500);
            var asOf = random.Next(4) switch { 0 => (Stamp?)null, 1 => S(baseMs + 400), _ => current };
            var retired = Enumerable.Range(0, random.Next(3)).Select(i => S(baseMs + 50 + i)).ToList();
            var lineage = asOf is null && entries.Count == 0 && retired.Count == 0
                ? null
                : L(asOf ?? Stamp.Zero, random.Next(2) == 0 ? S(baseMs + 10) : null, random.Next(2) == 0 ? [S(baseMs + 20)] : null, retired,
                    random.Next(3) == 0 ? S(baseMs + 5) : null, entries);
            absent += lineage is null ? 1 : 0;
            stale += asOf is { } a && !a.Equals(current) ? 1 : 0;
            withEntries += entries.Count > 0 ? 1 : 0;
            var extensions = random.Next(2) == 0 ? (IReadOnlyList<RecordExtension>)[new RecordExtension(0x7777, [1, 2, 3])] : [];
            var state = random.Next(5) == 0
                ? Tomb(current, lineage, extensions)
                : Val(current, $"v{round}", previous is { } p ? (p, $"p{round}") : null, lineage, extensions: extensions);
            var version = S(baseMs + 2_000);

            switch (state.Type == RecordType.Tombstone ? 0 : random.Next(5))
            {
                case 0 or 1:
                    Stamp? restored = entries.Count > 0 && random.Next(2) == 0 ? entries[random.Next(entries.Count)].Version : null;
                    restoredEntries += restored is null ? 0 : 1;
                    newLives += state.Type == RecordType.Tombstone ? 1 : 0;
                    NewVersion(state, version, $"n{round}", restoredDiscarded: restored);
                    break;
                case 2:
                    tombstones++;
                    Delete(state, version);
                    break;
                case 3:
                    var full = RecordVaultStore.NextRecord(state, Id, "x", state.Value, rotated: false, restored: false, Created, Created, "r",
                        OriginA, () => version);
                    var meta = RecordWrites.Burn(Meta(state), version, "r");
                    Assert.Equal(full is null, meta is null);
                    if (full is not null)
                        Assert.Equal(full.Extensions, meta!.Extensions);
                    break;
                default:
                    if (entries.Count == 0)
                        break;
                    edits++;
                    var named = entries.Where(_ => random.Next(2) == 0).Select(e => e.Version).ToList();
                    var by = random.Next(2) == 0 ? null : "me";
                    if (random.Next(2) == 0)
                        Edit(state, l => ValueLineageWrites.Acknowledge(l, named, version, by));
                    else if (named.Count > 0)
                        Edit(state, l => ValueLineageWrites.Clear(l, named));
                    break;
            }
        }
        Assert.True(withEntries > 100 && restoredEntries > 20 && tombstones > 30 && edits > 30 && newLives > 20 && stale > 30 && absent > 2,
            $"entries {withEntries}, restored {restoredEntries}, tombstones {tombstones}, edits {edits}, new lives {newLives}, stale {stale}, absent {absent}");
    }
}
