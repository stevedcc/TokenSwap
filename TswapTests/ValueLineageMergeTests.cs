using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 2: the value lineage's merge rule (design §1.1, §1.4, §1.4a) through
/// <see cref="RecordMerge.MergeAll"/> and <see cref="RecordMerge.MergeAllMetadata"/>. Every row runs through both paths
/// in every input order (format 2 rows: the full path only) and compares the encoded lineages, never the records.
/// Sections are inert marker bytes: a merge never decrypts one.
/// </summary>
public sealed class ValueLineageMergeTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly byte[] OriginA = [.. Enumerable.Repeat((byte)0xA1, 16)];
    private static readonly byte[] OriginB = [.. Enumerable.Repeat((byte)0xB2, 16)];
    private static readonly byte[] OriginC = [.. Enumerable.Repeat((byte)0xC3, 16)];
    private static readonly byte[] OriginH = [.. Enumerable.Repeat((byte)0xD4, 16)];
    private static readonly byte[] Id = FilenameHasher.ComputeRecordId(RecordKeyDerivation.DeriveNamesKey(Key), "x");
    private static readonly ConcurrentDictionary<string, FingerprintSet> Sets = new(StringComparer.Ordinal);

    private static Stamp S(long ms, byte[]? origin = null) => new(new Hlc(ms, 0), origin ?? OriginA);

    private static FingerprintSet Fp(string value) =>
        Sets.GetOrAdd(value, v => RecordVaultTestSupport.Fingerprints(Key, Encoding.UTF8.GetBytes(v)));

    /// <summary>An inert stand-in for the value section of <paramref name="value"/> under <paramref name="stamp"/> (44 bytes).</summary>
    private static byte[] Sec(Stamp stamp, string value, string seal = "") =>
        [.. SHA256.HashData(Encoding.UTF8.GetBytes($"{stamp}|{value}|{seal}")), .. new byte[12]];

    // ── building records ────────────────────────────────────────────────────────────

    private static ValueLineage L(Stamp asOf, Stamp? exactFrom = null, IEnumerable<Stamp>? superseded = null,
        IEnumerable<Stamp>? retired = null, Stamp? forgotten = null, IEnumerable<DiscardedValue>? entries = null) =>
        new(asOf, exactFrom ?? Stamp.Zero, Sorted(superseded), Sorted(retired), forgotten ?? Stamp.Zero,
            [.. (entries ?? []).OrderBy(e => e.Version)]);

    private static List<Stamp> Sorted(IEnumerable<Stamp>? stamps) => [.. (stamps ?? []).Distinct().Order()];

    private static DiscardedValue E(Stamp version, string value, DiscardedBurn? burn = null, IEnumerable<Acknowledgement>? acks = null,
        bool set = true, byte[]? section = null) =>
        new(version, burn, [.. (acks ?? []).OrderBy(a => a.Stamp)], set ? Fp(value) : null, section ?? Sec(version, value));

    /// <summary>A format 3 copy holding <paramref name="value"/> under <paramref name="version"/>, its sections and sets in place.</summary>
    private static SecretRecord Val(Stamp version, string value, (Stamp Version, string Value)? previous = null, Stamp? write = null,
        ValueLineage? lineage = null, IEnumerable<BurnEntry>? burns = null, bool sets = true)
    {
        var sections = new Dictionary<Stamp, byte[]> { [version] = Sec(version, value) };
        if (previous is { } p)
            sections[p.Version] = Sec(p.Version, p.Value);
        return RecordMerge.Normalize(new SecretRecord(Id, write ?? version, RecordType.Value, version, "x", 1,
            Encoding.UTF8.GetBytes(value), [.. burns ?? []],
            previous is { } q ? new PreviousValue(q.Version, Encoding.UTF8.GetBytes(q.Value), sets ? Fp(q.Value) : null) : null)
        {
            Fingerprints = sets ? Fp(value) : null,
            Sealed = sections,
            Extensions = lineage is null ? [] : ValueLineageCodec.With([], lineage),
        });
    }

    private static SecretRecord Tomb(Stamp version, Stamp? write = null, ValueLineage? lineage = null, IEnumerable<BurnEntry>? burns = null) =>
        RecordMerge.Normalize(new SecretRecord(Id, write ?? version, RecordType.Tombstone, version, "x", 1, [], [.. burns ?? []])
        {
            Extensions = lineage is null ? [] : ValueLineageCodec.With([], lineage),
        });

    private static string Text(byte[] value) => Encoding.UTF8.GetString(value);

    private static ValueLineage? LineageOf(IReadOnlyList<RecordExtension> extensions) => ValueLineageCodec.Read(extensions).Lineage;

    private static ValueLineage LineageOf(SecretRecord record) => LineageOf(record.Extensions) ?? ValueLineage.None;

    private static Stamp[] Entries(SecretRecord record) => [.. LineageOf(record).Discarded.Select(e => e.Version)];

    /// <summary>
    /// A value write as this release makes it (Task 3's rule, built by hand here): the dropped old previous joins
    /// Superseded (the 64 largest kept), AsOf the new version, ExactFrom the old previous (or old version) when the old
    /// lineage wasn't exact; entries, Retired and Forgotten carried.
    /// </summary>
    private static SecretRecord Rotate(SecretRecord state, Stamp version, string value, Stamp? write = null)
    {
        var old = LineageOf(state.Extensions);
        var exact = old is not null && old.AsOf.Equals(state.Version);
        var superseded = (old?.Superseded ?? []).Concat(state.Previous is { } p ? [p.Version] : []).Distinct().Order().TakeLast(64);
        var exactFrom = exact ? old!.ExactFrom : state.Previous?.Version ?? state.Version;
        var lineage = new ValueLineage(version, exactFrom, [.. superseded], old?.Retired ?? [], old?.Forgotten ?? Stamp.Zero, old?.Discarded ?? []);
        return Val(version, value, (state.Version, Text(state.Value)), write, lineage, state.Burns);
    }

    /// <summary>A first value as this release creates it: exact, ExactFrom zero.</summary>
    private static SecretRecord Create(Stamp version, string value, Stamp? write = null) => Val(version, value, write: write, lineage: L(version));

    /// <summary>A delete as this release makes it: current and previous join Superseded, every entry's stamp joins Retired.</summary>
    private static SecretRecord Delete(SecretRecord state, Stamp version)
    {
        var old = LineageOf(state.Extensions);
        var exact = old is not null && old.AsOf.Equals(state.Version);
        var superseded = (old?.Superseded ?? []).Concat([state.Version]).Concat(state.Previous is { } p ? [p.Version] : []);
        var retired = (old?.Retired ?? []).Concat((old?.Discarded ?? []).Select(e => e.Version));
        return Tomb(version, lineage: L(version, exact ? old!.ExactFrom : state.Previous?.Version ?? state.Version, superseded, retired,
            old?.Forgotten), burns: state.Burns);
    }

    private static SecretRecord WithLineage(SecretRecord record, ValueLineage? lineage, Stamp? write = null) =>
        record with { Extensions = ValueLineageCodec.With(record.Extensions, lineage), Write = write ?? record.Write };

    private static (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed) Meta(SecretRecord r) =>
        (new RecordMetadata(r.RecordId, r.Write, r.Type, r.Version, r.Name, r.CreatedMs, r.Burns, r.Fingerprints, r.Previous?.Version,
            r.Previous?.Fingerprints, r.Extensions), r.Sealed ?? new Dictionary<Stamp, byte[]>());

    // ── merging both paths ──────────────────────────────────────────────────────────

    private static IEnumerable<List<T>> Permutations<T>(IReadOnlyList<T> items)
    {
        if (items.Count <= 1)
        {
            yield return [.. items];
            yield break;
        }
        for (var i = 0; i < items.Count; i++)
        {
            var rest = items.Where((_, j) => j != i).ToList();
            foreach (var tail in Permutations(rest))
                yield return [items[i], .. tail];
        }
    }

    private static void AssertSameResult(SecretRecord full, (RecordMetadata Metadata, IReadOnlyDictionary<Stamp, byte[]> Sealed) meta,
        string because)
    {
        Assert.True(full.Version.Equals(meta.Metadata.Version), $"{because}: version");
        Assert.True(full.Type == meta.Metadata.Type, $"{because}: type");
        Assert.True(full.Burns.SequenceEqual(meta.Metadata.Burns), $"{because}: burns");
        Assert.True(full.Extensions.SequenceEqual(meta.Metadata.Extensions), $"{because}: extensions differ between the paths");
        Assert.Equal(full.Sealed?.Count ?? 0, meta.Sealed.Count);
        foreach (var (stamp, section) in meta.Sealed)
            Assert.Equal(full.Sealed![stamp], section);
    }

    private static bool SameMerge(SecretRecord a, SecretRecord b) =>
        a.SameState(b) && a.Write.Equals(b.Write) && (a.Sealed?.Count ?? 0) == (b.Sealed?.Count ?? 0)
        && (a.Sealed ?? new Dictionary<Stamp, byte[]>()).All(kv => b.Sealed!.TryGetValue(kv.Key, out var o) && o.AsSpan().SequenceEqual(kv.Value));

    /// <summary>
    /// MergeAll and MergeAllMetadata in every order of <paramref name="inputs"/>: every order and both paths give the same
    /// result (version, burns, extension bytes, sections), which is returned, or all refuse (null; the full path's
    /// exception in <paramref name="refusal"/>).
    /// </summary>
    private static SecretRecord? Both(IReadOnlyList<SecretRecord> inputs, out RecordConflictException? refusal)
    {
        SecretRecord? first = null;
        bool? conflicted = null;
        refusal = null;
        foreach (var order in Permutations(inputs))
        {
            SecretRecord? full = null;
            var fullError = Record.Exception(() => full = RecordMerge.MergeAll(order));
            (RecordMetadata, IReadOnlyDictionary<Stamp, byte[]>)? meta = null;
            var metaError = Record.Exception(() => meta = RecordMerge.MergeAllMetadata([.. order.Select(Meta)]));
            if (fullError is not null)
                refusal = Assert.IsType<RecordConflictException>(fullError);
            if (metaError is not null)
                Assert.IsType<RecordConflictException>(metaError);
            Assert.True((fullError is null) == (metaError is null),
                $"one path refused and the other merged: full {fullError?.Message}, metadata {metaError?.Message}");
            conflicted ??= fullError is not null;
            Assert.True(conflicted == (fullError is not null), "a conflict in one order but not in another");
            if (full is null)
                continue;
            AssertSameResult(full, meta!.Value, "paths");
            first ??= full;
            Assert.True(SameMerge(first, full), "the merge depends on the order of its inputs");
        }
        return first;
    }

    private static SecretRecord Both(params SecretRecord[] inputs) =>
        Both(inputs, out var refusal) ?? throw new Xunit.Sdk.XunitException($"the merge refused: {refusal?.Message}");

    private static RecordConflictException BothRefuse(params SecretRecord[] inputs)
    {
        Assert.Null(Both(inputs, out var refusal));
        return refusal!;
    }

    /// <summary>The full path only (format 2 copies), in every order: the same result, or all refuse (null).</summary>
    private static SecretRecord? Full(IReadOnlyList<SecretRecord> inputs, out RecordConflictException? refusal)
    {
        SecretRecord? first = null;
        bool? conflicted = null;
        refusal = null;
        foreach (var order in Permutations(inputs))
        {
            SecretRecord? full = null;
            var error = Record.Exception(() => full = RecordMerge.MergeAll(order));
            if (error is not null)
                refusal = Assert.IsType<RecordConflictException>(error);
            conflicted ??= error is not null;
            Assert.True(conflicted == (error is not null), "a conflict in one order but not in another");
            if (full is null)
                continue;
            first ??= full;
            Assert.True(SameMerge(first, full), "the merge depends on the order of its inputs");
        }
        return first;
    }

    /// <summary>
    /// Every pairwise order of three copies (((x, y), z) for each of the six orders), through both paths: each step's
    /// full and metadata results agree; returns the six full results.
    /// </summary>
    private static List<SecretRecord> Pairwise(SecretRecord x, SecretRecord y, SecretRecord z)
    {
        List<SecretRecord> results = [];
        foreach (var order in Permutations([x, y, z]))
        {
            var first = RecordMerge.MergeAll([order[0], order[1]]);
            var firstMeta = RecordMerge.MergeAllMetadata([Meta(order[0]), Meta(order[1])]);
            AssertSameResult(first, firstMeta, "pairwise, first step");
            var second = RecordMerge.MergeAll([first, order[2]]);
            var secondMeta = RecordMerge.MergeAllMetadata([firstMeta, Meta(order[2])]);
            AssertSameResult(second, secondMeta, "pairwise, second step");
            results.Add(second);
        }
        return results;
    }

    /// <summary>Both orders of two copies, through both paths: the full results.</summary>
    private static List<SecretRecord> Pairwise(SecretRecord x, SecretRecord y) => [Both(x, y), Both(y, x)];

    private static void AssertSameLineage(SecretRecord expected, SecretRecord actual, string because = "") =>
        Assert.True(expected.Extensions.SequenceEqual(actual.Extensions), $"different extension bytes {because}");

    // ── the stamps of the rows ──────────────────────────────────────────────────────

    private static readonly Stamp V0 = S(1_000);

    // ── rows ────────────────────────────────────────────────────────────────────────

    [Fact]
    public void TwoRotationsFromOneBase_TheEarlierIsAnEntry_WithItsOrigin()
    {
        var a = Rotate(Create(V0, "v0"), S(16_20_16, OriginA), "a");
        var b = Rotate(Create(V0, "v0"), S(16_20_20, OriginB), "b");

        var merged = Both(a, b);

        Assert.Equal("b", Text(merged.Value));
        Assert.Equal(V0, merged.Previous!.Version);
        var entry = Assert.Single(LineageOf(merged).Discarded);
        Assert.Equal(S(16_20_16, OriginA), entry.Version);
        Assert.Equal(OriginA, entry.Version.Origin);
        Assert.Equal(Sec(S(16_20_16, OriginA), "a"), entry.Section);
        Assert.Equal(Fp("a"), entry.Fingerprints);
        Assert.Null(entry.Burn);
        Assert.Empty(entry.Acknowledgements);
    }

    [Fact]
    public void TwoRotationsFromOneBase_StampsReversed_TheOtherIsTheEntry()
    {
        var a = Rotate(Create(V0, "v0"), S(16_20_20, OriginA), "a");
        var b = Rotate(Create(V0, "v0"), S(16_20_16, OriginB), "b");

        var merged = Both(a, b);

        Assert.Equal("a", Text(merged.Value));
        Assert.Equal([S(16_20_16, OriginB)], Entries(merged));
    }

    [Fact]
    public void OneBurnsTheBase_TheOtherRotates_NoEntry_TheBurnKept()
    {
        var created = Create(V0, "v0");
        var burned = Older032.Burn(created, S(1_500), "leaked");
        var rotated = Rotate(created, S(2_000, OriginB), "b");

        var merged = Both(burned, rotated);

        Assert.Empty(Entries(merged));
        Assert.Contains(merged.Burns, b => b.Version.Equals(V0) && b.Burn.Equals(S(1_500)));
    }

    [Fact]
    public void BothBurnTheBase_NoEntry_TheEarliestBurn()
    {
        var created = Create(V0, "v0");

        var merged = Both(Older032.Burn(created, S(1_600), "late"), Older032.Burn(created, S(1_500, OriginB), "early"));

        Assert.Empty(Entries(merged));
        Assert.Equal(S(1_500, OriginB), Assert.Single(merged.Burns).Burn);
    }

    private static readonly Stamp V1 = S(2_000), V2 = S(3_000), V3 = S(4_000);

    [Fact]
    public void TwoRotationsBehind_ExactLineage_NoEntry()
    {
        var atV1 = Create(V1, "v1");
        var b = Rotate(Rotate(atV1, V2, "v2"), V3, "v3");
        Assert.Equal([V1], LineageOf(b).Superseded);

        Assert.Empty(Entries(Both(atV1, b)));
    }

    [Fact]
    public void TwoRotationsBehind_AStaleAsOf_NoEntry_TheBoundIsThePrevious()
    {
        var atV1 = Create(V1, "v1");
        // As 0.3.2 writes it: the version moves on, the extension bytes stay (AsOf = v1).
        var b = Older032.ValueWrite(Older032.ValueWrite(atV1, Id, "x", "v2"u8.ToArray(), V2, default), Id, "x", "v3"u8.ToArray(), V3, default);
        b = b with { Sealed = new Dictionary<Stamp, byte[]> { [V3] = Sec(V3, "v3"), [V2] = Sec(V2, "v2") }, Fingerprints = Fp("v3") };
        Assert.Equal(V1, LineageOf(b).AsOf);
        // v1 is in no copy's Superseded: only the bound (v2, the previous) keeps it out.
        Assert.Empty(Entries(Both(atV1, b)));
        // And a concurrent h with v1 < h < v2: not above B = v2 either.
        Assert.Empty(Entries(Both(atV1, b, Val(S(2_500, OriginH), "h", (V1, "v1")))));
    }

    [Fact]
    public void TwoRotationsBehind_NoExtension_NoEntry()
    {
        var atV1 = Val(V1, "v1");
        var b = Val(V3, "v3", (V2, "v2"));

        var merged = Both(atV1, b);

        Assert.Empty(Entries(merged));
        Assert.Empty(merged.Extensions);
    }

    private static readonly Stamp V4 = S(5_000), V5 = S(6_000);

    [Fact]
    public void A032Tombstone_AfterV5_AConcurrentRotation_IsAnEntry_OnTheTombstone()
    {
        var b = Val(S(6_500, OriginB), "b", (V5, "v5"));
        var bare = Tomb(S(7_000));
        var stale = Tomb(S(7_000), lineage: L(V5, superseded: [V4]));

        Assert.Equal([S(6_500, OriginB)], Entries(Both(bare, b)));
        var merged = Both(stale, b);
        Assert.Equal(RecordType.Tombstone, merged.Type);
        Assert.Equal([S(6_500, OriginB)], Entries(merged));
    }

    [Fact]
    public void Two032FirstValues_TheLoserIsAnEntry()
    {
        var merged = Both(Val(S(1_000), "a"), Val(S(1_100, OriginB), "b"));

        Assert.Equal("b", Text(merged.Value));
        Assert.Equal([S(1_000)], Entries(merged));
    }

    [Fact]
    public void A032TombstoneAfterFiveRotations_ACopyHoldingV2_IsAnEntry_TheResidual()
    {
        var merged = Both(Tomb(S(7_000)), Val(V2, "v2", (V1, "v1")));

        Assert.Equal([V2], Entries(merged));
    }

    [Fact]
    public void A032ReCreation_MergedWithTheEarlierLife_TheEarlierValueIsAnEntry_TheSecondResidual()
    {
        var earlier = Val(V2, "old", (V1, "older"));
        var recreated = Val(S(8_000), "new") with
        {
            Extensions = [new RecordExtension(FieldsExtension.Type, FieldsCodec.Encode(new FieldSet(S(8_000), [])))],
        };

        Assert.Equal([V2], Entries(Both(earlier, recreated)));
    }

    [Fact]
    public void Inexact_AConcurrentValueOlderThanThePrevious_IsMissed_TheD2Miss()
    {
        var w = Val(V3, "v3", (V2, "v2"));
        var concurrent = Val(S(2_500, OriginB), "c", (V1, "v1"));

        Assert.Empty(Entries(Both(w, concurrent)));
    }

    [Fact]
    public void ExactSinceAWriteOverAnInexactLineage_AConcurrentValueOlderThanExactFrom_IsMissed()
    {
        var w = Val(V5, "v5", (V4, "v4"), lineage: L(V5, exactFrom: V4));
        var concurrent = Val(S(4_500, OriginB), "c", (V2, "v2"));

        Assert.Empty(Entries(Both(w, concurrent)));
    }

    [Fact]
    public void ThreeRotationsFromOneBase_TwoEntries_EveryOrderAndPairwiseOrderAlike()
    {
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000, OriginA), "a");
        var b = Rotate(created, S(2_100, OriginB), "b");
        var c = Rotate(created, S(2_200, OriginC), "c");

        var merged = Both(a, b, c);

        Assert.Equal("c", Text(merged.Value));
        Assert.Equal([S(2_000, OriginA), S(2_100, OriginB)], Entries(merged));
        foreach (var pairwise in Pairwise(a, b, c))
            Assert.True(SameMerge(merged with { Write = pairwise.Write }, pairwise), "a pairwise order differs");
    }

    [Fact]
    public void AResult_MergedAgainWithEachInput_IsByteIdentical()
    {
        var created = Create(V0, "v0");
        SecretRecord[] inputs = [Rotate(created, S(2_000, OriginA), "a"), Rotate(created, S(2_100, OriginB), "b"),
            Rotate(created, S(2_200, OriginC), "c")];
        var merged = Both(inputs);

        foreach (var input in inputs)
        {
            Assert.True(SameMerge(merged, Both(merged, input)), "merged again with an input");
            Assert.True(SameMerge(merged, Both([.. inputs, merged], out _)!), "merged again with all its inputs");
        }
    }

    [Fact]
    public void AnEntryAcknowledgedInOneCopy_OpenInAnother_TheAcknowledgementsAreTheUnion()
    {
        var a = Val(V2, "v2", (V1, "v1"), lineage: L(V2, entries: [E(S(1_500), "a", acks: [new(S(9_000), "ops")])]));
        var b = Val(V2, "v2", (V1, "v1"), write: S(9_500, OriginB), lineage: L(V2, entries: [E(S(1_500), "a", acks: [new(S(9_100, OriginB), null)])]));
        var c = Val(V2, "v2", (V1, "v1"), write: S(9_600, OriginC), lineage: L(V2, entries: [E(S(1_500), "a")]));

        var entry = Assert.Single(LineageOf(Both(a, b, c)).Discarded);

        Assert.Equal([S(9_000), S(9_100, OriginB)], entry.Acknowledgements.Select(k => k.Stamp));
        Assert.Equal("ops", entry.Acknowledgements[0].By);
    }

    [Fact]
    public void AnEntryInOneCopy_ItsStampRetiredInAnother_IsGone()
    {
        var a = Val(V2, "v2", (V1, "v1"), lineage: L(V2, entries: [E(S(1_500), "a")]));
        var cleared = Val(V2, "v2", (V1, "v1"), write: S(9_000), lineage: L(V2, retired: [S(1_500)]));

        var merged = Both(a, cleared);

        Assert.Empty(Entries(merged));
        Assert.Equal([S(1_500)], LineageOf(merged).Retired);
    }

    [Fact]
    public void AnEntry_AnotherCopysPreviousVersion_IsKept_SNeverRemovesAnEntry()
    {
        // X' of §1.4a: a in its S and an entry; and a copy holding a as its previous value.
        var withEntry = Val(S(5_000, OriginB), "d", (S(2_100, OriginB), "b"), lineage: L(S(5_000, OriginB),
            superseded: [V0], entries: [E(S(2_000), "a")]));
        var aAsPrevious = Val(S(3_000), "c", (S(2_000), "a"), lineage: L(S(3_000)));

        var merged = Both(withEntry, aAsPrevious);

        Assert.Contains(S(2_000), Entries(merged));
        Assert.Contains(S(2_000), LineageOf(merged).Superseded);
    }

    [Fact]
    public void AnEntryWhoseStampIsTheWinnersPrevious_IsKept()
    {
        // X of §1.4a: current c, previous a, and a an entry (demotion).
        var x = Val(S(3_000), "c", (S(2_000), "a"), lineage: L(S(3_000), superseded: [V0, S(2_100, OriginB)], entries: [E(S(2_000), "a")]));
        var other = Val(S(2_100, OriginB), "b", (V0, "v0"), lineage: L(S(2_100, OriginB)));

        Assert.Equal([S(2_000)], Entries(Both(x, other)));
    }

    [Fact]
    public void TwoRotationsToTheSameValue_AreAnEntry()
    {
        var created = Create(V0, "v0");

        var merged = Both(Rotate(created, S(2_000), "same"), Rotate(created, S(2_100, OriginB), "same"));

        Assert.Equal([S(2_000)], Entries(merged));
    }

    [Fact]
    public void AnEntry_ThenTheWinnerRotatesToTheEntrysValueAgain_TheEntryIsKept()
    {
        var created = Create(V0, "v0");
        var merged = Both(Rotate(created, S(2_000), "a"), Rotate(created, S(2_100, OriginB), "b"));
        var again = Rotate(merged, S(3_000, OriginB), "a");

        var remerged = Both(again, Rotate(created, S(2_000), "a"));

        Assert.Equal([S(2_000)], Entries(remerged));
        Assert.Equal("a", Text(remerged.Value));
    }

    [Fact]
    public void AnEntryClearedOnB_ACopyStillHoldingItAsItsCurrentValue_NoEntry_AlsoAfterABurn()
    {
        var created = Create(V0, "v0");
        var aCopy = Rotate(created, S(2_000), "a");
        var folded = Both(aCopy, Rotate(created, S(2_100, OriginB), "b"));
        var cleared = WithLineage(folded, LineageOf(folded) with { Discarded = [], Retired = [S(2_000)] }, S(9_000, OriginB));

        Assert.Empty(Entries(Both(cleared, aCopy)));
        Assert.Empty(Entries(Both(cleared, Older032.Burn(aCopy, S(8_000), "seen"))));
    }

    [Fact]
    public void AnEntryBurnedInACopyHoldingTheValueAsItsCurrentValue_TheEntryIsBurned_TheEarliestBurn()
    {
        var created = Create(V0, "v0");
        var aCopy = Rotate(created, S(2_000), "a");
        var folded = Both(aCopy, Rotate(created, S(2_100, OriginB), "b"));
        var laterBurnInTheEntry = WithLineage(folded, LineageOf(folded) with
        {
            Discarded = [E(S(2_000), "a", new DiscardedBurn(S(8_500, OriginB), "later"))],
        }, S(8_600, OriginB));

        var entry = Assert.Single(LineageOf(Both(laterBurnInTheEntry, Older032.Burn(aCopy, S(8_000), "seen"))).Discarded);

        Assert.Equal(S(8_000), entry.Burn!.Stamp);
        Assert.Equal("seen", entry.Burn.Reason);
    }

    [Fact]
    public void AnEntryAndTheWinnersPrevious_AtOneStamp_DifferentSectionsAndBaseFingerprints_Conflict()
    {
        var x = Val(S(3_000), "c", (S(2_000), "a"), lineage: L(S(3_000), entries: [E(S(2_000), "other", section: Sec(S(2_000), "other"))]));

        var ex = BothRefuse(x, Val(S(2_000), "a"));

        Assert.Equal($"two copies hold different values of the discarded version {S(2_000)}", ex.Message);
        Assert.False(ex.FormatTwoHolding);
    }

    [Fact]
    public void TwoEntriesOfOneStamp_DifferentSectionsAndBaseFingerprints_Conflict()
    {
        var one = Val(V2, "v2", lineage: L(V2, entries: [E(S(1_500), "a")]));
        var two = Val(V2, "v2", write: S(9_000), lineage: L(V2, entries: [E(S(1_500), "z")]));

        Assert.Equal($"two copies hold different values of the discarded version {S(1_500)}", BothRefuse(one, two).Message);
    }

    [Fact]
    public void TwoEntriesOfOneStamp_DifferentSections_OneSetMissing_Conflict()
    {
        var one = Val(V2, "v2", lineage: L(V2, entries: [E(S(1_500), "a")]));
        var two = Val(V2, "v2", write: S(9_000), lineage: L(V2, entries: [E(S(1_500), "a", set: false, section: Sec(S(1_500), "a", "resealed"))]));

        var ex = BothRefuse(one, two);

        Assert.Equal($"two copies hold different values of the discarded version {S(1_500)}", ex.Message);
        Assert.False(ex.FormatTwoHolding);
    }

    /// <summary>
    /// Task 2 review (GLM M2): two copies holding one losing stamp as their current value, sealed under different sections
    /// with one set missing, conflict on both paths (design §1.4 rule 2: a merge compares plaintext only per R2).
    /// </summary>
    [Fact]
    public void TwoCopiesHoldingOneLosingStampAsCurrent_DifferentSections_OneSetMissing_ConflictOnBothPaths()
    {
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a");
        var resealed = a with
        {
            Write = S(2_050),
            Fingerprints = null,
            Sealed = new Dictionary<Stamp, byte[]>(a.Sealed!) { [S(2_000)] = Sec(S(2_000), "a", "resealed") },
        };

        var ex = BothRefuse(a, resealed, Rotate(created, S(2_100, OriginB), "b"));

        Assert.Equal($"two copies hold different values of the discarded version {S(2_000)}", ex.Message);
        Assert.False(ex.FormatTwoHolding);
    }

    [Fact]
    public void TwoEntriesOfOneStamp_DifferentSections_EqualBaseFingerprints_Merge_TheSmallerSectionKept()
    {
        var first = Sec(S(1_500), "a");
        var second = Sec(S(1_500), "a", "resealed");
        var one = Val(V2, "v2", lineage: L(V2, entries: [E(S(1_500), "a", section: first)]));
        var two = Val(V2, "v2", write: S(9_000), lineage: L(V2, entries: [E(S(1_500), "a", section: second)]));

        var entry = Assert.Single(LineageOf(Both(one, two)).Discarded);

        Assert.Equal(first.AsSpan().SequenceCompareTo(second) < 0 ? first : second, entry.Section);
    }

    [Fact]
    public void ACandidateWithoutASet_IsAnEntryWithoutASet()
    {
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a") with { Fingerprints = null };

        var entry = Assert.Single(LineageOf(Both(a, Rotate(created, S(2_100, OriginB), "b"))).Discarded);

        Assert.Null(entry.Fingerprints);
        Assert.Equal(Sec(S(2_000), "a"), entry.Section);
    }

    [Fact]
    public void ADeleteAfterSeeingV1_ACopyHoldingV1_NoEntry()
    {
        var atV1 = Create(V1, "v1");

        var merged = Both(Delete(atV1, S(5_000)), atV1);

        Assert.Equal(RecordType.Tombstone, merged.Type);
        Assert.Empty(Entries(merged));
    }

    [Fact]
    public void ADelete_AConcurrentRotation_TheDeleteLater_TheValueIsAnEntryOnTheTombstone()
    {
        var created = Create(V0, "v0");

        var merged = Both(Delete(created, S(5_000)), Rotate(created, S(4_000, OriginB), "b"));

        Assert.Equal(RecordType.Tombstone, merged.Type);
        Assert.Equal([S(4_000, OriginB)], Entries(merged));
    }

    [Fact]
    public void TwoCreatesOfOneName_OneEntry()
    {
        Assert.Equal([S(1_000)], Entries(Both(Create(S(1_000), "a"), Create(S(1_100, OriginB), "b"))));
    }

    // ── format 2 copies (full path only), R1, R2 and R27 ────────────────────────────

    private const string FormatTwoText =
        "a format 2 file (written by tswap 0.3.2 or older, or in a folder that holds no format 3 file) holds the version {0}, " +
        "which another copy keeps as a value a merge set aside, and a merge never decrypts such a value to compare them";

    private static SecretRecord FormatTwo(SecretRecord record) =>
        record with { Sealed = null, Fingerprints = null, Previous = record.Previous is null ? null : record.Previous with { Fingerprints = null } };

    [Fact]
    public void AFormatTwoLoser_IsAnUnsealedEntry_ItsPlaintextHeldByReference()
    {
        var loser = FormatTwo(Val(S(2_000), "a", (V0, "v0")));
        var winner = Rotate(Create(V0, "v0"), S(2_100, OriginB), "b");

        var merged = Full([loser, winner], out _)!;

        var entry = Assert.Single(LineageOf(merged).Discarded);
        Assert.Empty(entry.Section);
        Assert.Null(entry.Fingerprints);
        Assert.Same(loser.Value, Assert.Single(merged.UnsealedDiscards!).Value);
        Assert.Equal(S(2_000), merged.UnsealedDiscards!.Keys.Single());
    }

    [Fact]
    public void AFormatTwoLoser_HeldAsTheWinnersPrevious_Merges()
    {
        var loser = FormatTwo(Val(S(2_000), "a", (V0, "v0")));
        var winner = Val(S(3_000, OriginB), "c", (S(2_000), "a"));

        var merged = Full([loser, winner], out _)!;

        Assert.Empty(Entries(merged));
        Assert.Equal("a", Text(merged.Previous!.Value));
    }

    [Fact]
    public void AFormatTwoHolding_AgainstASealedEntry_IsTheFormatTwoConflict()
    {
        var holding = FormatTwo(Val(S(2_000), "a", (V0, "v0")));
        var withEntry = Val(S(3_000, OriginB), "c", (V0, "v0"), lineage: L(S(3_000, OriginB),
            entries: [E(S(2_000), "a", section: Sec(S(2_000), "a", "sealed elsewhere"))]));

        Assert.Null(Full([holding, withEntry], out var ex));

        Assert.Equal(string.Format(FormatTwoText, S(2_000)), ex!.Message);
        Assert.True(ex.FormatTwoHolding);
    }

    [Fact]
    public void TwoFormatTwoCopies_OfOneStamp_DifferentPlaintexts_AreAPlainConflict()
    {
        var one = FormatTwo(Val(S(2_000), "a", (V0, "v0")));
        var two = FormatTwo(Val(S(2_000), "z", (V0, "v0"), write: S(2_500)));
        var winner = Val(S(3_000, OriginB), "c", (V0, "v0"));

        Assert.Null(Full([one, two, winner], out var ex));

        Assert.Equal($"two copies hold different values of the discarded version {S(2_000)}", ex!.Message);
        Assert.False(ex.FormatTwoHolding);
    }

    [Fact]
    public void R2sMixedCase_AFormatThreeCopyAgreeingWithBoth_StillTheFormatTwoConflict_InEveryOrder()
    {
        var formatTwo = FormatTwo(Val(S(2_000), "s", (V0, "v0")));
        var formatThree = Val(S(2_000), "s", (V0, "v0"), write: S(2_500));
        var winner = Val(S(3_000, OriginB), "c", (V0, "v0"), lineage: L(S(3_000, OriginB), entries: [E(S(2_000), "s")]));

        Assert.Null(Full([formatTwo, formatThree, winner], out var ex));

        Assert.Equal(string.Format(FormatTwoText, S(2_000)), ex!.Message);
        Assert.True(ex.FormatTwoHolding);
    }

    /// <summary>
    /// Task 2 review (GLM M1, MiMo Minor 1): an unsealed entry (a format 2 loser a fold set aside, ruling R1) against
    /// another copy's sealed entry of the same stamp is R27's conflict: nothing proves the values differ.
    /// </summary>
    [Fact]
    public void AnUnsealedEntry_AgainstASealedEntryOfTheSameStamp_IsTheFormatTwoConflict()
    {
        var winner = Rotate(Create(V0, "v0"), S(2_100, OriginB), "b");
        var folded = Full([FormatTwo(Val(S(2_000), "a", (V0, "v0"))), winner], out _)!;
        Assert.Empty(Assert.Single(LineageOf(folded).Discarded).Section);
        var sealedElsewhere = WithLineage(winner, L(winner.Version, LineageOf(winner).ExactFrom, LineageOf(winner).Superseded,
            entries: [E(S(2_000), "a", section: Sec(S(2_000), "a", "sealed elsewhere"))]));

        Assert.Null(Full([folded, sealedElsewhere], out var ex));

        Assert.Equal(string.Format(FormatTwoText, S(2_000)), ex!.Message);
        Assert.True(ex.FormatTwoHolding);
    }

    [Fact]
    public void AnEntryWithSectionLengthZero_ReadFromAFile_IsAConflict()
    {
        // No inert sections: the codec seals the retained values itself, so the file decodes.
        var withEntry = Val(V2, "v2", (V1, "v1"), lineage: L(V2, entries: [E(S(1_500), "a", set: false, section: [])])) with { Sealed = null };
        var file = SecretRecordCodec.Encode(withEntry, Key, 3);
        var decoded = SecretRecordCodec.Decode(file, Key);
        var metadata = SecretRecordCodec.DecodeMetadataAndSections(file, Key)!.Value;
        var expected = $"a copy lists the discarded version {S(1_500)} without its value section";

        Assert.Equal(expected, Assert.Throws<RecordConflictException>(() => RecordMerge.MergeAll([decoded])).Message);
        Assert.Equal(expected, Assert.Throws<RecordConflictException>(() => RecordMerge.MergeAllMetadata([metadata])).Message);
    }

    /// <summary>
    /// Controller ruling (T60 Task 2): short sections conflict in Merge. A section of 1 to 27 bytes (shorter than its
    /// nonce and tag, which the codec refuses on encode and decode) is a conflict; 28 bytes merges; 0 bytes is R1's case.
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(27)]
    public void AHoldingWithASectionShorterThanItsNonceAndTag_IsAConflict(int length)
    {
        var created = Create(V0, "v0");
        var shortSection = new byte[length];
        var aSealed = Rotate(created, S(2_000), "a");
        var aShort = aSealed with { Write = S(2_050), Sealed = new Dictionary<Stamp, byte[]>(aSealed.Sealed!) { [S(2_000)] = shortSection } };
        var b = Rotate(created, S(2_100, OriginB), "b");
        var expected = $"a copy holds a value section of the version {S(2_000)} shorter than its nonce and tag";

        Assert.Equal(expected, BothRefuse(aShort, aSealed, b).Message);
        Assert.Equal(expected, BothRefuse(aShort, b).Message);
        // An entry can't hold one: the lineage codec refuses it on decode, so its record can't be read at all.
        var shortEntry = Val(V2, "v2", write: S(9_000)) with
        {
            Extensions = [new RecordExtension(ValueLineageCodec.Type, PatchedSectionLength(E(S(1_500), "e"), length))],
        };
        Assert.StartsWith("a copy's value lineage can't be read (Malformed value lineage: ", BothRefuse(Val(V2, "v2"), shortEntry).Message);
    }

    /// <summary>A one-entry lineage (AsOf v2) whose entry's section is cut to <paramref name="length"/> bytes, encoded by hand.</summary>
    private static byte[] PatchedSectionLength(DiscardedValue entry, int length)
    {
        var bytes = ValueLineageCodec.Encode(L(V2, entries: [entry]));
        var cut = bytes[..^(entry.Section.Length - length)];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(cut.AsSpan(cut.Length - length - 4, 4), (uint)length);
        return cut;
    }

    [Fact]
    public void AHoldingWithA28ByteSection_Merges_TheBoundary()
    {
        var created = Create(V0, "v0");
        var section = Sec(S(2_000), "a")[..28];
        var a = Rotate(created, S(2_000), "a");
        a = a with { Sealed = new Dictionary<Stamp, byte[]>(a.Sealed!) { [S(2_000)] = section } };

        var entry = Assert.Single(LineageOf(Both(a, Rotate(created, S(2_100, OriginB), "b"))).Discarded);

        Assert.Equal(section, entry.Section);
    }

    [Fact]
    public void AnUnsealedEntry_MergedAgainWithItselfAndItsSource_IsUnchanged()
    {
        // As RecordMergeTests.Value builds them: plaintext records with no sections.
        var older = RecordMerge.Normalize(new SecretRecord(Id, S(1_000), RecordType.Value, S(1_000), "x", 1, "old"u8.ToArray(), []));
        var newer = RecordMerge.Normalize(new SecretRecord(Id, S(2_000, OriginB), RecordType.Value, S(2_000, OriginB), "x", 1, "new"u8.ToArray(), []));
        var merged = RecordMerge.Merge(older, newer);
        Assert.Empty(Assert.Single(LineageOf(merged).Discarded).Section);

        foreach (var again in new[] { RecordMerge.Merge(merged, merged), RecordMerge.Merge(merged, older), RecordMerge.Merge(older, merged),
                     RecordMerge.Merge(merged, newer), RecordMerge.Merge(newer, merged) })
        {
            Assert.True(again.SameState(merged));
            Assert.Empty(Assert.Single(LineageOf(again).Discarded).Section);
            Assert.Equal("old"u8.ToArray(), again.UnsealedDiscards![S(1_000)]);
        }
    }

    // ── writes carry the unsealed plaintexts ────────────────────────────────────────

    private static Func<Stamp> Stamps(long from)
    {
        var next = from;
        return () => S(next += 10, OriginB);
    }

    [Fact]
    public void Writes_CarryTheUnsealedPlaintexts_OfTheEntriesTheyKeep()
    {
        var loser = FormatTwo(Val(S(2_000), "a", (V0, "v0")));
        var merged = Full([loser, Rotate(Create(V0, "v0"), S(2_100, OriginB), "b")], out _)!;
        var plaintext = merged.UnsealedDiscards![S(2_000)];
        FieldWho who = new("b2b2b2b2", "u", Elevated: false, Terminal: false, By: null);

        var rotated = RecordVaultStore.NextRecord(merged, Id, "x", "c"u8.ToArray(), rotated: true, restored: false, default, null, null,
            OriginB, Stamps(5_000))!;
        var burned = RecordVaultStore.NextRecord(merged, Id, "x", merged.Value, rotated: false, restored: false, default,
            new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc), "seen", OriginB, Stamps(5_000))!;
        var fields = RecordVaultStore.SetFieldsRecord(merged, [new FieldEdit("host", "db")], who, Stamps(5_000));
        var deleted = RecordVaultStore.Tombstone(merged, S(6_000, OriginB));

        foreach (var written in new[] { rotated, burned, fields })
        {
            Assert.Equal([S(2_000)], Entries(written));
            Assert.Same(plaintext, Assert.Single(written.UnsealedDiscards!).Value);
        }
        // Task 3 (the brief's Task 2 wiring: "Tombstone keeps those of the entries a tombstone keeps (none after a delete)"):
        // a delete retires every entry, so it carries no unsealed plaintext.
        Assert.Empty(Entries(deleted));
        Assert.Null(deleted.UnsealedDiscards);
        // A write whose lineage no longer holds the entry carries nothing for it.
        var noLineage = RecordVaultStore.NextRecord(merged with { Extensions = [] }, Id, "x", "c"u8.ToArray(), rotated: true,
            restored: false, default, null, null, OriginB, Stamps(5_000))!;
        Assert.Null(noLineage.UnsealedDiscards);
    }

    // ── the caps ────────────────────────────────────────────────────────────────────

    private static readonly Stamp X = S(10_000);

    private static Stamp Step(int i, byte[]? origin = null) => S(10_000 + 100 * i, origin);

    /// <summary>A record created by this release at <c>x</c> and rotated <paramref name="count"/> times (to v1 … vcount).</summary>
    private static SecretRecord Rotated(SecretRecord from, int first, int count, byte[]? origin = null)
    {
        var record = from;
        for (var i = first; i < first + count; i++)
            record = Rotate(record, Step(i, origin), $"v{i}");
        return record;
    }

    [Fact]
    public void SixtyFiveRotations_ACopyAtX_NoEntry_XIsStillInS()
    {
        var created = Create(X, "x");
        var a = Rotated(created, 1, 65);
        Assert.Equal(64, LineageOf(a).Superseded.Count);
        Assert.Equal(X, LineageOf(a).Superseded[0]);

        Assert.Empty(Entries(Both(a, Val(X, "x", write: S(9_999_000, OriginH)))));
    }

    [Fact]
    public void SixtySixRotations_ACopyAtX_IsAnEntry_TheCapPushedXOut()
    {
        var a = Rotated(Create(X, "x"), 1, 66);
        Assert.DoesNotContain(X, LineageOf(a).Superseded);

        Assert.Equal([X], Entries(Both(a, Val(X, "x", write: S(9_999_000, OriginH)))));
    }

    [Fact]
    public void MiMoR6_PastTheSCap_AllAtOnceAnEntry_APairwiseOrderNone()
    {
        var a = Rotated(Create(X, "x"), 1, 65);
        var b = Rotated(a, 66, 64, OriginB);
        var h = Val(X, "x", write: S(9_999_000, OriginH));

        Assert.Equal([X], Entries(Both(a, h, b)));
        var ah = Both(a, h);
        Assert.Empty(Entries(Both(ah, b)));
    }

    [Fact]
    public void UnderTheCap_ThirtyAndThirtyRotations_NoEntryInAnyOrder()
    {
        var a = Rotated(Create(X, "x"), 1, 30);
        var b = Rotated(a, 31, 30, OriginB);
        var h = Val(X, "x", write: S(9_999_000, OriginH));

        Assert.Empty(Entries(Both(a, h, b)));
        foreach (var pairwise in Pairwise(a, h, b))
            Assert.Empty(Entries(pairwise));
    }

    private static Stamp Retirement(int i) => S(20_000 + i);

    [Fact]
    public void SixtyFiveRetirements_AStaleAcknowledgedEntryOfTheFirst_IsBack_ForgottenAtLeastItsStamp()
    {
        var retired = Val(V2, "v2", write: S(90_000), lineage: L(V2, retired: Enumerable.Range(2, 64).Select(Retirement),
            forgotten: Retirement(1)));
        var stale = Val(V2, "v2", lineage: L(V2, entries: [E(Retirement(1), "r1", acks: [new(S(30_000), null)])]));

        var merged = LineageOf(Both(retired, stale));

        var entry = Assert.Single(merged.Discarded);
        Assert.Equal(Retirement(1), entry.Version);
        Assert.Single(entry.Acknowledgements);
        Assert.True(merged.Forgotten.CompareTo(Retirement(1)) >= 0);
    }

    [Fact]
    public void SixtyFiveRetirementsSpreadOverCopies_ForgottenIsEqualInEveryOrder()
    {
        var one = Val(V2, "v2", write: S(90_000), lineage: L(V2, retired: Enumerable.Range(1, 33).Select(Retirement)));
        var two = Val(V2, "v2", write: S(90_001), lineage: L(V2, retired: Enumerable.Range(34, 32).Select(Retirement)));
        var three = Val(V2, "v2", write: S(90_002), lineage: L(V2, retired: Enumerable.Range(20, 30).Select(Retirement)));

        var merged = LineageOf(Both(one, two, three));

        Assert.Equal(Retirement(1), merged.Forgotten);
        Assert.Equal(64, merged.Retired.Count);
        foreach (var pairwise in Pairwise(one, two, three))
            Assert.Equal(Retirement(1), LineageOf(pairwise).Forgotten);
    }

    [Fact]
    public void SixtyFiveEntries_MergeWithoutACap()
    {
        var one = Val(V2, "v2", write: S(90_000), lineage: L(V2, entries: Enumerable.Range(1, 40).Select(i => E(S(1_100 + i), $"e{i}"))));
        var two = Val(V2, "v2", write: S(90_001), lineage: L(V2, entries: Enumerable.Range(41, 25).Select(i => E(S(1_100 + i), $"e{i}"))));

        Assert.Equal(65, Entries(Both(one, two)).Length);
    }

    /// <summary>Task 2 review (MiMo Minor 2): a merge whose result would hold 256 entries refuses, on both paths.</summary>
    [Fact]
    public void AMergeOf256Entries_IsAConflict()
    {
        var full = Val(V2, "v2", write: S(90_000),
            lineage: L(V2, entries: Enumerable.Range(1, 255).Select(i => E(S(1_000 + i), $"e{i}", set: false))));
        var concurrent = Val(S(1_900, OriginB), "z", (V0, "v0"));

        Assert.Equal("more than 255 values a merge set aside", BothRefuse(full, concurrent).Message);
    }

    // ── R8: malformed and newer lineages ────────────────────────────────────────────

    [Fact]
    public void AMalformedFormat1Lineage_IsAConflict()
    {
        var bad = Val(V2, "v2") with { Extensions = [new RecordExtension(ValueLineageCodec.Type, [1, 2, 3])] };

        var ex = BothRefuse(bad, Val(V1, "v1"));

        Assert.StartsWith("a copy's value lineage can't be read (Malformed value lineage: ", ex.Message);
    }

    [Fact]
    public void AFormat2LineageByte_TheWholeListRule_NothingSetAside()
    {
        RecordExtension newer = new(ValueLineageCodec.Type, [2, 9, 9]);
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a");
        var b = Rotate(created, S(2_100, OriginB), "b") with { Extensions = [newer] };

        var merged = Both(a, b);

        Assert.Equal([newer], merged.Extensions);
    }

    [Fact]
    public void ANewerLineageOnTheSmallerWriteStamp_TheWholeMergeUsesTheWholeListRule()
    {
        RecordExtension newer = new(ValueLineageCodec.Type, [2, 9, 9]);
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a") with { Extensions = [newer] };
        var b = Rotate(created, S(2_100, OriginB), "b", write: S(9_000, OriginB));

        var merged = Both(a, b);

        Assert.Equal(b.Extensions, merged.Extensions);
        Assert.Empty(Entries(merged));
    }

    // ── R15 and the §1.4a claims ────────────────────────────────────────────────────

    [Fact]
    public void TiedWinners_OneExact_OneStale_TheSameBoundAndBytesInEveryOrder()
    {
        var exact = Val(V3, "v3", (V2, "v2"), write: S(8_000), lineage: L(V3, superseded: [V1]));
        var stale = Val(V3, "v3", (V2, "v2"), write: S(8_000, OriginB), lineage: L(V1));
        var h = Val(S(2_500, OriginH), "h", (V1, "v1"));

        var merged = Both(exact, stale, h);

        Assert.Equal([S(2_500, OriginH)], Entries(merged)); // B = 0 (exact): h is set aside
        Assert.Equal(V3, LineageOf(merged).AsOf);
    }

    [Fact]
    public void Claim3sBoundary_AnInexactFirstStepHidesH()
    {
        var a = Val(V3, "v3", (V2, "v2"));
        var h = Val(S(2_500, OriginH), "h", (V1, "v1"));
        var b = Val(S(4_500, OriginB), "b", (V1, "v1"), lineage: L(S(4_500, OriginB)));

        Assert.Equal([S(2_500, OriginH), V3], Entries(Both(a, h, b)));
        Assert.Equal([V3], Entries(Both(Both(a, h), b)));
    }

    [Fact]
    public void ClaudeR7I1_PairwiseHoldsAAndB_AllAtOnceBOnly()
    {
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a");
        var b = Rotate(created, S(2_100, OriginB), "b");
        var c = Rotate(a, S(2_200, OriginC), "c");

        Assert.Equal([S(2_000), S(2_100, OriginB)], Entries(Both(Both(a, b), c)));
        Assert.Equal([S(2_100, OriginB)], Entries(Both(a, b, c)));
    }

    [Fact]
    public void A032TombstoneOverV5_ABackupHoldingV5_IsAnEntry_TheKnownTerm()
    {
        Assert.Equal([V5], Entries(Both(Tomb(S(7_000)), Val(V5, "v5", (V4, "v4")))));
    }

    [Fact]
    public void AClearOnB_CNeverSawIt_A032MergeKeepsCsList_TheEntryIsBack()
    {
        var created = Create(V0, "v0");
        var folded = Both(Rotate(created, S(2_000), "a"), Rotate(created, S(2_100, OriginB), "b"));
        var onB = WithLineage(folded, LineageOf(folded) with { Discarded = [], Retired = [S(2_000)] }, S(9_000, OriginB));
        foreach (var acks in new Acknowledgement[][] { [], [new(S(9_100, OriginC), null)] })
        {
            var onC = WithLineage(folded, LineageOf(folded) with { Discarded = [E(S(2_000), "a", acks: acks)] }, S(9_500, OriginC));

            var merged = Older032.MergeAll([onB, onC]);

            Assert.Equal([S(2_000)], Entries(merged));
            Assert.Empty(LineageOf(merged).Retired);
        }
    }

    // ── §1.4a's tables ──────────────────────────────────────────────────────────────

    private static readonly Stamp A = S(2_000), B = S(2_100, OriginB), C = S(3_000), D = S(4_000, OriginB);

    /// <summary>MiMo's shapes: X (demotion: c, previous a, entry a), X' (d, previous b, a in S, entry a), Y (A's a, burned), Z (cleared).</summary>
    private static (SecretRecord X, SecretRecord XPrime, SecretRecord Y, SecretRecord Z) MiMoShapes()
    {
        var x = Val(C, "c", (A, "a"), write: S(5_000), lineage: L(C, superseded: [V0, B], entries: [E(A, "a")]));
        var xPrime = Val(D, "d", (B, "b"), write: S(5_100, OriginB), lineage: L(D, superseded: [V0, A], entries: [E(A, "a")]));
        var y = Older032.Burn(Val(A, "a", (V0, "v0"), lineage: L(A)), S(4_500), "seen");
        var z = Val(C, "c", (A, "a"), write: S(6_000), lineage: L(C, superseded: [V0, B], retired: [A]));
        return (x, xPrime, y, z);
    }

    [Fact]
    public void Table1_XYZ_NoEntryA_IdenticalBytesInEveryOrder()
    {
        var (x, _, y, z) = MiMoShapes();

        var merged = Both(x, y, z);

        Assert.DoesNotContain(A, Entries(merged));
        Assert.Empty(Entries(merged));
        foreach (var pairwise in Pairwise(x, y, z))
            AssertSameLineage(merged, pairwise, "(X, Y, Z) pairwise");
    }

    [Fact]
    public void Table1_XPrimeYZ_NoEntryA_IdenticalBytesInEveryOrder()
    {
        var (_, xPrime, y, z) = MiMoShapes();

        var merged = Both(xPrime, y, z);

        Assert.DoesNotContain(A, Entries(merged));
        foreach (var pairwise in Pairwise(xPrime, y, z))
            AssertSameLineage(merged, pairwise, "(X', Y, Z) pairwise");
    }

    [Fact]
    public void Table1_XY_And_XPrimeY_WithoutAClear_TheEntryAIsKept()
    {
        var (x, xPrime, y, _) = MiMoShapes();

        foreach (var (first, second) in new[] { (x, y), (xPrime, y) })
        {
            var merged = Both(first, second);
            Assert.Contains(A, Entries(merged));
            foreach (var pairwise in Pairwise(first, second))
                AssertSameLineage(merged, pairwise);
        }
    }

    /// <summary>
    /// GLM's shapes: A rotates to a offline; B rotates to c and folds A's copy (entry a); C syncs with B (maybe
    /// acknowledging a); then B clears a, or deletes.
    /// </summary>
    private static (SecretRecord A, SecretRecord BFolded, SecretRecord C, SecretRecord BCleared, SecretRecord BDeleted) GlmShapes(bool acknowledged)
    {
        var created = Create(V0, "v0");
        var a = Rotate(created, A, "a");
        var bFolded = Both(a, Rotate(created, C, "c"));
        var c = acknowledged
            ? WithLineage(bFolded, LineageOf(bFolded) with { Discarded = [E(A, "a", acks: [new(S(6_000, OriginC), null)])] }, S(6_000, OriginC))
            : bFolded with { Write = S(6_000, OriginC) };
        var bCleared = WithLineage(bFolded, LineageOf(bFolded) with { Discarded = [], Retired = [A] }, S(7_000, OriginB));
        var bDeleted = Delete(bFolded, S(7_000, OriginB));
        return (a, bFolded, c, bCleared, bDeleted);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Table2_ABC_WithAClear_NoEntryA_CurrentC_IdenticalBytes(bool acknowledged)
    {
        var (a, _, c, cleared, _) = GlmShapes(acknowledged);

        var merged = Both(a, cleared, c);

        Assert.Empty(Entries(merged));
        Assert.Equal("c", Text(merged.Value));
        foreach (var pairwise in Pairwise(a, cleared, c))
            AssertSameLineage(merged, pairwise, "(A, B, C) with the clear, pairwise");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Table2_ABC_WithADelete_ATombstoneWithNoEntry_IdenticalBytes(bool acknowledged)
    {
        var (a, _, c, _, deleted) = GlmShapes(acknowledged);

        var merged = Both(a, deleted, c);

        Assert.Equal(RecordType.Tombstone, merged.Type);
        Assert.Empty(Entries(merged));
        Assert.Contains(C, LineageOf(merged).Superseded);
        foreach (var pairwise in Pairwise(a, deleted, c))
            AssertSameLineage(merged, pairwise, "(A, B, C) with the delete, pairwise");
    }

    [Fact]
    public void Table2_AsCurrentA_AgainstBsAcknowledgedEntry_TheEntryKeptAcknowledged()
    {
        var (a, folded, _, _, _) = GlmShapes(false);
        var acknowledgedOnB = WithLineage(folded, LineageOf(folded) with { Discarded = [E(A, "a", acks: [new(S(6_500, OriginB), null)])] },
            S(6_500, OriginB));

        foreach (var merged in Pairwise(a, acknowledgedOnB))
            Assert.Single(Assert.Single(LineageOf(merged).Discarded).Acknowledgements);
    }

    [Fact]
    public void Table2_TheOpenEntry_ThenCsAcknowledgedStaleCopy_Acknowledged_InEveryOrder()
    {
        var (a, folded, c, _, _) = GlmShapes(true);

        foreach (var merged in Pairwise(a, folded, c))
            Assert.Single(Assert.Single(LineageOf(merged).Discarded).Acknowledgements);
        Assert.Single(Assert.Single(LineageOf(Both(a, folded, c)).Discarded).Acknowledgements);
    }

    [Fact]
    public void Table2_ABurnedBeforeItsCopyMerged_WithTheClear_NoEntry()
    {
        var (a, _, c, cleared, _) = GlmShapes(false);
        var burned = Older032.Burn(a, S(5_500), "seen");

        Assert.Empty(Entries(Both(burned, cleared, c)));
        foreach (var pairwise in Pairwise(burned, cleared, c))
            Assert.Empty(Entries(pairwise));
    }

    [Fact]
    public void Table2_ADeleteThatNeverSawBsValue_BsValueIsAnEntryOnTheTombstone()
    {
        var created = Create(V0, "v0");
        var deleted = Delete(created, S(7_000));
        var b = Rotate(created, S(5_000, OriginB), "b");

        foreach (var merged in Pairwise(deleted, b))
            Assert.Equal([S(5_000, OriginB)], Entries(merged));
    }

    // ── R13: where the lineage goes ─────────────────────────────────────────────────

    [Fact]
    public void TheMergedLineage_KeepsItsPlaceInTheChosenList_FieldsFirstWhenBothAreAppended()
    {
        var fields = new RecordExtension(FieldsExtension.Type, FieldsCodec.Encode(new FieldSet(V0, [])));
        RecordExtension other = new(0x7777, [1]), more = new(0x7778, [2]);
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a");
        var b = Rotate(created, S(2_100, OriginB), "b", write: S(9_000, OriginB));
        var lineageOfB = b.Extensions.Single();

        // [F, A, V, B] and [V, F, A] keep their shape.
        var fav = Both(a, b with { Extensions = [fields, other, lineageOfB, more] });
        Assert.Equal(new ushort[] { FieldsExtension.Type, 0x7777, ValueLineageCodec.Type, 0x7778 }, fav.Extensions.Select(e => e.Type));
        var vfa = Both(a, b with { Extensions = [lineageOfB, fields, other] });
        Assert.Equal(new ushort[] { ValueLineageCodec.Type, FieldsExtension.Type, 0x7777 }, vfa.Extensions.Select(e => e.Type));
        // The chosen list holds neither: Fields first, then the lineage.
        var appended = Both(a with { Extensions = [fields, .. a.Extensions] }, b with { Extensions = [other] });
        Assert.Equal(new ushort[] { 0x7777, FieldsExtension.Type, ValueLineageCodec.Type }, appended.Extensions.Select(e => e.Type));
        // On a tombstone (Fields dropped), the lineage keeps its place among the others.
        var deleted = Delete(created, S(9_500, OriginB)) is var t ? t with { Extensions = [fields, other, t.Extensions.Single(), more] } : null!;
        var onTombstone = Both(a, deleted);
        Assert.Equal(new ushort[] { 0x7777, ValueLineageCodec.Type, 0x7778 }, onTombstone.Extensions.Select(e => e.Type));
    }

    [Fact]
    public void TwoSameWriteStampCopies_HoldingTheLineageAtDifferentIndices_OneResultInEveryOrder()
    {
        RecordExtension other = new(0x7777, [1]);
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a");
        var b = Rotate(created, S(2_100, OriginB), "b", write: S(9_000, OriginB));
        var lineageOfB = b.Extensions.Single();
        var first = b with { Extensions = [lineageOfB, other] };
        var second = b with { Extensions = [other, lineageOfB] };

        var merged = Both(a, first, second);

        Assert.Equal(new ushort[] { ValueLineageCodec.Type, 0x7777 }, merged.Extensions.Select(e => e.Type));
    }

    /// <summary>
    /// Brief T60 Task 4's R13 row: two copies of one write stamp whose lists, without Fields and 0x0103, encode equal,
    /// one [0x7777, 0x0103, 0x7778], the other [0x0103, 0x7777, 0x7778]: [0x0103, 0x7777, 0x7778] in every input order
    /// (the earlier 0x0103 position).
    /// </summary>
    [Fact]
    public void TwoSameWriteStampCopies_TheLineageAmongTwoOthersAtDifferentIndices_TakeTheEarlierPosition_InEveryOrder()
    {
        RecordExtension other = new(0x7777, [1]), more = new(0x7778, [2]);
        var created = Create(V0, "v0");
        var a = Rotate(created, S(2_000), "a");
        var b = Rotate(created, S(2_100, OriginB), "b", write: S(9_000, OriginB));
        var lineageOfB = b.Extensions.Single();

        var merged = Both(a, b with { Extensions = [other, lineageOfB, more] }, b with { Extensions = [lineageOfB, other, more] });

        Assert.Equal(new ushort[] { ValueLineageCodec.Type, 0x7777, 0x7778 }, merged.Extensions.Select(e => e.Type));
    }

    // ── the parity property ─────────────────────────────────────────────────────────

    /// <summary>
    /// For random sets of 2-4 format 3 copies of one record (rotations from a shared history, deletes, burns, lineages
    /// exact, stale or absent, entries, retirements, acknowledgements, sets present or stripped), the metadata merge
    /// equals the full merge (winner, extensions, sections) or both refuse; every permutation gives the same bytes; and
    /// re-merging the result with any input changes nothing.
    /// </summary>
    [Fact]
    public void BothPaths_Agree_OnRandomCopySets()
    {
        var random = new Random(3_60);
        byte[][] origins = [OriginA, OriginB, OriginC, OriginH];
        string[] values = ["p", "q", "r", "p"];
        int setAside = 0, refused = 0;
        for (var round = 0; round < 400; round++)
        {
            // A shared history: h0 → h1 → h2, written by this release.
            var shared = new List<SecretRecord> { Create(S(1_000), "h0") };
            shared.Add(Rotate(shared[^1], S(1_100), "h1"));
            shared.Add(Rotate(shared[^1], S(1_200), "h2"));
            // A pool of values set aside elsewhere, which copies may hold as entries.
            var pool = Enumerable.Range(0, 3).Select(i => (Stamp: S(1_150 + i, origins[i]), Value: $"e{i}")).ToList();

            var count = random.Next(2, 5);
            List<SecretRecord> copies = [];
            for (var c = 0; c < count; c++)
            {
                var origin = origins[c];
                var record = shared[random.Next(shared.Count)];
                var time = 2_000 + 10 * c;
                for (var step = random.Next(0, 3); step > 0; step--)
                {
                    time += 100;
                    switch (random.Next(5))
                    {
                        case 0 when record.Type != RecordType.Tombstone:
                            record = Delete(record, S(time, origin));
                            break;
                        case 1 when record.Type != RecordType.Tombstone:
                            record = Older032.Burn(record, S(time, origin), "r");
                            break;
                        case 2:
                            // As 0.3.2 writes a value: the extension bytes stay.
                            var stale = Older032.ValueWrite(record, Id, "x", Encoding.UTF8.GetBytes(values[random.Next(values.Length)]), S(time, origin), default);
                            record = stale with
                            {
                                Fingerprints = Fp(Text(stale.Value)),
                                Sealed = new Dictionary<Stamp, byte[]>(stale.Sealed ?? new Dictionary<Stamp, byte[]>()) { [stale.Version] = Sec(stale.Version, Text(stale.Value)) },
                                Extensions = [.. stale.Extensions.Where(e => e.Type == ValueLineageCodec.Type)],
                            };
                            break;
                        default:
                            var value = values[random.Next(values.Length)];
                            if (record.Type == RecordType.Tombstone)
                            {
                                // A new life over the tombstone, as this release writes it.
                                var old = LineageOf(record.Extensions);
                                record = Val(S(time, origin), value, lineage: old is null ? L(S(time, origin)) : old with
                                {
                                    AsOf = S(time, origin),
                                    ExactFrom = old.AsOf.Equals(record.Version) ? old.ExactFrom : record.Version,
                                }, burns: record.Burns);
                            }
                            else
                                record = Rotate(record, S(time, origin), value);
                            break;
                    }
                }
                var lineage = LineageOf(record.Extensions);
                switch (random.Next(4))
                {
                    case 0:
                        lineage = null; // absent: written before this release
                        break;
                    case 1 when lineage is not null:
                        lineage = lineage with { AsOf = S(500) }; // stale
                        break;
                }
                if (random.Next(3) == 0)
                {
                    // Entries from the pool (some resealed elsewhere, some without a set), and retirements.
                    lineage ??= ValueLineage.None;
                    var entries = pool.Where(_ => random.Next(2) == 0).Select(p => E(p.Stamp, p.Value,
                        burn: random.Next(4) == 0 ? new DiscardedBurn(S(3_000 + random.Next(3), origins[random.Next(4)]), "seen") : null,
                        acks: random.Next(3) == 0 ? [new Acknowledgement(S(3_100 + random.Next(3), origins[random.Next(4)]), null)] : null,
                        set: random.Next(4) != 0, section: random.Next(4) == 0 ? Sec(p.Stamp, p.Value, "resealed") : null)).ToList();
                    var retired = pool.Where(_ => random.Next(5) == 0).Select(p => p.Stamp).ToList();
                    lineage = lineage with
                    {
                        Discarded = [.. entries.Where(e => !retired.Contains(e.Version)).OrderBy(e => e.Version)],
                        Retired = [.. lineage.Retired.Concat(retired).Distinct().Order()],
                    };
                }
                if (record.Type != RecordType.Tombstone && random.Next(4) == 0)
                    record = record with { Fingerprints = null };
                // A copy may also hold a pool value as its current value (the machine that wrote it).
                if (random.Next(6) == 0)
                {
                    var (stamp, value) = pool[random.Next(pool.Count)];
                    record = Val(stamp, value, (shared[1].Version, "h1"), lineage: L(stamp, exactFrom: shared[1].Version));
                    lineage = LineageOf(record.Extensions);
                }
                record = record with
                {
                    Write = S(time + 5, origin),
                    Extensions = ValueLineageCodec.With([.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type)], lineage),
                };
                copies.Add(record);
            }

            SecretRecord? merged;
            try
            {
                merged = Both(copies, out _);
            }
            catch (Exception ex) when (ex is not Xunit.Sdk.XunitException)
            {
                throw new Xunit.Sdk.XunitException($"round {round}: {ex}");
            }
            if (merged is null)
            {
                refused++;
                continue;
            }
            if (LineageOf(merged).Discarded.Count > 0)
                setAside++;
            foreach (var copy in copies)
                Assert.True(SameMerge(merged, Both(merged, copy)), $"round {round}: merging the result again with an input changed it");
        }
        Assert.True(setAside > 50, $"only {setAside} rounds set something aside");
        Assert.True(refused > 5, $"only {refused} rounds refused");
    }
}
