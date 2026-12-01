using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 4: <see cref="ConflictDisplay"/>, pure: an entry's state (the writer's-machine rule), the
/// silence rule (<c>SameAs</c>, an OR of three), <c>EarlierLife</c> (R14) and <see cref="ConflictDisplay.Warns"/>.
/// Records are built as metadata; sections are inert marker bytes.
/// </summary>
public sealed class ConflictDisplayTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly byte[] OriginA = [.. Enumerable.Repeat((byte)0xA1, 16)];
    private static readonly byte[] OriginB = [.. Enumerable.Repeat((byte)0xB2, 16)];
    private static readonly byte[] OriginC = [.. Enumerable.Repeat((byte)0xC3, 16)];

    private static Stamp S(long ms, byte[]? origin = null) => new(new Hlc(ms, 0), origin ?? OriginA);

    private static FingerprintSet Fp(string value) => RecordVaultTestSupport.Fingerprints(Key, Encoding.UTF8.GetBytes(value));

    private static DiscardedValue E(Stamp version, string value, bool set = true, IEnumerable<Acknowledgement>? acks = null) =>
        new(version, null, [.. (acks ?? []).OrderBy(a => a.Stamp)], set ? Fp(value) : null,
            [.. SHA256.HashData(Encoding.UTF8.GetBytes($"{version}|{value}")), .. new byte[12]]);

    /// <summary>
    /// A live record whose current value <paramref name="current"/> is at <c>S(5000)</c> (previous <paramref name="previous"/>
    /// at <c>S(4000)</c> when given), holding <paramref name="lineage"/>, and a <c>Fields</c> extension with
    /// <paramref name="since"/> when given.
    /// </summary>
    private static RecordMetadata Live(ValueLineage lineage, string current = "now", string? previous = null, Stamp? since = null,
        RecordType type = RecordType.Value)
    {
        List<RecordExtension> extensions = since is { } s ? [new(FieldsExtension.Type, FieldsCodec.Encode(new FieldSet(s, [])))] : [];
        var tombstone = type == RecordType.Tombstone;
        return new RecordMetadata([.. new byte[32]], S(9000), type, S(5000), "x", 1, [],
            tombstone ? null : Fp(current), previous is null || tombstone ? null : S(4000), previous is null || tombstone ? null : Fp(previous),
            ValueLineageCodec.With(extensions, lineage));
    }

    private static ValueLineage L(params DiscardedValue[] entries) =>
        ValueLineage.None with { AsOf = S(5000), Discarded = [.. entries.OrderBy(e => e.Version)] };

    private static DiscardedView One(RecordMetadata record, byte[] origin) => Assert.Single(ConflictDisplay.Of(record, origin));

    // ── the state ───────────────────────────────────────────────────────────────────

    [Fact]
    public void AnUnacknowledgedEntry_IsOpen_OnEveryMachine_AndWarns()
    {
        var record = Live(L(E(S(4500, OriginA), "a")));

        foreach (var origin in new[] { OriginA, OriginB })
        {
            var view = One(record, origin);
            Assert.Equal(DiscardedState.Open, view.State);
            Assert.True(ConflictDisplay.Warns(view));
        }
    }

    [Fact]
    public void AcknowledgedOnlyElsewhere_IsOpenHere_OnTheWritersMachine_AndAcknowledged_OnEveryOther()
    {
        // A wrote the entry's value; B acknowledged it.
        var record = Live(L(E(S(4500, OriginA), "a", acks: [new Acknowledgement(S(6000, OriginB), null)])));

        var onA = One(record, OriginA);
        Assert.Equal(DiscardedState.OpenHere, onA.State);
        Assert.True(ConflictDisplay.Warns(onA));
        foreach (var origin in new[] { OriginB, OriginC })
        {
            var elsewhere = One(record, origin);
            Assert.Equal(DiscardedState.Acknowledged, elsewhere.State);
            Assert.False(ConflictDisplay.Warns(elsewhere));
        }
    }

    [Fact]
    public void AcknowledgedOnTheWritersMachine_IsAcknowledgedThere()
    {
        var record = Live(L(E(S(4500, OriginA), "a", acks: [new Acknowledgement(S(6000, OriginB), null), new Acknowledgement(S(6100, OriginA), "me")])));

        Assert.Equal(DiscardedState.Acknowledged, One(record, OriginA).State);
    }

    [Fact]
    public void EightAcknowledgements_AllFromOtherMachines_AreOpenOnTheWritersMachine_AcknowledgedElsewhere()
    {
        var acks = Enumerable.Range(1, 8).Select(i => new Acknowledgement(S(6000 + i, i % 2 == 0 ? OriginB : OriginC), null));
        var record = Live(L(E(S(4500, OriginA), "a", acks: acks)));

        Assert.Equal(DiscardedState.OpenHere, One(record, OriginA).State);
        Assert.Equal(DiscardedState.Acknowledged, One(record, OriginB).State);
    }

    [Fact]
    public void AnEntryAtOrBelowForgotten_IsForgotten_WhateverItsAcknowledgements_AndWarns()
    {
        var acked = E(S(4500, OriginB), "a", acks: [new Acknowledgement(S(6000, OriginA), null)]);
        var record = Live(L(acked) with { Forgotten = S(4500, OriginB) });

        foreach (var origin in new[] { OriginA, OriginB })
        {
            var view = One(record, origin);
            Assert.Equal(DiscardedState.Forgotten, view.State);
            Assert.True(ConflictDisplay.Warns(view));
        }
        // Just above Forgotten: acknowledged again.
        Assert.Equal(DiscardedState.Acknowledged, One(Live(L(acked) with { Forgotten = S(4499, OriginB) }), OriginA).State);
    }

    // ── the silence rule (SameAs) ───────────────────────────────────────────────────

    [Fact]
    public void AnEntryWhoseStampIsThePreviousVersion_IsSilent_AsPrevious()
    {
        var view = One(Live(L(E(S(4000), "other")), previous: "p"), OriginA);

        Assert.Equal("previous", view.SameAs);
        Assert.False(ConflictDisplay.Warns(view));
    }

    [Fact]
    public void AnEntryWhoseSetIsThePreviousValues_IsSilent_AsPrevious()
    {
        var view = One(Live(L(E(S(4500, OriginB), "p")), previous: "p"), OriginA);

        Assert.Equal("previous", view.SameAs);
        Assert.False(ConflictDisplay.Warns(view));
    }

    [Fact]
    public void AnEntryWhoseSetIsTheCurrentValues_IsSilent_AsCurrent()
    {
        var view = One(Live(L(E(S(4500, OriginB), "now")), previous: "p"), OriginA);

        Assert.Equal("current", view.SameAs);
        Assert.False(ConflictDisplay.Warns(view));
    }

    [Fact]
    public void AnEntryWhoseStampIsSuperseded_IsSilent_AsSuperseded()
    {
        var entry = E(S(4500, OriginB), "a");
        var view = One(Live(L(entry) with { Superseded = [S(4500, OriginB)] }), OriginA);

        Assert.Equal("superseded", view.SameAs);
        Assert.False(ConflictDisplay.Warns(view));
    }

    [Fact]
    public void ASetLessEntryEqualToTheCurrentValue_StampNeitherSupersededNorPrevious_Warns()
    {
        var view = One(Live(L(E(S(4500, OriginB), "now", set: false)), previous: "p"), OriginA);

        Assert.Null(view.SameAs);
        Assert.True(ConflictDisplay.Warns(view));
    }

    [Fact]
    public void OnATombstone_OnlySupersededSilences_AndNoEntryIsEarlierLife()
    {
        var superseded = E(S(4500, OriginB), "a");
        var open = E(S(4600, OriginB), "b");
        var record = Live(L(superseded, open) with { Superseded = [S(4500, OriginB)] }, since: S(9999), type: RecordType.Tombstone);

        var views = ConflictDisplay.Of(record, OriginA);

        Assert.Equal(["superseded", null], views.Select(v => v.SameAs));
        Assert.All(views, v => Assert.False(v.EarlierLife));
    }

    // ── EarlierLife (R14) ───────────────────────────────────────────────────────────

    [Fact]
    public void AnEntryBelowTheCurrentLifesSince_IsEarlierLife_OneAtOrAboveIsNot_AndWithoutFieldsNoneIs()
    {
        var older = E(S(1000, OriginB), "a");
        var newer = E(S(4500, OriginB), "b");

        var views = ConflictDisplay.Of(Live(L(older, newer), since: S(3000)), OriginA);
        Assert.Equal([true, false], views.Select(v => v.EarlierLife));
        Assert.Equal([false], ConflictDisplay.Of(Live(L(older), since: S(1000, OriginB)), OriginA).Select(v => v.EarlierLife));
        Assert.Equal([false, false], ConflictDisplay.Of(Live(L(older, newer)), OriginA).Select(v => v.EarlierLife));
    }

    // ── none ────────────────────────────────────────────────────────────────────────

    [Fact]
    public void NoLineage_OrANewerFormat_GivesNoViews()
    {
        Assert.Empty(ConflictDisplay.Of(Live(ValueLineage.None), OriginA));
        var newer = Live(ValueLineage.None) with { Extensions = [new RecordExtension(ValueLineageCodec.Type, [2, 0xAB])] };
        Assert.Empty(ConflictDisplay.Of(newer, OriginA));
    }
}
