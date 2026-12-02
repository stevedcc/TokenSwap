using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>Brief T61 (#197), Task 1: the floor rules of design §2.4 (<see cref="SeenFloor"/>), as pure functions.</summary>
public sealed class SeenFloorTests
{
    private static readonly byte[] A = Enumerable.Repeat((byte)0xA1, 16).ToArray();
    private static readonly byte[] B = Enumerable.Repeat((byte)0xB2, 16).ToArray();

    private static Stamp S(long ms, byte[]? origin = null) => new(new Hlc(1_800_000_000_000 + ms, 0), origin ?? A);

    // Version stamps v5, v8, ...; write stamps w5, ...; burn stamps t1 < t2; entry stamps a, b, c.
    private static Stamp V(int n) => S(n * 10);
    private static Stamp W(int n) => S(n * 10 + 1, B);
    private static readonly Stamp T1 = S(500);
    private static readonly Stamp T2 = S(600);
    private static readonly Stamp Ea = S(1, B);
    private static readonly Stamp Eb = S(2, B);
    private static readonly Stamp Ec = S(3, B);

    private static RecordFloor Floor(int w, int v, Stamp? burn = null, bool deleted = false,
        IReadOnlyList<FloorEntry>? discarded = null, IReadOnlyList<Stamp>? retired = null) =>
        new(W(w), V(v), deleted, burn, discarded ?? [], retired ?? []);

    private static SeenRecord Seen(int w, int v, Stamp? burn = null, bool deleted = false,
        IReadOnlyList<FloorEntry>? entries = null, IEnumerable<Stamp>? retired = null, bool unknown = false) =>
        new("x", W(w), V(v), deleted, burn, entries ?? [], (retired ?? []).ToHashSet(), unknown);

    private static PersistedLineage P(SeenRecord seen) => new(seen.Entries, seen.Retired, seen.LineageUnknown);

    private static FloorEntry E(Stamp stamp, bool burned = false) => new(stamp, burned);

    private static RecordFloor Raise(RecordFloor? floor, SeenRecord merged) => SeenFloor.Raise(floor, merged, P(merged));

    [Fact]
    public void NoFloor_None_RaiseTakesMerged()
    {
        var merged = Seen(5, 5);
        Assert.Equal(Rollback.None, SeenFloor.Check(null, merged).Rollback);
        Assert.False(SeenFloor.Check(null, merged).Flagged);
        var raised = Raise(null, merged);
        Assert.Equal((W(5), V(5), false, (Stamp?)null), (raised.Write, raised.Version, raised.Deleted, raised.Burn));
    }

    [Fact]
    public void NoFile_Missing() => Assert.Equal(Rollback.Missing, SeenFloor.Check(Floor(5, 5), null).Rollback);

    [Fact]
    public void OlderValue_NewerWrite_Older() => Assert.Equal(Rollback.Older, SeenFloor.Check(Floor(8, 8), Seen(9, 5)).Rollback);

    [Fact]
    public void FieldChangeLost_Older() => Assert.Equal(Rollback.Older, SeenFloor.Check(Floor(8, 8), Seen(7, 8)).Rollback);

    [Fact]
    public void BurnGone_SameVersion_Older() =>
        Assert.Equal(Rollback.Older, SeenFloor.Check(Floor(8, 8, burn: T1), Seen(9, 8)).Rollback);

    [Fact]
    public void NewerVersion_TakesThePairWhole()
    {
        var floor = Floor(8, 10, burn: T1);
        var merged = Seen(9, 12);
        Assert.Equal(Rollback.None, SeenFloor.Check(floor, merged).Rollback);
        var raised = Raise(floor, merged);
        Assert.Equal((W(9), V(12), (Stamp?)null), (raised.Write, raised.Version, raised.Burn));
    }

    [Fact]
    public void EqualVersions_EarlierBurnWins()
    {
        Assert.Equal(T1, Raise(Floor(8, 10, burn: T2), Seen(9, 10, burn: T1)).Burn);
        Assert.Equal(Rollback.None, SeenFloor.Check(Floor(8, 10, burn: T2), Seen(9, 10, burn: T1)).Rollback);
        Assert.Equal(T1, Raise(Floor(8, 10, burn: T1), Seen(9, 10, burn: T2)).Burn);
        Assert.Equal(Rollback.None, SeenFloor.Check(Floor(8, 10, burn: T1), Seen(9, 10, burn: T2)).Rollback);
    }

    [Fact]
    public void Deleted_ThenOlderLiveValue_Older() =>
        Assert.Equal(Rollback.Older, SeenFloor.Check(Floor(8, 8, deleted: true), Seen(9, 5)).Rollback);

    [Fact]
    public void EntryRetired_MovesToRetired()
    {
        var floor = Floor(5, 5, discarded: [E(Ea), E(Eb, burned: true)]);
        var merged = Seen(6, 5, entries: [E(Ea)], retired: [Eb]);
        Assert.False(SeenFloor.Check(floor, merged).Flagged);
        var raised = Raise(floor, merged);
        Assert.Equal(new[] { E(Ea) }, raised.Discarded);
        Assert.Equal(new[] { Eb }, raised.Retired);
    }

    [Fact]
    public void EntryGone_EntriesGone_KeptInFloor()
    {
        var floor = Floor(5, 5, discarded: [E(Ea)]);
        var merged = Seen(6, 5);
        var check = SeenFloor.Check(floor, merged);
        Assert.Equal(Rollback.None, check.Rollback);
        Assert.Equal(new[] { E(Ea) }, check.EntriesGone);
        Assert.Equal(new[] { E(Ea) }, Raise(floor, merged).Discarded);
    }

    [Fact]
    public void EntryBurnGone_BurnsGone_OrInFloor()
    {
        var floor = Floor(5, 5, discarded: [E(Ea, burned: true)]);
        var merged = Seen(6, 5, entries: [E(Ea)]);
        Assert.Equal(new[] { E(Ea, burned: true) }, SeenFloor.Check(floor, merged).BurnsGone);
        Assert.Equal(new[] { E(Ea, burned: true) }, Raise(floor, merged).Discarded);
    }

    [Fact]
    public void NewEntry_Unions()
    {
        var floor = Floor(5, 5, discarded: [E(Ea)]);
        var merged = Seen(6, 5, entries: [E(Ea), E(Ec)]);
        Assert.False(SeenFloor.Check(floor, merged).Flagged);
        Assert.Equal(new[] { E(Ea), E(Ec) }, Raise(floor, merged).Discarded);
    }

    [Fact]
    public void RetiredStampBack_RetiredBack()
    {
        var floor = Floor(5, 5, retired: [Ea]);
        var merged = Seen(6, 5, entries: [E(Ea)]);
        Assert.Equal(new[] { E(Ea) }, SeenFloor.Check(floor, merged).RetiredBack);
        var raised = Raise(floor, merged);
        Assert.Equal(new[] { Ea }, raised.Retired);
        Assert.Empty(raised.Discarded);
    }

    [Fact]
    public void RetiredDroppedFromT_NeverPruned()
    {
        var floor = Floor(5, 5, retired: [Ea]);
        var merged = Seen(6, 5);
        Assert.False(SeenFloor.Check(floor, merged).Flagged);
        Assert.Equal(new[] { Ea }, Raise(floor, merged).Retired);
    }

    [Fact]
    public void InMemoryCandidate_NotFloored()
    {
        var merged = Seen(5, 5, entries: [E(Ea)]);
        Assert.False(SeenFloor.Check(null, merged).Flagged);
        Assert.Empty(SeenFloor.Raise(null, merged, PersistedLineage.Empty).Discarded);
    }

    [Fact]
    public void WrittenFold_Floored()
    {
        var floor = Floor(5, 5);
        var merged = Seen(6, 5, entries: [E(Ea)]);
        Assert.False(SeenFloor.Check(floor, merged).Flagged);
        Assert.Equal(new[] { E(Ea) }, Raise(floor, merged).Discarded);
    }

    [Fact]
    public void OlderAndEntriesGone_Both()
    {
        var check = SeenFloor.Check(Floor(8, 8, discarded: [E(Ea)]), Seen(7, 8));
        Assert.Equal(Rollback.Older, check.Rollback);
        Assert.Equal(new[] { E(Ea) }, check.EntriesGone);
    }

    [Fact]
    public void Accept_TakesCurrentEntries_AndUnretiresThem()
    {
        var floor = Floor(5, 5, discarded: [E(Eb)], retired: [Ea]);
        var current = Seen(4, 3, entries: [E(Ea), E(Eb)]);
        var accepted = SeenFloor.Accept(floor, current, P(current));
        Assert.Equal(new[] { E(Ea), E(Eb) }, accepted.Discarded);
        Assert.Empty(accepted.Retired);
        Assert.Equal((W(4), V(3)), (accepted.Write, accepted.Version));
    }

    [Fact]
    public void Observe_TakesTheEarliestBurnOfTheVersion()
    {
        var version = V(10);
        var record = new RecordMetadata(new byte[16], W(10), RecordType.Value, version, "x", 0,
            [new BurnEntry(version, T2, null), new BurnEntry(version, T1, null), new BurnEntry(V(5), S(1), null)],
            null, null, null, []);
        Assert.Equal(T1, SeenFloor.Observe(record).Burn);
    }

    [Fact]
    public void LineageUnknown_NoR4_ListsUnchanged()
    {
        var floor = Floor(5, 5, discarded: [E(Ea)], retired: [Eb]);
        var merged = Seen(6, 5, unknown: true);
        var check = SeenFloor.Check(floor, merged);
        Assert.False(check.Flagged);
        var raised = Raise(floor, merged);
        Assert.Equal(new[] { E(Ea) }, raised.Discarded);
        Assert.Equal(new[] { Eb }, raised.Retired);
    }

    [Fact]
    public void Sudo_BothPlatforms()
    {
        Assert.Equal("'sudo tswap vault merge <a newer copy>'", SeenFloor.Sudo("vault merge <a newer copy>", false));
        Assert.Equal("'tswap vault merge <a newer copy>' (from an elevated command prompt)", SeenFloor.Sudo("vault merge <a newer copy>", true));
    }
}
