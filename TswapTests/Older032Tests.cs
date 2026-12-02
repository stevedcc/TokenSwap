using System.Text;
using TswapCore.Fields;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 2: <see cref="Older032"/>, the helpers for what tswap 0.3.2 does to a record, pinned: no
/// 0x0101 or 0x0103 code (both kept byte for byte), and its merges use the whole-list rule.
/// </summary>
public sealed class Older032Tests
{
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly byte[] OriginA = [.. Enumerable.Repeat((byte)0xA1, 16)];
    private static readonly byte[] OriginB = [.. Enumerable.Repeat((byte)0xB2, 16)];
    private static readonly byte[] Id = FilenameHasher.ComputeRecordId(RecordKeyDerivation.DeriveNamesKey(Key), "x");
    private static readonly DateTime Created = new(2025, 6, 1, 12, 0, 0, DateTimeKind.Utc);

    private static Stamp S(long ms, byte[]? origin = null) => new(new Hlc(ms, 0), origin ?? OriginA);

    private static readonly RecordExtension Fields = new(FieldsExtension.Type, FieldsCodec.Encode(new FieldSet(S(1_000), [])));
    private static readonly RecordExtension Kinds = new(0x0101, [1, 0x42]);
    private static readonly RecordExtension Unknown = new(0x7777, [7, 7]);

    private static RecordExtension Lineage(Stamp asOf) =>
        new(ValueLineageCodec.Type, ValueLineageCodec.Encode(new ValueLineage(asOf, Stamp.Zero, [], [], Stamp.Zero, [])));

    private static SecretRecord Record(Stamp version, string value, IReadOnlyList<RecordExtension> extensions) =>
        RecordMerge.Normalize(new SecretRecord(Id, version, RecordType.Value, version, "x", 1, Encoding.UTF8.GetBytes(value), [])
        {
            Extensions = extensions,
            Sealed = new Dictionary<Stamp, byte[]> { [version] = [.. Enumerable.Repeat((byte)version.Hlc.PhysicalMs, 40)] },
        });

    private static void AssertBytes(IReadOnlyList<RecordExtension> expected, IReadOnlyList<RecordExtension> actual) =>
        Assert.True(expected.SequenceEqual(actual), "the extension list changed");

    [Fact]
    public void ValueWrite_OverALiveRecord_MovesTheVersion_KeepsTheListByteIdentical()
    {
        IReadOnlyList<RecordExtension> list = [Fields, Kinds, Lineage(S(1_000)), Unknown];
        var state = Record(S(1_000), "v1", list);

        var written = Older032.ValueWrite(state, Id, "x", "v2"u8.ToArray(), S(2_000), Created);

        Assert.Equal(S(2_000), written.Version);
        Assert.Equal(S(2_000), written.Write);
        Assert.Equal(S(1_000), written.Previous!.Version);
        AssertBytes(list, written.Extensions);
        Assert.Equal(S(1_000), ValueLineageCodec.Read(written.Extensions).Lineage!.AsOf); // stale now
    }

    [Fact]
    public void ValueWrite_OverATombstoneCarryingALineage_AFreshFields_TheLineageKept()
    {
        var lineage = Lineage(S(1_000));
        var tombstone = RecordMerge.Normalize(new SecretRecord(Id, S(1_500), RecordType.Tombstone, S(1_500), "x", 1, [], [])
        {
            Extensions = [Unknown, lineage],
        });

        var written = Older032.ValueWrite(tombstone, Id, "x", "new"u8.ToArray(), S(2_000), Created);

        Assert.Null(written.Previous);
        Assert.Equal(S(2_000), FieldsCodec.TryGet(written.Extensions)!.Since);
        Assert.Contains(lineage, written.Extensions);
        Assert.Contains(Unknown, written.Extensions);
    }

    [Fact]
    public void Delete_DropsFieldsOnly_KindsAndTheLineageByteIdentical()
    {
        var state = Record(S(1_000), "v1", [Fields, Kinds, Lineage(S(1_000)), Unknown]);

        var deleted = Older032.Delete(state, S(3_000));

        Assert.Equal(RecordType.Tombstone, deleted.Type);
        Assert.Equal(S(3_000), deleted.Write);
        AssertBytes([Kinds, Lineage(S(1_000)), Unknown], deleted.Extensions);
    }

    [Fact]
    public void Burn_KeepsTheExtensionsByteIdentical()
    {
        IReadOnlyList<RecordExtension> list = [Fields, Kinds, Lineage(S(1_000)), Unknown];

        var burned = Older032.Burn(Record(S(1_000), "v1", list), S(2_500), "seen");

        Assert.Equal(RecordType.Burned, burned.Type);
        Assert.Equal(S(2_500), burned.Write);
        AssertBytes(list, burned.Extensions);
    }

    [Fact]
    public void MergeAll_AndMergeAllMetadata_OfTwoConcurrentRotations_TakeTheLargerWriteStampsList_SetNothingAside()
    {
        var baseRecord = Record(S(1_000), "v0", [Lineage(S(1_000))]);
        var a = Older032.ValueWrite(baseRecord, Id, "x", "a"u8.ToArray(), S(2_000), Created);
        a = a with { Sealed = new Dictionary<Stamp, byte[]>(a.Sealed!) { [a.Version] = [.. Enumerable.Repeat((byte)0xAA, 40)] } };
        var b = Older032.ValueWrite(baseRecord, Id, "x", "b"u8.ToArray(), S(2_100, OriginB), Created);
        b = b with { Sealed = new Dictionary<Stamp, byte[]>(b.Sealed!) { [b.Version] = [.. Enumerable.Repeat((byte)0xBB, 40)] } };
        // A burns its value after B's rotation: A has the larger write stamp, B the larger version.
        a = Older032.Burn(a, S(3_000), "seen") with { Extensions = [Lineage(S(2_000)), Unknown] };

        foreach (var inputs in new[] { new[] { a, b }, [b, a] })
        {
            var full = Older032.MergeAll(inputs);
            var meta = Older032.MergeAllMetadata([.. inputs.Select(r => (new RecordMetadata(r.RecordId, r.Write, r.Type, r.Version, r.Name,
                r.CreatedMs, r.Burns, r.Fingerprints, r.Previous?.Version, r.Previous?.Fingerprints, r.Extensions), r.Sealed!))]);

            Assert.Equal("b"u8.ToArray(), full.Value);
            AssertBytes(a.Extensions, full.Extensions);
            AssertBytes(a.Extensions, meta.Metadata.Extensions);
            Assert.Empty(ValueLineageCodec.Read(full.Extensions).Lineage!.Discarded);
        }
    }
}
