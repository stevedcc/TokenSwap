using System.Buffers.Binary;
using System.Text;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 1: the <c>ValueLineage</c> record extension (<c>0x0103</c>): its strict format 1 layout,
/// <c>Encode</c>'s bounds, <c>Read</c>'s newer-format and damage outcomes, <c>With</c> and <c>ForcesFormatThree</c>.
/// Lineages are compared by their <c>Encode</c> bytes, never with <c>Assert.Equal</c> on the records.
/// </summary>
public sealed class ValueLineageCodecTests
{
    private const int StampSize = 28;
    private const int HeaderSize = 88;
    private const int FingerprintEntrySize = 29;

    private static readonly byte[] OriginA = [.. Enumerable.Repeat((byte)0xA1, 16)];
    private static readonly byte[] OriginB = [.. Enumerable.Repeat((byte)0xB2, 16)];

    private static Stamp S(long ms, byte[]? origin = null) => new(new Hlc(ms, 0), origin ?? OriginA);

    /// <summary>A section of <paramref name="length"/> marker bytes (inert: never a real ciphertext).</summary>
    private static byte[] Section(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i * 7 + 3))];

    private static FingerprintSet Set(int count) => new(SecretVariants.CurrentSetVersion,
        [.. Enumerable.Range(0, count).Select(i => new FingerprintEntry((VariantKind)i, 10 + i, 0x0102030405060708UL + (ulong)i,
            [.. Enumerable.Repeat((byte)(0x40 + i), FingerprintEntry.HmacLength)]))]);

    private static Acknowledgement[] Acks(int count, string? firstLabel = null) =>
        [.. Enumerable.Range(0, count).Select(i => new Acknowledgement(S(5000 + i), i == 0 ? firstLabel : null))];

    private static DiscardedValue Entry(Stamp version, DiscardedBurn? burn = null, IReadOnlyList<Acknowledgement>? acks = null,
        FingerprintSet? set = null, byte[]? section = null) =>
        new(version, burn, acks ?? [], set, section ?? Section(40));

    private static ValueLineage Lineage(IReadOnlyList<Stamp>? superseded = null, IReadOnlyList<Stamp>? retired = null,
        IReadOnlyList<DiscardedValue>? discarded = null) =>
        new(S(9000), S(1000), superseded ?? [], retired ?? [], Stamp.Zero, discarded ?? []);

    /// <summary>The first row's lineage: each part filled.</summary>
    private static ValueLineage Full() => new(S(9000, OriginB), S(1000), [S(2000), S(2500)], [S(3000)], S(1500),
    [
        Entry(S(4000), new DiscardedBurn(S(4100), "leaked in a log"), [], Set(12), Section(60)),
        Entry(S(4500, OriginB), null, Acks(8, "ops-team"), null, Section(28)),
    ]);

    private static string Many(char c, int count) => new(c, count);

    // ── round trip and layout ───────────────────────────────────────────────────────

    [Fact]
    public void Full_RoundTrips_AndIsLaidOutFieldByField()
    {
        var lineage = Full();
        var bytes = ValueLineageCodec.Encode(lineage);

        Assert.Equal(bytes, ValueLineageCodec.Encode(ValueLineageCodec.Decode(bytes)));

        var o = 0;
        Assert.Equal(1, bytes[o++]);
        AssertStamp(bytes, ref o, S(9000, OriginB));
        AssertStamp(bytes, ref o, S(1000));
        Assert.Equal(2, bytes[o++]);
        AssertStamp(bytes, ref o, S(2000));
        AssertStamp(bytes, ref o, S(2500));
        Assert.Equal(1, bytes[o++]);
        AssertStamp(bytes, ref o, S(3000));
        AssertStamp(bytes, ref o, S(1500));
        Assert.Equal(2, bytes[o++]);

        // Entry 1: burned with a reason, a set of 12, a 60-byte section.
        AssertStamp(bytes, ref o, S(4000));
        Assert.Equal(0x01, bytes[o++]);
        Assert.Equal(0, bytes[o++]);
        AssertStamp(bytes, ref o, S(4100));
        var reason = Encoding.UTF8.GetBytes("leaked in a log");
        Assert.Equal(reason.Length, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(o, 2)));
        o += 2;
        Assert.Equal(reason, bytes[o..(o + reason.Length)]);
        o += reason.Length;
        Assert.Equal(1, bytes[o++]);
        Assert.Equal(SecretVariants.CurrentSetVersion, bytes[o++]);
        Assert.Equal(12, bytes[o++]);
        var set = Set(12);
        foreach (var fp in set.Entries)
        {
            Assert.Equal((byte)fp.Kind, bytes[o++]);
            Assert.Equal((uint)fp.Length, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(o, 4)));
            o += 4;
            Assert.Equal(fp.RollingHash, BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(o, 8)));
            o += 8;
            Assert.Equal(fp.Hmac, bytes[o..(o + FingerprintEntry.HmacLength)]);
            o += FingerprintEntry.HmacLength;
        }
        Assert.Equal(60u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(o, 4)));
        o += 4;
        Assert.Equal(Section(60), bytes[o..(o + 60)]);
        o += 60;

        // Entry 2: not burned, 8 acknowledgements (the first labelled), no set, a 28-byte section.
        AssertStamp(bytes, ref o, S(4500, OriginB));
        Assert.Equal(0, bytes[o++]);
        Assert.Equal(8, bytes[o++]);
        for (var i = 0; i < 8; i++)
        {
            AssertStamp(bytes, ref o, S(5000 + i));
            if (i == 0)
            {
                Assert.Equal(8, bytes[o++]);
                Assert.Equal("ops-team"u8.ToArray(), bytes[o..(o + 8)]);
                o += 8;
            }
            else
                Assert.Equal(0, bytes[o++]);
        }
        Assert.Equal(0, bytes[o++]);
        Assert.Equal(28u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(o, 4)));
        o += 4;
        Assert.Equal(Section(28), bytes[o..(o + 28)]);
        o += 28;

        Assert.Equal(bytes.Length, o);

        var decoded = ValueLineageCodec.Decode(bytes);
        Assert.Equal("leaked in a log", decoded.Discarded[0].Burn!.Reason);
        Assert.Equal("ops-team", decoded.Discarded[1].Acknowledgements[0].By);
        Assert.Null(decoded.Discarded[1].Acknowledgements[1].By);
        Assert.Null(decoded.Discarded[1].Burn);
        Assert.Null(decoded.Discarded[1].Fingerprints);
        Assert.Equal(Set(12), decoded.Discarded[0].Fingerprints);
    }

    [Fact]
    public void ABurnWithoutAReason_IsStoredAsNone()
    {
        var bytes = ValueLineageCodec.Encode(Lineage(discarded: [Entry(S(4000), new DiscardedBurn(S(4100), null))]));
        Assert.Equal(0xFFFF, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(HeaderSize + StampSize + 2 + StampSize, 2)));
        var decoded = ValueLineageCodec.Decode(bytes);
        Assert.Equal(S(4100), decoded.Discarded[0].Burn!.Stamp);
        Assert.Null(decoded.Discarded[0].Burn!.Reason);
    }

    [Fact]
    public void None_IsNone_AndALineageWithAnyPart_IsNot()
    {
        Assert.True(ValueLineage.None.IsNone);
        Assert.True(new ValueLineage(Stamp.Zero, Stamp.Zero, [], [], Stamp.Zero, []).IsNone);
        Assert.False((ValueLineage.None with { AsOf = S(1) }).IsNone);
        Assert.False((ValueLineage.None with { ExactFrom = S(1) }).IsNone);
        Assert.False((ValueLineage.None with { Forgotten = S(1) }).IsNone);
        Assert.False((ValueLineage.None with { Superseded = [S(1)] }).IsNone);
        Assert.False((ValueLineage.None with { Retired = [S(1)] }).IsNone);
        Assert.False((ValueLineage.None with { Discarded = [Entry(S(1))] }).IsNone);
    }

    // ── Encode's bounds ─────────────────────────────────────────────────────────────

    public static TheoryData<string> OutOfBounds() =>
    [
        "256 entries", "65 superseded", "65 retired", "9 acknowledgements", "256-byte label", "65,535-byte reason",
        "empty label", "1-byte section", "27-byte section",
        "15-byte HMAC", "256 set entries", "negative fingerprint length",
    ];

    private static ValueLineage OutOfBoundsLineage(string which) => which switch
    {
        "256 entries" => Lineage(discarded: [.. Enumerable.Range(1, 256).Select(i => Entry(S(i), section: Section(0)))]),
        "65 superseded" => Lineage(superseded: [.. Enumerable.Range(1, 65).Select(i => S(i))]),
        "65 retired" => Lineage(retired: [.. Enumerable.Range(1, 65).Select(i => S(i))]),
        "9 acknowledgements" => Lineage(discarded: [Entry(S(4000), acks: Acks(9))]),
        "256-byte label" => Lineage(discarded: [Entry(S(4000), acks: Acks(1, Many('a', 256)))]),
        "65,535-byte reason" => Lineage(discarded: [Entry(S(4000), new DiscardedBurn(S(4100), Many('r', 65_535)))]),
        "empty label" => Lineage(discarded: [Entry(S(4000), acks: Acks(1, ""))]),
        "1-byte section" => Lineage(discarded: [Entry(S(4000), section: Section(1))]),
        "27-byte section" => Lineage(discarded: [Entry(S(4000), section: Section(27))]),
        "15-byte HMAC" => Lineage(discarded: [Entry(S(4000), set: Set(12) with
            { Entries = [.. Set(12).Entries.Select((e, i) => i == 3 ? e with { Hmac = new byte[15] } : e)] })]),
        "256 set entries" => Lineage(discarded: [Entry(S(4000), set: new FingerprintSet(SecretVariants.CurrentSetVersion,
            [.. Enumerable.Repeat(Set(1).Entries[0], 256)]))]),
        "negative fingerprint length" => Lineage(discarded: [Entry(S(4000), set: Set(12) with
            { Entries = [.. Set(12).Entries.Select((e, i) => i == 5 ? e with { Length = -1 } : e)] })]),
        _ => throw new ArgumentOutOfRangeException(nameof(which)),
    };

    [Theory]
    [MemberData(nameof(OutOfBounds))]
    public void Encode_PastTheLayoutsBounds_Throws(string which) =>
        Assert.Throws<ArgumentException>(() => ValueLineageCodec.Encode(OutOfBoundsLineage(which)));

    [Theory]
    [InlineData("65 superseded", "lineage")]
    [InlineData("65 retired", "lineage")]
    [InlineData("superseded descending", "lineage")]
    [InlineData("retired duplicate", "lineage")]
    [InlineData("entries descending", "lineage")]
    [InlineData("acknowledgements descending", "entry")]
    [InlineData("acknowledgements duplicate", "entry")]
    public void Encode_NamesTheParameterThatHoldsTheBadList(string which, string paramName)
    {
        var lineage = which.StartsWith("65 ", StringComparison.Ordinal) ? OutOfBoundsLineage(which) : DisorderedLineage(which);
        Assert.Equal(paramName, Assert.Throws<ArgumentException>(() => ValueLineageCodec.Encode(lineage)).ParamName);
    }

    [Fact]
    public void Encode_AtTheBounds_RoundTrips()
    {
        // A label of 255 bytes: 127 two-byte 'é' (254 bytes) plus one 'a'.
        var label = Many('é', 127) + "a";
        var reason = Many('é', 32_767);
        Assert.Equal(255, Encoding.UTF8.GetByteCount(label));
        Assert.Equal(65_534, Encoding.UTF8.GetByteCount(reason));
        var lineage = Lineage(
            superseded: [.. Enumerable.Range(1, 64).Select(i => S(i))],
            retired: [.. Enumerable.Range(100, 64).Select(i => S(i))],
            discarded: [.. Enumerable.Range(1, 254).Select(i => Entry(S(10_000 + i), section: Section(0))),
                Entry(S(20_000), new DiscardedBurn(S(20_001), reason), Acks(8, label))]);
        var bytes = ValueLineageCodec.Encode(lineage);
        var decoded = ValueLineageCodec.Decode(bytes);
        Assert.Equal(bytes, ValueLineageCodec.Encode(decoded));
        Assert.Equal(255, decoded.Discarded.Count);
        Assert.Equal(label, decoded.Discarded[^1].Acknowledgements[0].By);
        Assert.Equal(reason, decoded.Discarded[^1].Burn!.Reason);
    }

    [Fact]
    public void Encode_AnEmptySection_IsSectionLengthZero()
    {
        var bytes = ValueLineageCodec.Encode(Lineage(discarded: [Entry(S(4000), section: [])]));
        // version 28, flags 1, ackCount 1, hasFingerprints 1, then sectionLength.
        Assert.Equal(HeaderSize + StampSize + 3 + 4, bytes.Length);
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(bytes.Length - 4, 4)));
        Assert.Empty(ValueLineageCodec.Decode(bytes).Discarded[0].Section);
    }

    public static TheoryData<string> Disordered() =>
    [
        "superseded descending", "superseded duplicate", "retired descending", "retired duplicate",
        "entries descending", "entries duplicate", "acknowledgements descending", "acknowledgements duplicate",
    ];

    private static ValueLineage DisorderedLineage(string which) => which switch
    {
        "superseded descending" => Lineage(superseded: [S(2), S(1)]),
        "superseded duplicate" => Lineage(superseded: [S(1), S(1)]),
        "retired descending" => Lineage(retired: [S(2), S(1)]),
        "retired duplicate" => Lineage(retired: [S(1), S(1)]),
        "entries descending" => Lineage(discarded: [Entry(S(2)), Entry(S(1))]),
        "entries duplicate" => Lineage(discarded: [Entry(S(1)), Entry(S(1))]),
        "acknowledgements descending" => Lineage(discarded: [Entry(S(1), acks: [new(S(6), null), new(S(5), null)])]),
        "acknowledgements duplicate" => Lineage(discarded: [Entry(S(1), acks: [new(S(5), null), new(S(5), "x")])]),
        _ => throw new ArgumentOutOfRangeException(nameof(which)),
    };

    [Theory]
    [MemberData(nameof(Disordered))]
    public void Encode_ANonAscendingList_Throws_AndNeverSorts(string which) =>
        Assert.Throws<ArgumentException>(() => ValueLineageCodec.Encode(DisorderedLineage(which)));

    [Fact]
    public void Encode_ALoneSurrogate_Throws_NeverWritesAReplacementCharacter()
    {
        Assert.Throws<ArgumentException>(() => ValueLineageCodec.Encode(Lineage(discarded: [Entry(S(1), acks: Acks(1, "a\uD800b"))])));
        Assert.Throws<ArgumentException>(() =>
            ValueLineageCodec.Encode(Lineage(discarded: [Entry(S(1), new DiscardedBurn(S(2), "\uDC00"))])));
    }

    // ── Decode is strict ────────────────────────────────────────────────────────────

    [Fact]
    public void Decode_TruncatedAtEveryByte_IsMalformed()
    {
        var bytes = ValueLineageCodec.Encode(Full());
        for (var length = 0; length < bytes.Length; length++)
        {
            var ex = Assert.Throws<TswapException>(() => ValueLineageCodec.Decode(bytes[..length]));
            Assert.StartsWith("Malformed value lineage: ", ex.Message);
        }
    }

    /// <summary>Offsets in <see cref="Full"/>'s encoding.</summary>
    private const int SupersededCountAt = 1 + 2 * StampSize;
    private const int RetiredCountAt = SupersededCountAt + 1 + 2 * StampSize;
    private const int Entry1At = HeaderSize + 3 * StampSize;
    private const int Entry1FlagsAt = Entry1At + StampSize;
    private const int Entry1HasFingerprintsAt = Entry1FlagsAt + 2 + StampSize + 2 + 15;
    private const int Entry1SectionLengthAt = Entry1HasFingerprintsAt + 1 + 2 + 12 * FingerprintEntrySize;
    private const int Entry2At = Entry1SectionLengthAt + 4 + 60;
    private const int Entry2AckCountAt = Entry2At + StampSize + 1;

    private static void AssertMalformed(byte[] bytes)
    {
        var ex = Assert.Throws<TswapException>(() => ValueLineageCodec.Decode(bytes));
        Assert.StartsWith("Malformed value lineage: ", ex.Message);
    }

    private static byte[] Patched(Action<byte[]> patch)
    {
        var bytes = ValueLineageCodec.Encode(Full());
        patch(bytes);
        return bytes;
    }

    /// <summary>
    /// Full()'s encoding with the stamp list at <paramref name="countAt"/> (count, then stamps) given
    /// <paramref name="count"/> ascending stamps instead.
    /// </summary>
    private static byte[] WithStampCount(int countAt, int count)
    {
        var bytes = ValueLineageCodec.Encode(Full());
        var old = bytes[countAt];
        var list = new byte[1 + count * StampSize];
        list[0] = (byte)count;
        for (var i = 0; i < count; i++)
            SecretRecordCodec.WriteStamp(list, 1 + i * StampSize, S(100 + i));
        return [.. bytes[..countAt], .. list, .. bytes[(countAt + 1 + old * StampSize)..]];
    }

    [Fact]
    public void Decode_OverTheCountBounds_IsMalformed()
    {
        AssertMalformed(WithStampCount(SupersededCountAt, 65));
        AssertMalformed(WithStampCount(RetiredCountAt, 65));
        // An entry with 9 acknowledgements: entry 2's 8, plus one more (stamp after the last, no label).
        var bytes = ValueLineageCodec.Encode(Full());
        var extra = new byte[StampSize + 1];
        SecretRecordCodec.WriteStamp(extra, 0, S(6000));
        var ackEnd = Entry2AckCountAt + 1 + 8 * (StampSize + 1) + 8;
        byte[] nine = [.. bytes[..ackEnd], .. extra, .. bytes[ackEnd..]];
        nine[Entry2AckCountAt] = 9;
        AssertMalformed(nine);
    }

    [Fact]
    public void Decode_AtTheCountBounds_Decodes()
    {
        Assert.Equal(64, ValueLineageCodec.Decode(WithStampCount(SupersededCountAt, 64)).Superseded.Count);
        Assert.Equal(64, ValueLineageCodec.Decode(WithStampCount(RetiredCountAt, 64)).Retired.Count);
    }

    [Fact]
    public void Decode_ANonAscendingOrDuplicateStamp_InEachList_IsMalformed()
    {
        // Superseded: S(2000), S(2500) swapped, then made equal.
        AssertMalformed(Patched(b => SecretRecordCodec.WriteStamp(b, SupersededCountAt + 1, S(2600))));
        AssertMalformed(Patched(b => SecretRecordCodec.WriteStamp(b, SupersededCountAt + 1, S(2500))));
        // Retired: a two-stamp list, descending and duplicate.
        var retired = WithStampCount(RetiredCountAt, 2);
        SecretRecordCodec.WriteStamp(retired, RetiredCountAt + 1, S(200));
        AssertMalformed(retired);
        var retiredDuplicate = WithStampCount(RetiredCountAt, 2);
        SecretRecordCodec.WriteStamp(retiredDuplicate, RetiredCountAt + 1, S(101));
        AssertMalformed(retiredDuplicate);
        // Entries: the first entry's version after, then equal to, the second's.
        AssertMalformed(Patched(b => SecretRecordCodec.WriteStamp(b, Entry1At, S(4600, OriginB))));
        AssertMalformed(Patched(b => SecretRecordCodec.WriteStamp(b, Entry1At, S(4500, OriginB))));
        // Acknowledgements: entry 2's first ack stamp after, then equal to, its second's.
        AssertMalformed(Patched(b => SecretRecordCodec.WriteStamp(b, Entry2AckCountAt + 1, S(5002))));
        AssertMalformed(Patched(b => SecretRecordCodec.WriteStamp(b, Entry2AckCountAt + 1, S(5001))));
    }

    [Fact]
    public void Decode_ReservedFlagBits_AFingerprintFlagOf2_AShortSection_ATrailingByte_AreMalformed()
    {
        AssertMalformed(Patched(b => b[Entry1FlagsAt] = 0x03));
        // 0x02 alone, on the unburned entry 2: a reserved bit.
        AssertMalformed(Patched(b => b[Entry2At + StampSize] = 0x02));
        AssertMalformed(Patched(b => b[Entry1HasFingerprintsAt] = 2));
        var bytes = ValueLineageCodec.Encode(Lineage(discarded: [Entry(S(1), section: Section(28))]));
        byte[] shortSection = [.. bytes[..^28], .. Section(27)];
        BinaryPrimitives.WriteUInt32LittleEndian(shortSection.AsSpan(shortSection.Length - 27 - 4, 4), 27);
        AssertMalformed(shortSection);
        AssertMalformed([.. ValueLineageCodec.Encode(Full()), 0]);
        AssertMalformed([.. ValueLineageCodec.Encode(ValueLineage.None with { AsOf = S(1) }), 0]);
    }

    [Fact]
    public void Decode_ASectionLengthPastTheData_IsMalformed()
    {
        // The last entry's section (28 bytes, the data's end) given a length of 29.
        var bytes = Patched(b => BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(b.Length - 28 - 4, 4), 29));
        var ex = Assert.Throws<TswapException>(() => ValueLineageCodec.Decode(bytes));
        Assert.Equal("Malformed value lineage: truncated value section", ex.Message);
    }

    [Fact]
    public void Decode_BadUtf8_InALabelOrAReason_IsMalformed()
    {
        // The reason's first byte, then the label's first byte, made a lone continuation byte.
        AssertMalformed(Patched(b => b[Entry1FlagsAt + 2 + StampSize + 2] = 0x80));
        AssertMalformed(Patched(b => b[Entry2AckCountAt + 1 + StampSize + 1] = 0xFF));
    }

    [Fact]
    public void Decode_AnUnknownVariantKind_IsMalformed_WithTheSetsMessageInside()
    {
        var ex = Assert.Throws<TswapException>(() => ValueLineageCodec.Decode(Patched(b => b[Entry1HasFingerprintsAt + 3] = 200)));
        Assert.StartsWith("Malformed value lineage: a fingerprint set (Malformed record: unknown variant kind 200", ex.Message);
        Assert.StartsWith("Malformed record: unknown variant kind 200", Assert.IsType<TswapException>(ex.InnerException).Message);
    }

    [Fact]
    public void Decode_AFormatByteOtherThan1_IsMalformed()
    {
        AssertMalformed(Patched(b => b[0] = 0));
        AssertMalformed(Patched(b => b[0] = 2));
        AssertMalformed([]);
    }

    // ── Read ────────────────────────────────────────────────────────────────────────

    private static RecordExtension Ext(ushort type, params byte[] data) => new(type, data);

    private static RecordExtension Lineage0103(ValueLineage lineage) => new(ValueLineageCodec.Type, ValueLineageCodec.Encode(lineage));

    [Fact]
    public void Read_NoLineage_IsNullNotNewer()
    {
        Assert.Equal(new LineageRead(null, false), ValueLineageCodec.Read([]));
        Assert.Equal(new LineageRead(null, false), ValueLineageCodec.Read([Ext(0x0100, 1, 2), Ext(0x7777, 3)]));
    }

    [Fact]
    public void Read_Format1_Decodes()
    {
        var read = ValueLineageCodec.Read([Ext(0x0100, 1), Lineage0103(Full())]);
        Assert.False(read.NewerFormat);
        Assert.Equal(ValueLineageCodec.Encode(Full()), ValueLineageCodec.Encode(read.Lineage!));
    }

    [Theory]
    [InlineData(new byte[] { 2 })]
    [InlineData(new byte[] { 2, 0xFF, 0x00, 0x13 })]
    [InlineData(new byte[] { 0xFF, 1, 2, 3, 4, 5 })]
    public void Read_ANewerFormatByte_IsNewer_AndDecodesNothing(byte[] data) =>
        Assert.Equal(new LineageRead(null, true), ValueLineageCodec.Read([Ext(ValueLineageCodec.Type, data)]));

    [Fact]
    public void Read_TwoLineages_FormatZero_EmptyData_OrAFormat1ThatDoesntDecode_Throws()
    {
        var one = Lineage0103(Full());
        foreach (var list in new IReadOnlyList<RecordExtension>[]
                 {
                     [one, one],
                     [one, Ext(ValueLineageCodec.Type, 2)],
                     [Ext(ValueLineageCodec.Type, 0)],
                     [Ext(ValueLineageCodec.Type)],
                     [Ext(ValueLineageCodec.Type, 1, 2, 3)],
                 })
        {
            var ex = Assert.Throws<TswapException>(() => ValueLineageCodec.Read(list));
            Assert.StartsWith("Malformed value lineage: ", ex.Message);
        }
    }

    // ── EncodedEntryLength ──────────────────────────────────────────────────────────

    /// <summary>The layout's field sum for one entry, computed here independently of the codec.</summary>
    private static int FieldSum(DiscardedValue entry)
    {
        var sum = StampSize + 1 + 1;
        foreach (var ack in entry.Acknowledgements)
            sum += StampSize + 1 + (ack.By is null ? 0 : Encoding.UTF8.GetByteCount(ack.By));
        if (entry.Burn is { } burn)
            sum += StampSize + 2 + (burn.Reason is null ? 0 : Encoding.UTF8.GetByteCount(burn.Reason));
        sum += 1 + (entry.Fingerprints is { } set ? 2 + FingerprintEntrySize * set.Entries.Count : 0);
        return sum + 4 + entry.Section.Length;
    }

    [Fact]
    public void EncodedEntryLength_IsTheLayoutsFieldSum_AndSumsToEncodesLength()
    {
        var full = Full();
        foreach (var entry in full.Discarded)
            Assert.Equal(FieldSum(entry), ValueLineageCodec.EncodedEntryLength(entry));
        Assert.Equal(StampSize + 2 + StampSize + 2 + 15 + 1 + 2 + 12 * FingerprintEntrySize + 4 + 60,
            ValueLineageCodec.EncodedEntryLength(full.Discarded[0]));
        Assert.Equal(StampSize + 2 + 8 * (StampSize + 1) + 8 + 1 + 4 + 28, ValueLineageCodec.EncodedEntryLength(full.Discarded[1]));
        Assert.Equal(HeaderSize + StampSize * (full.Superseded.Count + full.Retired.Count) + full.Discarded.Sum(ValueLineageCodec.EncodedEntryLength),
            ValueLineageCodec.Encode(full).Length);

        var maximal = Entry(S(1), new DiscardedBurn(S(2), Many('r', 65_534)), Acks(1, Many('l', 255)), Set(12), Section(28));
        Assert.Equal(FieldSum(maximal), ValueLineageCodec.EncodedEntryLength(maximal));
        Assert.Equal(StampSize + 2 + (StampSize + 1 + 255) + (StampSize + 2 + 65_534) + 1 + 2 + 12 * FingerprintEntrySize + 4 + 28,
            ValueLineageCodec.EncodedEntryLength(maximal));
        var lineage = Lineage(discarded: [maximal]);
        Assert.Equal(HeaderSize + ValueLineageCodec.EncodedEntryLength(maximal), ValueLineageCodec.Encode(lineage).Length);
    }

    // ── With ────────────────────────────────────────────────────────────────────────

    [Fact]
    public void With_ReplacesInPlace_AppendsWhenAbsent_KeepsTheOthersByteIdentical()
    {
        var fields = Ext(0x0100, 1, 2, 3);
        var kinds = Ext(0x0101, 4, 5);
        var unknown = Ext(0x7777, 6);
        var full = ValueLineageCodec.Encode(Full());

        var appended = ValueLineageCodec.With([fields, kinds, unknown], Full());
        Assert.Equal(new ushort[] { 0x0100, 0x0101, 0x7777, ValueLineageCodec.Type }, appended.Select(e => e.Type));
        Assert.Same(fields, appended[0]);
        Assert.Same(kinds, appended[1]);
        Assert.Same(unknown, appended[2]);
        Assert.Equal(full, appended[3].Data);

        var other = Lineage(superseded: [S(1)]);
        var replaced = ValueLineageCodec.With([fields, Lineage0103(other), kinds, unknown], Full());
        Assert.Equal(new ushort[] { 0x0100, ValueLineageCodec.Type, 0x0101, 0x7777 }, replaced.Select(e => e.Type));
        Assert.Equal(full, replaced[1].Data);
        Assert.Equal(new byte[] { 1, 2, 3 }, replaced[0].Data);
        Assert.Equal(new byte[] { 4, 5 }, replaced[2].Data);
        Assert.Equal(new byte[] { 6 }, replaced[3].Data);

        IReadOnlyList<RecordExtension> unchanged = [fields, Lineage0103(Full()), unknown];
        Assert.Same(unchanged, ValueLineageCodec.With(unchanged, Full()));
        IReadOnlyList<RecordExtension> none = [fields, kinds];
        Assert.Same(none, ValueLineageCodec.With(none, null));
        Assert.Same(none, ValueLineageCodec.With(none, ValueLineage.None));
    }

    [Fact]
    public void With_NullOrIsNone_RemovesTheLineage()
    {
        var fields = Ext(0x0100, 1);
        var unknown = Ext(0x7777, 2);
        IReadOnlyList<RecordExtension> list = [fields, Lineage0103(Full()), unknown];
        Assert.Equal(new ushort[] { 0x0100, 0x7777 }, ValueLineageCodec.With(list, ValueLineage.None).Select(e => e.Type));
        Assert.Equal(new ushort[] { 0x0100, 0x7777 }, ValueLineageCodec.With(list, null).Select(e => e.Type));
        Assert.Same(fields, ValueLineageCodec.With(list, null)[0]);
    }

    [Fact]
    public void With_TwoLineages_Throws()
    {
        IReadOnlyList<RecordExtension> list = [Lineage0103(Full()), Ext(0x0100, 1), Lineage0103(Full())];
        foreach (var lineage in new[] { Full(), null })
        {
            var ex = Assert.Throws<TswapException>(() => ValueLineageCodec.With(list, lineage));
            Assert.StartsWith("Malformed value lineage: ", ex.Message);
        }
    }

    /// <summary>A single malformed <c>0x0103</c>: format 0, empty data, a format 1 that doesn't decode.</summary>
    public static TheoryData<byte[]> SingleMalformed() => [[0, 1, 2], [], [1, 2, 3]];

    [Theory]
    [MemberData(nameof(SingleMalformed))]
    public void With_AndForcesFormatThree_OnASingleMalformedLineage_Throw(byte[] data)
    {
        IReadOnlyList<RecordExtension> list = [Ext(0x0100, 1), Ext(ValueLineageCodec.Type, data)];
        foreach (var lineage in new[] { Full(), null })
            Assert.StartsWith("Malformed value lineage: ",
                Assert.Throws<TswapException>(() => ValueLineageCodec.With(list, lineage)).Message);
        Assert.StartsWith("Malformed value lineage: ",
            Assert.Throws<TswapException>(() => ValueLineageCodec.ForcesFormatThree(list)).Message);
    }

    [Fact]
    public void With_ANewerFormatLineage_ReturnsTheSameList()
    {
        IReadOnlyList<RecordExtension> list = [Ext(0x0100, 1), Ext(ValueLineageCodec.Type, 2, 9, 9, 9), Ext(0x7777, 3)];
        foreach (var lineage in new[] { null, ValueLineage.None, Full() })
        {
            var result = ValueLineageCodec.With(list, lineage);
            Assert.Same(list, result);
            Assert.Equal(new byte[] { 2, 9, 9, 9 }, result[1].Data);
        }
    }

    // ── ForcesFormatThree ───────────────────────────────────────────────────────────

    [Fact]
    public void ForcesFormatThree_EntriesOrRetired_ButNotSupersededAlone_NorANewerFormat()
    {
        Assert.False(ValueLineageCodec.ForcesFormatThree([Ext(ValueLineageCodec.Type, 2, 1, 1)]));
        Assert.False(ValueLineageCodec.ForcesFormatThree([]));
        Assert.False(ValueLineageCodec.ForcesFormatThree([Lineage0103(Lineage(superseded: [S(1)]))]));
        Assert.True(ValueLineageCodec.ForcesFormatThree([Lineage0103(Lineage(retired: [S(1)]))]));
        Assert.True(ValueLineageCodec.ForcesFormatThree([Lineage0103(Lineage(discarded: [Entry(S(1))]))]));
    }

    // ── helpers ─────────────────────────────────────────────────────────────────────

    private static void AssertStamp(byte[] bytes, ref int offset, Stamp expected)
    {
        Assert.Equal(expected, SecretRecordCodec.ReadStamp(bytes, offset));
        offset += StampSize;
    }
}
