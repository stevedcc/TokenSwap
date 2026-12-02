using System.Buffers.Binary;
using System.Text;
using TswapCore.Fingerprints;

namespace TswapCore.Keyring;

/// <summary>Brief T60 (#312): a person's acknowledgement of a value a merge set aside, with the optional <c>--by</c> label.</summary>
public sealed record Acknowledgement(Stamp Stamp, string? By);

/// <summary>Brief T60 (#312): the burn of a value a merge set aside: its stamp and optional reason.</summary>
public sealed record DiscardedBurn(Stamp Stamp, string? Reason);

/// <summary>
/// Brief T60 (#312): one value a merge set aside (an entry): its version stamp, its burn, the acknowledgements, its
/// fingerprint set when known and its sealed value section, copied byte for byte. An empty <see cref="Section"/> is an
/// unsealed entry (ruling R1): its plaintext is held in memory until the next write seals it.
/// <para>
/// Equality is by reference for <see cref="Acknowledgements"/> and <see cref="Section"/>, so never compare entries with
/// <c>Equals</c> or use one as a key, in a set, or in <c>Distinct</c>, <c>Contains</c> or <c>IndexOf</c>: "the same
/// entry" compares <see cref="Version"/> stamps.
/// </para>
/// </summary>
public sealed record DiscardedValue(Stamp Version, DiscardedBurn? Burn,
    IReadOnlyList<Acknowledgement> Acknowledgements, FingerprintSet? Fingerprints, byte[] Section);

/// <summary>
/// Brief T60 (#312): a record's value lineage (extension <c>0x0103</c>, <see cref="ValueLineageCodec"/>): the version
/// the lineage is exact for (<see cref="AsOf"/>) and since when (<see cref="ExactFrom"/>), the versions a write knowingly
/// replaced (<see cref="Superseded"/>) or a person dropped (<see cref="Retired"/>), the stamp below which versions are
/// forgotten, and the values a merge set aside (<see cref="Discarded"/>). Every list is strictly ascending.
/// <para>
/// Equality is by reference for the lists, so never compare lineages with <c>Equals</c> or use one as a key or set
/// member: "the same lineage" compares <see cref="ValueLineageCodec.Encode"/> bytes.
/// </para>
/// </summary>
public sealed record ValueLineage(Stamp AsOf, Stamp ExactFrom, IReadOnlyList<Stamp> Superseded,
    IReadOnlyList<Stamp> Retired, Stamp Forgotten, IReadOnlyList<DiscardedValue> Discarded)
{
    /// <summary>The lineage that behaves exactly as no extension: every stamp <see cref="Stamp.Zero"/>, every list empty.</summary>
    public static ValueLineage None { get; } = new(Stamp.Zero, Stamp.Zero, [], [], Stamp.Zero, []);

    /// <summary>Ruling R7: whether this lineage has <see cref="None"/>'s shape, which a write leaves out.</summary>
    public bool IsNone => AsOf.Equals(Stamp.Zero) && ExactFrom.Equals(Stamp.Zero) && Forgotten.Equals(Stamp.Zero)
        && Superseded.Count == 0 && Retired.Count == 0 && Discarded.Count == 0;
}

/// <summary>
/// Brief T60 (#312): what <see cref="ValueLineageCodec.Read"/> found in one record's extension list: the format 1
/// lineage, or none; <see cref="NewerFormat"/> when its <c>0x0103</c> has a format byte this build doesn't know.
/// </summary>
public readonly record struct LineageRead(ValueLineage? Lineage, bool NewerFormat);

/// <summary>
/// Brief T60 (#312), Task 1: encodes and decodes the <see cref="ValueLineage"/> extension (type <c>0x0103</c>,
/// <see cref="Fields.FieldsExtension"/>'s registry). Little-endian, stamps as <see cref="SecretRecordCodec.WriteStamp"/>
/// writes them (28 bytes):
/// <code>
/// format            1   = 1
/// asOf              28
/// exactFrom         28
/// supersededCount   1   0..64, then that many stamps, strictly ascending
/// retiredCount      1   0..64, then that many stamps, strictly ascending
/// forgotten         28
/// discardedCount    1   0..255 (ruling R6), then per entry, strictly ascending by version:
///   version         28
///   flags           1   0x01 burned (ruling R4); other bits zero
///   ackCount        1   0..8, then per acknowledgement, strictly ascending by stamp:
///     stamp         28
///     byLength      1   0..255 UTF-8 bytes (ruling R5), then the label (strict UTF-8; 0: no label)
///   [burned]        28  the burn's stamp, then reasonLength 2 (0xFFFF: none) + UTF-8 reason; present iff flags 0x01
///   hasFingerprints 1   0 or 1; then the set as format 3 metadata stores it (SecretRecordCodec.WriteFingerprintSet)
///   sectionLength   4   then the section: nonce 12 | tag 16 | ciphertext (0: unsealed, ruling R1)
/// </code>
/// <para>
/// <b>Decoding is strict, and must stay so</b> (as <see cref="SecretRecordCodec"/>'s length checks: do not optimise
/// these checks away): every length within the data, counts within bounds, strictly ascending lists, zero reserved flag
/// bits, <c>hasFingerprints</c> 0 or 1, a section of 0 or at least 28 bytes, no trailing bytes. So any future flag or
/// entry field must bump the format byte (a format above 1, which <see cref="Read"/> reports as
/// <see cref="LineageRead.NewerFormat"/> and leaves alone); a field added without a bump makes records unreadable here
/// (fail closed), not "newer".
/// </para>
/// <para>
/// A <c>sectionLength</c> of 0 decodes because <see cref="Decode"/> also reads in-memory lists: a merged record's
/// unsealed entries (ruling R1) are encoded with 0, and its extension list is read again when it is merged with its
/// inputs. A file holding 0 is refused by the merge rule (R1), which every load path runs, even for a record with no
/// copies.
/// </para>
/// </summary>
public static class ValueLineageCodec
{
    /// <summary>The extension type.</summary>
    public const ushort Type = 0x0103;

    /// <summary>The most superseded, and the most retired, stamps a lineage holds (a decode rule too).</summary>
    public const int MaxStamps = 64;

    /// <summary>The most entries a write stores (a write cap, brief Task 3; the layout decodes up to 255, ruling R6).</summary>
    public const int MaxEntries = 64;

    /// <summary>
    /// The total encoded size of a record's entries, sealed (brief Task 3: the sum of <see cref="EncodedEntryLength"/>
    /// over them, the lineage header not counted): 256 KiB, so one value of the longest length a person can ingest fits.
    /// A write cap, not a decode rule.
    /// </summary>
    public const int MaxEntryBytes = 262_144;

    /// <summary>The most acknowledgements one entry holds (a decode rule too).</summary>
    public const int MaxAcknowledgements = 8;

    private const byte Format = 1;
    private const byte BurnedFlag = 0x01;
    private const int StampSize = SecretRecordCodec.StampSize;
    private const int FingerprintEntrySize = SecretRecordCodec.FingerprintEntrySize;
    internal const int SectionOverhead = SecretRecordCodec.SectionOverhead; // AES-GCM nonce + tag
    private const int MaxEntriesInLayout = byte.MaxValue;
    private const int MaxLabelBytes = byte.MaxValue;
    private const ushort NoReason = 0xFFFF;
    private const int MaxReasonBytes = NoReason - 1;

    // format, asOf, exactFrom, supersededCount, retiredCount, forgotten, discardedCount.
    private const int HeaderSize = 1 + StampSize + StampSize + 1 + 1 + StampSize + 1;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// The bytes <see cref="Encode"/> writes for <paramref name="entry"/>, every field of the layout: version, flags,
    /// <c>ackCount</c>, each acknowledgement with its label, the burn with its reason, <c>hasFingerprints</c> with the
    /// set, <c>sectionLength</c> with the section. <see cref="Encode"/> sizes each entry with it and checks what it wrote
    /// against it. Throws <see cref="ArgumentException"/> for a label or reason that isn't valid UTF-16.
    /// </summary>
    internal static int EncodedEntryLength(DiscardedValue entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        long length = StampSize + 1 + 1;
        foreach (var ack in entry.Acknowledgements)
            length += StampSize + 1 + (ack.By is null ? 0 : Utf8Length(ack.By, "label"));
        if (entry.Burn is { } burn)
            length += StampSize + 2 + (burn.Reason is null ? 0 : Utf8Length(burn.Reason, "reason"));
        length += 1 + (entry.Fingerprints is { } set ? 2L + (long)set.Entries.Count * FingerprintEntrySize : 0);
        length += 4L + entry.Section.Length;
        if (length > int.MaxValue)
            throw new ArgumentException("A value a merge set aside is too large to encode", nameof(entry));
        return (int)length;
    }

    /// <summary>
    /// Encodes <paramref name="lineage"/> in the format 1 layout. Applies the layout's bounds only, not the write caps
    /// (<see cref="MaxEntries"/>, <see cref="MaxEntryBytes"/>: brief Task 3), and never sorts. An empty (unsealed)
    /// section is encoded as <c>sectionLength</c> 0.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// More than 255 entries, 64 superseded or retired stamps, or 8 acknowledgements on an entry; a label of more than
    /// 255 or a reason of more than 65,534 UTF-8 bytes, an empty label, or a label or reason that isn't valid UTF-16; a
    /// section of 1 to 27 bytes; a malformed fingerprint set; or a list (superseded, retired, entries, an entry's
    /// acknowledgements) that isn't strictly ascending.
    /// </exception>
    public static byte[] Encode(ValueLineage lineage)
    {
        ArgumentNullException.ThrowIfNull(lineage);
        CheckStamps(lineage.Superseded, "superseded", nameof(lineage));
        CheckStamps(lineage.Retired, "retired", nameof(lineage));
        if (lineage.Discarded.Count > MaxEntriesInLayout)
            throw new ArgumentException($"A value lineage holds at most {MaxEntriesInLayout} values a merge set aside", nameof(lineage));
        CheckAscending(lineage.Discarded.Select(e => e.Version), "values a merge set aside", nameof(lineage));

        long total = HeaderSize + (long)StampSize * (lineage.Superseded.Count + lineage.Retired.Count);
        var lengths = new int[lineage.Discarded.Count];
        for (var i = 0; i < lineage.Discarded.Count; i++)
        {
            CheckEntry(lineage.Discarded[i]);
            lengths[i] = EncodedEntryLength(lineage.Discarded[i]);
            total += lengths[i];
        }
        if (total > int.MaxValue)
            throw new ArgumentException("A value lineage is too large to encode", nameof(lineage));

        var data = new byte[total];
        var span = data.AsSpan();
        var offset = 0;
        span[offset++] = Format;
        offset = SecretRecordCodec.WriteStamp(span, offset, lineage.AsOf);
        offset = SecretRecordCodec.WriteStamp(span, offset, lineage.ExactFrom);
        offset = WriteStamps(span, offset, lineage.Superseded);
        offset = WriteStamps(span, offset, lineage.Retired);
        offset = SecretRecordCodec.WriteStamp(span, offset, lineage.Forgotten);
        span[offset++] = (byte)lineage.Discarded.Count;
        for (var i = 0; i < lineage.Discarded.Count; i++)
        {
            var start = offset;
            offset = WriteEntry(span, offset, lineage.Discarded[i]);
            if (offset - start != lengths[i])
                throw new InvalidOperationException("A value lineage entry's encoded length differs from EncodedEntryLength");
        }
        if (offset != data.Length)
            throw new InvalidOperationException("A value lineage's encoded length differs from its computed size");
        return data;
    }

    /// <summary>Decodes a format 1 lineage, strictly (see the class comment).</summary>
    /// <exception cref="TswapException"><c>Malformed value lineage: …</c> for anything else.</exception>
    public static ValueLineage Decode(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var offset = 0;
        Need(data, offset, 1, "format");
        if (data[offset++] != Format)
            throw Malformed($"format {data[0]} is not format {Format}");
        Need(data, offset, 2 * StampSize, "stamps");
        var asOf = SecretRecordCodec.ReadStamp(data, offset);
        offset += StampSize;
        var exactFrom = SecretRecordCodec.ReadStamp(data, offset);
        offset += StampSize;
        var superseded = ReadStamps(data, ref offset, "superseded");
        var retired = ReadStamps(data, ref offset, "retired");
        Need(data, offset, StampSize + 1, "forgotten");
        var forgotten = SecretRecordCodec.ReadStamp(data, offset);
        offset += StampSize;
        var count = data[offset++];
        var discarded = new List<DiscardedValue>(count);
        for (var i = 0; i < count; i++)
        {
            var entry = ReadEntry(data, ref offset);
            if (discarded.Count > 0 && entry.Version.CompareTo(discarded[^1].Version) <= 0)
                throw Malformed("the values a merge set aside are not strictly ascending");
            discarded.Add(entry);
        }
        if (offset != data.Length)
            throw Malformed("trailing bytes");
        return new ValueLineage(asOf, exactFrom, superseded, retired, forgotten, discarded);
    }

    /// <summary>
    /// The lineage in one record's extension list: none gives <c>(null, false)</c>; one <c>0x0103</c> of format 1 is
    /// decoded; a format byte above 1 gives <c>(null, true)</c>, nothing decoded.
    /// </summary>
    /// <exception cref="TswapException">
    /// <c>Malformed value lineage: …</c> for two or more <c>0x0103</c>, a format byte of 0, empty data, or a format 1
    /// that doesn't decode: damage, since a reader that can't see the list can't tell whether a value is missing.
    /// </exception>
    public static LineageRead Read(IReadOnlyList<RecordExtension> extensions)
    {
        ArgumentNullException.ThrowIfNull(extensions);
        RecordExtension? found = null;
        foreach (var extension in extensions)
        {
            if (extension.Type != Type)
                continue;
            if (found is not null)
                throw Malformed("a record holds more than one value lineage");
            found = extension;
        }
        if (found is null)
            return new LineageRead(null, false);
        if (found.Data.Length == 0)
            throw Malformed("empty data");
        return found.Data[0] switch
        {
            0 => throw Malformed("format 0"),
            Format => new LineageRead(Decode(found.Data), false),
            _ => new LineageRead(null, true),
        };
    }

    /// <summary>
    /// <paramref name="extensions"/> with its <c>0x0103</c> holding <paramref name="lineage"/>: replaced in place (at the
    /// end when there was none), removed for null or <see cref="ValueLineage.IsNone"/> (ruling R7); every other extension
    /// keeps its place and bytes. Returns <paramref name="extensions"/> itself when nothing changes, and always on a list
    /// whose <c>0x0103</c> is a newer format, whatever <paramref name="lineage"/> is, so a newer build's bytes are never
    /// dropped here.
    /// </summary>
    /// <exception cref="TswapException">As <see cref="Read"/>: the list's own lineage is malformed (two of them, too).</exception>
    public static IReadOnlyList<RecordExtension> With(IReadOnlyList<RecordExtension> extensions, ValueLineage? lineage)
    {
        if (Read(extensions).NewerFormat)
            return extensions;
        var replacement = lineage is null || lineage.IsNone ? null : new RecordExtension(Type, Encode(lineage));
        List<RecordExtension> result = [];
        var placed = false;
        foreach (var extension in extensions)
        {
            if (extension.Type != Type)
            {
                result.Add(extension);
                continue;
            }
            if (replacement is not null)
                result.Add(replacement);
            placed = true;
        }
        if (!placed && replacement is not null)
            result.Add(replacement);
        return result.SequenceEqual(extensions) ? extensions : result;
    }

    /// <summary>
    /// Whether the list's lineage forces a format 3 write (design §1.4 rule 4): a format 1 lineage with entries or
    /// retired stamps (superseded alone doesn't). False for a newer format, which this build can't read; such a record
    /// was read from a format 3 file, so its folder writes format 3 already.
    /// </summary>
    /// <exception cref="TswapException">As <see cref="Read"/>.</exception>
    public static bool ForcesFormatThree(IReadOnlyList<RecordExtension> extensions) =>
        Read(extensions).Lineage is { } lineage && (lineage.Discarded.Count > 0 || lineage.Retired.Count > 0);

    // ── encoding ────────────────────────────────────────────────────────────────────

    private static void CheckStamps(IReadOnlyList<Stamp> stamps, string what, string paramName)
    {
        if (stamps.Count > MaxStamps)
            throw new ArgumentException($"A value lineage holds at most {MaxStamps} {what} stamps", paramName);
        CheckAscending(stamps, $"{what} stamps", paramName);
    }

    private static void CheckAscending(IEnumerable<Stamp> stamps, string what, string paramName)
    {
        Stamp? last = null;
        foreach (var stamp in stamps)
        {
            if (last is not null && stamp.CompareTo(last) <= 0)
                throw new ArgumentException($"The value lineage's {what} are not strictly ascending", paramName);
            last = stamp;
        }
    }

    private static void CheckEntry(DiscardedValue entry)
    {
        if (entry.Acknowledgements.Count > MaxAcknowledgements)
            throw new ArgumentException($"A value a merge set aside holds at most {MaxAcknowledgements} acknowledgements", nameof(entry));
        CheckAscending(entry.Acknowledgements.Select(a => a.Stamp), "acknowledgements", nameof(entry));
        foreach (var ack in entry.Acknowledgements)
        {
            if (ack.By is null)
                continue;
            if (ack.By.Length == 0)
                throw new ArgumentException("An acknowledgement's label is empty (no label is null)", nameof(entry));
            if (Utf8Length(ack.By, "label") > MaxLabelBytes)
                throw new ArgumentException($"An acknowledgement's label is at most {MaxLabelBytes} bytes in UTF-8", nameof(entry));
        }
        if (entry.Burn?.Reason is { } reason && Utf8Length(reason, "reason") > MaxReasonBytes)
            throw new ArgumentException($"A burn reason is at most {MaxReasonBytes} bytes in UTF-8", nameof(entry));
        if (entry.Section.Length is > 0 and < SectionOverhead)
            throw new ArgumentException("A value section is shorter than its nonce and tag", nameof(entry));
        if (entry.Fingerprints is { } set)
        {
            if (set.Entries.Count > byte.MaxValue)
                throw new ArgumentException($"A fingerprint set holds at most {byte.MaxValue} entries", nameof(entry));
            if (set.Entries.Any(e => e.Hmac.Length != FingerprintEntry.HmacLength || e.Length < 0))
                throw new ArgumentException("A fingerprint entry is malformed", nameof(entry));
        }
    }

    private static int Utf8Length(string text, string what)
    {
        try
        {
            return StrictUtf8.GetByteCount(text);
        }
        catch (EncoderFallbackException e)
        {
            throw new ArgumentException($"A {what} is not valid UTF-16 (a lone surrogate)", e);
        }
    }

    private static byte[] Utf8(string text, string what)
    {
        try
        {
            return StrictUtf8.GetBytes(text);
        }
        catch (EncoderFallbackException e)
        {
            throw new ArgumentException($"A {what} is not valid UTF-16 (a lone surrogate)", e);
        }
    }

    private static int WriteStamps(Span<byte> span, int offset, IReadOnlyList<Stamp> stamps)
    {
        span[offset++] = (byte)stamps.Count;
        foreach (var stamp in stamps)
            offset = SecretRecordCodec.WriteStamp(span, offset, stamp);
        return offset;
    }

    private static int WriteEntry(Span<byte> span, int offset, DiscardedValue entry)
    {
        offset = SecretRecordCodec.WriteStamp(span, offset, entry.Version);
        span[offset++] = entry.Burn is null ? (byte)0 : BurnedFlag;
        span[offset++] = (byte)entry.Acknowledgements.Count;
        foreach (var ack in entry.Acknowledgements)
        {
            offset = SecretRecordCodec.WriteStamp(span, offset, ack.Stamp);
            var label = ack.By is null ? [] : Utf8(ack.By, "label");
            span[offset++] = (byte)label.Length;
            label.CopyTo(span[offset..]);
            offset += label.Length;
        }
        if (entry.Burn is { } burn)
        {
            offset = SecretRecordCodec.WriteStamp(span, offset, burn.Stamp);
            var reason = burn.Reason is null ? null : Utf8(burn.Reason, "reason");
            BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(offset, 2), reason is null ? NoReason : (ushort)reason.Length);
            offset += 2;
            if (reason is not null)
            {
                reason.CopyTo(span[offset..]);
                offset += reason.Length;
            }
        }
        if (entry.Fingerprints is { } set)
        {
            span[offset++] = 1;
            offset = SecretRecordCodec.WriteFingerprintSet(span, offset, set);
        }
        else
            span[offset++] = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(offset, 4), (uint)entry.Section.Length);
        offset += 4;
        entry.Section.CopyTo(span[offset..]);
        return offset + entry.Section.Length;
    }

    // ── decoding ────────────────────────────────────────────────────────────────────

    private static List<Stamp> ReadStamps(byte[] data, ref int offset, string what)
    {
        Need(data, offset, 1, $"{what} count");
        var count = data[offset++];
        if (count > MaxStamps)
            throw Malformed($"{count} {what} stamps (at most {MaxStamps})");
        Need(data, offset, count * StampSize, $"{what} stamps");
        var stamps = new List<Stamp>(count);
        for (var i = 0; i < count; i++)
        {
            var stamp = SecretRecordCodec.ReadStamp(data, offset);
            offset += StampSize;
            if (stamps.Count > 0 && stamp.CompareTo(stamps[^1]) <= 0)
                throw Malformed($"the {what} stamps are not strictly ascending");
            stamps.Add(stamp);
        }
        return stamps;
    }

    private static DiscardedValue ReadEntry(byte[] data, ref int offset)
    {
        Need(data, offset, StampSize + 2, "entry");
        var version = SecretRecordCodec.ReadStamp(data, offset);
        offset += StampSize;
        var flags = data[offset++];
        if ((flags & ~BurnedFlag) != 0)
            throw Malformed($"reserved flag bits set (0x{flags:x2})");
        var ackCount = data[offset++];
        if (ackCount > MaxAcknowledgements)
            throw Malformed($"{ackCount} acknowledgements (at most {MaxAcknowledgements})");
        var acks = new List<Acknowledgement>(ackCount);
        for (var i = 0; i < ackCount; i++)
        {
            Need(data, offset, StampSize + 1, "acknowledgement");
            var stamp = SecretRecordCodec.ReadStamp(data, offset);
            offset += StampSize;
            var byLength = data[offset++];
            string? by = null;
            if (byLength > 0)
            {
                Need(data, offset, byLength, "acknowledgement label");
                by = DecodeUtf8(data.AsSpan(offset, byLength), "acknowledgement label");
                offset += byLength;
            }
            if (acks.Count > 0 && stamp.CompareTo(acks[^1].Stamp) <= 0)
                throw Malformed("the acknowledgements are not strictly ascending");
            acks.Add(new Acknowledgement(stamp, by));
        }
        DiscardedBurn? burn = null;
        if ((flags & BurnedFlag) != 0)
        {
            Need(data, offset, StampSize + 2, "burn");
            var stamp = SecretRecordCodec.ReadStamp(data, offset);
            offset += StampSize;
            var reasonLength = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset, 2));
            offset += 2;
            string? reason = null;
            if (reasonLength != NoReason)
            {
                Need(data, offset, reasonLength, "burn reason");
                reason = DecodeUtf8(data.AsSpan(offset, reasonLength), "burn reason");
                offset += reasonLength;
            }
            burn = new DiscardedBurn(stamp, reason);
        }
        Need(data, offset, 1, "fingerprint flag");
        var hasFingerprints = data[offset++];
        if (hasFingerprints > 1)
            throw Malformed($"fingerprint flag {hasFingerprints}");
        FingerprintSet? set = null;
        if (hasFingerprints == 1)
        {
            try
            {
                (set, offset) = SecretRecordCodec.ReadFingerprintSet(data, offset);
            }
            catch (TswapException e)
            {
                throw Malformed($"a fingerprint set ({e.Message})", e);
            }
        }
        Need(data, offset, 4, "section length");
        var sectionLength = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, 4));
        offset += 4;
        if (sectionLength > (uint)(data.Length - offset))
            throw Malformed("truncated value section");
        if (sectionLength is > 0 and < SectionOverhead)
            throw Malformed($"a value section of {sectionLength} bytes, shorter than its nonce and tag");
        var section = data.AsSpan(offset, (int)sectionLength).ToArray();
        offset += (int)sectionLength;
        return new DiscardedValue(version, burn, acks, set, section);
    }

    private static void Need(byte[] data, int offset, int count, string what)
    {
        if (count > data.Length - offset)
            throw Malformed($"truncated {what}");
    }

    private static string DecodeUtf8(ReadOnlySpan<byte> bytes, string what)
    {
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw Malformed($"the {what} is not valid UTF-8");
        }
    }

    private static TswapException Malformed(string what, Exception? inner = null) =>
        new($"Malformed value lineage: {what}", inner: inner);
}

/// <summary>
/// Brief T60 (#312), Task 2: what one copy holds under one version stamp, for the merge's agreement check: its
/// fingerprint set, its value section (null when it has none: a format 2 file's value, or an unsealed entry) and its
/// plaintext (null on the metadata path and for a sealed entry, which a merge never decrypts).
/// </summary>
internal sealed record ValueHolding(FingerprintSet? Fingerprints, byte[]? Section, byte[]? Plaintext);

/// <summary>
/// Brief T60 (#312), Task 2: one input of a merge as <see cref="ValueLineageMerge.Merge"/> sees it: its version, whether
/// it is a tombstone, its previous version, burns and extensions, what it holds as its current and previous value, and
/// the plaintexts of its unsealed entries (its <see cref="SecretRecord.UnsealedDiscards"/>; null on the metadata path).
/// </summary>
internal sealed record LineageCopy(Stamp Version, bool IsTombstone, Stamp? PreviousVersion,
    IReadOnlyList<BurnEntry> Burns, IReadOnlyList<RecordExtension> Extensions,
    ValueHolding? Current, ValueHolding? Previous,
    IReadOnlyDictionary<Stamp, byte[]>? Unsealed);

/// <summary>
/// Brief T60 (#312), Task 2: the value lineage's merge rule (design §1.1, §1.4, §1.4a), a pure function that
/// <see cref="RecordMerge.MergeAll"/> and <see cref="RecordMerge.MergeAllMetadata"/> both call. For copies with winner
/// <c>W</c> (the copy whose version is the winning one):
/// <list type="bullet">
/// <item><c>R</c> = <c>W</c>'s current and previous versions (none for a tombstone).</item>
/// <item><c>S</c> = every copy's superseded stamps and previous version, minus <c>R</c>; then the 64 largest.</item>
/// <item><c>T</c> = every copy's retired stamps, the 64 largest; <c>Forgotten</c> = the largest of every copy's and of
/// every stamp the cap pushed out of <c>T</c>.</item>
/// <item>The bound <c>B</c> = <c>min(stated, known)</c>: <c>stated</c> is <c>W</c>'s <c>ExactFrom</c> when its lineage is
/// exact (<c>AsOf</c> = <c>W</c>'s version; tied winners as a set, ruling R15), else <c>W</c>'s previous version, or its
/// version for a tombstone or a first value; <c>known</c> = the largest stamp of <c>S</c> and <c>W</c>'s previous.</item>
/// <item>Entries = every copy's entries and every candidate (a copy's current version above <c>B</c> and outside
/// <c>R</c>, <c>S</c> and <c>T</c>), minus the stamps in <c>T</c>. Nothing else removes an entry.</item>
/// <item>Per entry, every two holdings of its stamp (a copy's current or previous value, or an entry) must agree, by
/// equal sections, equal base fingerprint entries, or, when one has no section, equal plaintexts (ruling R2); never
/// through a third holding.</item>
/// </list>
/// </summary>
internal static class ValueLineageMerge
{
    /// <summary>Null only when the merged lineage would be all-zero (R7) and nothing is set aside (the extension list is then merged as today).</summary>
    /// <exception cref="RecordConflictException">
    /// Holdings of one stamp that don't agree (ruling R27's <see cref="RecordConflictException.FormatTwoHolding"/> form when
    /// only format 2 or unsealed holdings meet sealed entries), an entry with no value anywhere (R1), a holding whose section
    /// is shorter than its nonce and tag (the controller's Task 2 ruling), or more than 255 entries.
    /// </exception>
    internal static (ValueLineage Lineage, IReadOnlyDictionary<Stamp, byte[]> Unsealed)? Merge(
        IReadOnlyList<LineageCopy> copies, Stamp winnerVersion)
    {
        ArgumentNullException.ThrowIfNull(copies);
        var lineages = copies.Select(c => ValueLineageCodec.Read(c.Extensions).Lineage).ToList();
        var tied = Enumerable.Range(0, copies.Count).Where(i => copies[i].Version.Equals(winnerVersion)).ToList();
        if (tied.Count == 0)
            throw new ArgumentException("No copy holds the winning version", nameof(winnerVersion));
        // Tied copies agree on tombstone-ness and the previous version (RecordMerge checks it), so R is theirs.
        var winner = copies[tied[0]];
        HashSet<Stamp> retained = winner.IsTombstone ? [] : [winner.Version];
        if (!winner.IsTombstone && winner.PreviousVersion is { } winnerPrevious)
            retained.Add(winnerPrevious);

        // S: subtract R, then cap (a stamp in R must not take one of the 64 places).
        var superseded = lineages.SelectMany(l => l?.Superseded ?? [])
            .Concat(copies.Select(c => c.PreviousVersion).OfType<Stamp>())
            .Where(s => !retained.Contains(s))
            .Distinct()
            .Order()
            .TakeLast(ValueLineageCodec.MaxStamps)
            .ToList();
        var allRetired = lineages.SelectMany(l => l?.Retired ?? []).Distinct().Order().ToList();
        var retired = allRetired.TakeLast(ValueLineageCodec.MaxStamps).ToList();
        var forgotten = lineages.Select(l => l?.Forgotten ?? Stamp.Zero)
            .Concat(allRetired.SkipLast(ValueLineageCodec.MaxStamps))
            .Aggregate(Stamp.Zero, Stamp.Max);
        var supersededSet = superseded.ToHashSet();
        var retiredSet = retired.ToHashSet();

        // R15: the tied winners as a set.
        var exact = tied.Where(i => lineages[i] is { } l && l.AsOf.Equals(winnerVersion)).ToList();
        Stamp asOf, exactFrom, stated;
        if (exact.Count > 0)
        {
            asOf = winnerVersion;
            exactFrom = exact.Select(i => lineages[i]!.ExactFrom).Aggregate(Min);
            stated = exactFrom;
        }
        else
        {
            var withLineage = tied.Where(i => lineages[i] is not null).ToList();
            asOf = withLineage.Count == 0 ? Stamp.Zero : withLineage.Select(i => lineages[i]!.AsOf).Aggregate(Min);
            exactFrom = withLineage.Count == 0 ? Stamp.Zero : withLineage.Select(i => lineages[i]!.ExactFrom).Aggregate(Min);
            stated = winner.IsTombstone ? winner.Version : winner.PreviousVersion ?? winner.Version;
        }
        var known = superseded.Concat(!winner.IsTombstone && winner.PreviousVersion is { } p ? [p] : [])
            .Aggregate(Stamp.Zero, Stamp.Max);
        var bound = Min(stated, known);

        var stamps = new SortedSet<Stamp>(lineages.SelectMany(l => l?.Discarded ?? []).Select(e => e.Version));
        foreach (var copy in copies)
        {
            if (!copy.IsTombstone && copy.Version.CompareTo(bound) > 0 && !retained.Contains(copy.Version)
                && !supersededSet.Contains(copy.Version))
                stamps.Add(copy.Version);
        }
        // T removes candidates and existing entries alike.
        stamps.RemoveWhere(retiredSet.Contains);
        if (stamps.Count > byte.MaxValue)
            throw new RecordConflictException("more than 255 values a merge set aside");

        List<DiscardedValue> entries = [];
        Dictionary<Stamp, byte[]> unsealed = [];
        foreach (var stamp in stamps)
        {
            var (entry, plaintext) = MergeEntry(stamp, copies, lineages);
            entries.Add(entry);
            if (plaintext is not null)
                unsealed[stamp] = plaintext;
        }

        var lineage = new ValueLineage(asOf, exactFrom, superseded, retired, forgotten, entries);
        return lineage.IsNone ? null : (lineage, unsealed);
    }

    private static Stamp Min(Stamp a, Stamp b) => a.CompareTo(b) <= 0 ? a : b;

    /// <summary>One entry from every holding of <paramref name="stamp"/>, which must agree pairwise.</summary>
    private static (DiscardedValue Entry, byte[]? Plaintext) MergeEntry(Stamp stamp, IReadOnlyList<LineageCopy> copies,
        IReadOnlyList<ValueLineage?> lineages)
    {
        List<ValueHolding> holdings = [];
        List<DiscardedValue> asEntries = [];
        List<(Stamp Stamp, string? Reason)> burns = [];
        for (var i = 0; i < copies.Count; i++)
        {
            var copy = copies[i];
            if (!copy.IsTombstone && copy.Version.Equals(stamp) && copy.Current is { } current)
                holdings.Add(current);
            if (copy.PreviousVersion is { } previous && previous.Equals(stamp) && copy.Previous is { } held)
                holdings.Add(held);
            burns.AddRange(copy.Burns.Where(b => b.Version.Equals(stamp)).Select(b => (b.Burn, b.Reason)));
            foreach (var entry in lineages[i]?.Discarded ?? [])
            {
                if (!entry.Version.Equals(stamp))
                    continue;
                asEntries.Add(entry);
                if (entry.Burn is { } burn)
                    burns.Add((burn.Stamp, burn.Reason));
                // R1: an unsealed entry's plaintext is its own input's, by reference.
                holdings.Add(entry.Section.Length > 0
                    ? new ValueHolding(entry.Fingerprints, entry.Section, null)
                    : new ValueHolding(entry.Fingerprints, null, copy.Unsealed?.GetValueOrDefault(stamp)));
            }
        }
        // Controller ruling (T60 Task 2): a section shorter than its nonce and tag, which the codec refuses on encode and
        // decode, can't be set aside (Encode would refuse it), so the merge refuses it too.
        if (holdings.Any(h => h.Section is { Length: < ValueLineageCodec.SectionOverhead }))
            throw new RecordConflictException($"a copy holds a value section of the version {stamp} shorter than its nonce and tag");
        if (holdings.Any(h => h.Section is null && h.Plaintext is null))
            throw new RecordConflictException($"a copy lists the discarded version {stamp} without its value section");

        // Pairwise, never chained through a third holding (R2's mixed case).
        var formatTwoOnly = true;
        var conflict = false;
        for (var i = 0; i < holdings.Count; i++)
        {
            for (var j = i + 1; j < holdings.Count; j++)
            {
                switch (Agree(holdings[i], holdings[j]))
                {
                    case Agreement.Different:
                        conflict = true;
                        formatTwoOnly = false;
                        break;
                    case Agreement.Unproven:
                        conflict = true;
                        break;
                }
            }
        }
        if (conflict && formatTwoOnly)
            throw new RecordConflictException(
                $"a format 2 file (written by tswap 0.3.2 or older, or in a folder that holds no format 3 file) holds the version {stamp}, " +
                "which another copy keeps as a value a merge set aside, and a merge never decrypts such a value to compare them")
            {
                FormatTwoHolding = true,
            };
        if (conflict)
            throw new RecordConflictException($"two copies hold different values of the discarded version {stamp}");

        byte[]? section = null;
        foreach (var holding in holdings)
        {
            if (holding.Section is { } candidate && (section is null || candidate.AsSpan().SequenceCompareTo(section) < 0))
                section = candidate;
        }
        FingerprintSet? set = null;
        foreach (var group in holdings.Select(h => h.Fingerprints).OfType<FingerprintSet>().GroupBy(f => f.VariantSetVersion))
        {
            var joined = RecordMerge.JoinGroup(group, stamp);
            if (set is null || joined.VariantSetVersion > set.VariantSetVersion)
                set = joined;
        }
        var acknowledgements = asEntries.SelectMany(e => e.Acknowledgements)
            .GroupBy(a => a.Stamp)
            .Select(g => g.OrderBy(a => a.By, StringComparer.Ordinal).First())
            .OrderBy(a => a.Stamp)
            .TakeLast(ValueLineageCodec.MaxAcknowledgements)
            .ToList();
        var earliest = burns.Count == 0
            ? ((Stamp, string?)?)null
            : burns.OrderBy(b => b.Stamp).ThenBy(b => b.Reason, StringComparer.Ordinal).First();
        var plaintext = section is null ? holdings.First(h => h.Plaintext is not null).Plaintext : null;
        return (new DiscardedValue(stamp, earliest is { } e ? new DiscardedBurn(e.Item1, e.Item2) : null, acknowledgements, set,
            section ?? []), plaintext);
    }

    private enum Agreement { Same, Different, Unproven }

    /// <summary>
    /// Two holdings of one stamp: the same by equal sections or equal base fingerprint entries when both are sealed;
    /// by equal plaintexts when one isn't (a format 2 file's value, an unsealed entry) and both are in hand; unproven
    /// (ruling R27) when a holding without a section meets one whose plaintext isn't in hand (a sealed entry, never
    /// decrypted to merge), which is counted a holding without a set (R2).
    /// </summary>
    private static Agreement Agree(ValueHolding a, ValueHolding b)
    {
        if (a.Section is { } sa && b.Section is { } sb)
            return sa.AsSpan().SequenceEqual(sb) || (a.Fingerprints is { } fa && b.Fingerprints is { } fb && fa.SameBaseEntries(fb))
                ? Agreement.Same
                : Agreement.Different;
        if (a.Plaintext is { } pa && b.Plaintext is { } pb)
            return pa.AsSpan().SequenceEqual(pb) ? Agreement.Same : Agreement.Different;
        return Agreement.Unproven;
    }
}

/// <summary>
/// Brief T60 (#312), Task 3: the lineage a write makes (design §1.5), pure, used by both write paths
/// (<see cref="RecordWrites"/> and <see cref="RecordVaultStore.NextRecord"/>). Every join inserts in stamp order and
/// keeps the 64 largest; a stamp pushed out of <c>Retired</c> raises <c>Forgotten</c>, as a merge does. Exact is
/// <c>old</c> present and <c>old.AsOf == oldVersion</c>.
/// </summary>
internal static class ValueLineageWrites
{
    /// <summary>
    /// A new value version <paramref name="newVersion"/>: over no record (<paramref name="oldVersion"/> null) exact from
    /// <see cref="Stamp.Zero"/>; over a live record the dropped old previous joins <c>Superseded</c>; over a tombstone
    /// (a new life) the tombstone's lists and entries are kept. <c>AsOf</c> = the new version; when not exact,
    /// <c>ExactFrom</c> = the old previous, or the old version when none. With <paramref name="restoredDiscarded"/>
    /// (<c>restore --discarded</c>) that entry joins <c>Retired</c> and is removed.
    /// </summary>
    internal static ValueLineage ForNewVersion(ValueLineage? old, Stamp? oldVersion, Stamp? oldPrevious, bool oldIsTombstone,
        Stamp newVersion, Stamp? restoredDiscarded)
    {
        ArgumentNullException.ThrowIfNull(newVersion);
        if (oldVersion is null)
            return Retire(new ValueLineage(newVersion, Stamp.Zero, [], [], Stamp.Zero, []), restoredDiscarded is { } r ? [r] : []);
        var lineage = old ?? ValueLineage.None;
        var exact = old is not null && old.AsOf.Equals(oldVersion);
        var superseded = !oldIsTombstone && oldPrevious is { } dropped ? Join(lineage.Superseded, [dropped]) : lineage.Superseded;
        var exactFrom = exact ? lineage.ExactFrom : oldIsTombstone ? oldVersion : oldPrevious ?? oldVersion;
        var next = lineage with { AsOf = newVersion, ExactFrom = exactFrom, Superseded = superseded };
        return Retire(next, restoredDiscarded is { } e ? [e] : []);
    }

    /// <summary>
    /// The tombstone a delete writes: the current and previous versions join <c>Superseded</c>, every entry's stamp
    /// joins <c>Retired</c> and the entries are removed; <c>AsOf</c> = the tombstone, <c>ExactFrom</c> as a value write.
    /// </summary>
    internal static ValueLineage ForTombstone(ValueLineage? old, Stamp oldVersion, Stamp? oldPrevious, Stamp tombstone)
    {
        ArgumentNullException.ThrowIfNull(oldVersion);
        ArgumentNullException.ThrowIfNull(tombstone);
        var lineage = old ?? ValueLineage.None;
        var exact = old is not null && old.AsOf.Equals(oldVersion);
        var superseded = Join(lineage.Superseded, oldPrevious is { } p ? [oldVersion, p] : [oldVersion]);
        var next = lineage with
        {
            AsOf = tombstone,
            ExactFrom = exact ? lineage.ExactFrom : oldPrevious ?? oldVersion,
            Superseded = superseded,
        };
        return Retire(next, [.. lineage.Discarded.Select(e => e.Version)]);
    }

    /// <summary>
    /// <c>conflicts --ack</c>: an acknowledgement (<paramref name="ack"/>, <paramref name="by"/>) on each named entry,
    /// the 8 largest kept; nothing else changes.
    /// </summary>
    internal static ValueLineage Acknowledge(ValueLineage lineage, IReadOnlyList<Stamp> entries, Stamp ack, string? by)
    {
        ArgumentNullException.ThrowIfNull(lineage);
        var named = entries.ToHashSet();
        return lineage with
        {
            Discarded = [.. lineage.Discarded.Select(e => !named.Contains(e.Version) ? e : e with
            {
                Acknowledgements = [.. e.Acknowledgements.Where(a => !a.Stamp.Equals(ack)).Append(new Acknowledgement(ack, by))
                    .OrderBy(a => a.Stamp).TakeLast(ValueLineageCodec.MaxAcknowledgements)],
            })],
        };
    }

    /// <summary><c>conflicts --clear</c>: each named entry's stamp joins <c>Retired</c>, and the entry is removed.</summary>
    internal static ValueLineage Clear(ValueLineage lineage, IReadOnlyList<Stamp> entries)
    {
        ArgumentNullException.ThrowIfNull(lineage);
        return Retire(lineage, entries);
    }

    /// <summary>The stamps join <c>Retired</c> (the 64 largest kept, <c>Forgotten</c> raised past any pushed out), and the named entries are removed.</summary>
    private static ValueLineage Retire(ValueLineage lineage, IReadOnlyList<Stamp> stamps)
    {
        if (stamps.Count == 0)
            return lineage;
        var all = lineage.Retired.Concat(stamps).Distinct().Order().ToList();
        var forgotten = all.SkipLast(ValueLineageCodec.MaxStamps).Aggregate(lineage.Forgotten, Stamp.Max);
        var gone = stamps.ToHashSet();
        return lineage with
        {
            Retired = [.. all.TakeLast(ValueLineageCodec.MaxStamps)],
            Forgotten = forgotten,
            Discarded = [.. lineage.Discarded.Where(e => !gone.Contains(e.Version))],
        };
    }

    private static List<Stamp> Join(IReadOnlyList<Stamp> list, IEnumerable<Stamp> added) =>
        [.. list.Concat(added).Distinct().Order().TakeLast(ValueLineageCodec.MaxStamps)];
}

/// <summary>Brief T60 (#312), Task 5's <c>--stamp S</c>, used by Task 3's <see cref="VaultWriter"/> entry commands.</summary>
public static partial class DiscardedStamps
{
    [System.Text.RegularExpressions.GeneratedRegex(@"^[0-9]+\.[0-9]+@([0-9a-fA-F]{8}|[0-9a-fA-F]{32})\z",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex StampPattern();

    /// <summary>
    /// The entries <paramref name="stamp"/> names (<c>&lt;ms&gt;.&lt;logical&gt;@&lt;8 hex&gt;</c> or <c>@&lt;32 hex&gt;</c>,
    /// matched on the parsed values, never the text): every entry when it is null, else exactly one.
    /// </summary>
    /// <exception cref="TswapException">Not a stamp, two 8-hex matches, or none.</exception>
    public static IReadOnlyList<DiscardedValue> Select(ValueLineage lineage, string name, string? stamp)
    {
        ArgumentNullException.ThrowIfNull(lineage);
        ArgumentNullException.ThrowIfNull(name);
        if (stamp is null)
            return lineage.Discarded;
        var shownName = Validation.Printable(name);
        var shownStamp = Validation.Printable(stamp);
        var at = stamp.IndexOf('@');
        if (!StampPattern().IsMatch(stamp) || Hlc.TryParse(stamp[..at]) is not { } hlc)
            throw new TswapException(
                $"'--stamp {shownStamp}' is not a stamp: give it as 'tswap conflicts {shownName}' prints it (<ms>.<logical>@<8 hex digits>) " +
                "or in full (@<32 hex digits>).");
        var origin = Convert.FromHexString(stamp[(at + 1)..]);
        var matches = lineage.Discarded
            .Where(e => e.Version.Hlc == hlc && e.Version.Origin.AsSpan().StartsWith(origin))
            .ToList();
        return matches.Count switch
        {
            1 => matches,
            0 => throw new TswapException($"No discarded value of '{shownName}' has the stamp {shownStamp}; see 'tswap conflicts {shownName}'."),
            _ => throw new TswapException(
                $"Two values of '{shownName}' match the stamp {shownStamp}; give it in full, as 'tswap conflicts {shownName} --json' shows it."),
        };
    }
}
