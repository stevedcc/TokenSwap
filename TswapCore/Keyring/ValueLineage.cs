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
    private const int SectionOverhead = 12 + 16; // AES-GCM nonce + tag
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
