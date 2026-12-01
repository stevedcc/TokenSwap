using System.Buffers.Binary;
using System.Text;

namespace TswapTests;

/// <summary>
/// Brief T67 (#426): a minimal PE image built in memory for <c>PeImportsTests</c>: an MS-DOS header (<c>e_lfanew</c> at
/// <c>0x3C</c>), <c>PE\0\0</c>, a COFF header, a PE32 or PE32+ optional header with 16 data directories, and one section
/// holding the import directory (at the section's start), an empty thunk array (8 zero bytes) that every named entry's
/// Import Lookup Table and Import Address Table point at (so <c>objdump -p</c> lists the entries), and then the names. The section's <c>SizeOfRawData</c> and
/// <c>VirtualSize</c> both equal its content's length (no padding after the last name's NUL), so a cut anywhere in it is
/// a truncation of real data. The knobs make the hostile shapes the tests need.
/// </summary>
internal sealed class PeImage
{
    public const uint SectionRva = 0x1000;
    public const int SectionFileOffset = 0x200;

    /// <summary>
    /// One import directory entry: a named DLL, or a raw entry (Name RVA as given). <paramref name="OtherFields"/>, when
    /// given, is written into the four other fields; otherwise both tables point at the empty thunk array.
    /// </summary>
    public sealed record Entry(string? Name, uint? NameRva = null, uint? OtherFields = null);

    private const int ThunkSize = 8;

    public bool Pe32 { get; init; }
    public IReadOnlyList<Entry> Entries { get; init; } = [];

    /// <summary>Whether an all-zero entry ends the table (after <see cref="Entries"/>).</summary>
    public bool Terminator { get; init; } = true;

    /// <summary>Entries written after the all-zero entry (a name that must not count).</summary>
    public IReadOnlyList<Entry> AfterTerminator { get; init; } = [];

    /// <summary>No import directory at all (data directory 1 is zero).</summary>
    public bool NoImportDirectory { get; init; }

    /// <summary>The import directory's RVA as stored, instead of the section's RVA.</summary>
    public uint? ImportDirectoryRva { get; init; }

    public uint? PointerToRawData { get; init; }
    public uint? SizeOfRawData { get; init; }
    public uint? VirtualSize { get; init; }

    /// <summary>The last name is written without its NUL, so it runs to the section's end.</summary>
    public bool LastNameWithoutNul { get; init; }

    /// <summary>The file offset just past the NUL of the first name equal to <paramref name="name"/> (ordinal).</summary>
    public int OffsetPastNulOf(string name)
    {
        var (_, nameOffsets) = Layout();
        return SectionFileOffset + nameOffsets[name] + Encoding.Latin1.GetByteCount(name) + 1;
    }

    public static PeImage Of(bool pe32, params string[] names) =>
        new() { Pe32 = pe32, Entries = [.. names.Select(n => new Entry(n))] };

    private (byte[] Content, Dictionary<string, int> NameOffsets) Layout()
    {
        var all = Entries.ToList();
        var entryCount = all.Count + (Terminator ? 1 : 0) + AfterTerminator.Count;
        var thunkRva = SectionRva + (uint)(entryCount * 20);
        var namesStart = entryCount * 20 + ThunkSize;
        var names = new MemoryStream();
        Dictionary<string, int> nameOffsets = new(StringComparer.Ordinal);
        Dictionary<Entry, uint> nameRvas = new(ReferenceEqualityComparer.Instance);
        var named = all.Concat(AfterTerminator).Where(e => e.Name is not null).ToList();
        for (var i = 0; i < named.Count; i++)
        {
            var e = named[i];
            var offset = namesStart + (int)names.Length;
            nameOffsets.TryAdd(e.Name!, offset);
            nameRvas[e] = SectionRva + (uint)offset;
            names.Write(Encoding.Latin1.GetBytes(e.Name!));
            if (!(LastNameWithoutNul && i == named.Count - 1))
                names.WriteByte(0);
        }

        var content = new byte[namesStart + names.Length];
        var at = 0;
        void Write(Entry e)
        {
            var nameRva = e.NameRva ?? (e.Name is null ? 0 : nameRvas[e]);
            var table = e.OtherFields ?? thunkRva;
            var stamp = e.OtherFields ?? 0;
            BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(at), table); // Import Lookup Table RVA
            BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(at + 4), stamp); // time stamp
            BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(at + 8), stamp); // forwarder chain
            BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(at + 12), nameRva);
            BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(at + 16), table); // Import Address Table RVA
            at += 20;
        }
        foreach (var e in all)
            Write(e);
        if (Terminator)
            at += 20;
        foreach (var e in AfterTerminator)
            Write(e);
        names.ToArray().CopyTo(content, namesStart);
        return (content, nameOffsets);
    }

    public byte[] Build()
    {
        var (content, _) = Layout();
        var image = new byte[SectionFileOffset + content.Length];
        var span = image.AsSpan();
        void U16(int offset, ushort v) => BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(offset), v);
        void U32(int offset, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset), v);
        void U64(int offset, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(offset), v);

        // MS-DOS header.
        image[0] = (byte)'M';
        image[1] = (byte)'Z';
        U32(0x3C, 0x40);
        // PE signature and COFF header.
        "PE\0\0"u8.CopyTo(span[0x40..]);
        const int coff = 0x44;
        var optionalSize = (ushort)(Pe32 ? 0xE0 : 0xF0);
        U16(coff, (ushort)(Pe32 ? 0x014C : 0x8664)); // Machine: i386 or AMD64
        U16(coff + 2, 1); // NumberOfSections
        U16(coff + 16, optionalSize);
        U16(coff + 18, (ushort)(Pe32 ? 0x0102 : 0x0022)); // EXECUTABLE_IMAGE | 32BIT_MACHINE, or | LARGE_ADDRESS_AWARE

        // Optional header.
        const int opt = coff + 20;
        U16(opt, (ushort)(Pe32 ? 0x10B : 0x20B));
        image[opt + 2] = 14; // linker version
        int windows; // offset of SectionAlignment
        if (Pe32)
        {
            U32(opt + 24, SectionRva); // BaseOfData
            U32(opt + 28, 0x00400000); // ImageBase
            windows = opt + 32;
        }
        else
        {
            U64(opt + 24, 0x140000000); // ImageBase
            windows = opt + 32;
        }
        U32(windows, 0x1000); // SectionAlignment
        U32(windows + 4, 0x200); // FileAlignment
        U16(windows + 8, 6); // MajorOperatingSystemVersion
        U16(windows + 16, 6); // MajorSubsystemVersion
        U32(windows + 24, SectionRva + 0x1000); // SizeOfImage
        U32(windows + 28, SectionFileOffset); // SizeOfHeaders
        U16(windows + 36, 3); // Subsystem: console
        // Stack and heap sizes, LoaderFlags, NumberOfRvaAndSizes.
        var sizes = windows + 40;
        var afterSizes = Pe32 ? sizes + 16 : sizes + 32;
        U32(afterSizes + 4, 16); // NumberOfRvaAndSizes
        var directories = afterSizes + 8;
        if (!NoImportDirectory)
        {
            U32(directories + 8, ImportDirectoryRva ?? SectionRva); // entry 1: the import table
            U32(directories + 12, (uint)((Entries.Count + 1) * 20));
        }

        // The section header.
        var section = opt + optionalSize;
        ".idata\0\0"u8.CopyTo(span[section..]);
        U32(section + 8, VirtualSize ?? (uint)content.Length);
        U32(section + 12, SectionRva);
        U32(section + 16, SizeOfRawData ?? (uint)content.Length);
        U32(section + 20, PointerToRawData ?? SectionFileOffset);
        U32(section + 36, 0xC0000040); // initialised data, read, write

        content.CopyTo(image, SectionFileOffset);
        return image;
    }
}
