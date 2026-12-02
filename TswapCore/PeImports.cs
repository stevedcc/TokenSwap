using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;

namespace TswapCore;

/// <summary>
/// Brief T67 (#426): the DLL names in a Windows program's PE import table (Microsoft, "PE Format": data directory 1,
/// a run of 20-byte import directory entries whose Name RVA, at offset 12, points at a NUL-ended ASCII name; the run
/// ends at the first entry whose Name RVA is 0). Read with <see cref="PEReader"/>, an established parser; anything it
/// can't read cleanly is "no list" (fail closed: the caller then treats the file as not MSYS2).
/// </summary>
internal static class PeImports
{
    private const int EntrySize = 20;
    private const int MaxEntries = 1024;
    private const string Msys2Dll = "msys-2.0.dll";

    /// <summary>
    /// The names in <paramref name="image"/>'s import table, each byte up to its NUL kept as one Latin-1 char; an empty
    /// list when it has no import table; null when it isn't a PE image or the table can't be read cleanly (a negative
    /// RVA or size, a section whose raw data runs past the stream, a name RVA in no section or above
    /// <see cref="int.MaxValue"/>, a name with no NUL, a truncated entry, or more than 1024 entries without the end).
    /// </summary>
    internal static IReadOnlyList<string>? ImportedNames(Stream image)
    {
        var available = image.Length - image.Position;
        using var pe = new PEReader(image, PEStreamOptions.LeaveOpen);
        if (pe.PEHeaders.PEHeader is not { } header)
            return null;
        var directory = header.ImportTableDirectory;
        if (directory.RelativeVirtualAddress == 0)
            return [];
        if (directory.RelativeVirtualAddress < 0 || directory.Size < 0)
            return null;
        foreach (var section in pe.PEHeaders.SectionHeaders)
        {
            if (section.PointerToRawData < 0 || section.SizeOfRawData < 0
                || (long)section.PointerToRawData + section.SizeOfRawData > available)
                return null;
        }

        var table = pe.GetSectionData(directory.RelativeVirtualAddress);
        if (table.Length == 0)
            return null;
        var reader = table.GetReader();
        List<string> names = [];
        while (true)
        {
            if (reader.RemainingBytes < EntrySize)
                return null;
            reader.ReadUInt32(); // Import Lookup Table RVA
            reader.ReadUInt32(); // time stamp
            reader.ReadUInt32(); // forwarder chain
            var nameRva = reader.ReadUInt32();
            reader.ReadUInt32(); // Import Address Table RVA
            if (nameRva == 0)
                return names;
            if (names.Count == MaxEntries || nameRva > int.MaxValue)
                return null;
            var block = pe.GetSectionData((int)nameRva);
            if (block.Length == 0)
                return null;
            var nameReader = block.GetReader();
            var nul = nameReader.IndexOf(0);
            if (nul < 0)
                return null;
            names.Add(Encoding.Latin1.GetString(nameReader.ReadBytes(nul)));
        }
    }

    /// <summary>
    /// Whether <paramref name="image"/>'s import table names <c>msys-2.0.dll</c>, in any ASCII letter case and nothing
    /// else (after the Latin-1 read every char is at most U+00FF, and <see cref="StringComparison.OrdinalIgnoreCase"/>
    /// folds none above U+007F to an ASCII letter). False for anything that isn't a readable PE image.
    /// </summary>
    internal static bool ImportsMsys2(Stream image)
    {
        try
        {
            return ImportedNames(image) is { } names
                   && names.Any(name => string.Equals(name, Msys2Dll, StringComparison.OrdinalIgnoreCase));
        }
        catch (BadImageFormatException)
        {
            // PEReader's and BlobReader's error for bad headers and over-reads.
            return false;
        }
        catch (IOException)
        {
            // Section data is read lazily: a section running past the stream's end surfaces as EndOfStreamException.
            return false;
        }
    }

    /// <summary><see cref="ImportsMsys2(Stream)"/> of the file at <paramref name="path"/>; false when it can't be opened.</summary>
    internal static bool ImportsMsys2(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return ImportsMsys2(file);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}
