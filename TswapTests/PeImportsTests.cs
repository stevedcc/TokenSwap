using System.Text;
using TswapCore;
using Xunit;
using Entry = TswapTests.PeImage.Entry;

namespace TswapTests;

/// <summary>
/// Brief T67 (#426): <see cref="PeImports"/> reads a PE image's import table, and only an exact <c>msys-2.0.dll</c>
/// entry (ASCII letter case ignored) before the table's end makes a program MSYS2. Anything it can't read cleanly is
/// false, never an exception. Images built in memory (<see cref="PeImage"/>), so the tests run on every OS.
/// </summary>
public class PeImportsTests
{
    private static readonly string[] WinptyAgent = ["ADVAPI32.dll", "KERNEL32.dll", "msvcrt.dll", "SHELL32.dll", "USER32.dll"];

    private static PeImage Msys(uint? nameRva = null) =>
        new() { Entries = [new Entry("KERNEL32.dll"), new Entry("msys-2.0.dll", nameRva)] };

    public static TheoryData<string, byte[], bool> Images => new()
    {
        // Imports it.
        { "PE32+ [msys-2.0.dll, KERNEL32.dll]", PeImage.Of(false, "msys-2.0.dll", "KERNEL32.dll").Build(), true },
        { "PE32 [KERNEL32.dll, msys-2.0.dll]", PeImage.Of(true, "KERNEL32.dll", "msys-2.0.dll").Build(), true },
        { "PE32+ [MSYS-2.0.DLL]", PeImage.Of(false, "MSYS-2.0.DLL").Build(), true },

        // Native lists, no table, near spellings.
        { "winpty-agent's list", PeImage.Of(false, WinptyAgent).Build(), false },
        { "ldh's list", PeImage.Of(false, "KERNEL32.dll", "msvcrt.dll").Build(), false },
        { "no import directory", new PeImage { NoImportDirectory = true }.Build(), false },
        { "msys-2.0.dll.", PeImage.Of(false, "msys-2.0.dll.").Build(), false },
        { "msys-2.0.dll ", PeImage.Of(false, "msys-2.0.dll ").Build(), false },
        { "msys-2.0", PeImage.Of(false, "msys-2.0").Build(), false },
        { "xmsys-2.0.dll", PeImage.Of(false, "xmsys-2.0.dll").Build(), false },
        { "msys-2.0.dllx", PeImage.Of(false, "msys-2.0.dllx").Build(), false },
        { @"C:\x\msys-2.0.dll", PeImage.Of(false, @"C:\x\msys-2.0.dll").Build(), false },
        { "msys-2.0.dlI (capital i)", PeImage.Of(false, "msys-2.0.dlI").Build(), false },

        // The table's end and its limits.
        { "after the all-zero entry",
            new PeImage { Entries = [new Entry("KERNEL32.dll")], AfterTerminator = [new Entry("msys-2.0.dll")] }.Build(), false },
        { "after an entry with Name RVA 0",
            new PeImage { Entries = [new Entry(null, 0, OtherFields: 0x2000), new Entry("msys-2.0.dll")] }.Build(), false },
        { "Name RVA outside the section", Msys(0x5000).Build(), false },
        { "the last name with no NUL",
            new PeImage { Entries = [new Entry("KERNEL32.dll"), new Entry("msys-2.0.dll")], LastNameWithoutNul = true }.Build(), false },
        { "1100 entries, msys-2.0.dll last",
            new PeImage { Entries = [.. Enumerable.Range(0, 1099).Select(i => new Entry($"lib{i:D4}.dll")), new Entry("msys-2.0.dll")] }.Build(),
            false },

        // Hostile values.
        { "import directory RVA 0xFFFFFFFF", new PeImage { Entries = [new Entry("msys-2.0.dll")], ImportDirectoryRva = 0xFFFFFFFF }.Build(), false },
        { "import directory RVA 0x80000000", new PeImage { Entries = [new Entry("msys-2.0.dll")], ImportDirectoryRva = 0x80000000 }.Build(), false },
        { "PointerToRawData 0xFFFFFFF0, SizeOfRawData 16",
            new PeImage { Entries = [new Entry("msys-2.0.dll")], PointerToRawData = 0xFFFFFFF0, SizeOfRawData = 16 }.Build(), false },
        { "VirtualSize and SizeOfRawData 0x7FFFFFFF",
            new PeImage { Entries = [new Entry("msys-2.0.dll")], VirtualSize = 0x7FFFFFFF, SizeOfRawData = 0x7FFFFFFF }.Build(), false },
        { "msys-2.0.dll's Name RVA 0xFFFFFFFF", Msys(0xFFFFFFFF).Build(), false },
        { "msys-2.0.dll's Name RVA 0x80000000", Msys(0x80000000).Build(), false },
        { "Name RVA inside the headers", Msys(0x100).Build(), false },
        { "SizeOfRawData 0x7FFFFFFF", new PeImage { Entries = [new Entry("msys-2.0.dll")], SizeOfRawData = 0x7FFFFFFF }.Build(), false },
    };

    [Theory]
    [MemberData(nameof(Images))]
    public void ImportsMsys2_ReadsTheImportTable(string image, byte[] bytes, bool expected)
    {
        Assert.True(expected == PeImports.ImportsMsys2(new MemoryStream(bytes)), image);
    }

    public static TheoryData<byte[]> NotPe => new()
    {
        Array.Empty<byte>(),
        "MZ"u8.ToArray(),
        Elf(),
        Encoding.ASCII.GetBytes("#!/bin/sh"),
    };

    // 512 bytes of 0x7F 'E' 'L' 'F' then zeros.
    private static byte[] Elf()
    {
        var bytes = new byte[512];
        "\x7FELF"u8.CopyTo(bytes);
        return bytes;
    }

    [Theory]
    [MemberData(nameof(NotPe))]
    public void ImportsMsys2_NotAPe_IsFalse(byte[] bytes)
    {
        Assert.False(PeImports.ImportsMsys2(new MemoryStream(bytes)));
    }

    [Fact]
    public void ImportsMsys2_EveryTruncation_NeverThrows()
    {
        var image = PeImage.Of(false, "msys-2.0.dll", "KERNEL32.dll");
        var bytes = image.Build();
        var pastNul = image.OffsetPastNulOf("msys-2.0.dll");
        Assert.True(PeImports.ImportsMsys2(new MemoryStream(bytes)), "the whole image");

        for (var length = 0; length < bytes.Length; length++)
        {
            var result = PeImports.ImportsMsys2(new MemoryStream(bytes, 0, length));
            if (length < pastNul)
                Assert.False(result, $"cut at {length}");
        }
    }

    [Fact]
    public void ImportedNames_OfARealAssembly()
    {
        // A PE32 IL image: objdump -p shows one "DLL Name: mscoree.dll".
        var path = typeof(MsysTarget).Assembly.Location;
        using (var file = File.OpenRead(path))
            Assert.Equal(["mscoree.dll"], PeImports.ImportedNames(file)!);
        Assert.False(PeImports.ImportsMsys2(path));
    }

    [Fact]
    public void ImportsMsys2_AMissingFile_IsFalse()
    {
        var folder = Path.Combine(Path.GetTempPath(), "tswap-peimports-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            Assert.False(PeImports.ImportsMsys2(Path.Combine(folder, "missing.exe")));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
