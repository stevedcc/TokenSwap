using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T61 (#197), Task 1: this machine's two seen files (<see cref="SeenState"/>): the strict format 1 reader with its
/// tolerant <c>Format</c> pre-pass, the compact writer, and the ways a file can fail (Missing, Damaged, Unreadable,
/// Newer). The rows that need a command (a failed read at an operation's start, at save, in flight) are in
/// <see cref="RollbackDetectionTests"/>.
/// </summary>
public sealed class SeenStateTests : IDisposable
{
    private static readonly byte[] VaultId = Convert.FromHexString("0123456789abcdef0011223344556677");
    private const string Prefix = "0123456789abcdef";
    private static readonly string FileA = new('a', 64);
    private static readonly string FileB = new('b', 64);
    private static readonly byte[] OriginA = Enumerable.Repeat((byte)0xA1, 16).ToArray();

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tswap-seen-" + Guid.NewGuid().ToString("N"));
    private readonly StringWriter _warnings = new();
    private readonly SeenState _seen;
    private int _writes;

    public SeenStateTests()
    {
        Directory.CreateDirectory(_dir);
        _seen = new SeenState(_dir, DirectoryOwnerMatcher.Default, _warnings);
        _seen.Write = (path, bytes) =>
        {
            _writes++;
            DirectoryOwnerMatcher.Default.WriteAtomic(path, bytes, keepMode: false);
        };
    }

    public void Dispose() => Directory.Delete(_dir, true);

    private static Stamp S(long ms, uint logical = 0) => new(new Hlc(ms, logical), OriginA);

    private static RecordFloor Floor(long w, long v, Stamp? burn = null, bool deleted = false,
        IReadOnlyList<FloorEntry>? discarded = null, IReadOnlyList<Stamp>? retired = null) =>
        new(S(w), S(v), deleted, burn, discarded ?? [], retired ?? []);

    private string RecordsPath => _seen.RecordsPath(VaultId);

    private void WriteRaw(string json) => File.WriteAllText(RecordsPath, json);

    private void Save(IReadOnlyDictionary<string, RecordFloor> floors) => _seen.SaveRecords(VaultId, _ => floors);

    private static string St(long ms) => SeenState.StampText(S(ms));

    /// <summary>A format 1 file around one record's JSON.</summary>
    private static string Doc(string recordJson, string? file = null) =>
        $"{{\"Format\":1,\"Vault\":\"{Prefix}\",\"Records\":{{\"{file ?? FileA}\":{recordJson}}}}}";

    private (SeenFileState State, string Warning) ReadState()
    {
        var before = _warnings.ToString().Length;
        var state = _seen.ReadRecords(VaultId).State;
        return (state, _warnings.ToString()[before..]);
    }

    private void AssertDamaged(string reasonStart)
    {
        var (state, warning) = ReadState();
        Assert.Equal(SeenFileState.Damaged, state);
        Assert.Contains($"{RecordsPath} can't be read ({reasonStart}", warning);
        Assert.Contains("this machine starts tracking record versions again from now.", warning);
        Assert.Empty(_seen.ReadRecords(VaultId).Floors);
    }

    private void AssertNewer()
    {
        var bytes = File.ReadAllBytes(RecordsPath);
        var (state, warning) = ReadState();
        Assert.Equal(SeenFileState.Newer, state);
        Assert.Equal($"Warning: {RecordsPath} was written by a newer tswap; this one doesn't use or change it.{Environment.NewLine}", warning);
        // Never written: a save after it (a write command's) leaves the bytes.
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) });
        Assert.Equal(bytes, File.ReadAllBytes(RecordsPath));
    }

    [Fact]
    public void Saved_HasNoStateMember()
    {
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) });
        var text = File.ReadAllText(RecordsPath);
        Assert.DoesNotContain("State", text);
        Assert.StartsWith($"{{\"Format\":1,\"Vault\":\"{Prefix}\",\"Records\":{{", text);
    }

    [Fact]
    public void LineFeedInsideAStamp_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5)}\\n\",\"Version\":\"{St(5)}\"}}"));
        AssertDamaged($"record {FileA}'s Write is not a stamp");
    }

    [Fact]
    public void Saved_ReadBack_Equal_LowerCaseNames()
    {
        var floors = new Dictionary<string, RecordFloor>
        {
            [FileA] = Floor(5, 5, burn: S(7), discarded: [new FloorEntry(S(2), true), new FloorEntry(S(3), false)], retired: [S(1)]),
            [FileB] = Floor(9, 8, deleted: true),
        };
        Save(floors);
        Assert.Equal($"seen-records-{Prefix}.json", Path.GetFileName(RecordsPath));
        Assert.Equal($"seen-keyring-{Prefix}", Path.GetFileName(_seen.KeyringPath(VaultId)));
        var read = _seen.ReadRecords(VaultId);
        Assert.Equal(SeenFileState.Present, read.State);
        Assert.Equal(2, read.Floors.Count);
        foreach (var (file, floor) in floors)
            AssertSameFloor(floor, read.Floors[file]);
    }

    private static void AssertSameFloor(RecordFloor expected, RecordFloor actual)
    {
        Assert.Equal((expected.Write, expected.Version, expected.Deleted, expected.Burn), (actual.Write, actual.Version, actual.Deleted, actual.Burn));
        Assert.Equal(expected.Discarded, actual.Discarded);
        Assert.Equal(expected.Retired, actual.Retired);
    }

    [Fact]
    public void SavedTwice_SecondWritesNothing()
    {
        var floors = new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) };
        Save(floors);
        var bytes = File.ReadAllBytes(RecordsPath);
        var mtime = File.GetLastWriteTimeUtc(RecordsPath);
        Save(floors);
        Assert.Equal(1, _writes);
        Assert.Equal(bytes, File.ReadAllBytes(RecordsPath));
        Assert.Equal(mtime, File.GetLastWriteTimeUtc(RecordsPath));
    }

    [Fact]
    public void NotJson_Damaged() { WriteRaw("not json"); AssertDamaged("it is not valid JSON)"); }

    [Fact]
    public void UpperCaseHexStamp_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5).ToUpperInvariant()}\",\"Version\":\"{St(5)}\"}}"));
        AssertDamaged($"record {FileA}'s Write is not a stamp");
    }

    [Fact]
    public void PlusSignStamp_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"+5.0@{Hex()}\",\"Version\":\"{St(5)}\"}}"));
        AssertDamaged($"record {FileA}'s Write is not a stamp");
    }

    [Fact]
    public void MinusZeroStamp_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"-0.0@{Hex()}\",\"Version\":\"{St(5)}\"}}"));
        AssertDamaged($"record {FileA}'s Write is not a stamp");
    }

    [Fact]
    public void DuplicateMember_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5)}\",\"Write\":\"{St(6)}\",\"Version\":\"{St(5)}\"}}"));
        AssertDamaged("it doesn't follow format 1 at ");
    }

    [Fact]
    public void UnknownMember_Damaged_NamesItsPath()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5)}\",\"Version\":\"{St(5)}\",\"X\":1}}"));
        var (_, warning) = ReadState();
        Assert.Contains($"it doesn't follow format 1 at $.Records.{FileA}.X)", warning);
    }

    [Fact]
    public void KeyOf63Hex_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5)}\",\"Version\":\"{St(5)}\"}}", new string('a', 63)));
        AssertDamaged("a key is not a record file name)");
    }

    [Fact]
    public void StampInBothLists_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5)}\",\"Version\":\"{St(5)}\",\"Discarded\":[{{\"Stamp\":\"{St(1)}\"}}],\"Retired\":[\"{St(1)}\"]}}"));
        AssertDamaged($"record {FileA} lists a stamp twice)");
    }

    [Fact]
    public void NegativeMilliseconds_RoundTrip()
    {
        var floor = new RecordFloor(S(-5), S(-5), false, S(-4), [], []);
        Save(new Dictionary<string, RecordFloor> { [FileA] = floor });
        Assert.Contains("\"-5.0@", File.ReadAllText(RecordsPath));
        var (state, warning) = ReadState();
        Assert.Equal(SeenFileState.Present, state);
        Assert.Empty(warning);
        AssertSameFloor(floor, _seen.ReadRecords(VaultId).Floors[FileA]);
        Save(new Dictionary<string, RecordFloor> { [FileA] = floor });
        Assert.Equal(1, _writes);
    }

    [Fact]
    public void Format2_Newer() { WriteRaw($"{{\"Format\":2,\"Vault\":\"{Prefix}\",\"Records\":{{}}}}"); AssertNewer(); }

    [Fact]
    public void RetiredOnly_RoundTrip_DiscardedOmitted()
    {
        var floor = Floor(5, 5, retired: [S(1)]);
        Save(new Dictionary<string, RecordFloor> { [FileA] = floor });
        Assert.DoesNotContain("Discarded", File.ReadAllText(RecordsPath));
        AssertSameFloor(floor, _seen.ReadRecords(VaultId).Floors[FileA]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(typeof(FileNotFoundException))]
    [InlineData(typeof(DirectoryNotFoundException))]
    public void Missing_NoText_BaselineAtNextSave(Type? thrown)
    {
        if (thrown is not null)
            _seen.Read = _ => throw (Exception)Activator.CreateInstance(thrown, "gone")!;
        var (state, warning) = ReadState();
        Assert.Equal(SeenFileState.Missing, state);
        var (keyringState, _) = _seen.ReadKeyring(VaultId);
        Assert.Equal(SeenFileState.Missing, keyringState);
        Assert.Empty(_warnings.ToString());
        Assert.Empty(warning);
        _seen.Read = null;
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) });
        Assert.True(File.Exists(RecordsPath));
    }

    [Fact]
    public void SaveRecords_AppliesToWhatIsOnDiskNow()
    {
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) });
        IReadOnlyDictionary<string, RecordFloor>? seenByApply = null;
        _ = _seen.ReadRecords(VaultId);
        // Another writer between this operation's read and its save.
        File.WriteAllBytes(RecordsPath, SeenState.Serialize(Prefix, new Dictionary<string, RecordFloor> { [FileB] = Floor(7, 7) }));
        _seen.SaveRecords(VaultId, disk => { seenByApply = disk; return disk; });
        Assert.Equal([FileB], seenByApply!.Keys);
    }

    [Fact]
    public void SeenKeyring_AnotherVault_OrUndecodable_Damaged()
    {
        var other = new Keyring(3, new byte[16], 1, []);
        File.WriteAllBytes(_seen.KeyringPath(VaultId), KeyringCodec.Encode(other));
        Assert.Equal(SeenFileState.Damaged, _seen.ReadKeyring(VaultId).State);
        Assert.Contains("can't be read (it holds another vault's keyring); this machine starts tracking the keyring's slots again from now.", _warnings.ToString());
        File.WriteAllBytes(_seen.KeyringPath(VaultId), [3, 1, 2]);
        Assert.Equal(SeenFileState.Damaged, _seen.ReadKeyring(VaultId).State);
        Assert.Contains("can't be read (it isn't a keyring this tswap reads (Malformed keyring: shorter than the header));", _warnings.ToString());
    }

    [Fact]
    public void SeenKeyring_FirstByte4_Newer_NeverWritten()
    {
        var bytes = KeyringCodec.Encode(new Keyring(3, VaultId, 1, [Slot(1)]));
        bytes[0] = 4;
        File.WriteAllBytes(_seen.KeyringPath(VaultId), bytes);
        Assert.Equal(SeenFileState.Newer, _seen.ReadKeyring(VaultId).State);
        _seen.SaveKeyring(new Keyring(3, VaultId, 1, [Slot(1), Slot(2)]), [Slot(2)]);
        Assert.Equal(bytes, File.ReadAllBytes(_seen.KeyringPath(VaultId)));
        Assert.Equal(1, _warnings.ToString().Split("was written by a newer tswap").Length - 1);
    }

    [Fact]
    public void ReadThrowsIOException_Unreadable_NothingWritten()
    {
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) });
        var bytes = File.ReadAllBytes(RecordsPath);
        _seen.Read = _ => throw new IOException("EIO");
        var (state, warning) = ReadState();
        Assert.Equal(SeenFileState.Unreadable, state);
        Assert.Equal($"Warning: {RecordsPath} can't be read now (EIO); rollback detection skips this command.{Environment.NewLine}", warning);
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(9, 9) });
        Assert.Equal(SeenFileState.Unreadable, _seen.ReadKeyring(VaultId).State);
        _seen.SaveKeyring(new Keyring(3, VaultId, 1, [Slot(1)]), [Slot(1)]);
        Assert.Equal(bytes, File.ReadAllBytes(RecordsPath));
        Assert.False(File.Exists(_seen.KeyringPath(VaultId)));
        Assert.Equal(1, _writes);
        Assert.Equal(1, _warnings.ToString().Split($"{RecordsPath} can't be read now").Length - 1);
    }

    [Theory]
    [InlineData("3")]
    [InlineData("5000000000")]
    [InlineData("2.0")]
    [InlineData("1e3")]
    [InlineData("5000000000.0")]
    [InlineData("1e308")]
    [InlineData("1e400")]
    [InlineData("1.5")]
    public void FormatAboveOne_Newer(string format)
    {
        WriteRaw($"{{\"Format\":{format},\"Vault\":\"{Prefix}\",\"Records\":{{}}}}");
        AssertNewer();
    }

    [Fact]
    public void Format2_WithUnknownMemberAndOtherStampSpelling_Newer()
    {
        WriteRaw($"{{\"Format\":2,\"Vault\":\"{Prefix}\",\"Y\":true,\"Records\":{{\"{FileA}\":{{\"Write\":\"+5.0@X\",\"Version\":\"5\"}}}}}}");
        AssertNewer();
    }

    [Theory]
    [InlineData("1e0")]
    [InlineData("0.5")]
    [InlineData("-3.0")]
    [InlineData("1.0")]
    [InlineData("\"1\"")]
    [InlineData("null")]
    public void FormatNotAWholeNumber_Damaged(string format)
    {
        WriteRaw($"{{\"Format\":{format},\"Vault\":\"{Prefix}\",\"Records\":{{}}}}");
        AssertDamaged("its Format is not a whole number)");
    }

    [Fact]
    public void Format0_Damaged() { WriteRaw($"{{\"Format\":0,\"Vault\":\"{Prefix}\",\"Records\":{{}}}}"); AssertDamaged("its Format is 0, not 1)"); }

    [Fact]
    public void NoFormat_Damaged() { WriteRaw($"{{\"Vault\":\"{Prefix}\",\"Records\":{{}}}}"); AssertDamaged("it has no Format)"); }

    [Fact]
    public void RecordsKeyListedTwice_Damaged_NeitherFloorUsed()
    {
        // MiMo r10 M-2's hard gate: System.Text.Json's AllowDuplicateProperties = false refuses a repeated dictionary key.
        WriteRaw($"{{\"Format\":1,\"Vault\":\"{Prefix}\",\"Records\":{{" +
            $"\"{FileA}\":{{\"Write\":\"{St(9)}\",\"Version\":\"{St(9)}\"}},\"{FileA}\":{{\"Write\":\"{St(5)}\",\"Version\":\"{St(5)}\"}}}}}}");
        AssertDamaged("it doesn't follow format 1");
    }

    [Fact]
    public void RootRecordsListedTwice_Damaged()
    {
        WriteRaw($"{{\"Format\":1,\"Vault\":\"{Prefix}\",\"Records\":{{}},\"Records\":{{}}}}");
        AssertDamaged("it doesn't follow format 1");
    }

    [Fact]
    public void FormatStringThenTwo_Newer() { WriteRaw("{\"Format\":\"x\",\"Format\":2}"); AssertNewer(); }

    [Fact]
    public void FormatTwoThenString_Newer() { WriteRaw("{\"Format\":2,\"Format\":\"x\"}"); AssertNewer(); }

    [Fact]
    public void FormatOneThenTwo_Newer() { WriteRaw($"{{\"Format\":1,\"Format\":2,\"Vault\":\"{Prefix}\",\"Records\":{{}}}}"); AssertNewer(); }

    [Fact]
    public void FormatOneTwice_Damaged() { WriteRaw($"{{\"Format\":1,\"Format\":1,\"Vault\":\"{Prefix}\",\"Records\":{{}}}}"); AssertDamaged("it doesn't follow format 1"); }

    [Fact]
    public void FormatOneThenZero_Damaged() { WriteRaw($"{{\"Format\":1,\"Format\":0,\"Vault\":\"{Prefix}\",\"Records\":{{}}}}"); AssertDamaged("its Format is 0, not 1)"); }

    [Fact]
    public void RootArray_Damaged() { WriteRaw("[]"); AssertDamaged("it is not a JSON object)"); }

    [Fact]
    public void BurnedNull_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5)}\",\"Version\":\"{St(5)}\",\"Discarded\":[{{\"Stamp\":\"{St(1)}\",\"Burned\":null}}]}}"));
        AssertDamaged($"record {FileA}'s Burned is null)");
    }

    [Fact]
    public void BurnNull_Damaged()
    {
        WriteRaw(Doc($"{{\"Write\":\"{St(5)}\",\"Version\":\"{St(5)}\",\"Burn\":null}}"));
        AssertDamaged($"record {FileA}'s Burn is null)");
    }

    [Fact]
    public void VaultNull_Damaged() { WriteRaw("{\"Format\":1,\"Vault\":null,\"Records\":{}}"); AssertDamaged("it has a null Vault)"); }

    [Fact]
    public void VaultNotAVaultId_Damaged() { WriteRaw("{\"Format\":1,\"Vault\":\"XYZ\",\"Records\":{}}"); AssertDamaged("its Vault is not a vault id)"); }

    [Fact]
    public void AnotherVault_Damaged() { WriteRaw("{\"Format\":1,\"Vault\":\"ffffffffffffffff\",\"Records\":{}}"); AssertDamaged("it names another vault (ffffffffffffffff))"); }

    [Fact]
    public void NothingToSave_NoFileWritten()
    {
        _seen.SaveRecords(VaultId, floors => floors);
        _seen.SaveKeyring(new Keyring(3, VaultId, 1, []), []);
        Assert.Empty(Directory.GetFiles(_dir));
    }

    /// <summary>True when this folder's file system treats names that differ only in case as one file (probed, not by OS).</summary>
    private bool CaseInsensitive()
    {
        var probe = Path.Combine(_dir, "case-probe-a");
        File.WriteAllBytes(probe, [1]);
        try
        {
            return File.Exists(Path.Combine(_dir, "CASE-PROBE-A"));
        }
        finally
        {
            File.Delete(probe);
        }
    }

    [Fact]
    public void KeyringFiles_ExactNamesOnly()
    {
        File.WriteAllBytes(Path.Combine(_dir, $"seen-keyring-{Prefix}.0123456789ab.tmp"), [1]);
        // On a case-insensitive file system the upper-case name is the same file as tswap's; only where the two are
        // separate files does the upper-case one test that a name tswap never writes is left out.
        if (!CaseInsensitive())
            File.WriteAllBytes(Path.Combine(_dir, $"seen-keyring-{Prefix.ToUpperInvariant()}"), [1]);
        File.WriteAllBytes(Path.Combine(_dir, $"seen-keyring-{Prefix}"), [1]);
        Assert.Equal([$"seen-keyring-{Prefix}"], _seen.KeyringFiles());
    }

    /// <summary>Re-check round 2 (I-2): the literal part of tswap's name in another case is the same file where case doesn't count.</summary>
    [Fact]
    public void KeyringFiles_TheWholeNameInAnotherCase_ListedExactlyWhenRead()
    {
        var keyring = KeyringCodec.Encode(new Keyring(3, VaultId, 1, [Slot(1)]));
        File.WriteAllBytes(Path.Combine(_dir, $"SEEN-KEYRING-{Prefix}"), keyring);
        var read = _seen.ReadKeyring(VaultId).State != SeenFileState.Missing;
        Assert.Equal(read, _seen.KeyringFiles().Contains($"seen-keyring-{Prefix}"));
        Assert.Equal(CaseInsensitive(), read);
    }

    /// <summary>Re-check round 2 (I-2): a name with a trailing line feed is not tswap's name; it is never read, so never listed.</summary>
    [Fact]
    public void KeyringFiles_ANameWithATrailingLineFeed_NotListed()
    {
        try
        {
            File.WriteAllBytes(Path.Combine(_dir, $"seen-keyring-{Prefix}\n"), KeyringCodec.Encode(new Keyring(3, VaultId, 1, [Slot(1)])));
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
        {
            return; // a file system that refuses the name (Windows) can't hold such a file
        }
        Assert.Equal(SeenFileState.Missing, _seen.ReadKeyring(VaultId).State);
        Assert.Empty(_seen.KeyringFiles());
    }

    /// <summary>
    /// CI on macOS and Windows (01c9daa): KeyringFiles (restore-slots' offered copies) lists exactly the seen-keyring
    /// files the reads use. A file whose on-disk name differs from tswap's only in case is the file ReadKeyring reads on
    /// a case-insensitive file system, so it must be listed (by tswap's name); on a case-sensitive one it is another file,
    /// which neither reads nor lists. Runs on every OS; the two sides agree either way.
    /// </summary>
    [Fact]
    public void KeyringFiles_ListsExactlyWhatReadKeyringReads_WhateverTheCaseOnDisk()
    {
        var keyring = KeyringCodec.Encode(new Keyring(3, VaultId, 1, [Slot(1)]));
        File.WriteAllBytes(Path.Combine(_dir, $"seen-keyring-{Prefix.ToUpperInvariant()}"), keyring);
        var read = _seen.ReadKeyring(VaultId).State != SeenFileState.Missing;
        var listed = _seen.KeyringFiles().Contains($"seen-keyring-{Prefix}");
        Assert.Equal(read, listed);
        Assert.Equal(CaseInsensitive(), read);
    }

    private static Slot Slot(byte id) => new(Enumerable.Repeat(id, 16).ToArray(), new byte[32], [id, 1, 2], SlotKind.Machine, null);

    [Fact]
    public void SaveKeyring_NothingNew_BytesUnchanged()
    {
        var folder = new Keyring(3, VaultId, 1, [Slot(1)]);
        _seen.SaveKeyring(folder, folder.Slots);
        var bytes = File.ReadAllBytes(_seen.KeyringPath(VaultId));
        _seen.SaveKeyring(folder, folder.Slots);
        Assert.Equal(bytes, File.ReadAllBytes(_seen.KeyringPath(VaultId)));
        Assert.Equal(1, _writes);
    }

    [Fact]
    public void SaveKeyring_UnionWithTheFileOnDisk()
    {
        var folder = new Keyring(3, VaultId, 1, []);
        _seen.SaveKeyring(folder, [Slot(1)]);
        // Another writer adds Y.
        var onDisk = KeyringCodec.Decode(File.ReadAllBytes(_seen.KeyringPath(VaultId)));
        File.WriteAllBytes(_seen.KeyringPath(VaultId), KeyringCodec.Encode(onDisk with { Slots = [.. onDisk.Slots, Slot(2)] }));
        _seen.SaveKeyring(folder, [Slot(3)]);
        var saved = KeyringCodec.Decode(File.ReadAllBytes(_seen.KeyringPath(VaultId)));
        Assert.Equal([1, 2, 3], saved.Slots.Select(s => (int)s.SlotId[0]));
    }

    [Fact]
    public void WriteSeamThrows_OldFilesIntact_OneWarning()
    {
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) });
        _seen.SaveKeyring(new Keyring(3, VaultId, 1, []), [Slot(1)]);
        var records = File.ReadAllBytes(RecordsPath);
        var keyring = File.ReadAllBytes(_seen.KeyringPath(VaultId));
        _seen.Write = (_, _) => throw new IOException("disk full");
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(9, 9) });
        _seen.SaveKeyring(new Keyring(3, VaultId, 1, []), [Slot(2)]);
        Assert.Equal(records, File.ReadAllBytes(RecordsPath));
        Assert.Equal(keyring, File.ReadAllBytes(_seen.KeyringPath(VaultId)));
        Assert.Equal($"Warning: {RecordsPath} can't be written (disk full); rollback detection goes on from what was saved before.{Environment.NewLine}",
            _warnings.ToString());
        AssertSameFloor(Floor(5, 5), _seen.ReadRecords(VaultId).Floors[FileA]);
    }

    [Fact]
    public void WriteSeamThrowsOwnerSwitchException_Propagates()
    {
        _seen.Write = (_, _) => throw new OwnerSwitchException("switch failed", 5);
        var ex = Assert.Throws<OwnerSwitchException>(() => Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) }));
        Assert.Equal(5, ex.ExitCode);
        Assert.Empty(_warnings.ToString());
    }

    [UnixFact("Unix file modes")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Chmodded0644_Narrowed_AtTheNextChangingSave()
    {
        _seen.Write = null; // the production write
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(5, 5) });
        File.SetUnixFileMode(RecordsPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        Save(new Dictionary<string, RecordFloor> { [FileA] = Floor(6, 6) });
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(RecordsPath));
    }

    private static string Hex() => Convert.ToHexStringLower(OriginA);
}
