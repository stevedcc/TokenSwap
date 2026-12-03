using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;
using static TswapTests.RecordVaultTestSupport;
using static TswapTests.RollbackTexts;

namespace TswapTests;

/// <summary>
/// Brief T61 (#197), Task 3: the keyring check against this machine's <c>seen-keyring</c>, the own-slot unlock texts and
/// <c>vault restore-slots</c>. The router is a TPM machine; the desktop joins its vault folder with key A.
/// </summary>
public sealed class KeyringRollbackTests : IDisposable
{
    private readonly SimulatedYubiKeyService _keys = SimulatedYubiKeyService.WithKeys(SerialA, SerialB);
    private readonly FleetMachine _router;
    private readonly FleetMachine _desktop;
    private readonly byte[] _tpm = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

    public KeyringRollbackTests()
    {
        _router = new FleetMachine("kr-router", _keys) { Tpm = _tpm };
        _desktop = new FleetMachine("kr-desktop", _keys);
        _keys.PluggedIn = [];
        _router.Ok("", "init", "--tpm");
    }

    public void Dispose()
    {
        _router.Dispose();
        _desktop.Dispose();
    }

    private string KeyringPath => Path.Combine(_router.VaultDir!, "keyring");

    private Keyring Folder => KeyringCodec.Decode(File.ReadAllBytes(KeyringPath));

    private string SeenKeyring(FleetMachine m) => Directory.GetFiles(m.Dir, "seen-keyring-*").Single();

    private static string Id8(string base64) => Convert.ToHexStringLower(Convert.FromBase64String(base64))[..8];

    /// <summary>The desktop (key A) joins the router's folder; the router then sees its slot.</summary>
    private void Join()
    {
        var request = _desktop.PathOf("request.json");
        var approve = _desktop.PathOf("approve.json");
        _keys.PluggedIn = [SerialA];
        _desktop.Ok("", "slot", "request", request);
        _router.Ok("", "slot", "approve", request, approve);
        _desktop.Ok("", "slot", "accept", approve, "--vault-dir", _router.VaultDir!);
        _router.Ok("", "slots");
        _keys.PluggedIn = [];
    }

    private void Replace(Func<Slot, bool> keep)
    {
        var folder = Folder;
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(folder with { Slots = [.. folder.Slots.Where(keep)] }));
    }

    private bool IsSlot(Slot s, FleetMachine m) => s.SlotId.AsSpan().SequenceEqual(Convert.FromBase64String(m.Config.KeyringSlotId!));

    [Fact]
    public void DesktopsSlotLost_RouterNames_TheLostSlotLine()
    {
        Join();
        Replace(s => !IsSlot(s, _desktop));
        var err = _router.Run("", "names").Err;
        Assert.Contains($"⚠ The vault folder's keyring has lost 1 slot this machine saw before: {Id8(_desktop.Config.KeyringSlotId!)} (YubiKey). " +
            "The keyring file was replaced by an older copy (a sync restore, a stale copy, or someone with access to the folder); machines whose " +
            $"slot is missing can't open the vault. Put it back with {Sudo("vault restore-slots")}.", err);
    }

    [Fact]
    public void OnlyTheRecoverySlotLeft_RouterSaysItSawIt_ThenRestoreSlotsWithNoUnlock_PutsBothBack()
    {
        Join();
        Replace(s => s.Kind == SlotKind.Recovery);
        var (exit, _, err) = _router.Run("", "names");
        Assert.NotEqual(0, exit);
        Assert.Contains($"This machine's slot {Id8(_router.Config.KeyringSlotId!)} is missing from the keyring in {_router.VaultDir}, though this " +
            "machine saw it there before: the keyring file was replaced by an older copy. config.json is fine. Put the slot back with " +
            $"{Sudo("vault restore-slots")}.", err);
        Assert.Contains("has lost 2 slots this machine saw before", err);
        Assert.DoesNotContain("Config is corrupted", err);

        _router.Tpm = null; // any unlock would throw
        _keys.PluggedIn = [];
        var restore = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.True(restore.Exit == 0, restore.Err);
        Assert.Contains("✓ Put back 2 slot(s) in", restore.Out);
        Assert.True(Folder.Slots.Any(s => IsSlot(s, _router)) && Folder.Slots.Any(s => IsSlot(s, _desktop)));
        _router.Tpm = _tpm;
        Assert.Equal(0, _router.Run("", "names").Exit);
        _keys.PluggedIn = [SerialA];
        Assert.Equal(0, _desktop.Run("", "names").Exit);
    }

    [Fact]
    public void TpmOnly_OwnSlotLost_NoHint_TpmNotAsked()
    {
        _router.Ok("", "names");
        Replace(s => !IsSlot(s, _router));
        _router.Tpm = null; // the pre-check runs before any hardware: a TPM call would fail differently
        var err = _router.Run("", "names").Err;
        Assert.Contains("though this machine saw it there before", err);
        Assert.DoesNotContain("Config is corrupted", err);
        Assert.DoesNotContain(VaultUnlocker.ForeignHardwareSlotHint, err);
    }

    [Fact]
    public void TpmOnly_OwnSlotLost_NoSeenKeyring_MayHaveBeenReplaced()
    {
        _router.Ok("", "names");
        File.Delete(SeenKeyring(_router));
        Replace(s => !IsSlot(s, _router));
        var err = _router.Run("", "names").Err;
        Assert.Contains($"This machine's slot {Id8(_router.Config.KeyringSlotId!)} is missing from the keyring in {_router.VaultDir}. The keyring " +
            "file may have been replaced by an older copy; config.json is fine. Copy the current keyring from another machine or a backup into the vault folder.", err);
        Assert.DoesNotContain(VaultUnlocker.ForeignHardwareSlotHint, err);
    }

    [Fact]
    public void TpmOnly_OwnSlotDiffers_TheDiffersText_NoHint()
    {
        _router.Ok("", "names");
        var folder = Folder;
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(folder with
        {
            Slots = [.. folder.Slots.Select(s => IsSlot(s, _router) ? s with { Wrapped = [.. s.Wrapped.Select(b => (byte)(b ^ 1))] } : s)],
        }));
        var err = _router.Run("", "names").Err;
        Assert.Contains($"This machine's slot {Id8(_router.Config.KeyringSlotId!)} in the keyring in {_router.VaultDir} differs from the one this " +
            "machine saw: the keyring was damaged or tampered with.", err);
        Assert.Contains($"on each other machine, so slots added since this machine last read the keyring come back too.", err);
        Assert.DoesNotContain(VaultUnlocker.ForeignHardwareSlotHint, err);
    }

    [Fact]
    public void TpmOnly_SeenCopyPresent_OwnSlotsHwBlobStripped_TheDiffersText()
    {
        _router.Ok("", "names");
        var folder = Folder;
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(folder with { Slots = [.. folder.Slots.Select(s => s with { HwBlob = null })] }));
        var (exit, _, err) = _router.Run("", "names");
        Assert.NotEqual(0, exit);
        Assert.Contains($"This machine's slot {Id8(_router.Config.KeyringSlotId!)} in the keyring in {_router.VaultDir} differs from the one this " +
            "machine saw: the keyring was damaged or tampered with.", err);
    }

    [Fact]
    public void TpmOnly_KeyringSlotIdNull_NoMachineSlot_TheMachineSlotText()
    {
        _router.Ok("", "names");
        var config = _router.Config with { KeyringSlotId = null };
        File.WriteAllText(_router.ConfigPath, System.Text.Json.JsonSerializer.Serialize(config, TswapJsonContext.Default.Config));
        Replace(s => s.Kind == SlotKind.Recovery);
        var err = _router.Run("", "names").Err;
        Assert.Contains($"This machine's machine slot is missing from the keyring in {_router.VaultDir}. The keyring file may have been replaced by an " +
            "older copy; config.json is fine.", err);
        Assert.DoesNotContain("Config is corrupted", err);
    }

    [Fact]
    public void DesktopLosesItsOwnSlot_WithAndWithoutSeen()
    {
        Join();
        _keys.PluggedIn = [SerialA];
        _desktop.Ok("", "names");
        Replace(s => !IsSlot(s, _desktop));
        var err = _desktop.Run("", "names").Err;
        Assert.Contains($"This machine's slot {Id8(_desktop.Config.KeyringSlotId!)} is missing from the keyring in {_router.VaultDir}, though this machine saw it there before", err);
        Assert.DoesNotContain("expected exactly 2 YubiKey serials", err);
        File.Delete(SeenKeyring(_desktop));
        err = _desktop.Run("", "names").Err;
        Assert.Contains("The keyring file may have been replaced by an older copy; config.json is fine.", err);
        Assert.DoesNotContain("Config is corrupted", err);
    }

    [Fact]
    public void AnotherKOfTheSameVault_KeyringDiffersWarning_SeenUnchanged_RestoreSlotsRefuses()
    {
        _router.Ok("", "names");
        var seen = File.ReadAllBytes(SeenKeyring(_router));
        var folder = Folder;
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(folder with { K = 2 }));
        var err = _router.Run("", "names").Err;
        Assert.Contains("have a different keyring version or k, which tswap never changes", err);
        Assert.DoesNotContain("has lost", err);
        Assert.Equal(seen, File.ReadAllBytes(SeenKeyring(_router)));
        var restore = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(1, restore.Exit);
        Assert.Contains("have a different keyring version or k", restore.Err);
        Assert.Contains("Nothing was put back.", restore.Err);
        File.Delete(SeenKeyring(_router));
        Assert.DoesNotContain("different keyring version", _router.Run("", "names").Err);
        Assert.True(File.Exists(SeenKeyring(_router)));
    }

    [Fact]
    public void ADifferingSlotThatIsntOwn_Warning_NotAdded_OthersAdded()
    {
        Join();
        var folder = Folder;
        var extra = new Slot(Enumerable.Repeat((byte)0x77, 16).ToArray(), new byte[32], [1, 2, 3], SlotKind.Machine, null);
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(folder with
        {
            Slots = [.. folder.Slots.Select(s => IsSlot(s, _desktop) ? s with { Wrapped = [.. s.Wrapped.Select(b => (byte)(b ^ 1))] } : s), extra],
        }));
        var err = _router.Run("", "names").Err;
        Assert.Contains($"Warning: slot {Id8(_desktop.Config.KeyringSlotId!)} in the vault folder's keyring differs from the one this machine saw.", err);
        var seen = KeyringCodec.Decode(File.ReadAllBytes(SeenKeyring(_router)));
        Assert.Contains(seen.Slots, s => s.SlotId.AsSpan().SequenceEqual(extra.SlotId));
        Assert.DoesNotContain(seen.Slots, s => IsSlot(s, _desktop) && s.Wrapped.AsSpan().SequenceEqual(folder.Slots.First(f => IsSlot(f, _desktop)).Wrapped.Select(b => (byte)(b ^ 1)).ToArray()));
    }

    [Fact]
    public void ASlotAccepted_IsSeenAtOnce_ThenLostBeforeAnotherRead_Named()
    {
        _router.Ok("", "names");
        var before = File.ReadAllBytes(KeyringPath);
        Join(); // the accept writes the keyring (WriteKeyring then SaveKeyring)
        var seen = KeyringCodec.Decode(File.ReadAllBytes(SeenKeyring(_desktop)));
        Assert.Contains(seen.Slots, s => IsSlot(s, _desktop));
        File.WriteAllBytes(KeyringPath, before);
        Assert.Contains($"{Id8(_desktop.Config.KeyringSlotId!)} (YubiKey)", _router.Run("", "names").Err);
    }

    [Fact]
    public void RestoreSlots_NothingMissing()
    {
        _router.Ok("", "names");
        var bytes = File.ReadAllBytes(KeyringPath);
        var (exit, output, _) = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(0, exit);
        Assert.Contains("Nothing to put back.", output);
        Assert.Equal(bytes, File.ReadAllBytes(KeyringPath));
    }

    [Fact]
    public void RestoreSlots_NoSeenFile_NoRecord()
    {
        _router.Ok("", "names");
        File.Delete(SeenKeyring(_router));
        var (exit, _, err) = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(1, exit);
        Assert.Contains($"This machine has no record of slots for vault {Convert.ToHexStringLower(Folder.VaultId)[..16]}; nothing to put back.", err);
    }

    [Fact]
    public void RestoreSlots_NoKeyringFile_NamesTheSeenCopy()
    {
        _router.Ok("", "names");
        var seen = SeenKeyring(_router);
        File.Delete(KeyringPath);
        var (exit, _, err) = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(1, exit);
        Assert.Contains($"This machine kept a copy of every slot it saw: {seen}. It is a complete keyring; to put it back, copy it to {KeyringPath}.", err);
        Assert.False(File.Exists(KeyringPath));
    }

    [Fact]
    public void RestoreSlots_KeyringTheCodecRefuses_StepOnesShape()
    {
        _router.Ok("", "names");
        File.WriteAllBytes(KeyringPath, [3, 1]);
        var (exit, _, err) = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(1, exit);
        Assert.Contains($"The keyring file {KeyringPath} can't be read: Malformed keyring: shorter than the header.", err);
        Assert.Contains("This machine kept a copy of every slot it saw:", err);
    }

    [Fact]
    public void RestoreSlots_InputRedirectedNoYes_Refused()
    {
        Join();
        Replace(s => !IsSlot(s, _desktop));
        var bytes = File.ReadAllBytes(KeyringPath);
        var (exit, _, err) = _router.Run("", "vault", "restore-slots");
        Assert.Equal(1, exit);
        Assert.Contains("The keyring this machine saw has 1 slot(s) the vault folder's keyring lacks:", err);
        Assert.Contains("Nothing was put back.", err);
        Assert.Equal(bytes, File.ReadAllBytes(KeyringPath));
    }

    [Fact]
    public void RestoreSlots_WithoutSudo_Requires()
    {
        if (Environment.IsPrivilegedProcess)
            return; // only meaningful when this process is unprivileged (Windows CI runs elevated; see SlotCommandTests)
        _router.Sudo = false;
        var (exit, _, err) = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(1, exit);
        Assert.Contains("requires", err);
    }

    [Theory]
    [InlineData("--force")]
    [InlineData("--yes", "--yes")]
    [InlineData("x")]
    public void RestoreSlots_UsageErrors_BeforeSudo(params string[] extra)
    {
        _router.Sudo = false;
        var (exit, _, err) = _router.Run("", ["vault", "restore-slots", .. extra]);
        Assert.Equal(1, exit);
        Assert.Contains("Usage: sudo tswap vault restore-slots [--yes]", err);
        Assert.DoesNotContain("requires", err);
    }

    [Fact]
    public void RestoreSlots_NewerSeenKeyring_NothingPutBack()
    {
        Join();
        var path = SeenKeyring(_router);
        var bytes = File.ReadAllBytes(path);
        bytes[0] = 4;
        File.WriteAllBytes(path, bytes);
        Replace(s => !IsSlot(s, _desktop));
        var keyring = File.ReadAllBytes(KeyringPath);
        var (exit, _, err) = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(1, exit);
        Assert.Contains("was written by a newer tswap; this one doesn't use or change it.", err);
        Assert.Contains("Nothing was put back.", err);
        Assert.Equal(keyring, File.ReadAllBytes(KeyringPath));
        Assert.Equal(bytes, File.ReadAllBytes(path));
    }

    [Fact]
    public void SeenKeyringDamaged_Warning_FreshBaseline()
    {
        _router.Ok("", "names");
        File.WriteAllBytes(SeenKeyring(_router), [3, 1]);
        var (exit, _, err) = _router.Run("", "names");
        Assert.Equal(0, exit);
        Assert.Contains("this machine starts tracking the keyring's slots again from now.", err);
        Assert.Equal(Folder.Slots.Count, KeyringCodec.Decode(File.ReadAllBytes(SeenKeyring(_router))).Slots.Count);
    }

    [Fact]
    public void SeenKeyringUnreadable_Warning_NoLines_RestoreRefuses()
    {
        Join();
        Replace(s => !IsSlot(s, _desktop));
        var path = SeenKeyring(_router);
        var bytes = File.ReadAllBytes(path);
        _router.StoreOpened = store => store.Seen!.Read = p => p == path ? throw new IOException("EIO") : File.ReadAllBytes(p);
        try
        {
            var err = _router.Run("", "names").Err;
            Assert.Contains("can't be read now (EIO); rollback detection skips this command.", err);
            Assert.DoesNotContain("has lost", err);
            var restore = _router.Run("", "vault", "restore-slots", "--yes");
            Assert.Equal(1, restore.Exit);
            Assert.Contains($"This machine's copy of the slots ({path}) can't be read now; nothing was put back. Run this again when it can be read.", restore.Err);
        }
        finally
        {
            _router.StoreOpened = null;
        }
        Assert.Equal(bytes, File.ReadAllBytes(path));
    }

    // ── remaining Task 3 rows ───────────────────────────────────────────────────────

    [Fact]
    public void SecureEnclaveOnly_OwnSlotLost_ThoughThisMachineSawIt_NoHint()
    {
        using var mac = new FleetMachine("kr-se", _keys) { SecureEnclave = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32) };
        mac.Ok("", "init", "--secure-enclave", "--no-touch");
        mac.Ok("", "names");
        var path = Path.Combine(mac.VaultDir!, "keyring");
        var keyring = KeyringCodec.Decode(File.ReadAllBytes(path));
        var own = Convert.FromBase64String(mac.Config.KeyringSlotId!);
        File.WriteAllBytes(path, KeyringCodec.Encode(keyring with { Slots = [.. keyring.Slots.Where(s => !s.SlotId.AsSpan().SequenceEqual(own))] }));
        var err = mac.Run("", "names").Err;
        Assert.Contains("though this machine saw it there before", err);
        Assert.DoesNotContain(VaultUnlocker.ForeignHardwareSlotHint, err);
    }

    [Fact]
    public void KeyringSlotIdNull_ItsSlotLost_TheUnwrapFailureAsToday_RestoreSlotsPutsItBack()
    {
        using var m = new FleetMachine("kr-xor", _keys);
        _keys.PluggedIn = [SerialA, SerialB];
        ClassicVaultTestSupport.CreateXorVault(m, secrets: new Dictionary<string, Secret> { ["s"] = new("marker-v", DateTime.UnixEpoch, DateTime.UnixEpoch) });
        m.Ok("1\n", "migrate", "--to-records");
        Assert.Null(m.Config.KeyringSlotId);
        m.Ok("", "names");
        var path = Path.Combine(m.VaultDir!, "keyring");
        var keyring = KeyringCodec.Decode(File.ReadAllBytes(path));
        var first = keyring.Slots.First(s => s.Kind == SlotKind.Machine);
        File.WriteAllBytes(path, KeyringCodec.Encode(keyring with { Slots = [.. keyring.Slots.Where(s => s != first)] }));
        var err = m.Run("", "names").Err;
        // Code review r1 M2: none of the new own-slot texts (KeyringSlotId null takes the first machine slot, today's
        // behaviour). The "unwrap failure" itself can't be observed here: this fixture's legacy pair opens in test mode
        // (TSWAP_TEST_KEY) without unwrapping a slot, so the unlock's outcome is not pinned beyond "no new text".
        Assert.DoesNotContain("This machine's slot", err);
        Assert.DoesNotContain("machine slot is missing", err);
        var restore = m.Run("", "vault", "restore-slots", "--yes");
        Assert.True(restore.Exit == 0, restore.Err);
        Assert.Contains(KeyringCodec.Decode(File.ReadAllBytes(path)).Slots, s => s.SlotId.AsSpan().SequenceEqual(first.SlotId));
        Assert.Equal(0, m.Run("", "names").Exit);
    }

    [Fact]
    public void RestoreSlots_OnAClassicVault_WithoutSudo_TheRecordStoreText()
    {
        using var m = new FleetMachine("kr-classic", _keys);
        _keys.PluggedIn = [SerialA, SerialB];
        ClassicVaultTestSupport.CreateXorVault(m);
        m.Sudo = false;
        var (exit, _, err) = m.Run("", "vault", "restore-slots");
        Assert.Equal(1, exit);
        // The store's classic-vault refusal comes first, as for 'vault merge' (CommandContext.Storage refuses a classic
        // vault for every command but init, migrate and export); the command's own record-store text is behind it.
        Assert.Contains("This is a classic single-file v", err);
        Assert.DoesNotContain("requires", err);
    }

    [Fact]
    public void RestoreSlots_AgainstAnotherVaultsKeyring_NoRecord()
    {
        _router.Ok("", "names");
        var other = Folder with { VaultId = Enumerable.Repeat((byte)0x5C, 16).ToArray() };
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(other));
        var bytes = File.ReadAllBytes(KeyringPath);
        var (exit, _, err) = _router.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(1, exit);
        Assert.Contains($"This machine has no record of slots for vault {Convert.ToHexStringLower(other.VaultId)[..16]}; nothing to put back.", err);
        Assert.Equal(bytes, File.ReadAllBytes(KeyringPath));
    }

    [Fact]
    public void TheConfigPointedAtAnotherVault_ItsOwnBaseline_TheFirstUntouched()
    {
        _router.Ok("", "names");
        var first = SeenKeyring(_router);
        var firstBytes = File.ReadAllBytes(first);
        using var other = new FleetMachine("kr-other", _keys) { Tpm = _tpm };
        other.Ok("", "init", "--tpm");
        File.WriteAllText(_router.ConfigPath, System.Text.Json.JsonSerializer.Serialize(_router.Config with { VaultDir = other.VaultDir, VaultId = other.Config.VaultId },
            TswapJsonContext.Default.Config));
        _router.Run("", "names");
        Assert.Equal(2, Directory.GetFiles(_router.Dir, "seen-keyring-*").Length);
        Assert.Equal(firstBytes, File.ReadAllBytes(first));
    }

    [Fact]
    public void TwoCommandsSeenKeyringWritesInterleaved_AUnionOfBoth()
    {
        _router.Ok("", "names");
        var vaultId = Folder.VaultId;
        var p1 = new SeenState(_router.Dir, DirectoryOwnerMatcher.Default, null);
        var p2 = new SeenState(_router.Dir, DirectoryOwnerMatcher.Default, null);
        var y = new Slot(Enumerable.Repeat((byte)0x11, 16).ToArray(), new byte[32], [1], SlotKind.Machine, null);
        var z = new Slot(Enumerable.Repeat((byte)0x22, 16).ToArray(), new byte[32], [2], SlotKind.Machine, null);
        _ = p1.ReadKeyring(vaultId); // P1 read before P2 wrote
        p2.SaveKeyring(Folder, [y]);
        p1.SaveKeyring(Folder, [z]);
        var seen = KeyringCodec.Decode(File.ReadAllBytes(SeenKeyring(_router)));
        Assert.Contains(seen.Slots, s => s.SlotId.AsSpan().SequenceEqual(y.SlotId));
        Assert.Contains(seen.Slots, s => s.SlotId.AsSpan().SequenceEqual(z.SlotId));
    }

    [UnixFact("identity switches")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void UnderSudo_SeenWritesAsTheConfigFoldersOwner_TheKeyringAsTheVaultFoldersOwner()
    {
        Join();
        Replace(s => !IsSlot(s, _desktop));
        foreach (var seenFile in Directory.GetFiles(_router.Dir, "seen-records-*"))
            File.Delete(seenFile);
        var fake = new FileOwnershipTests.FakeOwnership(privileged: true, euid: 0);
        fake.Owners[Path.TrimEndingDirectorySeparator(Path.GetFullPath(_router.VaultDir!))] = (2000, 2000);
        _router.Ownership = new DirectoryOwnerMatcher(fake);
        _router.SudoEscalated = true;
        _router.Run("", "names");
        Assert.True(_router.Run("", "vault", "restore-slots", "--yes").Exit == 0);
        var keyring = KeyringPath;
        Assert.Contains(fake.Switches, sw => sw.Path == Path.GetFullPath(SeenKeyring(_router)) && sw.Uid == 1000);
        Assert.Contains(fake.Switches, sw => sw.Path.StartsWith(Path.Combine(_router.Dir, "seen-records-"), StringComparison.Ordinal) && sw.Uid == 1000);
        Assert.Contains(fake.Switches, sw => sw.Path == Path.GetFullPath(keyring) && sw.Uid == 2000);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(SeenKeyring(_router)));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(keyring));
    }

    [Fact]
    public void TheConfigFolderResolution_AndIsRecordStore_WithBothSeenFilesPresent_Unchanged()
    {
        // A proxy for the PR-time 0.3.2 reader check (Task 5): the seen files beside config.json change nothing a reader decides.
        _router.Ok("marker-v", "ingest", "kr-s");
        _router.Ok("", "names");
        Assert.NotEmpty(Directory.GetFiles(_router.Dir, "seen-records-*"));
        Assert.NotEmpty(Directory.GetFiles(_router.Dir, "seen-keyring-*"));
        Assert.True(VaultStores.IsRecordStore(_router.Dir));
        Assert.IsType<RecordVaultStore>(VaultStores.Open(_router.Dir));
        Assert.Equal(0, _router.Run("", "names").Exit);
    }

    // ── code review r1 (Tasks 3-5): I1, I2, M6 ─────────────────────────────────────

    [Fact]
    public void DesktopLosesItsOwnSlot_WhileKeyBsOneKeySlotStays_NotPluggedIn_ThoughThisMachineSawIt()
    {
        Join();
        _keys.PluggedIn = [SerialB];
        _router.Ok("", "slot", "add", "--yubikey"); // a one-key slot of key B
        _keys.PluggedIn = [SerialA];
        _desktop.Ok("", "names");
        Replace(s => !IsSlot(s, _desktop));
        _keys.PluggedIn = [];
        var (exit, _, err) = _desktop.Run("", "names");
        Assert.NotEqual(0, exit);
        Assert.Contains($"This machine's slot {Id8(_desktop.Config.KeyringSlotId!)} is missing from the keyring in {_router.VaultDir}, though this " +
            "machine saw it there before", err);
        Assert.DoesNotContain("Config is corrupted", err);
    }

    [Fact]
    public void DesktopsOwnSlotDiffers_TheDiffersText_RestoreSlotsSkipsIt_WithTheSameInstruction()
    {
        Join();
        _keys.PluggedIn = [SerialA];
        _desktop.Ok("", "names");
        var folder = Folder;
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(folder with
        {
            Slots = [.. folder.Slots.Select(s => IsSlot(s, _desktop) ? s with { Wrapped = [.. s.Wrapped.Select(b => (byte)(b ^ 1))] } : s)],
        }));
        var id8 = Id8(_desktop.Config.KeyringSlotId!);
        var instruction = $"Then run {Sudo("vault restore-slots")} on each other machine, so slots added since this machine last read the keyring come back too.";
        var (exit, _, err) = _desktop.Run("", "names");
        Assert.NotEqual(0, exit);
        Assert.Contains($"This machine's slot {id8} in the keyring in {_router.VaultDir} differs from the one this machine saw: the keyring was " +
            "damaged or tampered with.", err);
        Assert.Contains(instruction, err);

        var bytes = File.ReadAllBytes(KeyringPath);
        var restore = _desktop.Run("", "vault", "restore-slots", "--yes");
        Assert.Equal(0, restore.Exit);
        Assert.Contains($"Warning: slot {id8} in the vault folder's keyring differs from the one this machine saw.", restore.Err);
        Assert.Contains($"Then run {Cli("vault restore-slots")} on each other machine", restore.Err);
        Assert.Contains("Nothing to put back.", restore.Out);
        Assert.Equal(bytes, File.ReadAllBytes(KeyringPath));
    }

    [Fact]
    public void OnWindows_RestoreSlotsInstructionElevated_UsageLinesLiteralSudo()
    {
        // The row's third clause (the record-store refusal stays literal sudo) is asserted in
        // OnAFolderWithNoVault_TheRecordStoreRefusal_LiteralSudo_OnEveryOs: it can't print on a classic vault or a record
        // store, but it does on a config folder that holds neither.
        Join();
        _keys.PluggedIn = [SerialA];
        _desktop.Ok("", "names");
        var folder = Folder;
        File.WriteAllBytes(KeyringPath, KeyringCodec.Encode(folder with
        {
            Slots = [.. folder.Slots.Select(s => IsSlot(s, _desktop) ? s with { Wrapped = [.. s.Wrapped.Select(b => (byte)(b ^ 1))] } : s)],
        }));
        _desktop.Os = System.Runtime.InteropServices.OSPlatform.Windows;
        Assert.Contains("Then run 'tswap vault restore-slots' (from an elevated command prompt) on each other machine",
            _desktop.Run("", "vault", "restore-slots", "--yes").Err);
        Assert.Contains("Usage: sudo tswap vault restore-slots [--yes]", _desktop.Run("", "vault", "restore-slots", "--force").Err);
        Assert.Contains("Usage: sudo tswap vault accept-rollback <name>… [--file <64 hex>]… | sudo tswap vault accept-rollback --all",
            _desktop.Run("", "vault", "accept-rollback", "--all", "x").Err);
    }

    [Fact]
    public void SeenKeyringNewer_ACommandWarnsOnce_NoSlotLines_BytesUnchanged_SeenNull()
    {
        Join();
        var path = SeenKeyring(_router);
        var bytes = File.ReadAllBytes(path);
        bytes[0] = 4;
        File.WriteAllBytes(path, bytes);
        Replace(s => !IsSlot(s, _desktop));
        var err = _router.Run("", "names").Err;
        Assert.Equal(1, err.Split("was written by a newer tswap; this one doesn't use or change it.").Length - 1);
        Assert.DoesNotContain("has lost", err);
        Assert.DoesNotContain("differs", err);
        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.Null(RecordVaultTestSupport.Store(_router).LoadConfig().KeyringFolder!.Seen);
    }

    /// <summary>
    /// Re-check round 2 (I-1): the record-store refusal is observable where the config folder holds no record store and
    /// no classic vault (no config.json at all): it reads literally "sudo" on every OS, Windows included.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OnAFolderWithNoVault_TheRecordStoreRefusal_LiteralSudo_OnEveryOs(bool windows)
    {
        using var empty = new FleetMachine("kr-empty", _keys);
        if (windows)
            empty.Os = System.Runtime.InteropServices.OSPlatform.Windows;
        var restore = empty.Run("", "vault", "restore-slots");
        Assert.Equal(1, restore.Exit);
        Assert.Contains("'vault restore-slots' works on record-store vaults only. Convert this vault first: sudo tswap migrate --to-records", restore.Err);
        Assert.DoesNotContain("(from an elevated command prompt)", restore.Err);
        var accept = empty.Run("", "vault", "accept-rollback", "x");
        Assert.Equal(1, accept.Exit);
        Assert.Contains("'vault accept-rollback' works on record-store vaults only. Convert this vault first: sudo tswap migrate --to-records", accept.Err);
        Assert.DoesNotContain("(from an elevated command prompt)", accept.Err);
    }
}
