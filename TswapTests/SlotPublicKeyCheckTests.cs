using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// A machine slot's public key in the keyring is authenticated by nothing (the slot wrap's associated data binds the
/// format version, vault id, k and slot id only), so the unlock derives it again from the slot private key it just
/// unwrapped and refuses a keyring whose stored one differs. Both unlock sites: the own backend's slot and a one-key
/// YubiKey slot.
/// </summary>
public class SlotPublicKeyCheckTests
{
    private const int SerialA = 11111111;
    private const int SerialB = 22222222;
    private const string Mismatch = "is not the one that belongs to that slot's private key";

    private static int First(IReadOnlyList<int> serials) => serials[0];

    private sealed class Vault
    {
        public byte[] VaultKey { get; } = RandomNumberGenerator.GetBytes(32);
        public byte[] VaultId { get; } = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
        public List<Slot> Slots { get; } = [];

        public Slot Add(byte[] kek, byte[] hwBlob, byte[]? slotId = null)
        {
            var pair = SlotKeyPair.Generate();
            var slot = MachineSlotWrap.Wrap(VaultKey, pair.PrivateKey, pair.PublicKey,
                slotId ?? RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize), kek,
                KeyringFormat.KeyringFormatVersion, VaultId, 1) with { HwBlob = hwBlob };
            Slots.Add(slot);
            return slot;
        }

        public Slot AddYubiKey(IYubiKeyService keys, int serial)
        {
            var blob = YubiKeySlotBlob.Create(serial, requiresTouch: false);
            var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
            return Add(YubiKeySlotKek.Recover(keys, blob, slotId), blob.Encode(), slotId);
        }

        /// <summary>The slot <paramref name="slotId"/> with another keypair's public key, as a folder writer could leave it.</summary>
        public void ReplacePublicKey(byte[] slotId)
        {
            var i = Slots.FindIndex(s => s.SlotId.AsSpan().SequenceEqual(slotId));
            Slots[i] = Slots[i] with { PublicKey = SlotKeyPair.Generate().PublicKey };
        }

        public Config Config(HardwareBackend? backend, Slot own) => new(
            [], "", TestTime.Fixed, RequiresTouch: false, RngMode: RngMode.System, Backend: backend,
            Keyring: Convert.ToBase64String(KeyringCodec.Encode(new Keyring(KeyringFormat.KeyringFormatVersion, VaultId, 1, Slots))),
            KeyringSlotId: Convert.ToBase64String(own.SlotId));
    }

    private static (Vault Vault, Slot Own, VaultUnlocker Unlocker) TpmVault()
    {
        var machineKey = RandomNumberGenerator.GetBytes(32);
        var vault = new Vault();
        var (kek, hwBlob) = new SimulatedHardwareService(HardwareBackend.Tpm, machineKey).Enrol(password: null);
        var own = vault.Add(kek, hwBlob);
        return (vault, own, new VaultUnlocker(SimulatedYubiKeyService.WithKeys(), overrideKey: null,
            additionalBackends: [new SimulatedHardwareService(HardwareBackend.Tpm, machineKey)]));
    }

    [Fact]
    public void OwnSlot_Untouched_Unlocks()
    {
        var (vault, own, unlocker) = TpmVault();

        Assert.Equal(vault.VaultKey, unlocker.Unlock(vault.Config(HardwareBackend.Tpm, own), First));
    }

    [Fact]
    public void OwnSlot_PublicKeyReplaced_RefusesToUnlock()
    {
        var (vault, own, unlocker) = TpmVault();
        vault.ReplacePublicKey(own.SlotId);

        var ex = Assert.Throws<SlotPublicKeyMismatchException>(() => unlocker.Unlock(vault.Config(HardwareBackend.Tpm, own), First));

        Assert.Contains(Mismatch, ex.Message);
        Assert.Contains(Convert.ToHexStringLower(own.SlotId)[..8], ex.Message);
        // What happened, what was and wasn't done, and which file to restore; nothing that reads like "the wrong key is plugged in".
        Assert.StartsWith("The keyring was altered or is damaged: ", ex.Message);
        Assert.Contains("The unlock stopped there: no further slot is tried, no password is asked for, and the vault was not opened.", ex.Message);
        Assert.Contains("the keyring file in the vault folder, or config.json for a vault that keeps its keyring there", ex.Message);
        Assert.DoesNotContain("this device", ex.Message);
    }

    [Fact]
    public void OneKeySlot_Untouched_Unlocks()
    {
        var keys = SimulatedYubiKeyService.WithKeys(SerialA);
        var vault = new Vault();
        var slot = vault.AddYubiKey(keys, SerialA);

        Assert.Equal(vault.VaultKey, new VaultUnlocker(keys).Unlock(vault.Config(backend: null, slot), First));
    }

    [Fact]
    public void OneKeySlot_PublicKeyReplaced_RefusesToUnlock()
    {
        var keys = SimulatedYubiKeyService.WithKeys(SerialA);
        var vault = new Vault();
        var slot = vault.AddYubiKey(keys, SerialA);
        vault.ReplacePublicKey(slot.SlotId);

        var ex = Assert.Throws<SlotPublicKeyMismatchException>(() => new VaultUnlocker(keys).Unlock(vault.Config(backend: null, slot), First));

        Assert.Contains(Mismatch, ex.Message);
        Assert.Contains(Convert.ToHexStringLower(slot.SlotId)[..8], ex.Message);
    }

    /// <summary>An altered keyring stops the unlock: the next key's untouched slot is not used to open the vault quietly.</summary>
    [Fact]
    public void OneKeySlot_PublicKeyReplaced_StopsTheUnlock_ThoughAnotherKeysSlotWouldOpen()
    {
        var keys = SimulatedYubiKeyService.WithKeys(SerialA, SerialB);
        var vault = new Vault();
        var slotA = vault.AddYubiKey(keys, SerialA);
        vault.AddYubiKey(keys, SerialB);
        vault.ReplacePublicKey(slotA.SlotId);
        keys.PluggedIn = [SerialA, SerialB];

        var ex = Assert.Throws<SlotPublicKeyMismatchException>(
            () => new VaultUnlocker(keys).Unlock(vault.Config(backend: null, slotA), YubiKeySelection.Unattended));

        Assert.Contains(Mismatch, ex.Message);
    }

    [Fact]
    public void YubiKeySlotOpens_PublicKeyReplaced_Throws_NotFalse()
    {
        var keys = SimulatedYubiKeyService.WithKeys(SerialA);
        var vault = new Vault();
        var slot = vault.AddYubiKey(keys, SerialA);
        vault.ReplacePublicKey(slot.SlotId);
        var keyring = new Keyring(KeyringFormat.KeyringFormatVersion, vault.VaultId, 1, vault.Slots);

        Assert.Throws<SlotPublicKeyMismatchException>(
            () => new VaultUnlocker(keys).YubiKeySlotOpens(keyring, vault.Slots[0], YubiKeySlotBlob.Decode(vault.Slots[0].HwBlob!), password: null));
    }

    [Fact]
    public void PublicKeyOf_IsTheKeyGenerateReturned_AndTheOneRebexWrote()
    {
        var pair = SlotKeyPair.Generate();
        Assert.Equal(pair.PublicKey, SlotKeyPair.PublicKeyOf(pair.PrivateKey));

        // The v0.1.0 (Rebex) keypair of SlotKeyPairTests: a slot written then still passes the check.
        Assert.Equal("01456d6abeb3113794f1d64e622445e456c13a0f991e10870aa494feeed3a84a", Convert.ToHexStringLower(
            SlotKeyPair.PublicKeyOf(Convert.FromHexString("08ea29b189e54de4d7cb00f26d169051af633b4f5651bfd4b9cc1ffb64fcdc7c"))));
    }
}
