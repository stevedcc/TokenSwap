using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// The unlock and wrap paths zero their key copies: the 64-byte slot payload (<c>K_v</c> and the slot's X25519 private
/// key), the decoded slot private key, the own backend's <c>KEK_slot</c>, the legacy pair's responses, and the payload
/// <see cref="MachineSlotWrap"/> encodes. Each buffer is seen filled through <see cref="ReleasedSecrets.Observe"/> and
/// is all zero once the call returned.
/// </summary>
public class UnlockZeroingTests
{
    private const int Serial = 11111111;

    private static int NoSelection(IReadOnlyList<int> serials) =>
        throw new InvalidOperationException($"chooseSerial must not be called (got {string.Join(", ", serials)})");

    /// <summary>The buffers released during one call: the reference and a copy of what it held then.</summary>
    private sealed class Released : IDisposable
    {
        private readonly IDisposable _scope;
        public List<(string What, byte[] Buffer, byte[] Held)> Seen { get; } = [];

        public Released() => _scope = ReleasedSecrets.Observe((what, buffer) => Seen.Add((what, buffer, [.. buffer])));

        public void Dispose() => _scope.Dispose();

        /// <summary>The one buffer named <paramref name="what"/>: it was filled when released and is zero now.</summary>
        public byte[] SingleZeroed(string what, int size)
        {
            var (_, buffer, held) = Assert.Single(Seen, s => s.What == what);
            Assert.Equal(size, held.Length);
            Assert.Contains(held, b => b != 0);
            Assert.All(buffer, b => Assert.Equal(0, b));
            return held;
        }
    }

    private static Slot MachineSlot(byte[] vaultKey, byte[] vaultId, byte[] slotId, byte[] kek, byte[] hwBlob, out SlotKeyPair pair)
    {
        pair = SlotKeyPair.Generate();
        return MachineSlotWrap.Wrap(vaultKey, pair.PrivateKey, pair.PublicKey, slotId, kek,
            KeyringFormat.KeyringFormatVersion, vaultId, 1) with { HwBlob = hwBlob };
    }

    private static Config KeyringConfig(byte[] vaultId, Slot slot, HardwareBackend? backend) => new(
        [], "", TestTime.Fixed, RequiresTouch: false, RngMode: RngMode.System, Backend: backend,
        Keyring: Convert.ToBase64String(KeyringCodec.Encode(new Keyring(KeyringFormat.KeyringFormatVersion, vaultId, 1, [slot]))),
        KeyringSlotId: Convert.ToBase64String(slot.SlotId));

    [Fact]
    public void OwnSlotUnlock_ZeroesThePayload_TheSlotPrivateKey_AndTheKek()
    {
        var machineKey = RandomNumberGenerator.GetBytes(32);
        var vaultKey = RandomNumberGenerator.GetBytes(32);
        var vaultId = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
        var (kek, hwBlob) = new SimulatedHardwareService(HardwareBackend.Tpm, machineKey).Enrol(password: null);
        var slot = MachineSlot(vaultKey, vaultId, RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize), kek, hwBlob, out var pair);
        var config = KeyringConfig(vaultId, slot, HardwareBackend.Tpm);
        var unlocker = new VaultUnlocker(SimulatedYubiKeyService.WithKeys(), overrideKey: null,
            additionalBackends: [new SimulatedHardwareService(HardwareBackend.Tpm, machineKey)]);

        byte[] unlocked;
        using var released = new Released();
        unlocked = unlocker.Unlock(config, NoSelection);

        Assert.Equal(vaultKey, unlocked);
        Assert.Equal([.. vaultKey, .. pair.PrivateKey], released.SingleZeroed("slot payload", SlotSecretPayload.EncodedSize));
        Assert.Equal(pair.PrivateKey, released.SingleZeroed("slot private key", SlotKeyPair.KeySize));
        Assert.Equal(kek, released.SingleZeroed("KEK_slot", 32));
    }

    [Fact]
    public void OneKeySlotUnlock_ZeroesThePayload_AndTheSlotPrivateKey()
    {
        var keys = SimulatedYubiKeyService.WithKeys(Serial);
        var vaultKey = RandomNumberGenerator.GetBytes(32);
        var vaultId = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
        var blob = YubiKeySlotBlob.Create(Serial, requiresTouch: false);
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var slot = MachineSlot(vaultKey, vaultId, slotId, YubiKeySlotKek.Recover(keys, blob, slotId), blob.Encode(), out var pair);
        var config = KeyringConfig(vaultId, slot, backend: null);

        using var released = new Released();
        var unlocked = new VaultUnlocker(keys).Unlock(config, NoSelection);

        Assert.Equal(vaultKey, unlocked);
        Assert.Equal([.. vaultKey, .. pair.PrivateKey], released.SingleZeroed("slot payload", SlotSecretPayload.EncodedSize));
        Assert.Equal(pair.PrivateKey, released.SingleZeroed("slot private key", SlotKeyPair.KeySize));
    }

    [Fact]
    public void MachineSlotWrap_ZeroesTheEncodedPayload_AndLeavesTheCallersKeys()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(32);
        var vaultKeyBefore = (byte[])vaultKey.Clone();
        var pair = SlotKeyPair.Generate();
        var privateKeyBefore = (byte[])pair.PrivateKey.Clone();

        using var released = new Released();
        MachineSlotWrap.Wrap(vaultKey, pair.PrivateKey, pair.PublicKey, RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize),
            RandomNumberGenerator.GetBytes(32), KeyringFormat.KeyringFormatVersion, RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize), 1);

        Assert.Equal([.. vaultKeyBefore, .. privateKeyBefore], released.SingleZeroed("slot payload", SlotSecretPayload.EncodedSize));
        Assert.Equal(vaultKeyBefore, vaultKey);
        Assert.Equal(privateKeyBefore, pair.PrivateKey);
    }

    /// <summary>
    /// Test mode's key is the keyring's <c>KEK_slot</c>, and the unlock zeroes the KEK it was given: the injected key
    /// itself must stay whole, so a second unlock still works.
    /// </summary>
    [Fact]
    public void TestModeKey_IsNotZeroedByAnUnlock_AndOpensTheVaultTwice()
    {
        var testKey = RandomNumberGenerator.GetBytes(32);
        var testKeyBefore = (byte[])testKey.Clone();
        var vaultKey = RandomNumberGenerator.GetBytes(32);
        var vaultId = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
        var slot = MachineSlotWrap.Wrap(vaultKey, SlotKeyPairOf(out var publicKey), publicKey,
            RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize), testKey, KeyringFormat.KeyringFormatVersion, vaultId, 1);
        var config = KeyringConfig(vaultId, slot, backend: null);
        var unlocker = new VaultUnlocker(new TestKeyYubiKeyService(testKey), overrideKey: testKey);

        Assert.Equal(vaultKey, unlocker.Unlock(config, NoSelection));
        Assert.Equal(testKeyBefore, testKey);
        Assert.Equal(vaultKey, unlocker.Unlock(config, NoSelection));
    }

    private static byte[] SlotKeyPairOf(out byte[] publicKey)
    {
        var pair = SlotKeyPair.Generate();
        publicKey = pair.PublicKey;
        return pair.PrivateKey;
    }

    /// <summary>Hands out a fresh copy of each key's response and keeps the copies it handed out.</summary>
    private sealed class HandedOutYubiKeys(Dictionary<int, byte[]> responses) : IYubiKeyService
    {
        public List<byte[]> HandedOut { get; } = [];
        public bool IsSimulated => true;
        public IReadOnlyList<int> ListSerials() => [.. responses.Keys];
        public bool? DetectTouchRequirement(int serial) => null;

        public byte[] Challenge(int serial, string challenge)
        {
            var response = (byte[])responses[serial].Clone();
            HandedOut.Add(response);
            return response;
        }
    }

    [Fact]
    public void LegacyPairUnlock_ZeroesBothResponses()
    {
        var k1 = RandomNumberGenerator.GetBytes(20);
        var k2 = RandomNumberGenerator.GetBytes(20);
        var config = new Config([Serial, 22222222], Convert.ToHexString(Crypto.XorBytes(k1, k2)), TestTime.Fixed, UnlockChallenge: "aabbcc");
        var keys = new HandedOutYubiKeys(new() { [Serial] = k1 });

        using var released = new Released();
        var masterKey = new VaultUnlocker(keys).Unlock(config, NoSelection);

        Assert.Equal(Crypto.DeriveKey(k1, k2), masterKey);
        Assert.All(Assert.Single(keys.HandedOut), b => Assert.Equal(0, b));
        Assert.Equal(k2, released.SingleZeroed("legacy pair response", 20));
    }
}
