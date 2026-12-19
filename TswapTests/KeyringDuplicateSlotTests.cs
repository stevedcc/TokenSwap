using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// <see cref="KeyringCodec.Decode"/> refuses a keyring that holds one slot id twice: slots are looked up by id, so a
/// planted copy placed before a machine's own slot would be the one every lookup finds, and the vault would no longer
/// open with that slot.
/// </summary>
public class KeyringDuplicateSlotTests
{
    private static readonly byte[] VaultId = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
    private static readonly byte[] SlotIdA = Convert.FromHexString("101112131415161718191a1b1c1d1e1f");
    private static readonly byte[] SlotIdB = Convert.FromHexString("404142434445464748494a4b4c4d4e4f");
    private static readonly byte[] PublicKey = new byte[SlotKeyPair.KeySize];

    private static byte[] Encoded(byte k, params Slot[] slots) =>
        KeyringCodec.Encode(new Keyring(KeyringFormat.KeyringFormatVersion, VaultId, k, slots));

    [Fact]
    public void Decode_TheSameSlotIdTwice_Refuses()
    {
        // The planted copy first, with other bytes, then the real slot.
        var bytes = Encoded(1, new Slot(SlotIdA, PublicKey, [9, 9, 9]), new Slot(SlotIdB, PublicKey, [2]), new Slot(SlotIdA, PublicKey, [1]));

        var ex = Assert.Throws<TswapException>(() => KeyringCodec.Decode(bytes));

        Assert.Equal("Malformed keyring: slot 10111213 is in it more than once", ex.Message);
    }

    [Fact]
    public void Decode_TheSameSlotIdTwice_OfDifferentKinds_Refuses()
    {
        var bytes = Encoded(1, new Slot(SlotIdA, PublicKey, [1]), new Slot(SlotIdA, PublicKey, [1], SlotKind.Recovery));

        Assert.Contains("more than once", Assert.Throws<TswapException>(() => KeyringCodec.Decode(bytes)).Message);
    }

    [Fact]
    public void Decode_DistinctSlotIds_Decodes()
    {
        var keyring = KeyringCodec.Decode(Encoded(1, new Slot(SlotIdA, PublicKey, [1]), new Slot(SlotIdB, PublicKey, [1])));

        Assert.Equal([SlotIdA, SlotIdB], keyring.Slots.Select(s => s.SlotId));
    }

    /// <summary>
    /// <c>k</c> is left to the callers: every writer writes 1, but a keyring with another <c>k</c> still decodes, so
    /// the unlock and <c>vault restore-slots</c> can say that the keyring's k differs (KeyringRollbackTests).
    /// </summary>
    [Fact]
    public void Decode_AnotherK_StillDecodes()
    {
        Assert.Equal(2, KeyringCodec.Decode(Encoded(2, new Slot(SlotIdA, PublicKey, [1]))).K);
    }

    // Review of the crypto hardening, item 7: a config's keyring the codec refuses is reported with the file and what to
    // do, as the vault folder's keyring file already was.
    [Fact]
    public void AConfigsKeyringTheCodecRefuses_NamesTheFileAndTheRestore()
    {
        var bytes = Encoded(1, new Slot(SlotIdA, PublicKey, [1]), new Slot(SlotIdA, PublicKey, [2]));
        var config = new Config([], "", TestTime.Fixed) { Keyring = Convert.ToBase64String(bytes) };

        var ex = Assert.Throws<TswapException>(() => TswapCli.Commands.SlotCommand.DecodeKeyringOrCorrupt(config));

        Assert.Equal("The keyring in config.json can't be read: Malformed keyring: slot 10111213 is in it more than once. " +
                     "Restore config.json from a backup or another copy.", ex.Message);
    }

    // A keyring version this build doesn't read is not damage: that refusal keeps its own text and gets no restore hint.
    [Fact]
    public void AConfigsKeyringOfANewerVersion_KeepsTheVersionRefusal()
    {
        var bytes = Encoded(1, new Slot(SlotIdA, PublicKey, [1]));
        bytes[0] = 200;
        var config = new Config([], "", TestTime.Fixed) { Keyring = Convert.ToBase64String(bytes) };

        var ex = Assert.Throws<TswapException>(() => TswapCli.Commands.SlotCommand.DecodeKeyringOrCorrupt(config));

        Assert.StartsWith("Unsupported keyring format version: 200.", ex.Message);
        Assert.DoesNotContain("Restore", ex.Message);
    }
}
