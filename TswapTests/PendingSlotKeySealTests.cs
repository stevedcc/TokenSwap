using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T74 D4: the pending slot key sealed under <c>KEK_slot</c>, bound to the slot id, the slot's public key and
/// the request's window. Secret bytes are compared with <c>SequenceEqual</c>, never printed.
/// </summary>
public class PendingSlotKeySealTests
{
    private static readonly EnrolmentTimes Times = new(1_796_378_400, 604_800);

    private sealed record Input(byte[] PrivateKey, byte[] Kek, byte[] SlotId, byte[] PublicKey);

    private static Input NewInput()
    {
        var pair = SlotKeyPair.Generate();
        return new(pair.PrivateKey, RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize), pair.PublicKey);
    }

    [Fact]
    public void Seal_ThenUnseal_GivesTheKeyBack()
    {
        var i = NewInput();

        var sealedKey = PendingSlotKeySeal.Seal(i.PrivateKey, i.Kek, i.SlotId, i.PublicKey, Times);
        var opened = PendingSlotKeySeal.Unseal(sealedKey, i.Kek, i.SlotId, i.PublicKey, Times);

        Assert.Equal(PendingSlotKeySeal.SealedSize, sealedKey.Length);
        Assert.True(opened.AsSpan().SequenceEqual(i.PrivateKey), "the unsealed key differs from the sealed one");
        Assert.False(sealedKey.AsSpan().IndexOf(i.PrivateKey) >= 0, "the sealed bytes contain the key");
    }

    public static TheoryData<string> Changes =>
        ["kek", "slot id", "public key", "CreatedAt", "ValidForSeconds", "a sealed byte", "59 bytes", "61 bytes"];

    [Theory]
    [MemberData(nameof(Changes))]
    public void Unseal_WithAnythingChanged_Fails(string change)
    {
        var i = NewInput();
        var sealedKey = PendingSlotKeySeal.Seal(i.PrivateKey, i.Kek, i.SlotId, i.PublicKey, Times);
        var (kek, slotId, publicKey, times) = (i.Kek, i.SlotId, i.PublicKey, Times);
        switch (change)
        {
            case "kek": kek = RandomNumberGenerator.GetBytes(32); break;
            case "slot id": slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize); break;
            case "public key": publicKey = SlotKeyPair.Generate().PublicKey; break;
            case "CreatedAt": times = Times with { CreatedAt = Times.CreatedAt + 1 }; break;
            case "ValidForSeconds": times = Times with { ValidForSeconds = Times.ValidForSeconds + 1 }; break;
            case "a sealed byte": sealedKey[^1] ^= 1; break;
            case "59 bytes": sealedKey = sealedKey[..59]; break;
            default: sealedKey = [.. sealedKey, 0]; break;
        }

        var ex = Assert.Throws<TswapException>(() => PendingSlotKeySeal.Unseal(sealedKey, kek, slotId, publicKey, times));
        Assert.Equal(PendingSlotKeySeal.UnsealFailedMessage, ex.Message);
    }

    public static TheoryData<string> WrongLengths => ["private key", "kek", "slot id", "public key"];

    [Theory]
    [MemberData(nameof(WrongLengths))]
    public void Seal_AWrongInputLength_IsAProgrammerError(string which)
    {
        var i = NewInput();
        var input = which switch
        {
            "private key" => i with { PrivateKey = new byte[31] },
            "kek" => i with { Kek = new byte[33] },
            "slot id" => i with { SlotId = new byte[15] },
            _ => i with { PublicKey = new byte[31] },
        };

        Assert.ThrowsAny<ArgumentException>(() => PendingSlotKeySeal.Seal(input.PrivateKey, input.Kek, input.SlotId, input.PublicKey, Times));
    }

    [Fact]
    public void SealAndUnseal_ReleaseTheirDerivedKeys_Zeroed()
    {
        var i = NewInput();
        List<byte[]> released = [];
        using var _ = PendingSlotKeySeal.ObserveReleasedSecrets(released.Add);

        var sealedKey = PendingSlotKeySeal.Seal(i.PrivateKey, i.Kek, i.SlotId, i.PublicKey, Times);
        PendingSlotKeySeal.Unseal(sealedKey, i.Kek, i.SlotId, i.PublicKey, Times);
        sealedKey[^1] ^= 1;
        Assert.Throws<TswapException>(() => PendingSlotKeySeal.Unseal(sealedKey, i.Kek, i.SlotId, i.PublicKey, Times));

        Assert.Equal(3, released.Count);
        Assert.All(released, k => Assert.True(k.AsSpan().SequenceEqual(new byte[32]), "a derived key was not zeroed"));
    }
}
