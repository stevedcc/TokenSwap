using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Tests for the recovery slot's wrap/unwrap construction (issue #120): ephemeral X25519 ECDH +
/// HKDF-SHA256 (<see cref="RecoverySlotKek"/>) feeding the existing
/// <see cref="SlotPayloadWrap"/> AEAD layer. Same round-trip + tamper rigor
/// <c>SlotPayloadWrapTests</c> already applies to the machine-slot wrap, applied here to the
/// recovery-slot wrap.
/// </summary>
public class RecoverySlotWrapTests
{
    private static readonly byte[] VaultId = RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize);
    private static readonly byte[] SlotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
    private const byte FormatVersion = KeyringFormat.KeyringFormatVersion;
    private const byte K = 1;

    [Fact]
    public void WrapUnwrap_RoundTrips()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();

        var (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(
            vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        var recovered = RecoverySlotWrap.Unwrap(
            wrapped, ephemeralPublicKey, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId);

        Assert.Equal(vaultKey, recovered);
    }

    [Fact]
    public void Wrap_ProducesEphemeralKeyDifferentFromRecoveryKeyPair()
    {
        // The stored public key must be the fresh, per-wrap ephemeral key (discarded private
        // half), never the long-lived recovery keypair's own public key.
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();

        var (ephemeralPublicKey, _) = RecoverySlotWrap.Wrap(
            vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        Assert.NotEqual(recoveryKeyPair.PublicKey, ephemeralPublicKey);
    }

    [Fact]
    public void Wrap_EachCallGeneratesFreshEphemeralKeyAndDifferentCiphertext()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();

        var (ephemeral1, wrapped1) = RecoverySlotWrap.Wrap(vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);
        var (ephemeral2, wrapped2) = RecoverySlotWrap.Wrap(vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        Assert.NotEqual(ephemeral1, ephemeral2);
        Assert.NotEqual(wrapped1, wrapped2);

        // Both must still independently recover the same K_v.
        Assert.Equal(vaultKey, RecoverySlotWrap.Unwrap(wrapped1, ephemeral1, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));
        Assert.Equal(vaultKey, RecoverySlotWrap.Unwrap(wrapped2, ephemeral2, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));
    }

    [Fact]
    public void Unwrap_WrongRecoveryPrivateKey_FailsCleanlyWithTswapException()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();
        var wrongKeyPair = SlotKeyPair.Generate(); // a different, still-validly-clamped keypair

        var (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(
            vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, ephemeralPublicKey, wrongKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));
        Assert.Contains("authentication", ex.Message);
    }

    [Fact]
    public void Unwrap_TamperedCiphertext_FailsCleanlyWithTswapException()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();

        var (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(
            vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);
        wrapped[^1] ^= 0xFF;

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, ephemeralPublicKey, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));
        Assert.Contains("authentication", ex.Message);
    }

    [Fact]
    public void Unwrap_TamperedEphemeralPublicKey_FailsCleanlyWithTswapException()
    {
        // The ephemeral public key feeds both the ECDH and the HKDF salt — corrupting it after
        // the fact must fail the same way any other tampering does, not silently derive a
        // different-but-plausible KEK.
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();

        var (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(
            vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);
        var tamperedEphemeral = (byte[])ephemeralPublicKey.Clone();
        tamperedEphemeral[0] ^= 0xFF;

        Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, tamperedEphemeral, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));
    }

    [Fact]
    public void Unwrap_TamperedAadBoundSlotId_FailsCleanlyWithTswapException()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();
        var otherSlotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);

        var (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(
            vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, ephemeralPublicKey, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, otherSlotId));
        Assert.Contains("authentication", ex.Message);
    }

    [Fact]
    public void Unwrap_LowOrderEphemeralPublicKey_FailsLikeAnyOtherTampering()
    {
        // A low-order point makes X25519 itself fail (SlotKeyPair.ComputeSharedSecret throws
        // CryptographicException). Unwrap must still fail with the same TswapException as a
        // wrong key or a tampered ciphertext, so the failure stays indistinguishable.
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();

        var (_, wrapped) = RecoverySlotWrap.Wrap(
            vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, new byte[SlotKeyPair.KeySize], recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));
        Assert.Equal(SlotPayloadWrap.AuthenticationFailedMessage, ex.Message);
    }

    [Fact]
    public void Wrap_LowOrderRecoveryPublicKey_FailsWithTswapException()
    {
        // Wrapping K_v to a low-order recovery key would derive the KEK from an all-zero secret
        // and a salt stored in the clear: a known KEK. It must refuse with a clear error.
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Wrap(
            vaultKey, new byte[SlotKeyPair.KeySize], FormatVersion, VaultId, K, SlotId));
        Assert.Contains("recovery public key", ex.Message);
    }

    // X25519 keys are 32 bytes. A wrong-length key (e.g. a mistyped or truncated recovery key, or a damaged slot) must
    // fail as the TswapException these methods promise, never as a raw exception from the platform provider
    // (code review of #216, F1).
    public static TheoryData<int> WrongKeyLengths => [0, 31, 33, 64];

    [Theory]
    [MemberData(nameof(WrongKeyLengths))]
    public void Unwrap_WrongLengthRecoveryPrivateKey_FailsLikeAnyOtherWrongKey(int length)
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();
        var (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, ephemeralPublicKey, RandomNumberGenerator.GetBytes(length), FormatVersion, VaultId, K, SlotId));

        Assert.Equal(SlotPayloadWrap.AuthenticationFailedMessage, ex.Message);
    }

    [Theory]
    [MemberData(nameof(WrongKeyLengths))]
    public void Unwrap_WrongLengthEphemeralPublicKey_FailsLikeAnyOtherTampering(int length)
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();
        var (_, wrapped) = RecoverySlotWrap.Wrap(vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(
            wrapped, RandomNumberGenerator.GetBytes(length), recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));

        Assert.Equal(SlotPayloadWrap.AuthenticationFailedMessage, ex.Message);
    }

    [Theory]
    [MemberData(nameof(WrongKeyLengths))]
    public void Wrap_WrongLengthRecoveryPublicKey_FailsWithTswapException(int length)
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);

        var ex = Assert.Throws<TswapException>(() => RecoverySlotWrap.Wrap(
            vaultKey, RandomNumberGenerator.GetBytes(length), FormatVersion, VaultId, K, SlotId));

        Assert.Contains("Invalid recovery public key", ex.Message);
    }

    // The X25519 shared secret and the KEK derived from it are zeroed once a wrap or unwrap is done with them, also
    // when the unwrap fails (code review of #216, F3); and the wrap's ephemeral private key too (brief T74 D3).
    [Fact]
    public void WrapAndUnwrap_ZeroTheSharedSecretAndTheKek()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var recoveryKeyPair = SlotKeyPair.Generate();
        List<byte[]> released = [];
        using var _ = RecoverySlotWrap.ObserveReleasedSecrets(released.Add);

        var (ephemeralPublicKey, wrapped) = RecoverySlotWrap.Wrap(vaultKey, recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId);
        Assert.Equal(vaultKey, RecoverySlotWrap.Unwrap(wrapped, ephemeralPublicKey, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));
        var tampered = (byte[])wrapped.Clone();
        tampered[^1] ^= 1;
        Assert.Throws<TswapException>(() => RecoverySlotWrap.Unwrap(tampered, ephemeralPublicKey, recoveryKeyPair.PrivateKey, FormatVersion, VaultId, K, SlotId));

        Assert.Equal(7, released.Count); // a shared secret and a KEK for each of the three calls, and the wrap's ephemeral private key
        Assert.All(released, secret => Assert.Equal(new byte[32], secret));
    }

    // Brief T74 D3 (owner decision 5): the wrap's ephemeral private key is released in Wrap's finally, so it is zeroed
    // also when the wrap fails after the key was made.
    [Fact]
    public void Wrap_LowOrderKey_StillReleasesTheEphemeralKey()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        List<byte[]> released = [];
        using var _ = RecoverySlotWrap.ObserveReleasedSecrets(released.Add);

        Assert.Throws<TswapException>(() => RecoverySlotWrap.Wrap(
            vaultKey, new byte[SlotKeyPair.KeySize], FormatVersion, VaultId, K, SlotId));

        var ephemeral = Assert.Single(released); // no shared secret or KEK was made
        Assert.Equal(new byte[SlotKeyPair.KeySize], ephemeral);
    }

    [Fact]
    public void Wrap_WrongVaultKeyLength_ThrowsArgumentException()
    {
        var recoveryKeyPair = SlotKeyPair.Generate();

        Assert.Throws<ArgumentException>(() => RecoverySlotWrap.Wrap(
            new byte[16], recoveryKeyPair.PublicKey, FormatVersion, VaultId, K, SlotId));
    }

    /// <summary>PR 618 review, item 6: a wrap that throws leaves no copy of the new recovery private key behind.</summary>
    [Fact]
    public void WrapToNewKey_TheWrapThrows_ZeroesTheNewPrivateKey()
    {
        List<(byte[] Buffer, byte[] Filled)> seen = [];
        using (ReleasedSecrets.Observe((what, buffer) =>
        {
            if (what == "new recovery private key")
                seen.Add((buffer, [.. buffer]));
        }))
            Assert.Throws<ArgumentException>(() => RecoverySlotWrap.WrapToNewKey(
                new byte[KeyringFormat.VaultKeySize - 1], KeyringFormat.KeyringFormatVersion, new byte[KeyringFormat.VaultIdSize], 1,
                new byte[KeyringFormat.SlotIdSize]));

        var (zeroed, filled) = Assert.Single(seen);
        Assert.Contains(filled, b => b != 0);
        Assert.All(zeroed, b => Assert.Equal(0, b));
    }

    /// <summary>The wrap that works hands the private key back filled, and it opens the slot.</summary>
    [Fact]
    public void WrapToNewKey_GivesAKeyThatUnwraps_AndZeroesNothingOfIt()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(KeyringFormat.VaultKeySize);
        var vaultId = new byte[KeyringFormat.VaultIdSize];
        var slotId = new byte[KeyringFormat.SlotIdSize];
        var zeroedAny = false;
        (byte[] RecoveryPrivateKey, byte[] EphemeralPublicKey, byte[] Wrapped) made;
        using (ReleasedSecrets.Observe((what, _) => zeroedAny |= what == "new recovery private key"))
            made = RecoverySlotWrap.WrapToNewKey(vaultKey, KeyringFormat.KeyringFormatVersion, vaultId, 1, slotId);

        Assert.False(zeroedAny);
        Assert.Equal(vaultKey, RecoverySlotWrap.Unwrap(
            made.Wrapped, made.EphemeralPublicKey, made.RecoveryPrivateKey, KeyringFormat.KeyringFormatVersion, vaultId, 1, slotId));
    }
}
