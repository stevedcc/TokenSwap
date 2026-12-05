using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TswapCore.Keyring;

/// <summary>
/// Brief T74 D4 (#498): the pending slot's X25519 private key, sealed under the slot's own <c>KEK_slot</c> between
/// <c>slot request</c> and <c>slot accept</c>, instead of lying in <c>config.json</c> in the clear. That is the protection
/// the finished slot will have: the YubiKey's response (with the stretched vault password for a password slot), or the
/// TPM's or Secure Enclave's sealed object.
///
/// <para>Construction: key = HKDF-SHA256(ikm: <c>KEK_slot</c>, 32 bytes, salt: empty, info: <see cref="Info"/> ||
/// slot id); AES-256-GCM with a fresh 12-byte nonce and a 16-byte tag over the 32-byte key; AAD = <see cref="Info"/> ||
/// slot id || slot public key || int64 BE <c>CreatedAt</c> || int64 BE <c>ValidForSeconds</c>; output nonce || tag ||
/// ciphertext (<see cref="SealedSize"/> bytes). A derived key, not <c>KEK_slot</c> itself, because the same
/// <c>KEK_slot</c> later wraps the finished slot under <see cref="SlotPayloadWrap"/>'s AAD: separate domains. The
/// request's window is in the AAD, so the config's copy of it is as tamper-evident as the key.</para>
/// </summary>
public static class PendingSlotKeySeal
{
    public const int SealedSize = 60;

    /// <summary>What <see cref="Unseal"/> throws for any failure; the commands replace it with their own texts.</summary>
    public const string UnsealFailedMessage = "The pending slot key could not be opened.";

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;

    private static ReadOnlySpan<byte> Info => "tswap/pending-slot-key/v1"u8;

    private static readonly AsyncLocal<Action<byte[]>?> ReleasedObserver = new();

    /// <summary>
    /// Test seam: until the result is disposed, every derived key a <see cref="Seal"/> or <see cref="Unseal"/> in the
    /// caller's async flow is done with is handed to <paramref name="observer"/> after it was zeroed.
    /// </summary>
    internal static IDisposable ObserveReleasedSecrets(Action<byte[]> observer)
    {
        var previous = ReleasedObserver.Value;
        ReleasedObserver.Value = observer;
        return new ObserverScope(previous);
    }

    private sealed class ObserverScope(Action<byte[]>? previous) : IDisposable
    {
        public void Dispose() => ReleasedObserver.Value = previous;
    }

    private static void Release(byte[] secret)
    {
        CryptographicOperations.ZeroMemory(secret);
        ReleasedObserver.Value?.Invoke(secret);
    }

    /// <summary>
    /// Seals <paramref name="slotPrivateKey"/>. Wrong input lengths (private key 32, <c>KEK_slot</c> 32, slot id 16,
    /// public key 32) are programmer errors: <see cref="ArgumentException"/>.
    /// </summary>
    public static byte[] Seal(byte[] slotPrivateKey, byte[] kekSlot, byte[] slotId, byte[] slotPublicKey, EnrolmentTimes times)
    {
        Require(slotPrivateKey, SlotKeyPair.KeySize, nameof(slotPrivateKey));
        RequireCommon(kekSlot, slotId, slotPublicKey);
        var key = DeriveKey(kekSlot, slotId);
        try
        {
            var result = new byte[SealedSize];
            var nonce = result.AsSpan(0, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, slotPrivateKey, result.AsSpan(NonceSize + TagSize), result.AsSpan(NonceSize, TagSize),
                Aad(slotId, slotPublicKey, times));
            return result;
        }
        finally
        {
            Release(key);
        }
    }

    /// <summary>
    /// Opens a key <see cref="Seal"/> made. A length other than <see cref="SealedSize"/>, or an authentication failure
    /// (another <c>KEK_slot</c>, slot id, public key or window, or a changed byte), throws <see cref="TswapException"/>
    /// with <see cref="UnsealFailedMessage"/>.
    /// </summary>
    public static byte[] Unseal(byte[] sealedKey, byte[] kekSlot, byte[] slotId, byte[] slotPublicKey, EnrolmentTimes times)
    {
        RequireCommon(kekSlot, slotId, slotPublicKey);
        if (sealedKey.Length != SealedSize)
            throw new TswapException(UnsealFailedMessage);
        var key = DeriveKey(kekSlot, slotId);
        try
        {
            var plain = new byte[SlotKeyPair.KeySize];
            using var aes = new AesGcm(key, TagSize);
            try
            {
                aes.Decrypt(sealedKey.AsSpan(0, NonceSize), sealedKey.AsSpan(NonceSize + TagSize), sealedKey.AsSpan(NonceSize, TagSize),
                    plain, Aad(slotId, slotPublicKey, times));
            }
            catch (CryptographicException)
            {
                CryptographicOperations.ZeroMemory(plain);
                throw new TswapException(UnsealFailedMessage);
            }
            return plain;
        }
        finally
        {
            Release(key);
        }
    }

    private static byte[] DeriveKey(byte[] kekSlot, byte[] slotId) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, kekSlot, KeySize, salt: [], info: [.. Info, .. slotId]);

    private static byte[] Aad(byte[] slotId, byte[] slotPublicKey, EnrolmentTimes times)
    {
        var aad = new byte[Info.Length + slotId.Length + slotPublicKey.Length + 16];
        var span = aad.AsSpan();
        Info.CopyTo(span);
        span = span[Info.Length..];
        slotId.CopyTo(span);
        span = span[slotId.Length..];
        slotPublicKey.CopyTo(span);
        span = span[slotPublicKey.Length..];
        BinaryPrimitives.WriteInt64BigEndian(span, times.CreatedAt);
        BinaryPrimitives.WriteInt64BigEndian(span[8..], times.ValidForSeconds);
        return aad;
    }

    private static void RequireCommon(byte[] kekSlot, byte[] slotId, byte[] slotPublicKey)
    {
        Require(kekSlot, SlotPayloadWrap.KekSlotSize, nameof(kekSlot));
        Require(slotId, KeyringFormat.SlotIdSize, nameof(slotId));
        Require(slotPublicKey, SlotKeyPair.KeySize, nameof(slotPublicKey));
    }

    private static void Require(byte[] value, int length, string name)
    {
        if (value.Length != length)
            throw new ArgumentException($"{name} must be {length} bytes, got {value.Length}", name);
    }
}
