using System.Security.Cryptography;
using System.Text;

namespace TswapCore;

public static class Crypto
{
    /// <summary>PBKDF2-SHA256 iteration count for both master-key and export-key derivation.</summary>
    public const int Pbkdf2Iterations = 100_000;

    // Fixed salt for master-key derivation. The "poc" name predates the project rename
    // and must not change: existing vaults are encrypted with keys derived from it.
    private static readonly byte[] MasterKeySalt = Encoding.UTF8.GetBytes("tswap-poc-v1");

    public static byte[] XorBytes(byte[] a, byte[] b)
    {
        if (a.Length != b.Length)
            throw new ArgumentException("Byte arrays must be same length for XOR");

        var result = new byte[a.Length];
        for (int i = 0; i < a.Length; i++)
            result[i] = (byte)(a[i] ^ b[i]);
        return result;
    }

    /// <summary>
    /// Derives the vault master key from the two XOR-redundant YubiKey responses.
    /// <paramref name="salt"/> is <see cref="Config.MasterKeySalt"/> (already base64-decoded
    /// by the caller) when set; <c>null</c> falls back to the legacy hardcoded
    /// <see cref="MasterKeySalt"/> constant, so existing vaults (which have no
    /// <c>MasterKeySalt</c> in their config.json) keep deriving the identical key.
    /// </summary>
    public static byte[] DeriveKey(byte[] k1, byte[] k2, byte[]? salt = null)
    {
        var combined = new byte[k1.Length + k2.Length];
        k1.CopyTo(combined, 0);
        k2.CopyTo(combined, k1.Length);

        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                combined,
                salt ?? MasterKeySalt,
                Pbkdf2Iterations,
                HashAlgorithmName.SHA256,
                32
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
        }
    }

    public static byte[] DeriveKeyFromPassphrase(string passphrase, byte[] salt)
    {
        var passphraseBytes = Encoding.UTF8.GetBytes(passphrase);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                passphraseBytes,
                salt,
                Pbkdf2Iterations,
                HashAlgorithmName.SHA256,
                32
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passphraseBytes);
        }
    }

    // Encrypted payload layout: nonce | tag | ciphertext (all max-size for AES-GCM).
    public static byte[] Encrypt(byte[] plaintext, byte[] key) => Encrypt(plaintext, key, ReadOnlySpan<byte>.Empty);

    /// <summary>
    /// <see cref="Encrypt(byte[], byte[])"/> with associated data: <paramref name="associatedData"/>
    /// is authenticated, not encrypted (brief T6: a record's cleartext header). Empty associated
    /// data is the same as none.
    /// </summary>
    public static byte[] Encrypt(byte[] plaintext, byte[] key, ReadOnlySpan<byte> associatedData)
    {
        Span<byte> nonce = stackalloc byte[AesGcm.NonceByteSizes.MaxSize];
        RandomNumberGenerator.Fill(nonce);
        return EncryptWithNonce(plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// The one AES-GCM encryption body, with the nonce given. Internal so that a test can pin a
    /// fixed vector; every other caller goes through <see cref="Encrypt(byte[], byte[], ReadOnlySpan{byte})"/>,
    /// which draws a new random nonce per call. Never call it with a nonce used before under the
    /// same key: AES-GCM loses confidentiality and authenticity when a nonce repeats.
    /// </summary>
    internal static byte[] EncryptWithNonce(byte[] plaintext, byte[] key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> associatedData)
    {
        var nonceSize = AesGcm.NonceByteSizes.MaxSize;
        var tagSize = AesGcm.TagByteSizes.MaxSize;
        using var aes = new AesGcm(key, tagSize);
        if (nonce.Length != nonceSize)
            throw new ArgumentException($"The nonce must be {nonceSize} bytes.", nameof(nonce));

        var result = new byte[nonceSize + tagSize + plaintext.Length];
        var tag = result.AsSpan(nonceSize, tagSize);
        var ciphertext = result.AsSpan(nonceSize + tagSize);

        nonce.CopyTo(result);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return result;
    }

    /// <summary>Input shorter than a nonce and a tag: refused as undecryptable, as a failed tag is, before it is sliced.</summary>
    private const string TooShortText = "The encrypted data is too short to be valid: it is truncated or corrupted.";

    /// <summary>
    /// Decrypts what <see cref="Encrypt(byte[], byte[], ReadOnlySpan{byte})"/> produced. The one
    /// AES-GCM decryption body.
    /// </summary>
    public static byte[] Decrypt(byte[] encrypted, byte[] key, ReadOnlySpan<byte> associatedData)
    {
        var nonceSize = AesGcm.NonceByteSizes.MaxSize;
        var tagSize = AesGcm.TagByteSizes.MaxSize;
        if (encrypted.Length < nonceSize + tagSize)
            throw new CryptographicException(TooShortText);

        var nonce = encrypted.AsSpan(0, nonceSize);
        var tag = encrypted.AsSpan(nonceSize, tagSize);
        var ciphertext = encrypted.AsSpan(nonceSize + tagSize);

        using var aes = new AesGcm(key, tagSize);
        var plaintext = new byte[ciphertext.Length];
        aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        return plaintext;
    }

    public static byte[] Decrypt(byte[] encrypted, byte[] key) => Decrypt(encrypted, key, ReadOnlySpan<byte>.Empty);
}
