using System.Security.Cryptography;
using System.Text;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Characterisation of <see cref="Crypto"/>'s AES-256-GCM overloads: the payload layout
/// (nonce | tag | ciphertext), a fixed vector, and that the overload without associated data is the
/// overload with empty associated data. <see cref="Crypto.EncryptWithNonce"/> is the only way to give
/// <see cref="Crypto"/> a nonce, so the fixed vector is pinned there and each public overload is compared with it
/// for the nonce that overload drew. The vector was computed outside .NET twice (OpenSSL's
/// AES-GCM through Python's <c>cryptography</c>, and GCM written out from NIST SP 800-38D over
/// <c>openssl enc -aes-256-ecb</c>); both gave the bytes below.
/// </summary>
public class CryptoAesGcmTests
{
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private static readonly byte[] Key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    private static readonly byte[] Nonce = Convert.FromHexString("A0A1A2A3A4A5A6A7A8A9AAAB");
    private static readonly byte[] Plaintext = Encoding.ASCII.GetBytes("tswap AES-GCM characterisation vector");
    private static readonly byte[] AssociatedData = Encoding.ASCII.GetBytes("tswap associated data");

    // AES-GCM is a stream mode: the ciphertext does not depend on the associated data, only the tag does.
    private const string CiphertextHex = "926B0B4C35EB43FA3148C0904A5AA3B611DE3873E6D23005EF6F52EF10C55577B7153390DD";
    private const string TagWithoutAssociatedDataHex = "B52140A57BF4C5347C6C0E48C23A2F5E";
    private const string TagWithAssociatedDataHex = "12028173A57C7E437F5F02D7DFD479E9";

    private static byte[] Payload(string tagHex) => Convert.FromHexString(Convert.ToHexString(Nonce) + tagHex + CiphertextHex);

    /// <summary>The same payload from <see cref="AesGcm"/> directly, for a nonce the overload under test drew.</summary>
    private static byte[] Reference(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> associatedData)
    {
        var result = new byte[NonceSize + TagSize + Plaintext.Length];
        nonce.CopyTo(result);
        using var aes = new AesGcm(Key, TagSize);
        aes.Encrypt(nonce, Plaintext, result.AsSpan(NonceSize + TagSize), result.AsSpan(NonceSize, TagSize), associatedData);
        return result;
    }

    [Fact]
    public void TheReference_OnTheFixedInputs_IsThePinnedVector()
    {
        Assert.Equal(Payload(TagWithoutAssociatedDataHex), Reference(Nonce, default));
        Assert.Equal(Payload(TagWithAssociatedDataHex), Reference(Nonce, AssociatedData));
    }

    [Fact]
    public void EncryptWithNonce_OnTheFixedInputs_IsThePinnedVector()
    {
        Assert.Equal(Payload(TagWithoutAssociatedDataHex), Crypto.EncryptWithNonce(Plaintext, Key, Nonce, ReadOnlySpan<byte>.Empty));
        Assert.Equal(Payload(TagWithAssociatedDataHex), Crypto.EncryptWithNonce(Plaintext, Key, Nonce, AssociatedData));
    }

    [Fact]
    public void BothEncryptOverloads_AreEncryptWithNonce_ForTheNonceTheyDrew()
    {
        var plain = Crypto.Encrypt(Plaintext, Key);
        var empty = Crypto.Encrypt(Plaintext, Key, ReadOnlySpan<byte>.Empty);
        var withData = Crypto.Encrypt(Plaintext, Key, AssociatedData);

        Assert.Equal(Crypto.EncryptWithNonce(Plaintext, Key, plain.AsSpan(0, NonceSize), ReadOnlySpan<byte>.Empty), plain);
        Assert.Equal(Crypto.EncryptWithNonce(Plaintext, Key, empty.AsSpan(0, NonceSize), ReadOnlySpan<byte>.Empty), empty);
        Assert.Equal(Crypto.EncryptWithNonce(Plaintext, Key, withData.AsSpan(0, NonceSize), AssociatedData), withData);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(11)]
    [InlineData(13)]
    public void EncryptWithNonce_ANonceOfAnotherSize_IsRefused(int size)
    {
        Assert.Throws<ArgumentException>(() => Crypto.EncryptWithNonce(Plaintext, Key, new byte[size], ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void Encrypt_WithoutAssociatedData_IsNonceTagCiphertext_AndMatchesAesGcmForItsNonce()
    {
        var encrypted = Crypto.Encrypt(Plaintext, Key);

        Assert.Equal(NonceSize + TagSize + Plaintext.Length, encrypted.Length);
        Assert.Equal(Reference(encrypted.AsSpan(0, NonceSize), default), encrypted);
    }

    [Fact]
    public void Encrypt_WithEmptyAssociatedData_IsWhatTheOverloadWithoutItGives()
    {
        var encrypted = Crypto.Encrypt(Plaintext, Key, ReadOnlySpan<byte>.Empty);

        Assert.Equal(NonceSize + TagSize + Plaintext.Length, encrypted.Length);
        Assert.Equal(Reference(encrypted.AsSpan(0, NonceSize), default), encrypted);
        Assert.Equal(Plaintext, Crypto.Decrypt(encrypted, Key));
        Assert.Equal(Plaintext, Crypto.Decrypt(Crypto.Encrypt(Plaintext, Key), Key, ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void Encrypt_WithAssociatedData_IsNonceTagCiphertext_AndMatchesAesGcmForItsNonce()
    {
        var encrypted = Crypto.Encrypt(Plaintext, Key, AssociatedData);

        Assert.Equal(NonceSize + TagSize + Plaintext.Length, encrypted.Length);
        Assert.Equal(Reference(encrypted.AsSpan(0, NonceSize), AssociatedData), encrypted);
    }

    [Fact]
    public void Encrypt_DrawsANewNonceEachTime()
    {
        Assert.NotEqual(Crypto.Encrypt(Plaintext, Key).AsSpan(0, NonceSize).ToArray(), Crypto.Encrypt(Plaintext, Key).AsSpan(0, NonceSize).ToArray());
        Assert.NotEqual(
            Crypto.Encrypt(Plaintext, Key, AssociatedData).AsSpan(0, NonceSize).ToArray(),
            Crypto.Encrypt(Plaintext, Key, AssociatedData).AsSpan(0, NonceSize).ToArray());
    }

    [Fact]
    public void Decrypt_ThePinnedVector_BothOverloadsGiveThePlaintext()
    {
        Assert.Equal(Plaintext, Crypto.Decrypt(Payload(TagWithoutAssociatedDataHex), Key));
        Assert.Equal(Plaintext, Crypto.Decrypt(Payload(TagWithoutAssociatedDataHex), Key, ReadOnlySpan<byte>.Empty));
        Assert.Equal(Plaintext, Crypto.Decrypt(Payload(TagWithAssociatedDataHex), Key, AssociatedData));
    }

    [Fact]
    public void Decrypt_WithTheWrongAssociatedData_IsATagMismatchOnBothOverloads()
    {
        Assert.Throws<AuthenticationTagMismatchException>(() => Crypto.Decrypt(Payload(TagWithAssociatedDataHex), Key));
        Assert.Throws<AuthenticationTagMismatchException>(() => Crypto.Decrypt(Payload(TagWithAssociatedDataHex), Key, ReadOnlySpan<byte>.Empty));
        Assert.Throws<AuthenticationTagMismatchException>(() => Crypto.Decrypt(Payload(TagWithoutAssociatedDataHex), Key, AssociatedData));
    }

    [Fact]
    public void BadArguments_ThrowTheSameOnBothOverloads()
    {
        // A null key: AesGcm's constructor, before anything is allocated or drawn.
        Assert.Throws<ArgumentNullException>(() => Crypto.Encrypt(Plaintext, null!));
        Assert.Throws<ArgumentNullException>(() => Crypto.Encrypt(Plaintext, null!, AssociatedData));
        Assert.Throws<ArgumentNullException>(() => Crypto.Decrypt(Payload(TagWithoutAssociatedDataHex), null!));
        Assert.Throws<ArgumentNullException>(() => Crypto.Decrypt(Payload(TagWithAssociatedDataHex), null!, AssociatedData));

        // A key of a size AES does not have.
        Assert.Throws<CryptographicException>(() => Crypto.Encrypt(Plaintext, new byte[31]));
        Assert.Throws<CryptographicException>(() => Crypto.Encrypt(Plaintext, new byte[31], AssociatedData));
        Assert.Throws<CryptographicException>(() => Crypto.Decrypt(Payload(TagWithoutAssociatedDataHex), new byte[31]));
        Assert.Throws<CryptographicException>(() => Crypto.Decrypt(Payload(TagWithAssociatedDataHex), new byte[31], AssociatedData));

        // A null plaintext, with a good key.
        Assert.Throws<NullReferenceException>(() => Crypto.Encrypt(null!, Key));
        Assert.Throws<NullReferenceException>(() => Crypto.Encrypt(null!, Key, AssociatedData));

        // A payload shorter than nonce + tag: refused as undecryptable, as a failed tag is (#618), before it is sliced.
        var tooShort = Assert.Throws<CryptographicException>(() => Crypto.Decrypt(new byte[NonceSize + TagSize - 1], Key));
        Assert.Equal(tooShort.Message,
            Assert.Throws<CryptographicException>(() => Crypto.Decrypt(new byte[NonceSize + TagSize - 1], Key, AssociatedData)).Message);

        // A null payload: the length check's dereference, on both.
        Assert.Throws<NullReferenceException>(() => Crypto.Decrypt(null!, Key));
        Assert.Throws<NullReferenceException>(() => Crypto.Decrypt(null!, Key, AssociatedData));
    }

    [Fact]
    public void AnEmptyPlaintext_IsNonceAndTagOnly_OnBothOverloads()
    {
        var plain = Crypto.Encrypt([], Key);
        var withData = Crypto.Encrypt([], Key, AssociatedData);

        Assert.Equal(NonceSize + TagSize, plain.Length);
        Assert.Equal(NonceSize + TagSize, withData.Length);
        Assert.Empty(Crypto.Decrypt(plain, Key));
        Assert.Empty(Crypto.Decrypt(withData, Key, AssociatedData));
    }
}
