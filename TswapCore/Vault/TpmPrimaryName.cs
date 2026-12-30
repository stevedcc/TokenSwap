using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TswapCore.Vault;

/// <summary>
/// #502: the TPM 2.0 <b>name</b> of the storage primary tswap rebuilds on Linux: the name algorithm (SHA-256, 0x000B) and
/// the SHA-256 of the key's public area. It is the same every time for one TPM, so a slot (or this machine's
/// <see cref="TpmPrimaryPins"/>) can hold it, and an unseal checks it before it salts a session to the key: something on
/// the TPM's bus that answers <c>TPM2_CreatePrimary</c> with a key of its own is refused there.
/// <para>
/// It is computed from what <c>tpm2_createprimary</c> printed: that is the public area it received and saved in the
/// context file, whose key the session is salted to. Asking the TPM again (<c>tpm2_readpublic</c>) would prove nothing:
/// that answer crosses the same bus, and could be the real key's.
/// </para>
/// </summary>
internal static class TpmPrimaryName
{
    /// <summary>The name's length: the algorithm (2) and the digest (32).</summary>
    public const int Size = 2 + SHA256.HashSizeInBytes;

    // TPMT_PUBLIC of the two pinned templates up to 'unique' (LinuxTpmEccPrimaryTests has them field by field).
    private static ReadOnlySpan<byte> RsaPrefix =>
        [0x00, 0x01, 0x00, 0x0B, 0x00, 0x03, 0x00, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00, 0x80, 0x00, 0x43, 0x00, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];

    private static ReadOnlySpan<byte> EccPrefix =>
        [0x00, 0x23, 0x00, 0x0B, 0x00, 0x03, 0x00, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00, 0x80, 0x00, 0x43, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10];

    /// <summary>
    /// The name of the primary whose public area <paramref name="stdout"/> of <c>tpm2_createprimary</c> shows, or null
    /// when it doesn't show one key of the expected kind (exactly one <c>x:</c> and one <c>y:</c> line of at most 32 bytes,
    /// or one <c>rsa:</c> line of 256). Only the key itself is read: the rest of the area is the pinned template's, and
    /// another area over the same key would still be a key whose private half only this TPM has.
    /// </summary>
    public static byte[]? FromCreatePrimary(string stdout, bool eccPrimary)
    {
        byte[] area;
        if (eccPrimary)
        {
            if (Field(stdout, "x: ") is not { Length: <= 32 } x || Field(stdout, "y: ") is not { Length: <= 32 } y)
                return null;
            area = [.. EccPrefix, .. Sized(x), .. Sized(y)];
        }
        else
        {
            if (Field(stdout, "rsa: ") is not { Length: 256 } modulus)
                return null;
            area = [.. RsaPrefix, .. Sized(modulus)];
        }
        var name = new byte[Size];
        BinaryPrimitives.WriteUInt16BigEndian(name, 0x000B);
        SHA256.HashData(area, name.AsSpan(2));
        return name;
    }

    private static byte[] Sized(byte[] value)
    {
        var sized = new byte[2 + value.Length];
        BinaryPrimitives.WriteUInt16BigEndian(sized, (ushort)value.Length);
        value.CopyTo(sized, 2);
        return sized;
    }

    /// <summary>The bytes of the one line starting with <paramref name="label"/>; null for none, two, or no hex.</summary>
    private static byte[]? Field(string stdout, string label)
    {
        byte[]? found = null;
        foreach (var line in stdout.AsSpan().EnumerateLines())
        {
            if (!line.StartsWith(label, StringComparison.Ordinal))
                continue;
            var hex = line[label.Length..].TrimEnd();
            if (found is not null || hex.Length == 0 || hex.Length % 2 != 0 || hex.ContainsAnyExcept("0123456789abcdefABCDEF"))
                return null;
            found = Convert.FromHexString(hex);
        }
        return found;
    }
}
