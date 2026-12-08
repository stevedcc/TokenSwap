using System.Security.Cryptography;
using System.Text;
using TswapCore.Fields;
using TswapCore.Keyring;

namespace TswapCore.Extract;

/// <summary>
/// Brief B3b (#171), D1: <c>K_attach</c>, the 32 bytes <see cref="RecordKeyDerivation.DeriveAttachKey"/> gives. Disposing
/// zeroes them. ToString prints the type name only.
/// </summary>
public sealed class AttachMacKey : IDisposable
{
    private readonly byte[] _bytes;

    private AttachMacKey(byte[] bytes) => _bytes = bytes;

    /// <summary>Derives <c>K_attach</c> from the vault key.</summary>
    public static AttachMacKey Derive(byte[] vaultKey) => new(RecordKeyDerivation.DeriveAttachKey(vaultKey));

    internal ReadOnlySpan<byte> Bytes => _bytes;

    /// <summary>Test accessor: the key's own array (zeroed by <see cref="Dispose"/>).</summary>
    internal byte[] BytesForTests => _bytes;

    public void Dispose() => CryptographicOperations.ZeroMemory(_bytes);

    public override string ToString() => "AttachMacKey";
}

/// <summary>
/// Brief B3b (#171), D1: an entry's <c>value_mac</c>, <c>HMAC-SHA256(K_attach, UTF-8(id) || 0x00 || UTF-8(NFC(value)))</c>
/// as 64 lower-case hex.
/// </summary>
public static class AttachMac
{
    /// <summary>The MAC of <paramref name="value"/> for the entry <paramref name="id"/> (16 lower-case hex, else ArgumentException).</summary>
    public static string Compute(AttachMacKey key, string id, string value)
    {
        if (!IsHex(id, 16))
            throw new ArgumentException("The id must be 16 lower-case hex characters.", nameof(id));
        var mac = Mac(key, id, value);
        try
        {
            return Convert.ToHexStringLower(mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mac);
        }
    }

    /// <summary>
    /// True when <paramref name="value"/> gives the entry's MAC (compared in fixed time). False at once for an entry whose
    /// MAC or id is malformed (defence in depth: <see cref="AttachEntry.Parse"/> refuses both). Never throws on an entry.
    /// </summary>
    public static bool Matches(AttachMacKey key, AttachEntry entry, string value)
    {
        if (!IsHex(entry.ValueMac, 64) || !IsHex(entry.Id, 16))
            return false;
        var expected = Convert.FromHexString(entry.ValueMac);
        var mac = Mac(key, entry.Id, value);
        try
        {
            return CryptographicOperations.FixedTimeEquals(mac, expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mac);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    private static byte[] Mac(AttachMacKey key, string id, string value)
    {
        var idBytes = Encoding.UTF8.GetBytes(id);
        var valueBytes = Encoding.UTF8.GetBytes(FieldRules.NormaliseValue(value));
        var message = new byte[idBytes.Length + 1 + valueBytes.Length];
        try
        {
            idBytes.CopyTo(message, 0);
            message[idBytes.Length] = 0x00;
            valueBytes.CopyTo(message, idBytes.Length + 1);
            return HMACSHA256.HashData(key.Bytes, message);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(idBytes);
            CryptographicOperations.ZeroMemory(valueBytes);
            CryptographicOperations.ZeroMemory(message);
        }
    }

    private static bool IsHex(string text, int length) => text.Length == length && text.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
