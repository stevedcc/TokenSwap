using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Fingerprints;

namespace TswapTests.CheckPlaintext;

/// <summary>
/// Brief B6, Task 1: the matcher the invariant and walk tests share, built straight from fingerprints under a random vault
/// key (no vault). The values are test values only; no test text prints them.
/// </summary>
internal sealed class PlaintextTestMatcher : IDisposable
{
    public const string Db = "Kv8-moth-Rain-27";
    public const string Discarded = "Old-lamp-Fog-81";
    public const string Quoted = "it's-Kv8-moth-27";
    public const string Phrase = "moth rain kite 27";
    public const string Pem = "line-one-Kv8\nline-two-Rain";
    public const string Pin = "7139";

    /// <summary>One backslash: escapes in fixtures are built from it, so no escape is ever spelled in this source.</summary>
    public const string Bs = "\\";

    private readonly FingerprintKeys _keys;

    public PlaintextTestMatcher()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        _keys = FingerprintKeys.Derive(key);
        (string Name, string Value)[] values =
            [("db", Db), ("db:discarded", Discarded), ("quoted", Quoted), ("phrase", Phrase), ("pem", Pem), ("pin", Pin)];
        var index = FingerprintIndex.Build(
            values.Select(v => (v.Name, false, RecordVaultTestSupport.Fingerprints(key, Encoding.UTF8.GetBytes(v.Value)))), _keys);
        CryptographicOperations.ZeroMemory(key);
        Matcher = new SecretMatcher(index, new HashSet<string>());
    }

    public SecretMatcher Matcher { get; }

    public void Dispose() => _keys.Dispose();
}
