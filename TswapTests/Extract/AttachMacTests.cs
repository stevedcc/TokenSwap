using System.Security.Cryptography;
using System.Text;
using TswapCli.Commands;
using TswapCore.Extract;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief B3b (#171), Task 1 (D1): <c>K_attach</c>, <c>value_mac</c> and <see cref="IExtractVault.AttachMatches"/>.</summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachMacTests : IDisposable
{
    public void Dispose() => ExtractScan.VaultForTests = null;

    private const string Id = "0123456789abcdef";

    private static byte[] Bytes(int first) => [.. Enumerable.Range(first, 32).Select(i => (byte)i)];

    [Fact]
    public void AttachKey_KnownAnswer()
    {
        var key = RecordKeyDerivation.DeriveAttachKey(Bytes(0));
        Assert.True(Convert.ToHexStringLower(key) == "bd4e92e1855e8a6d70c7abfaa02215483442088bf8fc07393bc1d97545a2c7fb", "K_attach known answer");
    }

    [Fact]
    public void AttachKey_RefusesAShortVaultKey() =>
        Assert.Throws<ArgumentException>(() => RecordKeyDerivation.DeriveAttachKey(new byte[31]));

    [Theory]
    [InlineData("https://auth.example.com/oauth/token", "a878fb6554d313b435c652dd58533377f357f10d00d2be2367f63512a3eae027")]
    [InlineData("bearer", "302db11741f51c3459afea6cd0873bfca1eb1efe2f1fcc5c264c7081529f8a11")]
    [InlineData("12", "c317fc87bbd99bf9b23c39f12b91a5f9efeed20ba9b21bc8ad46ebae114903af")]
    public void Mac_KnownAnswers(string value, string mac)
    {
        using var key = AttachMacKey.Derive(Bytes(0));
        Assert.True(AttachMac.Compute(key, Id, value) == mac, "value_mac known answer");
    }

    [Fact]
    public void Mac_OtherVaultKey()
    {
        using var first = AttachMacKey.Derive(Bytes(0));
        using var other = AttachMacKey.Derive(Bytes(1));
        var mac = AttachMac.Compute(other, Id, "bearer");
        Assert.True(mac == "5b33ac1fd2b672a468113c7ed6b3c559fe50b0976bff66443f82a700335bde82", "other K_v known answer");
        Assert.True(mac != AttachMac.Compute(first, Id, "bearer"), "the two vault keys give one MAC");
    }

    [Fact]
    public void Mac_Nfc()
    {
        using var key = AttachMacKey.Derive(Bytes(0));
        Assert.True(AttachMac.Compute(key, Id, "cafe\u0301") == AttachMac.Compute(key, Id, "caf\u00e9"), "NFC forms differ");
    }

    [Theory]
    [InlineData("0123456789ABCDEF")]
    [InlineData("0123")]
    [InlineData("0123456789abcdef0")]
    public void Mac_IdForm(string id)
    {
        using var key = AttachMacKey.Derive(Bytes(0));
        Assert.Throws<ArgumentException>(() => AttachMac.Compute(key, id, "bearer"));
    }

    private static AttachEntry Entry(string mac, string id = Id) => new(id, "/srv/a.yaml#token_url@1", mac);

    [Fact]
    public void Matches_FixedTime()
    {
        using var key = AttachMacKey.Derive(Bytes(0));
        var mac = AttachMac.Compute(key, Id, "bearer");
        var last = mac[^1] == '0' ? '1' : '0';
        Assert.True(AttachMac.Matches(key, Entry(mac), "bearer"));
        Assert.False(AttachMac.Matches(key, Entry(mac[..^1] + last), "bearer"));
    }

    [Fact]
    public void Matches_MalformedMac()
    {
        using var key = AttachMacKey.Derive(Bytes(0));
        var mac = AttachMac.Compute(key, Id, "bearer");
        var upper = mac.ToCharArray();
        var letter = Array.FindIndex(upper, c => c is >= 'a' and <= 'f');
        upper[letter] = char.ToUpperInvariant(upper[letter]);
        foreach (var bad in new[] { mac[..63], new string(upper), mac[..63] + "g" })
            Assert.False(AttachMac.Matches(key, Entry(bad), "bearer"));
        Assert.False(AttachMac.Matches(key, Entry(mac, "0123456789ABCDEF"), "bearer"));
    }

    [Fact]
    public void EmptyVault_NeverMatches()
    {
        using var key = AttachMacKey.Derive(Bytes(0));
        Assert.False(ExtractVault.Empty.AttachMatches(Entry(AttachMac.Compute(key, Id, "x")), "x"));
    }

    [UnixFact("the operator rules file is POSIX (D9): there is none on Windows")]
    public void DryRun_HasNoAttachKey()
    {
        using var f = new ScanFixture();
        using var key = AttachMacKey.Derive(f.VaultKey);
        var entry = new AttachEntry(Id, $"{f.Root}/a.yaml#token_url@1", AttachMac.Compute(key, Id, "x"));
        f.Rules.WithFile($"{{\"attach_settings\": [{{\"id\": \"{Id}\", \"location\": \"{entry.Location}\", \"value_mac\": \"{entry.ValueMac}\"}}]}}");
        f.Write("a.yaml", "token: q9z-secret-1\ntoken_url: https://auth.example.com/oauth/token\n");
        ExtractScan.VaultForTests = v => v.AttachMatches(entry, "x");

        var run = f.Run("--dry-run", "a.yaml");

        Assert.Equal((1, ""), (run.Exit, run.Out));
        Assert.Contains(ExtractCommand.InternalError(new InvalidOperationException()), run.Err);
    }

    [Fact]
    public void KeyZeroed()
    {
        var key = AttachMacKey.Derive(Bytes(0));
        var bytes = key.BytesForTests;
        Assert.Contains(bytes, b => b != 0);
        key.Dispose();
        Assert.All(bytes, b => Assert.Equal(0, b));
        Assert.Equal("AttachMacKey", key.ToString());
    }

    [Fact]
    public void NoValueInRulesFile()
    {
        using var key = AttachMacKey.Derive(Bytes(0));
        var entry = new AttachEntry(Id, "/srv/a.yaml#token_url@1", AttachMac.Compute(key, Id, "bearer"));
        var json = $"{{\"attach_settings\": [{{\"id\": \"{entry.Id}\", \"location\": \"{entry.Location}\", \"value_mac\": \"{entry.ValueMac}\"}}]}}";
        var sha = SHA256.HashData(Encoding.UTF8.GetBytes("bearer"));
        Assert.False(json.Contains("bearer", StringComparison.OrdinalIgnoreCase), "the value is in the rules file");
        Assert.False(json.Contains(Convert.ToHexStringLower(sha), StringComparison.OrdinalIgnoreCase), "the value's SHA-256 (hex) is in the rules file");
        Assert.False(json.Contains(Convert.ToBase64String(sha), StringComparison.Ordinal), "the value's SHA-256 (base64) is in the rules file");
    }
}
