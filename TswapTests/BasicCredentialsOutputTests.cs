using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>#690: <see cref="BasicCredentials"/>, and <c>run</c> and <c>redact</c> with a value in HTTP Basic credentials.</summary>
public sealed class BasicCredentialsOutputTests : IDisposable
{
    private const string Password = "p@ss w/rd: 100%>>>?more", Accents = "caf\u00e9-\U0001F600-Kv8Rain", Short = "ab12";

    private readonly FingerprintKeys _keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));

    public void Dispose() => _keys.Dispose();

    [Theory]
    [InlineData("Basic dXNl", "dXNl")]
    [InlineData("authorization: bASIC \t dXNlcg==, x", "dXNlcg==")]
    [InlineData("Basic basic Basic dXNl", "basic,dXNl")]
    [InlineData("Basic\ndXNl Basically dXNl xBasic dXNl Basic:dXNl Basic", "")]
    [InlineData("Basic          dXNl", "")] // ten spaces
    [InlineData("(Basic YS1f) Basic YS1f===", "YS1f,YS1f==")]
    public void Next(string text, string expected)
    {
        List<string> found = [];
        for (var from = 0; BasicCredentials.Next(text, ref from, out var start, out var end);)
            found.Add(text[start..end]);

        Assert.Equal(expected, string.Join(',', found));
    }

    [Theory]
    [InlineData("dXNlcjpwdw==", "user:pw")]
    [InlineData("dXNlcjpwdw", "user:pw")]
    [InlineData("Pz8/Pz8+", "?????>")]
    [InlineData("Pz8_Pz8-", "?????>")]
    [InlineData("dTrDqQ==", "u:\u00e9")]
    [InlineData("dTrp", "u:\u00e9")] // Latin-1
    [InlineData("dXNlc", null)]
    public void TryDecode(string run, string? expected)
    {
        Assert.Equal(expected is not null, BasicCredentials.TryDecode(run, out var text));
        Assert.Equal(expected ?? "", text);
    }

    [Theory]
    [InlineData("x Ba", 2)]
    [InlineData("x basic", 2)]
    [InlineData("x Basic  ", 2)]
    [InlineData("x Basic dXNl", 2)]
    [InlineData("x Basic dXNl=", 2)]
    [InlineData("x Basic dXNl ", 13)]
    [InlineData("x Basic          ", 17)]
    [InlineData("xBa", 3)]
    [InlineData("", 0)]
    public void PendingFrom(string text, int expected) => Assert.Equal(expected, BasicCredentials.PendingFrom(text));

    [Fact]
    public void ALongRun_IsNotHeld()
    {
        Assert.Equal(0, BasicCredentials.PendingFrom("Basic " + new string('A', BasicCredentials.MaxLength)));
        var longer = "Basic " + new string('A', BasicCredentials.MaxLength + 1);
        Assert.Equal(longer.Length, BasicCredentials.PendingFrom(longer));
    }

    private RunOutputMatcher Matcher(string value, bool own, out List<StreamReplacement> forms)
    {
        // As run does: a short value of its own is matched where it stands alone, a long one anywhere.
        var isShort = value.Length < 8;
        forms = own && !isShort ? [.. Redaction.Variants(value).OrderByDescending(v => v.Length).Select(v => new StreamReplacement(v, "[REDACTED: v]"))] : [];
        var shortForms = own && isShort ? Redaction.Variants(value).ToDictionary(v => v, _ => "[REDACTED: v]") : null;
        RecordMetadata[] records = own ? [] : [new(RandomNumberGenerator.GetBytes(32), Stamp.Zero, RecordType.Value, Stamp.Zero, "v", 0, [],
            Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), _keys), null, null, [])];
        return RunOutputMatcher.For(FingerprintStreamMatcher.For(new VaultMetadata([.. records], 0, 0, []), _keys, shortForms), forms);
    }

    private string Through(string value, bool own, IEnumerable<string> chunks, bool release = false)
    {
        using var matcher = Matcher(value, own, out var forms);
        var redactor = new StreamRedactor(forms, [matcher]);
        return string.Concat(chunks.Select((c, i) => redactor.ProcessChunk(c) + (release && i == 0 ? redactor.Release() : ""))) + redactor.Flush();
    }

    private static string Base64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));

    public static TheoryData<string, string, string, string> Printed()
    {
        var data = new TheoryData<string, string, string, string>();
        void Add(string name, string value, string text, string encoded) => data.Add(name, value, text.Replace("*", encoded), text.Replace("*", "[REDACTED: v]"));
        Add("curl -v", Password, "> GET / HTTP/1.1\n> Authorization: Basic *\n> Accept: x\n", Base64("me:" + Password));
        Add("curl -v, another alignment", Password, "> authorization: basic *\n> Accept: x\n", Base64("user:" + Password));
        Add("no user", Password, "Authorization: Basic *\r\n", Base64(":" + Password));
        Add("other scripts", Accents, "Authorization: Basic *\n", Base64("me:" + Accents));
        Add("a header argument", Password, "curl -H 'Authorization: Basic *' https://x/\n", Base64("me:" + Password));
        Add("no padding, base64url", Password, "Authorization: Basic *\n", Base64("me:" + Password).Replace('+', '-').Replace('/', '_').TrimEnd('='));
        Add("two in a line", Password, "Basic * Basic *\n", Base64("me:" + Password));
        Add("in JSON", Password, "{\"Authorization\":\"Basic *\"}\n", Base64("me:" + Password));
        Add("in JSON, .NET's escapes", Password, "{\"Authorization\":\"Basic *\"}\n", Base64("a:" + Password).Replace("+", "\\u002B").Replace("/", "\\/").Replace("=", "\\u003D"));
        Add("a short value", Short, "Authorization: Basic *\n", Base64("me:" + Short));
        return data;
    }

    [Theory]
    [MemberData(nameof(Printed))]
    public void IsMasked_WhereverTheReadsCutIt(string name, string value, string printed, string expected)
    {
        var scheme = printed.IndexOf("basic", StringComparison.OrdinalIgnoreCase);
        foreach (var own in new[] { true, false })
        {
            Assert.True(expected == Through(value, own, [printed]), $"{name}, own {own}: {Through(value, own, [printed])}");
            foreach (var size in new[] { 1, 2, 3, 5, 7, 11, 17 })
                Assert.True(expected == Through(value, own, printed.Chunk(size).Select(c => new string(c))), $"{name}, own {own}: not masked in chunks of {size}");
            for (var cut = 1; cut < printed.Length; cut++)
            {
                Assert.True(expected == Through(value, own, [printed[..cut], printed[cut..]]), $"{name}, own {own}: not masked when cut at {cut}");
                if (cut <= scheme)
                    Assert.True(expected == Through(value, own, [printed[..cut], printed[cut..]], release: true), $"{name}, own {own}: not masked when released at {cut}");
            }
        }
    }

    [Theory]
    [MemberData(nameof(Printed))]
    public void Redact_MasksIt(string name, string value, string printed, string expected)
    {
        var index = FingerprintIndex.Build([("v", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), _keys))], _keys);

        var redacted = new SecretMatcher(index, new HashSet<string>()).Redact(printed);

        // After "me:" (three bytes) the value's own base64 stands in the credentials, which redact finds first and labels so.
        redacted = System.Text.RegularExpressions.Regex.Replace(redacted, @"(bWU6)?\[REDACTED: v( \(base64(url)?\))?\]", "[REDACTED: v]");
        Assert.True(expected.Replace("\r\n", "\n") == redacted, $"{name}: {redacted}");
    }

    [Fact]
    public void OtherText_IsUnchanged()
    {
        var text = $"Basic authentication is basic. Authorization: Basic {Base64("me:p@ss w/rd: 100%>>>?mora")}\nBasic {Base64("me:xab12")} Bearer {Base64("me:" + Short)} b\n";
        foreach (var own in new[] { true, false })
            foreach (var value in new[] { Password, Short, Accents })
                for (var cut = 1; cut < text.Length; cut++)
                    Assert.Equal(text, Through(value, own, [text[..cut], text[cut..]]));
    }
}
