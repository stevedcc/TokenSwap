using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>#690: <see cref="UrlView"/>, and <c>run</c> and <c>redact</c> with URL-encoded values.</summary>
public sealed class UrlEncodedOutputTests : IDisposable
{
    private const string Token = "aB3/xY+z9Qw==", Password = "p@ss w/rd: 100%&more", Accents = "caf\u00e9-\U0001F600-Kv8Rain", Short = "ab12",
        Pem = "-----BEGIN KEY-----\nMIIBOgIBAAJB/+x=\n-----END KEY-----\n";

    private readonly FingerprintKeys _keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));

    public void Dispose() => _keys.Dispose();

    // -- the view --

    [Theory]
    [InlineData("a%2Fb%2fc", false, "a/b/c", 9)]
    [InlineData("a+b%2Bc", false, "a+b+c", 7)]
    [InlineData("a+b%2Bc", true, "a b+c", 7)]
    [InlineData("%C3%A9%F0%9F%98%80", false, "\u00e9\U0001F600", 18)]
    [InlineData("%252F", false, "%2F", 5)]
    [InlineData("100% of%zz%4", false, "100% of%zz%4", 10)] // cut inside the last
    [InlineData("x%", false, "x%", 1)]
    [InlineData("%E9t", false, "%E9t", 4)] // Latin-1: no UTF-8
    [InlineData("%E9%C3%A9", false, "%E9\u00e9", 9)]
    [InlineData("a%C3", false, "a%C3", 1)]
    [InlineData("a%F0%9F%9", false, "a%F0%9F%9", 1)]
    [InlineData("%C3x", false, "%C3x", 4)]
    public void Decode(string text, bool plus, string expected, int incompleteFrom)
    {
        var (view, start, end) = (new char[text.Length], new int[text.Length], new int[text.Length]);

        var n = UrlView.Decode(text, plus, view, start, end, out var incomplete);

        Assert.Equal(expected, new string(view, 0, n));
        Assert.Equal(incompleteFrom, incomplete);
        // The spans cover the text: each unit starts where the one before it ended, or shares its span (a surrogate pair).
        for (var i = 0; i < n; i++)
            Assert.True(i == 0 ? start[i] == 0 : start[i] == end[i - 1] || (start[i], end[i]) == (start[i - 1], end[i - 1]));
        Assert.Equal(text.Length, n == 0 ? 0 : end[n - 1]);
    }

    // -- run --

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

    private static string Path(string value) => Uri.EscapeDataString(value);

    private static string Lower(string encoded) =>
        System.Text.RegularExpressions.Regex.Replace(encoded, "%[0-9A-F]{2}", m => m.Value.ToLowerInvariant());

    /// <summary>The value and what a program prints; <c>*</c> stands where the mask goes, for the value written the way the third string is.</summary>
    public static TheoryData<string, string, string, string> Printed()
    {
        var data = new TheoryData<string, string, string, string>();
        void Add(string name, string value, string text, string encoded) => data.Add(name, value, text.Replace("*", encoded), text.Replace("*", "[REDACTED: v]"));
        Add("a query parameter", Token, "GET https://x/?a=1&token=*&b=2\n", Path(Token));
        Add("lower case hex", Token, "GET https://x/?a=1&token=*&b=2\n", Lower(Path(Token)));
        Add("a connection string", Password, "postgres://app:*@db:5432/x failed\n", Path(Password));
        Add("form encoding", Password, "user=me&password=*&go=1\n", System.Net.WebUtility.UrlEncode(Password));
        Add("some characters left as they are", Password, "password=*&go=1\n", "p%40ss w/rd%3A 100%25&more");
        Add("other scripts", Accents, "q=*&go=1\n", Path(Accents));
        Add("a key", Pem, "{\"key\":\"*\"}\n", Path(Pem));
        Add("a key, CR LF as a form sends it", Pem, "key=*&go=1\n", Path(Pem.Replace("\n", "\r\n")));
        Add("base64 of the value", Password, "v=*&go=1\n", Path(Convert.ToBase64String(Encoding.UTF8.GetBytes(Password))));
        Add("a URL that is a parameter", Token, "Location: /login?next=https%3A%2F%2Fx%2F%3Ftoken%3D*%26b%3D2&c=3\n", Path(Path(Token)));
        Add("a form in a parameter", Password, "Location: /login?next=%2Fx%3Fpassword%3D*%26b%3D2&c=3\n", Path(System.Net.WebUtility.UrlEncode(Password)!));
        Add("in HTML", Token, "<a href=\"/?a=1&amp;token=*&amp;b=2\">\n", Path(Token));
        Add("in JSON, & escaped", Token, "{\"url\":\"https:\\/\\/x\\/?a=1\\u0026token=*\\u0026b=2\"}\n", Path(Token));
        Add("in JSON, a / of the value escaped", Password, "{\"url\":\"\\/x?p=*\"}\n", "p%40ss%20w\\/rd%3A%20100%25%26more");
        Add("in JSON in JSON", Token, "{\"m\":\"{\\\"url\\\":\\\"\\/?a=1\\\\u0026token=*\\\"}\"}\n", Path(Token));
        Add("a short value between encoded characters", Short, "next=%2Fx%3Ftoken%3D*%26b%3D2\n", Short);
        Add("a short value between characters encoded twice", Short, "next=%252Fx%253Ftoken%253D*%2526b%253D2\n", Short);
        Add("a short value after an escaped &", Short, "{\"url\":\"\\/x?a=%20\\u0026token=*\\u0026b=2\"}\n", Short);
        return data;
    }

    [Theory]
    [MemberData(nameof(Printed))]
    public void IsMasked_WhereverTheReadsCutIt(string name, string value, string printed, string expected)
    {
        // Printed up to the middle of the %3D before a short value, the rest of that (3D) is part of the value's word: a limit
        // (docs/security-model.md). Such a value isn't asked for there.
        var mask = expected.IndexOf('[');
        var lastRelease = value.Length < 8 && printed.LastIndexOf('%', mask) is >= 0 and var percent && !printed[percent..mask].Contains('&') ? percent : mask;
        foreach (var own in new[] { true, false })
        {
            Assert.True(expected == Through(value, own, [printed]), $"{name}, own {own}: {Through(value, own, [printed])}");
            foreach (var size in new[] { 1, 2, 3, 5, 7, 11, 17 })
                Assert.True(expected == Through(value, own, printed.Chunk(size).Select(c => new string(c))), $"{name}, own {own}: not masked in chunks of {size}");
            for (var cut = 1; cut < printed.Length; cut++)
            {
                Assert.True(expected == Through(value, own, [printed[..cut], printed[cut..]]), $"{name}, own {own}: not masked when cut at {cut}");
                // A prompt before the value makes the relay print what it holds; the value after it is still masked.
                if (cut <= lastRelease || cut == mask)
                    Assert.True(expected == Through(value, own, [printed[..cut], printed[cut..]], release: true), $"{name}, own {own}: not masked when released at {cut}");
            }
        }
    }

    [Fact]
    public void LongKey_BetweenOtherOutput_IsMasked_InEveryChunkSize()
    {
        var key = "-----BEGIN PRIVATE KEY-----\n" + string.Join('\n', Enumerable.Range(0, 25).Select(i => Convert.ToBase64String(SHA512.HashData([(byte)i]))[..64])) + "\n-----END PRIVATE KEY-----\n";
        var other = string.Concat(Enumerable.Range(0, 60).Select(i => $"GET /items/{i}?q=a%20b+c&n={i}%25\n"));
        foreach (var encoded in new[] { Path(key), System.Net.WebUtility.UrlEncode(key)!, Path(Path(key)) })
            foreach (var own in new[] { true, false })
                for (var size = 1; size < 8000; size = size * 3 / 2 + 1)
                    Assert.True(other + "key=[REDACTED: v]&x=1\n" + other == Through(key, own, (other + "key=" + encoded + "&x=1\n" + other).Chunk(size).Select(c => new string(c))),
                        $"own {own}: not masked in chunks of {size}");
    }

    [Fact]
    public void OtherText_IsUnchanged()
    {
        foreach (var text in new[]
                 {
                     "GET /?token=aB3%2FxY%2Bz9Qx%3D%3D&p=p%40ss+w%2Frd%3A+100%25%26mora 100% done, 50%\n",
                     "xab12%20ab12x a%3Dxab12%26 %C3%28 %E9 %zz % 1+1=2 %\n",
                 })
            foreach (var own in new[] { true, false })
                foreach (var value in new[] { Token, Password, Short, Pem })
                {
                    for (var cut = 1; cut < text.Length; cut++)
                        Assert.Equal(text, Through(value, own, [text[..cut], text[cut..]]));
                    Assert.Equal(text, Through(value, own, text.Select(c => c.ToString())));
                }
    }

    // -- redact --

    [Theory]
    [MemberData(nameof(Printed))]
    public void Redact_MasksIt(string name, string value, string printed, string expected)
    {
        if (name == "in JSON in JSON")
            return; // redact decodes escapes once (#539)
        var index = FingerprintIndex.Build([("v", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), _keys))], _keys);

        var redacted = new SecretMatcher(index, new HashSet<string>()).Redact(printed);

        Assert.DoesNotContain("aB3", redacted);
        Assert.Matches(@"\[REDACTED: v[^\]]*\]", redacted);
        Assert.Equal(expected, System.Text.RegularExpressions.Regex.Replace(redacted, @"\[REDACTED: v[^\]]*\]", "[REDACTED: v]"));
    }
}
