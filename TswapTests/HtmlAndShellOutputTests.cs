using System.Net;
using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// #690: <see cref="HtmlView"/> and <see cref="ShellQuoteView"/>, and <c>run</c> and <c>redact</c> with values written with HTML entities or
/// quoted for a shell.
/// </summary>
public sealed class HtmlAndShellOutputTests : IDisposable
{
    private const string Password = "it's <p@ss> & \"w/rd\"+more", Quotes = "'a''b'long enough'", Accents = "caf\u00e9-\U0001F600-Kv8Rain", Short = "a&'1",
        Pem = "-----BEGIN KEY-----\nMIIBOgIBAAJB/+x=\n-----END KEY-----\n";

    private readonly FingerprintKeys _keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));

    public void Dispose() => _keys.Dispose();

    // -- the views (incompleteFrom -1: the text's length) --

    [Theory]
    [InlineData("a&amp;b&#39;&#x2b;&#X2B;", "a&b'++", -1)]
    [InlineData("&eacute;&#128512;&#x1F600;", "\u00e9\U0001F600\U0001F600", -1)]
    [InlineData("&apos;&quot;&lt;&#0000039;", "'\"<'", -1)]
    [InlineData("&amp;lt;", "&lt;", -1)] // once
    [InlineData("&#0;&#xD800;&#x110000;&#x;&hearts;", "&#0;&#xD800;&#x110000;&#x;\u2665", -1)]
    [InlineData("a & b &; &nosuch; &#; &#xZZ; &&amp;", "a & b &; &nosuch; &#; &#xZZ; &&", -1)]
    [InlineData("x&", "x&", 1)]
    [InlineData("x&#x1F6", "x&#x1F6", 1)]
    [InlineData("x&abcdefghijk", "x&abcdefghijk", -1)] // too long to become one
    public void Html(string text, string expected, int incompleteFrom) => AssertView(HtmlView.Decode, text, expected, incompleteFrom);

    [Theory]
    [InlineData("'it'\\''s'x", "'it's'x", -1)]
    [InlineData("'it'\"'\"'s'x", "'it's'x", -1)]
    [InlineData("'\\'''\\''x", "''x", -1)]
    [InlineData("'\\'x '\"'\"x \\' \"'\" ''x", "'\\'x '\"'\"x \\' \"'\" ''x", -1)]
    [InlineData("a'", "a'", 1)]
    [InlineData("a'\\", "a'\\", 1)]
    [InlineData("a'\\'", "a'\\'", 1)]
    [InlineData("a'\"'", "a'\"'", 1)]
    [InlineData("a'\"'\"", "a'\"'\"", 1)]
    public void Shell(string text, string expected, int incompleteFrom) => AssertView(ShellQuoteView.Decode, text, expected, incompleteFrom);

    private delegate int Decoder(ReadOnlySpan<char> text, Span<char> view, Span<int> rawStart, Span<int> rawEnd, out int incompleteFrom);

    private static void AssertView(Decoder decode, string text, string expected, int incompleteFrom)
    {
        var (view, start, end) = (new char[text.Length], new int[text.Length], new int[text.Length]);

        var n = decode(text, view, start, end, out var incomplete);

        Assert.Equal((expected, incompleteFrom < 0 ? text.Length : incompleteFrom), (new string(view, 0, n), incomplete));
        for (var i = 0; i < n; i++)
            Assert.True(i == 0 ? start[i] == 0 : start[i] == end[i - 1] || (start[i], end[i]) == (start[i - 1], end[i - 1]));
        Assert.Equal(text.Length, end[n - 1]);
    }

    // -- run and redact --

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

    private static string Backslash(string value) => value.Replace("'", "'\\''");

    private static string DoubleQuotes(string value) => value.Replace("'", "'\"'\"'");

    private static string Numeric(string value) => string.Concat(value.EnumerateRunes().Select(r => $"&#x{r.Value:X};"));

    public static TheoryData<string, string, string, string> Printed()
    {
        var data = new TheoryData<string, string, string, string>();
        void Add(string name, string value, string text, string encoded) => data.Add(name, value, text.Replace("*", encoded), text.Replace("*", "[REDACTED: v]"));
        Add("HTML", Password, "<input value=\"*\">\n", WebUtility.HtmlEncode(Password));
        Add("HTML, only what must be", Password, "<p>*</p>\n", Password.Replace("&", "&amp;").Replace("<", "&lt;"));
        Add("XML", Password, "<a b='*'/>\n", Password.Replace("&", "&amp;").Replace("<", "&lt;").Replace("'", "&apos;"));
        Add("every character", Password, "<p>*</p>\n", Numeric(Password));
        Add("other scripts", Accents, "<p>*</p>\n", Accents.Replace("\u00e9", "&eacute;").Replace("\U0001F600", "&#128512;"));
        Add("a key in an attribute", Pem, "<k v=\"*\"/>\n", Pem.Replace("\n", "&#10;"));
        Add("HTML in JSON", Password, "{\"m\":\"<p>*<\\/p>\"}\n", WebUtility.HtmlEncode(Password).Replace("/", "\\/"));
        Add("HTML in JSON, & escaped", Password, "{\"m\":\"<p>*<\\/p>\"}\n", WebUtility.HtmlEncode(Password).Replace("&", "\\u0026"));
        Add("HTML, a short value", Short, "<p>x &quot;*&quot;</p>\n", WebUtility.HtmlEncode(Short));
        Add("shell", Password, "+ curl -u '*' https://x/\n", Backslash(Password));
        Add("shell, double quotes", Password, "+ curl -u '*' https://x/\n", DoubleQuotes(Password));
        Add("shell, quotes at the ends", Quotes, "+ curl -u \"*\" https://x/\n", Backslash(Quotes));
        Add("shell, double quotes at the ends", Quotes, "+ curl -u x*x https://x/\n", DoubleQuotes(Quotes));
        Add("shell, in JSON", Password, "{\"cmd\":\"curl -u '*' x\"}\n", Backslash(Password).Replace("\\", "\\\\").Replace("\"", "\\\""));
        Add("shell, a short value", Short, "+ curl -u '*' https://x/\n", Backslash(Short));
        return data;
    }

    [Theory]
    [MemberData(nameof(Printed))]
    public void IsMasked_WhereverTheReadsCutIt(string name, string value, string printed, string expected)
    {
        var mask = expected.IndexOf('[');
        foreach (var own in new[] { true, false })
        {
            Assert.True(expected == Through(value, own, [printed]), $"{name}, own {own}: {Through(value, own, [printed])}");
            foreach (var size in new[] { 1, 2, 3, 5, 7, 11, 17 })
                Assert.True(expected == Through(value, own, printed.Chunk(size).Select(c => new string(c))), $"{name}, own {own}: not masked in chunks of {size}");
            for (var cut = 1; cut < printed.Length; cut++)
            {
                Assert.True(expected == Through(value, own, [printed[..cut], printed[cut..]]), $"{name}, own {own}: not masked when cut at {cut}");
                if (cut <= mask)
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

        Assert.True(expected == redacted, $"{name}: {redacted}");
    }

    [Fact]
    public void OtherText_IsUnchanged()
    {
        var text = $"<p>{WebUtility.HtmlEncode(Password[..^1])}x &amp;&#39; a &amp; b &nosuch; {Backslash(Password[..^1])}x {DoubleQuotes(Quotes[..^2])} 'it'\\''s' xa&amp;&#39;1x & '\n";
        foreach (var own in new[] { true, false })
            foreach (var value in new[] { Password, Quotes, Short, Accents, Pem })
            {
                for (var cut = 1; cut < text.Length; cut++)
                    Assert.Equal(text, Through(value, own, [text[..cut], text[cut..]]));
                Assert.Equal(text, Through(value, own, text.Select(c => c.ToString())));
            }
    }
}
