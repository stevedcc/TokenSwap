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
/// #543: <c>run</c> masks a value a YAML writer folded over lines, indented in a block, or wrote with its <c>'</c>
/// doubled, wherever the reads cut it, for the command's own values and for fingerprinted ones.
/// </summary>
public sealed class FoldedOutputTests : IDisposable
{
    private const string Lines = "line-one-Kv8\nline-two-Rain", Blank = "one-Kv8\n\nthree-Rain", Quote = "it's: a pass-word",
        Words = "correct horse battery staple", Pem = "-----BEGIN KEY-----\nMIIBOgIBAAJB\nAKj34GkxFhD9\n-----END KEY-----\n";

    private readonly FingerprintKeys _keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));

    public void Dispose() => _keys.Dispose();

    private RunOutputMatcher Matcher(string value, bool own, out List<StreamReplacement> forms)
    {
        forms = own ? [.. Redaction.Variants(value).OrderByDescending(v => v.Length).Select(v => new StreamReplacement(v, "[REDACTED: v]"))] : [];
        RecordMetadata[] records = own ? [] : [new(RandomNumberGenerator.GetBytes(32), Stamp.Zero, RecordType.Value, Stamp.Zero, "v", 0, [],
            Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), _keys), null, null, [])];
        return RunOutputMatcher.For(FingerprintStreamMatcher.For(new VaultMetadata([.. records], 0, 0, []), _keys), forms);
    }

    private string Through(string value, bool own, IEnumerable<string> chunks)
    {
        using var matcher = Matcher(value, own, out var forms);
        var redactor = new StreamRedactor(forms, [matcher]);
        return string.Concat(chunks.Select(redactor.ProcessChunk)) + redactor.Flush();
    }

    /// <summary>The value, as printed, and what is left of it (a block's last line feed may stay).</summary>
    public static TheoryData<string, string, string, string> Spellings => new()
    {
        { "PyYAML's default for a line break", Lines, "k: 'line-one-Kv8\n\n  line-two-Rain'\nz: 1\n", "k: '[REDACTED: v]'\nz: 1\n" },
        { "a blank line in the value", Blank, "k: 'one-Kv8\n\n\n  three-Rain'\nz: 1\n", "k: '[REDACTED: v]'\nz: 1\n" },
        { "literal block", Lines, "k: |-\n    line-one-Kv8\n    line-two-Rain\nz: 1\n", "k: |-\n    [REDACTED: v]\nz: 1\n" },
        { "literal block, blank line", Blank, "k: |-\n  one-Kv8\n\n  three-Rain\nz: 1\n", "k: |-\n  [REDACTED: v]\nz: 1\n" },
        { "literal block, tab", Lines, "\tline-one-Kv8\n\tline-two-Rain\nz: 1\n", "\t[REDACTED: v]\nz: 1\n" },
        { "folded block", Lines, "k: >-\n  line-one-Kv8\n\n  line-two-Rain\nz: 1\n", "k: >-\n  [REDACTED: v]\nz: 1\n" },
        { "doubled quote", Quote, "k: 'it''s: a pass-word'\nz: 1\n", "k: '[REDACTED: v]'\nz: 1\n" },
        { "doubled quote and folded", Quote, "k: 'it''s: a\n  pass-word'\nz: 1\n", "k: '[REDACTED: v]'\nz: 1\n" },
        { "folded at a space", Words, "k: correct horse\n  battery staple\nz: 1\n", "k: [REDACTED: v]\nz: 1\n" },
        { "folded twice", Words, "k: correct\n      horse battery\n      staple\nz: 1\n", "k: [REDACTED: v]\nz: 1\n" },
    };

    [Theory]
    [MemberData(nameof(Spellings))]
    public void IsMasked_WhereverTheReadsCutIt(string name, string value, string printed, string expected)
    {
        foreach (var own in new[] { true, false })
            foreach (var (text, want) in new[] { (printed, expected), (printed.Replace("\n", "\r\n"), expected.Replace("\n", "\r\n")), (printed.Replace("\n", "\r\r\n"), expected.Replace("\n", "\r\r\n")) })
            {
                Assert.True(want == Through(value, own, [text]), $"{name}, own {own}: not masked whole");
                Assert.True(want == Through(value, own, text.Select(c => c.ToString())), $"{name}, own {own}: not masked character by character");
                for (var cut = 1; cut < text.Length; cut++)
                    Assert.True(want == Through(value, own, [text[..cut], text[cut..]]), $"{name}, own {own}: not masked when cut at {cut}");
            }
    }

    /// <summary>A key in a block: the final line feed, with or without the next key's line, is no reason to miss it.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AKeyInABlock_IsMasked(bool own)
    {
        var block = "tls.key: |\n" + string.Concat(Pem.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => "  " + l + "\n"));
        foreach (var text in new[] { block, block + "  \n", block + "other: 1\n" })
            for (var cut = 0; cut < text.Length; cut++)
                Assert.True(!Through(Pem, own, [text[..cut], text[cut..]]).Contains("GkxFh", StringComparison.Ordinal), $"own {own}, cut at {cut}: a line of the key is printed");
    }

    /// <summary>Lines that go on without indentation, and white space deeper than any indentation, are read as they are.</summary>
    [Fact]
    public void OtherText_IsUnchanged()
    {
        foreach (var text in new[] { "correct horse\nbattery staple\n", "correct horse\n" + new string(' ', 300) + "battery staple\n", "correct horse  \n battery stapl\n", "a '' b\n  c\n\n\n   d\r\r\n  '" })
            foreach (var own in new[] { true, false })
                Assert.Equal(text, Through(Words, own, text.Select(c => c.ToString())));
    }

    /// <summary>A line of output isn't kept back for its line break when nothing before it can begin a value.</summary>
    [Fact]
    public void ALineThatBeginsNoValue_IsNotHeld()
    {
        using var matcher = Matcher(Words, own: true, out var forms);
        var redactor = new StreamRedactor(forms, [matcher]);
        Assert.Equal("done: 1\n", redactor.ProcessChunk("done: 1\n"));
        Assert.Equal("is it correct".Length - "correct".Length, redactor.ProcessChunk("is it correct\n").Length);
    }

    /// <summary>After a prompt's release a value further on is found as before.</summary>
    [Fact]
    public void AfterARelease_ALaterValueIsMasked()
    {
        using var matcher = Matcher(Lines, own: true, out var forms);
        var redactor = new StreamRedactor(forms, [matcher]);
        var text = redactor.ProcessChunk("k: 'x\n") + redactor.Release() + redactor.ProcessChunk("\n  y'\nk: 'line-one-Kv8\n\n  line-two-Rain'\n") + redactor.Flush();
        Assert.Equal("k: 'x\n\n  y'\nk: '[REDACTED: v]'\n", text);
    }
}
