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
        { "folded at a space, white space before the break", Words, "k: correct horse \t\n  battery staple\nz: 1\n", "k: [REDACTED: v]\nz: 1\n" },
        { "white space before every break", Lines, "k: 'line-one-Kv8  \n \n  line-two-Rain'\nz: 1\n", "k: '[REDACTED: v]'\nz: 1\n" },
        { "a block keeps white space before a break", "one-Kv8 \ntwo-Rain-x", "k: >-\n  one-Kv8 \n\n  two-Rain-x\nz: 1\n", "k: >-\n  [REDACTED: v]\nz: 1\n" },
        { "'' in a literal block is two", "x = ''a''\ny-Rain", "k: |-\n  x = ''a''\n  y-Rain\nz: 1\n", "k: |-\n  [REDACTED: v]\nz: 1\n" },
        { "'' in a double-quoted value is two, folded", "it''s: a pass-word", "k: \"it''s: a \n  pass-word\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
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

    private const string Accents = "Qz7v caf\u00e9 au lait Wq9End", Spaces = "Qz7v two   three Wq9End", Quotes = "Qz7v \"it\" isn't \\n Wq9End",
        TrailingSpace = "Qz7v end  \n next\tWq9End", FirstBreak = "\nQz7v\u00e9a Wq9End";

    /// <summary>#671: folded and escaped in one value, as libyaml, Psych and PyYAML print it.</summary>
    public static TheoryData<string, string, string, string> EscapedSpellings => new()
    {
        { "libyaml, a character it escapes", Accents, "k: \"Qz7v caf\\xE9 au\n  lait Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "a character it escapes at the fold", Accents, "k: \"Qz7v\n  caf\\u00e9\n  au lait Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "libyaml, an escaped space after the fold", Spaces, "k: \"Qz7v two\n  \\  three Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "PyYAML, an escaped break and a fold", Accents, "k: \"Qz7v caf\\xE9\\\n  \\ au\n  lait Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "a backslash of the value before the fold", "Qz7v end\\ next Wq9End", "k: \"Qz7v end\\\\\n  next Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "a backslash of the value before an escaped break", "Qz7v end\\ next Wq9End", "k: \"Qz7v end\\\\\\\n  \\ next\n  Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "two backslashes of the value before the fold", "Qz7v end\\\\ next Wq9End", "k: \"Qz7v end\\\\\\\\\n  next Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "two backslashes of the value before an escaped break", "Qz7v end\\\\ next Wq9End", "k: \"Qz7v end\\\\\\\\\\\n  \\ next\n  Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "Psych, a line break and a tab", TrailingSpace, "k: \"Qz7v end  \\n\n  next\\tWq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "'' in a double-quoted value is two", "Qz7v a''b \"c\" Wq9End", "k: \"Qz7v a''b\n  \\\"c\\\" Wq9End\"\nz: 1\n", "k: \"[REDACTED: v]\"\nz: 1\n" },
        { "JSON in a single-quoted value", Quotes, "k: '{\"p\": \"Qz7v \\\"it\\\" isn''t\n  \\\\n Wq9End\"}'\nz: 1\n", "k: '{\"p\": \"[REDACTED: v]\"}'\nz: 1\n" },
        { "JSON in a single-quoted value, not folded", Quotes, "k: '{\"p\": \"Qz7v \\\"it\\\" isn''t \\\\n Wq9End\"}'\nz: 1\n", "k: '{\"p\": \"[REDACTED: v]\"}'\nz: 1\n" },
        { "JSON in a double-quoted value", Quotes, "k: \"{\\\"p\\\": \\\"Qz7v \\\\\\\"it\\\\\\\" isn't\n  \\\\\\\\n Wq9End\\\"}\"\nz: 1\n", "k: \"{\\\"p\\\": \\\"[REDACTED: v]\\\"}\"\nz: 1\n" },
        { "a key as JSON in a folded value", "-----BEGIN KEY-----\nMIIBOg\n-----END KEY-----", "k: '{\"p\": \"-----BEGIN\n  KEY-----\\nMIIBOg\\n-----END\n  KEY-----\"}'\nz: 1\n", "k: '{\"p\": \"[REDACTED: v]\"}'\nz: 1\n" },
    };

    /// <summary>
    /// Whole, character by character, cut in two and cut in three: every pair of places for the command's own values, and
    /// places near each other for the other line breaks and for fingerprints (whose windows this short are held whole;
    /// <see cref="ManyFolds_FingerprintHold"/> has long ones).
    /// </summary>
    [Theory]
    [MemberData(nameof(EscapedSpellings))]
    public void FoldedAndEscaped_IsMasked_WhereverTheReadsCutIt(string name, string value, string printed, string expected)
    {
        IsMasked_WhereverTheReadsCutIt(name, value, printed, expected);
        foreach (var own in new[] { true, false })
            foreach (var ending in new[] { "\n", "\r\n", "\r\r\n" })
            {
                var (text, want, apart) = (printed.Replace("\n", ending), expected.Replace("\n", ending), own && ending == "\n" ? printed.Length : 4);
                for (var a = 1; a < text.Length; a++)
                    for (var b = a + 1; b < Math.Min(text.Length, a + apart); b++)
                        Assert.True(want == Through(value, own, [text[..a], text[a..b], text[b..]]), $"{name}, own {own}: not masked when cut at {a} and {b}");
            }
    }

    /// <summary>A prompt before the value makes the relay print what it holds; the value after it is still masked.</summary>
    [Theory]
    [MemberData(nameof(EscapedSpellings))]
    public void FoldedAndEscaped_IsMasked_AfterARelease(string name, string value, string printed, string expected)
    {
        var begins = expected.IndexOf('[');
        foreach (var own in new[] { true, false })
            foreach (var ending in new[] { "\n", "\r\n" })
            {
                var (text, want) = (printed.Replace("\n", ending), expected.Replace("\n", ending));
                for (var cut = 1; cut <= begins; cut++)
                {
                    using var matcher = Matcher(value, own, out var forms);
                    var redactor = new StreamRedactor(forms, [matcher]);
                    var output = redactor.ProcessChunk(text[..cut]) + redactor.Release() + redactor.ProcessChunk(text[cut..]) + redactor.Flush();
                    Assert.True(want == output, $"{name}, own {own}: not masked when released at {cut}: {output}");
                }
            }
    }

    /// <summary>
    /// A fingerprinted value with more folds than the scanner allows for white space of its own (256): only the hold of the
    /// folded and decoded view keeps its first word back.
    /// </summary>
    [Fact]
    public void ManyFolds_FingerprintHold()
    {
        var words = Enumerable.Range(0, 100).Select(i => $"w{i}\u00e9").ToArray();
        var value = string.Join(' ', words);
        var text = "k: \"" + string.Join("\n    ", words).Replace("\u00e9", "\\xE9") + "\"\nz: 1\n";
        for (var size = 1; size < text.Length; size = size * 3 / 2 + 1)
            Assert.True("k: \"[REDACTED: v]\"\nz: 1\n" == Through(value, own: false, text.Chunk(size).Select(c => new string(c))), $"not masked in chunks of {size}");
    }

    /// <summary>
    /// A value that begins with a line break, after an escaped one: the mask may take the escaped break in, never less than the
    /// value. Released anywhere up to the last character of the line break that spells its first character, between a CR and
    /// its LF included.
    /// </summary>
    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 1)]
    [InlineData(true, 2)]
    [InlineData(false, 2)]
    public void ALineBreakFirst_AfterAnEscapedOne_IsMasked(bool own, int breaks)
    {
        var value = new string('\n', breaks) + FirstBreak[1..];
        foreach (var ending in new[] { "\n", "\r\n", "\r\r\n" })
        {
            var text = ("k: \"x\\\n" + value[..breaks] + "  Qz7v\\xE9a\n  Wq9End\"\nz: 1\n").Replace("\n", ending);
            for (var cut = 1; cut < text.Length; cut++)
            {
                Check([text[..cut], text[cut..]], release: false, cut);
                if (cut >= text.IndexOf("x\\", StringComparison.Ordinal) + 2 + 2 * ending.Length)
                    continue;
                Check([text[..cut], text[cut..]], release: true, cut);
                Check([text[..cut], .. text[cut..].Select(c => c.ToString())], release: true, cut);
            }
            Check(text.Select(c => c.ToString()), release: false, 0);

            void Check(IEnumerable<string> chunks, bool release, int cut)
            {
                using var matcher = Matcher(value, own, out var forms);
                var redactor = new StreamRedactor(forms, [matcher]);
                // Released once, after the first chunk.
                var output = string.Concat(chunks.Select((c, i) => redactor.ProcessChunk(c) + (release && i == 0 ? redactor.Release() : ""))) + redactor.Flush();
                Assert.True(output.StartsWith("k: \"x\\", StringComparison.Ordinal) && output.EndsWith("[REDACTED: v]\"" + ending + "z: 1" + ending, StringComparison.Ordinal),
                    $"cut {cut}, release {release}, ending {ending.Length}: {output}");
            }
        }
    }

    /// <summary>The matcher alone: a window that begins inside an escaped line break after a release.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AWindowThatBeginsInsideAnEscapedBreak_IsNotFoldedThere(bool own)
    {
        using var matcher = Matcher(FirstBreak, own, out _);
        List<StreamMatch> matches = [];
        const string First = "k: \"x\\\n", Second = "\n  Qz7v\\xE9a\n  Wq9End\"\nz: 1\n";
        matcher.FindMatches(First, matches);
        Assert.Empty(matches); // no PendingFrom: all of it was printed, as after a prompt
        matcher.FindMatches(Second, matches);
        var match = Assert.Single(matches);
        Assert.Equal((0, Second.IndexOf('"')), (match.Start, match.Length));
    }

    /// <summary>Folded and escaped text that isn't the value is printed as it came, one that begins like it included.</summary>
    [Fact]
    public void FoldedAndEscaped_OtherText_IsUnchanged()
    {
        const string Key = "-----BEGIN KEY-----\nMIIBOgIBAAJB\nAKj34GkxFhD9\n-----END KEY-----\n";
        foreach (var text in new[]
                 {
                     "k: \"Qz7v caf\\xE9 au\n  lait Wq9Enx\"\nz: 1\n",
                     "k: \"-----BEGIN KEY-----\\nMIIC\n  AKj34\\n-----END KEY-----\\n\"\nz: 1\n",
                     "a: |\n  -----BEGIN KEY-----\n  MIIC\n  -----END KEY-----\nb: \"C:\\\\x\n  \\ y\"\n",
                     string.Concat(Enumerable.Repeat("  - it''s a \\\"line\\\" of\n    ordinary\\\n    \\ output\r\n", 40)),
                 })
            foreach (var own in new[] { true, false })
                foreach (var value in new[] { Accents, Key, "Qz7v a''b \"c\" Wq9End", "it's an 'x'" })
                {
                    for (var cut = 1; cut < Math.Min(text.Length, 200); cut++)
                        Assert.Equal(text, Through(value, own, [text[..cut], text[cut..]]));
                    Assert.Equal(text, Through(value, own, [text]));
                    Assert.Equal(text, Through(value, own, text.Select(c => c.ToString())));
                }
    }

    /// <summary>
    /// #675: YAML as text in a JSON string (<c>kubectl get configmap -o json</c>): each of <see cref="Spellings"/>, and more, with its line
    /// breaks and indentation escaped once, and twice (that JSON in a JSON string).
    /// </summary>
    public static TheoryData<string, string, string, string> YamlInJson()
    {
        const string PemYaml = "tls:\n  key: |\n    -----BEGIN KEY-----\n    MIIBOgIBAAJB\n    AKj34GkxFhD9\n    -----END KEY-----\nz: 1\n",
            PemLeft = "tls:\n  key: |\n    [REDACTED: v]z: 1\n";
        var data = new TheoryData<string, string, string, string>();
        List<(string Name, string Value, string Yaml, string Left)> rows =
        [
            .. Spellings.Select(r => ((string)r[0], (string)r[1], (string)r[2], (string)r[3])),
            ("a key", Pem, PemYaml, PemLeft),
            ("a tab as indentation after a line break of the value", Lines, "k:\n\tline-one-Kv8\n\tline-two-Rain\nz: 1\n", "k:\n\t[REDACTED: v]\nz: 1\n"),
        ];
        foreach (var (name, value, yaml, left) in rows)
            foreach (var level in new[] { 1, 2 })
                data.Add($"{name}, level {level}", value, "{\n    \"app\": \"" + Escaped(yaml, level) + "\"\n}\n", "{\n    \"app\": \"" + Escaped(left, level) + "\"\n}\n");
        data.Add(".NET's JSON, a doubled quote as \\u0027\\u0027", Quote, "{\"app\": \"k: \\u0027it\\u0027\\u0027s: a pass-word\\u0027\\n\"}\n",
            "{\"app\": \"k: \\u0027[REDACTED: v]\\u0027\\n\"}\n");
        data.Add("CR LF escaped", Lines, "{\"app\": \"k: |-\\r\\n    line-one-Kv8\\r\\n    line-two-Rain\\r\\nz: 1\"}\n", "{\"app\": \"k: |-\\r\\n    [REDACTED: v]\\r\\nz: 1\"}\n");
        return data;
    }

    private static string Escaped(string text, int times)
    {
        for (; times > 0; times--)
            text = text.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\t", "\\t");
        return text;
    }

    [Theory]
    [MemberData(nameof(YamlInJson))]
    public void YamlInAJsonString_IsMasked_WhereverTheReadsCutIt(string name, string value, string printed, string expected)
    {
        foreach (var own in new[] { true, false })
        {
            foreach (var ending in new[] { "\n", "\r\n" })
            {
                var (text, want) = (printed.Replace("\n", ending), expected.Replace("\n", ending));
                Assert.True(want == Through(value, own, [text]), $"{name}, own {own}: not masked whole: {Through(value, own, [text])}");
                foreach (var size in new[] { 1, 2, 3, 5, 7, 11, 17, 31 })
                    Assert.True(want == Through(value, own, text.Chunk(size).Select(c => new string(c))), $"{name}, own {own}: not masked in chunks of {size}");
                for (var cut = 1; cut < text.Length; cut++)
                    Assert.True(want == Through(value, own, [text[..cut], text[cut..]]), $"{name}, own {own}: not masked when cut at {cut}");
            }
        }
    }

    /// <summary>#675: a prompt before the value makes the relay print what it holds; the value after it is still masked.</summary>
    [Theory]
    [MemberData(nameof(YamlInJson))]
    public void YamlInAJsonString_IsMasked_AfterARelease(string name, string value, string printed, string expected)
    {
        foreach (var own in new[] { true, false })
            for (var cut = 1; cut <= expected.IndexOf('['); cut++)
            {
                using var matcher = Matcher(value, own, out var forms);
                var redactor = new StreamRedactor(forms, [matcher]);
                var output = redactor.ProcessChunk(printed[..cut]) + redactor.Release() + redactor.ProcessChunk(printed[cut..]) + redactor.Flush();
                Assert.True(expected == output, $"{name}, own {own}: not masked when released at {cut}: {output}");
            }
    }

    /// <summary>
    /// #675: a key of a real one's length with other output around it, so that no window holds all of it: read in chunks of any
    /// size, it is masked, for a fingerprinted value from the fingerprints alone.
    /// </summary>
    [Fact]
    public void YamlInAJsonString_LongKey_IsMasked_InEveryChunkSize()
    {
        var lines = Enumerable.Range(0, 25).Select(i => Convert.ToBase64String(SHA512.HashData([(byte)i]))[..64]);
        var key = "-----BEGIN PRIVATE KEY-----\n" + string.Join('\n', lines) + "\n-----END PRIVATE KEY-----\n";
        var other = string.Concat(Enumerable.Range(0, 30).Select(i => $"  item{i}:\n    - \"a {i}\"\n    - b\n"));
        foreach (var level in new[] { 1, 2 })
        {
            var text = "{\"app\": \"" + Escaped(other + "  key: |\n      " + key.TrimEnd('\n').Replace("\n", "\n      ") + "\n" + other, level) + "\"}\n";
            var want = "{\"app\": \"" + Escaped(other + "  key: |\n      ", level);
            foreach (var own in new[] { true, false })
                for (var size = 1; size < text.Length; size = size * 3 / 2 + 1)
                {
                    var output = Through(key, own, text.Chunk(size).Select(c => new string(c)));
                    Assert.True(output.StartsWith(want + "[REDACTED: v]", StringComparison.Ordinal) && output.EndsWith("item29:" + Escaped("\n    - \"a 29\"\n    - b\n", level) + "\"}\n", StringComparison.Ordinal)
                        && output.Length < text.Length - key.Length, $"own {own}, level {level}: not masked in chunks of {size}");
                }
        }
    }

    /// <summary>#675: such text that isn't the value is printed as it came, one that begins like it included.</summary>
    [Fact]
    public void YamlInAJsonString_OtherText_IsUnchanged()
    {
        foreach (var text in new[]
                 {
                     """{"app": "tls:\n  key: |\n    -----BEGIN KEY-----\n    MIIC\n    -----END KEY-----\nz: 1\n"}""",
                     """{"app": "k: 'line-one-Kv8\n\n  line-two-Raix'\nq: \u0027it\u0027\u0027s: a pass-worx\u0027"}""",
                 })
            foreach (var own in new[] { true, false })
                foreach (var value in new[] { Pem, Lines, Quote })
                {
                    for (var cut = 1; cut < text.Length; cut++)
                        Assert.Equal(text, Through(value, own, [text[..cut], text[cut..]]));
                    Assert.Equal(text, Through(value, own, text.Select(c => c.ToString())));
                }
    }

    /// <summary>#672: a value with indentation of its own in a block, as Psych, PyYAML and go-yaml print it.</summary>
    public static TheoryData<string, string, string, string> OwnIndentation => new()
    {
        { "the first line has none", "Qz7v:\n  Mid: 1\n    deep\n Wq9End", "k:\n  - p: |-\n      Qz7v:\n        Mid: 1\n          deep\n       Wq9End\n    q: 2\n", "k:\n  - p: |-\n      [REDACTED: v]\n    q: 2\n" },
        { "blank lines", "Qz7v:\n\n  Mid\n\n\n  Wq9End", "k: |-\n    Qz7v:\n\n      Mid\n\n\n      Wq9End\nz: 1\n", "k: |-\n    [REDACTED: v]\nz: 1\n" },
        { "a blank line with spaces of its own", "Qz7v:\n   \n  Wq9End", "k: |-\n  Qz7v:\n     \n    Wq9End\nz: 1\n", "k: |-\n  [REDACTED: v]\nz: 1\n" },
        { "the first line has some", "  Qz7v:\n    Mid: 1\nlast Wq9End", "k:\n  in:\n  - p: |2-\n        Qz7v:\n          Mid: 1\n      last Wq9End\n    q: 2\n", "k:\n  in:\n  - p: |2-\n      [REDACTED: v]\n    q: 2\n" },
        { "every line has some", "  Qz7v:\n    Mid: 1\n   Wq9End", "k:\n  in:\n  - p: |2-\n        Qz7v:\n          Mid: 1\n         Wq9End\n    q: 2\n", "k:\n  in:\n  - p: |2-\n      [REDACTED: v]\n    q: 2\n" },
        { "every line has some, go-yaml v3", "  Qz7v:\n   Wq9End", "k:\n    in:\n        - p: |4-\n              Qz7v:\n               Wq9End\n          q: 2\n", "k:\n    in:\n        - p: |4-\n            [REDACTED: v]\n          q: 2\n" },
        { "every line has some, a sequence in a sequence", "  Qz7v:\n   Wq9End", "- - |-2 # note\n      Qz7v:\n       Wq9End\n---\nz\n", "- - |-2 # note\n    [REDACTED: v]\n---\nz\n" },
        { "a tab before the comment", "  Qz7v:\n   Wq9End", "k: |2-\t# note\n    Qz7v:\n     Wq9End\nz: 1\n", "k: |2-\t# note\n  [REDACTED: v]\nz: 1\n" },
        { "many spaces after the header", "  Qz7v:\n   Wq9End", "k: |2-                    \n    Qz7v:\n     Wq9End\nz: 1\n", "k: |2-                    \n  [REDACTED: v]\nz: 1\n" },
        { "a tab first", "\tQz7v:\n  Wq9End", "k: |-\n  \tQz7v:\n    Wq9End\nz: 1\n", "k: |-\n  [REDACTED: v]\nz: 1\n" },
        { "a tab first, no line further in", "\tQz7v:\n\tWq9End", "k: |-\n  \tQz7v:\n  \tWq9End\nz: 1\n", "k: |-\n  [REDACTED: v]\nz: 1\n" },
        { "a first line of spaces", "  \n  Qz7v:\n   Wq9End", "k: |2-\n    \n    Qz7v:\n     Wq9End\nz: 1\n", "k: |2-\n  [REDACTED: v]\nz: 1\n" },
        { "it begins with a line feed", "\n  Qz7v:\n Mid\nWq9End", "k: |2-\n\n    Qz7v:\n   Mid\n  Wq9End\nz: 1\n", "k: |2-\n[REDACTED: v]\nz: 1\n" },
    };

    [Theory]
    [MemberData(nameof(OwnIndentation))]
    public void OwnIndentation_IsMasked_WhereverTheReadsCutIt(string name, string value, string printed, string expected)
    {
        IsMasked_WhereverTheReadsCutIt(name, value, printed, expected);
        foreach (var own in new[] { true, false })
            foreach (var ending in new[] { "\n", "\r\n", "\r\r\n" })
            {
                var (text, want, apart) = (printed.Replace("\n", ending), expected.Replace("\n", ending), ending == "\n" ? printed.Length : 4);
                for (var a = 1; a < text.Length; a++)
                    for (var b = a + 1; b < Math.Min(text.Length, a + apart); b++)
                        Assert.True(want == Through(value, own, [text[..a], text[a..b], text[b..]]), $"{name}, own {own}: not masked when cut at {a} and {b}");
            }
    }

    /// <summary>As <see cref="FoldedAndEscaped_IsMasked_AfterARelease"/>: a prompt before the block, or inside its header.</summary>
    [Theory]
    [MemberData(nameof(OwnIndentation))]
    public void OwnIndentation_IsMasked_AfterARelease(string name, string value, string printed, string expected) =>
        FoldedAndEscaped_IsMasked_AfterARelease(name, value, printed, expected);

    /// <summary>As for <see cref="AKeyInABlock_IsMasked"/>, the value's final line feed may stay.</summary>
    [Fact]
    public void OwnIndentation_WithAFinalLineFeed_IsMasked()
    {
        const string Value = "Qz7v:\n\n  Mid\n  Wq9End\n", Text = "k: |\n    Qz7v:\n\n      Mid\n      Wq9End\nz: 1\n";
        foreach (var own in new[] { true, false })
            for (var a = 0; a < Text.Length; a++)
                for (var b = a; b < Text.Length; b++)
                    Assert.True(Through(Value, own, [Text[..a], Text[a..b], Text[b..]]) is "k: |\n    [REDACTED: v]z: 1\n" or "k: |\n    [REDACTED: v]\nz: 1\n", $"own {own}: cut at {a} and {b}");
    }

    /// <summary>Indented text that isn't the value: its lines indented otherwise, or one of them different.</summary>
    [Fact]
    public void OwnIndentation_OtherText_IsUnchanged()
    {
        const string Value = "Qz7v:\n  Mid: 1\n    deep\n Wq9End";
        foreach (var text in new[]
                 {
                     "k: |-\n  Qz7v:\n     Mid: 1\n      deep\n   Wq9End\n", "k: |-\n  Qz7v:\n    Mid: 1\n      deep\n  Wq9End\n",
                     "k: |-\n  Qz7v:\n    Mid: 1\n      deep\n   Wq9Enx\n", "k: |-\n  Qz7v:\n    Mid: 1\n  \t    deep\n   Wq9End\n",
                     "a-\n  x\n", "@@ -1,3 +1 @@\n a\n--\n-\n+\n  b\n", "1+\n  :-\n  |-\n    +-\n",
                     string.Concat(Enumerable.Range(0, 60).Select(i => new string(' ', 2 * (i % 7)) + $"- Qz7v: {i}\r\n")),
                 })
            foreach (var own in new[] { true, false })
            {
                Assert.Equal(text, Through(Value, own, [text]));
                Assert.Equal(text, Through(Value, own, text.Select(c => c.ToString())));
            }
    }

    /// <summary>What is remembered of the text before a window is the same however that text was cut.</summary>
    [Fact]
    public void Head_IsTheSameHoweverTheTextWasCut()
    {
        foreach (var text in new[]
                 {
                     "a: 1\n  - - key: |2- # why\n\n      x", "k: |+3\n", "k:  >1+   \n    ", "- |2\n   ", "a #b |2\n  c", "  -x |2-\n -", "a|b|2-\n ", "k: |2-                    \n ", "k: |2\t# x\n ", "k:\t|2 \t x\n ", "k: x\t#|2\n ", "k: |2 -\n ", "- |2- x # |3\n ", "x # y # |3\n  ",
                     "a-\n  x\n", "--\n+x", "1+\n", " -\n -", "+\n-\n+-", "|-\n |", "2\n-2\n", "a: -\n  +-",
                     new string(' ', 400) + "k: |2\n   ", "k: |2\n" + new string('\n', 300) + "  ", new string('k', 3000) + ": |2-\n   ", "k: |2-" + new string(' ', 300) + "\n  ", "k: |2-" + new string(' ', 300) + "\n \n  ",
                 })
        {
            var whole = BlockView.Head(text);
            for (var a = 0; a <= text.Length; a++)
                Assert.True(whole == BlockView.Head(BlockView.Head(text.AsSpan(0, a)), text.AsSpan(a)), $"{text.Trim()}: cut at {a}");
            if (text.Length < 100)
                Assert.Equal(whole, text.Aggregate("", (head, c) => BlockView.Head(head, [c])));
        }
    }

    /// <summary>The same for random texts of the characters a header is made of.</summary>
    [Fact]
    public void Head_OfRandomText_IsTheSameHoweverItWasCut()
    {
        var random = new Random(672);
        for (var n = 0; n < 20_000; n++)
        {
            var text = string.Concat(Enumerable.Range(0, random.Next(1, 24)).Select(_ => " -#|>+129k:x\r\n\t \n -"[random.Next(19)]));
            var whole = BlockView.Head(text);
            for (var a = 0; a <= text.Length; a++)
                Assert.True(whole == BlockView.Head(BlockView.Head(text.AsSpan(0, a)), text.AsSpan(a)), $"text {n}, {text.Replace("\n", "\\n").Replace("\r", "\\r").Replace("\t", "\\t")}: cut at {a}");
        }
    }

    /// <summary>The views need no state between reads: every way to cut a value into three.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void IsMasked_CutInThree(bool own)
    {
        foreach (var (value, text, want) in new[]
                 {
                     (Lines, "k: 'line-one-Kv8 \r\n\r\n  line-two-Rain'\r\n", "k: '[REDACTED: v]'\r\n"),
                     (Quote, "k: 'it''s: a\n  pass-word'\n", "k: '[REDACTED: v]'\n"),
                     ("a''b'c-Kv8-Rain", "k: 'a''''b''c-Kv8-Rain'\n", "k: '[REDACTED: v]'\n"), // no white space in it
                 })
            for (var a = 1; a < text.Length; a++)
                for (var b = a + 1; b < text.Length; b++)
                    Assert.True(want == Through(value, own, [text[..a], text[a..b], text[b..]]), $"own {own}: not masked when cut at {a} and {b}");
    }

    /// <summary>A key in a block: the final line feed, with or without the next key's line, is no reason to miss it (it is the value's, so it goes too). An indented next line may lose its indentation to it.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AKeyInABlock_IsMasked(bool own)
    {
        foreach (var ending in new[] { "\n", "\r\n", "\r\r\n" })
            KeyInABlock(own, ending);
    }

    private void KeyInABlock(bool own, string ending)
    {
        var block = "tls.key: |\n" + string.Concat(Pem.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => "  " + l + "\n"));
        const string Masked = "tls.key: |\n  [REDACTED: v]";
        foreach (var (after, whole) in new (string, string[])[]
                 {
                     ("", [Masked]), ("  \n", [Masked + "  \n"]), ("other: 1\n", [Masked + "other: 1\n"]), ("  z: 1\n", [Masked + "z: 1\n", Masked + "  z: 1\n"]),
                 })
            for (var cut = 0; cut < (block + after).Replace("\n", ending).Length; cut++)
            {
                var text = (block + after).Replace("\n", ending);
                var output = Through(Pem, own, [text[..cut], text[cut..]]).Replace(ending, "\n").Replace("\r\n", "\n");
                var printed = Pem.Split('\n', StringSplitOptions.RemoveEmptyEntries).Any(l => output.Contains(l, StringComparison.Ordinal));
                var wants = whole;
                // A read that ends inside the final CR LF leaves the rest of it.
                if (ending != "\n")
                    wants = [.. whole, .. whole.Select(w => w.Replace(Masked, Masked + "\n"))];
                Assert.True(wants.Contains(output), $"own {own}, line breaks of {ending.Length}, cut at {cut}: " + (printed ? "a line of the key is printed" : output.Replace("\n", "$")));
            }
    }

    /// <summary>Values that end in a line feed, in a block or not, however the line breaks are printed; that line feed may stay.</summary>
    [Theory]
    [InlineData("tok-Kv8-Rain\n", "tok-Kv8-Rain\nz: 1\n", "")]
    [InlineData("tok-Kv8-Rain\n", "k: |\n  tok-Kv8-Rain\nz: 1\n", "k: |\n  ")]
    [InlineData("one-Kv8\ntwo-Rain\n", "one-Kv8\ntwo-Rain\nz: 1\n", "")]
    [InlineData("one-Kv8\ntwo-Rain\n", "k: |\n  one-Kv8\n  two-Rain\nz: 1\n", "k: |\n  ")]
    [InlineData("correct horse battery\n", "k: >\n  correct horse\n  battery\nz: 1\n", "k: >\n  ")]
    [InlineData("one-Kv8\ntwo-Rain\n\n", "k: |+\n  one-Kv8\n  two-Rain\n\nz: 1\n", "k: |+\n  ")]
    public void AValueThatEndsInALineFeed_IsMasked(string value, string printed, string before)
    {
        foreach (var own in new[] { true, false })
            foreach (var ending in new[] { "\n", "\r\n", "\r\r\n" })
            {
                var text = printed.Replace("\n", ending);
                for (var a = 0; a < text.Length; a++)
                    for (var b = a; b < text.Length; b++)
                    {
                        var output = Through(value, own, [text[..a], text[a..b], text[b..]]);
                        Assert.True(output.StartsWith((before + "[REDACTED: v]").Replace("\n", ending), StringComparison.Ordinal) && output.EndsWith("z: 1" + ending, StringComparison.Ordinal),
                            $"own {own}, line breaks of {ending.Length}, cut at {a} and {b}: {output}");
                    }
            }
    }

    /// <summary>Lines that go on without indentation, and white space deeper than any indentation, are read as they are.</summary>
    [Fact]
    public void OtherText_IsUnchanged()
    {
        foreach (var text in new[] { "correct horse\nbattery staple\n", "correct horse\n" + new string(' ', 300) + "battery staple\n", "correct horse  \n battery stapl\n", "correct horse  \nbattery staple\n", "a '' b\n  c\n\n\n   d\r\r\n  '" })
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
