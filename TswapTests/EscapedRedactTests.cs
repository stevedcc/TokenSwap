using System.Text.Json;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// #538: <c>redact</c> finds a stored value spelled with JSON's or YAML's double-quoted escapes, as <c>run</c> does
/// (#528), and replaces the whole raw spelling. Decoded once.
/// </summary>
public sealed class EscapedRedactTests
{
    private static string Redacted(string content, params (string Name, string Value)[] secrets) =>
        Redact.RedactContent(content, new SecretsDb(secrets.ToDictionary(s => s.Name, s => new Secret(s.Value, TestTime.Fixed, TestTime.Fixed, null, null))));

    [Theory]
    [InlineData("p4ss\"wo/rd\\x", """{"k": "p4ss\"wo\/rd\\x"}""", """{"k": "[REDACTED: s]"}""")]
    [InlineData("p4ss\"wo/rd\\x", """{"k": "\u0070\u0034ss\u0022wo/rd\u005Cx", "n": 1}""", """{"k": "[REDACTED: s]", "n": 1}""")]
    [InlineData("café-secret-\U0001F600", """k: "caf\xe9-secret-\ud83d\uDE00" """, """k: "[REDACTED: s]" """)]
    [InlineData("café-secret-\U0001F600", """k: "caf\u00e9-secret-\U0001F600" """, """k: "[REDACTED: s]" """)]
    [InlineData("it's-a\"key-7", """{'k': 'it\'s-a"key-7'}""", """{'k': '[REDACTED: s]'}""")] // Python's repr, PHP's var_export
    [InlineData("esc\u001b[0m-\U0001F600-key", @"""esc\u{1b}[0m-\u{1f600}-k\u{000065}y""", @"""[REDACTED: s]""")] // Rust's {:?}
    [InlineData("secret-value", @"sec\u{}ret-value \u{110000}", @"sec\u{}ret-value \u{110000}")]
    [InlineData("line-one\nline-two", """{"k": "line-one\nline-two"}""", """{"k": "[REDACTED: s]"}""")]
    [InlineData("line-one\r\nline-two", """{"k": "line-one\nline-two"}""", """{"k": "[REDACTED: s]"}""")]
    [InlineData("line-one\nline-two", """{"k": "line-one\r\nline-two"}""", """{"k": "[REDACTED: s]"}""")]
    [InlineData("line-one\rline-two", """{"k": "line-one\nline-two"}""", """{"k": "[REDACTED: s]"}""")]
    [InlineData("line-oneline-two", "k: \"line-one\\\r\r\n    line-two\"\n", "k: \"[REDACTED: s]\"\n")] // a PTY's CR CR LF, one break
    [InlineData("line-one\nline-two", "k: \"line-one\\\r\r\n    line-two\"\n", "k: \"[REDACTED: s]\"\n")] // or two
    [InlineData("folded-secret-value", "k: \"folded-\\\n    secret-value\"\nn: 1\n", "k: \"[REDACTED: s]\"\nn: 1\n")]
    [InlineData("folded-secret-value", "k: \"folded-\\\r\n    secret-value\"\r\nn: 1\r\n", "k: \"[REDACTED: s]\"\nn: 1\n")]
    public void AnEscapedSpelling_IsMasked(string value, string content, string expected) =>
        Assert.Equal(expected, Redacted(content, ("s", value)));

    /// <summary>Every character of the value escaped, one at a time and all at once.</summary>
    [Fact]
    public void AnyCharacterEscaped_IsMasked()
    {
        const string value = "Abc-1234-xyz";
        static string U(char c) => $"\\u{(int)c:x4}";
        for (var i = 0; i < value.Length; i++)
            Assert.Equal("a: [REDACTED: s];", Redacted($"a: {value[..i]}{U(value[i])}{value[(i + 1)..]};", ("s", value)));
        Assert.Equal("a: [REDACTED: s];", Redacted($"a: {string.Concat(value.Select(U))};", ("s", value)));
    }

    /// <summary>A short value stands alone when its decoded neighbours say so: the <c>n</c> of <c>\n</c> isn't one.</summary>
    [Theory]
    [InlineData("""{"k": "x\nab12\ty"}""", """{"k": "x\n[REDACTED: s]\ty"}""")]
    [InlineData(@"\'\u{61}b12\'", @"\'[REDACTED: s]\'")]
    [InlineData(@"x\u{61}b12", @"x\u{61}b12")]
    [InlineData("""{"k": "\u0061b12"}""", """{"k": "[REDACTED: s]"}""")]
    [InlineData("""{"k": "x\u0061b12"}""", """{"k": "x\u0061b12"}""")]
    [InlineData("""{"k": "ab12\u0063"}""", """{"k": "[REDACTED: s]\u0063"}""")] // as written it stands alone: '\' follows it
    [InlineData("""{"k": "\u0061b12\u0063"}""", """{"k": "\u0061b12\u0063"}""")]
    public void AShortValue_IsMaskedOnlyWhereItStandsAlone(string content, string expected) =>
        Assert.Equal(expected, Redacted(content, ("s", "ab12")));

    [Fact]
    public void TheRestOfTheText_KeepsItsEscapes() =>
        Assert.Equal("""{"a": "\u0041\n\\", "k": "[REDACTED: s]", "b": "C:\\new\x"}""",
            Redacted("""{"a": "\u0041\n\\", "k": "sec\u0072et-value", "b": "C:\\new\x"}""", ("s", "secret-value")));

    /// <summary>A value whose own text holds an escape is found raw, and escaped again; never by a second decoding.</summary>
    [Fact]
    public void DecodedOnce()
    {
        const string value = @"C:\new\u0041dir";
        Assert.Equal("a [REDACTED: s] b", Redacted($"a {value} b", ("s", value)));
        Assert.Equal("a \"[REDACTED: s]\" b", Redacted($"a {JsonSerializer.Serialize(value)} b", ("s", value)));
        const string twice = """{"k": "{\"p\": \"sec\\u0072et-value\"}"}""";
        Assert.Equal(twice, Redacted(twice, ("s", "secret-value"))); // #539
    }

    [Fact]
    public void TheLongerOfTwoValues_WinsAnOverlap() =>
        Assert.Equal("k: [REDACTED: long]!", Redacted(@"k: abcdefgh\u002dijklmnop!", ("short", "abcdefgh"), ("long", "abcdefgh-ijklmnop")));

    /// <summary>A name printed in a message is masked in an escaped spelling too.</summary>
    [Fact]
    public void ANameInAMessage_IsMasked()
    {
        using var m = new CheckPlaintext.PlaintextTestMatcher();
        Assert.Equal("x [REDACTED: db] y", m.Matcher.RedactName(@"x Kv8-moth-R\u0061in-27 y"));
    }
}
