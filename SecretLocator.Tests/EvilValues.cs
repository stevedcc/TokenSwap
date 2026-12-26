namespace SecretLocator.Tests;

/// <summary>
/// Awkward secret values for the readers: test data, never real secrets, built from escapes wherever they aren't printable.
/// tswap's tests have the same cases for its commands (TswapTests/EvilValues.cs), where the findings protocol is too.
/// </summary>
public static class EvilValues
{
    /// <summary>A corpus entry: its name, its value and its class.</summary>
    public sealed record Case(string Name, string Value, string Class);

    public const string TswapSyntax = "tswap-syntax";

    public const string OtherSecretName = "other-secret";

    /// <summary>Shares no 8-character window with any case.</summary>
    public const string OtherSecretValue = "Kx7Wq2Rt9Mz4Lp";

    /// <summary>The longest value tswap stores, and the rules' default.</summary>
    public const int MaxLength = 65_536;

    /// <summary>A 16-character value with <paramref name="c"/> in the middle: <c>abcdefg?hijklmno</c>.</summary>
    private static string Inside(char c) => "abcdefg" + c + "hijklmno";

    /// <summary>A deterministic value of <paramref name="length"/> letters and digits that doesn't repeat in short windows.</summary>
    public static string LongValue(int length)
    {
        const string alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
        return string.Create(length, 0, static (span, _) =>
        {
            for (var i = 0; i < span.Length; i++)
                span[i] = alphabet[(i * 31 + i / 97) % alphabet.Length];
        });
    }

    public static readonly IReadOnlyList<Case> Cases =
    [
        // Quotes and shell characters, each inside a 16-character value, then all of them in one.
        new("single-quote", Inside('\''), "shell"),
        new("double-quote", Inside('"'), "shell"),
        new("ampersand", Inside('&'), "shell"),
        new("hash", Inside('#'), "shell"),
        new("dollar", Inside('$'), "shell"),
        new("backtick", Inside('`'), "shell"),
        new("percent", Inside('%'), "shell"),
        new("bang", Inside('!'), "shell"),
        new("backslash", Inside('\\'), "shell"),
        new("semicolon", Inside(';'), "shell"),
        new("pipe", Inside('|'), "shell"),
        new("less-than", Inside('<'), "shell"),
        new("greater-than", Inside('>'), "shell"),
        new("all-shell-characters", "a'b\"c&d#e$f`g%h!i\\j;k|l<m>n", "shell"),
        // The owner's escaping set.
        new("owner-escaping-set", "CorrectHorse'Battery#Staple&x", "shell"),
        // Spaces.
        new("leading-space", " leading-space-value", "spaces"),
        new("space-inside", "correct horse battery staple", "spaces"),
        new("nbsp-inside", "correct\u00A0horse-value", "spaces"),
        new("em-space-inside", "correct\u2003horse-value", "spaces"),
        new("ideographic-space-inside", "correct\u3000horse-value", "spaces"),
        // A3: trailing whitespace, stored with TrimEnd() applied.
        new("trailing-space", "trailing-space-value ", "spaces"),
        new("trailing-tab", "trailing-tab-value\t", "spaces"),
        new("trailing-newline", "trailing-newline-value\n", "spaces"),
        new("trailing-line-separator", "trailing-ls-value\u2028", "spaces"),
        // A leading dash: argument injection.
        new("leading-dash", "-oProxyCommand=touch x", "dash"),
        // tswap's own syntax.
        new("token-syntax", "{{" + OtherSecretName + "}}", TswapSyntax),
        new("file-token-syntax", "{{@file.yaml}}", TswapSyntax),
        new("marker-syntax", "# tswap: " + OtherSecretName, TswapSyntax),
        new("embedded-token-syntax", "abc{{" + OtherSecretName + "}}xyz", TswapSyntax),
        // Bidi and invisible characters.
        new("bidi-override", "abcdefg\u202Ehijklmno", "bidi"),
        new("bidi-isolates", "abc\u2066def\u2067ghi\u2068jkl\u2069mno", "bidi"),
        new("zero-width-space", "abcdefg\u200Bhijklmno", "invisible"),
        new("zero-width-non-joiner", "abcdefg\u200Chijklmno", "invisible"),
        new("zero-width-joiner", "abcdefg\u200Dhijklmno", "invisible"),
        new("byte-order-mark", "abcdefg\uFEFFhijklmno", "invisible"),
        // Normalisation: U+00E9 (NFC). The NFD form is the owner decision in EvilValuesTests.
        new("nfc-e-acute", "caf\u00E9-secret-value", "normalisation"),
        // Homoglyphs: Cyrillic U+0430 for the first 'a'.
        new("cyrillic-a", "p\u0430ssword-value-1", "homoglyph"),
        // Line endings inside a value (not at the end).
        new("lf-inside", "line-one\nline-two", "line-endings"),
        new("crlf-inside", "line-one\r\nline-two", "line-endings"),
        new("cr-inside", "line-one\rline-two", "line-endings"),
        new("line-separator-inside", "line-one\u2028line-two", "line-endings"),
        new("paragraph-separator-inside", "line-one\u2029line-two", "line-endings"),
        new("next-line-inside", "line-one\u0085line-two", "line-endings"),
        // Terminal control.
        new("escape-sgr-inside", "abcdefg\u001B[31mhijklmno", "terminal"),
        new("bell-inside", "abcdefg\u0007hijklmno", "terminal"),
        // Emoji: U+1F512 (a surrogate pair) at position 7, so an 8-character cut would split it.
        new("emoji-at-7", "abcdefg\U0001F512hijklm", "emoji"),
        // Length.
        new("one-character", "x", "length"),
        new("max-length", LongValue(MaxLength), "length"),
        new("eight-characters", "Qz7kP2mW", "length"),
    ];
}
