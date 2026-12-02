using System.Globalization;
using System.Text;
using Xunit;

namespace TswapTests;

/// <summary>
/// Issue #474: xUnit's <c>Assert.Contains(string, string)</c>, <c>Assert.DoesNotContain(string, string)</c>,
/// <c>Assert.StartsWith</c> and <c>Assert.EndsWith</c>, and <c>string.IndexOf</c>, <c>StartsWith</c> and
/// <c>EndsWith</c> without a <see cref="StringComparison"/>, compare with the current culture. Under ICU a culture
/// comparison ignores control and format characters (ESC, NUL, U+202E RIGHT-TO-LEFT OVERRIDE, U+200B, the BOM...),
/// so <c>Assert.Contains("\x1b[31m", output)</c> passes when the ESC is missing (and <c>Assert.Contains("\x1b",
/// output)</c> always passes), while <c>Assert.DoesNotContain("\x1b", output)</c> always fails (an empty match at
/// 0; measured on .NET 11 with xUnit 2.9.3, en-GB): neither checks the character. This scan of the test sources fails
/// on any such call whose arguments hold one of those characters and name no ordinal comparison.
/// <para><b>Which characters</b>: Unicode categories Cc and Cf, except TAB, LF, VT, FF, CR and NEL (U+0085), which
/// ICU weighs as whitespace (a culture search finds them; checked under en-GB on .NET 11).</para>
/// <para><b>What it can't see</b> (a tripwire, not a proof): a needle held in a local variable, a parameter, a
/// field of another file or a computed value (only string literals and <c>const</c> / <c>static readonly</c>
/// strings declared in the same file are resolved); text inside interpolation holes; calls through a helper
/// whose name isn't one of <see cref="Methods"/> (<c>CompareTo</c>, <c>string.Compare</c> and
/// <c>string.Equals(a, b, StringComparison.CurrentCulture)</c> aren't); a second declarator
/// (<c>const string A = "", B = "\x1b";</c>); a same-file constant reached through its class name
/// (<c>Foo.Esc</c>).</para>
/// </summary>
public sealed class OrdinalControlCharacterScanTests
{
    /// <summary>The method names whose string overloads compare with the current culture (or, for
    /// <c>string.Contains</c>, are ordinal only implicitly).</summary>
    private static readonly HashSet<string> Methods =
        ["Contains", "DoesNotContain", "IndexOf", "LastIndexOf", "StartsWith", "EndsWith"];

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "TokenSwap.slnx")))
                return dir.FullName;
        throw new InvalidOperationException("TokenSwap.slnx not found above " + AppContext.BaseDirectory);
    }

    [Fact]
    public void TestSources_CompareControlAndFormatCharactersOrdinally()
    {
        var tests = Path.Combine(RepoRoot(), "TswapTests");
        var files = Directory.EnumerateFiles(tests, "*.cs", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(tests, f).Replace('\\', '/'))
            .Where(f => !f.Split('/').Any(part => part is "bin" or "obj"))
            .ToList();
        Assert.Contains("EvilValues.cs", files); // the scan sees the sources at all
        Assert.Contains("Docs/SpellingTests.cs", files);

        var offenders = files
            .SelectMany(f => CultureSensitiveCalls(File.ReadAllText(Path.Combine(tests, f))).Select(line => $"TswapTests/{f}:{line}"))
            .ToList();

        Assert.True(offenders.Count == 0,
            "a control or format character is compared with the current culture (add StringComparison.Ordinal):\n"
            + string.Join("\n", offenders));
    }

    [Theory]
    [InlineData("Assert.DoesNotContain(\"\\x1b\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\u001b[\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\e\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\u202E\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\u202e\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\u200B\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\uFEFF\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\0\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\a\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\U0000202E\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\u001b\", output);", true)] // a raw ESC in the source
    [InlineData("Assert.DoesNotContain(\"\u202e\", output);", true)] // a raw RLO in the source
    [InlineData("Assert.DoesNotContain(@\"\u001b\", output);", true)]
    [InlineData("Assert.DoesNotContain($\"x{y}\\x1b\", output);", true)]
    [InlineData("Assert.DoesNotContain(\"\"\"\n\u001b\n\"\"\", output);", true)]
    [InlineData("Assert.Contains(\"\\x1b[31m\", output);", true)]
    [InlineData("Assert.StartsWith(\"\\x1b\", output);", true)]
    [InlineData("Assert.EndsWith(\"\\x1b\", output);", true)]
    [InlineData("Assert.True(output.IndexOf(\"\\x1b\") < 0);", true)]
    [InlineData("Assert.True(output.LastIndexOf(\"\\x1b\") < 0);", true)]
    [InlineData("Assert.False(output.StartsWith(\"\\x1b\"));", true)]
    [InlineData("Assert.False(output.Contains(\"\\x1b\"));", true)]
    [InlineData("Assert.DoesNotContain(\"a\" + \"\\x1b\", output);", true)]
    [InlineData("Assert.DoesNotContain(\n    \"\\x1b\",\n    output);", true)]
    [InlineData("const string Esc = \"\\x1b\"; void T() => Assert.DoesNotContain(Esc, output);", true)]
    [InlineData("static readonly string Rlo = \"\\u202E\"; void T() => Assert.DoesNotContain(Rlo, output);", true)]
    [InlineData("Assert.DoesNotContain(\"\\x1b\", output, StringComparison.Ordinal);", false)]
    [InlineData("Assert.DoesNotContain(\"\\x1b\", output, StringComparison.OrdinalIgnoreCase);", false)]
    [InlineData("Assert.DoesNotContain(\"\\x1b\", output, comparisonType: StringComparison.Ordinal);", false)]
    [InlineData("Assert.False(output.Contains(\"\\x1b\", StringComparison.Ordinal));", false)]
    [InlineData("Assert.DoesNotContain(\"\\x1b\", lines, StringComparer.Ordinal);", false)]
    [InlineData("Assert.DoesNotContain(\"\\x1b\", Run(x, StringComparison.Ordinal));", true)] // the ordinal is the inner call's
    [InlineData("Assert.DoesNotContain(\"\\\\x1b\", output);", false)] // a backslash, then x1b
    [InlineData("Assert.DoesNotContain(@\"\\x1b\", output);", false)] // verbatim: no escape
    [InlineData("Assert.DoesNotContain(\"\\n\", output);", false)] // ICU finds LF
    [InlineData("Assert.Contains(\"a\\r\\nb\\tc\", output);", false)]
    [InlineData("Assert.DoesNotContain(\"\\x41\", output);", false)] // 'A'
    [InlineData("Assert.True(output.IndexOf('\\x1b') < 0);", false)] // a char overload is ordinal
    [InlineData("// Assert.DoesNotContain(\"\\x1b\", output);", false)]
    [InlineData("/* Assert.DoesNotContain(\"\\x1b\", output); */", false)]
    [InlineData("var s = \"Assert.DoesNotContain(\\\"\\\\x1b\\\", output);\";", false)]
    [InlineData("Assert.DoesNotContain(\"plain\", Run(\"\\x1b\"));", false)] // the ESC is the inner call's argument
    [InlineData("Assert.All(lines, l => Assert.DoesNotContain(\"\\x1b\", l));", true)]
    [InlineData("Assert.Contains(lines, l => l.Contains(\"\\x1b\", StringComparison.Ordinal));", false)]
    [InlineData("Assert.DoesNotContain(\"(\", \"\\x1b\" + output);", true)] // review M-3: a "(" literal isn't a bracket
    [InlineData("Assert.DoesNotContain(Run(\")\"), \"\\x1b\" + output);", true)] // nor is a ")" literal
    public void TheScanner_FlagsCultureSensitiveCallsOnControlCharacters(string source, bool flagged) =>
        Assert.Equal(flagged, CultureSensitiveCalls(source).Any());

    [Fact]
    public void TheScanner_NamesTheLineOfTheCall() =>
        Assert.Equal([3], CultureSensitiveCalls("var a = 1;\n// x\nAssert.DoesNotContain(\"\\x1b\", output);\n"));

    /// <summary>True for a character a culture comparison ignores: Cc or Cf, except ICU's whitespace controls.</summary>
    private static bool IsIgnorable(Rune rune) =>
        rune.Value is not ('\t' or '\n' or '\v' or '\f' or '\r' or '\u0085')
        && Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format;

    private static bool HoldsIgnorable(string value) => value.EnumerateRunes().Any(IsIgnorable);

    /// <summary>The 1-based lines of the calls in <paramref name="source"/> that compare a control or format
    /// character with the current culture.</summary>
    private static IEnumerable<int> CultureSensitiveCalls(string source)
    {
        var tokens = Tokenise(source);
        var constants = Constants(tokens);
        for (var i = 1; i + 1 < tokens.Count; i++)
        {
            if (tokens[i].Kind != Kind.Identifier || !Methods.Contains(tokens[i].Text)
                || tokens[i - 1].Text != "." || tokens[i + 1].Text != "(")
                continue;

            var holdsIgnorable = false;
            var ordinal = false;
            var depth = 0;
            for (var j = i + 2; j < tokens.Count; j++)
            {
                var t = tokens[j];
                // Review M-3: brackets are punctuation tokens only, never a string literal holding one.
                if (t.Kind == Kind.Other && t.Text is "(" or "[" or "{") { depth++; continue; }
                if (t.Kind == Kind.Other && t.Text is ")" or "]" or "}")
                {
                    if (depth-- == 0) break;
                    continue;
                }
                if (depth != 0) continue;
                if (t.Kind == Kind.String)
                    holdsIgnorable |= HoldsIgnorable(t.Text);
                else if (t.Kind == Kind.Identifier && tokens[j - 1].Text != "." && constants.TryGetValue(t.Text, out var value))
                    holdsIgnorable |= HoldsIgnorable(value);
                else if (t.Kind == Kind.Identifier && t.Text is "Ordinal" or "OrdinalIgnoreCase"
                         && tokens[j - 1].Text == "." && tokens[j - 2].Text is "StringComparison" or "StringComparer")
                    ordinal = true;
            }
            if (holdsIgnorable && !ordinal)
                yield return tokens[i].Line;
        }
    }

    /// <summary>The <c>const string</c> and <c>static readonly string</c> values declared in a file (all of them,
    /// whatever their scope: a name declared twice keeps every value, joined).</summary>
    private static Dictionary<string, string> Constants(List<Token> tokens)
    {
        Dictionary<string, string> constants = [];
        for (var i = 0; i + 3 < tokens.Count; i++)
        {
            var start = tokens[i].Text == "const" ? i + 1
                : tokens[i].Text == "static" && tokens[i + 1].Text == "readonly" ? i + 2
                : -1;
            if (start < 0 || start + 2 >= tokens.Count || tokens[start].Text != "string"
                || tokens[start + 1].Kind != Kind.Identifier || tokens[start + 2].Text != "=")
                continue;
            var value = new StringBuilder();
            for (var j = start + 3; j < tokens.Count && tokens[j].Text != ";"; j++)
                if (tokens[j].Kind == Kind.String)
                    value.Append(tokens[j].Text);
            var name = tokens[start + 1].Text;
            constants[name] = constants.GetValueOrDefault(name, "") + value;
        }
        return constants;
    }

    private enum Kind { Identifier, String, Char, Other }

    /// <summary>A token: an identifier, a string literal's value (escapes decoded), a character literal or one
    /// other character.</summary>
    private sealed record Token(Kind Kind, string Text, int Line);

    /// <summary>The tokens of C# <paramref name="source"/>, without comments, whitespace and preprocessor lines.</summary>
    private static List<Token> Tokenise(string source)
    {
        List<Token> tokens = [];
        var line = 1;
        var i = 0;
        while (i < source.Length)
        {
            var c = source[i];
            var next = i + 1 < source.Length ? source[i + 1] : '\0';
            var start = i;
            if (c == '\n') { line++; i++; continue; }
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (c == '/' && next == '/' || c == '#')
            {
                while (i < source.Length && source[i] != '\n') i++;
                continue;
            }
            if (c == '/' && next == '*')
            {
                var end = source.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? source.Length : end + 2;
            }
            else if (StringStart(source, i) is { } quote)
            {
                var value = ReadString(source, i, quote, out i);
                tokens.Add(new(Kind.String, value, line));
            }
            else if (c == '\'')
            {
                i++;
                while (i < source.Length && source[i] != '\'')
                    i += source[i] == '\\' ? 2 : 1;
                i++;
                tokens.Add(new(Kind.Char, source[start..Math.Min(i, source.Length)], line));
            }
            else if (char.IsLetterOrDigit(c) || c is '_' or '@')
            {
                i++;
                while (i < source.Length && (char.IsLetterOrDigit(source[i]) || source[i] == '_')) i++;
                tokens.Add(new(Kind.Identifier, source[start..i].TrimStart('@'), line));
                continue;
            }
            else
            {
                tokens.Add(new(Kind.Other, c.ToString(), line));
                i++;
                continue;
            }
            line += source.AsSpan(start, Math.Min(i, source.Length) - start).Count('\n');
        }
        return tokens;
    }

    /// <summary>The index of the opening quote when a string literal (with its <c>$</c> / <c>@</c> prefix) starts
    /// at <paramref name="i"/>; null otherwise.</summary>
    private static int? StringStart(string source, int i)
    {
        var quote = i;
        while (quote < source.Length && source[quote] is '$' or '@') quote++;
        return quote < source.Length && source[quote] == '"' && (quote == i || source[i] is '$' or '@') ? quote : null;
    }

    /// <summary>The value of the string literal starting at <paramref name="start"/> (its opening quote at
    /// <paramref name="quote"/>): escapes decoded, interpolation holes left out. <paramref name="end"/> is the index
    /// after it.</summary>
    private static string ReadString(string source, int start, int quote, out int end)
    {
        var prefix = source[start..quote];
        var verbatim = prefix.Contains('@');
        var interpolated = prefix.Contains('$');
        var value = new StringBuilder();
        var i = quote;

        var quotes = 0;
        while (i + quotes < source.Length && source[i + quotes] == '"') quotes++;
        if (quotes >= 3)
        {
            // A raw literal: no escapes; holes are kept as text (a tripwire needs no more).
            i += quotes;
            var close = source.IndexOf(new string('"', quotes), i, StringComparison.Ordinal);
            var stop = close < 0 ? source.Length : close;
            end = close < 0 ? source.Length : close + quotes;
            return source[i..stop];
        }

        i++; // the opening quote
        while (i < source.Length)
        {
            var c = source[i];
            if (c == '"')
            {
                if (verbatim && i + 1 < source.Length && source[i + 1] == '"') { value.Append('"'); i += 2; continue; }
                i++;
                break;
            }
            if (interpolated && c is '{' or '}')
            {
                if (i + 1 < source.Length && source[i + 1] == c) { value.Append(c); i += 2; continue; }
                if (c == '{') i = SkipHole(source, i + 1);
                else i++;
                continue;
            }
            if (!verbatim && c == '\\' && i + 1 < source.Length)
            {
                i = DecodeEscape(source, i + 1, value);
                continue;
            }
            value.Append(c);
            i++;
        }
        end = i;
        return value.ToString();
    }

    /// <summary>The index after the <c>}</c> closing the interpolation hole whose code starts at <paramref name="i"/>.</summary>
    private static int SkipHole(string source, int i)
    {
        var depth = 0;
        while (i < source.Length)
        {
            if (StringStart(source, i) is { } quote) { ReadString(source, i, quote, out i); continue; }
            var c = source[i];
            if (c == '{') depth++;
            else if (c == '}' && depth-- == 0) return i + 1;
            i++;
        }
        return i;
    }

    /// <summary>Appends the character the escape after a backslash at <paramref name="i"/> stands for; returns the
    /// index after it.</summary>
    private static int DecodeEscape(string source, int i, StringBuilder value)
    {
        var c = source[i];
        switch (c)
        {
            case 'x':
            {
                var digits = 0;
                while (digits < 4 && i + 1 + digits < source.Length && char.IsAsciiHexDigit(source[i + 1 + digits])) digits++;
                value.Append((char)int.Parse(source.AsSpan(i + 1, digits), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                return i + 1 + digits;
            }
            case 'u':
                value.Append((char)int.Parse(source.AsSpan(i + 1, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                return i + 5;
            case 'U':
                value.Append(char.ConvertFromUtf32(int.Parse(source.AsSpan(i + 1, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture)));
                return i + 9;
            default:
                value.Append(c switch
                {
                    'e' => '\e',
                    '0' => '\0',
                    'a' => '\a',
                    'b' => '\b',
                    'f' => '\f',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'v' => '\v',
                    _ => c, // \\, \", \'
                });
                return i + 1;
        }
    }
}
