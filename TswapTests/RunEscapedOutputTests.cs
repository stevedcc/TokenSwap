using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T77 (#528, #526), Task 3: <c>run</c> masks stored values its child prints JSON- or YAML-escaped, end to end
/// through the <c>run</c> command, <see cref="RecordingPty"/> and RedactingPty's real <c>StreamRedactor</c>. Each row
/// runs two ways: <em>token</em> (the fixtures the row names substituted as <c>{{name}}</c>) and <em>vault</em> (none
/// substituted: fingerprints only). Fixtures with a backslash are C# verbatim strings; non-ASCII characters are built
/// from code points. Every check over output that could hold a value is <c>Assert.True</c> with a message naming the
/// row, the way, the cut and the fixture, never the text.
/// </summary>
public sealed class RunEscapedOutputTests : IDisposable
{
    private const string LF = "\n", CR = "\r";
    private static readonly string E9 = ((char)0xE9).ToString(), Grin = char.ConvertFromUtf32(0x1F600);
    private static readonly string F = RunOutputMatcherTests.F;

    private static readonly Dictionary<string, string> Fixtures = new(StringComparer.Ordinal)
    {
        ["tok"] = @"s3cr""et/va\lue",
        ["l2"] = "caf" + E9 + "-secret-" + Grin,
        ["ml"] = "line-one" + LF + "line-two",
        ["sv"] = "ab/cd",
        ["w"] = "u0041-secret-" + E9,
        ["ov1"] = "abcdefgh-1",
        ["ov2"] = "fgh-1-ijklmn",
        ["v"] = LF + "hello world",
        ["nb"] = "pass" + (char)0xA0 + "word-99",
        ["ml2"] = "line-one" + LF + LF + "line-two",
        ["sq"] = "it's-a\"key-7",
    };

    private readonly FleetMachine _m = new("run-escaped", SimulatedYubiKeyService.WithKeys(SerialA));
    private readonly RecordingPty _pty = new();

    public void Dispose() => _m.Dispose();

    private void Vault(IEnumerable<string> names)
    {
        VaultKey(_m, InitRecordVault(_m));
        foreach (var name in names)
            _m.Ok(Fixtures[name], "ingest", name);
        // run needs a token: the vault way (and a row naming no fixture) substitutes this one, no fixture.
        _m.Ok("carrier-token-value", "ingest", "carrier");
    }

    /// <summary><c>run</c> through the fake runner; tswap's own stdout and stderr (never the child's output).</summary>
    private (int Exit, string Text) Run(params string[] args)
    {
        var console = new FakeConsole("") { Interleaved = true };
        string[] command = ["run", .. args];
        var ctx = _m.Context(console, command) with { PtyRunner = () => _pty };
        return (CliRunner.Run(ctx, command), console.OutText);
    }

    private static string[] Command(string way, IEnumerable<string> names) =>
        way == "token" && names.Any() ? ["tool", .. names.Select(n => $"{{{{{n}}}}}")] : ["tool", "{{carrier}}"];

    private static string Label(string name) => $"[REDACTED: {name}]";

    private static string U00(string text) => string.Concat(text.Select(c => $@"\U{(int)c:X8}"));

    private static string Spaces(int n) => new(' ', n);

    /// <summary>
    /// A reference decoder written from the brief's grammar (not <c>EscapeView</c>): JSON and YAML double-quoted escapes,
    /// <c>\'</c> and <c>\u{X}</c> (#553), and escaped-break runs, once, over the whole text.
    /// </summary>
    internal static string ReferenceDecode(string s)
    {
        static bool IsBreak(char c) => c is '\n' or '\r' or (char)0x85 or (char)0x2028 or (char)0x2029;
        static int BreakLength(string s, int i) => s[i] == '\r' && i + 1 < s.Length && s[i + 1] == '\n' ? 2 : 1;
        var sb = new StringBuilder();
        var i = 0;
        while (i < s.Length)
        {
            var c = s[i];
            if (c != '\\' || i + 1 == s.Length)
            {
                sb.Append(c);
                i++;
                continue;
            }
            var d = s[i + 1];
            if (IsBreak(d))
            {
                var j = i + 1 + BreakLength(s, i + 1);
                while (true)
                {
                    while (j < s.Length && s[j] is ' ' or '\t') j++;
                    if (j < s.Length && IsBreak(s[j]))
                    {
                        sb.Append(s[j] is (char)0x2028 or (char)0x2029 ? s[j] : '\n');
                        j += BreakLength(s, j);
                    }
                    else if (j + 1 < s.Length && s[j] == '\\' && IsBreak(s[j + 1]))
                        j += 1 + BreakLength(s, j + 1);
                    else
                        break;
                }
                i = j;
                continue;
            }
            char? simple = d switch
            {
                '0' => (char)0, 'a' => (char)7, 'b' => (char)8, 't' or '\t' => (char)9, 'n' => (char)10, 'v' => (char)11,
                'f' => (char)12, 'r' => (char)13, 'e' => (char)27, ' ' => ' ', '"' => '"', '\'' => '\'', '/' => '/', '\\' => '\\',
                'N' => (char)0x85, '_' => (char)0xA0, 'L' => (char)0x2028, 'P' => (char)0x2029, _ => null,
            };
            if (simple is { } unit)
            {
                sb.Append(unit);
                i += 2;
                continue;
            }
            if (d == 'u' && i + 2 < s.Length && s[i + 2] == '{' && s.IndexOf('}', i) is var close && close - i is > 3 and < 10
                && s.AsSpan((i + 3)..close).ContainsAnyExcept("0123456789abcdefABCDEF") is false && Convert.ToInt32(s[(i + 3)..close], 16) is <= 0x10FFFF and var braced)
            {
                sb.Append(braced >= 0x10000 ? char.ConvertFromUtf32(braced) : ((char)braced).ToString());
                i = close + 1;
                continue;
            }
            var digits = d switch { 'x' => 2, 'u' => 4, 'U' => 8, _ => 0 };
            if (digits > 0 && i + 2 + digits <= s.Length && s.AsSpan(i + 2, digits).ContainsAnyExcept("0123456789abcdefABCDEF") is false)
            {
                var value = Convert.ToInt32(s.Substring(i + 2, digits), 16);
                if (value <= 0x10FFFF)
                {
                    sb.Append(value >= 0x10000 ? char.ConvertFromUtf32(value) : ((char)value).ToString());
                    i += 2 + digits;
                    continue;
                }
            }
            sb.Append('\\');
            i++;
        }
        return sb.ToString();
    }

    /// <summary>The fixture whose value (raw or decoded) <paramref name="text"/> shows, or null.</summary>
    private static string? ShownFixture(string text)
    {
        var decoded = ReferenceDecode(text);
        foreach (var (name, value) in Fixtures)
            if (text.Contains(value, StringComparison.Ordinal) || decoded.Contains(value, StringComparison.Ordinal))
                return name;
        return null;
    }

    // -- the rows --

    private sealed record Row(string Name, string[] Fixtures, string Input, string Expected, bool Onlcr = false, bool IsN = false,
        (int Start, int End)? SpaceRun = null);

    private static Row RunRow(string name, string[] fixtures, string before, int spaces, string after, string expected, bool IsN = false) =>
        new(name, fixtures, before + Spaces(spaces) + after, expected, IsN: IsN, SpaceRun: (before.Length, before.Length + spaces));

    private static readonly Row[] Rows =
    [
        new("R1", ["tok"], @"p=""s3cr\""et\/va\\lue""", @"p=""[REDACTED: tok]"""),
        new("R2", ["tok"], @"p=""s3cr\u0022et/va\\lue""", @"p=""[REDACTED: tok]"""),
        new("R3", ["tok"], @"p=""s3cr\u0022et\u002Fva\u005Clue""", @"p=""[REDACTED: tok]"""),
        new("R4", ["tok"], @"p=""\u0073\u0033\u0063\u0072\""et/va\\lue""", @"p=""[REDACTED: tok]"""),
        new("R5", ["tok"], @"p=""" + U00(@"s3cr""et/va\lue") + @"""", @"p=""[REDACTED: tok]"""),
        new("R6", ["l2"], @"j=""caf\u00e9-secret-\ud83d\ude00""", @"j=""[REDACTED: l2]"""),
        new("R7", ["l2"], @"j=""caf\u00E9-secret-\uD83D\uDE00""", @"j=""[REDACTED: l2]"""),
        new("R8", ["l2"], @"j=""caf\u00e9-secret-\uD83d\uDe00""", @"j=""[REDACTED: l2]"""),
        new("R9", ["l2"], @"y: ""caf\xe9-secret-\U0001f600""", @"y: ""[REDACTED: l2]"""),
        new("R10", ["l2"], @"y: ""caf\xE9-secret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        new("R11", ["l2"], @"y: ""caf\u00e9-secret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        new("R12", ["l2"], @"y: ""caf\xe9-sec\" + LF + "    " + @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        RunRow("R12b", ["l2"], @"y: ""caf\xe9-sec\" + LF, 300, @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        new("R12c", ["l2"], @"y: ""caf\xe9-sec\" + LF + "  " + @"\" + LF + "  " + @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        new("R12d", ["l2"], @"y: ""caf\xe9-sec\" + LF + "    " + @"ret-\U0001F600""", @"y: ""[REDACTED: l2]""", Onlcr: true),
        new("R13a", ["ml"], @"m=""line-one\nline-two""", @"m=""[REDACTED: ml]"""),
        new("R13b", ["ml"], @"m=""line-one\r\nline-two""", @"m=""[REDACTED: ml]"""),
        new("R13c", ["ml"], @"m=""line-one\u000Aline-two""", @"m=""[REDACTED: ml]"""),
        new("R13d", ["ml"], @"m=""line-one\" + LF + LF + @"line-two""", @"m=""[REDACTED: ml]"""),
        new("R14", ["tok"], @"a=s3cr""et/va\lue b=""s3cr\""et\/va\\lue""", @"a=[REDACTED: tok] b=""[REDACTED: tok]"""),
        new("R15", ["sv"], @"s: ""ab\/cd""", @"s: ""[REDACTED: sv]"""),
        new("R16", ["sv"], @"s=""\nab\/cd""", @"s=""\n[REDACTED: sv]"""),
        new("R17", ["ov1", "ov2"], @"o=""abcde\u0066gh-1-ijklmn""", @"o=""[REDACTED: ov2]"""),
        new("R17b", ["ov1", "ov2"], @"o=""\U00000061\U00000062\U00000063\U00000064\U00000065fgh-1-ijklmn""", @"o=""[REDACTED: ov1]"""),
        new("R18", ["w"], @"q=""\\u0041-secret-\u00e9""", @"q=""\\[REDACTED: w]"""),
        new("R19", ["nb"], @"k: ""pass\_word-99""", @"k: ""[REDACTED: nb]"""),
        // #553: Python's repr and PHP's var_export; Rust's {:?} and other languages' braced escapes; each also inside JSON.
        new("R21", ["sq"], @"{'k': 'it\'s-a""key-7'}", "{'k': '[REDACTED: sq]'}"),
        new("R22", ["l2"], @"k=""caf\u{e9}-secret-\u{1f600}""", @"k=""[REDACTED: l2]"""),
        new("R23", ["l2"], @"k=""caf\u{0000E9}-s\u{65}cret-\u{01F600}""", @"k=""[REDACTED: l2]"""),
        new("R24", ["sq"], @"j=""{'k': 'it\\'s-a\""key-7'}""", @"j=""{'k': '[REDACTED: sq]'}"""),
        new("R25", ["l2"], @"j=""caf\\u{e9}-secret-\\u{1f600}""", @"j=""[REDACTED: l2]"""),
        RunRow("R20", ["v"], @"k: \" + LF + LF, 8000, @"hello world""", @"k: \" + LF + @"[REDACTED: v]"""),
        new("N1", ["sv"], @"x=""xab\/cd""", @"x=""xab\/cd""", IsN: true),
        // #539: escapes applied twice are decoded twice; three times stays a limit (N2).
        new("D1", ["l2"], @"j=""{\""k\"":\""caf\\u00e9-secret-\\ud83d\\ude00\""}""", @"j=""{\""k\"":\""[REDACTED: l2]\""}"""), // JSON in JSON
        new("D2", ["l2"], @"j=""{\u0022k\u0022:\u0022caf\\u00E9-secret-\\uD83D\\uDE00\u0022}""", @"j=""{\u0022k\u0022:\u0022[REDACTED: l2]\u0022}"""), // as System.Text.Json writes it
        new("D3", ["tok"], @"p=\""s3cr\\\""et/va\\\\lue\""", @"p=\""[REDACTED: tok]\"""), // a quote and a backslash, twice
        new("D4", ["tok"], @"p=\""s3cr\\u0022et\\/va\\\\lue\""", @"p=\""[REDACTED: tok]\"""),
        new("D5", ["l2"], @"y=""caf\\xe9-sec\\\n    ret-\\U0001F600""", @"y=""[REDACTED: l2]"""), // YAML's escaped line break, in JSON
        new("D6", ["l2"], @"y: ""caf\\u00e9-sec\" + LF + "    " + @"ret-\\ud83d\\ude00""", @"y: ""[REDACTED: l2]"""), // JSON, in YAML that breaks the line
        new("D7", ["l2"], @"j=""caf\u005cu00e9-secret-\u005Cud83d\x5cude00""", @"j=""[REDACTED: l2]"""), // the backslash itself as an escape
        new("D8", ["l2"], @"j=""caf\\u00e9-secret-\ud83d\ude00""", @"j=""[REDACTED: l2]"""), // one half twice, the other once
        new("N2", ["l2"], @"caf\\\\u00e9-secret-\\\\ud83d\\\\ude00", @"caf\\\\u00e9-secret-\\\\ud83d\\\\ude00", IsN: true),
        new("N3", ["l2"], @"caf\u00g9-secret-, \U00110000, \x, C:\Users\q", @"caf\u00g9-secret-, \U00110000, \x, C:\Users\q", IsN: true),
        new("N4", [], @"\ud83d x \ude00 \ude00\ud83d", @"\ud83d x \ude00 \ude00\ud83d", IsN: true),
        new("N5", [], @"\u0041\u0042", @"\u0041\u0042", IsN: true),
        new("N6", ["l2"], @"caf\u00e9-secret-\ud83d\ude0", @"caf\u00e9-secret-\ud83d\ude0", IsN: true),
        RunRow("X1", ["l2"], @"y: ""caf\xe9-sec\" + LF, 10_000, @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        RunRow("X2", [], @"x \" + LF, 10_000, "y", @"x \" + LF + Spaces(10_000) + "y", IsN: true),
    ];

    /// <summary>
    /// Review r1 (GLM I1): the child writes its escaped break (R12e) or its empty line too (R13e) with CR LF, and the PTY's
    /// ONLCR prints each as CR CR LF. Built from R12 and R13d, so no escape is typed again.
    /// </summary>
    private static readonly Row[] CrLfRows =
    [
        Rows.Single(r => r.Name == "R12") with { Name = "R12e", Input = Rows.Single(r => r.Name == "R12").Input.Replace(LF, CR + LF), Onlcr = true },
        Rows.Single(r => r.Name == "R13d") with { Name = "R13e", Input = Rows.Single(r => r.Name == "R13d").Input.Replace(LF, CR + LF), Onlcr = true },
        // Review r2 (MiMo F1): ml2 (two line breaks) written as an escaped lone-CR break and a CR LF empty line. Through the
        // pipe (R13f) only the strict reading masks it; the same child bytes through ONLCR (R13g) only the merged one.
        Rows.Single(r => r.Name == "R13d") with { Name = "R13f", Fixtures = ["ml2"], Expected = @"m=""[REDACTED: ml2]""",
            Input = Rows.Single(r => r.Name == "R13d").Input.Replace(LF + LF, CR + CR + LF + CR + LF) },
        Rows.Single(r => r.Name == "R13d") with { Name = "R13g", Fixtures = ["ml2"], Expected = @"m=""[REDACTED: ml2]""",
            Input = Rows.Single(r => r.Name == "R13d").Input.Replace(LF + LF, CR + CR + LF + CR + LF), Onlcr = true },
    ];

    private static readonly Row[] AllRows = [.. Rows, .. CrLfRows];

    public static TheoryData<string, string> RowsAndWays()
    {
        var data = new TheoryData<string, string>();
        foreach (var row in AllRows)
            foreach (var way in new[] { "token", "vault" })
                data.Add(row.Name, way);
        return data;
    }

    private static string? FirstLabel(string expected)
    {
        var at = expected.IndexOf("[REDACTED: ", StringComparison.Ordinal);
        return at < 0 ? null : expected[at..(expected.IndexOf(']', at) + 1)];
    }

    /// <summary>Every row, both ways: <c>run</c>'s output, exit 0, no fixture value raw or decoded; then the split matrix.</summary>
    [Theory]
    [MemberData(nameof(RowsAndWays))]
    public void Run_EscapedRow_Masked(string name, string way)
    {
        var row = AllRows.Single(r => r.Name == name);
        Vault(Fixtures.Keys);
        _pty.Onlcr = row.Onlcr;
        _pty.Child = _ => row.Input;
        var printed = row.Onlcr ? row.Input.Replace("\n", "\r\n") : row.Input;
        var wanted = row.Onlcr ? row.Expected.Replace("\n", "\r\n") : row.Expected;
        _pty.During = () =>
        {
            Matrix(row, way, printed, wanted, "");
            // R20 a second time through ONLCR: the empty line's CR LF then splits at some cut.
            if (row.Name == "R20")
                Matrix(row, way, printed.Replace("\n", "\r\n"), wanted.Replace("\n", "\r\n"), "-onlcr");
        };

        var (exit, text) = Run(Command(way, row.Fixtures));

        var output = _pty.Output.ToString();
        Assert.True(exit == 0, $"row {name}, way {way}: exit {exit}: {text}");
        Assert.True(output == wanted, $"row {name}, way {way}, one run: the output is not the expected masking");
        if (!row.IsN)
            Assert.True(ShownFixture(output) is null, $"row {name}, way {way}: the reference decoder finds fixture {ShownFixture(output)} in the output");
    }

    private void Matrix(Row row, string way, string printed, string wanted, string suffix)
    {
        var start = F.Length;
        IEnumerable<int> inside;
        if (row.SpaceRun is { } run)
        {
            // Every index outside the space run (ONLCR shifts it by the CRs before it) and 20 evenly spaced inside.
            var shift = printed.Length - row.Input.Length;
            var (from, to) = (run.Start + shift, run.End + shift);
            inside = [.. Enumerable.Range(0, printed.Length + 1).Where(i => i <= from || i >= to),
                .. Enumerable.Range(1, 20).Select(k => from + k * (to - from) / 21)];
        }
        else
            inside = Enumerable.Range(0, printed.Length + 1);
        var end = start + printed.Length;
        int[] cuts = [.. inside.Select(i => start + i), 260, 270, 280, 290, 299, end + 1, end + 60, end + 150, end + 220, end + 299];
        SplitMatrix.Check(row.Name, string.Join("+", row.Fixtures), F, printed, wanted,
            () => new StreamRedactor(_pty.Replacements!, _pty.Options!.Matchers), row.IsN ? null : FirstLabel(wanted),
            checkHold: !row.IsN, cuts, way: $"-{way}{suffix}");
    }

    // -- fail closed: over-long escaped-break runs (D8) --

    private static string D8Message =>
        $"Escaped line break longer than {TswapCore.Fingerprints.EscapeView.BreakRunLimit} characters inside or after a possible secret value; redaction stopped.";

    [Theory]
    [InlineData("token")]
    [InlineData("vault")]
    public void X3_AValueSplitByARunOver64KiB_AcrossReads_StopsTheOutput(string way)
    {
        Vault(Fixtures.Keys);
        _pty.Child = _ => @"y: ""caf\xe9-sec\" + LF + Spaces(70_000) + @"ret-\U0001F600""";

        var (exit, text) = Run(Command(way, ["l2"]));

        var output = _pty.Output.ToString();
        Assert.True(exit != 0, $"row X3, way {way}: exit 0");
        Assert.True(text.Contains(D8Message, StringComparison.Ordinal), $"row X3, way {way}: run's error is not D8's: {text}");
        Assert.True(@"y: """.StartsWith(output, StringComparison.Ordinal), $"row X3, way {way}: more than the text before the value was printed");
        Assert.True(ShownFixture(output + text) is null, $"row X3, way {way}: a fixture value was printed");
    }

    [Theory]
    [InlineData("token")]
    [InlineData("vault")]
    public void X4_ALongRunWithNoValueNear_FreeClassValuesInTheVault_StopsTheOutput(string way)
    {
        Vault(Fixtures.Keys);
        _pty.Child = _ => @"x \" + LF + Spaces(70_000) + "y";

        var (exit, text) = Run(Command(way, ["ml"]));

        Assert.True(exit != 0, $"row X4, way {way}: exit 0");
        Assert.True(text.Contains(D8Message, StringComparison.Ordinal), $"row X4, way {way}: run's error is not D8's: {text}");
        Assert.True(ShownFixture(_pty.Output + text) is null, $"row X4, way {way}: a fixture value was printed");
    }

    [Theory]
    [InlineData("token")]
    [InlineData("vault")]
    public void X4b_ALongRunWithNoValueNear_NoValueWithWhiteSpace_Unchanged(string way)
    {
        Vault(["tok"]);
        var input = @"x \" + LF + Spaces(70_000) + "y";
        _pty.Child = _ => input;

        var (exit, text) = Run(Command(way, ["tok"]));

        Assert.True(exit == 0, $"row X4b, way {way}: exit {exit}: {text}");
        Assert.True(_pty.Output.ToString() == input, $"row X4b, way {way}: the output changed");
    }

    // -- one generated invariant --

    [Fact]
    public void Run_EscapedSpellings_NeverShowAValue()
    {
        Vault(Fixtures.Keys);
        string[] names = ["tok", "l2", "ml", "sv", "w"];
        Dictionary<string, int> uses = new(StringComparer.Ordinal);
        void Count(string shape) => uses[shape] = uses.GetValueOrDefault(shape) + 1;
        _pty.During = () =>
        {
            var rng = new Random(528);
            for (var n = 0; n < 2000; n++)
            {
                var name = names[n % names.Length];
                Count("value " + name);
                var (spelt, shapes) = Spell(Fixtures[name], name != "sv", rng);
                foreach (var shape in shapes)
                    Count(shape);
                var text = F + @"k: """ + spelt + @"""" + F;
                var want = F + @"k: """ + Label(name) + @"""" + F;
                List<(string Chunking, List<string> Chunks)> ways = [("one chunk", [text])];
                for (var k = 0; k < 3; k++)
                {
                    var cut = rng.Next(1, text.Length);
                    ways.Add(($"cut {cut}", [text[..cut], text[cut..]]));
                }
                if (n % 10 == 0)
                    ways.Add(("one-character chunks", [.. text.Select(c => c.ToString())]));
                foreach (var (chunking, chunks) in ways)
                {
                    Count(chunking.StartsWith("cut", StringComparison.Ordinal) ? "cuts" : chunking);
                    var redactor = new StreamRedactor(_pty.Replacements!, _pty.Options!.Matchers);
                    var output = string.Concat(chunks.Select(redactor.ProcessChunk)) + redactor.Flush();
                    Assert.True(output == want, $"case {n}, fixture {name}, shapes [{string.Join(", ", shapes.Distinct())}], {chunking}: not masked as expected");
                }
            }
        };

        var (exit, text) = Run(Command("token", Fixtures.Keys));

        Assert.True(exit == 0, text);
        string[] floors = ["raw", "short", @"\u lower", @"\u upper", @"\x", @"\U lower", @"\U upper", @"\u{}", "run", "one chunk", "cuts",
            "one-character chunks", .. names.Select(n => "value " + n)];
        foreach (var shape in floors)
            Assert.True(uses.GetValueOrDefault(shape) >= 50, $"shape '{shape}' used {uses.GetValueOrDefault(shape)} times, under 50");
    }

    private static string? ShortEscape(int c) => c switch
    {
        '"' => @"\""", '\'' => @"\'", '\\' => @"\\", '/' => @"\/", 8 => @"\b", 12 => @"\f", 10 => @"\n", 13 => @"\r", 9 => @"\t", _ => null,
    };

    /// <summary>The generator: per code point one spelling; for long values perhaps one escaped-break run between two.</summary>
    private static (string Spelt, List<string> Shapes) Spell(string value, bool longValue, Random rng)
    {
        List<string> shapes = [];
        var codePoints = new List<int>();
        for (var i = 0; i < value.Length; i += char.IsSurrogatePair(value, i) ? 2 : 1)
            codePoints.Add(char.ConvertToUtf32(value, i));
        var runAt = longValue && rng.Next(2) == 0 ? rng.Next(1, codePoints.Count) : -1;
        var sb = new StringBuilder();
        for (var i = 0; i < codePoints.Count; i++)
        {
            if (i == runAt)
            {
                shapes.Add("run");
                var stacked = rng.Next(1, 4);
                for (var s = 0; s < stacked; s++)
                    sb.Append('\\').Append('\n').Append(' ', rng.Next(0, 301));
            }
            var cp = codePoints[i];
            List<string> options = [@"\u lower", @"\u upper", @"\U lower", @"\U upper", @"\u{}"];
            var printable = cp >= 0x20 && cp != 0x7F && cp != '"' && cp != '\\';
            if (printable) options.Add("raw");
            if (ShortEscape(cp) is not null) options.Add("short");
            if (cp < 0x100) options.Add(@"\x");
            var choice = options[rng.Next(options.Count)];
            shapes.Add(choice);
            var units = char.ConvertFromUtf32(cp);
            sb.Append(choice switch
            {
                "raw" => units,
                "short" => ShortEscape(cp),
                @"\u lower" => string.Concat(units.Select(u => $@"\u{(int)u:x4}")),
                @"\u upper" => string.Concat(units.Select(u => $@"\u{(int)u:X4}")),
                @"\x" => $@"\x{cp:x2}",
                @"\u{}" => $@"\u{{{cp:x}}}",
                @"\U lower" => $@"\U{cp:x8}",
                _ => $@"\U{cp:X8}",
            });
        }
        return (sb.ToString(), shapes);
    }
}

