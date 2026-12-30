using System.Text;
using System.Text.Json;
using TswapCore.Broker;
using TswapCore.Broker.Templates;
using Xunit;

namespace TswapTests;

/// <summary>
/// #537: the broker masks a served value however JSON or YAML escapes spell it, wherever the output is cut into chunks,
/// for HTTP bodies, headers and template output, and holds output back by its length and escapes only.
/// </summary>
public class BrokerEscapedRedactionTests
{
    private const string Value = "Kv8/moth\"Rain-27";

    private static byte[] U(string s) => Encoding.UTF8.GetBytes(s);

    private static string Through(string stored, IEnumerable<byte[]> chunks)
    {
        var redactor = BrokerRedactor.ForSecret(U(stored), null);
        var output = new MemoryStream();
        foreach (var chunk in chunks)
            redactor.Process(chunk, output);
        redactor.Flush(output);
        return Encoding.UTF8.GetString(output.ToArray());
    }

    private static async Task<string> ThroughTemplate(string stored, IEnumerable<byte[]> chunks)
    {
        var output = new MemoryStream();
        var template = new BrokerTemplateOutput([U("another-secret"), U(stored)], 1 << 20, (_, data) =>
        {
            output.Write(data.Span);
            return ValueTask.CompletedTask;
        });
        foreach (var chunk in chunks)
            await template.WriteAsync(BrokerOutputKind.Stdout, chunk);
        await template.CompleteAsync();
        return Encoding.UTF8.GetString(output.ToArray());
    }

    private static string All(string s, Func<char, string> spell) => string.Concat(s.Select(spell));

    public static TheoryData<string, string, string> Spellings => new()
    {
        { "lower u", Value, All(Value, c => $"\\u{(int)c:x4}") },
        { "upper u", Value, All(Value, c => $"\\u{(int)c:X4}") },
        { "x", Value, All(Value, c => $"\\x{(int)c:x2}") },
        { "U", Value, All(Value, c => $"\\U{(int)c:x8}") },
        { "braced u", Value, All(Value, c => $"\\u{{{(int)c:x}}}") },
        { "braced u, six digits", Value, All(Value, c => $"\\u{{{(int)c:X6}}}") },
        { "braced u above the BMP", "café-\U0001F600-key", @"caf\u{e9}-\u{1f600}-key" },
        { "single quote", "it's-Kv8\"moth", """it\'s-Kv8"moth""" },
        { "one letter", Value, @"Kv8/moth\""R\u0061in-27" },
        { "first letter", Value, @"\u004bv8/moth\""Rain-27" },
        { "last letter", Value, @"Kv8\/moth\""Rain-2\x37" },
        { "surrogates", "café-\U0001F600-key", @"caf\u00e9-\ud83d\uDE00-key" },
        { "literal and escaped", "café-\U0001F600-key", "café-\U0001F600-k\\u0065y" },
        { "long U", "café-\U0001F600-key", @"caf\xe9-\U0001F600-key" },
        { "other Unicode form", "café-secret", @"cafe\u0301-secret" },
        { "line breaks", "one-Kv8\ntwo-Rain", @"one-Kv8\r\ntwo\u002dRain" },
        { "line breaks the other way", "one-Kv8\r\ntwo-Rain", @"one-Kv8\ntwo\u002dRain" },
        { "escaped line break", Value, "Kv8/mo\\\n    th\\\"Rain-27" },
        { "escaped line break, CR LF", Value, "Kv8/mo\\\r\n    th\\\"Rain-27" },
        { "escaped line break, NEL", Value, "Kv8/mo\\\u0085    th\\\"Rain-27" },
        { "escaped line break, LS", Value, "Kv8/mo\\\u2028    th\\\"Rain-27" },
        { "escaped line break, PS", Value, "Kv8/mo\\\u2029    th\\\"Rain-27" },
        { "empty line, NEL", "one-Kv8\ntwo-Rain", "one-Kv8\\\u0085\u0085  two-Rain" },
        { "empty line, LS", "one-Kv8\u2028two-Rain", "one-Kv8\\\n\u2028  two-Rain" },
        { "empty line", "one-Kv8\ntwo-Rain", "one-Kv8\\\n\n  two-Rain" },
    };

    [UnixTheory("the broker is Unix only")]
    [MemberData(nameof(Spellings))]
    public async Task EverySpelling_IsMasked_HoweverItArrives(string name, string stored, string spelled)
    {
        const string expected = "{\"k\": \"[REDACTED]\", \"n\": \"\\u0041\\n\"}";
        var input = U("{\"k\": \"" + spelled + "\", \"n\": \"\\u0041\\n\"}");
        List<IEnumerable<byte[]>> ways = [[input], input.Select(b => new[] { b })];
        ways.AddRange(Enumerable.Range(1, input.Length - 1).Select(at => (IEnumerable<byte[]>)[input[..at], input[at..]]));

        for (var i = 0; i < ways.Count; i++)
        {
            Assert.True(expected == Through(stored, ways[i]), $"{name}: way {i} isn't masked as expected");
            Assert.True(expected == await ThroughTemplate(stored, ways[i]), $"{name}: way {i} isn't masked in template output");
        }
    }

    [UnixFact("the broker is Unix only")]
    public void AHeader_WithAnEscapedSpelling_IsFound()
    {
        var redactor = BrokerRedactor.ForSecret(U(Value), null);

        Assert.True(redactor.Contains(@"x; v=""Kv8/moth\u0022R\u0061in-27"""));
        Assert.False(redactor.Contains(@"x; v=""Kv8/moth\u0022R\u0062in-27"""));
    }

    /// <summary>Escapes that spell other text, backslashes that start none, and bytes that aren't UTF-8 go through as they are.</summary>
    [UnixFact("the broker is Unix only")]
    public void OtherText_IsUnchanged()
    {
        byte[] input = [.. U(@"C:\new\table \u00zz \x4 \U99999999 \q \u{} \u{g} \u{110000} \u{0000410} \u{41 Kv8/moth\u0022Rain-28 "), 0xff, 0xc3, 0x28, .. U(@" \\ \")];
        foreach (var chunks in new[] { [input], input.Select(b => new[] { b }).ToArray() })
        {
            var redactor = BrokerRedactor.ForSecret(U(Value), null);
            var output = new MemoryStream();
            foreach (var chunk in chunks)
                redactor.Process(chunk, output);
            redactor.Flush(output);
            Assert.Equal(input, output.ToArray());
        }
    }

    /// <summary>Decoded once: a JSON string inside a JSON string keeps the value (#539).</summary>
    [UnixFact("the broker is Unix only")]
    public void EscapedTwice_IsNotFound()
    {
        var twice = JsonSerializer.Serialize("{\"k\": \"Kv8/moth\\u0022R\\u0061in-27\"}");
        Assert.Equal(twice, Through(Value, [U(twice)]));
    }

    /// <summary>
    /// How much is held back must not say whether the output matches the value so far: a guess right in all but its last
    /// character and one wrong from the first leave the same number of bytes, after every byte.
    /// </summary>
    [UnixTheory("the broker is Unix only")]
    [InlineData("\\u{0:x4}", "")]
    [InlineData("\\U{0:x8}", "")]
    [InlineData("\\u{{{0:x}}}", "")]
    [InlineData("\\x{0:x2}", "\\\n                    ")]
    public void WhatIsHeldBack_DoesNotDependOnTheValue(string escape, string between)
    {
        int[] Emitted(string guess)
        {
            var redactor = BrokerRedactor.ForSecret(U(Value), null);
            var output = new MemoryStream();
            return [.. U("x " + string.Join(between, guess.Select(c => string.Format(escape, (int)c))) + new string(' ', 400)).Select(b =>
            {
                redactor.Process([b], output);
                return (int)output.Length;
            })];
        }

        var right = Emitted(Value[..^1] + "!");
        Assert.Equal(Emitted(new string('z', Value.Length - 1) + "!"), right);
    }

    /// <summary>
    /// The way back from the end of the data counts what can be read from every index, as reading forward from each does:
    /// 3,000 random texts of the pieces that matter, each cut short.
    /// </summary>
    [UnixFact("the broker is Unix only")]
    public void WhatIsHeldBack_IsWhatReadingForwardFinds()
    {
        string[] pieces = ["\\", "\n", "\r\n", "\r", " ", "\t", "u", "x", "U", "0041", "00000041", "a", "\u00e9", "\U0001F600", "\\u0041", "{", "}", "\\u{", "\\u{41}", "\\'", "\\\n   ", "\\\r\n", "\\x4"];
        var random = new Random(537);
        var escaped = new BrokerEscapedValue(["abcdef".ToCharArray()]);
        var held = 0;
        for (var n = 0; n < 3000; n++)
        {
            var bytes = U(string.Concat(Enumerable.Range(0, random.Next(1, 40)).Select(_ => pieces[random.Next(pieces.Length)])));
            var data = bytes[..random.Next(1, bytes.Length + 1)];
            var last = Array.LastIndexOf(data, (byte)'\\');
            var expected = Enumerable.Range(0, last + 1).Where(at => BrokerEscapedValue.CharactersFrom(data, at) < 6).Append(data.Length).First();
            Assert.True(expected == escaped.HoldFrom(data), $"text {n}: held from {escaped.HoldFrom(data)}, not {expected}");
            held += expected < data.Length ? 1 : 0;
        }
        Assert.InRange(held, 1000, 2999);
    }

    /// <summary>Text without escapes near its end is held back by the window alone.</summary>
    [UnixFact("the broker is Unix only")]
    public void TextWithoutEscapesNearItsEnd_IsHeldBackByTheWindow()
    {
        var redactor = BrokerRedactor.ForSecret(U(Value), null);
        var output = new MemoryStream();
        redactor.Process(U("\\u0041" + new string('x', 1000)), output);
        Assert.Equal(1006 - redactor.Window, output.Length);
    }

    public static TheoryData<string> LongBreaks => new()
    {
        "\\\n" + new string(' ', 5000),
        string.Concat(Enumerable.Repeat("\\\n", 3000)),
        string.Concat(Enumerable.Repeat("\\\r\n\t", 2000)),
    };

    /// <summary>
    /// An escaped line break longer than can be held back, inside the value: masked when it arrives whole; cut anywhere, it
    /// is masked or the output stops before the value's start, never printed. With no value there, it stops all the same.
    /// </summary>
    [UnixTheory("the broker is Unix only")]
    [MemberData(nameof(LongBreaks))]
    public async Task ALongEscapedLineBreak_StopsTheOutput_RatherThanPrintTheValue(string gap)
    {
        var input = U("k: \"Kv8/mo" + gap + "th\\\"Rain-27\"\n");
        Assert.Equal("k: \"[REDACTED]\"\n", Through(Value, [input]));

        var (masked, stopped) = (0, 0);
        for (var cut = 1; cut < input.Length; cut += cut is < 20 or > 4200 and < 4400 ? 1 : 97)
        {
            byte[][] chunks = [input[..cut], input[cut..]];
            var redactor = BrokerRedactor.ForSecret(U(Value), null);
            var output = new MemoryStream();
            try
            {
                foreach (var chunk in chunks)
                    redactor.Process(chunk, output);
                redactor.Flush(output);
                Assert.True("k: \"[REDACTED]\"\n" == Encoding.UTF8.GetString(output.ToArray()), $"cut at {cut}: not masked");
                masked++;
            }
            catch (BrokerRedactionException)
            {
                Assert.True("k: \"".StartsWith(Encoding.UTF8.GetString(output.ToArray()), StringComparison.Ordinal), $"cut at {cut}: part of the value is out");
                stopped++;
            }
            var template = await ThroughTemplate(Value, chunks);
            Assert.True(template == "k: \"[REDACTED]\"\n" || "k: \"".StartsWith(template, StringComparison.Ordinal), $"cut at {cut}: template output isn't masked");
        }
        Assert.True(masked > 0 && stopped > 0, $"{masked} masked, {stopped} stopped");

        var other = BrokerRedactor.ForSecret(U(Value), null);
        Assert.Throws<BrokerRedactionException>(() => other.Process(U("nothing" + gap), new MemoryStream()));
        var rest = new MemoryStream();
        Assert.Throws<BrokerRedactionException>(() => other.Process(U("th\\\"Rain-27\""), rest)); // it stays stopped
        other.Flush(rest);
        Assert.Equal(0, rest.Length);

        var toTemplate = new BrokerTemplateOutput([U(Value)], 1 << 20, (_, _) => ValueTask.CompletedTask);
        await toTemplate.WriteAsync(BrokerOutputKind.Stdout, U("nothing" + gap));
        Assert.True(toTemplate is { Truncated: true, Unredactable: true });
    }

    /// <summary>A byte that isn't UTF-8 is no character of a value that holds U+FFFD.</summary>
    [UnixFact("the broker is Unix only")]
    public void AnInvalidByte_IsNotAReplacementCharacter()
    {
        byte[] input = [.. U(@"\u0061b"), 0xff, .. U("cdefgh")];
        var redactor = BrokerRedactor.ForSecret(U("ab\uFFFDcdefgh"), null);
        var output = new MemoryStream();
        redactor.Process(input, output);
        redactor.Flush(output);
        Assert.Equal(input, output.ToArray());
    }
}
