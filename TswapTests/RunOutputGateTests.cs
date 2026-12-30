using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.RandomText;

namespace TswapTests;

/// <summary>
/// Brief T80 (#686), item 3R: when <see cref="RunOutputMatcher"/> asks its white-space gate (a counter: never for text whose
/// folded and block readings wouldn't run, at most once a window where they do), that a block value behind a header in the
/// head is still found, and that the stripped window and its prefix hashes leave nothing of the output behind.
/// </summary>
public sealed class RunOutputGateTests : IDisposable
{
    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";
    private readonly FingerprintKeys _keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));

    public void Dispose() => _keys.Dispose();

    /// <summary>
    /// A log without indented breaks (CR LF, and no breaks at all) and JSON without <c>''</c>, with values of several lines in
    /// the vault: the gate is never asked. Indented YAML: asked, at most once for each <c>FindMatches</c>.
    /// </summary>
    [Theory]
    [InlineData("log, CRLF", false)]
    [InlineData("log, no line breaks", false)]
    [InlineData("JSON", false)]
    [InlineData("YAML", true)]
    [InlineData("YAML, CRLF", true)]
    public void GateAsked_OnlyWhereTheReadingsWouldRun(string kind, bool asked)
    {
        var rng = new Random(80_600);
        using var matcher = Matcher(Values(rng, 30, 16, 64, 3));
        var log = LogText(rng);
        var text = kind switch
        {
            "log, CRLF" => log.Replace("\n", "\r\n"),
            "log, no line breaks" => log.Replace('\n', ' '),
            "JSON" => JsonText(rng),
            "YAML" => YamlText(rng),
            _ => YamlText(rng).Replace("\n", "\r\n"),
        };
        Assert.DoesNotContain("''", text, StringComparison.Ordinal);
        var windows = 0;
        var window = "";
        List<StreamMatch> matches = [];
        for (var at = 0; at < text.Length; at += 4096)
        {
            window += text.Substring(at, Math.Min(4096, text.Length - at));
            var before = matcher.GateAsked;
            matches.Clear();
            matcher.FindMatches(window, matches);
            windows++;
            Assert.InRange(matcher.GateAsked - before, 0, 1);
            window = window[matcher.PendingFrom(window)..];
        }
        if (asked)
            Assert.InRange(matcher.GateAsked, 1, windows);
        else
            Assert.Equal(0, matcher.GateAsked);
    }

    /// <summary>
    /// A block value that begins in the window, its header (<c>|2-</c>) in what was printed before (the head), LF and CR LF,
    /// the window cut right after the header: found with the gate on, as without it.
    /// </summary>
    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void BlockValueBehindAHeaderInTheHead_FoundWithTheGate(string end)
    {
        const string Value = " lead-Qz7\n  deeper-Wq9";
        var rng = new Random(80_601);
        var header = LogText(rng)[..3000].Replace("\n", end) + "k: |2-" + end;
        var block = "   lead-Qz7" + end + "    deeper-Wq9" + end + "z: 1" + end;
        Assert.Equal(-1, block.IndexOf(Value, StringComparison.Ordinal));
        foreach (var gate in new[] { true, false })
        {
            using var matcher = Matcher([.. Values(rng, 10, 16, 64, 1), Value], gate);
            var redactor = new StreamRedactor([], [matcher]);
            var printed = redactor.ProcessChunk(header) + redactor.ProcessChunk(block) + redactor.Flush();
            Assert.DoesNotContain("lead-Qz7", printed, StringComparison.Ordinal);
            Assert.DoesNotContain("deeper-Wq9", printed, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// The stripped window and its prefix hashes, zero after every window: one that opened the gate, a shorter one, one of the
    /// same length whose stripped text is shorter (letters, then as many spaces), and after <c>Dispose</c>.
    /// </summary>
    [Fact]
    public void GateBuffers_ZeroAfterEveryWindow_AndDispose()
    {
        var rng = new Random(80_602);
        var values = Values(rng, 20, 16, 64, 2);
        var matcher = Matcher(values);
        var (stripped, prefix) = matcher.ThisThreadsGateBuffers();
        var opened = matcher.GateAsked;
        var yaml = YamlText(rng)[..3000];
        Window(matcher, yaml);
        Assert.True(matcher.GateAsked > opened);
        AssertZero(stripped(), prefix(), "after a window the gate was asked of");
        Window(matcher, yaml[..600]);
        AssertZero(stripped(), prefix(), "after a shorter window");
        var letters = "k:\n  " + RandomString(rng, 1000, "QZ") + "\n  x\n";
        Window(matcher, letters);
        Window(matcher, "k:\n  " + new string(' ', 1000) + "\n  x\n");
        AssertZero(stripped(), prefix(), "after the same length with a shorter stripped text");
        matcher.Dispose();
        AssertZero(stripped(), prefix(), "after Dispose");
    }

    /// <summary>
    /// A reading that throws after the gate opened (the test seam throws <see cref="RunOutputMatcher.BreakRunMessage"/> right
    /// after the answer): nothing of the window in the gate's buffers.
    /// </summary>
    [Fact]
    public void ReadingThatThrowsAfterTheGateOpened_LeavesTheGateBuffersZero()
    {
        var rng = new Random(80_603);
        var values = Values(rng, 20, 16, 64, 2);
        using var matcher = Matcher(values);
        var (stripped, prefix) = matcher.ThisThreadsGateBuffers();
        var thrown = false;
        matcher.AfterGateOpened = () =>
        {
            thrown = true;
            throw new InvalidOperationException(RunOutputMatcher.BreakRunMessage);
        };
        var yaml = YamlText(rng)[..2000] + "k: |\n  " + values[^1].Replace("\n", "\n  ") + "\n";
        Assert.Throws<InvalidOperationException>(() => Window(matcher, yaml));
        Assert.True(thrown);
        Assert.Equal(1, matcher.GateAsked);
        matcher.AfterGateOpened = null;
        AssertZero(stripped(), prefix(), "after the throw");
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────

    private static void AssertZero(char[] stripped, ulong[] prefix, string when)
    {
        Assert.True(Array.TrueForAll(stripped, c => c == '\0'), $"{when}: the stripped window is not zero");
        Assert.True(Array.TrueForAll(prefix, h => h == 0), $"{when}: the prefix hashes are not zero");
    }

    private static string Window(RunOutputMatcher matcher, string window)
    {
        List<StreamMatch> matches = [];
        matcher.FindMatches(window, matches);
        var pending = matcher.PendingFrom(window);
        return string.Join(";", matches.Select(m => $"{m.Start}+{m.Length}={m.Replacement}")) + $"|{pending}";
    }

    private RunOutputMatcher Matcher(IEnumerable<string> values, bool gate = true)
    {
        var records = values.Index().Select(p => new RecordMetadata(RandomNumberGenerator.GetBytes(32), Stamp.Zero, RecordType.Value,
            Stamp.Zero, $"secret-{p.Index:0000}", 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(p.Item), _keys), null, null, [])).ToList();
        return RunOutputMatcher.For(FingerprintStreamMatcher.For(new VaultMetadata(records, 0, 0, []), _keys), [], whiteSpaceGate: gate);
    }

    private static string MultiLine(Random rng, int length)
    {
        var sb = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        while (sb.Length < length - 26)
            sb.Append(RandomString(rng, Math.Min(64, length - 26 - sb.Length), Base64Alphabet)).Append('\n');
        return sb.Append("-----END PRIVATE KEY-----").ToString();
    }

    private static List<string> Values(Random rng, int count, int minLength, int maxLength, int multiLine)
    {
        List<string> values = [];
        for (var i = 0; i < count - multiLine; i++)
            values.Add(RandomString(rng, rng.Next(minLength, maxLength + 1), Word + "-_.!@#%^&*"));
        for (var i = 0; i < multiLine; i++)
            values.Add(MultiLine(rng, rng.Next(1700, 3300)));
        return values;
    }

    private static string LogText(Random rng)
    {
        string[] levels = ["INFO", "WARN", "DEBUG", "ERROR"];
        var sb = new StringBuilder();
        while (sb.Length < 100_000)
            sb.Append($"2026-11-07T12:{rng.Next(60):00}:{rng.Next(60):00}Z {levels[rng.Next(4)]} request id={RandomString(rng, 8, Word)} ")
              .Append($"handled in {rng.Next(1, 500)} ms user={RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()}\n");
        return sb.ToString();
    }

    private static string JsonText(Random rng)
    {
        var sb = new StringBuilder();
        while (sb.Length < 100_000)
            sb.Append($@"{{""ts"":""2026-12-08T12:{rng.Next(60):00}Z"",""msg"":""user \""{RandomString(rng, rng.Next(4, 10), Word)}\"" fetched\n")
              .Append($@"took {rng.Next(1, 500)} ms"",""id"":""{RandomString(rng, 8, Word)}""}}").Append("\r\n");
        return sb.ToString();
    }

    private static string YamlText(Random rng)
    {
        var sb = new StringBuilder();
        while (sb.Length < 100_000)
        {
            sb.Append("---\n");
            for (var level = 0; level < 6; level++)
            {
                var indent = new string(' ', 2 * level);
                sb.Append(indent).Append($"name: {RandomString(rng, rng.Next(4, 12), Word).ToLowerInvariant()}\n")
                  .Append(indent).Append("script: |\n");
                for (var line = 0; line < 3; line++)
                    sb.Append(indent).Append("  ").Append($"run --port {rng.Next(1000, 9000)} {RandomString(rng, rng.Next(4, 20), Word)}\n");
                sb.Append(indent).Append($"level{level}:\n");
            }
        }
        return sb.ToString();
    }
}
