using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;
using static TswapTests.RandomText;

namespace TswapTests;

/// <summary>
/// Brief T80 (#686), item 1: the scanner's white-space gate. The readings of values with white space (the raw free scan and
/// the line-break views) run only where the window without CR, LF, space and tab holds such a value's stripped form. These
/// tests count how often they ran (a counter in the state), check that the stripped window's buffers leave nothing of the
/// output behind, and stream values that end at a chunk's end through RedactingPty's <see cref="StreamRedactor"/>. That the
/// hits are the same is <see cref="ScannerEquivalenceTests"/>' to show.
/// </summary>
public sealed class WhiteSpaceGateTests
{
    private const int Chunk = 4096;
    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    /// <summary>1 MB of log text without a value, streamed with a state: the readings never run.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Readings_LogTextWithoutAValue_NeverRun(bool crLf)
    {
        var rng = new Random(8010);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var values = Values(rng, 200, 16, 64, 10);
        values.Add("two words");
        values.Add("tab\tand\nbreak ");
        var scanner = FingerprintScanner.Build(Sets(values, keys), keys, ShortValueMatching.WholeToken);
        Assert.True(scanner.HasGate);
        var text = LogText(rng, 1_000_000);
        if (crLf)
            text = text.Replace("\n", "\r\n");
        var state = new FingerprintScanner.ScanState();

        var hits = Stream(scanner, state, text);

        Assert.Empty(hits);
        Assert.Equal(0, state.ReadingsRan);
    }

    /// <summary>
    /// Each value with white space planted in log text, printed as it is, with its line breaks written otherwise, or with its
    /// white space put in or left out (no hit then): the readings run at least once. A form that differs from the value only
    /// in its white space is a gate match without a hit, so nobody can confirm the gate's match with an HMAC.
    /// </summary>
    [Fact]
    public void Readings_EachPlantedValueWithWhiteSpace_RunAtLeastOnce()
    {
        var rng = new Random(8011);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        List<string> values = [.. Values(rng, 20, 16, 64, 3), "two words here", "tab\tand\nbreak ", "\n  indented first", "ends in a break\r\n"];
        var scanner = FingerprintScanner.Build(Sets(values, keys), keys, ShortValueMatching.WholeToken);
        Assert.True(scanner.HasGate);
        foreach (var value in values.Where(v => v.Any(SecretVariants.IsStrippedWhitespace)))
        {
            var lf = value.Replace("\r\n", "\n");
            (string Form, bool Hit)[] forms =
            [
                // A CR LF through a PTY's ONLCR: CR CR LF.
                (value, true), (lf.Replace("\n", "\r\n"), true), (value.Replace("\r\n", "\r\r\n"), true), (lf.Replace('\n', '\r'), true),
                (lf, true), (Moved(value), false),
            ];
            foreach (var (form, hit) in forms)
            {
                var text = LogText(rng, 20_000) + " " + form + " " + LogText(rng, 20_000);
                var state = new FingerprintScanner.ScanState();
                var hits = Stream(scanner, state, text);
                var what = $"value of {value.Length} characters, form {Escape(form[..Math.Min(form.Length, 40)])}";
                Assert.True(state.ReadingsRan >= 1, $"{what}: the readings never ran");
                if (hit)
                    Assert.True(hits.Count > 0, $"{what}: not found");
                else
                    Assert.Empty(hits);
            }
        }

        // The value with one unit of white space moved: left out where it was, put in two characters on.
        static string Moved(string value)
        {
            var at = value.AsSpan().IndexOfAny(" \t\r\n");
            var without = value.Remove(at, 1);
            var to = Math.Min(without.Length - 1, at + 2);
            var put = to < without.Length && without[to] == ' ' ? "\t" : " ";
            return without.Insert(to, put);
        }
    }

    /// <summary>
    /// A value whose last character ends a 4,096-character chunk, the next beginning with a letter, for each of the views 2 to
    /// 5, through <see cref="StreamRedactor"/> with enough text before it that it isn't all held: masked, with the gate and
    /// without it, as the reference masks it.
    /// </summary>
    [Theory]
    [InlineData("abcd\r\nefgh", "abcd\nefgh")]
    [InlineData("abcd\r\nefgh", "abcd\refgh")]
    [InlineData("abcd\nefgh", "abcd\refgh")]
    [InlineData("abcd\refgh", "abcd\nefgh")]
    [InlineData("abcdef gh\r\n", "abcdef gh\n")]
    [InlineData("abcdef ghijkl\n", "abcdef ghijkl\n")]
    public void Redactor_ViewHitEndingAtAChunksEnd_Masked(string value, string printed)
    {
        var rng = new Random(8012);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var sets = Sets([.. Values(rng, 30, 16, 64, 2), value], keys).ToList();
        var before = LogText(rng, 3 * Chunk);
        var text = before[..(3 * Chunk - printed.Length)] + printed + "Znext " + LogText(rng, 2 * Chunk);
        Assert.Equal(3 * Chunk, text.IndexOf(printed, StringComparison.Ordinal) + printed.Length);

        string Redacted(IStreamMatcher matcher)
        {
            var redactor = new StreamRedactor([], [matcher]);
            var sb = new StringBuilder();
            for (var i = 0; i < text.Length; i += Chunk)
                sb.Append(redactor.ProcessChunk(text.Substring(i, Math.Min(Chunk, text.Length - i))));
            return sb.Append(redactor.Flush()).ToString();
        }

        var expected = Redacted(new ReferenceMatcher(ReferenceFingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere)));
        Assert.DoesNotContain(printed, expected, StringComparison.Ordinal);
        Assert.Contains("[secret-030]", expected, StringComparison.Ordinal);
        foreach (var gate in new[] { true, false })
            Assert.Equal(expected, Redacted(new ScannerMatcher(FingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere, vectors: true, gate: gate))));
    }

    /// <summary>
    /// The stripped window's buffers: after a shorter window, after a window of the same length whose stripped text is shorter
    /// (letters, then as many spaces), and after <c>Clear</c>, nothing of the old text or its hashes is left in them.
    /// </summary>
    [Fact]
    public void StrippedBuffers_ShorterWindowSameLengthAndClear_LeaveNothingOfTheOldText()
    {
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        const string Value = "one two\nthree";
        var scanner = FingerprintScanner.Build([("v", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(Value), keys))], keys);
        Assert.True(scanner.HasGate);
        var rng = new Random(8013);
        var state = new FingerprintScanner.ScanState();
        var longWindow = RandomString(rng, 2500, "QZ \n") + " " + Value + " " + RandomString(rng, 2500 - Value.Length - 2, "QZ \n");
        List<FingerprintHit> hits = [];
        scanner.Scan(longWindow, hits, state);
        Assert.Contains(hits, h => h.Name == "v");
        var stripped = string.Concat(longWindow.Where(c => !SecretVariants.IsStrippedWhitespace(c)));
        Assert.Equal(stripped, state.StrippedTextBuffer[..stripped.Length].ToString());
        Assert.True(state.StrippedPrefixBuffer[1..(stripped.Length + 1)].IndexOf(0UL) < 0);

        // The same length, but letters and then as many spaces: the stripped text is shorter.
        var sameLength = RandomString(rng, 100, "ab") + new string(' ', longWindow.Length - 100);
        hits.Clear();
        scanner.Scan(sameLength, hits, state);
        Assert.Equal(sameLength[..100], state.StrippedTextBuffer[..100].ToString());
        AssertZero(state.StrippedTextBuffer[100..], "stripped text after a window of the same length");
        AssertZero(state.StrippedPrefixBuffer[101..], "stripped hashes after a window of the same length");

        var shortWindow = RandomString(rng, 100, "ab ") + " " + Value + " " + RandomString(rng, 50, "ab ");
        hits.Clear();
        scanner.Scan(shortWindow, hits, state);
        Assert.Contains(hits, h => h.Name == "v");
        var shortStripped = string.Concat(shortWindow.Where(c => !SecretVariants.IsStrippedWhitespace(c)));
        Assert.Equal(shortStripped, state.StrippedTextBuffer[..shortStripped.Length].ToString());
        AssertZero(state.StrippedTextBuffer[shortStripped.Length..], "stripped text after a shorter window");
        AssertZero(state.StrippedPrefixBuffer[(shortStripped.Length + 1)..], "stripped hashes after a shorter window");

        state.Clear();
        AssertZero(state.StrippedTextBuffer, "stripped text after Clear");
        AssertZero(state.StrippedPrefixBuffer, "stripped hashes after Clear");
        Assert.Equal(0, state.GateMatchCount);
    }

    /// <summary>
    /// A scan that throws part-way (the scanner's test seam, before an HMAC, so after the stripped window is written): the
    /// stripped buffers are zero, and the scans after it give a fresh state's hits.
    /// </summary>
    [Fact]
    public void StrippedBuffers_ScanThatThrowsPartWay_LeftZero()
    {
        var rng = new Random(8014);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        List<string> values = [.. Values(rng, 10, 8, 40, 2), "one two\nthree"];
        var sets = Sets(values, keys).ToList();
        var armed = false;
        var failing = FingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere, vectors: true, beforeHmac: () =>
        {
            if (armed)
                throw new InvalidOperationException("thrown part-way");
        });
        var scanner = FingerprintScanner.Build(sets, keys);
        // The value in the first window and early in the second, where the armed seam throws before its HMAC.
        var text = "INFO " + values[^1] + " " + LogText(rng, Chunk) + " " + values[^1] + " " + LogText(rng, 3 * Chunk);
        var state = new FingerprintScanner.ScanState();
        var first = text[..Chunk];
        failing.Scan(first, [], state);
        var pending = failing.PendingFrom(first, state);
        Assert.True(state.StrippedTextBuffer.IndexOfAnyExcept('\0') >= 0);
        var second = first[pending..] + text.Substring(Chunk, Chunk);
        armed = true;
        Assert.Throws<InvalidOperationException>(() => failing.Scan(second, [], state));
        AssertZero(state.StrippedTextBuffer, "stripped text after the throw");
        AssertZero(state.StrippedPrefixBuffer, "stripped hashes after the throw");
        Assert.Equal(0, state.GateMatchCount);

        var fresh = new FingerprintScanner.ScanState();
        var window = second;
        for (var at = 2 * Chunk; ; at += Chunk)
        {
            List<FingerprintHit> hits = [], expected = [];
            scanner.Scan(window, hits, state);
            scanner.Scan(window, expected, fresh);
            Assert.Equal(expected, hits);
            var next = scanner.PendingFrom(window, state);
            Assert.Equal(scanner.PendingFrom(window, fresh), next);
            if (at >= text.Length)
                break;
            window = window[next..] + text.Substring(at, Math.Min(Chunk, text.Length - at));
        }
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────

    private static void AssertZero<T>(ReadOnlySpan<T> span, string what) where T : unmanaged, IEquatable<T>
    {
        var at = span.IndexOfAnyExcept(default(T));
        Assert.True(at < 0, $"{what}: a non-zero element at {at} of {span.Length}");
    }

    /// <summary>Streams <paramref name="text"/> in 4,096-character chunks with <paramref name="state"/>; returns every hit.</summary>
    private static List<FingerprintHit> Stream(FingerprintScanner scanner, FingerprintScanner.ScanState state, string text)
    {
        List<FingerprintHit> all = [], hits = [];
        var window = "";
        for (var at = 0; at < text.Length; at += Chunk)
        {
            window += text.Substring(at, Math.Min(Chunk, text.Length - at));
            hits.Clear();
            scanner.Scan(window, hits, state);
            all.AddRange(hits);
            window = window[scanner.PendingFrom(window, state)..];
        }
        return all;
    }

    /// <summary>A scanner as a stream matcher, labelling a hit with its name.</summary>
    private sealed class ScannerMatcher(FingerprintScanner scanner) : IStreamMatcher
    {
        private readonly FingerprintScanner.ScanState _state = new();
        private readonly List<FingerprintHit> _hits = [];

        public int MaxMatchLength => Math.Max(1, scanner.MaxRawLength);

        public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
        {
            _hits.Clear();
            scanner.Scan(window, _hits, _state);
            foreach (var hit in _hits)
                matches.Add(new StreamMatch(hit.Start, hit.Length, $"[{hit.Name}]"));
        }

        public int PendingFrom(ReadOnlySpan<char> window) => scanner.PendingFrom(window, _state);
    }

    /// <summary>The reference scanner as a stream matcher, as <see cref="ScannerMatcher"/>.</summary>
    private sealed class ReferenceMatcher(ReferenceFingerprintScanner scanner) : IStreamMatcher
    {
        private readonly ReferenceFingerprintScanner.ScanState _state = new();
        private readonly List<FingerprintHit> _hits = [];

        public int MaxMatchLength => Math.Max(1, scanner.MaxRawLength);

        public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
        {
            _hits.Clear();
            scanner.Scan(window, _hits, _state);
            foreach (var hit in _hits)
                matches.Add(new StreamMatch(hit.Start, hit.Length, $"[{hit.Name}]"));
        }

        public int PendingFrom(ReadOnlySpan<char> window) => scanner.PendingFrom(window, _state);
    }

    private static string Escape(string text) => text.Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t");

    private static IEnumerable<(string, bool, FingerprintSet)> Sets(List<string> values, FingerprintKeys keys) =>
        values.Select((v, i) => ($"secret-{i:000}", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(v), keys)));

    // As RunRedactionThroughputTests makes them (copied; that file is not changed).

    private static string MultiLine(Random rng, int length)
    {
        var sb = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        while (sb.Length < length - 26)
            sb.Append(RandomString(rng, Math.Min(64, length - 26 - sb.Length), Base64Alphabet)).Append('\n');
        return sb.Append("-----END PRIVATE KEY-----").ToString();
    }

    private static List<string> Values(Random rng, int count, int minLength, int maxLength, int multiLine, int minMulti = 1700, int maxMulti = 3300)
    {
        List<string> values = [];
        for (var i = 0; i < count - multiLine; i++)
            values.Add(RandomString(rng, rng.Next(minLength, maxLength + 1), Word + "-_.!@#%^&*"));
        for (var i = 0; i < multiLine; i++)
            values.Add(MultiLine(rng, rng.Next(minMulti, maxMulti + 1)));
        return values;
    }

    private static string LogText(Random rng, int length)
    {
        string[] levels = ["INFO", "WARN", "DEBUG", "ERROR"];
        string[] components = ["http", "db.pool", "scheduler", "auth", "cache"];
        var sb = new StringBuilder();
        while (sb.Length < length)
            sb.Append($"2026-11-07T12:{rng.Next(60):00}:{rng.Next(60):00}.{rng.Next(1000):000}Z {levels[rng.Next(4)]} [{components[rng.Next(5)]}] ")
              .Append($"request id={RandomString(rng, 8, Word)} handled in {rng.Next(1, 500)} ms path=/api/v1/items/{rng.Next(10000)} ")
              .Append($"user={RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()} status={(rng.Next(10) == 0 ? 500 : 200)}\n");
        return sb.ToString()[..length];
    }
}
