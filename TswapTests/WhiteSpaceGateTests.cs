using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;
using static TswapTests.RandomText;

namespace TswapTests;

/// <summary>
/// Brief T80 (#686), item 1R: the scanner's white-space gate, <see cref="FingerprintScanner.MayHold"/>, keeps nothing of the
/// output in the caller's buffer for the prefix hashes; and values that end at a chunk's end streamed through RedactingPty's
/// <see cref="StreamRedactor"/> (a test of <c>Scan</c>). That its answer is right is
/// <see cref="ScannerEquivalenceTests.MayHold_RandomGateCases_SameAsReference"/>' to show.
/// </summary>
public sealed class WhiteSpaceGateTests
{
    private const int Chunk = 4096;
    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    /// <summary>
    /// The caller's buffer for the prefix hashes: grown when short (the old one zeroed), and zero again when
    /// <see cref="FingerprintScanner.MayHold"/> returns, whatever it answered; what lies beyond the part it used stays the
    /// caller's.
    /// </summary>
    [Fact]
    public void MayHold_Buffer_GrownTheOldZeroed_NothingLeft()
    {
        var rng = new Random(8013);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var scanner = FingerprintScanner.Build(Sets([.. Values(rng, 30, 16, 64, 2), "abcdef ghijkl"], keys), keys);
        var hit = LogText(rng, 3000) + "abcdefghijkl" + LogText(rng, 300);
        var miss = LogText(rng, 3000);

        var small = Enumerable.Repeat(7UL, 100).ToArray();
        var buffer = small;
        Assert.Equal(WhiteSpaceGate.Match, scanner.MayHold(hit, ref buffer));
        Assert.NotSame(small, buffer);
        AssertZero<ulong>(small, "the outgrown buffer");
        AssertZero<ulong>(buffer, "the grown buffer after a match");

        var large = Enumerable.Repeat(7UL, 10_000).ToArray();
        buffer = large;
        Assert.Equal(WhiteSpaceGate.No, scanner.MayHold(miss, ref buffer));
        Assert.Same(large, buffer);
        AssertZero<ulong>(large.AsSpan(0, miss.Length + 1), "the part used, after no match");
        Assert.All(large.AsSpan(miss.Length + 1).ToArray(), h => Assert.Equal(7UL, h));
    }

    /// <summary>Without values with white space the answer is No without a search; with an entry of an unknown kind, Always.</summary>
    [Fact]
    public void MayHold_NoFreeEntries_No_UnknownKind_Always()
    {
        var rng = new Random(8014);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var text = LogText(rng, 2000) + "abcdefghijkl";
        var buffer = Enumerable.Repeat(7UL, 4).ToArray();
        var plain = FingerprintScanner.Build(Sets(Values(rng, 30, 16, 64, 0), keys), keys);
        Assert.Equal(WhiteSpaceGate.No, plain.MayHold(text, ref buffer));
        Assert.Equal(4, buffer.Length); // not searched: not grown

        var unknown = Fingerprinter.Compute(Encoding.UTF8.GetBytes("abcdef ghijkl"), keys).Entries[0] with { Kind = (VariantKind)200 };
        var withUnknown = FingerprintScanner.Build(
            [.. Sets([.. Values(rng, 30, 16, 64, 2), "abcdef ghijkl"], keys), ("unknown", false, new FingerprintSet(SecretVariants.CurrentSetVersion, [unknown]))], keys);
        Assert.Equal(WhiteSpaceGate.Always, withUnknown.MayHold(LogText(rng, 2000), ref buffer));
    }

    /// <summary>
    /// A value whose last character ends a 4,096-character chunk, the next beginning with a letter, for each of the views 2 to
    /// 5, through <see cref="StreamRedactor"/> with enough text before it that it isn't all held: masked, as the reference
    /// masks it.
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
        foreach (var vectors in new[] { true, false })
            Assert.Equal(expected, Redacted(new ScannerMatcher(FingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere, vectors))));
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
