using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests;

/// <summary>
/// Brief T80 (#686), item 4: <see cref="RunOutputMatcher"/> keeps heads (what was printed before a window, #672) that differ
/// only in how many blank lines they hold as one, with their counts, and splits them where the count decides something: whether
/// a header is still within <see cref="FoldView.RunLimit"/>, and whether the blank lines at the end are a run within it. The
/// matcher with merged heads against the matcher with today's heads (a test seam), side by side: the same distinct matches,
/// the same <c>PendingFrom</c> and exceptions, window after window, and the same redactor output.
/// </summary>
public sealed class BlockHeadsTests(ITestOutputHelper output) : IDisposable
{
    private const int StartStates = 16;
    private readonly FingerprintKeys _keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));

    public void Dispose() => _keys.Dispose();

    // A value that begins with blank lines, one with a blank line inside, one that begins with a space (|2-), one on one line, and
    // one that only a |2- header's indentation reads (its lines have indentation of their own, its first a space).
    private static readonly string[] Values = ["\n\nalpha beta-Kv8", "one-Kv8\n\nthree-Rain", " lead space-Qz7", "plain-one-line-Wq9", " lead-Qz7\n  deeper-Wq9"];

    private RunOutputMatcher Matcher(bool mergeHeads)
    {
        RecordMetadata[] records = [.. Values.Select((v, i) => new RecordMetadata(RandomNumberGenerator.GetBytes(32), Stamp.Zero, RecordType.Value, Stamp.Zero,
            $"v{i}", 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(v), _keys), null, null, []))];
        return RunOutputMatcher.For(FingerprintStreamMatcher.For(new VaultMetadata(records, 0, 0, []), _keys), [], StartStates, mergeHeads);
    }

    /// <summary>
    /// Random blocks after a header with 0 to 600 blank lines (of one kind or mixed, some of them runs past
    /// <see cref="FoldView.RunLimit"/>), the values printed in them (one beginning with blank lines), cut into random windows:
    /// the same as today's heads.
    /// </summary>
    [Fact]
    public void MergedHeads_RandomBlocks_SameAsTodaysHeads()
    {
        var watch = Stopwatch.StartNew();
        long windows = 0;
        for (var seed = 0; seed < 600; seed++)
            windows += CompareCase(80_400_000 + seed);
        output.WriteLine($"600 cases, {windows} windows, {watch.Elapsed.TotalSeconds:0.0} s");
    }

    /// <summary>Fixed rows: a run of blank lines that passes the limit over several windows, then an indented line.</summary>
    [Theory]
    [InlineData("k: |2-\n", "\n", 300, "  \nalpha beta-Kv8\n")]
    [InlineData("k: |2-\n", "\n", 254, "  alpha beta-Kv8\n")]
    [InlineData("k: |2-\n", "\n", 255, "  alpha beta-Kv8\n")]
    [InlineData("k: |2-\n", "\n", 256, "  alpha beta-Kv8\n")]
    [InlineData("k: |2-\n", "\n", 257, "  alpha beta-Kv8\n")]
    [InlineData("k: |-\r\n", "\r\n", 140, "  one-Kv8\r\n\r\n  three-Rain\r\n")]
    [InlineData("- |2\n", "  \n", 100, "   lead space-Qz7\n")]
    [InlineData("k: |2-\n", "\n", 600, "\n\n  alpha beta-Kv8\n")]
    [InlineData("k: |2-\n", "\n", 520, "   lead-Qz7\n    deeper-Wq9\n")]
    [InlineData("k: |2-\n", "  \n", 200, "   lead-Qz7\n    deeper-Wq9\n")]
    [InlineData("k: |2-\n", "\n", 255, "   lead-Qz7\n    deeper-Wq9\n")]
    [InlineData("k: |2-\n", "  \n", 90, "  \n  \n")]
    public void MergedHeads_LongRunOverSeveralWindows_SameAsTodaysHeads(string header, string blank, int count, string after)
    {
        var text = header + string.Concat(Enumerable.Repeat(blank, count)) + after + "z: 1\n";
        foreach (var chunk in new[] { 1, 2, 3, 7, 64, 100, 255, 256, 257, 4096 })
            Compare(text, Enumerable.Repeat(chunk, text.Length).ToList(), $"{Escape(header)} {count} x {Escape(blank)}, chunk {chunk}");
    }

    /// <summary>
    /// The brief's case: <c>a: |2-</c> and thousands of blank lines, through the redactor in 4,096-character chunks: no chunk
    /// takes a second (it took several before), in any build. The optimised build's bound (20 ms) is the opt-in test below.
    /// </summary>
    [Fact]
    public void ThousandsOfBlankLinesAfterAHeader_NoChunkTakesASecond()
    {
        var (median, max) = ChunkTimes(20_000);
        output.WriteLine($"median {median:0.0} ms, max {max:0.0} ms per chunk");
        Assert.True(max < 1000, $"a chunk took {max:0} ms");
    }

    /// <summary>
    /// The same in an optimised build (opt-in, <c>TSWAP_PERF=1</c>): less than 20 ms per chunk, measured after one pass of the same
    /// text (the tiered compiler has the code optimised by then, as in a long run; the first pass is mostly the compiler's).
    /// The bound is for a machine that does nothing else: one with a load of 11 took 21 ms.
    /// </summary>
    [OptInPerfFact]
    [Trait("Category", "Perf")]
    public void ThousandsOfBlankLinesAfterAHeader_Under20MsPerChunk()
    {
        ChunkTimes(100_000);
        var (median, max) = ChunkTimes(100_000);
        output.WriteLine($"median {median:0.00} ms, max {max:0.00} ms per chunk");
        Assert.True(median < 20, $"median {median:0.0} ms per chunk");
    }

    private (double Median, double Max) ChunkTimes(int blankLines)
    {
        using var matcher = Matcher(mergeHeads: true);
        var redactor = new StreamRedactor([], [matcher]);
        var text = "a: |2-\n" + new string('\n', blankLines) + "  last line\n";
        List<double> times = [];
        var printed = new StringBuilder();
        for (var i = 0; i < text.Length; i += 4096)
        {
            var watch = Stopwatch.StartNew();
            printed.Append(redactor.ProcessChunk(text.Substring(i, Math.Min(4096, text.Length - i))));
            times.Add(watch.Elapsed.TotalMilliseconds);
        }
        printed.Append(redactor.Flush());
        Assert.Equal(text.Length, printed.Length);
        times.Sort();
        return (times[times.Count / 2], times[^1]);
    }

    // ── the comparison ───────────────────────────────────────────────────────────────

    private int CompareCase(int seed)
    {
        var rng = new Random(seed);
        var text = Text(rng);
        List<int> chunks = [];
        for (var total = 0; total < text.Length; total += chunks[^1])
        {
            chunks.Add(rng.Next(8) switch
            {
                0 => rng.Next(1, 4),
                1 or 2 or 3 => rng.Next(4, 60),
                4 or 5 or 6 => rng.Next(60, 400),
                _ => 4096,
            });
        }
        return Compare(text, chunks, $"seed {seed}");
    }

    /// <summary>
    /// <paramref name="text"/> through both matchers, window by window (each the held end of the last plus the next chunk), then
    /// through a redactor each; returns the number of windows.
    /// </summary>
    private int Compare(string text, List<int> chunks, string context)
    {
        using var merged = Matcher(mergeHeads: true);
        using var today = Matcher(mergeHeads: false);
        var window = "";
        var consumed = 0;
        var windows = 0;
        foreach (var chunk in chunks)
        {
            if (consumed >= text.Length)
                break;
            var take = Math.Min(chunk, text.Length - consumed);
            window += text.Substring(consumed, take);
            consumed += take;
            windows++;
            var where = $"{context}, window {windows} (ends at {consumed})";
            var (expected, expectedError) = Matches(today, window);
            var (actual, actualError) = Matches(merged, window);
            Assert.True(expectedError == actualError, $"{where}: exception {actualError ?? "none"}, today's {expectedError ?? "none"}");
            Assert.True(expected.SequenceEqual(actual), $"{where}: matches {string.Join("; ", actual)}, today's {string.Join("; ", expected)}");
            // The heads themselves, every count written out: the same set as today's.
            var (heads, expectedHeads) = (merged.HeadsOfLastWindow(), today.HeadsOfLastWindow());
            Assert.True(heads.Count == heads.Distinct().Count(), $"{where}: a head twice among the merged ones");
            Assert.True(expectedHeads.ToHashSet().SetEquals(heads), $"{where}: heads differ ({heads.Count} merged, {expectedHeads.Count} today's)");
            if (expectedError is not null)
                return windows;
            var (pending, expectedPending) = (merged.PendingFrom(window), today.PendingFrom(window));
            Assert.True(pending == expectedPending, $"{where}: PendingFrom {pending}, today's {expectedPending}");
            window = window[pending..];
        }

        var (redacted, expectedRedacted) = (Redacted(text, chunks, mergeHeads: true), Redacted(text, chunks, mergeHeads: false));
        Assert.True(redacted == expectedRedacted, $"{context}: the redactor's output differs");
        return windows;
    }

    /// <summary>The distinct matches of one window, in order (today's heads may report one several times), or the exception's message.</summary>
    private static (List<string> Matches, string? Error) Matches(RunOutputMatcher matcher, string window)
    {
        List<StreamMatch> matches = [];
        try
        {
            matcher.FindMatches(window, matches);
        }
        catch (InvalidOperationException e)
        {
            return ([], e.Message);
        }
        return ([.. matches.Select(m => $"{m.Start}+{m.Length}={m.Replacement}").Distinct().Order(StringComparer.Ordinal)], null);
    }

    private string Redacted(string text, List<int> chunks, bool mergeHeads)
    {
        using var matcher = Matcher(mergeHeads);
        var redactor = new StreamRedactor([], [matcher]);
        var sb = new StringBuilder();
        try
        {
            var consumed = 0;
            foreach (var chunk in chunks)
            {
                if (consumed >= text.Length)
                    break;
                var take = Math.Min(chunk, text.Length - consumed);
                sb.Append(redactor.ProcessChunk(text.Substring(consumed, take)));
                consumed += take;
            }
            sb.Append(redactor.Flush());
        }
        catch (InvalidOperationException e)
        {
            sb.Append("!!").Append(e.Message);
        }
        return sb.ToString();
    }

    // ── texts ────────────────────────────────────────────────────────────────────────

    private static readonly string[] Headers = ["k: |\n", "k: |-\n", "k: |2-\n", "k: |2\n", "- |2-\n", "a:\n  k: |2-\n", "  - k: >-\n", "k: |+ # note\n", "k:\n", "k: |4-\n", "k: |2-\n", "k: |2-\n"];
    private static readonly string[] Blanks = ["\n", "\r\n", "  \n", "\r\r\n", "    \n", " \r\n"];

    /// <summary>One to three blocks: a header, 0 to 600 blank lines, values and words printed in it, and a line after it.</summary>
    private static string Text(Random rng)
    {
        var sb = new StringBuilder();
        for (var block = rng.Next(1, 4); block > 0; block--)
        {
            var header = Headers[rng.Next(Headers.Length)];
            var crLf = rng.Next(4) == 0;
            sb.Append(crLf ? header.Replace("\n", "\r\n") : header);
            var count = rng.Next(3) switch { 0 => rng.Next(0, 4), 1 => rng.Next(200, 320), _ => rng.Next(0, 601) };
            var blank = Blanks[rng.Next(Blanks.Length)];
            var mixed = rng.Next(4) == 0;
            for (var i = 0; i < count; i++)
                sb.Append(mixed ? Blanks[rng.Next(Blanks.Length)] : blank);
            var indent = new string(' ', header.Contains("|4") ? 4 : rng.Next(3) != 0 ? 2 : 4);
            for (var line = rng.Next(0, 4); line >= 0; line--)
            {
                var printed = rng.Next(3) == 0 ? "word " + rng.Next(1000) : Values[rng.Next(Values.Length)];
                foreach (var part in printed.Split('\n'))
                    sb.Append(part.Length == 0 && rng.Next(2) == 0 ? "" : indent).Append(part).Append(crLf ? "\r\n" : "\n");
            }
            sb.Append(rng.Next(3) == 0 ? "" : "z: 1\n");
        }
        return sb.ToString();
    }

    /// <summary>
    /// Ranges are merged only where their counts meet or overlap: counts that none of them holds stay out (a head that was
    /// never printed would be read).
    /// </summary>
    [Theory]
    [InlineData("1-3 5-6", "1-3 5-6")]
    [InlineData("1-3 4-4", "1-4")]
    [InlineData("5-9 1-6", "1-9")]
    [InlineData("2-2 7-7 3-5", "2-5 7-7")]
    [InlineData("0-0 2-2", "0-0 2-2")]
    public void HeadSet_MergesOnlyCountsThatMeet(string ranges, string expected)
    {
        static List<RunOutputMatcher.HeadRange> Parse(string text) =>
            [.. text.Split(' ').Select(r => r.Split('-')).Select(r => new RunOutputMatcher.HeadRange("k: |2-\n", "\n", "", int.Parse(r[0]), int.Parse(r[1])))];
        var merged = RunOutputMatcher.HeadSet.Normalised(Parse(ranges));
        Assert.Equal(Parse(expected), merged);
        Assert.Equal(Parse(ranges).SelectMany(r => Enumerable.Range(r.Lo, r.Hi - r.Lo + 1)).Distinct().Order(),
            merged.SelectMany(r => Enumerable.Range(r.Lo, r.Hi - r.Lo + 1)).Order());
    }

    /// <summary>
    /// <c>PendingFrom</c> for a range of heads is that of every head of it read alone, the least of them: windows of white
    /// space with an indented break after a header and blank lines, where the count decides whether the white space at the end
    /// is a run within <see cref="FoldView.RunLimit"/>. The cases include ranges that cross that limit, and among those ones
    /// where the heads past it give less than the first head.
    /// </summary>
    [Fact]
    public void RangePending_SameAsEveryHeadReadAlone()
    {
        using var matcher = Matcher(mergeHeads: true);
        string[] headers = ["k: |2-\n", "k: |\n", "- |2-\n", "k: |4-\n", "k:\n", "  - k: >-\n", "x: 1\n"];
        string[] units = ["\n", "  \n", "\r\n", "    \n"];
        string[] windows = ["\n  ", "  \n  \n", "\n  \n\n  ", "\r\n  \r\n", "\n    \n    "];
        var (cases, crossing, lessPast) = (0, 0, 0);
        foreach (var header in headers)
            foreach (var unit in units)
                foreach (var window in windows)
                    for (var lo = 0; lo * unit.Length <= FoldView.RunLimit + 8; lo += 1 + lo / 8)
                        foreach (var width in new[] { 1, 3, 17, 90 })
                        {
                            var range = new RunOutputMatcher.HeadRange(header, unit, "", lo, lo + width);
                            var each = Enumerable.Range(lo, width + 1).Select(c => matcher.BlocksPendingFrom(range.At(c), window)).ToList();
                            Assert.True(each.Min() == matcher.BlocksPendingFrom(range, window),
                                $"{Escape(header)} {lo}-{lo + width} x {Escape(unit)}, window {Escape(window)}: {matcher.BlocksPendingFrom(range, window)}, each alone {each.Min()}");
                            cases++;
                            if (IsRun(range.At(lo), window) != IsRun(range.At(lo + width), window))
                            {
                                crossing++;
                                if (each.Min() < each[0])
                                    lessPast++;
                            }
                        }
        output.WriteLine($"{cases} cases, {crossing} crossing the limit, {lessPast} of them less past it");
        Assert.True(crossing > 0 && lessPast > 0, $"{crossing} crossing the limit, {lessPast} of them less past it");

        static bool IsRun(string head, string window) => FoldView.TrailingRun(head + window) < head.Length + window.Length;
    }

    private static string Escape(string text) => text.Replace("\r", "\\r").Replace("\n", "\\n");
}
