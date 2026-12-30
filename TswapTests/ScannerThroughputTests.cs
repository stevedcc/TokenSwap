using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;
using Xunit.Abstractions;
using static TswapTests.RandomText;

namespace TswapTests;

/// <summary>
/// Brief T79 (#686), item 2: <see cref="FingerprintScanner"/> against <see cref="ReferenceFingerprintScanner"/> (the scanner
/// before T79), measured in one process on the same texts, taking turns in rounds of about 200 ms, so that a busy machine
/// slows both alike and the ratio of the medians stays meaningful. It asserts nothing about time. Opt-in
/// (<c>TSWAP_PERF=1</c>), and meant for an optimised build: the build and test commands are in brief T79's item 2
/// (<c>docs/briefs/t79-scanner-speed.md</c>); build with <c>--no-incremental</c> first, or the earlier Debug assemblies are
/// measured, three to four times too slow.
/// Each scanner streams 4,096-character chunks with a <c>ScanState</c> (a window is the held end of the last plus the next
/// chunk), warmed up first; the bytes are those allocated on the measuring thread per chunk.
/// </summary>
[Trait("Category", "Perf")]
public sealed class ScannerThroughputTests(ITestOutputHelper output)
{
    private const int Chunk = 4096;
    private const int Rounds = 21, WarmUpRounds = 3;
    private static readonly TimeSpan Round = TimeSpan.FromMilliseconds(200);

    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    [OptInPerfFact]
    public void Throughput_ReferenceAndScanner()
    {
        var rng = new Random(20261229);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var log = LogText(rng);
        var json = JsonText(rng);
        (string Name, string Text)[] texts =
        [
            ("log, CRLF", log.Replace("\n", "\r\n")),
            ("log, no line breaks", log.Replace('\n', ' ')),
            ("JSON, CRLF", json.Replace("\n", "\r\n")),
        ];
        (string Name, List<string> Values)[] vaults =
        [
            ("200 on one line", Values(rng, 200, 16, 64, 0)),
            ("200, and 1 of several lines", Values(rng, 200, 16, 64, 1)),
            ("200, and 10 of several lines", Values(rng, 200, 16, 64, 10)),
            // Brief T80, item 2.
            ("200, and 40 of several lines", Values(rng, 200, 16, 64, 40)),
        ];
        output.WriteLine($"{Chunk}-character chunks, {Rounds} rounds of {Round.TotalMilliseconds:0} ms each after {WarmUpRounds} of warm-up, taking turns; " +
                         "million characters per second (median), bytes allocated per chunk");
        output.WriteLine("| Stored values | Text | Reference | Scanner | Ratio | Reference B/chunk | Scanner B/chunk |");
        output.WriteLine("|---|---|---|---|---|---|---|");
        foreach (var (vaultName, values) in vaults)
        {
            var sets = values.Select((v, i) => ($"secret-{i:000}", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(v), keys))).ToList();
            var scanner = FingerprintScanner.Build(sets, keys, ShortValueMatching.WholeToken);
            var reference = ReferenceFingerprintScanner.Build(sets, keys, ShortValueMatching.WholeToken);
            foreach (var (textName, text) in texts)
            {
                var state = new FingerprintScanner.ScanState();
                var referenceState = new ReferenceFingerprintScanner.ScanState();
                var newSide = new Stream(text, (w, h) => scanner.Scan(w, h, state), w => scanner.PendingFrom(w, state));
                var oldSide = new Stream(text, (w, h) => reference.Scan(w, h, referenceState), w => reference.PendingFrom(w, referenceState));
                // Warm-up (the JIT's tiers): both sides, a few rounds each.
                for (var round = 0; round < WarmUpRounds; round++)
                {
                    oldSide.RunFor(Round);
                    newSide.RunFor(Round);
                }
                List<double> oldRates = [], newRates = [];
                long oldBytes = 0, newBytes = 0, oldChunks = 0, newChunks = 0;
                for (var round = 0; round < Rounds; round++)
                {
                    // Each side goes first in every other round, so neither always follows the other's garbage.
                    foreach (var side in round % 2 == 0 ? new[] { oldSide, newSide } : [newSide, oldSide])
                    {
                        GC.Collect();
                        GC.WaitForPendingFinalizers();
                        var (rate, bytes, chunks) = side.RunFor(Round);
                        if (side == oldSide)
                        {
                            oldRates.Add(rate);
                            oldBytes += bytes;
                            oldChunks += chunks;
                        }
                        else
                        {
                            newRates.Add(rate);
                            newBytes += bytes;
                            newChunks += chunks;
                        }
                    }
                }
                var (oldMedian, newMedian) = (Median(oldRates), Median(newRates));
                output.WriteLine($"| {vaultName} | {textName} | {oldMedian:0.0} | {newMedian:0.0} | {newMedian / oldMedian:0.00} | " +
                                 $"{oldBytes / Math.Max(1, oldChunks)} | {newBytes / Math.Max(1, newChunks)} |");
                state.Clear();
                referenceState.Clear();
            }
        }
    }

    /// <summary>
    /// Brief T80 (#686), item 2: the scanner with its white-space gate off (the test seam) and on, as
    /// <see cref="Throughput_ReferenceAndScanner"/> measures the reference and the scanner: the same vaults (with 40 values of
    /// several lines too) and texts, taking turns. Its goal: 200 and 10 of several lines, log CR LF, at least 1.8 times gate off.
    /// </summary>
    [OptInPerfFact]
    public void Throughput_GateOffAndOn()
    {
        var rng = new Random(20261229);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var log = LogText(rng);
        var json = JsonText(rng);
        (string Name, string Text)[] texts =
        [
            ("log, CRLF", log.Replace("\n", "\r\n")),
            ("log, no line breaks", log.Replace('\n', ' ')),
            ("JSON, CRLF", json.Replace("\n", "\r\n")),
        ];
        (string Name, List<string> Values)[] vaults =
        [
            ("200 on one line", Values(rng, 200, 16, 64, 0)),
            ("200, and 1 of several lines", Values(rng, 200, 16, 64, 1)),
            ("200, and 10 of several lines", Values(rng, 200, 16, 64, 10)),
            ("200, and 40 of several lines", Values(rng, 200, 16, 64, 40)),
        ];
        output.WriteLine($"{Chunk}-character chunks, {Rounds} rounds of {Round.TotalMilliseconds:0} ms each after {WarmUpRounds} of warm-up, taking turns; " +
                         "million characters per second (median), bytes allocated per chunk, readings run per chunk with the gate on");
        output.WriteLine("| Stored values | Text | Gate off | Gate on | Ratio | Off B/chunk | On B/chunk | Readings/chunk |");
        output.WriteLine("|---|---|---|---|---|---|---|---|");
        foreach (var (vaultName, values) in vaults)
        {
            var sets = values.Select((v, i) => ($"secret-{i:000}", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(v), keys))).ToList();
            var off = FingerprintScanner.Build(sets, keys, ShortValueMatching.WholeToken, vectors: true, gate: false);
            var on = FingerprintScanner.Build(sets, keys, ShortValueMatching.WholeToken, vectors: true, gate: true);
            foreach (var (textName, text) in texts)
            {
                var offState = new FingerprintScanner.ScanState();
                var onState = new FingerprintScanner.ScanState();
                var offSide = new Stream(text, (w, h) => off.Scan(w, h, offState), w => off.PendingFrom(w, offState));
                var onSide = new Stream(text, (w, h) => on.Scan(w, h, onState), w => on.PendingFrom(w, onState));
                var (offRate, onRate, offBytes, onBytes, onChunks) = Race(offSide, onSide, () => onState.ReadingsRan = 0);
                output.WriteLine($"| {vaultName} | {textName} | {offRate:0.0} | {onRate:0.0} | {onRate / offRate:0.00} | {offBytes} | {onBytes} | " +
                                 $"{(double)onState.ReadingsRan / Math.Max(1, onChunks):0.000} |");
                offState.Clear();
                onState.Clear();
            }
        }
    }

    /// <summary>Two streams taking turns, as <see cref="Throughput_ReferenceAndScanner"/> runs them: both medians, bytes per chunk, and the second's chunks after <paramref name="measured"/>.</summary>
    private static (double First, double Second, long FirstBytes, long SecondBytes, long SecondChunks) Race(Stream first, Stream second, Action measured)
    {
        for (var round = 0; round < WarmUpRounds; round++)
        {
            first.RunFor(Round);
            second.RunFor(Round);
        }
        measured();
        List<double> firstRates = [], secondRates = [];
        long firstBytes = 0, secondBytes = 0, firstChunks = 0, secondChunks = 0;
        for (var round = 0; round < Rounds; round++)
        {
            foreach (var side in round % 2 == 0 ? new[] { first, second } : [second, first])
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                var (rate, bytes, chunks) = side.RunFor(Round);
                if (side == first)
                {
                    firstRates.Add(rate);
                    firstBytes += bytes;
                    firstChunks += chunks;
                }
                else
                {
                    secondRates.Add(rate);
                    secondBytes += bytes;
                    secondChunks += chunks;
                }
            }
        }
        return (Median(firstRates), Median(secondRates), firstBytes / Math.Max(1, firstChunks), secondBytes / Math.Max(1, secondChunks), secondChunks);
    }

    private static double Median(List<double> values)
    {
        var sorted = values.Order().ToList();
        return sorted.Count % 2 == 1 ? sorted[sorted.Count / 2] : (sorted[sorted.Count / 2 - 1] + sorted[sorted.Count / 2]) / 2;
    }

    private delegate void ScanWindow(ReadOnlySpan<char> window, List<FingerprintHit> hits);

    private delegate int Pending(ReadOnlySpan<char> window);

    /// <summary>
    /// One scanner's stream over a text, round after round from where the last stopped (wrapping around): a window is
    /// the held end of the last plus the next chunk. The harness allocates nothing per chunk, so the bytes counted are the
    /// scanner's.
    /// </summary>
    private sealed class Stream(string text, ScanWindow scan, Pending pending)
    {
        private readonly char[] _buffer = new char[1 << 20];
        private readonly List<FingerprintHit> _hits = new(1024);
        private int _held, _position;

        public (double Rate, long Bytes, long Chunks) RunFor(TimeSpan duration)
        {
            long characters = 0, chunks = 0;
            var bytesBefore = GC.GetAllocatedBytesForCurrentThread();
            var watch = Stopwatch.StartNew();
            while (watch.Elapsed < duration)
            {
                var take = Math.Min(Chunk, text.Length - _position);
                text.AsSpan(_position, take).CopyTo(_buffer.AsSpan(_held));
                _position = _position + take == text.Length ? 0 : _position + take;
                var window = _buffer.AsSpan(0, _held + take);
                _hits.Clear();
                scan(window, _hits);
                var from = pending(window);
                window[from..].CopyTo(_buffer);
                _held = window.Length - from;
                characters += take;
                chunks++;
            }
            watch.Stop();
            var bytes = GC.GetAllocatedBytesForCurrentThread() - bytesBefore;
            return (characters / watch.Elapsed.TotalSeconds / 1e6, bytes, chunks);
        }
    }

    // ── texts and values, as RunRedactionThroughputTests makes them (copied; that file is not changed) ──────────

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

    private static string LogText(Random rng)
    {
        string[] levels = ["INFO", "WARN", "DEBUG", "ERROR"];
        string[] components = ["http", "db.pool", "scheduler", "auth", "cache"];
        var sb = new StringBuilder();
        while (sb.Length < 4_000_000)
            sb.Append($"2026-11-07T12:{rng.Next(60):00}:{rng.Next(60):00}.{rng.Next(1000):000}Z {levels[rng.Next(4)]} [{components[rng.Next(5)]}] ")
              .Append($"request id={RandomString(rng, 8, Word)} handled in {rng.Next(1, 500)} ms path=/api/v1/items/{rng.Next(10000)} ")
              .Append($"user={RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()} status={(rng.Next(10) == 0 ? 500 : 200)}\n");
        return sb.ToString();
    }

    private static string JsonText(Random rng)
    {
        string[] levels = ["info", "warn", "debug", "error"];
        var sb = new StringBuilder();
        while (sb.Length < 4_000_000)
            sb.Append($@"{{""ts"":""2026-12-08T12:{rng.Next(60):00}:{rng.Next(60):00}Z"",""level"":""{levels[rng.Next(4)]}"",")
              .Append($@"""msg"":""user \""{RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()}\"" fetched \/api\/v1\/items\/{rng.Next(10000)}\n")
              .Append($@"took {rng.Next(1, 500)} ms caf\u00{rng.Next(0xC0, 0x100):x2}"",""id"":""{RandomString(rng, 8, Word)}""}}")
              .Append('\n');
        return sb.ToString();
    }
}
