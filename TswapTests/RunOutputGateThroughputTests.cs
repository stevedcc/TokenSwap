using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;
using Xunit.Abstractions;
using static TswapTests.RandomText;

namespace TswapTests;

/// <summary>
/// Brief T80 (#686), item 2: <c>run</c>'s whole matcher (<see cref="RunOutputMatcher"/>) through RedactingPty's
/// <see cref="StreamRedactor"/> in 4,096-character chunks, with the white-space gate off (brief T80 item 3R's test seam of
/// <see cref="RunOutputMatcher.For(FingerprintStreamMatcher, IReadOnlyList{StreamReplacement}, bool)"/>) and on, taking turns in rounds of about 200 ms in one process, as <see cref="ScannerThroughputTests"/> measures. It asserts
/// nothing about time. Opt-in (<c>TSWAP_PERF=1</c>), and meant for an optimised build, made and run as brief T79's item 2 says
/// (<c>docs/briefs/t79-scanner-speed.md</c>; the Release configuration leaves these tests out); build with
/// <c>--no-incremental</c> first, or the earlier Debug assemblies are measured.
/// </summary>
[Trait("Category", "Perf")]
public sealed class RunOutputGateThroughputTests(ITestOutputHelper output)
{
    private const int Chunk = 4096;
    private const int Rounds = 9, WarmUpRounds = 2;
    private static readonly TimeSpan Round = TimeSpan.FromMilliseconds(200);

    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    [OptInPerfFact]
    public void Throughput_GateOffAndOn()
    {
        var rng = new Random(20261230);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var log = LogText(rng);
        (string Name, string Text)[] texts =
        [
            ("log, CRLF", log.Replace("\n", "\r\n")),
            ("log, no line breaks", log.Replace('\n', ' ')),
            ("JSON", JsonText(rng)),
            ("YAML, 3 deep", YamlText(rng, 3)),
            ("YAML, 8 deep", YamlText(rng, 8)),
            ("YAML, 32 deep", YamlText(rng, 32)),
            ("YAML, 3 deep, CRLF", YamlText(rng, 3).Replace("\n", "\r\n")),
            ("YAML, 8 deep, CRLF", YamlText(rng, 8).Replace("\n", "\r\n")),
            ("YAML, 32 deep, CRLF", YamlText(rng, 32).Replace("\n", "\r\n")),
        ];
        (string Name, List<string> Values)[] vaults =
        [
            ("200 on one line", Values(rng, 200, 16, 64, 0)),
            ("200, and 1 of several lines", Values(rng, 200, 16, 64, 1)),
            ("200, and 10 of several lines", Values(rng, 200, 16, 64, 10)),
            ("200, and 40 of several lines", Values(rng, 200, 16, 64, 40)),
        ];
        output.WriteLine($"load average at the start: {File.ReadAllText("/proc/loadavg").Trim()}");
        output.WriteLine($"{Chunk}-character chunks through StreamRedactor, {Rounds} rounds of {Round.TotalMilliseconds:0} ms each after " +
                         $"{WarmUpRounds} of warm-up, taking turns; million characters per second (median), bytes allocated per chunk");
        output.WriteLine("| Stored values | Text | Gate off | Gate on | Ratio | Off B/chunk | On B/chunk |");
        output.WriteLine("|---|---|---|---|---|---|---|");
        foreach (var (vaultName, values) in vaults)
        {
            foreach (var (textName, text) in texts)
                Row(vaultName, textName, text, values, keys);
        }

        // For information: a value whose stripped form is a word every line holds, so that the gate matches all the time.
        var password = LogText(rng).Replace(" user=", " password=");
        Row("200, and \"pass word\\n\"", "log with password in every line, CRLF", password.Replace("\n", "\r\n"), [.. Values(rng, 200, 16, 64, 0), "pass word\n"], keys);

        // For information (brief T80, item 3R): YAML 3 deep with one of the 10 values of several lines printed in every window,
        // so that the gate always opens.
        var ten = vaults[2].Values;
        Row(vaults[2].Name, "YAML, 3 deep, a value in every window", WithValueInEveryWindow(YamlText(rng, 3), ten[^1]), ten, keys);
        output.WriteLine($"load average at the end: {File.ReadAllText("/proc/loadavg").Trim()}");
    }

    /// <summary><paramref name="yaml"/> with <paramref name="value"/> printed in a <c>|</c> block after every 4,096 characters or so.</summary>
    private static string WithValueInEveryWindow(string yaml, string value)
    {
        var block = "key: |\n  " + value.Replace("\n", "\n  ") + "\n";
        var sb = new StringBuilder();
        for (var at = 0; at < yaml.Length;)
        {
            var next = yaml.IndexOf("---\n", Math.Min(yaml.Length, at + Chunk / 2), StringComparison.Ordinal);
            next = next < 0 ? yaml.Length : next;
            sb.Append(yaml, at, next - at).Append(block);
            at = next;
        }
        return sb.ToString();
    }

    private void Row(string vaultName, string textName, string text, List<string> values, FingerprintKeys keys)
    {
        using var off = RunOutputMatcher.For(Matcher(values, keys), [], whiteSpaceGate: false);
        using var on = RunOutputMatcher.For(Matcher(values, keys), [], whiteSpaceGate: true);
        var offSide = new Side(text, off);
        var onSide = new Side(text, on);
        for (var round = 0; round < WarmUpRounds; round++)
        {
            offSide.RunFor(Round);
            onSide.RunFor(Round);
        }
        List<double> offRates = [], onRates = [];
        long offBytes = 0, onBytes = 0, offChunks = 0, onChunks = 0;
        for (var round = 0; round < Rounds; round++)
        {
            foreach (var side in round % 2 == 0 ? new[] { offSide, onSide } : [onSide, offSide])
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                var (rate, bytes, chunks) = side.RunFor(Round);
                if (side == offSide)
                {
                    offRates.Add(rate);
                    offBytes += bytes;
                    offChunks += chunks;
                }
                else
                {
                    onRates.Add(rate);
                    onBytes += bytes;
                    onChunks += chunks;
                }
            }
        }
        var (offMedian, onMedian) = (Median(offRates), Median(onRates));
        output.WriteLine($"| {vaultName} | {textName} | {offMedian:0.0} | {onMedian:0.0} | {onMedian / offMedian:0.00} | " +
                         $"{offBytes / Math.Max(1, offChunks)} | {onBytes / Math.Max(1, onChunks)} |");
    }

    private static double Median(List<double> values)
    {
        var sorted = values.Order().ToList();
        return sorted.Count % 2 == 1 ? sorted[sorted.Count / 2] : (sorted[sorted.Count / 2 - 1] + sorted[sorted.Count / 2]) / 2;
    }

    /// <summary>One matcher's redactor over a text, round after round from where the last stopped (wrapping around).</summary>
    private sealed class Side(string text, IStreamMatcher matcher)
    {
        private readonly StreamRedactor _redactor = new([], [matcher]);
        private readonly ArrayBufferWriter<char> _written = new(4 * Chunk);
        private int _position;

        public (double Rate, long Bytes, long Chunks) RunFor(TimeSpan duration)
        {
            long characters = 0, chunks = 0;
            var bytesBefore = GC.GetAllocatedBytesForCurrentThread();
            var watch = Stopwatch.StartNew();
            while (watch.Elapsed < duration)
            {
                var take = Math.Min(Chunk, text.Length - _position);
                _written.ResetWrittenCount();
                _redactor.ProcessChunk(text.AsSpan(_position, take), _written);
                _position = _position + take == text.Length ? 0 : _position + take;
                characters += take;
                chunks++;
            }
            watch.Stop();
            var bytes = GC.GetAllocatedBytesForCurrentThread() - bytesBefore;
            return (characters / watch.Elapsed.TotalSeconds / 1e6, bytes, chunks);
        }
    }

    private static FingerprintStreamMatcher Matcher(IEnumerable<string> values, FingerprintKeys keys)
    {
        var records = values.Index().Select(p => new TswapCore.Keyring.RecordMetadata(
            RandomNumberGenerator.GetBytes(32), TswapCore.Keyring.Stamp.Zero, TswapCore.Keyring.RecordType.Value,
            TswapCore.Keyring.Stamp.Zero, $"secret-{p.Index:0000}", 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(p.Item), keys),
            null, null, [])).ToList();
        return FingerprintStreamMatcher.For(new VaultMetadata(records, 0, 0, []), keys);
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
        while (sb.Length < 2_000_000)
            sb.Append($"2026-11-07T12:{rng.Next(60):00}:{rng.Next(60):00}.{rng.Next(1000):000}Z {levels[rng.Next(4)]} [{components[rng.Next(5)]}] ")
              .Append($"request id={RandomString(rng, 8, Word)} handled in {rng.Next(1, 500)} ms path=/api/v1/items/{rng.Next(10000)} ")
              .Append($"user={RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()} status={(rng.Next(10) == 0 ? 500 : 200)}\n");
        return sb.ToString();
    }

    private static string JsonText(Random rng)
    {
        string[] levels = ["info", "warn", "debug", "error"];
        var sb = new StringBuilder();
        while (sb.Length < 2_000_000)
            sb.Append($@"{{""ts"":""2026-12-08T12:{rng.Next(60):00}:{rng.Next(60):00}Z"",""level"":""{levels[rng.Next(4)]}"",")
              .Append($@"""msg"":""user \""{RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()}\"" fetched \/api\/v1\/items\/{rng.Next(10000)}\n")
              .Append($@"took {rng.Next(1, 500)} ms caf\u00{rng.Next(0xC0, 0x100):x2}"",""id"":""{RandomString(rng, 8, Word)}""}}")
              .Append('\n');
        return sb.ToString();
    }

    /// <summary>
    /// About 2 MB of YAML whose maps nest <paramref name="depth"/> deep (two spaces a level), with plain scalars, a quoted one
    /// and a <c>|</c> block of three lines at every level, as a configuration dump or a Kubernetes manifest prints.
    /// </summary>
    private static string YamlText(Random rng, int depth)
    {
        var sb = new StringBuilder();
        while (sb.Length < 2_000_000)
        {
            sb.Append("---\n");
            for (var level = 0; level < depth; level++)
            {
                var indent = new string(' ', 2 * level);
                sb.Append(indent).Append($"name: {RandomString(rng, rng.Next(4, 12), Word).ToLowerInvariant()}\n")
                  .Append(indent).Append($"replicas: {rng.Next(1, 9)}\n")
                  .Append(indent).Append($"image: \"registry.example/{RandomString(rng, 8, Word).ToLowerInvariant()}:v{rng.Next(1, 30)}\"\n")
                  .Append(indent).Append("script: |\n");
                for (var line = 0; line < 3; line++)
                    sb.Append(indent).Append("  ").Append($"run --port {rng.Next(1000, 9000)} {RandomString(rng, rng.Next(4, 20), Word)}\n");
                sb.Append(indent).Append($"level{level}:\n");
            }
            sb.Append(new string(' ', 2 * depth)).Append("end: true\n");
        }
        return sb.ToString();
    }
}
