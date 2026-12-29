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
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T16-S3 T5: the throughput of <c>run</c>'s redaction, measured, not asserted (owner decision D3
/// sets the targets; a miss is reported, never tuned away here). Opt-in: reported as skipped unless
/// <c>TSWAP_PERF=1</c> (<see cref="OptInPerfFactAttribute"/>); meant for a Release build on a quiet machine:
/// <code>TSWAP_PERF=1 dotnet test TswapTests -c Release --filter Category=Perf --logger "console;verbosity=detailed"</code>
/// <c>TSWAP_PERF_MB</c> sets the output size per case (default 100 million characters).
/// RedactingPty's <c>StreamRedactor</c> is driven directly in 4096-character chunks.
/// </summary>
[Trait("Category", "Perf")]
public sealed class RunRedactionThroughputTests(ITestOutputHelper output)
{
    private const int Chunk = 4096;
    private static long Size => (long.TryParse(Environment.GetEnvironmentVariable("TSWAP_PERF_MB"), out var mb) ? mb : 100) * 1_000_000;

    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    private static string MultiLine(Random rng, int length)
    {
        var sb = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        while (sb.Length < length - 26)
            sb.Append(RandomString(rng, Math.Min(64, length - 26 - sb.Length), Base64Alphabet)).Append('\n');
        return sb.Append("-----END PRIVATE KEY-----").ToString();
    }

    /// <summary>A vault's values: <paramref name="count"/> single-line ones of the given lengths and some multi-line ones.</summary>
    private static List<string> Values(Random rng, int count, int minLength, int maxLength, int multiLine, int minMulti = 1700, int maxMulti = 3300)
    {
        List<string> values = [];
        for (var i = 0; i < count - multiLine; i++)
            values.Add(RandomString(rng, rng.Next(minLength, maxLength + 1), Word + "-_.!@#%^&*"));
        for (var i = 0; i < multiLine; i++)
            values.Add(MultiLine(rng, rng.Next(minMulti, maxMulti + 1)));
        return values;
    }

    /// <summary>About 4 MB of log-like text (repeated to the case's size).</summary>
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

    /// <summary>About 4 MB of base64-heavy text: a dump in 76-character lines.</summary>
    private static string Base64Text(Random rng)
    {
        var sb = new StringBuilder();
        while (sb.Length < 4_000_000)
            sb.Append(RandomString(rng, 76, Base64Alphabet)).Append('\n');
        return sb.ToString();
    }

    private (double Mchars, double MeanHeld) Measure(IReadOnlyList<StreamReplacement> replacements, IReadOnlyList<IStreamMatcher> matchers, string block)
    {
        var redactor = matchers.Count == 0 ? new StreamRedactor(replacements) : new StreamRedactor(replacements, matchers);
        var chunks = Enumerable.Range(0, (block.Length + Chunk - 1) / Chunk)
            .Select(i => block.Substring(i * Chunk, Math.Min(Chunk, block.Length - i * Chunk))).ToArray();
        var written = new System.Buffers.ArrayBufferWriter<char>(4 * Chunk);
        long consumed = 0, emitted = 0, heldSum = 0, samples = 0;
        var sw = Stopwatch.StartNew();
        while (consumed < Size)
        {
            foreach (var chunk in chunks)
            {
                consumed += chunk.Length;
                written.ResetWrittenCount();
                redactor.ProcessChunk(chunk, written); // the span method, as the runners call it since RedactingPty 1.4.0
                emitted += written.WrittenCount;
                heldSum += consumed - emitted;
                samples++;
                if (consumed >= Size) break;
            }
        }
        emitted += redactor.Flush().Length;
        sw.Stop();
        return (consumed / sw.Elapsed.TotalSeconds / 1e6, (double)heldSum / samples);
    }

    private static IReadOnlyList<StreamReplacement> TokenForms(string token) =>
        [.. Redaction.Variants(token).OrderByDescending(v => v.Length).Select(v => new StreamReplacement(v, "[REDACTED: token]"))];

    private static FingerprintStreamMatcher Matcher(IEnumerable<string> values, FingerprintKeys keys, IReadOnlyDictionary<string, string>? shortForms = null)
    {
        var records = values.Index().Select(p => new TswapCore.Keyring.RecordMetadata(
            RandomNumberGenerator.GetBytes(32), TswapCore.Keyring.Stamp.Zero, TswapCore.Keyring.RecordType.Value,
            TswapCore.Keyring.Stamp.Zero, $"secret-{p.Index:0000}", 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(p.Item), keys),
            null, null, [])).ToList();
        return FingerprintStreamMatcher.For(new VaultMetadata(records, 0, 0, []), keys, shortForms);
    }

    [OptInPerfFact]
    public void Throughput_BeforeAndAfter()
    {
        var rng = new Random(20261107);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var plaintext = TokenForms(RandomString(rng, 32, Word));
        var log = LogText(rng);
        var base64 = Base64Text(rng);
        output.WriteLine($"output per case: {Size / 1e6:0} M characters, {Chunk}-character chunks; plaintext: one token's #251 forms ({plaintext.Count})");

        var cases = new (string Name, IStreamMatcher? Matcher)[]
        {
            ("before (1.0 redactor, token forms)", null),
            ("after A (200 x 16-64, 10 multi-line 1.7-3.3K)", Matcher(Values(rng, 200, 16, 64, 10), keys)),
            ("after B (2,000 x 16-128, 1% multi-line)", Matcher(Values(rng, 2000, 16, 128, 20), keys)),
            ("after C (200 x 16-5,000, no multi-line)", Matcher(Values(rng, 200, 16, 5000, 0), keys)),
            // Brief T39: last, so the cases above draw the same random numbers as before.
            ("after D (A + a 5-character token's forms)", Matcher(Values(rng, 200, 16, 64, 10), keys,
                Redaction.Variants(RandomString(rng, 5, Word)).ToDictionary(v => v, _ => "[REDACTED: short]", StringComparer.Ordinal))),
        };
        foreach (var (name, matcher) in cases)
        {
            IReadOnlyList<IStreamMatcher> matchers = matcher is null ? [] : [matcher];
            var (logRate, logHeld) = Measure(plaintext, matchers, log);
            var (b64Rate, b64Held) = Measure(plaintext, matchers, base64);
            output.WriteLine($"{name}: MaxMatchLength {(matcher?.MaxMatchLength.ToString() ?? "-")}; " +
                             $"log {logRate:0.00} Mchars/s (mean held {logHeld:0.0}); base64 {b64Rate:0.00} Mchars/s (mean held {b64Held:0.0})");
        }

        // Brief T77 (#528): run's matcher, case A's shape wrapped in RunOutputMatcher, drawn after the cases above so their
        // random numbers are unchanged. Log and base64 text hold no backslash, so they take D6's gate (today's path plus
        // the gate); only the JSON text and the periodic escapes exercise the views, D3's candidates and the state codes.
        var wrapped = RunOutputMatcher.For(Matcher(Values(rng, 200, 16, 64, 10), keys), plaintext);
        // Review r2 (GLM minor 3): the same vault unwrapped on the JSON and periodic texts too, so T77's own share of the
        // cost on escape-dense output is visible (the existing scanner's cost on those texts is in the unwrapped line).
        var unwrapped = Matcher(Values(new Random(20261208), 200, 16, 64, 10), keys);
        var json = JsonText(rng);
        var periodic = PeriodicEscapes();
        var twice = System.Text.Json.JsonSerializer.Serialize(json); // #539
        IReadOnlyList<IStreamMatcher> run = [wrapped];
        foreach (var (textName, block) in new[] { ("log", log), ("base64", base64), ("JSON", json), ("periodic escapes", periodic), ("JSON in JSON", twice), ("YAML", YamlText(rng, escapes: false)), ("folded YAML with escapes", YamlText(rng, escapes: true)) })
        {
            var (rate, held) = Measure(plaintext, run, block);
            output.WriteLine($"T77 run matcher (A wrapped): MaxMatchLength {wrapped.MaxMatchLength}; {textName} {rate:0.00} Mchars/s (mean held {held:0.0})");
        }
        foreach (var (textName, block) in new[] { ("JSON", json), ("periodic escapes", periodic) })
        {
            var (rate, held) = Measure(plaintext, [unwrapped], block);
            output.WriteLine($"T77 baseline (A-shaped vault, unwrapped): {textName} {rate:0.00} Mchars/s (mean held {held:0.0})");
        }
        wrapped.Dispose();
        unwrapped.Dispose();
    }

    /// <summary>Brief T77: about 4 MB of JSON log lines, each message holding \", \n, \/ and a \u00XX escape.</summary>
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

    /// <summary>#671: about 4 MB of YAML, each entry folded once or twice; with escapes and doubled quotes, or none.</summary>
    private static string YamlText(Random rng, bool escapes)
    {
        var sb = new StringBuilder();
        while (sb.Length < 4_000_000)
            sb.Append($"- name: {RandomString(rng, 8, Word)}\n  message: ").Append(escapes ? @"""user \""" : "user ")
              .Append(RandomString(rng, rng.Next(4, 10), Word)).Append(escapes ? @"\"" isn''t" : " isnt").Append(" known to the\n    server and waited ")
              .Append(rng.Next(1, 500)).Append(escapes ? @" ms in caf\xE9" : " ms in cafe").Append(" before the\n    next try\n");
        return sb.ToString();
    }

    /// <summary>
    /// Brief T77: about 4 MB of one JSON escape of the letter A (six characters: a backslash, u, 0, 0, 4, 1) repeated, a
    /// line break every 200 escapes (D3's worst natural case: every window starts inside an escape). Review r1 (GLM I2,
    /// MiMo F1): the escape is built from character codes, so no file tool can decode it into a plain A.
    /// </summary>
    private static string PeriodicEscapes()
    {
        var escape = new string([(char)92, 'u', '0', '0', '4', '1']);
        var line = string.Concat(Enumerable.Repeat(escape, 200)) + "\n";
        var sb = new StringBuilder();
        while (sb.Length < 4_000_000)
            sb.Append(line);
        return sb.ToString();
    }

    /// <summary>Startup for vault B (unlock excluded): today's full decryption vs metadata, keys and the scanner.</summary>
    [OptInPerfFact]
    public void Startup_LoadSecrets_Versus_Metadata()
    {
        using var m = new FleetMachine("perf-startup", SimulatedYubiKeyService.WithKeys(SerialA));
        var key = VaultKey(m, InitRecordVault(m));
        var rng = new Random(2000);
        var now = DateTime.UtcNow;
        var values = Values(rng, 2000, 16, 128, 20);
        Store(m).SaveSecrets(new SecretsDb(values.Index().ToDictionary(x => $"secret-{x.Index:0000}", x => new Secret(x.Item, now, now))), key);

        var full = Stopwatch.StartNew();
        var db = Store(m).LoadSecrets(key, TextWriter.Null);
        full.Stop();
        Assert.Equal(2000, db.Secrets.Count);

        var metadataOnly = Stopwatch.StartNew();
        var metadata = Store(m).LoadMetadata(key, TextWriter.Null);
        using var keys = FingerprintKeys.Derive(key);
        var matcher = FingerprintStreamMatcher.For(metadata, keys);
        metadataOnly.Stop();
        Assert.Equal(2000, metadata.Records.Count);

        output.WriteLine($"startup, 2,000 secrets: LoadSecrets {full.Elapsed.TotalMilliseconds:0} ms; " +
                         $"LoadMetadata + FingerprintKeys + Build {metadataOnly.Elapsed.TotalMilliseconds:0} ms (MaxMatchLength {matcher.MaxMatchLength})");
    }
}
