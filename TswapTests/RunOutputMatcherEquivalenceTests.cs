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
using static TswapTests.RandomText;

namespace TswapTests;

/// <summary>
/// Brief T80 (#686), item 3R: <see cref="RunOutputMatcher"/> with its white-space gate and without it (the test seam), side by
/// side, over seeded cases: vaults of values with white space or without, with <c>'</c> and <c>''</c>, of one line or several,
/// some of them <c>:discarded</c> (now and then the only value of several lines), with long forms of their own and short forms
/// with white space that aren't in the vault; texts that print them raw, folded, in <c>|</c>, <c>&gt;</c> and <c>|2-</c>
/// blocks and in quoted scalars at depths 0 to 12, inside JSON strings once and twice, with LF, CR LF or CR CR LF ends;
/// streamed through <see cref="StreamRedactor"/> in chunks of 1, 2 to 9, 60 to 400 or 4,096 characters, with releases. The
/// same matches in the same order window by window, the same <c>PendingFrom</c> and exceptions, and the same output. No
/// value is of white space only: such a value is the one thing the gate changes (<see cref="WhiteSpaceOnlyValue_ByAFoldAlone_NoLongerMasked"/>).
/// </summary>
public sealed class RunOutputMatcherEquivalenceTests(ITestOutputHelper output)
{
    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    [Fact]
    public void RandomCases_GateOffAndOn_Same()
    {
        var watch = Stopwatch.StartNew();
        var (cases, windows, asked) = RunCases(80_300_000, 3_000);
        output.WriteLine($"{cases} cases, {windows} windows (the gate asked {asked} times), {watch.Elapsed.TotalSeconds:0.0} s");
    }

    /// <summary>Ten times as many from a random first seed, which it prints. Opt-in (<c>TSWAP_PERF=1</c>).</summary>
    [OptInPerfFact]
    [Trait("Category", "Perf")]
    public void RandomCases_Long_GateOffAndOn_Same()
    {
        var first = Random.Shared.Next(1, int.MaxValue - 100_000);
        output.WriteLine($"first seed {first}");
        var watch = Stopwatch.StartNew();
        var (cases, windows, asked) = RunCases(first, 30_000);
        output.WriteLine($"{cases} cases, {windows} windows (the gate asked {asked} times), {watch.Elapsed.TotalSeconds:0.0} s");
    }

    /// <summary>
    /// The one difference, stated: a value of white space only (here one space) that only a fold makes (<c>a</c>, a line break
    /// and a tab, then <c>b</c>, read as one space) is masked without the gate and not with it, when nothing else in the window
    /// opens it. Another value with white space in the vault, printed nowhere, makes the matcher read folds at all. Where that
    /// other value is printed in the same window (the gate opens) it is masked either way; spaces in the raw text are masked
    /// either way, and don't open the gate for the fold.
    /// </summary>
    [Fact]
    public void WhiteSpaceOnlyValue_ByAFoldAlone_NoLongerMasked()
    {
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var vault = new Vault([("blank", " ", false), ("other", "alpha beta gamma", false)], [], []);
        string Out(string text, bool gate) => Drive(vault, keys, text, [text.Length], [], gate).Output;

        const string foldAlone = "\"a\n\tb\"\n";
        Assert.NotEqual(foldAlone, Out(foldAlone, gate: false));
        Assert.Equal(foldAlone, Out(foldAlone, gate: true));

        const string opened = "\"a\n\tb\" alpha\tbeta\tgamma\n";
        Assert.Equal(Out(opened, gate: false), Out(opened, gate: true));
        Assert.DoesNotContain("a\n\tb", Out(opened, gate: true));

        const string raw = "\"a\n\tb\" a b\n";
        Assert.Equal("\"a[REDACTED: blank]b\"[REDACTED: blank]a[REDACTED: blank]b\n", Out(raw, gate: false));
        Assert.Equal("\"a\n\tb\"[REDACTED: blank]a[REDACTED: blank]b\n", Out(raw, gate: true));
    }

    // ── the cases ────────────────────────────────────────────────────────────────────

    private static (int Cases, long Windows, long Asked) RunCases(int firstSeed, int count)
    {
        long windows = 0, asked = 0;
        var failures = new System.Collections.Concurrent.ConcurrentBag<(int Seed, Exception Error)>();
        Parallel.For(0, count, i =>
        {
            try
            {
                var (w, a) = RunCase(firstSeed + i);
                Interlocked.Add(ref windows, w);
                Interlocked.Add(ref asked, a);
            }
            catch (Exception e)
            {
                failures.Add((firstSeed + i, e));
            }
        });
        if (!failures.IsEmpty)
        {
            var first = failures.MinBy(f => f.Seed);
            throw new Xunit.Sdk.XunitException($"{failures.Count} of {count} cases failed; the first, seed {first.Seed}: {first.Error.Message}");
        }
        return (count, windows, asked);
    }

    private static (int Windows, long Asked) RunCase(int seed)
    {
        var rng = new Random(seed);
        using var keys = FingerprintKeys.Derive(RandomString(rng, 32, Word).Select(c => (byte)c).ToArray());
        var vault = MakeVault(rng);
        var text = Text(rng, vault);
        var size = rng.Next(16) switch
        {
            0 => 1,
            < 5 => rng.Next(2, 10),
            < 12 => rng.Next(60, 401),
            _ => 4096,
        };
        if (size == 1 && text.Length > 1500)
            text = text[..1500];
        List<int> chunks = [];
        for (var total = 0; total < text.Length; total += chunks[^1])
            chunks.Add(Math.Min(size, text.Length - total));
        HashSet<int> releases = [.. Enumerable.Range(0, chunks.Count).Where(_ => rng.Next(12) == 0)];
        var off = Drive(vault, keys, text, chunks, releases, gate: false);
        var on = Drive(vault, keys, text, chunks, releases, gate: true);
        var context = $"seed {seed} ({vault.Values.Count} values, chunk {size}, {releases.Count} releases, {text.Length} characters)";
        for (var i = 0; i < Math.Min(off.Log.Count, on.Log.Count); i++)
            Assert.True(off.Log[i] == on.Log[i], $"{context}, call {i}: gate on {Short(on.Log[i])}, gate off {Short(off.Log[i])}");
        Assert.True(off.Log.Count == on.Log.Count, $"{context}: {on.Log.Count} calls with the gate, {off.Log.Count} without");
        Assert.True(off.Output == on.Output, $"{context}: the output differs");
        return (off.Log.Count, on.Asked);
    }

    private static string Short(string entry) => entry.Length > 300 ? entry[..300] + "…" : entry;

    /// <summary>
    /// <paramref name="text"/> through a redactor with the matcher (gate on or off), chunk by chunk, a release after the chunks
    /// in <paramref name="releases"/>: every call to the matcher with what it returned (or threw), and the output.
    /// </summary>
    private static (List<string> Log, string Output, long Asked) Drive(Vault vault, FingerprintKeys keys, string text, List<int> chunks,
        HashSet<int> releases, bool gate)
    {
        var records = vault.Values.Where(v => !v.Discarded).Select(v => new RecordMetadata(RandomNumberGenerator.GetBytes(32), Stamp.Zero,
            RecordType.Value, Stamp.Zero, v.Name, 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(v.Value), keys), null, null, [])).ToList();
        var extra = vault.Values.Where(v => v.Discarded)
            .Select(v => ($"{v.Name}:discarded", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(v.Value), keys))).ToList();
        var raw = FingerprintStreamMatcher.For(new VaultMetadata(records, 0, 0, []), keys, vault.ShortForms, extra);
        using var matcher = RunOutputMatcher.For(raw, vault.LongForms, whiteSpaceGate: gate);
        var recorder = new Recorder(matcher);
        var redactor = new StreamRedactor([], [recorder]);
        var printed = new StringBuilder();
        var at = 0;
        try
        {
            for (var i = 0; i < chunks.Count; i++)
            {
                printed.Append(redactor.ProcessChunk(text.Substring(at, chunks[i])));
                at += chunks[i];
                if (releases.Contains(i))
                    printed.Append(redactor.Release());
            }
            printed.Append(redactor.Flush());
        }
        catch (InvalidOperationException e)
        {
            recorder.Log.Add("stopped: " + e.Message);
        }
        return (recorder.Log, printed.ToString(), matcher.GateAsked);
    }

    /// <summary>The matcher as the redactor sees it, every call written down.</summary>
    private sealed class Recorder(RunOutputMatcher matcher) : IStreamMatcher
    {
        public readonly List<string> Log = [];
        private readonly List<StreamMatch> _found = [];

        public int MaxMatchLength => matcher.MaxMatchLength;

        public void FindMatches(ReadOnlySpan<char> window, ICollection<StreamMatch> matches)
        {
            _found.Clear();
            try
            {
                matcher.FindMatches(window, _found);
            }
            catch (Exception e)
            {
                Log.Add($"find {window.Length}: throws {e.Message}");
                throw;
            }
            Log.Add($"find {window.Length}: " + string.Join(" ", _found.Select(m => $"{m.Start}+{m.Length}={m.Replacement}")));
            foreach (var m in _found)
                matches.Add(m);
        }

        public int PendingFrom(ReadOnlySpan<char> window)
        {
            try
            {
                var pending = matcher.PendingFrom(window);
                Log.Add($"pending {window.Length}: {pending}");
                return pending;
            }
            catch (Exception e)
            {
                Log.Add($"pending {window.Length}: throws {e.Message}");
                throw;
            }
        }
    }

    // ── vaults ───────────────────────────────────────────────────────────────────────

    private sealed record Vault(List<(string Name, string Value, bool Discarded)> Values, List<StreamReplacement> LongForms,
        Dictionary<string, string> ShortForms);

    /// <summary>
    /// One to six values (a third of them <c>:discarded</c> now and then, and sometimes the only one of several lines is), long
    /// forms (some of the values' own, some with white space not in the vault), and short forms with white space not in it.
    /// </summary>
    private static Vault MakeVault(Random rng)
    {
        List<(string, string, bool)> values = [];
        var count = rng.Next(1, 7);
        var discardMulti = rng.Next(4) == 0;
        for (var i = 0; i < count; i++)
        {
            var value = Value(rng);
            var multi = value.AsSpan().ContainsAny('\r', '\n');
            values.Add(($"v{i}", value, discardMulti ? multi : rng.Next(3) == 0));
        }
        if (discardMulti && !values.Any(v => v.Item3))
            values.Add(("only", Words(rng, 2, "\n") + "\n" + Words(rng, 2, " "), true));
        List<StreamReplacement> longForms = [];
        for (var i = rng.Next(3); i > 0; i--)
        {
            var find = rng.Next(2) == 0 ? values[rng.Next(values.Count)].Item2 : Words(rng, rng.Next(2, 4), rng.Next(2) == 0 ? " " : "\n");
            if (find.Length >= 8 && find.AsSpan().ContainsAnyExcept(" \t\r\n"))
                longForms.Add(new StreamReplacement(find, $"[LONG {i}]"));
        }
        Dictionary<string, string> shortForms = [];
        for (var i = rng.Next(3); i > 0; i--)
            shortForms[RandomString(rng, rng.Next(2, 4), "abcxyz") + (rng.Next(2) == 0 ? " " : "\t") + RandomString(rng, rng.Next(2, 4), "abcxyz")] = $"[SHORT {i}]";
        return new Vault(values, longForms, shortForms);
    }

    /// <summary>A value: words, with white space between or around them or none, <c>'</c> and <c>''</c>, one line or several; never of white space only.</summary>
    private static string Value(Random rng)
    {
        var value = rng.Next(15) switch
        {
            0 => RandomString(rng, rng.Next(4, 24), Word + "-_.!@#%"),
            1 => Words(rng, rng.Next(2, 5), " "),
            2 => Words(rng, rng.Next(2, 4), "\n"),
            3 => Words(rng, rng.Next(2, 4), "\r\n"),
            4 => Words(rng, 2, "\t") + "\n" + Words(rng, 2, "\t"),
            5 => " " + Words(rng, rng.Next(1, 3), "\n  "),
            6 => Words(rng, rng.Next(1, 3), " ") + "\n",
            7 => "\n\n" + Words(rng, 2, " "),
            8 => Words(rng, 1, "") + "'" + Words(rng, 1, ""),
            9 => Words(rng, 1, "") + "''" + Words(rng, 1, "") + " " + Words(rng, 1, ""),
            10 => "it's " + Words(rng, 1, "") + "\n" + Words(rng, 1, ""),
            11 => "café " + Words(rng, 1, ""),
            12 => MultiLine(rng, rng.Next(120, 500)),
            13 => Words(rng, 1, "") + "''" + Words(rng, 1, ""),
            _ => Words(rng, rng.Next(2, 4), new[] { " ", "  ", "\t", " \n" }[rng.Next(4)]),
        };
        return value.AsSpan().ContainsAnyExcept(" \t\r\n") ? value : value + "x";
    }

    private static string Words(Random rng, int count, string between) =>
        string.Join(between, Enumerable.Range(0, count).Select(_ => RandomString(rng, rng.Next(3, 10), Word)));

    private static string MultiLine(Random rng, int length)
    {
        var sb = new StringBuilder("-----BEGIN KEY-----\n");
        while (sb.Length < length - 18)
            sb.Append(RandomString(rng, Math.Min(48, length - 18 - sb.Length), Base64Alphabet)).Append('\n');
        return sb.Append("-----END KEY-----").ToString();
    }

    // ── texts ────────────────────────────────────────────────────────────────────────

    /// <summary>YAML and log lines at depths 0 to 12 with the values and forms printed in them, in one line ending.</summary>
    private static string Text(Random rng, Vault vault)
    {
        List<string> printable = [.. vault.Values.Select(v => v.Value), .. vault.LongForms.Select(f => f.Find), .. vault.ShortForms.Keys];
        var sb = new StringBuilder();
        var plants = rng.Next(1, 6);
        while (sb.Length < 2500)
        {
            var depth = rng.Next(13);
            var indent = new string(' ', 2 * depth);
            for (var i = rng.Next(0, 4); i > 0; i--)
                sb.Append(Filler(rng, indent)).Append('\n');
            if (plants-- <= 0)
                break;
            sb.Append(Printed(rng, printable[rng.Next(printable.Count)], indent)).Append('\n');
        }
        var text = sb.ToString();
        return rng.Next(3) switch
        {
            0 => text,
            1 => text.Replace("\n", "\r\n"),
            _ => text.Replace("\n", "\r\r\n"),
        };
    }

    private static string Filler(Random rng, string indent) => rng.Next(5) switch
    {
        0 => indent + RandomString(rng, rng.Next(2, 8), "abcdefgh") + ":",
        1 => indent + "- " + RandomString(rng, rng.Next(2, 8), "abcdefgh") + ": " + Words(rng, rng.Next(1, 3), " "),
        2 => indent + "INFO request " + Words(rng, rng.Next(1, 4), " ") + " done",
        3 => indent + "script: |\n" + indent + "  run " + Words(rng, 2, " ") + "\n" + indent + "    --flag " + Words(rng, 1, ""),
        _ => indent + RandomString(rng, rng.Next(2, 8), "abcdefgh") + ": " + Words(rng, rng.Next(1, 3), " "),
    };

    /// <summary>A value printed as YAML or JSON prints it at <paramref name="indent"/>.</summary>
    private static string Printed(Random rng, string value, string indent)
    {
        var inner = indent + "  ";
        string Lines(string v, string at) => string.Join("\n", v.Replace("\r\n", "\n").Split('\n').Select(l => at + l));
        return rng.Next(10) switch
        {
            0 => indent + "x: " + value,
            1 => indent + "k: " + Fold(rng, value, inner),
            2 => indent + "k: |" + (value.EndsWith('\n') ? "" : "-") + "\n" + Lines(value.TrimEnd('\n'), inner),
            3 => indent + "k: >-\n" + inner + Fold(rng, value, inner),
            4 => indent + "k: |2-\n" + Lines(value, inner),
            5 => indent + "k: '" + Fold(rng, value.Replace("'", "''"), inner) + "'",
            6 => indent + "k: \"" + Json(value) + "\"",
            7 => indent + "{\"msg\":\"" + Json(value) + "\"}",
            8 => indent + "{\"log\":\"" + Json("{\"msg\":\"" + Json(value) + "\"}") + "\"}",
            _ => indent + "- " + value,
        };
    }

    /// <summary>A scalar folded over lines: some spaces a line break and the indentation, each line break a blank line.</summary>
    private static string Fold(Random rng, string value, string inner)
    {
        var sb = new StringBuilder();
        foreach (var c in value.Replace("\r\n", "\n"))
        {
            if (c == ' ' && rng.Next(2) == 0)
                sb.Append('\n').Append(inner);
            else if (c == '\n')
                sb.Append("\n\n").Append(inner);
            else
                sb.Append(c);
        }
        return sb.ToString();
    }

    private static string Json(string value)
    {
        var sb = new StringBuilder();
        foreach (var c in value)
            sb.Append(c switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                _ => c.ToString(),
            });
        return sb.ToString();
    }
}
