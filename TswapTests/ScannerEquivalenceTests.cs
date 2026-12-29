using System.Diagnostics;
using System.Text;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;
using Xunit.Abstractions;
using static TswapTests.RandomText;
using ReferenceScanState = TswapTests.ReferenceFingerprintScanner.ScanState;
using ScanState = TswapCore.Fingerprints.FingerprintScanner.ScanState;

namespace TswapTests;

/// <summary>
/// Brief T79 (#686), item 1: <see cref="FingerprintScanner"/> against <see cref="ReferenceFingerprintScanner"/>, the scanner
/// before T79. For seeded random vaults and texts, scanned whole without a state and then as a stream with one
/// <c>ScanState</c> per scanner, both give the same hits in the same order, the same <c>PendingFrom</c> (with and without a
/// state), the same <c>MaxRawLength</c> and <c>HasValuesWithWhitespace</c>, and the same <c>WalkedFrom</c>. A missed hit
/// prints a password, so this is the acceptance test of every speed change. Each failure names the case's seed.
/// </summary>
public sealed class ScannerEquivalenceTests(ITestOutputHelper output)
{
    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Punctuation = "!#$%&()*,.:;<>?@[]^{|}~-_+/=";
    private const string Base64Alphabet = Word + "+/";
    private const string TwoLetters = "ab";
    private static readonly string[] Breaks = ["\n", "\r\n", "\r", "\r\r\n"];

    /// <summary>
    /// The unit suite's cases: at least 6,000, from a fixed first seed; with the scanner's vector loop (brief T79 item 3,
    /// step 4; where the processor has AVX2) and with its scalar loop only.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RandomCases_SameAsReference(bool vectors)
    {
        var watch = Stopwatch.StartNew();
        var (cases, windows) = RunCases(firstSeed: 79_000_000, count: 6_000, vectors);
        output.WriteLine($"{cases} cases, {windows} windows, {watch.Elapsed.TotalSeconds:0.0} s");
    }

    /// <summary>Ten times as many from a random first seed, which it prints. Opt-in (<c>TSWAP_PERF=1</c>).</summary>
    [OptInPerfFact]
    [Trait("Category", "Perf")]
    public void RandomCases_Long_SameAsReference()
    {
        var first = Random.Shared.Next(1, int.MaxValue - 100_000);
        output.WriteLine($"first seed {first}");
        foreach (var vectors in new[] { true, false })
        {
            var watch = Stopwatch.StartNew();
            var (cases, windows) = RunCases(first, count: 60_000, vectors);
            output.WriteLine($"vectors {vectors}: {cases} cases, {windows} windows, {watch.Elapsed.TotalSeconds:0.0} s");
        }
    }

    /// <summary>
    /// A fixed row: a value whose printed form ends at the window's last character, for every class (whitespace-free,
    /// base64, base64url, free, folded, whitespace-only and short), on every path: whole and streamed at every chunk size.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ValueEndingAtWindowEnd_SameOnEveryPath(bool vectors)
    {
        var rng = new Random(7901);
        foreach (var mode in new[] { ShortValueMatching.Anywhere, ShortValueMatching.WholeToken })
        {
            foreach (var value in FixedValues(rng))
            {
                using var keys = Keys(rng);
                var sets = new List<(string, bool, FingerprintSet)> { ("v", false, Set(value, keys)) };
                var (scanner, reference) = (FingerprintScanner.Build(sets, keys, mode, vectors), ReferenceFingerprintScanner.Build(sets, keys, mode));
                foreach (var (_, form) in SecretVariants.For(value).Concat(value.Contains('\n') ? [(VariantKind.Plain, value.Replace("\n", "\r\n"))] : []))
                {
                    var text = "log line 42 " + form;
                    var context = $"fixed row: ends at the window's end, {mode}, value {Escape(value)}, form {Escape(form)}";
                    var whole = CompareWhole(scanner, reference, text, context);
                    Assert.True(whole.Exists(h => h.Start + h.Length == text.Length), $"{context}: no hit ends at the window's end");
                    foreach (var chunk in EveryChunkSize)
                        CompareStream(scanner, reference, text, chunk, back: null, new(), new(), context + $", chunk {chunk}");
                }
            }
        }
    }

    /// <summary>
    /// A fixed row: a run (of whitespace-free characters, or of base64 or base64url ones inside a longer whitespace-free
    /// run) exactly a stored length long, one shorter and one longer, on every path.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RunOfStoredLength_MinusOneAndPlusOne_SameOnEveryPath(bool vectors)
    {
        var rng = new Random(7902);
        foreach (var mode in new[] { ShortValueMatching.Anywhere, ShortValueMatching.WholeToken })
        {
            for (var round = 0; round < 6; round++)
            {
                using var keys = Keys(rng);
                // A value whose base64 and base64url forms differ from it and from each other (bytes over 0x3E give + and /).
                var value = RandomString(rng, rng.Next(round < 2 ? 3 : 9, 40), Word + "~?>") + "~?>";
                var sets = new List<(string, bool, FingerprintSet)> { ("v", false, Set(value, keys)) };
                var (scanner, reference) = (FingerprintScanner.Build(sets, keys, mode, vectors), ReferenceFingerprintScanner.Build(sets, keys, mode));
                foreach (var (kind, form) in SecretVariants.For(value))
                {
                    var outside = kind.BaseKind() == VariantKind.Plain ? " " : "!";
                    string[] runs = [form, form[..^1], form[1..], form + "x", "x" + form];
                    foreach (var run in runs)
                    {
                        var text = $"head {outside}{run}{outside} tail";
                        var context = $"fixed row: run of {run.Length} for a stored {form.Length} ({kind}), {mode}, value {Escape(value)}";
                        var whole = CompareWhole(scanner, reference, text, context);
                        if (mode == ShortValueMatching.Anywhere && run == form)
                            Assert.True(whole.Exists(h => h.Length == form.Length), $"{context}: the exact run isn't found");
                        foreach (var chunk in EveryChunkSize)
                            CompareStream(scanner, reference, text, chunk, back: null, new(), new(), context + $", chunk {chunk}");
                    }
                }
            }
        }
    }

    private static readonly int[] EveryChunkSize = [1, 2, 3, 5, 9, 60, 401, 4096];

    private static IEnumerable<string> FixedValues(Random rng)
    {
        yield return RandomString(rng, 24, Word + Punctuation);
        yield return RandomString(rng, 5, Word);
        yield return RandomString(rng, 30, Base64Alphabet) + "~>?";
        yield return "first line\nsecond " + RandomString(rng, 10, Word);
        yield return "a b\r\nc\td " + RandomString(rng, 6, Word);
        yield return " \t ";
        yield return "\n\n";
        yield return "caf\u00e9 " + RandomString(rng, 6, Word);
        yield return "x\uD83D\uDE00" + RandomString(rng, 8, Word);
    }

    // ── the random cases ─────────────────────────────────────────────────────────────

    /// <summary>
    /// Runs the cases of seeds <paramref name="firstSeed"/> on, spread over the processors (each case depends on its seed
    /// only); on a failure, reports the lowest failing seed's.
    /// </summary>
    private static (int Cases, long Windows) RunCases(int firstSeed, int count, bool vectors)
    {
        long windows = 0;
        var failures = new System.Collections.Concurrent.ConcurrentBag<(int Seed, Exception Error)>();
        Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount }, i =>
        {
            try
            {
                Interlocked.Add(ref windows, RunCase(firstSeed + i, vectors));
            }
            catch (Exception e)
            {
                failures.Add((firstSeed + i, e));
            }
        });
        if (!failures.IsEmpty)
        {
            var (seed, error) = failures.MinBy(f => f.Seed);
            Assert.Fail($"{failures.Count} of {count} cases failed; the first, seed {seed}: {error.Message}\n{error.StackTrace}");
        }
        return (count, windows);
    }

    /// <summary>One case: its vault, mode and text from <paramref name="seed"/>; returns the number of windows compared.</summary>
    private static int RunCase(int seed, bool vectors)
    {
        var rng = new Random(seed);
        using var keys = Keys(rng);
        var style = (Style)rng.Next(4);
        var (sets, values) = Vault(rng, keys, style);
        var mode = rng.Next(2) == 0 ? ShortValueMatching.Anywhere : ShortValueMatching.WholeToken;
        var scanner = FingerprintScanner.Build(sets, keys, mode, vectors);
        var reference = ReferenceFingerprintScanner.Build(sets, keys, mode);
        var context = $"seed {seed} ({style}, {mode}, {values.Count} value versions{(vectors ? "" : ", scalar only")})";
        Assert.True(scanner.MaxRawLength == reference.MaxRawLength, $"{context}: MaxRawLength {scanner.MaxRawLength}, reference {reference.MaxRawLength}");
        Assert.True(scanner.HasValuesWithWhitespace == reference.HasValuesWithWhitespace, $"{context}: HasValuesWithWhitespace differs");

        var text = Text(rng, style, values);
        CompareWhole(scanner, reference, text, context);
        var chunk = ChunkSize(rng, text.Length);
        int? back = rng.Next(4) == 0 ? rng.Next() : null;
        ScanState state = new();
        ReferenceScanState referenceState = new();
        var windows = 1;
        if (rng.Next(8) == 0)
        {
            var other = Text(rng, style, values);
            windows += CompareStream(scanner, reference, other, ChunkSize(rng, other.Length), back, state, referenceState, context + ", the other text");
        }
        windows += CompareStream(scanner, reference, text, chunk, back, state, referenceState, context + $", chunk {chunk}{(back is null ? "" : ", further back")}");
        return windows;
    }

    /// <summary>A chunk size of one of the four kinds; 1 only on texts up to 300 characters, 2 to 9 up to 1,000.</summary>
    private static int ChunkSize(Random rng, int length) =>
        rng.Next(4) switch
        {
            0 when length <= 300 => 1,
            0 or 1 when length <= 1_000 => rng.Next(2, 10),
            0 or 1 or 2 => rng.Next(60, 401),
            _ => 4096,
        };

    private static List<FingerprintHit> CompareWhole(FingerprintScanner scanner, ReferenceFingerprintScanner reference, string text, string context)
    {
        List<FingerprintHit> hits = [], expected = [];
        scanner.Scan(text, hits);
        reference.Scan(text, expected);
        AssertSameHits(expected, hits, text, context + ", whole text");
        var (pending, expectedPending) = (scanner.PendingFrom(text), reference.PendingFrom(text));
        Assert.True(pending == expectedPending, $"{context}, whole text: PendingFrom {pending}, reference {expectedPending}");
        return hits;
    }

    /// <summary>
    /// <paramref name="text"/> as a stream of <paramref name="chunk"/>-character chunks: each window is the held end of the
    /// last plus the next chunk, starting where <c>PendingFrom</c> said or, with <paramref name="back"/>, further back (told
    /// through <c>ExpectFrom</c>). Returns the number of windows.
    /// </summary>
    private static int CompareStream(FingerprintScanner scanner, ReferenceFingerprintScanner reference, string text, int chunk, int? back,
        ScanState state, ReferenceScanState referenceState, string context)
    {
        var backRng = back is { } seed ? new Random(seed) : null;
        var window = "";
        var windows = 0;
        for (var consumed = 0; consumed < text.Length;)
        {
            var take = Math.Min(chunk, text.Length - consumed);
            window += text.Substring(consumed, take);
            consumed += take;
            windows++;
            var where = $"{context}, window {windows} (ends at {consumed})";

            List<FingerprintHit> hits = [], expected = [];
            scanner.Scan(window, hits, state);
            reference.Scan(window, expected, referenceState);
            AssertSameHits(expected, hits, window, where);
            Assert.True(state.WalkedFrom == referenceState.WalkedFrom, $"{where}: WalkedFrom {state.WalkedFrom}, reference {referenceState.WalkedFrom}");

            var pending = scanner.PendingFrom(window, state);
            var expectedPending = reference.PendingFrom(window, referenceState);
            Assert.True(pending == expectedPending, $"{where}: PendingFrom {pending}, reference {expectedPending}");
            var stateless = scanner.PendingFrom(window);
            Assert.True(stateless == pending, $"{where}: PendingFrom without a state {stateless}, with one {pending}");

            var start = pending;
            if (backRng is not null && pending > 0)
            {
                start = backRng.Next(0, pending + 1);
                state.ExpectFrom(start);
                referenceState.ExpectFrom(start);
            }
            window = window[start..];
        }
        return windows;
    }

    private static void AssertSameHits(List<FingerprintHit> expected, List<FingerprintHit> actual, string window, string context)
    {
        if (expected.SequenceEqual(actual))
            return;
        Assert.Fail($"{context}: hits differ in a window of {window.Length} characters.\n" +
                    $"reference: {string.Join("; ", expected.Select(Describe))}\nscanner:   {string.Join("; ", actual.Select(Describe))}");

        static string Describe(FingerprintHit h) => $"{h.Name}{(h.IsPrevious ? ":previous" : "")} {h.Kind} at {h.Start} len {h.Length}";
    }

    // ── vaults ───────────────────────────────────────────────────────────────────────

    private enum Style { LogWords, LongRuns, WhitespaceHeavy, TwoLetters }

    /// <summary>1 to 40 value versions of every kind the brief names, and now and then an entry of an unknown kind.</summary>
    private static (List<(string Name, bool IsPrevious, FingerprintSet Set)> Sets, List<string> Values) Vault(Random rng, FingerprintKeys keys, Style style)
    {
        List<(string, bool, FingerprintSet)> sets = [];
        List<string> values = [];
        var target = rng.Next(1, 41);
        // Most cases are small, so that many fit in the suite's time; a few are large.
        if (rng.Next(3) != 0)
            target = Math.Min(target, rng.Next(1, 9));
        for (var n = 0; values.Count < target; n++)
        {
            var name = $"secret-{n:00}";
            var value = Related(rng, values, style) ?? Value(rng, style);
            Add(name, false, value);
            if (values.Count < target && rng.Next(3) == 0)
                Add(name, true, rng.Next(4) == 0 ? value : Value(rng, style));
            // Two names with one value.
            if (values.Count < target && rng.Next(10) == 0)
                Add($"twin-{n:00}", false, value);
        }
        // An entry of a kind this build doesn't know, made as MaxRawLength_UnknownKind_AllowsFoldSlack makes it.
        if (rng.Next(10) == 0)
        {
            var value = Value(rng, style);
            var plain = Set(value, keys).Entries[0];
            sets.Add(("unknown-kind", false, new FingerprintSet(SecretVariants.CurrentSetVersion, [plain with { Kind = (VariantKind)200 }])));
            values.Add(value);
        }
        return (sets, values);

        void Add(string name, bool isPrevious, string value)
        {
            sets.Add((name, isPrevious, Set(value, keys)));
            values.Add(value);
        }
    }

    /// <summary>Now and then a value made of another: a prefix, a suffix, its middle, or one that starts with its end.</summary>
    private static string? Related(Random rng, List<string> values, Style style)
    {
        if (values.Count == 0 || rng.Next(4) != 0)
            return null;
        var other = values[rng.Next(values.Count)];
        if (other.Length < 3)
            return null;
        var cut = rng.Next(1, other.Length);
        return rng.Next(4) switch
        {
            0 => other[..cut],
            1 => other[cut..],
            2 => other[(cut / 2)..cut],
            _ => other[cut..] + Value(rng, style),
        };
    }

    private static string Value(Random rng, Style style)
    {
        switch (rng.Next(12))
        {
            case 0: return RandomString(rng, rng.Next(1, 71), Word + Punctuation);
            case 1: return RandomString(rng, rng.Next(1, 8), Word);
            case 2: return string.Join(rng.Next(2) == 0 ? " " : "\t", Enumerable.Range(0, rng.Next(2, 5)).Select(_ => RandomString(rng, rng.Next(1, 10), Word + Punctuation)));
            case 3:
            {
                var newline = Breaks[rng.Next(3)];
                return string.Join(newline, Enumerable.Range(0, rng.Next(2, 5)).Select(_ => RandomString(rng, rng.Next(1, 16), Word + " ")));
            }
            case 4:
                if (rng.Next(3) != 0) goto case 0;
                return Pem(rng, rng.Next(1500, 3501));
            case 5: return RandomString(rng, rng.Next(1, 7), " \t\r\n");
            case 6:
            {
                var accented = rng.Next(3) switch { 0 => "\u00e9", 1 => "\u00f1", _ => "\u00c5" };
                var spelled = rng.Next(2) == 0 ? accented.Normalize(NormalizationForm.FormC) : accented.Normalize(NormalizationForm.FormD);
                return RandomString(rng, rng.Next(0, 10), Word) + spelled + (rng.Next(3) == 0 ? " " : "") + RandomString(rng, rng.Next(1, 10), Word);
            }
            case 7:
            {
                var pair = rng.Next(2) == 0 ? "\uD83D\uDE00" : "\uD835\uDD38";
                return RandomString(rng, rng.Next(0, 8), Word) + pair + RandomString(rng, rng.Next(0, 8), Word);
            }
            case 8: return RandomString(rng, rng.Next(1, 50), Base64Alphabet);
            default:
                return style == Style.TwoLetters
                    ? RandomString(rng, rng.Next(3, 30), TwoLetters + (rng.Next(3) == 0 ? " " : ""))
                    : RandomString(rng, rng.Next(8, 40), Word);
        }
    }

    private static string Pem(Random rng, int length)
    {
        var newline = Breaks[rng.Next(2)];
        var sb = new StringBuilder("-----BEGIN PRIVATE KEY-----").Append(newline);
        while (sb.Length < length - 26)
            sb.Append(RandomString(rng, Math.Min(64, length - 26 - sb.Length), Base64Alphabet)).Append(newline);
        return sb.Append("-----END PRIVATE KEY-----").ToString();
    }

    // ── texts ────────────────────────────────────────────────────────────────────────

    /// <summary>Filler of one style with value forms planted: plain, base64, base64url, stripped, re-broken, cut, doubled, overlapping.</summary>
    private static string Text(Random rng, Style style, List<string> values)
    {
        var sb = new StringBuilder();
        var plants = rng.Next(0, 7);
        for (var i = 0; i <= plants; i++)
        {
            sb.Append(Filler(rng, style));
            // Texts stay below about 10,000 characters, so that the suite's cases fit in its time.
            if (i == plants || values.Count == 0 || sb.Length > 6_000)
                break;
            var value = values[rng.Next(values.Count)];
            var form = Form(rng, value);
            switch (rng.Next(8))
            {
                case 0: sb.Append(form.Length > 1 ? form[..^1] : form); break; // cut one character short
                case 1: sb.Append(form).Append(form); break; // doubled
                case 2:
                {
                    // Overlapping: the next form starts inside this one.
                    var next = Form(rng, values[rng.Next(values.Count)]);
                    sb.Append(form);
                    sb.Length -= Math.Min(sb.Length, rng.Next(1, Math.Max(2, Math.Min(form.Length, next.Length))));
                    sb.Append(next);
                    break;
                }
                case 3:
                {
                    // A value that starts with another's end, planted over it.
                    var other = values[rng.Next(values.Count)];
                    var shared = Enumerable.Range(1, Math.Min(form.Length, other.Length)).LastOrDefault(k => other.StartsWith(form[^k..], StringComparison.Ordinal));
                    sb.Append(form).Append(other.AsSpan(shared));
                    break;
                }
                default: sb.Append(form); break;
            }
        }
        // Now and then the text ends in a value.
        if (values.Count > 0 && rng.Next(6) == 0)
            sb.Append(Form(rng, values[rng.Next(values.Count)]));
        return sb.ToString();
    }

    private static string Form(Random rng, string value)
    {
        switch (rng.Next(9))
        {
            case 0: return Convert.ToBase64String(Encoding.UTF8.GetBytes(value));
            case 1: return Convert.ToBase64String(Encoding.UTF8.GetBytes(value)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            case 2: return string.Concat(value.Where(c => !SecretVariants.IsStrippedWhitespace(c)));
            case 3:
            case 4:
            {
                // Every line break written in one style: \n, \r\n, \r, or \r\r\n (a \r\n through a PTY).
                var newline = Breaks[rng.Next(Breaks.Length)];
                return value.Replace("\r\n", "\n").Replace('\r', '\n').Replace("\n", newline);
            }
            case 5:
                // A value cut inside a surrogate pair (Related) holds a lone surrogate, which can't be normalised.
                var normalisation = rng.Next(2) == 0 ? NormalizationForm.FormC : NormalizationForm.FormD;
                return UnicodeText.FindLoneSurrogate(value) is null ? value.Normalize(normalisation) : value;
            default: return value;
        }
    }

    private static string Filler(Random rng, Style style)
    {
        var sb = new StringBuilder();
        switch (style)
        {
            case Style.LogWords:
            {
                string[] words = ["INFO", "WARN", "request", "id=", "path=/api/v1/items", "200", "ms", "user", "a", "+/=", "-_"];
                for (var n = rng.Next(0, 20); n > 0; n--)
                    sb.Append(words[rng.Next(words.Length)]).Append(rng.Next(8) == 0 ? Breaks[rng.Next(Breaks.Length)] : " ");
                break;
            }
            case Style.LongRuns:
                sb.Append(RandomString(rng, rng.Next(0, rng.Next(4) == 0 ? 6_001 : 400), rng.Next(2) == 0 ? Base64Alphabet : Word + Punctuation));
                sb.Append(rng.Next(3) == 0 ? Breaks[rng.Next(Breaks.Length)] : " ");
                break;
            case Style.WhitespaceHeavy:
                for (var n = rng.Next(0, 30); n > 0; n--)
                    sb.Append(rng.Next(3) == 0 ? RandomString(rng, rng.Next(1, 4), Word) : RandomString(rng, rng.Next(1, 5), " \t\r\n"));
                break;
            default:
                sb.Append(RandomString(rng, rng.Next(0, 200), TwoLetters + (rng.Next(2) == 0 ? " " : "")));
                break;
        }
        return sb.ToString();
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────

    /// <summary>Keys from the case's own random numbers, so a seed repeats the case exactly (hash collisions included).</summary>
    private static FingerprintKeys Keys(Random rng)
    {
        var bytes = new byte[32];
        rng.NextBytes(bytes);
        return FingerprintKeys.Derive(bytes);
    }

    private static FingerprintSet Set(string value, FingerprintKeys keys) => Fingerprinter.Compute(Encoding.UTF8.GetBytes(value), keys);

    private static string Escape(string text) =>
        text.Length > 60 ? $"({text.Length} characters)" : text.Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t");
}
