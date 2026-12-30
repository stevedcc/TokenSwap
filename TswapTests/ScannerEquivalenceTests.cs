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
    private static (int Cases, long Windows) RunCases(int firstSeed, int count, bool vectors, bool extended = false)
    {
        long windows = 0;
        var failures = new System.Collections.Concurrent.ConcurrentBag<(int Seed, Exception Error)>();
        Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount }, i =>
        {
            try
            {
                Interlocked.Add(ref windows, RunCase(firstSeed + i, vectors, extended));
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
    private static int RunCase(int seed, bool vectors, bool extended = false)
    {
        var rng = new Random(seed);
        using var keys = Keys(rng);
        var style = (Style)rng.Next(4);
        var (sets, values) = Vault(rng, keys, style, extended);
        var mode = rng.Next(2) == 0 ? ShortValueMatching.Anywhere : ShortValueMatching.WholeToken;
        var scanner = FingerprintScanner.Build(sets, keys, mode, vectors);
        var reference = ReferenceFingerprintScanner.Build(sets, keys, mode);
        var context = $"seed {seed} ({style}, {mode}, {values.Count} value versions{(vectors ? "" : ", scalar only")}{(extended ? ", T80's values" : "")})";
        Assert.True(scanner.MaxRawLength == reference.MaxRawLength, $"{context}: MaxRawLength {scanner.MaxRawLength}, reference {reference.MaxRawLength}");
        Assert.True(scanner.HasValuesWithWhitespace == reference.HasValuesWithWhitespace, $"{context}: HasValuesWithWhitespace differs");

        var text = Text(rng, style, values, extended);
        CompareWhole(scanner, reference, text, context);
        var chunk = ChunkSize(rng, text.Length);
        int? back = rng.Next(4) == 0 ? rng.Next() : null;
        ScanState state = new();
        ReferenceScanState referenceState = new();
        var windows = 1;
        if (rng.Next(8) == 0)
        {
            var other = Text(rng, style, values, extended);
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
    private static (List<(string Name, bool IsPrevious, FingerprintSet Set)> Sets, List<string> Values) Vault(Random rng, FingerprintKeys keys, Style style,
        bool extended = false)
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
            var value = (extended ? GateRelated(rng, values) : null) ?? Related(rng, values, style) ?? Value(rng, style, extended);
            Add(name, false, value);
            if (values.Count < target && rng.Next(3) == 0)
                Add(name, true, rng.Next(4) == 0 ? value : Value(rng, style, extended));
            // Two names with one value.
            if (values.Count < target && rng.Next(10) == 0)
                Add($"twin-{n:00}", false, value);
        }
        // An entry of a kind this build doesn't know, made as MaxRawLength_UnknownKind_AllowsFoldSlack makes it.
        if (rng.Next(10) == 0)
        {
            var value = Value(rng, style, extended);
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

    private static string Value(Random rng, Style style, bool extended = false)
    {
        // Brief T80: one value in three is one of the gate's shapes.
        if (extended && rng.Next(3) == 0)
            return GateValue(rng, style);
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
    private static string Text(Random rng, Style style, List<string> values, bool extended = false)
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
            var form = Form(rng, value, extended);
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
            sb.Append(Form(rng, values[rng.Next(values.Count)], extended));
        return sb.ToString();
    }

    private static string Form(Random rng, string value, bool extended = false)
    {
        // Brief T80: one form in four with white space put in or left out between characters (a gate match, no hit).
        if (extended && rng.Next(4) == 0)
            return Reshuffled(rng, value);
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

    // ── brief T80: the white-space gate ─────────────────────────────────────────────

    private static readonly string[] WhiteSpaceUnits = [" ", "\t", "\n", "\r", "\r\n"];

    /// <summary>
    /// Brief T80 (#686): the generator with the gate's shapes added (values that begin or end in white space of every kind,
    /// forms with white space put in or left out, values whose stripped forms are equal or hold one another): <c>Scan</c> the
    /// same as the reference.
    /// </summary>
    [Fact]
    public void RandomGateCases_SameAsReference()
    {
        var watch = Stopwatch.StartNew();
        var (cases, windows) = RunCases(firstSeed: 80_000_000, count: 3_000, vectors: true, extended: true);
        output.WriteLine($"{cases} cases, {windows} windows, {watch.Elapsed.TotalSeconds:0.0} s");
    }

    /// <summary>Ten times as many of the gate's cases from a random first seed, which it prints. Opt-in (<c>TSWAP_PERF=1</c>).</summary>
    [OptInPerfFact]
    [Trait("Category", "Perf")]
    public void RandomGateCases_Long_SameAsReference()
    {
        var first = Random.Shared.Next(1, int.MaxValue - 100_000);
        output.WriteLine($"first seed {first}");
        foreach (var vectors in new[] { true, false })
        {
            var watch = Stopwatch.StartNew();
            var (cases, windows) = RunCases(first, count: 30_000, vectors, extended: true);
            output.WriteLine($"vectors {vectors}: {cases} cases, {windows} windows, {watch.Elapsed.TotalSeconds:0.0} s");
            watch.Restart();
            var (gateCases, texts, answers) = RunGateCases(first, count: 30_000, vectors);
            output.WriteLine($"vectors {vectors}, MayHold: {gateCases} cases, {texts} texts (No {answers[0]}, Match {answers[1]}, Always {answers[2]}), {watch.Elapsed.TotalSeconds:0.0} s");
        }
    }

    /// <summary>
    /// Brief T80 (#686), item 1R: <see cref="FingerprintScanner.MayHold"/> against a reference that looks with
    /// <c>IndexOf</c> for the stripped text of every spelling of every value with white space (and says
    /// <see cref="WhiteSpaceGate.Always"/> where a set has an entry of an unknown kind), over the gate generator's vaults and
    /// texts, whole and random windows of them, with the vector loop and the scalar one: the same answer every time (a
    /// <see cref="WhiteSpaceGate.Match"/> without the reference's would be a rolling-hash collision; none in these seeds).
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MayHold_RandomGateCases_SameAsReference(bool vectors)
    {
        var watch = Stopwatch.StartNew();
        var (cases, texts, answers) = RunGateCases(firstSeed: 80_100_000, count: 3_000, vectors);
        output.WriteLine($"{cases} cases, {texts} texts (No {answers[0]}, Match {answers[1]}, Always {answers[2]}), {watch.Elapsed.TotalSeconds:0.0} s");
        Assert.All(answers, a => Assert.True(a > 0));
    }

    private static (int Cases, long Texts, long[] Answers) RunGateCases(int firstSeed, int count, bool vectors)
    {
        long texts = 0;
        var answers = new long[3];
        var failures = new System.Collections.Concurrent.ConcurrentBag<(int Seed, Exception Error)>();
        Parallel.For(0, count, i =>
        {
            try
            {
                Interlocked.Add(ref texts, RunGateCase(firstSeed + i, vectors, answers));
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
        return (count, texts, answers);
    }

    /// <summary>One case: a vault and a text of the gate generator; the whole text and ten random windows of it.</summary>
    private static int RunGateCase(int seed, bool vectors, long[] answers)
    {
        var rng = new Random(seed);
        using var keys = Keys(rng);
        var style = (Style)rng.Next(4);
        var (sets, values) = Vault(rng, keys, style, extended: true);
        var scanner = FingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere, vectors);
        var text = Text(rng, style, values, extended: true);
        var buffer = new ulong[rng.Next(0, 3) * 64];
        for (var n = 0; n <= 10; n++)
        {
            var from = n == 0 ? 0 : rng.Next(text.Length + 1);
            var length = n == 0 ? text.Length : rng.Next(text.Length - from + 1);
            var stripped = Stripped(text.Substring(from, length));
            var expected = ReferenceMayHold(sets, values, stripped);
            var answer = scanner.MayHold(stripped, ref buffer);
            Assert.True(expected == answer, $"seed {seed} ({style}{(vectors ? "" : ", scalar only")}), text [{from}, {from + length}): {answer}, reference {expected}");
            Assert.True(Array.TrueForAll(buffer, h => h == 0), $"seed {seed}: prefix hashes left in the buffer");
            Interlocked.Increment(ref answers[(int)answer]);
        }
        return 11;
    }

    /// <summary>The text without CR, LF, space and tab.</summary>
    private static string Stripped(string text) => string.Concat(text.Where(c => !SecretVariants.IsStrippedWhitespace(c)));

    /// <summary>
    /// The reference: <see cref="WhiteSpaceGate.Always"/> when a set has an entry of a kind this build doesn't know; else
    /// <see cref="WhiteSpaceGate.Match"/> when the stripped text of a spelling (as stored, NFC, NFD) of a value with white space
    /// is in <paramref name="stripped"/>; else <see cref="WhiteSpaceGate.No"/>.
    /// </summary>
    private static WhiteSpaceGate ReferenceMayHold(List<(string Name, bool IsPrevious, FingerprintSet Set)> sets, List<string> values, string stripped)
    {
        if (sets.Exists(s => s.Set.Entries.Any(e => !Enum.IsDefined(e.Kind))))
            return WhiteSpaceGate.Always;
        foreach (var stored in values)
        {
            // As the set was computed: from the value's UTF-8 bytes (a lone surrogate becomes U+FFFD).
            var value = Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(stored));
            foreach (var spelling in new[] { value, value.Normalize(NormalizationForm.FormC), value.Normalize(NormalizationForm.FormD) })
            {
                var partner = Stripped(spelling);
                if (partner.Length > 0 && partner.Length < spelling.Length && stripped.Contains(partner, StringComparison.Ordinal))
                    return WhiteSpaceGate.Match;
            }
        }
        return WhiteSpaceGate.No;
    }

    /// <summary>A value of the gate's shapes: white space of every kind at its start or end, one to four units, around a core with white space.</summary>
    private static string GateValue(Random rng, Style style)
    {
        var core = rng.Next(3) switch
        {
            0 => RandomString(rng, rng.Next(1, 8), Word) + Units(rng, 1, 3) + RandomString(rng, rng.Next(1, 12), Word + Punctuation),
            1 => Value(rng, style),
            _ => RandomString(rng, rng.Next(2, 20), style == Style.TwoLetters ? TwoLetters : Word),
        };
        return rng.Next(3) switch
        {
            0 => Units(rng, 1, 4) + core,
            1 => core + Units(rng, 1, 4),
            _ => Units(rng, 1, 4) + core + Units(rng, 1, 4),
        };
    }

    /// <summary>One to four units of white space (<c>\r\n</c> one of them), from <paramref name="min"/> to <paramref name="max"/>.</summary>
    private static string Units(Random rng, int min, int max) =>
        string.Concat(Enumerable.Range(0, rng.Next(min, max + 1)).Select(_ => WhiteSpaceUnits[rng.Next(WhiteSpaceUnits.Length)]));

    /// <summary>
    /// Now and then a value made of another's stripped form: the same with its white space elsewhere (equal stripped forms), or
    /// with white space put inside it (a value with white space inside another's stripped form).
    /// </summary>
    private static string? GateRelated(Random rng, List<string> values)
    {
        if (values.Count == 0 || rng.Next(3) != 0)
            return null;
        var other = values[rng.Next(values.Count)];
        var stripped = string.Concat(other.Where(c => !SecretVariants.IsStrippedWhitespace(c)));
        if (stripped.Length < 2)
            return null;
        var at = rng.Next(1, stripped.Length);
        return rng.Next(2) == 0 ? Reshuffled(rng, other) : stripped[..at] + Units(rng, 1, 2) + stripped[at..];
    }

    /// <summary><paramref name="value"/> with one unit of white space left out, or put in between two characters, or both.</summary>
    private static string Reshuffled(Random rng, string value)
    {
        var sb = new StringBuilder(value);
        var spaces = Enumerable.Range(0, sb.Length).Where(i => SecretVariants.IsStrippedWhitespace(sb[i])).ToList();
        if (spaces.Count > 0 && rng.Next(3) != 0)
            sb.Remove(spaces[rng.Next(spaces.Count)], 1);
        if (sb.Length > 1 && rng.Next(3) != 0)
            sb.Insert(rng.Next(1, sb.Length), WhiteSpaceUnits[rng.Next(WhiteSpaceUnits.Length)]);
        return sb.ToString();
    }

    /// <summary>
    /// Brief T80, item 1's fixed rows: values with white space at the edges of windows, after long white space, and found by
    /// one view only, each whole without a state and streamed with one at chunk sizes 1, 2, 3 and whole: the same hits as the
    /// reference, and every planted value found. An entry of an unknown kind leaves the scanner without a gate.
    /// </summary>
    [Theory]
    [MemberData(nameof(GateRows))]
    public void GateRow_SameAsReference_OnEveryPath(string row)
    {
        var (values, unknown, text, planted) = GateRowOf(row);
        var rng = new Random(8001);
        using var keys = Keys(rng);
        var sets = values.Select((v, i) => ($"value-{i}", false, Set(v, keys))).ToList();
        if (unknown is not null)
            sets.Add(("unknown-kind", false, new FingerprintSet(SecretVariants.CurrentSetVersion, [Set(unknown, keys).Entries[0] with { Kind = (VariantKind)200 }])));
        var reference = ReferenceFingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere);
        var scanner = FingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere, vectors: true);
        Assert.Equal(unknown is null, scanner.HasGate);
        var context = $"row {row}";
        var whole = CompareWhole(scanner, reference, text, context);
        foreach (var (start, length) in planted)
            Assert.True(whole.Exists(h => h.Start == start && h.Length == length), $"{context}: no hit at {start} of length {length}");
        foreach (var chunk in new[] { 1, 2, 3, text.Length })
            CompareStream(scanner, reference, text, chunk, back: null, new(), new(), context + $", chunk {chunk}");
        // The gate opens for the row's text: every row plants a value with white space.
        var buffer = Array.Empty<ulong>();
        Assert.NotEqual(WhiteSpaceGate.No, scanner.MayHold(Stripped(text), ref buffer));
    }

    public static TheoryData<string> GateRows() =>
    [
        "ab cd LF", "ab cd CR LF", "ab cd LF as CR LF", "ab cd CR LF as CR CR LF", "LF and spaces first",
        "view 2: CR LF as LF", "view 4: CR LF as CR", "view 3: LF as CR", "view 5: CR as LF", "view 2: ends in CR LF, as LF",
        "after 300 spaces", "in 5,000 spaces", "view 1 after other text", "unknown kind alone", "unknown kind beside a value",
    ];

    /// <summary>One fixed row: the values, a value stored with an entry of an unknown kind only, the text, and the planted hits.</summary>
    private static (string[] Values, string? Unknown, string Text, (int Start, int Length)[] Planted) GateRowOf(string row)
    {
        const string Before = "log: ", After = "Znext line";
        (string[], string?, string, (int, int)[]) Plain(string value, string printed, string before = Before, string after = After) =>
            ([value], null, before + printed + after, [(before.Length, printed.Length)]);
        switch (row)
        {
            case "ab cd LF": return Plain("abcdef ghijkl\n", "abcdef ghijkl\n");
            case "ab cd CR LF": return Plain("abcdef ghijkl\r\n", "abcdef ghijkl\r\n");
            case "ab cd LF as CR LF": return Plain("abcdef ghijkl\n", "abcdef ghijkl\r\n");
            case "ab cd CR LF as CR CR LF": return Plain("abcdef ghijkl\r\n", "abcdef ghijkl\r\r\n");
            case "LF and spaces first": return Plain("\n  abcdef ghij", "\n  abcdef ghij", before: "key:");
            case "view 2: CR LF as LF": return Plain("abcd\r\nefgh", "abcd\nefgh");
            case "view 4: CR LF as CR": return Plain("abcd\r\nefgh", "abcd\refgh");
            case "view 3: LF as CR": return Plain("abcd\nefgh", "abcd\refgh");
            case "view 5: CR as LF": return Plain("abcd\refgh", "abcd\nefgh");
            case "view 2: ends in CR LF, as LF": return Plain("abcdef gh\r\n", "abcdef gh\n");
            case "after 300 spaces": return Plain("abcdef ghijkl\nmnop", "abcdef ghijkl\nmnop", before: "x" + new string(' ', 300), after: " end");
            case "in 5,000 spaces":
                return Plain("\n  abcdef ghij\n  ", "\n  abcdef ghij\n  ", before: new string(' ', 5_000), after: new string(' ', 5_000));
            case "view 1 after other text": return Plain("abcdef gh\nijkl", "abcdef gh\r\nijkl", before: "lorem ipsum dolor ", after: " sit amet");
            case "unknown kind alone":
            {
                const string text = Before + "abcd efgh\r\nijkl" + After;
                return ([], "abcd efgh\nijkl", text, [(Before.Length, 15)]);
            }
            case "unknown kind beside a value":
            {
                const string text = Before + "abcd efgh\r\nijkl and mnop qrst\r\nuvwx" + After;
                return (["mnop qrst\nuvwx"], "abcd efgh\nijkl", text, [(Before.Length, 15), (Before.Length + 20, 15)]);
            }
            default: throw new ArgumentException(row);
        }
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
