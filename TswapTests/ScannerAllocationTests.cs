using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using Xunit;
using static TswapTests.RandomText;

namespace TswapTests;

/// <summary>
/// Brief T79 (#686), item 4: a scan with a state allocates nothing per window, and leaves nothing of the output behind. The
/// state keeps the window in a buffer of its own (the part no longer used zeroed when the text shrinks, all of it in
/// <c>Clear</c>), with the hash and count arrays and the lists of the scan; a scan that throws leaves the state as a fresh
/// one; and one matcher still serves two threads at once.
/// </summary>
public sealed class ScannerAllocationTests
{
    private const int Chunk = 4096;
    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    /// <summary>
    /// 1,000 chunks after a warm-up of 200, through <see cref="FingerprintStreamMatcher.FindMatches(ReadOnlySpan{char}, ICollection{StreamMatch})"/>
    /// and <see cref="FingerprintStreamMatcher.PendingFrom(ReadOnlySpan{char})"/>, on text without a hit: 0 bytes on the
    /// measuring thread. The first rent of a size from <c>ArrayPool.Shared</c> allocates once for the process (and again after
    /// the pool was trimmed), so whether it falls into the measured chunks depends on the tests before this one: a round that
    /// allocated is measured again, and an allocation per window shows in every round.
    /// </summary>
    [Theory]
    [InlineData(0, false)]
    [InlineData(0, true)]
    [InlineData(10, false)]
    [InlineData(10, true)]
    public void FindMatches_TextWithoutAHit_AllocatesNothing(int multiLine, bool json)
    {
        var rng = new Random(7940 + multiLine + (json ? 1 : 0));
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        using var matcher = Matcher(Values(rng, 200, 16, 64, multiLine), keys);
        var text = json ? JsonText(rng) : LogText(rng);
        var buffer = new char[1 << 20];
        List<StreamMatch> matches = new(64);
        int held = 0, position = 0;

        void Next()
        {
            var take = Math.Min(Chunk, text.Length - position);
            text.AsSpan(position, take).CopyTo(buffer.AsSpan(held));
            position = position + take == text.Length ? 0 : position + take;
            var window = buffer.AsSpan(0, held + take);
            matches.Clear();
            matcher.FindMatches(window, matches);
            var from = matcher.PendingFrom(window);
            window[from..].CopyTo(buffer);
            held = window.Length - from;
        }

        for (var i = 0; i < 200; i++)
            Next();
        long allocated = -1;
        for (var round = 0; round < 3 && allocated != 0; round++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 1000; i++)
                Next();
            allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.Empty(matches);
        }

        Assert.Equal(0, allocated);
    }

    /// <summary>After a window shorter than the one before, and after <c>Clear</c>, nothing of the old text is left in the state's buffers.</summary>
    [Fact]
    public void State_ShorterWindowAndClear_LeaveNothingOfTheOldText()
    {
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        // A value with white space, so that the state keeps whitespace counts too.
        const string Value = "one two\nthree";
        var scanner = FingerprintScanner.Build([("v", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(Value), keys))], keys);
        var rng = new Random(7941);
        var state = new FingerprintScanner.ScanState();
        // The stored value planted in both windows, so that the state holds hits too, and Clear is seen to drop them.
        var longWindow = RandomString(rng, 2500, "QZ \n") + " " + Value + " " + RandomString(rng, 2500 - Value.Length - 2, "QZ \n");
        List<FingerprintHit> hits = [];
        scanner.Scan(longWindow, hits, state);
        scanner.PendingFrom(longWindow, state);
        Assert.Contains(hits, h => h.Name == "v");
        Assert.True(state.HitCount > 0);
        Assert.True(state.TextBuffer.Length >= 5000);
        Assert.Contains('Q', state.TextBuffer.ToArray());

        var shortWindow = RandomString(rng, 100, "ab ") + " " + Value + " " + RandomString(rng, 200 - Value.Length - 2, "ab ");
        hits.Clear();
        scanner.Scan(shortWindow, hits, state);
        Assert.Contains(hits, h => h.Name == "v");
        Assert.True(state.HitCount > 0);
        Assert.Equal(shortWindow, state.TextBuffer[..300].ToString());
        AssertZero(state.TextBuffer[300..], "text after a shorter window");
        AssertZero(state.PrefixBuffer[301..], "prefix hashes after a shorter window");
        AssertZero(state.CountsBuffer[301..], "whitespace counts after a shorter window");

        state.Clear();
        AssertZero(state.TextBuffer, "text after Clear");
        AssertZero(state.PrefixBuffer, "prefix hashes after Clear");
        AssertZero(state.CountsBuffer, "whitespace counts after Clear");
        Assert.Equal(0, state.HitCount);

        static void AssertZero<T>(ReadOnlySpan<T> span, string what) where T : unmanaged, IEquatable<T>
        {
            var at = span.IndexOfAnyExcept(default(T));
            Assert.True(at < 0, $"{what}: a non-zero element at {at} of {span.Length}");
        }
    }

    /// <summary>
    /// A scan that throws (its keys disposed), then a scan with the same state by a scanner with live keys: the throw leaves
    /// the state as a fresh one (every buffer zero, no hit kept, the next scan walking from where a fresh state's does),
    /// and the hits are a fresh state's, window after window.
    /// </summary>
    [Fact]
    public void ScanThatThrows_ThenLiveKeys_SameHitsAsAFreshState()
    {
        var vaultKey = RandomNumberGenerator.GetBytes(32);
        var rng = new Random(7942);
        var values = Values(rng, 20, 8, 40, 2);
        var text = PlantedText(rng, values, 30_000);
        var disposed = FingerprintKeys.Derive(vaultKey);
        using var live = FingerprintKeys.Derive(vaultKey);
        var dead = FingerprintScanner.Build(Sets(values, disposed), disposed);
        var scanner = FingerprintScanner.Build(Sets(values, live), live);

        var state = new FingerprintScanner.ScanState();
        // A first window, so that the state holds something to carry.
        var first = text[..Chunk];
        scanner.Scan(first, [], state);
        var pending = scanner.PendingFrom(first, state);
        Assert.True(state.HitCount > 0);
        disposed.Dispose();
        Assert.ThrowsAny<ObjectDisposedException>(() => dead.Scan(first, [], state));
        AssertFresh(state);

        StreamAfterwards(scanner, state, first[pending..], text, Chunk);
    }

    /// <summary>
    /// A scan that throws after it has written part of its state (its carried hashes moved, some hits found): the state is
    /// left as a fresh one, and the scans after it give a fresh state's hits. The throw comes from the scanner's test seam,
    /// called before each HMAC, armed for the second window only.
    /// </summary>
    [Fact]
    public void ScanThatThrowsPartWay_LeavesAFreshState()
    {
        var rng = new Random(7944);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var values = Values(rng, 20, 8, 40, 2);
        var text = PlantedText(rng, values, 30_000);
        var armed = false;
        var hmacs = 0;
        var sets = Sets(values, keys).ToList();
        var failing = FingerprintScanner.Build(sets, keys, ShortValueMatching.Anywhere, vectors: true, beforeHmac: () =>
        {
            // The third HMAC of the armed window: some hits are in the state's lists by then.
            if (armed && ++hmacs == 3)
                throw new InvalidOperationException("thrown part-way");
        });
        var scanner = FingerprintScanner.Build(sets, keys);

        var state = new FingerprintScanner.ScanState();
        var first = text[..Chunk];
        failing.Scan(first, [], state);
        var pending = failing.PendingFrom(first, state);
        Assert.True(state.HitCount > 0);
        var second = first[pending..] + text.Substring(Chunk, Chunk);
        armed = true;
        var thrown = Assert.Throws<InvalidOperationException>(() => failing.Scan(second, [], state));
        Assert.Equal("thrown part-way", thrown.Message);
        Assert.Equal(3, hmacs);
        AssertFresh(state);

        StreamAfterwards(scanner, state, second, text, 2 * Chunk);
    }

    /// <summary>Every buffer of <paramref name="state"/> zero, and no hit kept.</summary>
    private static void AssertFresh(FingerprintScanner.ScanState state)
    {
        Assert.True(state.TextBuffer.IndexOfAnyExcept('\0') < 0, "text left after the throw");
        Assert.True(state.PrefixBuffer.IndexOfAnyExcept(0UL) < 0, "prefix hashes left after the throw");
        Assert.True(state.CountsBuffer.IndexOfAnyExcept(0) < 0, "whitespace counts left after the throw");
        Assert.Equal(0, state.HitCount);
    }

    /// <summary>
    /// Streams <paramref name="text"/> from <paramref name="at"/> on, <paramref name="window"/> first, with
    /// <paramref name="state"/> and with a fresh state side by side: the same hits, pending points and first starts walked.
    /// </summary>
    private static void StreamAfterwards(FingerprintScanner scanner, FingerprintScanner.ScanState state, string window, string text, int at)
    {
        var fresh = new FingerprintScanner.ScanState();
        for (var round = 0; ; round++)
        {
            List<FingerprintHit> hits = [], expected = [];
            scanner.Scan(window, hits, state);
            scanner.Scan(window, expected, fresh);
            Assert.Equal(expected, hits);
            Assert.True(fresh.WalkedFrom == state.WalkedFrom, $"window {round}: WalkedFrom {state.WalkedFrom}, a fresh state's {fresh.WalkedFrom}");
            var pending = scanner.PendingFrom(window, state);
            Assert.Equal(scanner.PendingFrom(window, fresh), pending);
            if (at >= text.Length)
                break;
            window = window[pending..] + text.Substring(at, Math.Min(Chunk, text.Length - at));
            at += Chunk;
        }
    }

    /// <summary>Two threads scanning different texts with one matcher at once, 200 rounds: the same matches as each alone.</summary>
    [Fact]
    public async Task OneMatcher_TwoThreads_SameMatchesAsAlone()
    {
        var rng = new Random(7943);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var values = Values(rng, 40, 8, 40, 3);
        using var matcher = Matcher(values, keys);
        string[] texts = [PlantedText(rng, values, 200 * 600), PlantedText(rng, values, 200 * 600)];
        const int Rounds = 200;

        List<string> Stream(string text, Barrier? barrier)
        {
            List<string> rounds = [];
            List<StreamMatch> matches = [];
            var window = "";
            try
            {
                for (var round = 0; round < Rounds; round++)
                {
                    window += text.Substring(round * 600, 600);
                    if (barrier is not null && !barrier.SignalAndWait(TimeSpan.FromSeconds(60)))
                        throw new TimeoutException($"round {round}: the other thread never came");
                    matches.Clear();
                    matcher.FindMatches(window, matches);
                    var pending = matcher.PendingFrom(window);
                    rounds.Add(string.Join(";", matches.Select(m => $"{m.Start}+{m.Length}={m.Replacement}").Order(StringComparer.Ordinal)) + $"|{pending}");
                    window = window[pending..];
                }
            }
            catch
            {
                // A thread that fails leaves the barrier, so the other one isn't left waiting.
                barrier?.RemoveParticipant();
                throw;
            }
            return rounds;
        }

        // Alone: each text on a thread of its own, one after the other (each thread has its own states).
        List<List<string>> alone = [];
        foreach (var t in texts)
            alone.Add(await Task.Factory.StartNew(() => Stream(t, null), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default));
        using var barrier = new Barrier(2);
        // Together: dedicated threads, since each blocks at the barrier every round.
        var together = await Task.WhenAll(texts.Select(t =>
            Task.Factory.StartNew(() => Stream(t, barrier), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)));

        Assert.Contains(alone[0], r => r.Contains('='));
        for (var i = 0; i < 2; i++)
            Assert.Equal(alone[i], together[i]);
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────

    private static IEnumerable<(string, bool, FingerprintSet)> Sets(List<string> values, FingerprintKeys keys) =>
        values.Select((v, i) => ($"secret-{i:000}", false, Fingerprinter.Compute(Encoding.UTF8.GetBytes(v), keys)));

    /// <summary>About <paramref name="length"/> characters of log words with the values planted densely.</summary>
    private static string PlantedText(Random rng, List<string> values, int length)
    {
        var sb = new StringBuilder();
        while (sb.Length < length)
        {
            sb.Append("INFO request ").Append(RandomString(rng, rng.Next(1, 30), Word + " ")).Append(' ');
            sb.Append(values[rng.Next(values.Count)]).Append(rng.Next(3) == 0 ? "\r\n" : " ");
        }
        return sb.ToString()[..length];
    }

    private static FingerprintStreamMatcher Matcher(IEnumerable<string> values, FingerprintKeys keys)
    {
        var records = values.Index().Select(p => new TswapCore.Keyring.RecordMetadata(
            RandomNumberGenerator.GetBytes(32), TswapCore.Keyring.Stamp.Zero, TswapCore.Keyring.RecordType.Value,
            TswapCore.Keyring.Stamp.Zero, $"secret-{p.Index:0000}", 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(p.Item), keys),
            null, null, [])).ToList();
        return FingerprintStreamMatcher.For(new VaultMetadata(records, 0, 0, []), keys);
    }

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

    private static string LogText(Random rng)
    {
        string[] levels = ["INFO", "WARN", "DEBUG", "ERROR"];
        string[] components = ["http", "db.pool", "scheduler", "auth", "cache"];
        var sb = new StringBuilder();
        while (sb.Length < 1_000_000)
            sb.Append($"2026-11-07T12:{rng.Next(60):00}:{rng.Next(60):00}.{rng.Next(1000):000}Z {levels[rng.Next(4)]} [{components[rng.Next(5)]}] ")
              .Append($"request id={RandomString(rng, 8, Word)} handled in {rng.Next(1, 500)} ms path=/api/v1/items/{rng.Next(10000)} ")
              .Append($"user={RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()} status={(rng.Next(10) == 0 ? 500 : 200)}\n");
        return sb.ToString();
    }

    private static string JsonText(Random rng)
    {
        string[] levels = ["info", "warn", "debug", "error"];
        var sb = new StringBuilder();
        while (sb.Length < 1_000_000)
            sb.Append($@"{{""ts"":""2026-12-08T12:{rng.Next(60):00}:{rng.Next(60):00}Z"",""level"":""{levels[rng.Next(4)]}"",")
              .Append($@"""msg"":""user \""{RandomString(rng, rng.Next(4, 10), Word).ToLowerInvariant()}\"" fetched \/api\/v1\/items\/{rng.Next(10000)}\n")
              .Append($@"took {rng.Next(1, 500)} ms caf\u00{rng.Next(0xC0, 0x100):x2}"",""id"":""{RandomString(rng, 8, Word)}""}}")
              .Append('\n');
        return sb.ToString().Replace("\n", "\r\n");
    }
}
