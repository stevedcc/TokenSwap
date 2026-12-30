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
/// Brief T80 (#686), item 5: <see cref="RunOutputMatcher"/> allocates nothing for a window without escapes and without a hit,
/// and leaves nothing of the output behind. The thread's context keeps the window in a buffer of its own (the part no longer
/// used zeroed when the text shrinks, the whole old buffer when it grows, all of it in <c>Clear</c> and <c>Dispose</c>), with
/// the lists of the readings and the buffers of the heads; a window that throws leaves nothing of itself; one matcher still
/// serves two threads at once.
/// </summary>
public sealed class RunOutputAllocationTests(ITestOutputHelper output)
{
    private const int Chunk = 4096;
    private const string Word = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Word + "+/";

    /// <summary>
    /// 1,000 chunks after a warm-up of 200, through <see cref="RunOutputMatcher.FindMatches"/> and
    /// <see cref="RunOutputMatcher.PendingFrom"/>, on text without escapes and without a hit: 0 bytes on the measuring thread.
    /// A round that allocated is measured again, up to three rounds: the first rent of a size from <c>ArrayPool.Shared</c>
    /// allocates once, so one round depends on the tests before it; an allocation per window allocates in every round.
    /// </summary>
    [Theory]
    [InlineData("log")]
    [InlineData("yaml")]
    public void FindMatches_TextWithoutEscapes_AllocatesNothing(string kind)
    {
        var rng = new Random(80_500 + kind.Length);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        using var matcher = Matcher(Values(rng, 200, 16, 64, 10), keys);
        var text = kind == "log" ? LogText(rng) : YamlText(rng);
        Assert.DoesNotContain('\\', text);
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
        List<long> rounds = [];
        for (var round = 0; round < 3 && (rounds.Count == 0 || rounds[^1] > 0); round++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 1000; i++)
                Next();
            rounds.Add(GC.GetAllocatedBytesForCurrentThread() - before);
        }
        output.WriteLine($"{kind}: allocated {string.Join(", ", rounds)} bytes in {rounds.Count} rounds of 1,000 windows");

        Assert.Empty(matches);
        Assert.Equal(0, rounds[^1]);
    }

    /// <summary>
    /// JSON log text, whose escapes (<c>\"</c>, <c>\/</c>, <c>\u00e9</c>) take the decoded views' path: measured and written
    /// out, not asserted (the brief asks only for what is simple there, and a report of what is left).
    /// </summary>
    [Fact]
    public void FindMatches_JsonText_WhatIsLeft()
    {
        var rng = new Random(80_505);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        using var matcher = Matcher(Values(rng, 200, 16, 64, 10), keys);
        var text = JsonText(rng);
        var buffer = new char[1 << 20];
        List<StreamMatch> matches = new(64);
        int held = 0, position = 0;
        long Round(int windows)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < windows; i++)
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
            return GC.GetAllocatedBytesForCurrentThread() - before;
        }
        Round(200);
        output.WriteLine($"json: {Round(1000) / 1000} bytes a window");
        Assert.Empty(matches);
    }

    /// <summary>
    /// One <see cref="BlockView.HeadBuffer"/> reused, each head carried from the last one (the span it returned), as a
    /// context carries them: the same heads as <see cref="BlockView.Head(string, ReadOnlySpan{char})"/> gives each time.
    /// </summary>
    [Fact]
    public void HeadBuffer_Reused_SameAsFresh()
    {
        var rng = new Random(80_506);
        var buffer = new BlockView.HeadBuffer();
        for (var n = 0; n < 2000; n++)
        {
            var (head, expected) = ("", "");
            for (var piece = 0; piece < 12; piece++)
            {
                var text = rng.Next(4) == 0 ? new string(' ', rng.Next(250, 700)) + (rng.Next(2) == 0 ? "\n" : "k: |2-\n")
                    : string.Concat(Enumerable.Range(0, rng.Next(1, 40)).Select(_ => " -#|>+129k:x\r\n\t \n -"[rng.Next(19)]));
                expected = BlockView.Head(expected, text);
                head = buffer.Head(head, text).ToString();
                Assert.True(expected == head, $"case {n}, piece {piece}");
            }
        }
    }

    /// <summary>
    /// After a window shorter than the one before, nothing of the old text is left in the context's buffers; after one longer,
    /// nothing in the buffer it outgrew.
    /// </summary>
    [Fact]
    public void ShorterAndLongerWindow_LeaveNothingOfTheOldText()
    {
        var rng = new Random(80_501);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        using var matcher = Matcher(Values(rng, 20, 16, 64, 2), keys);
        var buffers = matcher.ThisThreadsBuffers();
        // Indented YAML with a block, so that heads are worked out too; the old text alone holds Q.
        var longWindow = Yaml(rng, 3000, "QZ");
        Window(matcher, longWindow);
        Assert.Contains(buffers(), b => b.Contains('Q'));

        Window(matcher, Yaml(rng, 300, "AB"));
        foreach (var b in buffers())
            Assert.DoesNotContain('Q', b);

        var outgrown = buffers();
        Window(matcher, Yaml(rng, 20_000, "CD"));
        foreach (var b in outgrown)
            Assert.DoesNotContain('A', b);
        Assert.Contains(buffers(), b => b.Contains('C'));
    }

    /// <summary>
    /// A head joined from the text before it (a line without a break, or one line and the start of the next: its ends, up to
    /// hundreds of characters of the output) leaves nothing of that text in the <see cref="BlockView.HeadBuffer"/>: a head
    /// itself holds a line's shape only (spaces, <c>- </c>s, a header's end, <c>x</c> for the rest), never its letters.
    /// </summary>
    [Fact]
    public void HeadBuffer_JoinedText_LeavesNothingOfIt()
    {
        var rng = new Random(80_507);
        var buffer = new BlockView.HeadBuffer();
        var head = "";
        for (var n = 0; n < 300; n++)
        {
            var line = RandomString(rng, rng.Next(1, 900), "QZ ");
            var text = rng.Next(3) switch
            {
                0 => line,
                1 => "k: " + line + "\n" + RandomString(rng, rng.Next(0, 40), "QZ "),
                _ => "  - k: |2-\n" + new string('\n', rng.Next(0, 4)) + line,
            };
            head = buffer.Head(head, text).ToString();
            Assert.DoesNotContain('Q', head);
            foreach (var b in buffer.Buffers)
                Assert.DoesNotContain('Q', b);
        }
    }

    /// <summary>After <c>Dispose</c>, nothing of the last window is left in the buffers of any thread's context.</summary>
    [Fact]
    public void Dispose_LeavesNothingOfTheText()
    {
        var rng = new Random(80_502);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var matcher = Matcher(Values(rng, 20, 16, 64, 2), keys);
        var buffers = matcher.ThisThreadsBuffers();
        Window(matcher, Yaml(rng, 3000, "QZ"));
        Assert.Contains(buffers(), b => b.Contains('Q'));
        matcher.Dispose();
        Assert.All(buffers(), b => Assert.All(b, c => Assert.Equal('\0', c)));
    }

    /// <summary>
    /// A window that throws after it was kept in the context's buffers (a test seam: disposed keys throw before that, and the
    /// test would pass without any zeroing) leaves nothing of itself there, and the next window gives what a fresh matcher gives.
    /// </summary>
    [Fact]
    public void WindowThatThrowsAfterItWasKept_LeavesNothingOfItself()
    {
        var rng = new Random(80_503);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var values = Values(rng, 20, 16, 64, 2);
        using var matcher = Matcher(values, keys);
        using var fresh = Matcher(values, keys);
        var buffers = matcher.ThisThreadsBuffers();
        Window(matcher, Yaml(rng, 2000, "AB"));
        var thrown = false;
        matcher.AfterWindowKept = () =>
        {
            thrown = true;
            Assert.Contains(buffers(), b => b.Contains('Q')); // it is there when the seam throws
            throw new InvalidOperationException("seam");
        };
        Assert.Throws<InvalidOperationException>(() => Window(matcher, Yaml(rng, 3000, "QZ")));
        Assert.True(thrown);
        matcher.AfterWindowKept = null;
        foreach (var b in buffers())
            Assert.DoesNotContain('Q', b);

        var next = Yaml(rng, 2000, "CD") + "  - " + values[0] + "\n";
        Assert.Equal(Window(fresh, next), Window(matcher, next));
    }

    /// <summary>Two threads redacting different texts with one matcher at once, 200 rounds: the same matches as each alone.</summary>
    [Fact]
    public async Task OneMatcher_TwoThreads_SameMatchesAsAlone()
    {
        var rng = new Random(80_504);
        using var keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
        var values = Values(rng, 40, 8, 40, 3);
        using var matcher = Matcher(values, keys);
        string[] texts = [Planted(rng, values, 200 * 600), Planted(rng, values, 200 * 600)];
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
                    rounds.Add(string.Join(";", matches.Select(m => $"{m.Start}+{m.Length}={m.Replacement}").Distinct().Order(StringComparer.Ordinal)) + $"|{pending}");
                    window = window[pending..];
                }
            }
            catch
            {
                barrier?.RemoveParticipant();
                throw;
            }
            return rounds;
        }

        List<List<string>> alone = [];
        foreach (var t in texts)
            alone.Add(await Task.Factory.StartNew(() => Stream(t, null), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default));
        using var barrier = new Barrier(2);
        var together = await Task.WhenAll(texts.Select(t =>
            Task.Factory.StartNew(() => Stream(t, barrier), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)));

        Assert.Contains(alone[0], r => r.Contains('='));
        for (var i = 0; i < 2; i++)
            Assert.Equal(alone[i], together[i]);
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────

    /// <summary>One window through the matcher: its distinct matches, then its <c>PendingFrom</c>.</summary>
    private static string Window(RunOutputMatcher matcher, string window)
    {
        List<StreamMatch> matches = [];
        matcher.FindMatches(window, matches);
        var pending = matcher.PendingFrom(window);
        return string.Join(";", matches.Select(m => $"{m.Start}+{m.Length}={m.Replacement}").Distinct().Order(StringComparer.Ordinal)) + $"|{pending}";
    }

    private static RunOutputMatcher Matcher(IEnumerable<string> values, FingerprintKeys keys)
    {
        var records = values.Index().Select(p => new RecordMetadata(RandomNumberGenerator.GetBytes(32), Stamp.Zero, RecordType.Value,
            Stamp.Zero, $"secret-{p.Index:0000}", 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(p.Item), keys), null, null, [])).ToList();
        return RunOutputMatcher.For(FingerprintStreamMatcher.For(new VaultMetadata(records, 0, 0, []), keys), []);
    }

    private static string MultiLine(Random rng, int length)
    {
        var sb = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        while (sb.Length < length - 26)
            sb.Append(RandomString(rng, Math.Min(64, length - 26 - sb.Length), Base64Alphabet)).Append('\n');
        return sb.Append("-----END PRIVATE KEY-----").ToString();
    }

    private static List<string> Values(Random rng, int count, int minLength, int maxLength, int multiLine)
    {
        List<string> values = [];
        for (var i = 0; i < count - multiLine; i++)
            values.Add(RandomString(rng, rng.Next(minLength, maxLength + 1), Word + "-_.!@#%^&*"));
        for (var i = 0; i < multiLine; i++)
            values.Add(MultiLine(rng, rng.Next(1700, 3300)));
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

    private static string YamlText(Random rng) => Yaml(rng, 1_000_000, Word);

    /// <summary>
    /// About <paramref name="length"/> characters of indented YAML, its words of <paramref name="letters"/>: maps and lists
    /// nested up to eight deep, and blocks (<c>|</c>, <c>|2-</c>, <c>&gt;-</c>) whose lines have indentation of their own.
    /// </summary>
    private static string Yaml(Random rng, int length, string letters)
    {
        var sb = new StringBuilder();
        var depth = 0;
        while (sb.Length < length)
        {
            depth = Math.Clamp(depth + rng.Next(-2, 3), 0, 8);
            var indent = new string(' ', 2 * depth);
            string Words(int n) => string.Join(' ', Enumerable.Range(0, n).Select(_ => RandomString(rng, rng.Next(2, 9), letters)));
            switch (rng.Next(6))
            {
                case 0:
                    sb.Append(indent).Append(Words(1)).Append(":\n");
                    break;
                case 1:
                    sb.Append(indent).Append("- ").Append(Words(1)).Append(": ").Append(Words(rng.Next(1, 4))).Append('\n');
                    break;
                case 2:
                    sb.Append(indent).Append(Words(1)).Append(": ").Append(new[] { "|", "|2-", ">-" }[rng.Next(3)]).Append('\n');
                    for (var i = rng.Next(1, 5); i > 0; i--)
                        sb.Append(indent).Append("  ").Append(new string(' ', rng.Next(3))).Append(Words(rng.Next(1, 6))).Append('\n');
                    break;
                default:
                    sb.Append(indent).Append(Words(1)).Append(": ").Append(Words(rng.Next(1, 4))).Append('\n');
                    break;
            }
        }
        return sb.ToString()[..length];
    }

    /// <summary>About <paramref name="length"/> characters of YAML with the values planted densely, some of them in blocks.</summary>
    private static string Planted(Random rng, List<string> values, int length)
    {
        var sb = new StringBuilder();
        while (sb.Length < length)
        {
            sb.Append(Yaml(rng, rng.Next(20, 300), Word));
            var value = values[rng.Next(values.Count)];
            sb.Append(rng.Next(2) == 0 ? $"\nk: {value}\n" : $"\nk: |\n  {value.Replace("\n", "\n  ")}\n");
        }
        return sb.ToString()[..length];
    }
}
