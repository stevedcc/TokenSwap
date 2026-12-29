using System.Security.Cryptography;
using System.Text;
using RedactingPty;
using TswapCli;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T77 (#528), Task 2: <see cref="RunOutputMatcher"/>, <c>run</c>'s one matcher: today's
/// <see cref="FingerprintStreamMatcher"/> on the raw window plus the decoded views (D1-D8), and
/// <see cref="PlaintextFormsMatcher"/>. Fixtures with a backslash are C# verbatim strings (the characters the child
/// prints); non-ASCII characters are built from code points. Assertions over output that could hold a fixture value
/// use <c>Assert.True</c> with a message naming the row, the way, the cut and the fixture, never the text.
/// </summary>
public sealed class RunOutputMatcherTests : IDisposable
{
    private const string LF = "\n", CR = "\r";
    private static readonly string E9 = ((char)0xE9).ToString(), Grin = char.ConvertFromUtf32(0x1F600);

    private const string Tok = @"s3cr""et/va\lue";
    private static readonly string L2 = "caf" + E9 + "-secret-" + Grin;
    private static readonly string L3 = "caf" + E9 + "-sec" + LF + "ret-x";
    private const string V = LF + "hello world";
    private static readonly string W = "u0041-secret-" + E9;

    /// <summary>300 characters of filler: <c># </c>, then lower-case words and spaces; no backslash, no fixture value.</summary>
    internal static readonly string F = Filler();

    internal static string Filler()
    {
        string[] words = ["lorem", "ipsum", "dolor", "sit", "amet", "consectetur", "adipiscing", "elit", "sed", "do", "eiusmod",
            "tempor", "incididunt", "labore", "magna", "aliqua", "enim", "minim", "veniam", "quis", "nostrud", "exercitation"];
        var sb = new StringBuilder("# ");
        for (var i = 0; sb.Length < 299; i++)
            sb.Append(words[i % words.Length]).Append(' ');
        sb.Length = 299;
        return sb.Append(' ').ToString();
    }

    private static string Message(string row, string way, string cut, string fixture, string what) =>
        $"row {row}, way {way}, cut {cut}, fixture {fixture}: {what}";

    private readonly FingerprintKeys _keys = FingerprintKeys.Derive(RandomNumberGenerator.GetBytes(32));
    private readonly List<IDisposable> _owned = [];

    public void Dispose()
    {
        foreach (var d in _owned)
            d.Dispose();
        _keys.Dispose();
    }

    private static string Label(string name) => $"[REDACTED: {name}]";

    private static List<StreamReplacement> Forms(params (string Value, string Name)[] forms) =>
        [.. forms.Select(f => new StreamReplacement(f.Value, Label(f.Name)))];

    private static List<StreamReplacement> Variants(string value, string name) =>
        [.. Redaction.Variants(value).OrderByDescending(v => v.Length).Select(v => new StreamReplacement(v, Label(name)))];

    private FingerprintStreamMatcher EmptyIndex(Dictionary<string, string>? shortForms = null) =>
        FingerprintStreamMatcher.For(new VaultMetadata([], 0, 0, []), _keys, shortForms);

    private FingerprintStreamMatcher Fingerprinted(params (string Name, string Value)[] values) =>
        FingerprintStreamMatcher.For(new VaultMetadata(
            [.. values.Select(v => new RecordMetadata(RandomNumberGenerator.GetBytes(32), Stamp.Zero, RecordType.Value, Stamp.Zero,
                v.Name, 0, [], Fingerprinter.Compute(Encoding.UTF8.GetBytes(v.Value), _keys), null, null, []))], 0, 0, []), _keys);

    private RunOutputMatcher Composite(FingerprintStreamMatcher raw, IReadOnlyList<StreamReplacement> forms, int? maxStartStates = null)
    {
        var composite = maxStartStates is { } max ? RunOutputMatcher.For(raw, forms, max) : RunOutputMatcher.For(raw, forms);
        _owned.Add(composite);
        return composite;
    }

    private RunOutputMatcher ShortForm(string text, int? maxStartStates = null) =>
        Composite(EmptyIndex(new() { [text] = Label(text) }), [], maxStartStates);

    private static List<StreamMatch> Find(IStreamMatcher matcher, string window)
    {
        List<StreamMatch> found = [];
        matcher.FindMatches(window, found);
        return found;
    }

    private static List<string> Pieces(StreamRedactor redactor, IEnumerable<string> chunks)
    {
        List<string> pieces = [.. chunks.Select(redactor.ProcessChunk)];
        pieces.Add(redactor.Flush());
        return pieces;
    }

    private static IEnumerable<string> Chunks(string text, int size)
    {
        for (var i = 0; i < text.Length; i += size)
            yield return text.Substring(i, Math.Min(size, text.Length - i));
    }

    private static string U00(string text) => string.Concat(text.Select(c => $@"\U{(int)c:X8}"));

    // -- D4: what PendingFrom holds (empty index) --

    [Fact]
    public void P1_ValuePrefixBeforeAnIncompleteEscape_HeldFromItsStart()
    {
        var m = Composite(EmptyIndex(), Forms((Tok, "tok")));
        var window = F + @"p=s3cr\""et\/va\\lu\u006";
        var p = m.PendingFrom(window);
        Assert.True(p <= F.Length + 2, Message("P1", "-", "-", "tok", $"held from {p}"));
    }

    [Fact]
    public void P2_ValuePrefixBeforeAHighSurrogateEscape_Held()
    {
        var m = Composite(EmptyIndex(), Forms((L2, "l2")));
        var p = m.PendingFrom(F + @"p=caf\u00e9-secret-\ud83d");
        Assert.True(p <= F.Length + 2, Message("P2", "-", "-", "l2", $"held from {p}"));
    }

    [Fact]
    public void P3_ValuePrefixEndingInARunsEmptyLine_Held()
    {
        var m = Composite(EmptyIndex(), Forms((L3, "l3")));
        var p = m.PendingFrom(F + @"y: ""caf\xe9-sec\" + LF + LF);
        Assert.True(p <= F.Length + 4, Message("P3", "-", "-", "l3", $"held from {p}"));
    }

    [Fact]
    public void P4_NothingPending()
    {
        var m = Composite(EmptyIndex(), Forms((Tok, "tok")));
        var window = F + "q=x y";
        Assert.Equal(window.Length, m.PendingFrom(window));
    }

    // -- D3: the start state from the previous window --

    /// <summary>C1, C2, C7: <c>FindMatches(P)</c>, <c>PendingFrom(P)</c>, then <c>W = P[h..] + "z"</c>.</summary>
    private static List<StreamMatch> Continue(RunOutputMatcher m, string p, int h, string row)
    {
        Find(m, p);
        var pending = m.PendingFrom(p);
        Assert.True(h <= pending, $"row {row}: h {h} is after the pending point {pending}");
        return Find(m, p[h..] + "z");
    }

    [Fact]
    public void C1_WindowStartingInsideAnEscape_ShortValueDelimitedInTheView()
    {
        var m = ShortForm("ab");
        var p = F + @"x \u0020ab " + F;
        var found = Continue(m, p, F.Length + @"x \u".Length, "C1");
        Assert.Contains(new StreamMatch(4, 2, Label("ab")), found);
    }

    [Fact]
    public void C2_WindowStartingAfterTheFirstBackslashOfADoubleBackslash()
    {
        var m = Composite(EmptyIndex(), Forms((W, "w")));
        var p = F + @"q=""\\u0041-secret-\u00e9""" + F;
        var found = Continue(m, p, F.Length + @"q=""\".Length, "C2");
        var end = @"\u0041-secret-\u00e9".Length;
        Assert.Contains(new StreamMatch(1, end - 1, Label("w")), found);
        Assert.DoesNotContain(found, x => x.Start == 0);
    }

    [Fact]
    public void C3_AfterARelease_TheWindowContinuesTheEscape()
    {
        var m = ShortForm("ab");
        Find(m, F + @"x\u00");
        Assert.Contains(new StreamMatch(2, 2, Label("ab")), Find(m, "20ab z"));
    }

    [Fact]
    public void C4_AWindowThatContinuesNoCandidate_FreshStart()
    {
        var m = ShortForm("ab");
        var p = F + @"x \u0020ab " + F;
        Find(m, p);
        m.PendingFrom(p);
        Assert.Contains(new StreamMatch(0, 2, Label("ab")), Find(m, "ab z"));
    }

    [Fact]
    public void C5_AWindowWithoutABackslashEndingInsideAnEscape_StillDecoded()
    {
        var m = ShortForm("ab");
        Find(m, F + @"q\u00");
        Find(m, "2");
        Assert.Contains(new StreamMatch(1, 2, Label("ab")), Find(m, "eab z"));
    }

    [Fact]
    public void C6_ARunsEmptyLineStartsTheValue_AcrossChunks()
    {
        var forms = Forms((V, "v"));
        var m = Composite(EmptyIndex(), forms);
        var input = F + @"k: \" + LF + LF + new string(' ', 8000) + @"hello world""";
        var expected = F + @"k: \" + LF + Label("v") + @"""";
        var output = string.Concat(Pieces(new StreamRedactor(forms, [m]), Chunks(input, 4096)));
        Assert.True(output == expected, Message("C6", "4096-character chunks", "-", "v", "output differs from the expected masking"));
    }

    [Fact]
    public void C7_AHitBeginningInTheCarriedEscape_NotReportedInAContinuingStream()
    {
        var m = Composite(EmptyIndex(), Forms(("Abcdefgh", "a8")));
        var p = F + @"x \u0041bcdefgh " + F;
        var found = Continue(m, p, F.Length + @"x \u00".Length, "C7");
        Assert.Empty(found);
    }

    [Fact]
    public void C8_AHitBeginningInTheCarriedEscape_AfterARelease_ClampedToZero()
    {
        var m = Composite(EmptyIndex(), Forms(("Abcdefgh", "a8")));
        Find(m, F + @"x \u00");
        Assert.Contains(new StreamMatch(0, 9, Label("a8")), Find(m, "41bcdefgh z"));
    }

    /// <summary>
    /// #555: a release (a prompt) inside the escape of a value's first character, then the rest in any number of reads: the
    /// part printed before the release stays, and everything after it is masked. Every place in the escape, and the rest
    /// whole, cut once at each place, and one character at a time.
    /// </summary>
    [Theory]
    [InlineData(@"\u0041", "bcdefgh", false)]
    [InlineData(@"\x41", "bcdefgh", false)]
    [InlineData(@"\U00000041", @"bcd\u0065fgh", false)]
    [InlineData(@"\u0041", "bcdefgh", true)]
    [InlineData(@"\x41", "bcdefgh", true)]
    [InlineData(@"\U00000041", @"bcd\u0065fgh", true)]
    public void C9_AfterAReleaseInTheFirstEscape_TheRestIsMasked_InAnyReads(string escape, string rest, bool fingerprinted)
    {
        var forms = fingerprinted ? [] : Forms(("Abcdefgh", "a8"));
        for (var cut = 1; cut < escape.Length; cut++)
        {
            var after = escape[cut..] + rest + " z";
            List<string[]> ways = [[after], [.. after.Select(c => c.ToString())]];
            ways.AddRange(Enumerable.Range(1, after.Length - 1).Select(i => new[] { after[..i], after[i..] }));
            foreach (var way in ways)
            {
                var redactor = new StreamRedactor(forms, [Composite(fingerprinted ? Fingerprinted(("a8", "Abcdefgh")) : EmptyIndex(), forms)]);
                var output = redactor.ProcessChunk("x " + escape[..cut]) + redactor.Release() + string.Concat(Pieces(redactor, way));
                Assert.True(output == "x " + escape[..cut] + Label("a8") + " z",
                    Message("C9", $"{way.Length} reads, the first of {way[0].Length}", cut.ToString(), "a8", "the rest isn't masked"));
            }
        }
    }

    /// <summary>
    /// #555: a first character spelled as a surrogate pair. A release inside the first escape leaves the rest masked; one
    /// after it, or inside the second, prints the rest, as a release inside any later character does.
    /// </summary>
    [Theory]
    [InlineData(5, true)]
    [InlineData(6, false)]
    [InlineData(9, false)]
    public void C11_OfASurrogatePair_OnlyTheFirstEscapeCounts(int cut, bool masked)
    {
        const string spelled = @"\ud83d\ude00bcdefgh";
        var forms = Forms(("\U0001F600bcdefgh", "a8"));
        var redactor = new StreamRedactor(forms, [Composite(EmptyIndex(), forms)]);
        var printed = redactor.ProcessChunk("x " + spelled[..cut]) + redactor.Release();
        var output = string.Concat(Pieces(redactor, [spelled[cut..(cut + 1)], spelled[(cut + 1)..] + " z"]));
        Assert.True(printed == "x " + spelled[..cut] && output == (masked ? Label("a8") : spelled[cut..]) + " z",
            Message("C11", "2 reads", cut.ToString(), "a8", masked ? "the rest isn't masked" : "the rest is masked: update the docs"));
    }

    /// <summary>
    /// #555, review: the redactor holds the whole window for another form that could begin in it, though this matcher found
    /// the value complete and nothing pending: the value is still masked when the next read, or the end, resolves it.
    /// </summary>
    [Fact]
    public void C12_AWindowHeldForAnotherForm_IsStillMasked()
    {
        var forms = Forms(("Abcdefgh", "a8"), ("62cdefghij", "b10"));
        string[][] ways = [[@"41\u0062cdefgh", " z"], ["41", @"\u0062cdefgh", " z"], [@"41\u0062cdefgh"], [@"41\u0062cdefgh z"]];
        foreach (var way in ways)
        {
            var redactor = new StreamRedactor(forms, [Composite(EmptyIndex(), forms)]);
            var printed = redactor.ProcessChunk(@"x \u00") + redactor.Release();
            var output = string.Concat(Pieces(redactor, way));
            Assert.True(printed == @"x \u00" && output == Label("a8") + (way[^1].EndsWith('z') ? " z" : ""),
                Message("C12", $"{way.Length} reads", "-", "a8", "the rest isn't masked"));
        }
    }

    /// <summary>#539: C9 for an escape applied twice: the release falls inside the value's first escape, at either level.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void C13_AfterAReleaseInAnEscapeAppliedTwice_TheRestIsMasked(bool fingerprinted)
    {
        var value = E9 + "-secret-" + Grin;
        const string Escape = @"\\u00e9", Rest = @"-secret-\\ud83d\\ude00";
        var forms = fingerprinted ? [] : Forms((value, "e9"));
        foreach (var (size, cut) in new[] { 1, 3, 100 }.SelectMany(s => Enumerable.Range(1, Escape.Length - 1).Select(c => (s, c))))
        {
            var r = new StreamRedactor(forms, [Composite(fingerprinted ? Fingerprinted(("e9", value)) : EmptyIndex(), forms)]);
            var before = r.ProcessChunk("x " + Escape[..cut]) + r.Release();
            var after = string.Concat(Pieces(r, Chunks(Escape[cut..] + Rest + " y", size)));
            var where = Message("C13", $"reads of {size}", cut.ToString(), "e9", "");
            Assert.True(before == "x " + Escape[..cut], where + "the release didn't print what was held");
            Assert.True(after == Label("e9") + " y", where + "the rest isn't masked");
        }
    }

    /// <summary>#539: every character as itself or as an escape, at random at each level, and cut at random.</summary>
    [Fact]
    public void C14_RandomSpellingsAppliedTwice_RandomCuts_Masked()
    {
        var random = new Random(539);
        string Spell(string text) => string.Concat(text.Select(c => random.Next(3) == 0
            ? $@"\u{(int)c:x4}"
            : c switch { '\\' => @"\\", '"' => @"\""", '\n' => @"\n", _ => c.ToString() }));
        foreach (var value in new[] { Tok, L2, L3 })
        {
            var forms = Forms((value, "v"));
            for (var i = 0; i < 300; i++)
            {
                var text = "x=" + Spell(Spell(value)) + " y";
                List<string> chunks = [];
                for (var at = 0; at < text.Length; at += chunks[^1].Length)
                    chunks.Add(text.Substring(at, Math.Min(random.Next(1, 12), text.Length - at)));
                var r = new StreamRedactor(forms, [Composite(EmptyIndex(), forms)]);
                Assert.True(string.Concat(Pieces(r, chunks)) == "x=" + Label("v") + " y",
                    Message("C14", "random", i.ToString(), "v", "the output is not the expected masking"));
            }
        }
    }

    /// <summary>#555: two releases inside the same escape.</summary>
    [Fact]
    public void C10_ASecondReleaseInTheSameEscape_TheRestIsMasked()
    {
        var forms = Forms(("Abcdefgh", "a8"));
        var redactor = new StreamRedactor(forms, [Composite(EmptyIndex(), forms)]);
        var printed = redactor.ProcessChunk(@"x \u") + redactor.Release() + redactor.ProcessChunk("0") + redactor.Release();
        var output = string.Concat(Pieces(redactor, ["04", "1bcd", "efgh z"]));
        Assert.Equal(@"x \u0", printed);
        Assert.True(output == Label("a8") + " z", Message("C10", "3 reads", "-", "a8", "the rest isn't masked"));
    }

    [Fact]
    public void S1_MoreStartStatesThanTheCap_Throws()
    {
        var m = ShortForm("ab", maxStartStates: 1);
        Find(m, F + @"x\u00");
        var e = Assert.Throws<InvalidOperationException>(() => Find(m, "20ab z"));
        Assert.Equal("Too many escape decoding states in one window of output; redaction stopped.", e.Message);
    }

    /// <summary>
    /// Review r1 (GLM M5): D1's order. The raw matcher's matches are reported first, so on equal spans its label wins: a
    /// value printed raw (a literal backslash and n) whose decoded view is another value (a line feed there).
    /// </summary>
    [Fact]
    public void D1_EqualSpans_TheRawMatchLabelsTheRun()
    {
        var printed = "abcd" + (char)92 + "nefgh";
        var m = Composite(Fingerprinted(("printed", printed)), Forms(("abcd" + LF + "efgh", "viewed")));
        var found = Find(m, printed);
        Assert.Equal(new StreamMatch(0, 10, Label("printed")), found[0]);
        Assert.Contains(new StreamMatch(0, 10, Label("viewed")), found);
        var output = string.Concat(Pieces(new StreamRedactor([], [m]), [printed]));
        Assert.True(output == Label("printed"), Message("D1 tie-break", "one chunk", "-", "printed", "not labelled by the raw match"));
    }

    // -- D5, D8: MaxMatchLength, the throws, the held tail --

    private static string D8Message =>
        $"Escaped line break longer than {EscapeView.BreakRunLimit} characters inside or after a possible secret value; redaction stopped.";

    [Fact]
    public void M1_EveryCharacterEscaped_OneMatch_AndTheBound()
    {
        var m = Composite(EmptyIndex(), Forms((Tok, "tok")));
        var found = Find(m, U00(Tok));
        Assert.Single(found);
        Assert.Equal(140, found[0].Length);
        Assert.True(m.MaxMatchLength >= 10 * 14 + 65536 * 13, $"MaxMatchLength {m.MaxMatchLength}");
    }

    [Fact]
    public void M2_StackedBreaksInsideAValue_MaskedWithoutAThrow()
    {
        var forms = Forms(("abcdefgh", "a8"));
        var m = Composite(EmptyIndex(), forms);
        var input = "abcd" + string.Concat(Enumerable.Repeat(@"\" + LF + new string(' ', 253), 9)) + "efgh";
        var output = string.Concat(Pieces(new StreamRedactor(forms, [m]), [input]));
        Assert.True(output == Label("a8"), Message("M2", "one chunk", "-", "abcdefgh", "not masked"));
    }

    [Fact]
    public void M3_AHugeForm_MaxMatchLengthClamped()
    {
        var m = Composite(EmptyIndex(), Forms((new string('a', 8_000_000), "huge")));
        Assert.Equal(int.MaxValue, m.MaxMatchLength);
    }

    [Fact]
    public void T1_AHitOverMaxMatchLength_ThrowsD8()
    {
        var forms = Forms(("abcdefgh", "a8"));
        var m = Composite(EmptyIndex(), forms);
        Assert.Equal(458_832, m.MaxMatchLength);
        var input = @"abcd\" + LF + new string(' ', 460_000) + "efgh";
        var e = Assert.Throws<InvalidOperationException>(() => Pieces(new StreamRedactor(forms, [m]), [input]));
        Assert.Equal(D8Message, e.Message);
    }

    [Fact]
    public void T1b_ARunOver64KiBDeliveredWhole_Masked()
    {
        var forms = Forms(("abcdefgh", "a8"));
        var m = Composite(EmptyIndex(), forms);
        var input = @"abcd\" + LF + new string(' ', 70_000) + "efgh";
        var output = string.Concat(Pieces(new StreamRedactor(forms, [m]), [input]));
        Assert.True(output == Label("a8"), Message("T1b", "one chunk", "-", "abcdefgh", "not masked"));
    }

    [Fact]
    public void T2_AHeldValuePrefixBeforeALongRun_ThrowsD8()
    {
        var m = Composite(EmptyIndex(), Forms(("abcdefgh", "a8")));
        var e = Assert.Throws<InvalidOperationException>(() => m.PendingFrom(F + @"x=abcd\" + LF + new string(' ', 70_000)));
        Assert.Equal(D8Message, e.Message);
    }

    [Fact]
    public void T2b_TheHoldInsideALongRun_ThrowsD8()
    {
        var m = Composite(EmptyIndex(), Forms((V, "v")));
        var e = Assert.Throws<InvalidOperationException>(() => m.PendingFrom(F + @"k: \" + LF + LF + new string(' ', 70_000)));
        Assert.Equal(D8Message, e.Message);
    }

    [Fact]
    public void T3_ALongRunWithNothingHeldOrSpanned_NoThrow()
    {
        var m = Composite(EmptyIndex(), Forms(("abcdefgh", "a8")));
        var window = F + @"x=q \" + LF + new string(' ', 70_000);
        Assert.Equal(window.Length, m.PendingFrom(window));
        Assert.Empty(Find(m, @"x \" + LF + new string(' ', 70_000) + "y"));
    }

    /// <summary>A long value whose every character is escaped twice: masked while it can be held back, else the output stops, and says why.</summary>
    [Theory]
    [InlineData(2_000, false)]
    [InlineData(4_000, true)]
    public void T5_ALongValueEscapedTwice(int length, bool stops)
    {
        var value = string.Concat(Enumerable.Range(0, length).Select(i => (char)('a' + i * 7 % 26)));
        static string Escaped(string s) => string.Concat(s.Select(c => $"\\u{(int)c:x4}"));
        Assert.Equal(stops ? HeldTailText : "k: \"[REDACTED: v]\"", Relayed(value, "k: \"" + Escaped(Escaped(value)) + "\""));
    }

    /// <summary>The same stop without an escape: read as folded, each long line is two characters, and a vault value could be that long.</summary>
    [Fact]
    public void T6_LongFoldedOutput_StopsWithTheSameMessage() =>
        Assert.Equal(HeldTailText, Relayed("xyz" + new string(' ', 300) + "wxy",
            string.Concat(Enumerable.Repeat(LF + new string(' ', 255) + "a", 460)), fingerprinted: true));

    private const string HeldTailText =
        "More output than can be held back may begin a secret value written with escapes or folded lines; redaction stopped.";

    /// <summary>What a redactor holding <paramref name="value"/> prints for <paramref name="text"/> read 4,096 characters at a time, or the message it stops with.</summary>
    private string Relayed(string value, string text, bool fingerprinted = false)
    {
        var forms = fingerprinted ? [] : Forms((value, "v"));
        var redactor = new StreamRedactor(forms, [Composite(fingerprinted ? Fingerprinted(("v", value)) : EmptyIndex(), forms)]);
        try
        {
            return string.Concat(Pieces(redactor, Chunks(text, 4096)));
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message;
        }
    }

    [Fact]
    public void T4_HeldTailLimit() =>
        Assert.Equal(65536 + 10 * (8 + 512), Composite(EmptyIndex(), Forms(("abcdefgh", "a8"))).HeldTailLimit);

    // -- D6: the gate --

    [Fact]
    public void G1_NoEscape_ExactlyTheRawMatcher()
    {
        var reference = Fingerprinted(("tok", Tok));
        _owned.Add(reference);
        var m = Composite(Fingerprinted(("tok", Tok)), Forms((Tok, "tok")));
        var window = F + "abc def";
        Assert.Equal(Find(reference, window), Find(m, window));
        Assert.Equal(reference.PendingFrom(window), m.PendingFrom(window));
    }

    [Fact]
    public void G2_PlaintextForms_ExactProperPrefixHold()
    {
        var forms = new PlaintextFormsMatcher(Forms(("abcdefgh", "a8")));
        Assert.Equal((F + "abcd").Length - 4, forms.PendingFrom(F + "abcd"));
        Assert.Equal((F + "xyz").Length, forms.PendingFrom(F + "xyz"));
    }

    // -- the split matrix at matcher level (empty index) --

    public static TheoryData<string> MatrixRows => new(AllSplitRows.Select(r => r.Row));

    private static readonly (string Row, string Fixture, string Input, string Expected)[] SplitRows =
    [
        ("R1", "tok", @"p=""s3cr\""et\/va\\lue""", @"p=""[REDACTED: tok]"""),
        ("R2", "tok", @"p=""s3cr\u0022et/va\\lue""", @"p=""[REDACTED: tok]"""),
        ("R3", "tok", @"p=""s3cr\u0022et\u002Fva\u005Clue""", @"p=""[REDACTED: tok]"""),
        ("R4", "tok", @"p=""\u0073\u0033\u0063\u0072\""et/va\\lue""", @"p=""[REDACTED: tok]"""),
        ("R5", "tok", @"p=""" + U00(Tok) + @"""", @"p=""[REDACTED: tok]"""),
        ("R6", "l2", @"j=""caf\u00e9-secret-\ud83d\ude00""", @"j=""[REDACTED: l2]"""),
        ("R7", "l2", @"j=""caf\u00E9-secret-\uD83D\uDE00""", @"j=""[REDACTED: l2]"""),
        ("R8", "l2", @"j=""caf\u00e9-secret-\uD83d\uDe00""", @"j=""[REDACTED: l2]"""),
        ("R9", "l2", @"y: ""caf\xe9-secret-\U0001f600""", @"y: ""[REDACTED: l2]"""),
        ("R10", "l2", @"y: ""caf\xE9-secret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        ("R11", "l2", @"y: ""caf\u00e9-secret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        ("R12", "l2", @"y: ""caf\xe9-sec\" + LF + "    " + @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        ("R12b", "l2", @"y: ""caf\xe9-sec\" + LF + new string(' ', 300) + @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        ("R12c", "l2", @"y: ""caf\xe9-sec\" + LF + "  " + @"\" + LF + "  " + @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
        ("R12d", "l2", @"y: ""caf\xe9-sec\" + CR + LF + "    " + @"ret-\U0001F600""", @"y: ""[REDACTED: l2]"""),
    ];

    /// <summary>#539: escapes applied twice.</summary>
    private static readonly (string Row, string Fixture, string Input, string Expected)[] TwiceRows =
    [
        ("D1", "l2", @"j=""{\""k\"":\""caf\\u00e9-secret-\\ud83d\\ude00\""}""", @"j=""{\""k\"":\""[REDACTED: l2]\""}"""), // JSON in JSON
        ("D2", "l2", @"j=""{\u0022k\u0022:\u0022caf\\u00E9-secret-\\uD83D\\uDE00\u0022}""", @"j=""{\u0022k\u0022:\u0022[REDACTED: l2]\u0022}"""), // as System.Text.Json writes it
        ("D3", "tok", @"p=\""s3cr\\\""et/va\\\\lue\""", @"p=\""[REDACTED: tok]\"""), // a quote and a backslash, twice
        ("D4", "tok", @"p=\""s3cr\\u0022et\\/va\\\\lue\""", @"p=\""[REDACTED: tok]\"""),
        ("D5", "l2", @"y=""caf\\xe9-sec\\\n    ret-\\U0001F600""", @"y=""[REDACTED: l2]"""), // YAML's escaped line break, in JSON
        ("D6", "l2", @"y: ""caf\\u00e9-sec\" + LF + "    " + @"ret-\\ud83d\\ude00""", @"y: ""[REDACTED: l2]"""), // JSON, in YAML that breaks the line
        ("D7", "l2", @"j=""caf\u005cu00e9-secret-\u005Cud83d\x5cude00""", @"j=""[REDACTED: l2]"""), // the backslash itself as an escape
        ("D8", "l2", @"j=""caf\\u00e9-secret-\ud83d\ude00""", @"j=""[REDACTED: l2]"""), // one half twice, the other once
        // Review of #659: a line break escaped twice is read both ways too, though the output itself holds no CR CR.
        ("D9", "l2", @"y=""caf\\xe9-sec\\\r" + CR + LF + "    " + @"ret-\\U0001F600""", @"y=""[REDACTED: l2]"""), // an escaped CR, and an LF as a terminal prints it
        ("D10", "l2", @"y=""caf\\xe9-sec\\\r\r\n    ret-\\U0001F600""", @"y=""[REDACTED: l2]"""), // CR CR LF as escapes: one break
        ("D11", "ml2", @"m=""line-one\\\r\r\n\r\nline-two""", @"m=""[REDACTED: ml2]"""), // R13f: only the strict reading
        ("D12", "ml2", @"m=""line-one\\\r\r\r\n\r\r\nline-two""", @"m=""[REDACTED: ml2]"""), // R13g: only the merged one
    ];

    /// <summary>Review r1 (GLM I1): R12 as a PTY prints a child's CR LF escaped break, CR CR LF (built from R12's input).</summary>
    private static readonly (string Row, string Fixture, string Input, string Expected)[] AllSplitRows =
    [
        .. SplitRows,
        .. TwiceRows,
        ("R12e", "l2", SplitRows.Single(r => r.Row == "R12").Input.Replace(LF, CR + CR + LF), SplitRows.Single(r => r.Row == "R12").Expected),
        // Review r2 (MiMo F1): a value with two line breaks, printed through a pipe as a lone-CR escaped break and a CR LF
        // empty line (R13f: only the strict reading masks it), and the same child bytes through ONLCR (R13g: only the
        // merged reading does).
        ("R13f", "ml2", R13f, @"m=""[REDACTED: ml2]"""),
        ("R13g", "ml2", R13f.Replace(LF, CR + LF), @"m=""[REDACTED: ml2]"""),
    ];

    private static readonly string Ml2 = "line-one" + LF + LF + "line-two";
    private const string R13f = @"m=""line-one\" + CR + CR + LF + CR + LF + @"line-two""";

    [Theory]
    [MemberData(nameof(MatrixRows))]
    public void SplitMatrix_EmptyIndex(string row)
    {
        var (_, fixture, input, expected) = AllSplitRows.Single(r => r.Row == row);
        var value = fixture switch { "tok" => Tok, "ml2" => Ml2, _ => L2 };
        var forms = Variants(value, fixture);
        var m = Composite(EmptyIndex(), forms);
        SplitMatrix.Check(row, fixture, F, input, expected, () => new StreamRedactor(forms, [m]), Label(fixture), checkHold: true,
            [.. Enumerable.Range(F.Length, input.Length + 1), 1, 60, 120, 200, 290,
             F.Length + input.Length + 5, F.Length + input.Length + 60, F.Length + input.Length + 150,
             F.Length + input.Length + 220, F.Length + input.Length + 295]);
    }
}

/// <summary>Brief T77: the split matrix shared by the matcher-level and the end-to-end tests.</summary>
internal static class SplitMatrix
{
    /// <summary>
    /// <c>filler + input + filler</c> through a fresh redactor (a) in one chunk, (b) cut once at each of
    /// <paramref name="cuts"/>, (c) in one-character chunks, <c>Flush</c> at the end. Checks, with <c>Assert.True</c>: the
    /// output is <c>filler + expected + filler</c>; text before the row's first character was emitted by then (when
    /// <paramref name="checkHold"/>); the label appears before the <c>Flush</c> piece (when <paramref name="label"/> is set).
    /// </summary>
    public static void Check(string row, string fixture, string filler, string input, string expected, Func<StreamRedactor> redactor,
        string? label, bool checkHold, IEnumerable<int> cuts, string? way = null)
    {
        var text = filler + input + filler;
        var want = filler + expected + filler;
        List<(string Way, string Cut, List<string> Chunks)> runs = [("a" + way, "-", [text])];
        foreach (var cut in cuts.Distinct())
            runs.Add(("b" + way, cut.ToString(), [text[..cut], text[cut..]]));
        runs.Add(("c" + way, "-", [.. text.Select(c => c.ToString())]));
        foreach (var (name, cut, chunks) in runs)
        {
            var r = redactor();
            List<string> pieces = [.. chunks.Select(r.ProcessChunk)];
            pieces.Add(r.Flush());
            var where = $"row {row}, way {name}, cut {cut}, fixture {fixture}";
            Assert.True(string.Concat(pieces) == want, $"{where}: the output is not the expected masking");
            if (checkHold)
            {
                // The ProcessChunk call that received the row's first character, and everything emitted up to it.
                var receiving = 0;
                for (var consumed = chunks[0].Length; consumed <= filler.Length; consumed += chunks[++receiving].Length) { }
                var emitted = string.Concat(pieces.Take(receiving + 1));
                Assert.True(emitted[..Math.Min(emitted.Length, filler.Length)].Length > 0,
                    $"{where}: nothing before the row's first character was emitted by then (the hold was not exercised)");
            }
            if (label is not null)
                Assert.True(string.Concat(pieces.Take(pieces.Count - 1)).Contains(label, StringComparison.Ordinal),
                    $"{where}: the label was not emitted before the Flush");
        }
    }
}
