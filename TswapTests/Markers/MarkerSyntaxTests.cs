using TswapCore;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Markers;

/// <summary>Brief T73 Task 2 (#171): the marker grammar (D1) and its refusal texts (D2).</summary>
public class MarkerSyntaxTests
{
    internal const string EmptyPart = "Every ':' must be followed by a suffix or a word.";
    internal const string SuffixOutOfPlace = "One suffix at most, right after the name.";
    internal const string UnknownPart =
        "After the name and suffix come marker words, lower case and joined with ':': 'json', 'plain', 'single' and 'env' (# tswap: NAME:plain, # tswap: NAME:previous:single).";
    internal const string RepeatedWord = "Each word may appear once.";

    internal static string Conflict(string a, string b) => $"'{a}' and '{b}' can't be combined.";

    internal static string Refusal(string tail, int line, string reason) =>
        $"Unknown marker '# tswap: {tail}' (line {line}): the suffixes are ':previous', ':totp' and ':discarded'. {reason}";

    public static TheoryData<string, string, string?, string> Accepted => new()
    {
        // tail, name, suffix, words joined with ':'
        { "pin", "pin", null, "" },
        { "pin:previous", "pin", "previous", "" },
        { "pin:totp", "pin", "totp", "" },
        { "pin:discarded", "pin", "discarded", "" },
        { "pin:plain", "pin", null, "plain" },
        { "pin:single", "pin", null, "single" },
        { "pin:previous:plain", "pin", "previous", "plain" },
        { "pin:totp:single", "pin", "totp", "single" },
        { "pin:discarded:single", "pin", "discarded", "single" },
        { "pin:json", "pin", null, "json" },
        { "pin:json:plain", "pin", null, "json:plain" },
        { "pin:plain:json", "pin", null, "plain:json" },
        // Brief B5c D1: the env word, with every suffix.
        { "NAME:env", "NAME", null, "env" },
        { "NAME:previous:env", "NAME", "previous", "env" },
        { "NAME:totp:env", "NAME", "totp", "env" },
        { "NAME:discarded:env", "NAME", "discarded", "env" },
    };

    [Theory]
    [MemberData(nameof(Accepted))]
    public void Parse_Accepts(string tail, string name, string? suffix, string words)
    {
        var parsed = MarkerSyntax.Parse(tail, out var problem);
        Assert.Null(problem);
        Assert.NotNull(parsed);
        Assert.Equal(name, parsed.Name);
        Assert.Equal(suffix, parsed.Suffix);
        Assert.Equal(words, string.Join(':', parsed.Words));
        Assert.Equal(suffix is null ? name : $"{name}:{suffix}", parsed.Token);
    }

    public static TheoryData<string, string> Refused => new()
    {
        { "pin:", EmptyPart },
        { "pin::plain", EmptyPart },
        { "pin:plain:", EmptyPart },
        { "pin:previous:", EmptyPart },
        { "pin:plain:previous", SuffixOutOfPlace },
        { "t:previous:totp", SuffixOutOfPlace },
        { "pin:totp:discarded", SuffixOutOfPlace },
        { "pin:plain:single:previous", SuffixOutOfPlace },
        { "pin:Plain", UnknownPart },
        { "pin:PLAIN", UnknownPart },
        { "pin:JSON", UnknownPart },
        { "pin:Previous", UnknownPart },
        { "pin:literal", UnknownPart },
        { "pin:node", UnknownPart },
        { "pin:indent2", UnknownPart },
        { "pin:bogus", UnknownPart },
        { "pin:plain.x", UnknownPart },
        { "pin:pIain", UnknownPart },
        { "pin:plain,", UnknownPart },
        { "pin:plain\u200B", UnknownPart },
        { "pin:1", UnknownPart },
        { "pin:plain:plain", RepeatedWord },
        { "pin:plain:single", Conflict("plain", "single") },
        { "pin:single:plain", Conflict("plain", "single") },
        { "pin:json:single", Conflict("json", "single") },
        { "pin:totp:plain", Conflict("totp", "plain") },
        { "pin:totp:json:plain", Conflict("totp", "plain") },
        // Brief B5c D1: env combines with no other word; the conflict text keeps its own order.
        { "NAME:env:plain", Conflict("env", "plain") },
        { "NAME:single:env", Conflict("env", "single") },
        { "NAME:json:env", Conflict("env", "json") },
        { "NAME:env:env", RepeatedWord },
    };

    [Theory]
    [MemberData(nameof(Refused))]
    public void Parse_Refuses(string tail, string reason)
    {
        Assert.Null(MarkerSyntax.Parse(tail, out var problem));
        Assert.Equal(reason, problem);
        Assert.Equal(Refusal(Validation.Printable(tail), 3, reason), MarkerSyntax.Refusal(tail, 3, problem!));
    }

    [Fact]
    public void Refusal_PrintsTheTailSafely() =>
        Assert.Equal(Refusal("pin:x?[2J", 1, UnknownPart), MarkerSyntax.Refusal("pin:x\u001B[2J", 1, UnknownPart));

    /// <summary>Every suffix and every allowed word set: Format writes what Parse reads back.</summary>
    [Fact]
    public void Format_RoundTrips()
    {
        var count = 0;
        foreach (var suffix in new string?[] { null }.Concat(MarkerSyntax.Suffixes))
            for (var mask = 0; mask < 1 << MarkerSyntax.Words.Count; mask++)
            {
                var words = MarkerSyntax.Words.Where((_, i) => (mask & (1 << i)) != 0).ToList();
                var tail = MarkerSyntax.Format("db-pw", suffix, words.AsEnumerable().Reverse());
                var parsed = MarkerSyntax.Parse(tail, out var problem);
                if (problem is not null && problem.EndsWith("can't be combined.", StringComparison.Ordinal))
                    continue;
                Assert.True(parsed is not null, $"{tail}: {problem}");
                Assert.Equal(("db-pw", suffix), (parsed.Name, parsed.Suffix));
                Assert.Equal(words, parsed.Words);
                Assert.Equal(tail, MarkerSyntax.Format(parsed.Name, parsed.Suffix, parsed.Words));
                count++;
            }
        // No suffix, previous, discarded: no word, json, plain, single, json+plain, env; totp: no word, json, single, env.
        Assert.Equal(6 + 6 + 6 + 4, count);
    }

    [Theory]
    [InlineData("pin plain", "pin", true)]
    [InlineData("pin :plain", "pin", true)]
    [InlineData("pin : plain", "pin", true)]
    [InlineData("pin\uFF1Aplain", "pin", true)]
    [InlineData("pin:plain#note", "pin:plain", false)]
    [InlineData("pin:plain see docs", "pin:plain", false)]
    public void Tail_EndsAtWhiteSpaceOrHash(string marker, string tail, bool warns)
    {
        var m = MarkerSyntax.AnyMarker.Match("k: \"\"  # tswap: " + marker);
        Assert.True(m.Success);
        Assert.Equal(tail, m.Groups[1].Value);
        Assert.Equal(warns, MarkerSyntax.SpaceFormWord(marker[tail.Length..]) is not null);
    }

    [Theory]
    [InlineData("k: \"\"# tswap: pin\n# tswap:\npin:plain\n", false)]
    [InlineData("k: \"\"  # tswap: pin\n", false)]
    [InlineData("k: \"\"  # tswap: pin:previous\r\n", false)]
    [InlineData("k: \"\"  # tswap: pin:bogus\n", false)]
    [InlineData("a: 1\nk: \"\"  # tswap: pin:plain\r\n", true)]
    [InlineData("k: \"\"  # tswap: pin:totp:json\n", true)]
    public void UsesWords_PerLine(string content, bool expected) =>
        Assert.Equal(expected, MarkerSyntax.UsesWords(content));

    /// <summary>Brief B5c D1: Format writes env after the suffix.</summary>
    [Fact]
    public void Format_Env()
    {
        Assert.Equal("n:env", MarkerSyntax.Format("n", null, ["env"]));
        Assert.Equal("n:previous:env", MarkerSyntax.Format("n", "previous", ["env"]));
    }

    /// <summary>Brief B5c Task 1 (GLM r1 I9): a file whose only marker is NAME:env uses words.</summary>
    [Fact]
    public void UsesWords_EnvOnly() =>
        Assert.True(MarkerSyntax.UsesWords("environment:\n  - DB_PASSWORD=  # tswap: NAME:env\n"));
}

/// <summary>Brief T73 Task 2: the line engine with the new grammar (D2's refusal and warning, D3's interim reason).</summary>
public class LineEngineMarkerWordTests
{
    private static SecretsDb Db() => new(new Dictionary<string, Secret>
    {
        ["pin"] = new Secret("s3cr3t", TestTime.Fixed, TestTime.Fixed, null, null),
    });

    private static (string Content, string Warnings) Fill(string input)
    {
        var warnings = new StringWriter();
        var content = Apply.ApplySecretsReporting(input, Db(), warnings).Content;
        return (content, warnings.ToString());
    }

    private static string Warning(string tail, string word, string suggestion) =>
        $"Warning: line 1: '# tswap: {tail}' is followed by '{word}', which isn't read: marker words are joined to the marker with ':'{suggestion}.";

    [Fact]
    public void RepeatedWord_IsRefusedWithTheReason()
    {
        var e = Assert.Throws<TswapException>(() => Fill("pin: \"\"  # tswap: pin:plain:plain\n"));
        Assert.Equal(
            "Unknown marker '# tswap: pin:plain:plain' (line 1): the suffixes are ':previous', ':totp' and ':discarded'. Each word may appear once.",
            e.Message);
    }

    /// <summary>Task 4's dispatch: a worded marker never reaches the line engine (its interim refusal is unreachable).</summary>
    [Fact]
    public void AcceptedWord_GoesToTheYamlEngine()
    {
        var e = Assert.Throws<TswapException>(() => Fill("pin: \"\"  # tswap: pin:plain\n"));
        Assert.Equal(MarkerFillTests.NoPlainType(1, "pin:plain", "pin"), e.Message);
    }

    [Theory]
    [InlineData(" plain", "plain")]
    [InlineData(" :plain", "plain")]
    [InlineData("\uFF1Aplain", "plain")]
    [InlineData(" : PLAIN", "PLAIN")]
    public void SpaceForm_FillsAsWithoutTheWord_AndWarns(string after, string written)
    {
        var (content, warnings) = Fill("pin: \"\"  # tswap: pin" + after + "\n");
        Assert.True(content == "pin: \"s3cr3t\"  # tswap: pin" + after + "\n", "filled as without the word");
        Assert.Equal(Warning("pin", written, " (# tswap: pin:plain)") + Environment.NewLine, warnings);
    }

    [Fact]
    public void SpaceForm_SingleThenASpace_Warns()
    {
        var (_, warnings) = Fill("pin: \"\"  # tswap: pin  single sign-on\n");
        Assert.Equal(Warning("pin", "single", " (# tswap: pin:single)") + Environment.NewLine, warnings);
    }

    [Fact]
    public void SpaceForm_NoSuggestion_WhenItWouldConflict()
    {
        // pin:plain is worded, so before Task 4's dispatch it reaches this engine and is refused; the warning is checked
        // through the engine-independent helper instead.
        Assert.Equal("single", MarkerSyntax.SpaceFormWord("  single sign-on"));
        Assert.Equal(Warning("pin:plain", "single", ""), MarkerSyntax.SpaceFormWarning("pin:plain", "  single sign-on", 1));
    }

    [Theory]
    [InlineData("  singles")]
    [InlineData("  keep")]
    [InlineData(" see docs")]
    public void SpaceForm_OtherWords_DoNotWarn(string after)
    {
        var (_, warnings) = Fill("pin: \"\"  # tswap: pin" + after + "\n");
        Assert.Equal("", warnings);
    }

    /// <summary>GLM r2 I2: scanned per line this file holds one wordless marker; as a whole text it would hold pin:plain.</summary>
    [Fact]
    public void PerLine_OneWordlessMarker()
    {
        var (content, warnings) = Fill("k: \"\"# tswap: pin\n# tswap:\npin:plain\n");
        Assert.True(content == "k: \"s3cr3t\" # tswap: pin\n# tswap:\npin:plain\n", "filled by the line engine");
        Assert.Equal("", warnings);
    }
}
