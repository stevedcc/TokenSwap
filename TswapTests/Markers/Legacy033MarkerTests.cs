using TswapCore;
using TswapCore.Markers;
using Xunit;

namespace TswapTests.Markers;

/// <summary>What v0.3.3's fill does with one input.</summary>
public enum Legacy033Outcome { Refused, Filled, SkipsPopulated, NoMarker }

/// <summary>
/// Brief T73 Task 2 (#171), the old-version proof (the design's "Old-version refusal (T73)"): v0.3.3's own fill, frozen
/// in <see cref="Legacy033Apply"/>, refuses every worded marker MarkerSyntax can write, in every line form, and its
/// outcomes equal those a real v0.3.3 build recorded (<see cref="Legacy033Golden"/>).
/// </summary>
public class Legacy033MarkerTests
{
    internal const string SecretName = "db-pw";

    /// <summary>The line forms each worded tail is put in; every one is expected Refused.</summary>
    private static readonly string[] Forms =
    [
        "k: \"\"  # tswap: {m}",
        "k: ''  # tswap: {m}",
        "k: \"\"  #tswap:{m}",
        "k: \"\"  # tswap : {m}",
        "\"k\": \"# tswap: {m}\"",
        "\"k\": \"# tswap: {m}\",",
        // The order row: refused, not skipped, so the marker check runs before the populated check.
        "k: \"x\"  # tswap: {m}",
    ];

    /// <summary>The three anchors, the only inputs that aren't worded.</summary>
    private static readonly (string Input, Legacy033Outcome Expected)[] Anchors =
    [
        ("k: \"\"  # tswap: db-pw", Legacy033Outcome.Filled),
        ("k: \"\"  # tswap: db-pw:bogus", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw\"", Legacy033Outcome.SkipsPopulated),
    ];

    /// <summary>Every worded tail Format writes that Parse accepts: each non-empty word set, with no suffix and with each suffix.</summary>
    internal static IReadOnlyList<string> WordedTails()
    {
        List<string> tails = [];
        foreach (var suffix in new string?[] { null }.Concat(MarkerSyntax.Suffixes))
            for (var mask = 1; mask < 1 << MarkerSyntax.Words.Count; mask++)
            {
                var tail = MarkerSyntax.Format(SecretName, suffix, MarkerSyntax.Words.Where((_, i) => (mask & (1 << i)) != 0));
                if (MarkerSyntax.Parse(tail, out _) is { Words.Count: > 0 })
                    tails.Add(tail);
            }
        return tails;
    }

    /// <summary>The generated inputs, in order: each worded tail in each form, then the anchors.</summary>
    internal static IReadOnlyList<(string Input, Legacy033Outcome Expected)> Inputs() =>
        WordedTails().SelectMany(m => Forms.Select(f => (f.Replace("{m}", m), Legacy033Outcome.Refused)))
            .Concat(Anchors).ToList();

    /// <summary>Holds every name the inputs use: db-pw, with a previous value.</summary>
    private sealed class Lookup : ISecretLookup
    {
        public bool Contains(string name) => name == SecretName;
        public bool HasPreviousValue(string name) => name == SecretName;
        public bool IsBurnedToken(string token) => false;
        public string ResolveToken(string token, string? where = null) => "frozen-copy-value";
        public void ThrowIfUnreadable(string name) { }
    }

    /// <summary>The copy's outcome for one input (the classification the golden table's recording used).</summary>
    internal static Legacy033Outcome Classify(string input)
    {
        var warnings = new StringWriter();
        string content;
        try
        {
            content = Legacy033Apply.ApplySecretsReporting(input, new Lookup(), warnings).Content;
        }
        catch (TswapException e) when (e.Message.StartsWith("Unknown marker", StringComparison.Ordinal)
                                       || e.Message.Contains("is not a valid marker", StringComparison.Ordinal)
                                       || e.Message.Contains("aren't substituted", StringComparison.Ordinal))
        {
            return Legacy033Outcome.Refused;
        }
        var w = warnings.ToString();
        if (w.Contains("appears already populated", StringComparison.Ordinal)) return Legacy033Outcome.SkipsPopulated;
        Assert.True(w.Length == 0, "no other warning is expected");
        return content == input ? Legacy033Outcome.NoMarker : Legacy033Outcome.Filled;
    }

    [Fact]
    public void Inputs_AreTheExpectedSet()
    {
        // No suffix, previous, discarded: json, plain, single, json+plain, env; totp: json, single, env.
        Assert.Equal(5 + 5 + 5 + 3, WordedTails().Count);
        Assert.Equal(18 * Forms.Length + Anchors.Length, Inputs().Count);
    }

    [Fact]
    public void FrozenCopy_GivesEachInputsExpectedOutcome()
    {
        foreach (var (input, expected) in Inputs())
            Assert.True(Classify(input) == expected, $"{input}: expected {expected}, got {Classify(input)}");
    }

    [Fact]
    public void FrozenCopy_EqualsTheGoldenTable()
    {
        var golden = Legacy033Golden.Rows.ToDictionary(r => r.Input, r => r.Outcome, StringComparer.Ordinal);
        foreach (var (input, _) in Inputs())
        {
            Assert.True(golden.TryGetValue(input, out var recorded), $"the golden table holds every generated input: {input}");
            Assert.True(Classify(input) == recorded, $"{input}: v0.3.3 recorded {recorded}, the copy gives {Classify(input)}");
        }
    }

    /// <summary>Known gaps, recorded as facts: an old check reads 'pin' from 'pin:plain' (it fills nothing).</summary>
    [Fact]
    public void FrozenCheck_ReadsTheNameOfAWordedMarker()
    {
        var m = Legacy033Check.MarkerRegex.Match("k: \"\"  # tswap: pin:plain");
        Assert.True(m.Success);
        Assert.Equal("pin", m.Groups[1].Value);
    }
}
