using TswapCore;
using TswapCore.Markers;
using Xunit;
using static TswapTests.Markers.MarkerFillTests;

namespace TswapTests.Markers;

/// <summary>
/// Brief B3a (#171), D7: <see cref="MarkerFill.FillInserted"/>, T73's fill restricted to the markers extract inserted:
/// every other comment is skipped, the safety net runs only on the inserted markers' lines, and the three style refusals
/// are typed (<see cref="MarkerStyleException"/>). <see cref="MarkerFill.Fill"/> itself is unchanged.
/// </summary>
public sealed class FillInsertedTests
{
    private static int At(string content, string marker) => content.IndexOf(marker, StringComparison.Ordinal);

    [Fact]
    public void FillInserted_IgnoresOtherMarkers()
    {
        var content = "a: \"# tswap: x\"\nb: \"\"  # tswap: s\n";
        var db = Db(("s", S("Zq9-s-value")));

        var filled = MarkerFill.FillInserted(content, new HashSet<int> { At(content, "# tswap: s") }, db);

        Assert.Equal("a: \"# tswap: x\"\nb: \"Zq9-s-value\"  # tswap: s\n", filled);
        // The whole fill refuses the same text (marker-shaped text inside a value).
        Assert.Throws<TswapException>(() => MarkerFill.Fill(content, db, TextWriter.Null));
    }

    [Fact]
    public void FillInserted_SkipsAMalformedMarkerElsewhere()
    {
        var content = "x: \"\"  # tswap: n:bogus\nb: \"\"  # tswap: s\n";
        var filled = MarkerFill.FillInserted(content, new HashSet<int> { At(content, "# tswap: s") }, Db(("s", S("v-Zq9"))));

        Assert.Equal("x: \"\"  # tswap: n:bogus\nb: \"v-Zq9\"  # tswap: s\n", filled);
    }

    [Fact]
    public void FillInserted_SafetyNetOnItsLines()
    {
        var content = "b: \"\"  # tswap: s  # tswap: t\n";
        var ex = Assert.Throws<TswapException>(() =>
            MarkerFill.FillInserted(content, new HashSet<int> { At(content, "# tswap: s") }, Db(("s", S("v-Zq9")), ("t", S("w-Zq9")))));

        Assert.IsNotType<MarkerStyleException>(ex);
    }

    [Fact]
    public void FillInserted_StyleRefusals_AreTyped()
    {
        var single = "b: \"\"  # tswap: s:single\n";
        var plain = "b: \"\"  # tswap: s:plain\n";
        var db = Db(("s", S("line\nbreak", plainType: "str/str")));

        Assert.Throws<MarkerStyleException>(() => MarkerFill.FillInserted(single, new HashSet<int> { At(single, "#") }, db));
        Assert.Throws<MarkerStyleException>(() => MarkerFill.FillInserted(plain, new HashSet<int> { At(plain, "#") }, db));
        // Fill keeps throwing T73's exact type.
        Assert.IsType<TswapException>(Assert.ThrowsAny<TswapException>(() => MarkerFill.Fill(single, db, TextWriter.Null)), exactMatch: true);
    }

    [Fact]
    public void FillInserted_WritesNoWarning_AndFillsBurnedAndSpaceForm()
    {
        var content = "b: \"\"  # tswap: s\n";
        var filled = MarkerFill.FillInserted(content, new HashSet<int> { 3 + 4 }, Db(("s", S("Zq9-v", burned: true))));
        Assert.Equal("b: \"Zq9-v\"  # tswap: s\n", filled);
    }
}
