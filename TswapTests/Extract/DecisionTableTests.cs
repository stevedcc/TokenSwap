using TswapCore.Extract;
using Xunit;
using Xunit.Abstractions;

namespace TswapTests.Extract;

/// <summary>
/// Brief B6b-2 (#580): a value scalar's judgement as facts, a cell table and an ordered override table. The golden below
/// was written from <see cref="Detection.CellOf"/> before the cell table existed (item 2: twelve of the 36 cells never
/// decide a judgement on either default corpus, so only this catches a transcription error there).
/// </summary>
public sealed class DecisionTableTests(ITestOutputHelper output)
{
    /// <summary>The hits in <see cref="RuleHits"/>' order, one column each: every single-flag member, <c>None</c> left out.</summary>
    private static readonly RuleHits[] Columns =
    [
        RuleHits.K, RuleHits.V, RuleHits.Kubernetes, RuleHits.CapabilityUrl, RuleHits.CapabilityWord, RuleHits.Fallback,
        RuleHits.Entropy, RuleHits.F, RuleHits.Chosen,
    ];

    /// <summary>
    /// D6's 36 cells as <see cref="Detection.CellOf"/> gave them at e3e7e719, one row per <see cref="TableRow"/> and one
    /// column per <see cref="Columns"/> entry: <c>-</c> silent, <c>?</c> suspicious, <c>x</c> excluded-shape, <c>C</c> converted.
    /// </summary>
    private static readonly (TableRow Row, string Cells)[] Golden =
    [
        //                           K V Ku CU CW Fb En F Ch
        (TableRow.ValueExclusion,    "- x - C C - - x -"),
        (TableRow.OperatorExclusion, "- x x ? - - ? x -"),
        (TableRow.BuiltInExclusion,  "- x x C C ? ? x ?"),
        (TableRow.None,              "C C C C C ? ? C C"),
    ];

    private static TableCell CellOfSymbol(string symbol) => symbol switch
    {
        "-" => TableCell.Silent,
        "?" => TableCell.Suspicious,
        "x" => TableCell.ExcludedShape,
        "C" => TableCell.Converted,
        _ => throw new ArgumentException("unknown cell symbol " + symbol),
    };

    /// <summary>The golden itself covers every <see cref="TableRow"/> and every single-flag <see cref="RuleHits"/> once.</summary>
    [Fact]
    public void TheGolden_CoversEveryRowAndEverySingleHit()
    {
        Assert.Equal(Enum.GetValues<TableRow>().Order(), Golden.Select(g => g.Row).Order());
        Assert.Equal(Enum.GetValues<RuleHits>().Where(h => h is not RuleHits.None), Columns);
        Assert.All(Golden, g => Assert.Equal(Columns.Length, g.Cells.Split(' ').Length));
    }

    /// <summary>Each of the 36 (row, hit) cells equals the golden.</summary>
    [Fact]
    public void CellOf_EqualsTheGolden()
    {
        var wrong = new List<string>();
        foreach (var (row, cells) in Golden)
        {
            var symbols = cells.Split(' ');
            for (var i = 0; i < Columns.Length; i++)
                if (Detection.CellOf(row, Columns[i]) is var actual && actual != CellOfSymbol(symbols[i]))
                    wrong.Add($"({row}, {Columns[i]}): {actual}, the golden says {CellOfSymbol(symbols[i])}");
        }
        output.WriteLine($"cells checked against the golden: {Golden.Length * Columns.Length}");
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }
}
