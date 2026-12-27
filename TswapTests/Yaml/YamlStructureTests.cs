using TswapCore.Extract;
using TswapCore.Yaml;
using Xunit;

namespace TswapTests.Yaml;

/// <summary>
/// Stage C of docs/design/2026-12-secretlocator-plan.md: the structure read a host rewrites a YAML text by. Its spans and
/// refusals are MarkerYamlTests' too (the fill reads through it); these are the parts the fill doesn't show.
/// </summary>
public class YamlStructureTests
{
    private static YamlStructure Read(string text)
    {
        var read = YamlStructure.Read(text);
        Assert.Null(read.Failure);
        return read;
    }

    [Fact]
    public void EveryKind_InOrder_WithItsParent()
    {
        var read = Read("a: &x [1, {b: c}]\nd: *x\n");
        Assert.Equal(
            [
                (YamlNodeKind.StreamStart, -1), (YamlNodeKind.DocumentStart, -1), (YamlNodeKind.MappingStart, -1),
                (YamlNodeKind.Scalar, 2), (YamlNodeKind.SequenceStart, 2), (YamlNodeKind.Scalar, 4), (YamlNodeKind.MappingStart, 4),
                (YamlNodeKind.Scalar, 6), (YamlNodeKind.Scalar, 6), (YamlNodeKind.MappingEnd, 4), (YamlNodeKind.SequenceEnd, 2),
                (YamlNodeKind.Scalar, 2), (YamlNodeKind.Alias, 2), (YamlNodeKind.MappingEnd, -1),
                (YamlNodeKind.DocumentEnd, -1), (YamlNodeKind.StreamEnd, -1),
            ],
            read.Nodes.Select(n => (n.Kind, n.Parent)));
        Assert.Equal([2, 4, 6], read.Nodes.Select((n, i) => (n, i)).Where(x => x.n.Kind is YamlNodeKind.MappingStart or YamlNodeKind.SequenceStart).Select(x => x.i));
        Assert.Equal([false, true, true], new[] { 2, 4, 6 }.Select(i => read.Nodes[i].IsFlow));
        Assert.Equal("x", read.Nodes[4].Anchor);
        Assert.Equal("x", read.Nodes[12].Value);
        Assert.Equal([true, false, true, false, true], read.Nodes.Where(n => n.Kind is YamlNodeKind.Scalar).Select(n => n.IsKey));
    }

    [Theory]
    [InlineData("k: v\n", ScannedStyle.Plain)]
    [InlineData("k: 'v'\n", ScannedStyle.SingleQuoted)]
    [InlineData("k: \"v\"\n", ScannedStyle.DoubleQuoted)]
    [InlineData("k: |-\n  v\n", ScannedStyle.Literal)]
    [InlineData("k: >-\n  v\n", ScannedStyle.Folded)]
    public void AScalar_HasItsStyleAndValue(string text, ScannedStyle style)
    {
        var value = Read(text).Nodes.Single(n => n is { Kind: YamlNodeKind.Scalar, IsKey: false });
        Assert.Equal(("v", style, null, null), (value.Value, value.Style!.Value, value.Tag, value.Anchor));
    }

    [Fact]
    public void ATag_IsOnItsNode_ACollectionsToo()
    {
        var read = Read("a: !t v\nb: !s [1]\n");
        Assert.Equal("!t", read.Nodes.Single(n => n.Value is "v").Tag);
        Assert.Equal("!s", read.Nodes.Single(n => n.Kind is YamlNodeKind.SequenceStart).Tag);
    }

    /// <summary>The same failures as the scalar read's, positioned alike: the two share the code that makes them.</summary>
    [Theory]
    [InlineData("a: \"b\n", "parse-error")]
    [InlineData("}\n", "parse-error")]
    [InlineData("pin: \"\"# x\n", "parse-error")]
    [InlineData("deep", "too-deep")]
    [InlineData("deep-pair", "too-deep")]
    public void AFailure_IsTheScalarReadersOwn(string text, string reason)
    {
        if (text is "deep")
            text = new string('[', 65) + new string(']', 65);
        else if (text is "deep-pair")
            text = new string('[', 64) + "a: b" + new string(']', 64);
        var read = YamlStructure.Read(text);
        Assert.Equal(reason, read.Failure!.Reason);
        Assert.Equal(YamlScalarReader.Read(text).Failure, read.Failure);
        Assert.Empty(read.Nodes);
        Assert.Empty(read.Comments);
    }

    /// <summary>A node, printed by a failing assertion or a log, shows no text of the file.</summary>
    [Fact]
    public void ToString_PrintsNoTextOfTheFile()
    {
        var read = Read("k: &canary-a !canary-t canary-v # canary-c\nl: *canary-a\n");
        foreach (var node in read.Nodes)
            Assert.DoesNotContain("canary", node.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("canary", read.ToString() + string.Concat(read.Comments), StringComparison.Ordinal);
    }
}
