using Xunit;

namespace SecretLocator.Tests;

/// <summary>
/// A Compose list entry <c>NAME=value</c> under <c>environment</c> or <c>build.args</c> is judged as its mapping form: what is
/// no entry, and a split entry's spans. Through a command: tswap's own EnvEntriesTests.
/// </summary>
public sealed class EnvEntriesTests
{
    [Theory]
    [InlineData("no =", "services:\n  app:\n    environment:\n      - DB_PASSWORD\n")]
    [InlineData("an option", "services:\n  app:\n    environment:\n      - --password=x\n")]
    [InlineData("under command", "services:\n  app:\n    command:\n      - DB_PASSWORD=hunter2pw\n")]
    [InlineData("a literal block", "services:\n  app:\n    environment:\n      - |\n        DB_PASSWORD=hunter2pw\n")]
    [InlineData("anchored block entry", "services:\n  app:\n    environment:\n      - &a DB_PASSWORD=hunter2pw\n")]
    [InlineData("anchored flow entry", "services:\n  app:\n    environment: [&a \"DB_PASSWORD=hunter2pw\"]\n")]
    [InlineData("tagged flow entry", "services:\n  app:\n    environment: [!!str \"DB_PASSWORD=hunter2pw\"]\n")]
    [InlineData("an escape in the name", "services:\n  app:\n    environment:\n      - \"DB\\x5FPASSWORD=hunter2pw\"\n")]
    [InlineData("an escaped =", "services:\n  app:\n    environment:\n      - \"DB_PASSWORD\\x3Dhunter2pw\"\n")]
    public void NotEntries_KeepTodaysJudgement(string row, string yaml)
    {
        var read = YamlScalarReader.Read(yaml);
        Assert.True(read.Failure is null, row + ": reads");
        foreach (var (s, judged) in read.Scalars.Zip(SecretScan.Judge(read, InputFormat.Yaml, yaml, DetectionRules.BuiltIn).Scalars).Where(p => !p.First.IsKey))
        {
            var context = new ScalarContext(InputFormat.Yaml, false, yaml);
            var (scalar, judgement) = (judged.Scalar, judged.Judgement);
            Assert.True(ReferenceEquals(scalar, s), row + ": not split");
            Assert.True(judgement == Detection.Judge(s, context, DetectionRules.BuiltIn), row + ": today's judgement");
        }
    }

    private static (ScannedScalar Split, string Text) SplitOf(string yaml)
    {
        var read = YamlScalarReader.Read(yaml);
        var split = SecretScan.Judge(read, InputFormat.Yaml, yaml, DetectionRules.BuiltIn).Scalars.Select(s => s.Scalar).Single(s => s.Env is not null);
        Assert.NotNull(split.Env);
        return (split, yaml);
    }

    [Theory]
    [InlineData("environment: [\"A_PASSWORD=v\"]  # note [x]\n", "]")]
    [InlineData("environment: [\n  \"A_PASSWORD=v\"\n]\n", "")]
    [InlineData("environment: [ \"A_PASSWORD=v\" , ]\n", " , ]")]
    public void Flow_InsertAt(string yaml, string keptAfterTheQuote)
    {
        var (split, text) = SplitOf(yaml);
        Assert.Equal(ScalarPosition.EnvEntry, split.Position);
        Assert.Equal(keptAfterTheQuote, text[split.End..split.Env!.InsertAt!.Value]);
    }

    [Theory]
    [InlineData("environment:\n  - A_PASSWORD=v1\n", ScannedStyle.Plain)]
    [InlineData("environment:\n  - 'A_PASSWORD=v1'\n", ScannedStyle.SingleQuoted)]
    [InlineData("environment:\n  - \"A_PASSWORD=v1\"\n", ScannedStyle.DoubleQuoted)]
    public void Span_IsTheRawValuePart(string yaml, ScannedStyle style)
    {
        var (split, text) = SplitOf(yaml);
        Assert.Equal(style, split.Style);
        Assert.Equal("v1", text[split.Env!.ValueStart..split.Env.ValueEnd]);
        if (style is not ScannedStyle.Plain)
            Assert.Equal(text[split.Start], text[split.Env.ValueEnd]);
        Assert.Equal(split.End, split.Env.InsertAt);
        Assert.Equal(ScalarPosition.EnvEntry, split.Position);
    }
}
