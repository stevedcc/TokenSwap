using SecretLocator;
using TswapCli;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B5b (#557, #171), item 7: no new <c>elsewhere</c> cascade from common words. <c>userPasswordKey: password</c> is
/// a reference (item 2), not stored, so the twenty comments holding <c>password</c> are not <c>elsewhere</c>; a real
/// value repeated in a comment still is, and <c>user: guest</c> beside <c>password: guest</c> is listed (brief B5g, #557,
/// item 1: a short repeat stored only by F is an <c>elsewhere</c> item, never converted).
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class ElsewhereCascadeTests
{
    /// <summary>Brief B5f (#557), item A: random-looking (an entropy hit), so its repeat in a comment is listed.</summary>
    private const string Mark = "B5B-MARK-71-Zq8vR2mW7kT4pX9n";

    private static string File()
    {
        var text = "auth:\n  userPasswordKey: password\n";
        for (var i = 0; i < 20; i++)
            text += $"## @param auth.password{i} Password for the user\n";
        text += $"db:\n  password: {Mark}\n# the db's was {Mark}\n";
        text += "cache:\n  user: guest\n  password: guest\n";
        return text;
    }

    [Fact]
    public void TheCascade_HasGone()
    {
        using var f = new ScanFixture();
        f.Write("a.yaml", File());
        List<ExtractItem> items;
        using (new RulesSeams(RulesSeams.Fake(f.Rules), f.Calls))
        {
            var result = ExtractScan.Run(new ExtractRequest([Path.Combine(f.Root, "a.yaml")], f.Root, null, ExtractFileFacts.Instance, _ => { }));
            result.Planned?.Dispose();
            items = result.Items.Where(i => i.Action is not ItemAction.None).ToList();
        }

        Assert.True(items.Count == 4, $"{items.Count} items: " + string.Join(", ", items.Select(i => $"{i.Action}:{i.Judgement.Reason}@{i.Line}")));
        var converted = items.Where(i => i.Action is ItemAction.Converted).Select(i => YamlScalarReaderTests.PathText(i.Path)).Order(StringComparer.Ordinal).ToList();
        Assert.True(converted.SequenceEqual(["cache.password", "db.password"]),
            "converted: " + string.Join(", ", converted));
        var elsewhere = items.Where(i => i.Judgement.Reason == ItemReasons.Elsewhere).ToList();
        Assert.True(elsewhere.Count == 2 && elsewhere[0].Source is ItemSource.Comment && elsewhere[0].Line == 25
                && elsewhere[1].Source is ItemSource.Value && elsewhere[1].Line == 27,
            "elsewhere: " + string.Join(", ", elsewhere.Select(i => $"{i.Source}@{i.Line}")));

        foreach (var run in new[] { f.Run("--dry-run", "a.yaml"), f.Run("--dry-run", "--json", "a.yaml") })
            ExtractVaultTests.NoValue(run, "cascade", Mark);
    }
}
