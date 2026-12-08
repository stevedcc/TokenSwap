using TswapCore;
using TswapCore.Fields;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>Brief B3b (#171), Task 2 (D4): one label per edit, <see cref="FieldEdit.Who"/>.</summary>
public sealed class FieldEditsWhoTests
{
    private static readonly FieldWho Extract = new("a1a1a1a1", "steve", Elevated: false, Terminal: false, By: "extract");
    private static readonly FieldWho Attach = new("a1a1a1a1", "steve", Elevated: false, Terminal: false, By: "extract:0123456789abcdef");
    private static readonly FieldWho Ops = new("b2b2b2b2", "steve", Elevated: false, Terminal: false, By: "ops");
    private static readonly FieldWho Owner = new("c3c3c3c3", "steve", Elevated: true, Terminal: true, By: null);

    private static readonly Stamp Since = new(new Hlc(1_800_000_000_000, 0), new byte[KeyringFormat.OriginIdSize]);

    private static Stamp At(int ms) => new(new Hlc(Since.Hlc.PhysicalMs + ms, 0), Since.Origin);

    [Fact]
    public void EditWho_Wins()
    {
        var current = new FieldSet(Since,
        [
            new FieldEntry("consumers", "old", false, At(1), Ops, []),
            new FieldEntry("token_url", "https://old.example", false, At(2), Owner, []),
        ]);
        var stamps = new Queue<Stamp>([At(10), At(11)]);

        var result = FieldEdits.Apply(current,
            [new FieldEdit("consumers", "new"), new FieldEdit("token_url", "https://new.example") { Who = Attach }],
            Extract, stamps.Dequeue, "s");

        Assert.Equal("extract", result.Get("consumers")!.Who.By);
        Assert.Equal("extract:0123456789abcdef", result.Get("token_url")!.Who.By);
        Assert.Equal(Ops, Assert.Single(result.Get("consumers")!.History).Who);
        Assert.Equal(Owner, Assert.Single(result.Get("token_url")!.History).Who);
    }

    [Fact]
    public void CapsUnchanged()
    {
        var current = new FieldSet(Since,
            [.. Enumerable.Range(0, FieldRules.MaxLiveFields).Select(i => new FieldEntry($"f{i:D2}", "v", false, At(1), Ops, []))]);

        var without = Assert.Throws<TswapException>(() =>
            FieldEdits.Apply(current, [new FieldEdit("extra", "x")], Extract, () => At(10), "s"));
        var with = Assert.Throws<TswapException>(() =>
            FieldEdits.Apply(current, [new FieldEdit("extra", "x") { Who = Attach }], Extract, () => At(10), "s"));

        Assert.Equal(without.Message, with.Message);
    }
}
