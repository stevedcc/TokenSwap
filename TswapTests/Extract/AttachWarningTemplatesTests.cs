using TswapCli;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3d (#171), D2 and D4: <see cref="ReportTemplates.AttachWarningLines"/>, the warnings rule add|move attach-setting
/// prints before the vault opens, is a pinned copy; each line is produced here through <see cref="AttachRuleChecks.Check"/>
/// (the <c>Warnings</c> it returns), and the list holds no line no path produced.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class AttachWarningTemplatesTests : IDisposable
{
    private const string L = "/srv/app/config.yaml#auth.token_url@1";
    private readonly FleetMachine _machine = new("attach-warnings");

    public void Dispose() => _machine.Dispose();

    private IReadOnlyList<string> Warnings(string json, Action<AttachSeams> setup)
    {
        using var s = new AttachSeams(RulesSeams.Fake(new FakeRulesFileSystem().WithFile(json)));
        setup(s);
        var ctx = _machine.Context(new FakeConsole(""), ["extract", "rule", "add", "attach-setting", L]);
        var result = AttachRuleChecks.Check(ctx, "add", [L]);
        result.Terminal.Dispose();
        return result.Warnings;
    }

    [Fact]
    public void EachProduced_NoneExtra()
    {
        var produced = new HashSet<string>(StringComparer.Ordinal);
        foreach (var bytes in new[] { new byte[] { 0x30, 0x0a }, null })
            produced.UnionWith(Warnings("{\"attach_ptrace_check\": \"warn\"}", _ => AttachRuleChecks.PtraceScope = () => bytes));
        Assert.Equal(ReportTemplates.AttachWarningLines.Order(StringComparer.Ordinal), produced.Order(StringComparer.Ordinal));
    }
}
