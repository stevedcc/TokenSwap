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
        foreach (var bytes in new[] { new byte[] { 0x30, 0x0a }, null, "4\n"u8.ToArray() })
            produced.UnionWith(Warnings("{\"attach_ptrace_check\": \"warn\"}", _ => AttachRuleChecks.PtraceScope = () => bytes));
        // Task 4 (GLM r1 I-2): each of the thirteen names allowed alone, with one of its markers on one ancestor: the first of
        // its name-only variables and value markers (D3's order) as an environ entry, or (dtach) its first comm prefix.
        foreach (var group in TerminalMarkers.Groups)
        {
            var (comm, environ) = group.Variables.Count > 0 ? ("bash", group.Variables[0] + "=1\0")
                : group.Values.Count > 0 ? ("bash", $"{group.Values[0].Name}={group.Values[0].Value}\0")
                : (group.Programs[0], "PATH=/usr/bin\0");
            var warnings = Warnings($"{{\"attach_allow_terminals\": [\"{group.Name}\"]}}",
                s => s.Table = FakeProcessTable.Clean().With(900, 1, comm, environ));
            Assert.True(warnings.Count(w => w == AttachRuleChecks.AllowedWarning(group.Name)) == 1, group.Name);
            produced.UnionWith(warnings);
        }
        Assert.Equal(ReportTemplates.AttachWarningLines.Order(StringComparer.Ordinal), produced.Order(StringComparer.Ordinal));
    }
}
