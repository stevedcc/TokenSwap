using System.Text.RegularExpressions;
using TswapCli;
using Xunit;

namespace TswapTests;

/// <summary>
/// Issue #503: no command runs with an argument it doesn't know. A dropped one is worst when it is a mistyped safety
/// flag (<c>tocomment a.yaml --dryrun</c> wrote the file). Generated: every form of every registered command, each
/// with an unknown option, with one argument too many, and with each of the command's own options mistyped (its last
/// letter missing). In process on a <see cref="FleetMachine"/> with no vault, so a command that got past its arguments
/// fails with another text.
/// </summary>
public sealed partial class UnknownArgumentTests : IDisposable
{
    private const string Unknown = "--no-such-option";

    private readonly FleetMachine _m = new("unknown-args");

    public void Dispose() => _m.Dispose();

    /// <summary>A valid command line per form. <c>Open</c>: takes any number of arguments, so none is one too many.</summary>
    private static readonly (string Line, bool Open)[] Forms =
    [
        ("add n", false), ("agent start", false), ("agent serve", false), ("agent stop", false), ("agent status", false),
        ("apply f", false), ("burned", false), ("check f", false), ("completion bash", false), ("conflicts", true),
        ("conflicts n", false), ("create n", true), ("create n 20", false), ("delete n", false), ("export f", false), ("extract f", true),
        ("field show n", false), ("get n", false), ("import f", false), ("ingest n", false), ("init", false),
        ("installscript", false), ("list", false), ("migrate", false), ("migrate --to-records", false), ("names", true),
        ("names p*", true), ("prompt", false), ("prompt-hash", false), ("recover --tpm", false), ("redact f", false),
        ("restore n", false), ("rotate n", true), ("rotate n 20", false), ("slot add --tpm", false), ("slots", false),
        ("tocomment f", false), ("totp n", false), ("vault reindex", false), ("version", false), ("yubikey setup --touch", false),
    ];

    /// <summary>
    /// Not generated. <c>burn</c>: all that follows the name is the free-text reason. <c>run</c>: the child's command
    /// line. <c>broker</c>: refuses Windows before it reads an argument; CommandArgumentErrorTests has its usage errors.
    /// </summary>
    private static readonly string[] NotGenerated = ["burn", "run", "broker"];

    [GeneratedRegex("--[a-z][a-z0-9-]+")]
    private static partial Regex OptionName();

    public static TheoryData<string> Lines()
    {
        var data = new TheoryData<string>();
        foreach (var (line, open) in Forms)
        {
            data.Add($"{line} {Unknown}");
            if (!open)
                data.Add($"{line} one-too-many");
            var options = OptionName().Matches(CommandRegistry.All.Single(c => c.Name == line.Split(' ')[0]).HelpUsage)
                .Select(m => m.Value).Distinct().ToArray();
            foreach (var typo in options.Select(o => o[..^1]).Except(options))
                data.Add($"{line} {typo}");
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(Lines))]
    public void AnArgumentTheCommandDoesNotKnow_IsAUsageError(string line)
    {
        var (exit, stdout, stderr) = _m.Run("", line.Split(' '));

        Assert.Equal(1, exit);
        Assert.Equal("", stdout);
        Assert.Contains("Usage: ", stderr);
    }

    [Fact]
    public void EveryRegisteredCommand_IsGenerated_OrNamedAsNot() =>
        Assert.Equal(CommandRegistry.All.Select(c => c.Name).Order(StringComparer.Ordinal),
            Forms.Select(f => f.Line.Split(' ')[0]).Concat(NotGenerated).Distinct().Order(StringComparer.Ordinal));
}
