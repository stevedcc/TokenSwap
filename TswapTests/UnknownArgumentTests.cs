using System.Text.RegularExpressions;
using TswapCli;
using Xunit;

namespace TswapTests;

/// <summary>
/// Issue #503: no command runs with an argument it doesn't know. A dropped one is worst when it is a mistyped safety
/// flag (<c>tocomment a.yaml --dryrun</c> wrote the file). Generated from <see cref="Forms"/>, at least one line per
/// subcommand of every registered command but <see cref="NotGenerated"/>: each with an unknown option, with one argument
/// too many, and with each option of the command's help line mistyped (its last letter missing). In process on a
/// <see cref="FleetMachine"/> with no vault, so a command that got past its arguments fails with another text.
/// </summary>
public sealed partial class UnknownArgumentTests : IDisposable
{
    private const string Unknown = "--no-such-option";

    private readonly FleetMachine _m = new("unknown-args");

    public void Dispose() => _m.Dispose();

    /// <summary>
    /// Valid command lines. <c>Open</c>: one more word is not refused with the usage line: the form takes any number, or
    /// (<c>create</c>, <c>rotate</c>) reads it as a length.
    /// </summary>
    private static readonly (string Line, bool Open)[] Forms =
    [
        ("add n", false), ("agent start", false), ("agent serve", false), ("agent stop", false), ("agent status", false),
        ("apply f", false), ("burn n", true), ("burn n why it leaked", true), ("burned", false), ("check f", false), ("completion bash", false),
        ("conflicts", true), ("conflicts n", false), ("conflicts --ack n", false), ("conflicts --clear n", false), ("create n", true),
        ("create n 20", false), ("delete n", false), ("export f", false), ("extract f", true), ("extract rule list", false),
        ("extract rule add key-word w", false), ("extract rule remove key-word w", false),
        ("extract rule set ptrace-check off", false), ("extract rule move attach-setting a b", false),
        ("field unset n a", true), ("field show n", false), ("field adopt n a --from s", true),
        ("get n", false), ("import f", false), ("ingest n", false), ("init", false),
        ("installscript", false), ("list", false), ("migrate", false), ("migrate --to-records", false), ("names", true),
        ("names p*", true), ("prompt", false), ("prompt-hash", false), ("recover --tpm", false), ("redact f", false),
        ("restore n", false), ("restore n --discarded", false), ("rotate n", true), ("rotate n 20", false),
        ("slot request f", false), ("slot approve f g", false), ("slot accept f", false), ("slot merge f", false),
        ("slot add --tpm", false), ("slot enrol --via u@h", false), ("slot stage 0a1b2c3d clean", false), ("slots", false),
        ("tocomment f", false), ("totp n", false), ("vault merge d", false), ("vault reindex", false), ("vault move d", false),
        ("vault accept-rollback n", true), ("vault accept-rollback --all", false), ("vault restore-slots", false),
        ("version", false), ("yubikey setup --touch", false),
    ];

    /// <summary>
    /// Not generated. <c>run</c>: the child's command line. <c>broker</c>: CommandArgumentErrorTests has its usage errors
    /// (on Windows it refuses before it reads an argument, as <c>extract</c>'s scan does: left out there).
    /// </summary>
    private static readonly string[] NotGenerated = ["run", "broker"];

    [GeneratedRegex("--[a-z][a-z0-9-]+")]
    private static partial Regex OptionName();

    public static TheoryData<string> Lines()
    {
        var data = new TheoryData<string>();
        foreach (var (line, open) in Forms)
        {
            if (OperatingSystem.IsWindows() && line == "extract f")
                continue;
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
        Assert.Matches($@"Usage: .*\b{Regex.Escape(line.Split(' ')[0])}\b", stderr);
    }

    /// <summary><c>field set</c>'s own refusal says more than its usage line: it names the word.</summary>
    [Fact]
    public void FieldSet_AnUnknownOption_IsNotAField()
    {
        var (exit, stdout, stderr) = _m.Run("", ["field", "set", "n", "a=b", Unknown]);

        Assert.Equal(1, exit);
        Assert.Equal("", stdout);
        Assert.Contains($"'{Unknown}' is not FIELD=VALUE", stderr);
    }

    /// <summary>A quoted reason that holds an option's name is one argument, so it is a reason and not a refused flag.</summary>
    [Fact]
    public void Burn_AQuotedReasonHoldingAnOption_IsAReason() =>
        Assert.DoesNotContain("Usage: ", _m.Run("", ["burn", "n", "printed by curl --verbose"]).Err);

    [Fact]
    public void EveryRegisteredCommand_IsGenerated_OrNamedAsNot() =>
        Assert.Equal(CommandRegistry.All.Select(c => c.Name).Order(StringComparer.Ordinal),
            Forms.Select(f => f.Line.Split(' ')[0]).Concat(NotGenerated).Distinct().Order(StringComparer.Ordinal));
}
