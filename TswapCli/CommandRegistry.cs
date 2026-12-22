using TswapCli.Commands;
using TswapCore;

namespace TswapCli;

/// <summary>
/// Ordered command list + dispatch. The help screen's per-command lines are generated
/// from each command's metadata, so adding a command means one class + one entry here.
/// </summary>
public static class CommandRegistry
{
    // Order defines the help screen layout (non-sudo first, matching historical output).
    private static readonly ICliCommand[] Commands =
    [
        new InitCommand(),
        new SlotCommand(),
        new MigrateCommand(),
        new CreateCommand(),
        new IngestCommand(),
        new RotateCommand(),
        new NamesCommand(),
        new SlotsCommand(),
        new YubiKeyCommand(),
        new AgentCommand(),
        new RunCommand(),
        new TotpCommand(),
        new CheckCommand(),
        new RedactCommand(),
        new ToCommentCommand(),
        new ExtractCommand(),
        new ApplyCommand(),
        new BurnCommand(),
        new BurnedCommand(),
        new ConflictsCommand(),
        new FieldCommand(),
        new PromptCommand(),
        new PromptHashCommand(),
        new InstallScriptCommand(),
        new AddCommand(),
        new GetCommand(),
        new ListCommand(),
        new DeleteCommand(),
        new RestoreCommand(),
        new ExportCommand(),
        new ImportCommand(),
        new VaultCommand(),
        new RecoverCommand(),
        new CompletionCommand(),
        new BrokerCommand(),
        new VersionCommand(),
    ];

    /// <summary>All registered commands in help/display order. Read by
    /// <see cref="Commands.CompletionCommand"/> to generate shell completions.</summary>
    public static IReadOnlyList<ICliCommand> All => Commands;

    /// <summary>
    /// Brief T52 (#403): whether <paramref name="args"/> run a command that prints secret values
    /// (<see cref="ICliCommand.PrintsSecretValues"/>), found as <see cref="Dispatch"/> finds it: the global flags
    /// skipped, the name lower-cased culture-free (#464). False for no command or an unknown one. <c>--version</c> is not mapped here; it prints no value.
    /// </summary>
    public static bool PrintsSecretValues(string[] args)
    {
        var (_, commandArgs) = CliEnvironment.SplitGlobalFlags(args);
        if (commandArgs is not [var first, ..])
            return false;
        var name = CommandWord(first);
        return Find(name)?.PrintsSecretValues ?? false;
    }

    /// <summary>The first registered command with this name (as <see cref="CommandWord"/> gives it), or null.</summary>
    private static ICliCommand? Find(string name) => Commands.FirstOrDefault(c => c.Name == name);

    /// <summary>Issue #464: a command word as the registry matches it, lower-cased culture-free (as
    /// <see cref="VersionCommand.IsBareRequest"/> does): under tr-TR, ToLower() turns INIT into "\u0131n\u0131t" (dotless i).</summary>
    private static string CommandWord(string word) => word.ToLowerInvariant();

    public static int Dispatch(CommandContext ctx, string[] args)
    {
        if (args is [] or ["--help" or "-h" or "help", ..])
        {
            PrintHelp(ctx);
            return 0;
        }

        var name = CommandWord(args[0]);
        // Brief T18: `--version` with more after it is the version command's usage error (alone, CliHost answers it).
        if (name == "--version")
            name = "version";
        var command = Find(name)
            ?? throw new TswapException($"Unknown command: {name}");

        var commandArgs = args.Skip(1).ToArray();
        // Brief T26: run's leading options are scanned past an '--env' value and up to '--' (RunCommand.LeadingOptions).
        var leading = command is RunCommand ? RunCommand.LeadingOptions(commandArgs) : commandArgs;
        if (AsksForHelp(leading))
        {
            PrintCommandHelp(ctx, command);
            return 0;
        }

        if (HasGlobalFlagAmongOptions(leading))
            throw new TswapException(
                $"'-v'/'--verbose' is a global flag: global flags go before the command, e.g. '{ctx.Prefix} -v {command.Name} ...'. " +
                $"(After the command's first argument, -v belongs to the command: '{ctx.Prefix} run grep -v ...'.)");

        ctx.ClassicVaultAllowed = command.WorksOnClassicVault;
        return command.Execute(ctx, commandArgs);
    }

    /// <summary>
    /// T7 fix round 1: <c>-v</c>/<c>--verbose</c> among a command's options before its first
    /// positional argument (<c>tswap names -v</c>) would be silently ignored, so it gets a hint.
    /// No command has a <c>-v</c> of its own; after the first positional it is the command's
    /// (a burn reason, <c>run</c>'s child command line), as for <c>--help</c>.
    /// </summary>
    private static bool HasGlobalFlagAmongOptions(string[] commandArgs) =>
        AmongLeadingOptions(commandArgs, "-v", "--verbose");

    /// <summary>
    /// `--help`/`-h` print a command's usage and never run it (#177: `init --help` used to
    /// start a YubiKey initialisation). Only among the options before the command's first
    /// positional argument: after it, `-h` is a value (`burn leaked-key -h` burns with reason
    /// "-h", not exit 0 without burning), and for `run` everything from the child command on
    /// is the child's command line (`run curl --help` runs `curl --help`).
    /// </summary>
    private static bool AsksForHelp(string[] commandArgs) =>
        AmongLeadingOptions(commandArgs, "--help", "-h");

    /// <summary>Whether <paramref name="first"/> or <paramref name="second"/> (compared ordinally) is among the
    /// options before the first positional argument: the scan stops at the first argument without a leading '-'.</summary>
    private static bool AmongLeadingOptions(string[] commandArgs, string first, string second)
    {
        foreach (var arg in commandArgs)
        {
            if (arg == first || arg == second)
                return true;
            if (!arg.StartsWith('-'))
                return false;
        }
        return false;
    }

    private static void PrintCommandHelp(CommandContext ctx, ICliCommand command)
    {
        var o = ctx.Console.Out;
        o.WriteLine($"Usage: {(command.RequiresSudo ? "sudo " : "")}{ctx.Prefix} {command.HelpUsage}");
        o.WriteLine();
        o.WriteLine(command.Description);
    }

    private static void PrintHelp(CommandContext ctx)
    {
        var p = ctx.Prefix;
        var o = ctx.Console.Out;
        o.WriteLine("tswap - hardware-backed secret manager");
        o.WriteLine("\nUsage:");
        foreach (var c in Commands.Where(c => !c.RequiresSudo))
            o.WriteLine($"  {p} {c.HelpUsage,-20}    {c.Description}");
        foreach (var c in Commands.Where(c => c.RequiresSudo))
            o.WriteLine($"  [sudo] {p} {c.HelpUsage,-13}    {c.Description}");
        o.WriteLine("\nCommands marked [sudo] require elevated privileges.");
        o.WriteLine("Add -v or --verbose (before the command) for detailed output about the hardware keys; for extract, it also");
        o.WriteLine("explains each item (the rules that hit it, never a value) and lists the values a rule hit that were silenced.");
        o.WriteLine("\nEnvironment:");
        o.WriteLine("  TSWAP_CONFIG_DIR    the config folder to use (overrides everything below)");
        o.WriteLine("  Under sudo (sudo -i included), tswap uses the vault of the user who ran sudo:");
        o.WriteLine("  SUDO_USER's home from the system's user database, checked against SUDO_UID.");
        o.WriteLine("  TSWAP_YUBIKEY_SERIAL the YubiKey to unlock with when several are plugged in (sudo drops");
        o.WriteLine("                      it unless kept, e.g. sudo --preserve-env=TSWAP_YUBIKEY_SERIAL; intended).");
        o.WriteLine("  TSWAP_AGENT_SOCK    the tswap agent's socket (default: one per vault in the vault user's run folder;");
        o.WriteLine("                      sudo drops it, and finds that user's agent by the vault folder's owner).");
        o.WriteLine("  With several keys and no terminal, tswap never prompts: it tries the keys with a slot,");
        o.WriteLine("  no-touch first, then unknown, then touch-required. On a terminal it asks (on stderr),");
        o.WriteLine("  offering the touch-required key as the default.");
        o.WriteLine("\nExamples:");
        o.WriteLine($"  {p} create storj-pass");
        o.WriteLine($"  kubectl get secret db-pass -o jsonpath='{{{{.data.password}}}}' | base64 -d | {p} ingest db-pass");
        o.WriteLine($"  {p} run rclone sync --password {{{{storj-pass}}}} /data remote:backup");
        o.WriteLine($"  {p} check values.yaml");
        o.WriteLine($"  {p} check ./helm/");
        o.WriteLine($"  {p} redact values.yaml");
        o.WriteLine($"  {p} tocomment values.yaml --dry-run");
        o.WriteLine($"  {p} tocomment values.yaml");
        o.WriteLine($"  {p} run helm upgrade --install app ./chart -f {{{{@values.yaml}}}}");
        o.WriteLine($"  sudo {p} apply values.yaml > deployed.yaml");
        o.WriteLine($"  {p} burn db-pass \"accidentally logged\"");
        o.WriteLine($"  sudo {p} get storj-pass");
        o.WriteLine($"  sudo {p} list");
        o.WriteLine("\nPrerequisites:");
        o.WriteLine("  - A YubiKey: prepare its slot 2 for challenge-response with a touch requirement (recommended):");
        o.WriteLine($"    {p} yubikey setup --touch");
        o.WriteLine("    (without --touch the key answers any process that can reach it: less secure)");
        o.WriteLine("  - A TPM (Windows, Linux) or the Secure Enclave (macOS) needs no preparation.");
        o.WriteLine("  - Linux and YubiKeys: your user needs access to the key's hidraw device, which Yubico's udev rule gives.");
        o.WriteLine($"  - For [sudo] commands: copy tswap to /usr/local/bin");
    }
}
