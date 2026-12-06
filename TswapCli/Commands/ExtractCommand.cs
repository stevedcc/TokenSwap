using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;

namespace TswapCli.Commands;

/// <summary>
/// Brief T72b (#171): <c>tswap extract</c>. Every T72b run is a dry run: it finds secrets in YAML and JSON files and
/// reports what a real run would do, without the vault and without a value. <c>extract rule</c> lists and changes the
/// operator rules file (D9). The whole of <see cref="Execute"/> runs inside D12's catch.
/// </summary>
internal sealed class ExtractCommand : ICliCommand
{
    public string Name => "extract";

    public string HelpUsage =>
        "extract [--dry-run] [--json] [--prefix P] <file-or-folder ...> | extract rule list | extract rule <add|remove> <kind> <text>";

    public string Description => "Find secrets in YAML and JSON files (never prints a value)";

    public bool RequiresSudo => false;

    /// <summary>T72b opens no vault, and the <c>rule</c> commands must never resolve the user's config folder (B3: true).</summary>
    public bool NeedsVault => false;

    /// <summary>D8: hardening, replaced by in-process tests (the test host must stay dumpable).</summary>
    internal static Action<Action<string>> Harden = ProcessHardening.HardenExtract;

    /// <summary>The file facts (null: the real ones; tests set it in <c>StaticSeamCollection</c> and reset it in <c>finally</c>).</summary>
    internal static IExtractFileFacts? FileFactsForTests;

    public const string HelpSentence =
        "A rule is a word or a short prefix, never a whole value: it sits in argv, your shell history and a world-readable file.";

    public const string NotInThisVersion =
        "'tswap extract rule add attach-setting' and 'rule move' aren't in this version: they need the vault. Nothing was read or written.";

    public const string WindowsRefusal =
        "extract's operator rules aren't supported on Windows: tswap can't yet check that a file there can be changed only by administrators.";

    public const string ForeignNamespaceRefusal =
        "This command runs only in the system's own user namespace, not inside a container's or 'unshare''s: there, file ownership can be faked. Nothing was read or written.";

    public const string KernelRefusal =
        "This command needs Linux 6.11 or later to check that it runs in the system's own user namespace. Nothing was read or written.";

    public const string MountWarning =
        "Warning: tswap can't prove this is the system's own mount namespace (Linux 6.17 or later, outside any container). The rules file seen here may not be the host's, and extract applies it only where it can prove both.";

    public const string PrivilegeRefusal = "extract runs as the vault user, without sudo or elevation (an operator mode isn't built yet).";

    public const string DryRunOnly = "'tswap extract' can only do a dry run in this version; run it with --dry-run.";

    /// <summary>D12's internal-error text: the exception's type name only, never its message.</summary>
    public static string InternalError(Exception ex) => $"extract stopped on an internal error ({ex.GetType().Name}); nothing was changed.";

    private static readonly Dictionary<string, string> Kinds = new(StringComparer.Ordinal)
    {
        ["key-word"] = DetectionRulesFile.KeyWordsList,
        ["value-prefix"] = DetectionRulesFile.ValuePrefixesList,
        ["exclude-key"] = DetectionRulesFile.ExcludeKeysList,
        ["exclude-path"] = DetectionRulesFile.ExcludePathsList,
    };

    public int Execute(CommandContext ctx, string[] args)
    {
        try
        {
            return args is ["rule", .. var rest] ? Rule(ctx, rest) : Scan(ctx, args);
        }
        catch (TswapException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new TswapException(InternalError(ex));
        }
    }

    // ------------------------------------------------------------------ the scan

    private int Scan(CommandContext ctx, string[] args)
    {
        if (ctx.ElevationLookup?.Invoke() ?? Environment.IsPrivilegedProcess)
            throw new TswapException(PrivilegeRefusal);
        throw new TswapException(DryRunOnly);
    }

    // ------------------------------------------------------------------ extract rule

    private string RuleUsage(CommandContext ctx) =>
        $"{ctx.Prefix} extract rule list | sudo {ctx.Prefix} extract rule <add|remove> <key-word|value-prefix|exclude-key|exclude-path> <text> | " +
        $"sudo {ctx.Prefix} extract rule remove attach-setting <location>\n{HelpSentence}";

    private int Rule(CommandContext ctx, string[] args)
    {
        if (args is [] or ["--help"] or ["-h"])
        {
            ctx.Console.Out.WriteLine($"Usage: {RuleUsage(ctx)}");
            return 0;
        }
        if (args is ["move", ..] or ["add", "attach-setting", ..])
            throw new TswapException(NotInThisVersion);
        string? list = null;
        bool add = false;
        switch (args)
        {
            case ["list"]:
                break;
            case ["add" or "remove", var kind, _] when Kinds.TryGetValue(kind, out var named):
                list = named;
                add = args[0] == "add";
                break;
            case ["remove", "attach-setting", _]:
                list = DetectionRulesFile.AttachSettingsList;
                break;
            default:
                throw new UsageException(RuleUsage(ctx));
        }

        var location = DetectionRulesFile.Current;
        if (location.Platform is ProcessHardening.Platform.Windows)
        {
            if (list is not null)
                throw new TswapException(WindowsRefusal);
            return List(ctx, location);
        }
        if (location.Platform is ProcessHardening.Platform.Linux)
        {
            var proof = NamespaceProbe.Probe();
            if (!proof.UserProved)
                throw new TswapException(proof.Outcome is NamespaceOutcome.KernelTooOld ? KernelRefusal : ForeignNamespaceRefusal);
            if (!proof.Proved)
                ctx.Console.Error.WriteLine(MountWarning);
        }
        if (list is null)
            return List(ctx, location);

        var command = add ? "extract rule add" : "extract rule remove";
        ctx.RequireSudo(command);
        var text = args[2];
        var invalid = list == DetectionRulesFile.AttachSettingsList
            ? AttachEntry.LocationReason(text) is { } reason ? $"The location isn't valid: it {reason}." : null
            : text.Length == 0 ? $"The {args[1]} is empty." : DetectionRulesFile.EntryRule(list, text) is { } rule ? $"A {args[1]} {rule}" : null;
        if (invalid is not null)
            throw new TswapException(invalid);
        ctx.Console.Out.WriteLine(DetectionRulesFile.Change(list, text, add, ctx.Console.Error.WriteLine));
        return 0;
    }

    /// <summary>`rule list`: the built-in lists, the operator file and the current folder's repository file; never a MAC.</summary>
    private static int List(CommandContext ctx, RulesLocation location)
    {
        var o = ctx.Console.Out;
        static string S(string text) => Validation.TerminalSafeLine(text);
        static string Join(IEnumerable<string> items) => string.Join(", ", items.Select(S));
        o.WriteLine($"Built-in key words: {Join(KeyWords.BuiltInWords)}");
        o.WriteLine($"Built-in key word pairs: {Join(KeyWords.BuiltInPairs)}");
        o.WriteLine($"Built-in value prefixes: {Join(ValueShapes.VendorPrefixes)}, sk- and hf_ (not after a letter or digit), AKIA and ASIA (then 16 of 0-9 and A-Z)");
        o.WriteLine("Built-in key exclusions: a last key with the word 'existing', or whose last word is name, ref, file or path");
        if (location.Platform is ProcessHardening.Platform.Windows)
        {
            o.WriteLine("Operator rules file: (not supported on Windows)");
        }
        else
        {
            var rules = DetectionRulesFile.LoadOperator(ctx.Console.Error.WriteLine, checkNamespaces: false);
            switch (rules.Status)
            {
                case OperatorRulesStatus.None:
                    o.WriteLine("Operator rules file: (none)");
                    break;
                case OperatorRulesStatus.Ignored:
                    o.WriteLine($"Operator rules file: (ignored: {rules.Reason})");
                    break;
                case OperatorRulesStatus.Applied when rules.Invalid is { } invalid:
                    o.WriteLine($"Operator rules file: (invalid: {S(invalid)})");
                    break;
                default:
                    o.WriteLine($"Operator rules file: {S(location.Path)}");
                    WriteLists(o, rules.Content, operatorFile: true);
                    break;
            }
        }
        var root = DetectionRulesFile.WorkTreeOf(ctx.Env.CurrentDirectory());
        if (root is null)
        {
            o.WriteLine("Repository file: (none)");
            return 0;
        }
        var (content, error) = DetectionRulesFile.TryLoadRepository(root, ctx.Console.Error.WriteLine);
        if (error is not null)
            o.WriteLine($"Repository file: (invalid: {S(error)})");
        else if (content is null)
            o.WriteLine("Repository file: (none)");
        else
        {
            o.WriteLine($"Repository file: {S(DetectionRulesFile.RepositoryPath(root))}");
            WriteLists(o, content, operatorFile: false);
        }
        return 0;
    }

    private static void WriteLists(TextWriter o, RulesContent content, bool operatorFile)
    {
        static string S(string text) => Validation.TerminalSafeLine(text);
        static string Join(IEnumerable<string> items) => items.Any() ? string.Join(", ", items.Select(S)) : "(empty)";
        o.WriteLine($"  key_words: {Join(content.KeyWords)}");
        if (!operatorFile)
            return;
        o.WriteLine($"  value_prefixes: {Join(content.ValuePrefixes)}");
        o.WriteLine($"  exclude_keys: {Join(content.ExcludeKeys)}");
        o.WriteLine($"  exclude_paths: {Join(content.ExcludePaths)}");
        o.WriteLine(content.AttachSettings.Count == 0 ? "  attach_settings: (empty)" : "  attach_settings:");
        foreach (var entry in content.AttachSettings)
            o.WriteLine($"    {S(entry.Id)}  {S(entry.Location)}");
    }
}
