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

    public const string PrefixEmpty = "--prefix leaves nothing once it is made a name part ([a-z0-9_-]).";

    private int Scan(CommandContext ctx, string[] args)
    {
        if (ctx.ElevationLookup?.Invoke() ?? Environment.IsPrivilegedProcess)
            throw new TswapException(PrivilegeRefusal);
        var (dryRun, json, prefix, paths) = Options(ctx, args);
        if (!dryRun)
            throw new TswapException(DryRunOnly);
        Harden(line => ctx.Console.Error.WriteLine(line));
        var request = new ExtractRequest(paths, ctx.Env.CurrentDirectory(), prefix, FileFactsForTests ?? ExtractFileFacts.Instance,
            line => ctx.Console.Error.WriteLine(line));
        var result = ExtractScan.Run(request);
        var exit = ExitCode(result);
        if (json)
            ctx.Console.Out.WriteLine(System.Text.Json.JsonSerializer.Serialize(Json(result), CliJsonContext.Default.ExtractReport));
        else
            // Rendered whole before the first write, so a failure while rendering leaves stdout empty (exit 1 means empty).
            foreach (var line in TextReport(result).ToList())
                ctx.Console.Out.WriteLine(line);
        return exit;
    }

    /// <summary>D1.3: <c>--dry-run</c>, <c>--json</c> and <c>--prefix P</c>, strictly, anywhere before <c>--</c>.</summary>
    private (bool DryRun, bool Json, string? Prefix, List<string> Paths) Options(CommandContext ctx, string[] args)
    {
        bool dryRun = false, json = false, rest = false;
        string? prefix = null;
        var paths = new List<string>();
        UsageException Usage() => new($"{ctx.Prefix} {HelpUsage}");
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (rest)
            {
                paths.Add(arg);
                continue;
            }
            switch (arg)
            {
                case "--":
                    rest = true;
                    break;
                case "--dry-run":
                    if (dryRun) throw Usage();
                    dryRun = true;
                    break;
                case "--json":
                    if (json) throw Usage();
                    json = true;
                    break;
                case "--prefix":
                    if (prefix is not null || i + 1 >= args.Length) throw Usage();
                    prefix = args[++i];
                    break;
                default:
                    if (arg.StartsWith('-')) throw Usage();
                    paths.Add(arg);
                    break;
            }
        }
        if (paths.Count == 0)
            throw Usage();
        if (prefix is not null && OutputRedaction.NameForm(prefix).Length == 0)
            throw new TswapException(PrefixEmpty);
        return (dryRun, json, prefix, paths);
    }

    /// <summary>D12: 3 for any item left in place; 2 for a suspicious item, a file not read, or rules ignored or unverified; else 0.</summary>
    internal static int ExitCode(ExtractScanResult result)
    {
        if (result.Items.Any(i => i.Action is ItemAction.LeftInPlace))
            return 3;
        if (result.Items.Any(i => i.Action is ItemAction.Suspicious) || result.Files.Any(f => !f.Read)
            || result.OperatorRules.Status is OperatorRulesStatus.Ignored or OperatorRulesStatus.Unverified)
            return 2;
        return 0;
    }

    /// <summary>The stdout line D8's or D9's warning repeats last, or null.</summary>
    private static string? RulesLine(OperatorRules rules) => rules.Status switch
    {
        OperatorRulesStatus.Unverified => DetectionRulesFile.NotAppliedWarning(rules.Reason!),
        OperatorRulesStatus.Ignored => DetectionRulesFile.IgnoredWarning(rules.RealPath ?? DetectionRulesFile.Current.Path, rules.Reason!),
        _ => null,
    };

    private static string ActionText(ItemAction action) => action switch
    {
        ItemAction.Converted => "converted",
        ItemAction.LeftInPlace => "left-in-place",
        _ => "suspicious",
    };

    private static IEnumerable<string> TextReport(ExtractScanResult result)
    {
        foreach (var file in result.Files)
        {
            var entry = file.Entry;
            if (!file.Read)
            {
                var reason = ReportTemplates.FileReason(entry.Reason ?? entry.Result?.Failure?.Reason ?? "internal-error", entry.Format);
                yield return entry.Line is { } line
                    ? entry.Column is { } column
                        ? ReportTemplates.Fill(string.Format(ReportTemplates.NotReadLineColumn, reason), file.DisplayPath, line, column)
                        : ReportTemplates.Fill(string.Format(ReportTemplates.NotReadLine, reason), file.DisplayPath, line)
                    : ReportTemplates.Fill(string.Format(ReportTemplates.NotRead, reason), file.DisplayPath);
                continue;
            }
            var items = result.Items.Where(i => i.File == file).ToList();
            var notes = result.Notes.Where(n => n.File == file).ToList();
            if (items.Count == 0 && notes.Count == 0)
                continue;
            yield return ReportTemplates.Fill(ReportTemplates.FileHeader, file.DisplayPath);
            var lines = items.Select(i => (Line: i.Line, Column: i.Column, Text: (IEnumerable<string>)
                    [ItemLine(i), .. result.WouldAttach.Where(w => w.Setting == i).Select(w =>
                        ReportTemplates.Fill(ReportTemplates.WouldAttach, w.TargetName, w.Field))]))
                .Concat(notes.Where(n => n.Line is not null).Select(n => (Line: n.Line!.Value, Column: int.MaxValue, Text: (IEnumerable<string>)[NoteLine(n)])))
                .OrderBy(l => l.Line).ThenBy(l => l.Column);
            foreach (var line in lines.SelectMany(l => l.Text))
                yield return line;
            foreach (var note in notes.Where(n => n.Line is null))
                yield return ReportTemplates.Fill(ReportTemplates.NoteNotInFile, note.KeyPathText.WithLocation(note.Document, note.Duplicate));
        }
        if (result.Suggestions.Count > 0)
        {
            yield return "";
            yield return ReportTemplates.SettingsHeading;
            foreach (var suggestion in result.Suggestions)
            {
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.SettingLine, suggestion.Shape), suggestion.Item.File.DisplayPath,
                    suggestion.Item.Line, suggestion.LocationKey, suggestion.Item.Name!);
                yield return suggestion.RuleEntry is { } entry
                    ? ReportTemplates.Fill(ReportTemplates.RuleLine, entry)
                    : string.Format(ReportTemplates.RuleNoteLine, suggestion.RuleNote);
            }
        }
        var c = Counts(result);
        yield return "";
        yield return ReportTemplates.Fill(string.Format(ReportTemplates.Summary,
                c.LeftInPlace == 1 ? "plaintext secret" : "plaintext secrets", c.Suspicious == 1 ? "suspicious value" : "suspicious values",
                c.FilesNotRead == 1 ? "file" : "files", c.Other == 1 ? "file" : "files"),
            c.Converted, c.New, c.Reused, c.LeftInPlace, c.NotStored, c.Suspicious, c.FilesNotRead, c.Other);
        if (result.GitWorkTree)
            yield return ReportTemplates.GitWarning;
        yield return ReportTemplates.DryRunLine;
        if (RulesLine(result.OperatorRules) is { } rulesLine)
            yield return rulesLine;
    }

    private static string NoteLine(ExtractNote note)
    {
        var text = note.Reason == "never-suggest"
            ? note.Location is null ? ReportTemplates.NeverSuggestNoteUnprintable : ReportTemplates.NeverSuggestNote
            : ReportTemplates.NoteTexts[note.Reason];
        var template = string.Format(ReportTemplates.Note, text);
        return note.Reason == "never-suggest" && note.Location is { } location
            ? ReportTemplates.Fill(template, note.Line!.Value, note.KeyPathText, location)
            : ReportTemplates.Fill(template, note.Line!.Value, note.KeyPathText);
    }

    private static string ItemLine(ExtractItem item)
    {
        switch (item.Action)
        {
            case ItemAction.Converted:
                var template = item.Reused == "run" ? ReportTemplates.ConvertedRun
                    : item.Judgement.CapabilityUrlCause ? ReportTemplates.ConvertedCapability
                    : ReportTemplates.ConvertedNew;
                return ReportTemplates.Fill(template, item.Line, item.KeyPathText, item.Name!);
            case ItemAction.LeftInPlace when item.Reason == ItemReasons.NotStorable:
                return ReportTemplates.Fill(ReportTemplates.NotStored, item.Line, item.KeyPathText);
            case ItemAction.LeftInPlace:
                var sentence = ReportTemplates.ReasonSentences[item.Reason!];
                if (item.AdviceKey is { } k)
                {
                    var edit = item.File.Entry.Format is InputFormat.Json ? ReportTemplates.EditJson : ReportTemplates.EditYaml;
                    return ReportTemplates.Fill(string.Format(ReportTemplates.LeftStored, sentence, edit), item.Line, item.KeyPathText, item.Name!, k, item.Name!);
                }
                return ReportTemplates.Fill(string.Format(ReportTemplates.LeftStored, sentence, ReportTemplates.MoveOut), item.Line, item.KeyPathText, item.Name!);
            default:
                return ReportTemplates.Fill(ReportTemplates.Suspicious, item.Line, item.KeyPathText);
        }
    }

    private sealed record SummaryCounts(int Converted, int New, int Reused, int LeftInPlace, int NotStored, int Suspicious, int FilesRead,
        int FilesNotRead, int Other);

    private static SummaryCounts Counts(ExtractScanResult result)
    {
        var converted = result.Items.Where(i => i.Action is ItemAction.Converted).ToList();
        return new(converted.Count, converted.Count(i => i.Reused != "run"), converted.Count(i => i.Reused == "run"),
            result.Items.Count(i => i.Action is ItemAction.LeftInPlace),
            result.Items.Count(i => i.Action is ItemAction.LeftInPlace && i.Reason == ItemReasons.NotStorable),
            result.Items.Count(i => i.Action is ItemAction.Suspicious),
            result.Files.Count(f => f.Read), result.Files.Count(f => !f.Read), result.OtherFilesNotRead);
    }

    private static ExtractReport Json(ExtractScanResult result)
    {
        var c = Counts(result);
        var files = result.Files.Select(f => new ExtractFileJson(f.DisplayPath.Text, f.Status,
            f.Read ? null : f.Entry.Reason, f.Read ? null : f.Entry.Line, f.Read ? null : f.Entry.Column)).ToList();
        var items = new List<ExtractItemJson>();
        foreach (var i in result.Items)
        {
            items.Add(new ExtractItemJson(i.File.DisplayPath.Text, i.Line, i.Column, i.KeyPathText.Text,
                i.Document, i.Duplicate, ActionText(i.Action), i.Judgement.CapabilityUrlCause ? "capability-url" : null, i.Name?.Text,
                i.Name is null ? null : i.Reused, i.Action is ItemAction.LeftInPlace ? i.Reason : null, null));
            foreach (var w in result.WouldAttach.Where(w => w.Setting == i))
                items.Add(new ExtractItemJson(i.File.DisplayPath.Text, i.Line, i.Column, i.KeyPathText.Text, i.Document, i.Duplicate,
                    "would-attach", null, w.TargetName.Text, null, null, w.Field.Text));
        }
        var notes = result.Notes.Select(n => new ExtractNoteJson("attach-refused", n.File.DisplayPath.Text, n.Line, n.KeyPathText.Text,
            n.Document, n.Duplicate, n.Reason)).ToList();
        var settings = result.Suggestions.Select(x => new ExtractSettingJson(x.Item.File.DisplayPath.Text, x.Item.Line,
            x.Item.KeyPathText.Text, x.Item.Document, x.Item.Duplicate, x.Item.Name!.Text, x.Shape, x.Rule, x.RuleNote)).ToList();
        return new ExtractReport(true, result.GitWorkTree, result.OperatorRules.StatusText, result.OperatorRules.Reason, files, items, notes, settings,
            new ExtractSummaryJson(c.Converted, c.New, c.Reused, c.LeftInPlace, c.NotStored, c.Suspicious, c.FilesRead, c.FilesNotRead, c.Other));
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
