using TswapCore;
using TswapCore.Agent;
using TswapCore.Extract;
using TswapCore.Fingerprints;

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

    /// <summary>
    /// Brief B3a (#171), D1: every scan opens the vault (metadata only); the <c>rule</c> commands never touch
    /// <c>ctx.Storage</c>, so they still resolve no config folder.
    /// </summary>
    public bool NeedsVault => true;

    /// <summary>D8: hardening, replaced by in-process tests (the test host must stay dumpable).</summary>
    internal static Action<Action<string>> Harden = ProcessHardening.HardenExtract;

    /// <summary>Test seam (B3a): handed each scan's result (the planned values and records are internal to the tests).</summary>
    internal static Action<ExtractScanResult>? ResultObserverForTests;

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

    /// <summary>
    /// Brief B3a (#171), D1: privilege, options, the vault (metadata only, its own lines held until the matcher exists),
    /// hardening after the unlock, then the scan, the report rendered whole, the held lines flushed, and stdout.
    /// </summary>
    private int Scan(CommandContext ctx, string[] args)
    {
        if (ctx.ElevationLookup?.Invoke() ?? Environment.IsPrivilegedProcess)
            throw new TswapException(PrivilegeRefusal);
        var (dryRun, json, prefix, paths) = Options(ctx, args);
        if (!dryRun)
            throw new TswapException(DryRunOnly);
        var store = ctx.Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.");
        // D1 (GLM r5 C-1): the vault's own lines are held from before the unlock, as B6's D8a.
        var held = new HeldOutput();
        var scope = store.HoldWarnings(held, held.Hold);
        VaultView? view = null;
        FingerprintKeys? keys = null;
        SecretMatcher? matcher = null;
        PlannedIndex? planned = null;
        var flushed = false;
        try
        {
            // D1.4: the run's only agent or broker connection; a refusal of the vault comes before any rules-file access.
            var config = ctx.Storage.LoadConfig();
            var key = ctx.Unlock(config);
            view = ctx.OpenVault(key, held);
            keys = FingerprintKeys.Derive(key);
            matcher = FingerprintRedaction.Matcher(ctx, view, keys, "extract", changesFile: !dryRun);
            try
            {
                // D1.5: hardening right after the unlock, before any input is read.
                Harden(line => ctx.Console.Error.WriteLine(line));
                var vault = new ExtractVaultView(view, keys, matcher);
                var request = new ExtractRequest(paths, ctx.Env.CurrentDirectory(), prefix, FileFactsForTests ?? ExtractFileFacts.Instance,
                    line => ctx.Console.Error.WriteLine(line)) { Vault = vault, RealRun = !dryRun };
                var result = ExtractScan.Run(request);
                planned = result.Planned;
                ResultObserverForTests?.Invoke(result);
                var exit = ExitCode(result);
                // D1.10: the whole report rendered before anything is written or printed.
                var report = Render(result, json);
                flushed = true;
                FlushAll(ctx, held, view, matcher);
                foreach (var line in report)
                    ctx.Console.Out.WriteLine(line);
                return exit;
            }
            catch (TswapException ex)
            {
                // B6's post-matcher rule: a message is printed only through the vault matcher's RedactName.
                throw new TswapException(matcher.RedactName(ex.Message), ex.ExitCode, ex);
            }
        }
        finally
        {
            try
            {
                if (!flushed)
                {
                    try
                    {
                        FlushAll(ctx, held, view, matcher);
                    }
                    catch (Exception e) when (matcher is not null && e is not OperationCanceledException)
                    {
                        // An error is in flight; this one can't be redacted into it, so it is dropped.
                    }
                }
            }
            finally
            {
                scope.Dispose();
                planned?.Dispose();
                keys?.Dispose();
                view?.Dispose();
            }
        }
    }

    /// <summary>The report as lines: the text report, or the one JSON document.</summary>
    private static List<string> Render(ExtractScanResult result, bool json)
    {
        ReportTemplates.RenderFaultForTests?.Invoke(1);
        return json
            ? [System.Text.Json.JsonSerializer.Serialize(Json(result), CliJsonContext.Default.ExtractReport)]
            : TextReport(result).ToList();
    }

    /// <summary>B6's flush: the format 2 warning, the held lines redacted, then the conflict summary; without a matcher, one fixed line.</summary>
    private static void FlushAll(CommandContext ctx, HeldOutput held, VaultView? view, SecretMatcher? matcher)
    {
        if (view is not null)
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, view.FormatTwoDecoded, FormatTwoUse.Read);
        if (matcher is null || view is null)
        {
            if (held.Count > 0)
                ctx.Console.Error.WriteLine(WithheldLine(ctx.Prefix, held.Count));
            return;
        }
        foreach (var item in held.Items)
        {
            if (item.Record is { } record)
                ConflictWarnings.ForSecret(ctx, record, matcher.RedactName);
            else
                ctx.Console.Error.WriteLine(Validation.TerminalSafeLine(matcher.RedactName(item.Text!)));
        }
        ConflictWarnings.Summary(ctx, view.LoadAll(FormatTwoRecords.Skip).Records, matcher.RedactName);
    }

    /// <summary>B6's withheld line, for extract: the held lines' count, and where to see them.</summary>
    public static string WithheldLine(string prefix, int count) =>
        $"⚠ {count} vault notice(s) withheld: tswap couldn't check them for stored values. Run '{prefix} conflicts' to see them.";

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
        object[] numbers = c.Vault > 0
            ? [c.Converted, c.New, c.Run, c.Vault, c.LeftInPlace, c.NotStored, c.Suspicious, c.FilesNotRead, c.Other]
            : [c.Converted, c.New, c.Run, c.LeftInPlace, c.NotStored, c.Suspicious, c.FilesNotRead, c.Other];
        yield return ReportTemplates.Fill(string.Format(ReportTemplates.Summary,
                c.LeftInPlace == 1 ? "plaintext secret" : "plaintext secrets", c.Suspicious == 1 ? "suspicious value" : "suspicious values",
                c.FilesNotRead == 1 ? "file" : "files", c.Other == 1 ? "file" : "files", c.Vault > 0 ? ReportTemplates.VaultClause : ""),
            numbers);
        if (result.GitWorkTree)
            yield return ReportTemplates.GitWarning;
        yield return ReportTemplates.DryRunLine;
        if (RulesLine(result.OperatorRules) is { } rulesLine)
            yield return rulesLine;
    }

    private static string NoteLine(ExtractNote note)
    {
        if (note.Code == ExtractFields.ConsumersSkipped)
            return ReportTemplates.Fill(ReportTemplates.ConsumersSkipped, note.Line!.Value, note.KeyPathText, note.Name!);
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
            case ItemAction.Converted when item.Reused is "previous":
                return ReportTemplates.Fill(item.Burned ? ReportTemplates.ConvertedPreviousBurned : ReportTemplates.ConvertedPrevious,
                    item.Line, item.KeyPathText, item.Name!, item.Name!);
            case ItemAction.Converted:
                var template = item.Reused == "run" ? ReportTemplates.ConvertedRun
                    : item.Reused == "vault" ? item.Burned ? ReportTemplates.ConvertedVaultBurned : ReportTemplates.ConvertedVault
                    : item.Judgement.CapabilityUrlCause ? ReportTemplates.ConvertedCapability
                    : ReportTemplates.ConvertedNew;
                return ReportTemplates.Fill(template, item.Line, item.KeyPathText, item.Name!);
            case ItemAction.LeftInPlace when item.SetAsideOn is { } secret:
                return ReportTemplates.Fill(ReportTemplates.SetAside, item.Line, item.KeyPathText, secret, secret);
            case ItemAction.LeftInPlace when item.Reason == ItemReasons.NotStorable:
                return ReportTemplates.Fill(ReportTemplates.NotStored, item.Line, item.KeyPathText);
            case ItemAction.LeftInPlace:
                var sentence = item.TooLong ? ExtractPlan.TooLongSentence : ReportTemplates.ReasonSentences[item.Reason!];
                // D11 (GLM r2 M5): these reasons, and excluded-shape under a Kubernetes data: key, are moved out by hand.
                var movesOut = ReportTemplates.MovesOut(item.Reason!)
                    || (item.Reason == ItemReasons.ExcludedShape && item.Judgement.Hits.HasFlag(RuleHits.Kubernetes)
                        && Detection.IsKubernetesDataPath(item.Path, out var underData) && underData);
                if (item.AdviceKey is { } k && !movesOut)
                {
                    var edit = item.File.Entry.Format is InputFormat.Json ? ReportTemplates.EditJson : ReportTemplates.EditYaml;
                    return ReportTemplates.Fill(string.Format(ReportTemplates.LeftStored, sentence, edit), item.Line, item.KeyPathText, item.Name!, k, item.Name!);
                }
                var advice = item.Reason == ItemReasons.K8sData
                    ? item.Decoded ? ReportTemplates.K8sDecoded : ReportTemplates.K8sAsWritten
                    : ReportTemplates.MoveOut;
                return ReportTemplates.Fill(string.Format(ReportTemplates.LeftStored, sentence, advice), item.Line, item.KeyPathText, item.Name!);
            default:
                return ReportTemplates.Fill(ReportTemplates.Suspicious, item.Line, item.KeyPathText);
        }
    }

    /// <summary>D11 (B3a): <see cref="Run"/> counts <c>reused: run</c>, <see cref="Vault"/> <c>vault</c> and <c>previous</c>.</summary>
    private sealed record SummaryCounts(int Converted, int New, int Run, int Vault, int LeftInPlace, int NotStored, int Suspicious, int FilesRead,
        int FilesNotRead, int Other)
    {
        public int Reused => Run + Vault;
    }

    private static SummaryCounts Counts(ExtractScanResult result)
    {
        var converted = result.Items.Where(i => i.Action is ItemAction.Converted).ToList();
        return new(converted.Count, converted.Count(i => i.Reused == "new"), converted.Count(i => i.Reused == "run"),
            converted.Count(i => i.Reused is "vault" or "previous"),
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
                i.Document, i.Duplicate, ActionText(i.Action), i.Judgement.CapabilityUrlCause ? "capability-url" : null, (i.Name ?? i.SetAsideOn)?.Text,
                i.Name is null ? null : i.Reused, i.Action is ItemAction.LeftInPlace ? i.Reason : null, null));
            foreach (var w in result.WouldAttach.Where(w => w.Setting == i))
                items.Add(new ExtractItemJson(i.File.DisplayPath.Text, i.Line, i.Column, i.KeyPathText.Text, i.Document, i.Duplicate,
                    "would-attach", null, w.TargetName.Text, null, null, w.Field.Text));
        }
        var notes = result.Notes.Select(n => n.Code == ExtractFields.ConsumersSkipped
            ? new ExtractNoteJson(n.Code, n.File.DisplayPath.Text, n.Line, n.KeyPathText.Text, n.Document, n.Duplicate, null, n.Name!.Text)
            : new ExtractNoteJson(n.Code, n.File.DisplayPath.Text, n.Line, n.KeyPathText.Text, n.Document, n.Duplicate, n.Reason)).ToList();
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
