using SecretLocator;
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
        "extract [--dry-run] [--json] [--prefix P] [--convert <ID,...|all|location> ...] <file-or-folder ...> | extract rule list | extract rule <add|remove> <kind> <text> | extract rule set ptrace-check <setting> | extract rule move attach-setting <old> <new>";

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

    /// <summary>Brief B5d (#557), decision 6: test seam, called after the prompt's answer and before the second scan.</summary>
    internal static Action? AfterPromptForTests;

    /// <summary>The file facts (null: the real ones; tests set it in <c>StaticSeamCollection</c> and reset it in <c>finally</c>).</summary>
    internal static IExtractFileFacts? FileFactsForTests;

    public const string HelpSentence =
        "A rule is a word or a short prefix, never a whole value: it sits in argv, your shell history and a world-readable file.";

    public const string WindowsRefusal =
        "extract's operator rules aren't supported on Windows: tswap can't yet check that a file there can be changed only by administrators.";

    public const string ForeignNamespaceRefusal =
        "This command runs only in the system's own user namespace, not inside a container's or 'unshare''s: there, file ownership can be faked. Nothing was read or written.";

    public const string KernelRefusal =
        "This command needs Linux 6.11 or later to check that it runs in the system's own user namespace. Nothing was read or written.";

    public const string MountWarning =
        "Warning: tswap can't prove this is the system's own mount namespace (Linux 6.17 or later, outside any container). The rules file seen here may not be the host's, and extract applies it only where it can prove both.";

    public const string PrivilegeRefusal = "extract runs as the vault user, without sudo or elevation (an operator mode isn't built yet).";


    /// <summary>D12's internal-error text: the exception's type name only, never its message.</summary>
    public static string InternalError(Exception ex) => $"extract stopped on an internal error ({ex.GetType().Name}); nothing was changed.";

    private static readonly Dictionary<string, string> Kinds = new(StringComparer.Ordinal)
    {
        ["key-word"] = DetectionRulesFile.KeyWordsList,
        ["value-prefix"] = DetectionRulesFile.ValuePrefixesList,
        ["exclude-key"] = DetectionRulesFile.ExcludeKeysList,
        ["exclude-path"] = DetectionRulesFile.ExcludePathsList,
        // Brief B3d (#171), D5: the operator's attach policy lists.
        ["allow-terminal"] = DetectionRulesFile.AttachAllowTerminalsList,
        ["terminal-variable"] = DetectionRulesFile.AttachTerminalVariablesList,
        ["terminal-program"] = DetectionRulesFile.AttachTerminalProgramsList,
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
    /// hardening after the unlock, the scan, the report rendered whole; a real run then writes the vault (D9) and the
    /// files (D10) and renders the report again with the outcomes; the held lines are flushed before stdout.
    /// </summary>
    private int Scan(CommandContext ctx, string[] args)
    {
        if (ctx.ElevationLookup?.Invoke() ?? Environment.IsPrivilegedProcess)
            throw new TswapException(PrivilegeRefusal);
        var (dryRun, json, prefix, paths, convert) = Options(ctx, args);
        var store = ctx.Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.");
        // D1 (GLM r5 C-1): the vault's own lines are held from before the unlock and through the vault write, as B6's D8a.
        var held = new HeldOutput();
        var scope = store.HoldWarnings(held, held.Hold);
        VaultView? view = null;
        FingerprintKeys? keys = null;
        AttachMacKey? attachKey = null;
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
            // B3b D1: K_attach in a real run only; a dry run needs the entries' metadata, never the key.
            if (!dryRun)
                attachKey = AttachMacKey.Derive(key);
            matcher = FingerprintRedaction.Matcher(ctx, view, keys, "extract", changesFile: !dryRun);
            try
            {
                // D1.5: hardening right after the unlock, before any input is read.
                Harden(line => ctx.Console.Error.WriteLine(line));
                var vault = new ExtractVaultView(view, keys, matcher, attachKey);
                var who = FieldWhoSource.Current(ctx, "extract");
                var request = new ExtractRequest(paths, ctx.Env.CurrentDirectory(), prefix, Facts, line => ctx.Console.Error.WriteLine(line))
                    {
                        Vault = vault, RealRun = !dryRun, Who = who, AttachWho = id => FieldWhoSource.Current(ctx, "extract:" + id), Convert = convert,
                        Explain = ctx.Verbose,
                    };
                var result = ExtractScan.Run(request);
                planned = result.Planned;
                // Brief B5d (#557), decision 6: on a terminal, the suggestions may be chosen; the scan then runs again with
                // the chosen IDs (its own ID map; rule warnings once: the first scan printed them). Nothing was printed yet.
                if (ExtractConvertPrompt.Asks(ctx.Console, dryRun, json, convert, result)
                    && ExtractConvertPrompt.Ask(ctx.Console, result) is { Count: > 0 } chosen)
                {
                    AfterPromptForTests?.Invoke();
                    planned = null;
                    result.Planned?.Dispose();
                    var targets = chosen.Select(id => new ConvertTarget(0, id, null)).ToList();
                    result = ExtractScan.Run(request with { Warn = static _ => { }, Convert = new ConvertRequest(false, targets) { FromPrompt = true } });
                    planned = result.Planned;
                }
                ResultObserverForTests?.Invoke(result);
                // D1.10: the whole report rendered before anything is written: as a real run prints it if every write succeeds.
                var report = Render(result, json, new Rendering(!dryRun, null) { Verbose = ctx.Verbose }, 1);
                if (dryRun)
                {
                    flushed = true;
                    FlushAll(ctx, held, view, matcher);
                    foreach (var line in report)
                        ctx.Console.Out.WriteLine(line);
                    return ExitCode(result);
                }
                // D9: the vault write; any failure before Commit() returns is exit 1, no file written.
                var writer = ExtractWrite.WriteVault(ctx, store, key, held, result, vault, who, matcher);
                flushed = true;
                return AfterCommit(ctx, writer, result, json, report, held, ref view, ref planned, matcher);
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
                attachKey?.Dispose();
                view?.Dispose();
            }
        }
    }

    private static IExtractFileFacts Facts => FileFactsForTests ?? ExtractFileFacts.Instance;

    /// <summary>
    /// D1, after the vault commit (GLM C1, MiMo F3, controller ruling on MiMo r4 F1): the writer and the view disposed, the
    /// held lines flushed, the files written (D10; also when that flush fails, #532), the report rendered again and printed. Any exception from here is
    /// caught here, never by T72b's wrapper: exit 3 and <see cref="ExtractWrite.PartialLine"/> on stderr, then step 10's
    /// report only when nothing was printed, the failure was not in writing stdout, and every planned file was rewritten.
    /// </summary>
    private static int AfterCommit(CommandContext ctx, IExtractVaultWriter writer, ExtractScanResult result, bool json, List<string> first,
        HeldOutput held, ref VaultView? view, ref PlannedIndex? planned, SecretMatcher matcher)
    {
        var writes = new List<FileWrite>();
        var printing = false;
        Exception? flushFailure = null;
        try
        {
            try
            {
                writer.Dispose();
            }
            finally
            {
                // The planned key is zeroed after staging, never before (GLM r2 M11); the view's scope closes inside this catch.
                planned?.Dispose();
                planned = null;
                var opened = view;
                view = null;
                try
                {
                    FlushAll(ctx, held, opened, matcher);
                }
                catch (Exception e)
                {
                    flushFailure = e; // #532: the vault holds the values, so the files are written first.
                }
                finally
                {
                    opened?.Dispose();
                }
            }
            ExtractWrite.WriteFiles(result.Rewrites, Facts, writes);
            if (flushFailure is not null)
                throw flushFailure; // the notices weren't all shown: exit 3, below
            var final = Apply(result, writes);
            var report = Render(final, json, new Rendering(true, writes.ToDictionary(w => w.Rewrite.File.Entry))
                { RedactName = matcher.RedactName, Verbose = ctx.Verbose }, 2);
            printing = true;
            foreach (var line in report)
                ctx.Console.Out.WriteLine(line);
            // D10.4: a kept backup holds the original's plaintext beside the rewritten file: at least 3.
            return writes.Any(w => w.Replace is { BackupLeft: true }) ? Math.Max(3, ExitCode(final)) : ExitCode(final);
        }
        catch (Exception)
        {
            var stored = result.Records.Count(r => r.IsNew);
            var rewritten = writes.Count(w => w.Kind is FileWriteKind.Rewritten);
            try
            {
                ctx.Console.Error.WriteLine(ExtractWrite.PartialLine(stored, rewritten, result.Rewrites.Count));
            }
            catch (Exception)
            {
                // Best effort.
            }
            // Strict reading (controller ruling on MiMo r3 I-1): step 10's report only if it tells the truth.
            if (!printing && writes.Count == result.Rewrites.Count && writes.All(w => w.Kind is FileWriteKind.Rewritten))
            {
                try
                {
                    foreach (var line in first)
                        ctx.Console.Out.WriteLine(line);
                }
                catch (Exception)
                {
                    // Best effort.
                }
            }
            return 3;
        }
    }

    /// <summary>D10/D11: the scan's result with each file's write outcome: a file not rewritten keeps its items in place.</summary>
    private static ExtractScanResult Apply(ExtractScanResult result, List<FileWrite> writes)
    {
        var reasons = writes.Where(w => w.Kind is not FileWriteKind.Rewritten).ToDictionary(w => w.Rewrite.File.Entry,
            w => w.Kind is FileWriteKind.Changed ? ItemReasons.Changed : ItemReasons.WriteFailed);
        var files = result.Files.ToDictionary(f => f.Entry, f => reasons.TryGetValue(f.Entry, out var reason)
            ? f with { Status = "unchanged", WriteReason = reason }
            : f);
        var map = new Dictionary<ExtractItem, ExtractItem>(ReferenceEqualityComparer.Instance);
        foreach (var i in result.Items)
        {
            var item = i with { File = files[i.File.Entry] };
            if (reasons.TryGetValue(i.File.Entry, out var reason) && ExtractPlan.IsCandidate(i))
                item = item with { Judgement = item.Judgement with { Action = ItemAction.LeftInPlace, Reason = reason, CapabilityUrlCause = false } };
            map[i] = item;
        }
        return result with
        {
            Files = [.. result.Files.Select(f => files[f.Entry])],
            Items = [.. result.Items.Select(i => map[i])],
            Notes = [.. result.Notes.Select(n => n with { File = files[n.File.Entry] })],
            Suggestions = [.. result.Suggestions.Select(x => x with { Item = map[x.Item] })],
            WouldAttach = [.. result.WouldAttach.Select(w => w with { Setting = map[w.Setting] })],
            Attached = [.. result.Attached.Select(a => a with { Setting = map[a.Setting] })],
        };
    }

    /// <summary>How a report is rendered: a real run's texts, and (the second rendering) each file's write.</summary>
    private sealed record Rendering(bool Real, IReadOnlyDictionary<InputEntry, FileWrite>? Writes)
    {
        /// <summary>D10.4 (MiMo r5 I-2): a group name goes through the vault matcher's RedactName.</summary>
        public Func<string, string> RedactName { get; init; } = static n => n;

        /// <summary>Brief B5g (#557), item 0: <c>-v</c>: each item's explanation and the silenced values.</summary>
        public bool Verbose { get; init; }
    }

    /// <summary>
    /// Brief B6a (#580): test seam, the report as the command renders it before anything is written (a dry run's, or a real
    /// run's first rendering), so the generated properties can check every output without a machine. Changes nothing.
    /// </summary>
    internal static List<string> RenderForTests(ExtractScanResult result, bool json, bool real, bool verbose) =>
        Render(result, json, new Rendering(real, null) { Verbose = verbose }, 1);

    /// <summary>The report as lines: the text report, or the one JSON document.</summary>
    private static List<string> Render(ExtractScanResult result, bool json, Rendering rendering, int pass)
    {
        ReportTemplates.RenderFaultForTests?.Invoke(pass);
        return json
            ? [System.Text.Json.JsonSerializer.Serialize(Json(result, rendering), CliJsonContext.Default.ExtractReport)]
            : TextReport(result, rendering).ToList();
    }

    /// <summary>B6's flush: the format 2 warning, the held lines redacted, then the conflict summary; without a matcher, one fixed line.</summary>
    internal static void FlushAll(CommandContext ctx, HeldOutput held, VaultView? view, SecretMatcher? matcher)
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

    /// <summary>
    /// D1.3: <c>--dry-run</c>, <c>--json</c> and <c>--prefix P</c>, strictly, anywhere before <c>--</c>. Brief B5d (#557),
    /// decision 2: <c>--convert V</c>, repeatable, parsed whole before the vault opens (an error names a position only).
    /// </summary>
    private (bool DryRun, bool Json, string? Prefix, List<string> Paths, ConvertRequest? Convert) Options(CommandContext ctx, string[] args)
    {
        bool dryRun = false, json = false, rest = false;
        string? prefix = null;
        var paths = new List<string>();
        var converts = new List<string>();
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
                case "--convert":
                    if (i + 1 >= args.Length) throw Usage();
                    converts.Add(args[++i]);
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
        return (dryRun, json, prefix, paths, converts.Count > 0 ? ConvertRequest.Parse(converts) : null);
    }

    /// <summary>D12: 3 for any item left in place; 2 for a suspicious item, a file not read, a JSON marker without the word json (#662), or rules ignored or unverified; else 0.</summary>
    internal static int ExitCode(ExtractScanResult result)
    {
        if (result.Items.Any(i => i.Action is ItemAction.LeftInPlace))
            return 3;
        if (result.Items.Any(i => i.Action is ItemAction.Suspicious) || result.Files.Any(f => !f.Read)
            || result.Notes.Any(n => n.Code == ExtractNote.MarkerWithoutJson)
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
        // Brief B3b (#171), D7: a real run's setting kept in place as a field.
        ItemAction.Attached => "attached",
        _ => "suspicious",
    };

    /// <summary>
    /// D11: an item's line, in a real run at its line in the file as written (earlier collapsed scalars' breaks removed).
    /// Brief B4b (#171), D3: a JSON edit never adds or removes a line break, so a JSON file's line is the line as read.
    /// </summary>
    private static int LineOf(ExtractScanResult result, Rendering rendering, ScannedFile file, int line)
    {
        if (file.Entry.Format is InputFormat.Json)
            return line;
        if (!rendering.Real || result.Rewrites.FirstOrDefault(r => r.File.Entry == file.Entry) is not { } rewrite)
            return line;
        if (rendering.Writes is { } writes && (!writes.TryGetValue(file.Entry, out var write) || write.Kind is not FileWriteKind.Rewritten))
            return line;
        var text = file.Entry.YamlText ?? "";
        var shift = 0;
        foreach (var edit in rewrite.Edits)
            if (Breaks(text, 0, edit.Start) + 1 < line)
                shift += edit.BreaksRemoved;
        return line - shift;
    }

    /// <summary>The line breaks in a span (CRLF counts once, as YAML counts them).</summary>
    private static int Breaks(string text, int start, int end)
    {
        var n = 0;
        for (var i = start; i < end; i++)
        {
            if (text[i] == '\n' || (text[i] == '\r' && (i + 1 >= text.Length || text[i + 1] != '\n')))
                n++;
        }
        return n;
    }

    private static RedactedText P(string path) => OutputRedaction.Path(path);

    /// <summary>D10.4 and D11: a planned file's lines in the second rendering, before its items.</summary>
    private static IEnumerable<string> FileLines(ScannedFile file, FileWrite write, Rendering rendering)
    {
        var path = file.DisplayPath;
        if (write.Kind is FileWriteKind.Changed)
        {
            yield return ReportTemplates.Fill(ReportTemplates.FileChanged, path);
            yield break;
        }
        if (write.Replace is not { } outcome)
        {
            yield return ReportTemplates.Fill(string.Format(ReportTemplates.FileNotRewritten, ReportTemplates.WriteFailedText), path);
            yield break;
        }
        switch (outcome.Status)
        {
            case ReplaceStatus.Replaced when outcome.BackupLeft:
                yield return ReportTemplates.Fill(ReportTemplates.BackupLeftLine, path, P(outcome.Backup!));
                break;
            case ReplaceStatus.Unchanged when outcome.Cause is UnchangedCause.Group:
                var gid = outcome.Gid ?? 0;
                var name = UnixGroups.Name(gid) is { } n ? rendering.RedactName(n) : gid.ToString(System.Globalization.CultureInfo.InvariantCulture);
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.FileNotRewritten, ReportTemplates.GroupText), path, P(name));
                break;
            case ReplaceStatus.Unchanged when outcome.Cause is UnchangedCause.Mode:
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.FileNotRewritten, ReportTemplates.ModeText), path);
                break;
            case ReplaceStatus.Unchanged:
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.FileNotRewritten, ReportTemplates.WriteFailedText), path);
                break;
            case ReplaceStatus.OriginalAtBackup:
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.FileNotRewritten, ReportTemplates.OriginalAtBackupText), path,
                    P(outcome.Backup!), P(outcome.Temporary), P(outcome.Backup!), P(outcome.Target));
                break;
            case ReplaceStatus.Unknown when outcome.Backup is { } backup:
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.FileNotRewritten, ReportTemplates.UnknownText), path,
                    P(outcome.Target), P(outcome.Temporary), P(backup));
                break;
            case ReplaceStatus.Unknown:
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.FileNotRewritten, ReportTemplates.UnknownTextUnix), path,
                    P(outcome.Target), P(outcome.Temporary));
                break;
        }
        if (outcome.TemporaryLeft)
            yield return ReportTemplates.Fill(ReportTemplates.TemporaryLeftLine, path, P(outcome.Temporary));
    }

    private static IEnumerable<string> TextReport(ExtractScanResult result, Rendering rendering)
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
            // Brief B5b (#557), item 1: a setting is no item line; it is printed with its suggestion.
            var items = result.Items.Where(i => i.File == file && i.Action is not ItemAction.Setting).ToList();
            // Brief B5f (#557), item A: a value's elsewhere repeats are one line, at its first repeat.
            var repeats = Repeats(items);
            items = [.. items.Where(i => i.Reason is not ItemReasons.Elsewhere || repeats.ContainsKey(i))];
            var notes = result.Notes.Where(n => n.File == file).ToList();
            var fileLines = rendering.Writes is { } writes && writes.TryGetValue(entry, out var write) ? FileLines(file, write, rendering).ToList() : [];
            // Brief B5g (#557), item 0: with -v, the values a rule hit that ended with no item.
            var silenced = rendering.Verbose ? result.Silenced.Where(x => x.File.Entry == entry).ToList() : [];
            if (items.Count == 0 && notes.Count == 0 && fileLines.Count == 0 && silenced.Count == 0)
                continue;
            // GLM r5 M-1: a file's own lines come before its items.
            foreach (var line in fileLines)
                yield return line;
            yield return ReportTemplates.Fill(ReportTemplates.FileHeader, file.DisplayPath);
            var lines = items.Select(i => (Line: i.Line, Column: i.Column, Text: (IEnumerable<string>)
                    [repeats.TryGetValue(i, out var group) ? RepeatsLine(group, rendering.Real, l => LineOf(result, rendering, file, l))
                        : ItemLine(i, rendering.Real, LineOf(result, rendering, file, i.Line)),
                        .. WhyLines(i, repeats.GetValueOrDefault(i), rendering, l => LineOf(result, rendering, file, l)),
                        .. result.WouldAttach.Where(w => w.Setting == i).Select(w =>
                        ReportTemplates.Fill(ReportTemplates.WouldAttach, w.TargetName, w.Field)),
                        // Brief B3b (#171), D7: an attached item's surviving attachments.
                        .. result.Attached.Where(a => ReferenceEquals(a.Setting, i)).Select(a =>
                            ReportTemplates.Fill(ReportTemplates.AttachedTo, a.TargetName, a.Field))]))
                .Concat(notes.Where(n => n.Line is not null).Select(n => (Line: n.Line!.Value, Column: int.MaxValue, Text: (IEnumerable<string>)
                    [NoteLine(n, LineOf(result, rendering, file, n.Line!.Value))])))
                .Concat(silenced.Select(x => (Line: x.Line, Column: x.Column, Text: (IEnumerable<string>)
                    [ReportTemplates.Fill(ReportTemplates.SilencedLine, LineOf(result, rendering, file, x.Line), x.KeyPathText, x.Why.Text())])))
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
                // Brief B5b (#557), item 1: nothing is stored, so no name; the rule line or one note; then its would-attach lines.
                yield return ReportTemplates.Fill(string.Format(ReportTemplates.SettingLine, suggestion.Shape), suggestion.Item.File.DisplayPath,
                    LineOf(result, rendering, suggestion.Item.File, suggestion.Item.Line), suggestion.LocationKey);
                if (rendering.Verbose && suggestion.Item.Why is { } why)
                    yield return ReportTemplates.Fill(ReportTemplates.WhyLine, Deciders.Rendered(suggestion.Item, why).Text());
                yield return suggestion.RuleEntry is { } entry ? ReportTemplates.Fill(ReportTemplates.RuleLine, entry)
                    : suggestion.RuleNote == ReportTemplates.NoTargetNote ? ReportTemplates.NoTargetLine
                    : string.Format(ReportTemplates.RuleNoteLine, suggestion.RuleNote);
                foreach (var w in result.WouldAttach.Where(w => w.Setting == suggestion.Item))
                    yield return ReportTemplates.Fill(ReportTemplates.WouldAttach, w.TargetName, w.Field);
                // Brief B5d (#557), decision 1: last, its ID and the option that would store it.
                var id = OutputRedaction.Generated(suggestion.Id);
                yield return ReportTemplates.Fill(ReportTemplates.ConvertLine, id, id);
            }
        }
        var c = Counts(result);
        yield return "";
        // Brief B3b (#171), D7: the attached count right after the converted parenthesis's numbers, only when printed.
        var attachedClause = rendering.Real && c.Attached > 0;
        object[] numbers =
        [
            c.Converted, c.New, c.Run, .. c.Vault > 0 ? new object[] { c.Vault } : [], .. attachedClause ? new object[] { c.Attached } : [],
            c.LeftInPlace, c.NotStored, c.Suspicious, c.FilesNotRead, c.Other,
        ];
        yield return ReportTemplates.Fill(string.Format(rendering.Real ? ReportTemplates.RealSummary : ReportTemplates.Summary,
                c.LeftInPlace == 1 ? "plaintext secret" : "plaintext secrets", c.Suspicious == 1 ? "suspicious value" : "suspicious values",
                c.FilesNotRead == 1 ? "file" : "files", c.Other == 1 ? "file" : "files", c.Vault > 0 ? ReportTemplates.VaultClause : "",
                attachedClause ? ReportTemplates.AttachedClause : ""),
            numbers);
        if (result.GitWorkTree)
            yield return ReportTemplates.GitWarning;
        if (!rendering.Real)
            yield return ReportTemplates.DryRunLine;
        if (RulesLine(result.OperatorRules) is { } rulesLine)
            yield return rulesLine;
    }

    /// <summary>
    /// Brief B5g (#557), item 0: with <c>-v</c>, an item's <c>why:</c> line; under a collapsed elsewhere line, one line per
    /// repeat, with its line.
    /// </summary>
    private static IEnumerable<string> WhyLines(ExtractItem item, List<ExtractItem>? group, Rendering rendering, Func<int, int> lineOf)
    {
        if (!rendering.Verbose)
            yield break;
        if (group is null)
        {
            if (item.Why is { } why)
                yield return ReportTemplates.Fill(ReportTemplates.WhyLine, Deciders.Rendered(item, why).Text());
            yield break;
        }
        foreach (var repeat in group)
            if (repeat.Why is { } why)
                yield return ReportTemplates.Fill(ReportTemplates.WhyRepeatLine, lineOf(repeat.Line), Deciders.Rendered(repeat, why).Text());
    }

    /// <summary>Brief B5g (#557), item 0: an explanation in <c>--json</c> (rendered texts only, never a value).</summary>
    private static ExtractWhyJson WhyJson(Explanation why) =>
        new([.. why.HitList], [.. why.KeyWords.Select(k => k.Text)], Explanation.RowName(why.Row))
        {
            ExclusionWord = why.ExclusionWord?.Text,
            EqualTo = why.EqualTo is { } at ? new ExtractEqualToJson(at.Path.Text, at.Line, at.Column) : null,
            EqualToVault = why.EqualToVault?.Text,
            RevivedBy = why.RevivedBy is { } by ? new ExtractEqualToJson(by.Path.Text, by.Line, by.Column) : null,
            RevivedByVault = why.RevivedByVault?.Text,
            SilencedBy = why.Silencer,
            Basis = why.Basis,
            CellRow = why.CellRow,
            DecidedBy = why.DecidedBy,
            Facts = why.Facts is { } facts ? [.. facts] : null,
        };

    private static string NoteLine(ExtractNote note, int line)
    {
        if (note.Code == ExtractNote.MarkerWithoutJson)
            return ReportTemplates.Fill(ReportTemplates.MarkerWithoutJson, line, note.KeyPathText);
        if (note.Code == ExtractFields.ConsumersSkipped)
            return ReportTemplates.Fill(
                note.Reason == ExtractFields.LineBreak ? ReportTemplates.ConsumersLineBreak : ReportTemplates.ConsumersSkipped, line, note.KeyPathText, note.Name!);
        // Brief B3b (#171), D5.8: the seven field codes, before NoteTexts is indexed.
        if (ReportTemplates.FieldNoteTexts.TryGetValue(note.Code, out var fieldText))
        {
            var fieldTemplate = string.Format(ReportTemplates.FieldNote, fieldText);
            return note.Code == "field-kept"
                ? ReportTemplates.Fill(fieldTemplate, line, note.KeyPathText, note.Name!, note.Field!, note.Label ?? OutputRedaction.Generated("none"))
                : ReportTemplates.Fill(fieldTemplate, line, note.KeyPathText, note.Name!, note.Field!);
        }
        var text = note.Reason == "never-suggest"
            ? note.Location is null ? ReportTemplates.NeverSuggestNoteUnprintable : ReportTemplates.NeverSuggestNote
            : ReportTemplates.NoteTexts[note.Reason];
        var template = string.Format(ReportTemplates.Note, text);
        return note.Reason == "never-suggest" && note.Location is { } location
            ? ReportTemplates.Fill(template, line, note.KeyPathText, location)
            : ReportTemplates.Fill(template, line, note.KeyPathText);
    }

    /// <summary>
    /// Brief B5f (#557), item A: a file's <c>elsewhere</c> items grouped by the value they repeat (its secret), each group
    /// under its first item in report order.
    /// </summary>
    private static Dictionary<ExtractItem, List<ExtractItem>> Repeats(IEnumerable<ExtractItem> fileItems) =>
        fileItems.Where(i => i.Reason is ItemReasons.Elsewhere).GroupBy(i => i.SecretName ?? "", StringComparer.Ordinal)
            .ToDictionary(g => g.First(), g => g.ToList(), ReferenceEqualityComparer.Instance as IEqualityComparer<ExtractItem>);

    /// <summary>Brief B5f (#557), item A: one value's repeats in one file: its name, their number and their lines.</summary>
    private static string RepeatsLine(List<ExtractItem> group, bool real, Func<int, int> lineOf)
    {
        var lines = group.Select(i => lineOf(i.Line)).Distinct().Order().ToList();
        var template = ReportTemplates.ElsewhereRepeatsLine(group.Count, lines.Count);
        return ReportTemplates.Fill(real ? ReportTemplates.Real(template) : template, group[0].Name!, group.Count,
            OutputRedaction.Generated(string.Join(", ", lines.Select(l => l.ToString(System.Globalization.CultureInfo.InvariantCulture)))));
    }

    private static string ItemLine(ExtractItem item, bool real, int line)
    {
        string T(string template) => real ? ReportTemplates.Real(template) : template;
        switch (item.Action)
        {
            case ItemAction.Attached:
                // Brief B3b (#171), D7: a real run only.
                return ReportTemplates.Fill(ReportTemplates.Attached, line, item.KeyPathText);
            case ItemAction.Converted when item.Reused is "previous":
                return ReportTemplates.Fill(T(item.Burned ? ReportTemplates.ConvertedPreviousBurned : ReportTemplates.ConvertedPrevious),
                    line, item.KeyPathText, item.Name!, item.Name!);
            case ItemAction.Converted:
                var template = item.Reused == "run" ? ReportTemplates.ConvertedRun
                    : item.Reused == "vault" ? item.Burned ? ReportTemplates.ConvertedVaultBurned : ReportTemplates.ConvertedVault
                    : item.Judgement.CapabilityUrlCause ? ReportTemplates.ConvertedCapability
                    : ReportTemplates.ConvertedNew;
                return ReportTemplates.Fill(T(template), line, item.KeyPathText, item.Name!);
            case ItemAction.LeftInPlace when item.SetAsideOn is { } secret:
                return ReportTemplates.Fill(T(ReportTemplates.SetAside), line, item.KeyPathText, secret, secret);
            case ItemAction.LeftInPlace when item.Reason == ItemReasons.NotStorable:
                return ReportTemplates.Fill(T(ReportTemplates.NotStored), line, item.KeyPathText);
            case ItemAction.LeftInPlace when item.Reason == ItemReasons.Changed:
                // D11: a changed file's item has no advice (run extract again).
                return ReportTemplates.Fill(string.Format(T(ReportTemplates.LeftStoredNoAdvice), ReportTemplates.ChangedSentence), line, item.KeyPathText,
                    item.Name!);
            case ItemAction.LeftInPlace:
                var sentence = item.TooLong ? ExtractPlan.TooLongSentence : ReportTemplates.ReasonSentences[item.Reason!];
                // D11 (GLM r2 M5): these reasons, and excluded-shape under a Kubernetes data: key, are moved out by hand.
                var movesOut = ReportTemplates.MovesOut(item.Reason!)
                    || (item.Reason == ItemReasons.ExcludedShape && item.Judgement.Hits.HasFlag(RuleHits.Kubernetes)
                        && Detection.IsKubernetesDataPath(item.Path, out var underData) && underData);
                if (item.AdviceKey is { } k && !movesOut)
                {
                    var edit = item.File.Entry.Format is InputFormat.Json ? ReportTemplates.EditJson : ReportTemplates.EditYaml;
                    return ReportTemplates.Fill(string.Format(T(ReportTemplates.LeftStored), sentence, edit), line, item.KeyPathText, item.Name!, k, item.Name!);
                }
                // Brief B4b (#171), D9: a decoded JSON data value is advised a JSON string marker under stringData.
                var advice = item.Reason == ItemReasons.K8sData
                    ? item.Decoded
                        ? item.File.Entry.Format is InputFormat.Json ? ReportTemplates.K8sDecodedJson : ReportTemplates.K8sDecoded
                        : ReportTemplates.K8sAsWritten
                    : ReportTemplates.MoveOut;
                return ReportTemplates.Fill(string.Format(T(ReportTemplates.LeftStored), sentence, advice), line, item.KeyPathText, item.Name!);
            case ItemAction.Suspicious when item.Reason == EmbeddedConfig.Reason:
                return ReportTemplates.Fill(T(ReportTemplates.SuspiciousEmbedded), line, item.KeyPathText);
            default:
                return ReportTemplates.Fill(T(ReportTemplates.Suspicious), line, item.KeyPathText);
        }
    }

    /// <summary>D11 (B3a): <see cref="Run"/> counts <c>reused: run</c>, <see cref="Vault"/> <c>vault</c> and <c>previous</c>.</summary>
    private sealed record SummaryCounts(int Converted, int New, int Run, int Vault, int LeftInPlace, int NotStored, int Suspicious, int FilesRead,
        int FilesNotRead, int Other)
    {
        /// <summary>Brief B3b (#171), D7: the attached locations (each attached item is one).</summary>
        public int Attached { get; init; }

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
            result.Files.Count(f => f.Read), result.Files.Count(f => !f.Read), result.OtherFilesNotRead)
            { Attached = result.Items.Count(i => i.Action is ItemAction.Attached) };
    }

    /// <summary>D10.4's --json notes for one write (none for a plain Replaced or Unchanged).</summary>
    private static IEnumerable<ExtractNoteJson> OutcomeNotes(ScannedFile file, FileWrite write)
    {
        if (write.Replace is not { } o)
            yield break;
        static string S(string path) => Validation.TerminalSafeLine(path);
        ExtractNoteJson Note(string code, ExtractCopiesJson? copies) =>
            new(code, file.DisplayPath.Text, null, null, null, null, null) { Copies = copies };
        switch (o.Status)
        {
            case ReplaceStatus.Replaced when o.BackupLeft:
                yield return Note("backup-left", new ExtractCopiesJson(S(o.Target), null, S(o.Backup!)));
                break;
            case ReplaceStatus.Unchanged when o.Cause is UnchangedCause.Group:
                yield return Note("group-not-kept", null);
                break;
            case ReplaceStatus.Unchanged when o.Cause is UnchangedCause.Mode:
                yield return Note("mode-not-kept", null);
                break;
            case ReplaceStatus.OriginalAtBackup:
                yield return Note("original-at-backup", new ExtractCopiesJson(S(o.Target), S(o.Temporary), S(o.Backup!)));
                break;
            case ReplaceStatus.Unknown:
                yield return Note("replace-unknown", new ExtractCopiesJson(S(o.Target), S(o.Temporary), o.Backup is { } b ? S(b) : null));
                break;
        }
        if (o.TemporaryLeft)
            yield return Note("temporary-left", new ExtractCopiesJson(null, S(o.Temporary), null));
    }

    /// <summary>
    /// Brief B5g (#557), item 0: with -v, an item's why (an attached or would-attach item carries its setting item's; the
    /// final review's fix 2).
    /// </summary>
    private static ExtractWhyJson? WhyOf(ExtractItem item, Rendering rendering) =>
        rendering.Verbose && item.Why is { } why ? WhyJson(Deciders.Rendered(item, why)) : null;

    private static ExtractReport Json(ExtractScanResult result, Rendering rendering)
    {
        var c = Counts(result);
        var files = result.Files.Select(f => new ExtractFileJson(f.DisplayPath.Text, f.Status,
            f.Read ? f.WriteReason : f.Entry.Reason, f.Read ? null : f.Entry.Line, f.Read ? null : f.Entry.Column)).ToList();
        var items = new List<ExtractItemJson>();
        // Brief B5f (#557), item A: each elsewhere item carries its value's number of repeats in its file.
        var repeats = result.Items.Where(i => i.Reason is ItemReasons.Elsewhere).GroupBy(i => (i.File.Entry, i.SecretName ?? ""))
            .ToDictionary(g => g.Key, g => g.Count());
        foreach (var i in result.Items)
        {
            var line = LineOf(result, rendering, i.File, i.Line);
            // Brief B3b (#171), D7: an attached item is one item per surviving attachment; its own item isn't printed.
            if (i.Action is ItemAction.Attached)
            {
                foreach (var a in result.Attached.Where(a => ReferenceEquals(a.Setting, i)))
                    items.Add(new ExtractItemJson(i.File.DisplayPath.Text, line, i.Column, i.KeyPathText.Text, i.Document, i.Duplicate,
                        "attached", null, a.TargetName.Text, null, null, a.Field.Text) { Why = WhyOf(i, rendering) });
                continue;
            }
            // Brief B5b (#557), item 1: a setting is no item (it is in possiblySettings); its would-attach items stay.
            if (i.Action is ItemAction.Setting)
            {
                foreach (var w in result.WouldAttach.Where(w => w.Setting == i))
                    items.Add(new ExtractItemJson(i.File.DisplayPath.Text, line, i.Column, i.KeyPathText.Text, i.Document, i.Duplicate,
                        "would-attach", null, w.TargetName.Text, null, null, w.Field.Text) { Why = WhyOf(i, rendering) });
                continue;
            }
            items.Add(new ExtractItemJson(i.File.DisplayPath.Text, line, i.Column, i.KeyPathText.Text,
                i.Document, i.Duplicate, ActionText(i.Action), i.Judgement.CapabilityUrlCause ? "capability-url" : null, (i.Name ?? i.SetAsideOn)?.Text,
                i.Name is null || i.Reason is ItemReasons.Elsewhere ? null : i.Reused, i.Action is ItemAction.LeftInPlace || i.Reason == EmbeddedConfig.Reason ? i.Reason : null, null)
            {
                Repeats = i.Reason is ItemReasons.Elsewhere ? repeats[(i.File.Entry, i.SecretName ?? "")] : null,
                Why = WhyOf(i, rendering),
            });
            foreach (var w in result.WouldAttach.Where(w => w.Setting == i))
                items.Add(new ExtractItemJson(i.File.DisplayPath.Text, line, i.Column, i.KeyPathText.Text, i.Document, i.Duplicate,
                    "would-attach", null, w.TargetName.Text, null, null, w.Field.Text) { Why = WhyOf(i, rendering) });
        }
        var notes = result.Notes.Select(n => n.Code == ExtractFields.ConsumersSkipped
            ? new ExtractNoteJson(n.Code, n.File.DisplayPath.Text, LineOf(result, rendering, n.File, n.Line!.Value), n.KeyPathText.Text, n.Document,
                n.Duplicate, n.Reason == ExtractFields.LineBreak ? n.Reason : null, n.Name!.Text)
            : ReportTemplates.FieldNoteTexts.ContainsKey(n.Code)
                // Brief B3b (#171), D7: a field note names its target, field and (field-kept) label; no reason.
                ? new ExtractNoteJson(n.Code, n.File.DisplayPath.Text, LineOf(result, rendering, n.File, n.Line!.Value), n.KeyPathText.Text,
                    n.Document, n.Duplicate, null, n.Name!.Text) { Field = n.Field!.Text, Label = n.Label?.Text }
            : new ExtractNoteJson(n.Code, n.File.DisplayPath.Text, n.Line, n.KeyPathText.Text, n.Document, n.Duplicate,
                n.Code == ExtractNote.MarkerWithoutJson ? null : n.Reason)).ToList();
        if (rendering.Writes is { } writes)
            foreach (var file in result.Files)
                if (writes.TryGetValue(file.Entry, out var write))
                    notes.AddRange(OutcomeNotes(file, write));
        var settings = result.Suggestions.Select(x => new ExtractSettingJson(x.Item.File.DisplayPath.Text,
            LineOf(result, rendering, x.Item.File, x.Item.Line), x.Item.KeyPathText.Text, x.Item.Document, x.Item.Duplicate, x.TargetName?.Text, x.Shape,
            x.Rule, x.RuleNote) { Id = x.Id, Convert = "--convert " + x.Id, Why = rendering.Verbose && x.Item.Why is { } why ? WhyJson(why) : null }).ToList();
        // Brief B5g (#557), item 0: with -v, the silenced values (the member is omitted without).
        var silenced = rendering.Verbose
            ? result.Silenced.Select(x => new ExtractSilencedJson(x.File.DisplayPath.Text, LineOf(result, rendering, x.File, x.Line), x.Column,
                x.KeyPathText.Text, x.Document, x.Duplicate, WhyJson(x.Why))).ToList()
            : null;
        return new ExtractReport(!rendering.Real, result.GitWorkTree, result.OperatorRules.StatusText, result.OperatorRules.Reason, files, items, notes,
            settings, new ExtractSummaryJson(c.Converted, c.New, c.Reused, c.LeftInPlace, c.NotStored, c.Suspicious, c.FilesRead, c.FilesNotRead, c.Other))
            { Silenced = silenced };
    }

    // ------------------------------------------------------------------ extract rule

    private string RuleUsage(CommandContext ctx) =>
        $"{ctx.Prefix} extract rule list | sudo {ctx.Prefix} extract rule <add|remove> <key-word|value-prefix|exclude-key|exclude-path|allow-terminal|terminal-variable|terminal-program> <text> | " +
        $"sudo {ctx.Prefix} extract rule set ptrace-check <off|warn|refuse> | sudo {ctx.Prefix} extract rule remove attach-setting <location> | sudo {ctx.Prefix} extract rule add attach-setting <location> | " +
        $"sudo {ctx.Prefix} extract rule move attach-setting <old location> <new location>\n{HelpSentence}";

    private int Rule(CommandContext ctx, string[] args)
    {
        if (args is [] or ["--help"] or ["-h"])
        {
            ctx.Console.Out.WriteLine($"Usage: {RuleUsage(ctx)}");
            return 0;
        }
        // Brief B3c (#171), D1 and D7: rule add|move attach-setting are their own command (the checks, the vault, the terminal).
        if (args is ["add", "attach-setting", var attachLocation])
            return ExtractAttachRule.Add(ctx, attachLocation);
        if (args is ["move", "attach-setting", var oldLocation, var newLocation])
            return ExtractAttachRule.Move(ctx, oldLocation, newLocation);
        string? list = null;
        bool add = false;
        var set = false;
        switch (args)
        {
            case ["list"]:
                break;
            // Brief B3d (#171), D5: the operator's ptrace check.
            case ["set", "ptrace-check", _]:
                set = true;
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
            if (list is not null || set)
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
        if (set)
        {
            ctx.RequireSudo("extract rule set");
            var check = TerminalPolicy.Parse(args[2]) ?? throw new TswapException("A ptrace-check " + DetectionRulesFile.PtraceCheckRule);
            ctx.Console.Out.WriteLine(DetectionRulesFile.SetPtraceCheck(check, ctx.Console.Error.WriteLine));
            return 0;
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
        // Brief B3d (#171), D5: rule add|move attach-setting runs on Linux only, so its list means nothing elsewhere.
        if (location.Platform is ProcessHardening.Platform.Linux)
            o.WriteLine($"Built-in terminals rule add attach-setting refuses: {string.Join(", ", TerminalMarkers.Names)}");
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

    internal static void WriteLists(TextWriter o, RulesContent content, bool operatorFile)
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
        // Brief B3d (#171), D5: the operator's attach policy.
        var policy = content.Terminals;
        o.WriteLine($"  attach_ptrace_check: {S(TerminalPolicy.Word(policy.Ptrace))}{(policy.PtraceSet ? "" : " (the default)")}");
        o.WriteLine($"  attach_allow_terminals: {Join(policy.AllowedTerminals)}");
        o.WriteLine($"  attach_terminal_variables: {Join(policy.Variables)}");
        o.WriteLine($"  attach_terminal_programs: {Join(policy.Programs)}");
    }
}
