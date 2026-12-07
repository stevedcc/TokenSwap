using System.Text.Json;
using TswapCore;
using TswapCore.Fingerprints;

namespace TswapCli.Commands;

public sealed class CheckCommand : ICliCommand
{
    public string Name => "check";
    public string HelpUsage => "check [--plaintext] <path> [--json]";
    public string Description => "Verify # tswap: markers in file/dir; --plaintext also finds stored values left in plain text";
    public bool RequiresSudo => false;

    public int Execute(CommandContext ctx, string[] args)
    {
        var json = JsonFlag.Consume(ref args);
        // Brief B6 (D10): --plaintext anywhere, repeated or not; then exactly one path, which doesn't start with --.
        var plaintext = args.Contains("--plaintext");
        args = [.. args.Where(a => a != "--plaintext")];
        if (args is not [var path] || path.StartsWith("--", StringComparison.Ordinal))
            throw new UsageException($"{ctx.Prefix} check [--plaintext] <path> [--json]");

        if (plaintext)
            return ExecutePlaintext(ctx, path, json);

        var markers = Check.ScanPath(path);

        if (markers.Count == 0)
        {
            if (json)
            {
                ctx.Console.Out.WriteLine(JsonSerializer.Serialize(
                    new CheckReport([], 0, 0, 0), CliJsonContext.Default.CheckReport));
                return 0;
            }
            ctx.Console.Out.WriteLine("No # tswap: markers found.");
            return 0;
        }

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config, warnIfNoTouch: false);
        // Brief T16-S2: metadata only; a marker naming a record left out (format 2) reads that one record.
        using var view = ctx.OpenVault(key);
        try
        {
            var metadata = view.LoadAll(FormatTwoRecords.Skip);
            view.ThrowIfAnyUnreadable("check");
            ConflictWarnings.Summary(ctx, metadata.Records);
            var results = Check.CheckMarkers(markers, view);
            return json ? WriteJson(ctx, results) : WriteText(ctx, results);
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, view.FormatTwoDecoded, FormatTwoUse.Read);
        }
    }

    /// <summary>
    /// Brief B6 (D8, D8a, D11): the root first, then the vault (its lines held), the matcher before any file is read, one
    /// walk, and every name or marker text redacted. Held lines are flushed redacted, or withheld behind one fixed line
    /// when the matcher couldn't be built.
    /// </summary>
    private static int ExecutePlaintext(CommandContext ctx, string path, bool json)
    {
        var root = PlaintextScan.ResolveRoot(path);
        var store = ctx.Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.");
        var held = new HeldOutput();
        var scope = store.HoldWarnings(held, held.Hold);
        VaultView? view = null;
        FingerprintKeys? keys = null;
        SecretMatcher? matcher = null;
        var flushed = false;
        try
        {
            try
            {
                var config = ctx.Storage.LoadConfig();
                var key = ctx.Unlock(config, warnIfNoTouch: false);
                view = ctx.OpenVault(key, held);
                keys = FingerprintKeys.Derive(key);
                matcher = FingerprintRedaction.Matcher(ctx, view, keys, "check --plaintext", changesFile: false);
            }
            catch (Exception e) when (e is not (TswapException or OperationCanceledException))
            {
                // MiMo r5 F3: a message from before the matcher exists can't be redacted, so it is never printed.
                throw new TswapException($"'check --plaintext' couldn't load the vault ({e.GetType().Name}); nothing was read.", 1, e);
            }
            // D11: one net around everything after the matcher exists, the flush included (PR #525 r1, MiMo I1). A
            // body error is kept over a flush error; either goes out redacted with the exit code CliRunner would give it.
            Exception? failure = null;
            var exit = 0;
            try
            {
                var scan = PlaintextScan.Scan(path, root, matcher);
                var results = Check.CheckMarkers(scan.Markers, view);
                exit = json ? WritePlaintextJson(ctx, results, scan, matcher) : WritePlaintextText(ctx, results, scan, matcher);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                failure = e;
            }
            flushed = true;
            try
            {
                FlushAll(ctx, path, held, view, matcher);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                failure ??= e;
            }
            if (failure is not null)
                throw new TswapException(matcher.RedactName(failure.Message), failure is TswapException t ? t.ExitCode : 1, failure);
            return exit;
        }
        finally
        {
            try
            {
                // Not flushed yet: no matcher (the withheld line), or a cancellation in flight, whose own error wins.
                if (!flushed)
                {
                    try
                    {
                        FlushAll(ctx, path, held, view, matcher);
                    }
                    catch (Exception e) when (matcher is not null && e is not OperationCanceledException)
                    {
                        // A cancellation is in flight; this message can't be redacted into it, so it is dropped.
                    }
                }
            }
            finally
            {
                scope.Dispose();
                keys?.Dispose();
                view?.Dispose();
            }
        }
    }

    /// <summary>The finally's output: the format 2 warning, then the held lines (<see cref="Flush"/>).</summary>
    private static void FlushAll(CommandContext ctx, string path, HeldOutput held, VaultView? view, SecretMatcher? matcher)
    {
        if (view is not null)
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, view.FormatTwoDecoded, FormatTwoUse.Read);
        Flush(ctx, path, held, view, matcher);
    }

    /// <summary>Test seam (PR #525 r1, MiMo I1): runs at the start of the flush once the matcher exists.</summary>
    internal static Action? FlushFaultForTests;

    /// <summary>D8a: the held lines, redacted, then the conflict summary; or, without a matcher, one fixed line.</summary>
    private static void Flush(CommandContext ctx, string path, HeldOutput held, VaultView? view, SecretMatcher? matcher)
    {
        if (matcher is null || view is null)
        {
            if (held.Count > 0)
                ctx.Console.Error.WriteLine(
                    $"⚠ {held.Count} vault notice(s) withheld: tswap couldn't check them for stored values. Run '{ctx.Prefix} conflicts' " +
                    $"or a plain '{ctx.Prefix} check {Validation.TerminalSafeLine(path)}' to see them.");
            return;
        }
        FlushFaultForTests?.Invoke();
        foreach (var item in held.Items)
        {
            if (item.Record is { } record)
                ConflictWarnings.ForSecret(ctx, record, matcher.RedactName);
            else
                ctx.Console.Error.WriteLine(Validation.TerminalSafeLine(matcher.RedactName(item.Text!)));
        }
        ConflictWarnings.Summary(ctx, view.LoadAll(FormatTwoRecords.Skip).Records, matcher.RedactName);
    }

    /// <summary>One line of the --plaintext report: a marker result or a finding, at its file and line.</summary>
    private sealed record Row(string File, int Line, int Order, string Sort, Check.CheckResult? Result, PlaintextScan.Finding? Finding);

    /// <summary>Files ordinally; within a file by line; at one line marker results, then problems, then tokens (ordinal).</summary>
    private static List<Row> Rows(List<Check.CheckResult> results, PlaintextScan.Result scan) =>
        [.. results.Select((r, i) => new Row(r.Marker.FilePath, r.Marker.LineNumber, 0, i.ToString("D10", System.Globalization.CultureInfo.InvariantCulture), r, null))
            .Concat(scan.Findings.Select(f => new Row(f.FilePath, f.Line, f.Problem is not null ? 1 : 2, f.Problem ?? f.Token!, null, f)))
            .OrderBy(r => r.File, StringComparer.Ordinal).ThenBy(r => r.Line).ThenBy(r => r.Order).ThenBy(r => r.Sort, StringComparer.Ordinal)];

    private static string MarkerName(Check.MarkerRef marker, SecretMatcher matcher) =>
        Validation.Printable(matcher.RedactName(marker.Tail.Length > 0 ? marker.Tail : marker.SecretName));

    private static int ExitCode(int missing, int plaintext, int warnings, int unreadable) =>
        missing + plaintext > 0 ? 1 : warnings + unreadable > 0 ? 2 : 0;

    private static int WritePlaintextText(CommandContext ctx, List<Check.CheckResult> results, PlaintextScan.Result scan, SecretMatcher matcher)
    {
        int ok = 0, warning = 0, missing = 0, plaintext = 0, unreadable = 0;
        string? file = null;
        foreach (var row in Rows(results, scan))
        {
            if (row.File != file)
            {
                file = row.File;
                ctx.Console.Out.WriteLine($"\n{Validation.TerminalSafeLine(file)}:");
            }
            if (row.Finding is { } finding)
            {
                if (finding.Problem is { } problem)
                {
                    ctx.Console.Out.WriteLine($"  ⚠ UNREADABLE: {problem}");
                    unreadable++;
                }
                else
                {
                    ctx.Console.Out.WriteLine($"  ✗ {Validation.Printable(matcher.RedactName(finding.Token!))} (line {finding.Line}) — PLAINTEXT value of a stored secret");
                    plaintext++;
                }
                continue;
            }
            var result = row.Result!;
            var line = result.Marker.LineNumber;
            switch (result.Status)
            {
                case Check.SecretStatus.Ok:
                    ctx.Console.Out.WriteLine($"  ✓ {MarkerName(result.Marker, matcher)} (line {line})");
                    ok++;
                    break;
                case Check.SecretStatus.Burned:
                    ctx.Console.Out.WriteLine($"  ⚠ {MarkerName(result.Marker, matcher)} (line {line}) — BURNED, needs rotation");
                    warning++;
                    break;
                case Check.SecretStatus.DataNotBase64:
                    ctx.Console.Out.WriteLine($"  ⚠ {MarkerName(result.Marker, matcher)} (line {line}) — under data: in a Secret, which expects base64; use stringData:");
                    warning++;
                    break;
                case Check.SecretStatus.Missing:
                    ctx.Console.Out.WriteLine($"  ✗ {MarkerName(result.Marker, matcher)} (line {line}) — NOT FOUND");
                    missing++;
                    break;
                case Check.SecretStatus.BadMarker:
                    // GLM r3 M-2: no tail at all; it can hold part of a value the matcher can't recognise.
                    ctx.Console.Out.WriteLine($"  ✗ (line {line}) — BAD MARKER: {Validation.TerminalSafeLine(matcher.RedactName(result.Marker.Problem ?? ""))}");
                    missing++;
                    break;
            }
        }

        ctx.Console.Out.WriteLine($"\nSummary: {ok} ok, {warning} warning(s), {missing} missing, {plaintext} plaintext, {unreadable} unreadable");
        ctx.Console.Out.WriteLine($"Scanned {scan.FilesScanned} file(s) for stored values in plain text; {scan.SkippedLinks} link(s) inside the folder " +
            $"not followed; {scan.SkippedGit} git object or LFS folder(s) not walked.");
        return ExitCode(missing, plaintext, warning, unreadable);
    }

    private static int WritePlaintextJson(CommandContext ctx, List<Check.CheckResult> results, PlaintextScan.Result scan, SecretMatcher matcher)
    {
        int ok = 0, warning = 0, missing = 0, plaintext = 0, unreadable = 0;
        List<CheckEntry> entries = [];
        foreach (var row in Rows(results, scan))
        {
            if (row.Finding is { } finding)
            {
                if (finding.Problem is { } problem)
                {
                    entries.Add(new CheckEntry(finding.FilePath, finding.Line, "", "unreadable", Problem: problem));
                    unreadable++;
                }
                else
                {
                    entries.Add(new CheckEntry(finding.FilePath, finding.Line, Validation.Printable(matcher.RedactName(finding.Token!)), "plaintext"));
                    plaintext++;
                }
                continue;
            }
            var r = row.Result!;
            var status = r.Status switch
            {
                Check.SecretStatus.Ok => "ok",
                Check.SecretStatus.Burned => "burned",
                Check.SecretStatus.DataNotBase64 => "data-not-base64",
                Check.SecretStatus.BadMarker => "bad-marker",
                _ => "missing",
            };
            switch (r.Status)
            {
                case Check.SecretStatus.Ok: ok++; break;
                case Check.SecretStatus.Burned or Check.SecretStatus.DataNotBase64: warning++; break;
                default: missing++; break;
            }
            entries.Add(r.Status == Check.SecretStatus.BadMarker
                ? new CheckEntry(r.Marker.FilePath, r.Marker.LineNumber, "", status, Problem: matcher.RedactName(r.Marker.Problem ?? ""))
                : new CheckEntry(r.Marker.FilePath, r.Marker.LineNumber, Validation.Printable(matcher.RedactName(r.Marker.SecretName)), status,
                    r.Marker.Words is { Count: > 0 } words ? string.Join(':', words) : null));
        }

        ctx.Console.Out.WriteLine(JsonSerializer.Serialize(
            new CheckReport(entries, ok, warning, missing, plaintext, unreadable, scan.FilesScanned, scan.SkippedLinks, scan.SkippedGit),
            CliJsonContext.Default.CheckReport));
        return ExitCode(missing, plaintext, warning, unreadable);
    }

    private static int WriteText(CommandContext ctx, List<Check.CheckResult> results)
    {
        var byFile = results.GroupBy(r => r.Marker.FilePath).OrderBy(g => g.Key);

        int okCount = 0, warnCount = 0, missingCount = 0;

        foreach (var fileGroup in byFile)
        {
            ctx.Console.Out.WriteLine($"\n{fileGroup.Key}:");
            foreach (var result in fileGroup.OrderBy(r => r.Marker.LineNumber))
            {
                switch (result.Status)
                {
                    case Check.SecretStatus.Ok:
                        ctx.Console.Out.WriteLine($"  ✓ {result.Marker.Shown} (line {result.Marker.LineNumber})");
                        okCount++;
                        break;
                    case Check.SecretStatus.Burned:
                        ctx.Console.Out.WriteLine($"  ⚠ {result.Marker.Shown} (line {result.Marker.LineNumber}) — BURNED, needs rotation");
                        warnCount++;
                        break;
                    case Check.SecretStatus.DataNotBase64:
                        ctx.Console.Out.WriteLine($"  ⚠ {result.Marker.Shown} (line {result.Marker.LineNumber}) — under data: in a Secret, which expects base64; use stringData:");
                        warnCount++;
                        break;
                    case Check.SecretStatus.Missing:
                        ctx.Console.Out.WriteLine($"  ✗ {result.Marker.Shown} (line {result.Marker.LineNumber}) — NOT FOUND");
                        missingCount++;
                        break;
                    case Check.SecretStatus.BadMarker:
                        // Brief T73 (D8): counted with the missing ones (exit 1); a whole-file problem has no tail.
                        var shown = result.Marker.Shown.Length > 0 ? result.Marker.Shown + " " : "";
                        ctx.Console.Out.WriteLine($"  ✗ {shown}(line {result.Marker.LineNumber}) — BAD MARKER: {result.Marker.Problem}");
                        missingCount++;
                        break;
                }
            }
        }

        ctx.Console.Out.WriteLine($"\nSummary: {okCount} ok, {warnCount} warning(s), {missingCount} missing");

        // Exit-code precedence: missing secrets (1) take priority over warnings (2: burned, or under
        // data: in a Secret)
        if (missingCount > 0)
            return 1;
        if (warnCount > 0)
            return 2;
        return 0;
    }

    // Same data and exit-code precedence as the human-readable path, emitted as one JSON
    // object so callers can branch on the report instead of scraping formatted lines.
    private static int WriteJson(CommandContext ctx, IReadOnlyList<Check.CheckResult> results)
    {
        int ok = 0, warning = 0, missing = 0;
        var entries = new List<CheckEntry>(results.Count);

        foreach (var r in results.OrderBy(r => r.Marker.FilePath).ThenBy(r => r.Marker.LineNumber))
        {
            var status = r.Status switch
            {
                Check.SecretStatus.Ok => "ok",
                Check.SecretStatus.Burned => "burned",
                Check.SecretStatus.DataNotBase64 => "data-not-base64",
                Check.SecretStatus.BadMarker => "bad-marker",
                _ => "missing",
            };
            switch (r.Status)
            {
                case Check.SecretStatus.Ok: ok++; break;
                case Check.SecretStatus.Burned or Check.SecretStatus.DataNotBase64: warning++; break;
                default: missing++; break;
            }
            entries.Add(r.Status == Check.SecretStatus.BadMarker
                ? new CheckEntry(r.Marker.FilePath, r.Marker.LineNumber, r.Marker.Shown, status, Problem: r.Marker.Problem)
                : new CheckEntry(r.Marker.FilePath, r.Marker.LineNumber, r.Marker.SecretName, status,
                    r.Marker.Words is { Count: > 0 } words ? string.Join(':', words) : null));
        }

        ctx.Console.Out.WriteLine(JsonSerializer.Serialize(
            new CheckReport(entries, ok, warning, missing), CliJsonContext.Default.CheckReport));

        if (missing > 0)
            return 1;
        if (warning > 0)
            return 2;
        return 0;
    }
}
