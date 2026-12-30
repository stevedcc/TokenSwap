using TswapCore;
using TswapCore.Fingerprints;

namespace TswapCli.Commands;

public sealed class ToCommentCommand : ICliCommand
{
    public string Name => "tocomment";
    public string HelpUsage => "tocomment <file> [--dry-run]";
    public string Description => "Replace inline secrets with # tswap: markers";
    public bool RequiresSudo => false;

    public int Execute(CommandContext ctx, string[] args)
    {
        // Brief T75 (#496): read as ingest reads its arguments; one file, --dry-run anywhere and repeatable, nothing else.
        var dryRun = CliArgs.Consume(ref args, "--dry-run");
        if (args is not [var filePath] || filePath.StartsWith("--", StringComparison.Ordinal))
            throw new UsageException($"{ctx.Prefix} tocomment <file> [--dry-run]");

        if (!File.Exists(filePath))
            throw new TswapException($"File not found: {Validation.TerminalSafeLine(filePath)}");
        // #500 (#496): a file whose format isn't on the list is refused before the vault is opened (no key is asked).
        var format = ToCommentFormats.ByName(filePath);
        if (format is not (ToCommentFormat.Comment or ToCommentFormat.CommentByReader or ToCommentFormat.Json))
            throw NameRefusal(ctx, filePath, format);

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        // Brief T16-S2: metadata only, no value decrypted; refuses before the file is opened.
        using var view = ctx.OpenVault(key);
        using var keys = FingerprintKeys.Derive(key);
        var matcher = FingerprintRedaction.Matcher(ctx, view, keys, "tocomment", changesFile: true);
        ConflictWarnings.Summary(ctx, view.LoadAll(FormatTwoRecords.Skip).Records);

        var (content, bom) = MarkerFile.Read(filePath);
        // Brief T75: by content only here, where the file is read (after the "not fingerprinted" refusal, which says
        // the file was not read), and before anything is converted or printed.
        if (format != ToCommentFormat.Json && CommentlessFiles.ByContent(filePath, content) is { } byContent)
            throw ContentRefusal(ctx, filePath, byContent);
        if (format == ToCommentFormat.CommentByReader && ToCommentFormats.HasOnlySemicolonComments(content))
            throw new TswapException(
                $"'{Validation.TerminalSafeLine(filePath)}' has ';' comments and no '#' ones, so the program that reads it may take a '# tswap:' " +
                $"comment for part of the value. File unchanged. {Advice(ctx)}");
        var report = format == ToCommentFormat.Json ? matcher.ToCommentJsonReport(content, filePath) : Redact.ToCommentReport(content, matcher);
        var changes = report.Changes;

        // #459: a marker with such a name could never be filled, and a line break in it would add lines to the file.
        if (report.ReplacedNames.FirstOrDefault(static n => !Validation.HasNameCharacters(n)) is { } unusable)
            throw new TswapException(
                $"The file holds the value of '{Validation.Printable(unusable)}', whose name no marker can hold (only letters, digits, " +
                "underscores and hyphens). File unchanged. Store the value under another name, delete the old one, then run tocomment again.");

        // Brief T50b (owner decision 6): a note per replaced secret whose name marks it as a username, never its value.
        foreach (var name in report.ReplacedNames.Where(ToCommentProcessor.IsUsernameName))
            ctx.Console.Error.WriteLine(
                $"Note: '{name}' looks like a username; if it is a username (never a password), keep it in a field instead " +
                $"({ElevatedCommand.For(ctx.Prefix, $"field adopt NAME username --from {name}")}), so tocomment leaves it alone.");

        if (changes.Count == 0)
        {
            // Brief T22: nothing replaced, so nothing is written (a CRLF file keeps its line ends).
            if (report.Unreplaced.Count == 0 && report.Skipped.Count == 0)
            {
                ctx.Console.Error.WriteLine("No secrets found. File unchanged.");
                return 0;
            }
            WriteWarnings(ctx, report);
            ctx.Console.Error.WriteLine("File unchanged.");
            return 0;
        }

        foreach (var diff in changes)
        {
            if (diff is MultiLineDiff multi)
            {
                // Brief T50b Task 3 (#399): one change over several lines; the value's text is never printed.
                ctx.Console.Error.WriteLine($"  lines {multi.LineNumber}-{multi.LastLineNumber}:");
                ctx.Console.Error.WriteLine($"  - [value over {multi.LastLineNumber - multi.LineNumber + 1} lines]");
                ctx.Console.Error.WriteLine($"  + {Redact.RedactContent(multi.After, matcher)}");
                continue;
            }
            ctx.Console.Error.WriteLine($"  line {diff.LineNumber}:");
            if (diff is BlockLineDiff)
            {
                // Brief T20 (#315): a removed line of an adopted block scalar is a fragment of the
                // secret, which the redactor (complete occurrences only) can't mask: never printed.
                ctx.Console.Error.WriteLine($"  - [removed block line]");
                ctx.Console.Error.WriteLine($"  + (removed)");
            }
            else if (diff is CommentedLineDiff)
            {
                // Brief T63 (#419): a continuation line kept because it holds a stored value; like a removed one, it can
                // hold a fragment of the replaced value, so its text is never printed.
                ctx.Console.Error.WriteLine($"  - [continuation line holding a stored value]");
                ctx.Console.Error.WriteLine($"  + (commented out)");
            }
            else if (diff.After == "")
            {
                // Continuation line being removed. Its content is a raw base64 fragment that
                // cannot be fully redacted (it is only part of the secret's full base64 value),
                // so suppress it rather than risk printing sensitive data.
                ctx.Console.Error.WriteLine($"  - [removed continuation line]");
                ctx.Console.Error.WriteLine($"  + (removed)");
            }
            else
            {
                // Brief T50b: each text redacted on its own (no join and split), the "after" text too: a changed
                // line can keep an occurrence it left in place (a second value in its comment).
                ctx.Console.Error.WriteLine($"  - {Redact.RedactContent(diff.Before, matcher)}");
                ctx.Console.Error.WriteLine($"  + {Redact.RedactContent(diff.After, matcher)}");
            }
        }

        WriteWarnings(ctx, report);
        if (format == ToCommentFormat.CommentByReader)
            ctx.Console.Error.WriteLine(
                "Note: a filled copy keeps the marker as a comment after the value. Not every program that reads such a file takes a '#' there " +
                "as a comment; check that yours does.");

        if (dryRun)
        {
            ctx.Console.Error.WriteLine($"\n(dry run) {changes.Count} line(s) would be modified.");
            return 0;
        }

        File.WriteAllText(filePath, bom + report.Content);
        ctx.Console.Error.WriteLine($"\n✓ {changes.Count} line(s) updated in {Validation.TerminalSafeLine(filePath)}");
        return 0;
    }

    private static string Advice(CommandContext ctx) =>
        $"Keep the secret out of it and pass the value with `{ctx.Prefix} run … {{{{name}}}}` (as an argument or an environment variable).";

    /// <summary>#500: the refusal of a file whose name isn't on <see cref="ToCommentFormats"/>' list, with the list.</summary>
    private static TswapException NameRefusal(CommandContext ctx, string filePath, ToCommentFormat format)
    {
        var why = format switch
        {
            ToCommentFormat.Dockerfile => "in a Dockerfile, '#' after a value is not a comment, so a '# tswap:' marker would break it",
            ToCommentFormat.Properties => "in a .properties file, '#' after a value is part of the value, so a '# tswap:' marker would change it",
            _ => CommentlessFiles.ByName(filePath) is { } xml
                ? $"it looks like {xml.Format} ({xml.Reason}), which has no '#' comments, so a '# tswap:' marker would break the file"
                : "tswap doesn't know from its name that it takes '#' comments",
        };
        return new TswapException(
            $"tocomment doesn't support '{Validation.TerminalSafeLine(filePath)}': {why}. File unchanged. {Advice(ctx)} " +
            $"Supported, by the file's name: {ToCommentFormats.Supported}.");
    }

    /// <summary>
    /// Brief T75 (#496): the refusal of a file whose content is JSON or XML under a name that says otherwise. For JSON the
    /// name decides which marker is right (#500), so the advice is to give it the name of what it is.
    /// </summary>
    private static TswapException ContentRefusal(CommandContext ctx, string filePath, CommentlessFile file)
    {
        var advice = file.Format == "JSON"
            ? "If it is JSON, give it a name ending in .json, and if it is YAML, one ending in .yaml or .yml, then run tocomment again."
            : Advice(ctx);
        return new TswapException(
            $"'{Validation.TerminalSafeLine(filePath)}' looks like {file.Format} ({file.Reason}), which has no '#' comments, so a '# tswap:' " +
            $"marker would break the file. File unchanged. {advice}");
    }

    /// <summary>
    /// Brief T50b (#394, #399): one warning per occurrence left in place, naming where it is and the token only, never
    /// the line's text or any form of the value; after T22's warnings. A warning, not a refusal: the exit code stays 0.
    /// </summary>
    private static void WriteWarnings(CommandContext ctx, ToCommentReport report)
    {
        WriteWarnings(ctx, report.Unreplaced);
        foreach (var value in report.Skipped)
        {
            var where = value.FirstLine == value.LastLine ? $"line {value.FirstLine}" : $"lines {value.FirstLine}-{value.LastLine}";
            if (value.Reason == SkippedReason.ContinuationLine)
            {
                // Brief T63 (#419): commented out, not left in place as it was.
                ctx.Console.Error.WriteLine(
                    $"Warning: {where}: the value of '{Validation.Printable(value.Token)}' (or an encoded form of it) is on a continuation line of a replaced value; tocomment commented that line out ('# ' after its indentation) instead of removing it, because it holds a stored value. Move the value out by hand.");
                continue;
            }
            // Controller ruling (T60 Task 4 r6): a block tswap didn't read as a whole (no token).
            if (value.Reason == SkippedReason.UnreadBlockHeader)
            {
                ctx.Console.Error.WriteLine(
                    $"Warning: {where}: a YAML block there uses a header form tswap doesn't read (an indentation indicator, a tag or " +
                    "an anchor, a comment, a folded '>' or a bare '- |'); values in it were not checked or converted as a whole. Check it by hand.");
                continue;
            }
            if (value.Reason == SkippedReason.AmbiguousBlock)
            {
                ctx.Console.Error.WriteLine(
                    $"Warning: {where}: a YAML literal block there has a tab in its indentation, or a first blank line longer than its " +
                    "indentation, which YAML refuses; values in it were not checked or converted as a whole. Check it by hand.");
                continue;
            }
            // Controller ruling (T60 Task 4 r7): the safety net's report (names printable, R24); always over several lines,
            // so "lines N-M hold".
            if (value.Reason == SkippedReason.UnconvertedValue)
            {
                ctx.Console.Error.WriteLine(
                    $"Warning: {where} hold a value tswap has ('{TswapCore.Validation.Printable(value.Token)}') that it couldn't convert. Check it by hand.");
                continue;
            }
            if (value.Reason == SkippedReason.SetAside)
            {
                // Brief T60 (#312), R22: a value a merge set aside is never replaced and gets no marker (R24: names printable).
                var token = TswapCore.Validation.Printable(value.Token);
                var name = TswapCore.Validation.Printable(value.Token[..^TswapCore.SecretsDb.DiscardedSuffix.Length]);
                ctx.Console.Error.WriteLine(
                    $"Warning: {where}: the value of '{token}' (or an encoded form of it) was left in place: it is a value a merge set aside, " +
                    $"and tocomment writes no marker for one. If it is the secret there, move it out by hand; see '{ctx.Prefix} conflicts {name}'.");
                continue;
            }
            var reason = value.Reason == SkippedReason.NotWholeJsonString
                ? "it is not a whole JSON string value (it is a property name, part of a longer string, a number, in a comment, or encoded)"
                : value.Reason == SkippedReason.InBlockScalar
                ? "it is inside a YAML block scalar"
                : value.Reason == SkippedReason.Escaped
                ? "it is spelled with backslash escapes or stands next to one, and tocomment doesn't convert those"
                : "it is not a whole value that apply fills back ('key: value', or 'KEY=value' without control characters)";
            ctx.Console.Error.WriteLine(
                $"Warning: {where}: the value of '{Validation.Printable(value.Token)}' (or an encoded form of it) was left in place: {reason}. If it is the secret there, move it out by hand.");
        }
    }

    /// <summary>
    /// Brief T22 (#319): one warning per line left unchanged, naming the line and the token only, never the
    /// line's text or any form of the value. A warning, not a refusal: the exit code stays 0.
    /// </summary>
    private static void WriteWarnings(CommandContext ctx, IReadOnlyList<UnreplacedLine> unreplaced)
    {
        foreach (var line in unreplaced)
            ctx.Console.Error.WriteLine(
                $"Warning: line {line.LineNumber} holds an encoded form (base64 or similar) of the value of '{Validation.Printable(line.Token)}' inside a YAML block scalar. " +
                "A '# tswap:' marker is filled with the plain value, so it was not replaced: move the value out of the block by hand, or keep the block as a whole secret.");
    }
}
