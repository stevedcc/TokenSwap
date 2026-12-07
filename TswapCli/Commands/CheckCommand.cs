using System.Text.Json;
using TswapCore;

namespace TswapCli.Commands;

public sealed class CheckCommand : ICliCommand
{
    public string Name => "check";
    public string HelpUsage => "check <path> [--json]";
    public string Description => "Verify # tswap: markers in file/dir";
    public bool RequiresSudo => false;

    public int Execute(CommandContext ctx, string[] args)
    {
        var json = JsonFlag.Consume(ref args);

        if (args is not [var path, ..])
            throw new UsageException($"{ctx.Prefix} check <path> [--json]");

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
