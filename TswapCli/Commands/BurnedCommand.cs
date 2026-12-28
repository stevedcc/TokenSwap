using System.Globalization;
using System.Text.Json;
using TswapCore;

namespace TswapCli.Commands;

public sealed class BurnedCommand : ICliCommand
{
    public string Name => "burned";
    public string HelpUsage => "burned [--json]";
    public string Description => "List all burned secrets";
    public bool RequiresSudo => false;

    public int Execute(CommandContext ctx, string[] args)
    {
        var json = JsonFlag.Consume(ref args);
        CliArgs.None(args, $"{ctx.Prefix} burned [--json]");

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config, warnIfNoTouch: false);
        // Brief T16-S2: metadata only (a format 2 record is decoded whole, its values wiped, and warned about).
        using var view = ctx.OpenVault(key);
        try
        {
            var metadata = view.LoadAll(FormatTwoRecords.Decode);
            ConflictWarnings.Summary(ctx, metadata.Records);
            Write(ctx, metadata.Secrets, json);
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, view.FormatTwoDecoded, FormatTwoUse.Read);
        }
    }

    private static void Write(CommandContext ctx, IReadOnlyList<SecretInfo> secrets, bool json)
    {
        // Brief T58: an outstanding TOTP seed gets one more hint after the rotate line.
        var totpOutstanding = secrets.Any(s => s.BurnedAt.HasValue && s.Kind != TswapCore.Totp.ValueKind.None);
        var burned = secrets
            .Where(s => s.BurnedAt.HasValue)
            .Select(s => (Name: s.Name, BurnedAt: s.BurnedAt!.Value, Reason: s.BurnReason))
            .OrderBy(s => s.BurnedAt)
            .ToList();
        // Brief T6 decision 7: a burn a newer value superseded (a rotation) is history, not outstanding.
        var rotated = secrets
            .SelectMany(s => s.History.Select(h => (Name: s.Name, h.BurnedAt, h.Reason)))
            .OrderBy(s => s.BurnedAt)
            .ToList();

        if (json)
        {
            var entries = burned.Select(s => new BurnedEntry(s.Name, s.BurnedAt, s.Reason, "outstanding"))
                .Concat(rotated.Select(s => new BurnedEntry(s.Name, s.BurnedAt, s.Reason, "rotated")))
                .ToList();
            ctx.Console.Out.WriteLine(JsonSerializer.Serialize(entries, CliJsonContext.Default.ListBurnedEntry));
            return;
        }

        if (burned.Count == 0 && rotated.Count == 0)
        {
            ctx.Console.Out.WriteLine("No burned secrets. All secrets are clean.");
            return;
        }

        // Brief T56 (#396): the count line comes first and every row starts with its state, so no slice of the
        // output (`tswap burned | tail -8`) reads as a list of secrets to rotate.
        ctx.Console.Out.WriteLine(burned.Count > 0
            ? $"⚠ {burned.Count} outstanding (rotate these), {rotated.Count} rotated (history, nothing to do)."
            : $"No burned secrets need rotation: 0 outstanding, {rotated.Count} rotated (history, nothing to do).");

        if (burned.Count > 0)
        {
            ctx.Console.Out.WriteLine($"\n⚠ Burned Secrets ({burned.Count}):");
            PrintTable(ctx, burned, "outstanding");
            ctx.Console.Out.WriteLine($"\n→ Rotate these secrets: {ctx.Prefix} rotate <name> [len], or <source> | {ctx.Prefix} ingest --rotate <name>.");
            if (totpOutstanding)
                ctx.Console.Out.WriteLine(
                    $"→ A TOTP seed can't be rotated: the user stores the issuer's new seed with '<source> | {ctx.Prefix} ingest --rotate <name>'.");
        }

        if (rotated.Count > 0)
        {
            ctx.Console.Out.WriteLine($"\nRotated (burn superseded by a newer value) ({rotated.Count}):");
            PrintTable(ctx, rotated, "rotated");
        }
    }

    private static void PrintTable(CommandContext ctx, List<(string Name, DateTime BurnedAt, string? Reason)> rows, string state)
    {
        var stateWidth = state.Length;
        var nameWidth = Math.Min(40, rows.Max(s => s.Name.Length));
        const int dateWidth = 16; // "yyyy-MM-dd HH:mm" (Hlc.Display; "far future" is padded to it)
        var headerWidth = stateWidth + 2 + nameWidth + 2 + dateWidth + 2 + 6; // 6 = "REASON".Length

        ctx.Console.Out.WriteLine($"{"STATE".PadRight(stateWidth)}  {"NAME".PadRight(nameWidth)}  {"BURNED AT".PadRight(dateWidth)}  REASON");
        ctx.Console.Out.WriteLine("".PadRight(Math.Max(headerWidth, 60), '-'));
        foreach (var (stored, burnedAt, burnReason) in rows)
        {
            var name = Validation.Printable(stored);
            var reason = OneLine(burnReason ?? "(no reason given)");
            var when = TswapCore.Keyring.Hlc.Display(burnedAt).PadRight(dateWidth);
            if (name.Length <= nameWidth)
            {
                ctx.Console.Out.WriteLine($"{state}  {name.PadRight(nameWidth)}  {when}  {reason}");
            }
            else
            {
                ctx.Console.Out.WriteLine($"{state}  {name}");
                ctx.Console.Out.WriteLine($"{state}  {"".PadRight(nameWidth)}  {when}  {reason}");
            }
        }
    }

    /// <summary>
    /// A stored reason as one display line: every UTF-16 unit of a code point in a category <see cref="FieldCommand.IsShown"/>
    /// refuses becomes one space (control characters such as line feed, carriage return, tab, escape and U+0085, U+2028
    /// and U+2029, and, brief T60 ruling R25, format characters such as the bidi overrides U+202E and U+2066-U+2069,
    /// private-use and unassigned code points and unpaired surrogates), so a reason can't print a row without a state
    /// (#396) or reorder one on screen. A surrogate pair is judged by its scalar (an emoji is kept; a refused astral code
    /// point gives two spaces, so the length is unchanged). Other characters, non-ASCII ones included, are kept; the
    /// stored reason and <c>--json</c> are unchanged. <c>conflicts</c>, <c>restore</c> and <c>burn</c> print a burn reason
    /// through it too (brief T60, #458).
    /// </summary>
    internal static string OneLine(string reason) =>
        string.Create(reason.Length, reason, static (span, text) =>
        {
            for (var i = 0; i < text.Length; i++)
            {
                var c = text[i];
                if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    var shown = FieldCommand.IsShown(CharUnicodeInfo.GetUnicodeCategory(char.ConvertToUtf32(c, text[i + 1])));
                    span[i] = shown ? c : ' ';
                    span[i + 1] = shown ? text[i + 1] : ' ';
                    i++;
                    continue;
                }
                span[i] = FieldCommand.IsShown(CharUnicodeInfo.GetUnicodeCategory(c)) ? c : ' ';
            }
        });
}
