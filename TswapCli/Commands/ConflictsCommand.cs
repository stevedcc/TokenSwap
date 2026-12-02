using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json;
using TswapCore;
using TswapCore.Keyring;

namespace TswapCli.Commands;

/// <summary>
/// Brief T60 (#312), Task 5: <c>tswap conflicts</c>, the values a merge set aside (entries), without the values.
/// The listing (<c>[name] [--json]</c>) and <c>--ack</c> need no sudo; <c>--clear</c>, which drops such a value for good,
/// does. No mode decrypts a value section: the listing reads metadata (a record with a format 2 file is decoded whole to
/// read it, its values zeroed unused, as <c>names</c> does), and <c>--ack</c>/<c>--clear</c> copy sections and sets
/// byte for byte. Names are printed through <see cref="Validation.Printable"/> (ruling R24); <c>--json</c> keeps them.
/// </summary>
public sealed class ConflictsCommand : ICliCommand
{
    public string Name => "conflicts";
    public string HelpUsage => "conflicts [name] [--json] | conflicts --ack <name> [--stamp S] [--by LABEL] | conflicts --clear <name> [--stamp S]";
    public string Description => "List values a merge set aside, without the values; --ack quietens one, sudo --clear drops it";
    public bool RequiresSudo => false;

    private enum Mode { List, Ack, Clear }

    private sealed record Parsed(Mode Mode, string? Name, bool Json, string? Stamp, string? By);

    public int Execute(CommandContext ctx, string[] args)
    {
        var parsed = Parse(args) ?? throw new UsageException(
            $"{ctx.Prefix} conflicts [name] [--json] | {ctx.Prefix} conflicts --ack <name> [--stamp S] [--by LABEL] | " +
            $"sudo {ctx.Prefix} conflicts --clear <name> [--stamp S]");
        if (parsed.Name is { } name)
            Validation.ValidateName(name);
        if (parsed.Mode == Mode.Clear)
            ctx.RequireSudo("conflicts --clear");
        // Fields rules and ruling R5 for --by, before anything is opened.
        var by = parsed.By is null ? null : FieldWhoSource.ValidateBy(parsed.By);
        var windows = ctx.Os == OSPlatform.Windows;

        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config, warnIfNoTouch: parsed.Mode != Mode.List);
        return parsed.Mode switch
        {
            Mode.List => List(ctx, key, parsed.Name, parsed.Json),
            Mode.Ack => Ack(ctx, key, parsed.Name!, parsed.Stamp, by, windows),
            _ => Clear(ctx, key, parsed.Name!, parsed.Stamp),
        };
    }

    /// <summary>
    /// The accepted forms (GLM r9 M-13): no arguments; <c>NAME</c>; <c>--json</c>; both; <c>--ack NAME</c> with at most
    /// one <c>--stamp S</c> and one <c>--by LABEL</c>; <c>--clear NAME</c> with at most one <c>--stamp S</c>; options of a
    /// form in any order after its mode (an option before <c>--ack</c>/<c>--clear</c> is refused, code review t5r1). Null for
    /// anything else.
    /// </summary>
    private static Parsed? Parse(string[] args)
    {
        Mode? mode = null;
        string? name = null, stamp = null, by = null;
        var json = false;
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "--json":
                    if (json) return null;
                    json = true;
                    break;
                case "--ack" or "--clear":
                    if (mode is not null || name is not null || ValueAt(args, i + 1) is not { } named) return null;
                    mode = arg == "--ack" ? Mode.Ack : Mode.Clear;
                    name = named;
                    i++;
                    break;
                case "--stamp" or "--by":
                    if (mode is null || ValueAt(args, i + 1) is not { } value) return null;
                    if (arg == "--stamp")
                    {
                        if (stamp is not null) return null;
                        stamp = value;
                    }
                    else
                    {
                        if (by is not null) return null;
                        by = value;
                    }
                    i++;
                    break;
                default:
                    if (arg.StartsWith("--", StringComparison.Ordinal) || name is not null) return null;
                    name = arg;
                    break;
            }
        }
        mode ??= Mode.List;
        if (mode == Mode.List && (stamp is not null || by is not null))
            return null;
        if (mode != Mode.List && json)
            return null;
        if (mode == Mode.Clear && by is not null)
            return null;
        return new Parsed(mode.Value, name, json, stamp, by);
    }

    /// <summary>The value after an option: present and not itself an option.</summary>
    private static string? ValueAt(string[] args, int i) =>
        i < args.Length && !args[i].StartsWith("--", StringComparison.Ordinal) ? args[i] : null;

    // ── the listing ─────────────────────────────────────────────────────────────────

    private static int List(CommandContext ctx, byte[] key, string? name, bool json)
    {
        var store = ctx.Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.");
        var origin = store.OwnOriginId();
        using var view = ctx.OpenVault(key);
        try
        {
            var metadata = view.LoadAll(FormatTwoRecords.Decode);
            if (name is not null)
                return ListOne(ctx, view, metadata, name, json, origin);

            // Records a load left out (unreadable) or whose lineage this build can't read: warned above, never "none".
            var leftOut = metadata.Unreadable.Count > 0 || metadata.NewerLineageFiles.Count > 0;
            List<(RecordMetadata Record, IReadOnlyList<DiscardedView> Views)> blocks = [];
            foreach (var record in metadata.Records.OrderBy(r => r.Name, StringComparer.Ordinal))
            {
                if (NewerFormat(view, record))
                {
                    leftOut = true;
                    continue;
                }
                var views = ConflictDisplay.Of(record, origin);
                if (views.Count > 0)
                    blocks.Add((record, views));
            }
            Write(ctx, blocks, json, origin, blocks.Count == 1 ? Validation.Printable(blocks[0].Record.Name) : "NAME",
                leftOut ? "No value conflicts in the records this tswap could read; see the warnings above." : "No value conflicts.");
            return leftOut ? 1 : 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, view.FormatTwoDecoded, FormatTwoUse.Read);
        }
    }

    /// <summary>
    /// The named listing, deciding in <see cref="VaultWriter"/>'s order: an unreadable record, no record, a newer-format
    /// input or own lineage (its own text, exit 1), a tombstone without entries; then the block, or the none line.
    /// </summary>
    private static int ListOne(CommandContext ctx, VaultView view, VaultMetadata metadata, string name, bool json, byte[] origin)
    {
        view.ThrowIfUnreadable(name);
        var record = metadata.Records.FirstOrDefault(r => r.Name == name)
            ?? throw new TswapException($"Secret '{Validation.Printable(name)}' not found");
        if (NewerFormat(view, record))
        {
            ctx.Console.Error.WriteLine(
                $"'{Validation.Printable(name)}' carries value lineage written by a newer tswap, so this one can't list the values a merge " +
                "set aside for it. Upgrade tswap.");
            return 1;
        }
        var views = ConflictDisplay.Of(record, origin);
        if (record.Type == RecordType.Tombstone && views.Count == 0)
            throw new TswapException($"Secret '{Validation.Printable(name)}' not found");
        Write(ctx, views.Count == 0 ? [] : [(record, views)], json, origin, Validation.Printable(name),
            $"No value conflicts for '{Validation.Printable(name)}'.");
        return 0;
    }

    /// <summary>A record with a newer-format input (<see cref="VaultMetadata.NewerLineageFiles"/>) or whose own lineage is one.</summary>
    private static bool NewerFormat(VaultView view, RecordMetadata record) =>
        ValueLineageCodec.Read(record.Extensions).NewerFormat || view.LineageNewerFormat(record.Name);

    private static void Write(CommandContext ctx, List<(RecordMetadata Record, IReadOnlyList<DiscardedView> Views)> blocks, bool json,
        byte[] origin, string hintName, string none)
    {
        var open = blocks.Sum(b => b.Views.Count(ConflictDisplay.Warns));
        if (json)
        {
            var report = new ConflictsReport(open, [.. blocks.Select(b => Json(b.Record, b.Views, origin))]);
            ctx.Console.Out.WriteLine(JsonSerializer.Serialize(report, CliJsonContext.Default.ConflictsReport));
            return;
        }
        if (blocks.Count == 0)
        {
            ctx.Console.Out.WriteLine(none);
            return;
        }
        var first = true;
        foreach (var (record, views) in blocks)
        {
            if (!first)
                ctx.Console.Out.WriteLine();
            first = false;
            var printable = Validation.Printable(record.Name);
            var live = record.Type != RecordType.Tombstone;
            ctx.Console.Out.WriteLine(live ? printable : printable + " (deleted)");
            if (live)
                ctx.Console.Out.WriteLine($"  current    {Time(record.Version)}  machine {Machine(record.Version, origin)}");
            foreach (var entryView in views)
                ctx.Console.Out.WriteLine(Line(record, entryView, printable, origin));
        }
        var windows = ctx.Os == OSPlatform.Windows;
        string Elevated(string command) => ElevatedCommand.Line(ctx.Prefix, command, windows);
        ctx.Console.Out.WriteLine();
        ctx.Console.Out.WriteLine(open == 1 ? "1 open conflict." : $"{open} open conflicts.");
        ctx.Console.Out.WriteLine($"  Use it once:  {ctx.Prefix} run … '{{{{{hintName}:discarded}}}}'");
        ctx.Console.Out.WriteLine($"  Put it back:  {Elevated($"restore {hintName} --discarded")}");
        ctx.Console.Out.WriteLine($"  Keep it, stop the warning:  {ctx.Prefix} conflicts --ack {hintName}");
        ctx.Console.Out.WriteLine($"  Drop it:      {Elevated($"conflicts --clear {hintName}")}");
    }

    /// <summary>
    /// One <c>discarded</c> line (ruling R10): time, machine and stamp, then the burn, <c>[not fingerprinted]</c> and the
    /// silence reason, then, after two spaces, the status (none for a silent entry that is otherwise open: its reason says
    /// why it doesn't warn), then the earlier-life note.
    /// </summary>
    private static string Line(RecordMetadata record, DiscardedView view, string printableName, byte[] origin)
    {
        var entry = view.Entry;
        var line = $"  discarded  {Time(entry.Version)}  machine {Machine(entry.Version, origin)}  stamp {entry.Version}";
        if (ConflictDisplay.EffectiveBurn(record, view) is { } burn)
            line += $" [BURNED {Time(burn.Stamp)}{(burn.Reason is { } reason ? ": " + BurnedCommand.OneLine(reason) : "")}]";
        if (entry.Fingerprints is null)
            line += " [not fingerprinted]";
        line += view.SameAs switch
        {
            "current" => " (same value as the current value)",
            "previous" => " (same value as the previous value)",
            "superseded" => " (replaced knowingly by a later value)",
            _ => "",
        };
        var status = Status(view);
        if (status is not null)
            line += "  " + status;
        if (view.EarlierLife)
            line += $" (may be from before '{printableName}' was deleted or created again elsewhere)";
        return line;
    }

    private static string? Status(DiscardedView view)
    {
        var newest = view.Entry.Acknowledgements.Count == 0 ? null : view.Entry.Acknowledgements.MaxBy(a => a.Stamp);
        // A silent entry (its reason shown) is never called open, forgotten or not (code review t5r1, GLM Minor 2).
        return view.State switch
        {
            DiscardedState.Acknowledged =>
                $"(acknowledged {Time(newest!.Stamp)}, machine {Short(newest.Stamp)}{(newest.By is { } by ? ", by " + FieldCommand.Escaped(by) : "")})",
            _ when view.SameAs is not null => null,
            DiscardedState.Forgotten => "(open: its retirement may have been forgotten)",
            DiscardedState.OpenHere => $"(open on this machine; acknowledged on machine {Short(newest!.Stamp)} at {Time(newest.Stamp)})",
            _ => "(open)",
        };
    }

    private static ConflictJson Json(RecordMetadata record, IReadOnlyList<DiscardedView> views, byte[] origin)
    {
        var live = record.Type != RecordType.Tombstone;
        return new ConflictJson(record.Name, !live,
            live ? new ConflictVersionJson(Full(record.Version), Short(record.Version), Mine(record.Version, origin), JsonTime(record.Version)) : null,
            [.. views.Select(v => new DiscardedJson(Full(v.Entry.Version), Short(v.Entry.Version), Mine(v.Entry.Version, origin),
                JsonTime(v.Entry.Version), v.EarlierLife, ConflictDisplay.EffectiveBurn(record, v) is not null,
                ConflictDisplay.EffectiveBurn(record, v) is { } burn ? new BurnJson(JsonTime(burn.Stamp), burn.Reason) : null,
                ConflictDisplay.Warns(v), v.Entry.Fingerprints is not null, v.SameAs,
                [.. v.Entry.Acknowledgements.Select(a => new AckJson(JsonTime(a.Stamp), Short(a.Stamp), a.By))]))]);
    }

    // ── --ack and --clear ───────────────────────────────────────────────────────────

    private static int Ack(CommandContext ctx, byte[] key, string name, string? stamp, string? by, bool windows)
    {
        var store = ctx.Storage as RecordVaultStore ?? throw new TswapException("This command needs a record vault.");
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            var printable = Validation.Printable(name);
            var (acknowledged, forgotten) = writer.Acknowledge(name, stamp, by, store.OwnOriginId());
            foreach (var entry in forgotten)
                ctx.Console.Error.WriteLine(
                    $"Not acknowledged: the value of '{printable}' set aside at {Time(entry.Version)} (stamp {entry.Version}) may have had its " +
                    "retirement forgotten (more than 64 drops on this secret), so an acknowledgement can't quieten it. Drop it with " +
                    $"{ElevatedCommand.Quoted(ctx.Prefix, $"conflicts --clear {printable} --stamp {entry.Version}", windows)} or put it back with " +
                    $"{ElevatedCommand.Quoted(ctx.Prefix, $"restore {printable} --discarded --stamp {entry.Version}", windows)}.");
            if (acknowledged == 0)
            {
                if (forgotten.Count == 0)
                    ctx.Console.Out.WriteLine($"No open value conflicts for '{printable}'.");
                return 0;
            }
            writer.Commit();
            ctx.Console.Out.WriteLine(
                $"✓ Acknowledged {Values(acknowledged)} of '{printable}' that a merge set aside. It is kept until " +
                $"{ElevatedCommand.Quoted(ctx.Prefix, $"conflicts --clear {printable}", windows)} or " +
                $"{ElevatedCommand.Quoted(ctx.Prefix, $"restore {printable} --discarded", windows)}.");
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }

    private static int Clear(CommandContext ctx, byte[] key, string name, string? stamp)
    {
        using var writer = ctx.OpenVaultForWrite(key);
        try
        {
            var printable = Validation.Printable(name);
            var cleared = writer.ClearDiscarded(name, stamp);
            if (cleared == 0)
            {
                ctx.Console.Out.WriteLine($"No value conflicts for '{printable}'.");
                return 0;
            }
            writer.Commit();
            ctx.Console.Out.WriteLine(
                $"✓ Dropped {Values(cleared)} of '{printable}' that a merge set aside, for good: a copy on another machine that still holds the " +
                "same value doesn't bring it back. Only an older file put back from before this clear (a sync restore) can, as any " +
                "rolled-back change can, or a stale copy after 64 later drops on this secret, or a merge done by an older tswap; in " +
                "those cases tswap warns about it again. A machine that still holds this value as its current value (it hasn't merged " +
                $"yet) loses it too, with no warning there: check '{ctx.Prefix} conflicts {printable} --json' on each machine before clearing. " +
                "If that machine rotates first, it keeps the value as its previous value until its next rotation after that.");
            return 0;
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, writer.FormatTwoDecoded, FormatTwoUse.Write);
        }
    }

    private static string Values(int count) => count == 1 ? "1 value" : $"{count} values";

    // ── shared display ──────────────────────────────────────────────────────────────

    internal static string Time(Stamp stamp) => ConflictWarnings.Time(stamp);

    internal static string Short(Stamp stamp) => ConflictWarnings.Short(stamp);

    private static string JsonTime(Stamp stamp) => ConflictWarnings.JsonTime(stamp);

    /// <summary>A stamp in full: <c>&lt;ms&gt;.&lt;logical&gt;@&lt;32 hex&gt;</c>.</summary>
    internal static string Full(Stamp stamp) => $"{stamp.Hlc}@{Convert.ToHexStringLower(stamp.Origin)}";

    private static bool Mine(Stamp stamp, byte[] origin) => stamp.Origin.AsSpan().SequenceEqual(origin);

    private static string Machine(Stamp stamp, byte[] origin) => ConflictWarnings.Machine(stamp, origin);
}
