using System.Globalization;
using TswapCore;
using TswapCore.Keyring;

namespace TswapCli;

/// <summary>
/// Brief T60 (#312), Task 4: what a person is told about values a merge set aside (entries), on stderr, one line each,
/// never a value or a fingerprint. <see cref="ForSecret"/> warns about one secret a command uses or writes, once per
/// secret per command (<see cref="CommandContext.ConflictsWarned"/>); <see cref="Summary"/> names the secrets a listing
/// command saw. Names go through <see cref="Validation.Printable"/> (ruling R24).
/// </summary>
internal static class ConflictWarnings
{
    /// <summary>
    /// One line per entry of <paramref name="record"/> that warns (<see cref="ConflictDisplay.Warns"/>), unless this
    /// command already warned about the secret. Null (no record, or an unreadable one) warns about nothing.
    /// </summary>
    internal static void ForSecret(CommandContext ctx, RecordMetadata? record)
    {
        if (record is null || ctx.ConflictsWarned.Contains(record.Name) || ctx.Storage is not RecordVaultStore store)
            return;
        var origin = store.OwnOriginId();
        var warns = ConflictDisplay.Of(record, origin).Where(ConflictDisplay.Warns).ToList();
        if (warns.Count == 0)
            return;
        ctx.ConflictsWarned.Add(record.Name);
        foreach (var view in warns)
            ctx.Console.Error.WriteLine(Line(ctx.Prefix, record, view, origin));
    }

    /// <summary>
    /// The one summary line of a listing command: the secrets with an entry that warns, ordinally, tombstones as
    /// <c>x (deleted)</c>, at most five named; a secret <see cref="ForSecret"/> already warned about in this command is
    /// left out of the names and the count. Nothing when none is left.
    /// </summary>
    internal static void Summary(CommandContext ctx, IEnumerable<RecordMetadata> records)
    {
        if (ctx.Storage is not RecordVaultStore store)
            return;
        var origin = store.OwnOriginId();
        var names = records
            .Where(r => !ctx.ConflictsWarned.Contains(r.Name) && ConflictDisplay.Of(r, origin).Any(ConflictDisplay.Warns))
            .OrderBy(r => r.Name, StringComparer.Ordinal)
            .Select(r => Validation.Printable(r.Name) + (r.Type == RecordType.Tombstone ? " (deleted)" : ""))
            .ToList();
        if (names.Count == 0)
            return;
        var shown = string.Join(", ", names.Take(5)) + (names.Count > 5 ? $" and {names.Count - 5} more" : "");
        ctx.Console.Error.WriteLine(names.Count == 1
            ? $"⚠ 1 secret has a value a merge set aside: {shown}. See '{ctx.Prefix} conflicts'."
            : $"⚠ {names.Count} secrets have values a merge set aside: {shown}. See '{ctx.Prefix} conflicts'.");
    }

    private static string Line(string prefix, RecordMetadata record, DiscardedView view, byte[] origin)
    {
        var name = Validation.Printable(record.Name);
        var entry = view.Entry.Version;
        if (record.Type == RecordType.Tombstone)
            return $"⚠ {name}: it was deleted while machine {Machine(entry, origin)} changed its value (at {Time(entry)}). " +
                $"{prefix} kept that value. See '{prefix} conflicts {name}'.";
        if (view.EarlierLife)
            return $"⚠ {name}: {prefix} kept a value machine {Machine(entry, origin)} wrote at {Time(entry)} that may be from before " +
                $"'{name}' was deleted or created again elsewhere. See '{prefix} conflicts {name}'.";
        var current = record.Version;
        // Ruling R12: "replaced" when no retained version lies between the entry and the current version.
        var replaced = record.PreviousVersion is not { } previous || previous.CompareTo(entry) < 0;
        var what = replaced
            ? $"was replaced by the one machine {Machine(current, origin)} wrote at {Time(current)}."
            : $"was set aside by a merge; the current value is the one machine {Machine(current, origin)} wrote at {Time(current)}.";
        return $"⚠ {name}: two machines changed its value at the same time. The value machine {Machine(entry, origin)} wrote at " +
            $"{Time(entry)} {what} {prefix} kept the replaced value. If a service was updated with it, see '{prefix} conflicts {name}'.";
    }

    /// <summary>The first 8 hex digits of the stamp's origin, plus <c> (this machine)</c> for this machine's.</summary>
    private static string Machine(Stamp stamp, byte[] origin) =>
        Convert.ToHexStringLower(stamp.Origin)[..8] + (stamp.Origin.AsSpan().SequenceEqual(origin) ? " (this machine)" : "");

    private static string Time(Stamp stamp) =>
        Hlc.ToDisplayDate(stamp.Hlc.PhysicalMs).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
