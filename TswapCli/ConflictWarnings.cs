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
    /// <param name="redact">Brief B6 (D8a): applied to the secret's name before <see cref="Validation.Printable"/>, at both name sites.</param>
    internal static void ForSecret(CommandContext ctx, RecordMetadata? record, Func<string, string>? redact = null)
    {
        if (record is null || ctx.ConflictsWarned.Contains(record.Name) || ctx.Storage is not RecordVaultStore store)
            return;
        var origin = store.OwnOriginId();
        var warns = ConflictDisplay.Of(record, origin).Where(ConflictDisplay.Warns).ToList();
        if (warns.Count == 0)
            return;
        ctx.ConflictsWarned.Add(record.Name);
        foreach (var view in warns)
        {
            var line = Line(ctx.Prefix, record, view, origin, redact);
            // Whole-feature review r1 (GLM Important 2), r2 (GLM I-1), r3: merged in memory only, the value is still in whichever
            // of the record's files lost (the main file or a conflicted copy), so none may be deleted before the next write.
            if (store.MergedInMemoryOnly(record, view.Entry.Version))
                line = line[..^1] + $" (the merge is in memory only until '{Validation.Printable(redact?.Invoke(record.Name) ?? record.Name)}' is next written; don't delete any of its files).";
            ctx.Console.Error.WriteLine(line);
        }
    }

    /// <summary>
    /// The one summary line of a listing command: the secrets with an entry that warns, ordinally, tombstones as
    /// <c>x (deleted)</c>, at most five named; a secret <see cref="ForSecret"/> already warned about in this command is
    /// left out of the names and the count. Nothing when none is left.
    /// </summary>
    /// <param name="redact">Brief B6 (D11): applied to each name before <see cref="Validation.Printable"/>.</param>
    internal static void Summary(CommandContext ctx, IEnumerable<RecordMetadata> records, Func<string, string>? redact = null)
    {
        if (ctx.Storage is not RecordVaultStore store)
            return;
        var origin = store.OwnOriginId();
        var names = records
            .Where(r => !ctx.ConflictsWarned.Contains(r.Name) && ConflictDisplay.Of(r, origin).Any(ConflictDisplay.Warns))
            .OrderBy(r => r.Name, StringComparer.Ordinal)
            .Select(r => Validation.Printable(redact?.Invoke(r.Name) ?? r.Name) + (r.Type == RecordType.Tombstone ? " (deleted)" : ""))
            .ToList();
        if (names.Count == 0)
            return;
        var shown = string.Join(", ", names.Take(5)) + (names.Count > 5 ? $" and {names.Count - 5} more" : "");
        ctx.Console.Error.WriteLine(names.Count == 1
            ? $"⚠ 1 secret has a value a merge set aside: {shown}. See '{ctx.Prefix} conflicts'."
            : $"⚠ {names.Count} secrets have values a merge set aside: {shown}. See '{ctx.Prefix} conflicts'.");
    }

    private static string Line(string prefix, RecordMetadata record, DiscardedView view, byte[] origin, Func<string, string>? redact)
    {
        var name = Validation.Printable(redact?.Invoke(record.Name) ?? record.Name);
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

    /// <summary>
    /// The first 8 hex digits of the stamp's origin, plus <c> (this machine)</c> for this machine's. Shared by every T60
    /// text (whole-feature review r1).
    /// </summary>
    internal static string Machine(Stamp stamp, byte[] origin) =>
        Short(stamp) + (stamp.Origin.AsSpan().SequenceEqual(origin) ? " (this machine)" : "");

    /// <summary>The first 8 hex digits of the stamp's origin.</summary>
    internal static string Short(Stamp stamp) => Convert.ToHexStringLower(stamp.Origin)[..8];

    /// <summary>
    /// The time of a stamp's physical part as every T60 text shows it, <c>yyyy-MM-ddTHH:mm:ssZ</c>, or <c>far future</c>
    /// for a stamp past the displayable range, as <see cref="Hlc.Display"/> says it (whole-feature review r1).
    /// </summary>
    internal static string Time(Stamp stamp) =>
        Hlc.ToDisplayDate(stamp.Hlc.PhysicalMs) is var date && date == DateTime.MaxValue ? "far future" : JsonTime(stamp);

    /// <summary>The stamp's time for <c>--json</c>: always an ISO time (a far-future stamp is the clamped maximum).</summary>
    internal static string JsonTime(Stamp stamp) =>
        Hlc.ToDisplayDate(stamp.Hlc.PhysicalMs).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
