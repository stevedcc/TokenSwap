using TswapCore.Fields;

namespace TswapCore.Keyring;

/// <summary>Brief T60 (#312), Task 4: how a person sees one value a merge set aside (an entry).</summary>
public enum DiscardedState { Open, OpenHere, Acknowledged, Forgotten }

/// <summary>
/// Brief T60 (#312), Task 4: one entry as shown: its state, the silence rule's reason (<see cref="SameAs"/>:
/// <c>"current"</c>, <c>"previous"</c>, <c>"superseded"</c> or null) and whether it may be from an earlier life (R14).
/// </summary>
public sealed record DiscardedView(DiscardedValue Entry, DiscardedState State, string? SameAs, bool EarlierLife);

/// <summary>
/// Brief T60 (#312): what a person sees of a record's entries, decided from metadata only (pure). Task 3 adds it for
/// <see cref="VaultWriter.Acknowledge"/>'s default scope, and <see cref="Elevated"/> for the cap texts and <c>vault merge</c>'s
/// R27 text; Task 4 builds the warnings on it.
/// </summary>
public static class ConflictDisplay
{
    /// <summary>
    /// The record's entries as shown, or <c>[]</c> for none, no lineage or a newer-format one. <c>Forgotten</c> when the
    /// entry's stamp is at or below the lineage's <c>Forgotten</c> (whatever its acknowledgements); else
    /// <c>Acknowledged</c> when it has an acknowledgement and (the entry's origin isn't <paramref name="thisOrigin"/>,
    /// or one acknowledgement's origin is); <c>OpenHere</c> when acknowledged elsewhere only, on the writer's machine;
    /// else <c>Open</c>. <c>SameAs</c> (design §1.1's silence rule, an OR of three): <c>"previous"</c> when the
    /// entry's stamp is the previous version or its set and the previous version's share base entries; <c>"current"</c>
    /// when its set and the current version's do; <c>"superseded"</c> when its stamp is in <c>Superseded</c>.
    /// </summary>
    public static IReadOnlyList<DiscardedView> Of(RecordMetadata record, byte[] thisOrigin)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(thisOrigin);
        var read = ValueLineageCodec.Read(record.Extensions);
        if (read.Lineage is not { } lineage)
            return [];
        var live = record.Type != RecordType.Tombstone;
        var since = live ? FieldsCodec.TryGet(record.Extensions)?.Since : null;
        var superseded = lineage.Superseded.ToHashSet();
        return [.. lineage.Discarded.Select(entry => new DiscardedView(entry, StateOf(entry, lineage, thisOrigin),
            SameAsOf(entry, record, live, superseded), since is { } s && entry.Version.CompareTo(s) < 0))];
    }

    /// <summary>
    /// Whole-feature review r1 (GLM Minor): the burn that applies to an entry: its own (a merge already carries any copy's
    /// burn of that version onto the entry); else, for an entry holding the same value as the current or previous version
    /// (<see cref="DiscardedView.SameAs"/>), that version's burn (the earliest). A burn marks a version, so a set-aside
    /// copy of a burned value is burned too. Null when none applies.
    /// </summary>
    public static DiscardedBurn? EffectiveBurn(RecordMetadata record, DiscardedView view)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(view);
        if (view.Entry.Burn is { } own)
            return own;
        DiscardedBurn? Of(Stamp? version) =>
            version is null ? null
            : record.Burns.Where(b => b.Version.Equals(version)).MinBy(b => b.Burn) is { } burn ? new DiscardedBurn(burn.Burn, burn.Reason) : null;
        return view.SameAs switch
        {
            "current" => Of(record.Version),
            "previous" => Of(record.PreviousVersion),
            _ => null,
        };
    }

    /// <summary>Whether an entry warns: not acknowledged here and not silent.</summary>
    public static bool Warns(DiscardedView view)
    {
        ArgumentNullException.ThrowIfNull(view);
        return view.State != DiscardedState.Acknowledged && view.SameAs is null;
    }

    /// <summary>
    /// Ruling R16: a command a person runs elevated, as a Core text names it: <c>'sudo tswap {command}'</c>, or on
    /// Windows <c>'tswap {command}' (from an elevated command prompt)</c>.
    /// </summary>
    internal static string Elevated(string command, bool windows) =>
        windows ? $"'tswap {command}' (from an elevated command prompt)" : $"'sudo tswap {command}'";

    private static DiscardedState StateOf(DiscardedValue entry, ValueLineage lineage, byte[] thisOrigin)
    {
        if (entry.Version.CompareTo(lineage.Forgotten) <= 0)
            return DiscardedState.Forgotten;
        if (entry.Acknowledgements.Count == 0)
            return DiscardedState.Open;
        var mine = entry.Version.Origin.AsSpan().SequenceEqual(thisOrigin);
        return !mine || entry.Acknowledgements.Any(a => a.Stamp.Origin.AsSpan().SequenceEqual(thisOrigin))
            ? DiscardedState.Acknowledged
            : DiscardedState.OpenHere;
    }

    private static string? SameAsOf(DiscardedValue entry, RecordMetadata record, bool live, HashSet<Stamp> superseded)
    {
        if (live && record.PreviousVersion is { } previous
            && (entry.Version.Equals(previous) || SameBase(entry.Fingerprints, record.PreviousFingerprints)))
            return "previous";
        if (live && SameBase(entry.Fingerprints, record.Fingerprints))
            return "current";
        return superseded.Contains(entry.Version) ? "superseded" : null;
    }

    private static bool SameBase(Fingerprints.FingerprintSet? a, Fingerprints.FingerprintSet? b) =>
        a is not null && b is not null && a.SameBaseEntries(b);
}
