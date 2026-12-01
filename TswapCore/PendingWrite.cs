using TswapCore.Fields;
using TswapCore.Keyring;

namespace TswapCore;

/// <summary>
/// Brief T16-S2b: one write a command asks of <see cref="RecordVaultStore.CommitWrites"/>, on the
/// entry <see cref="RecordVaultStore.OpenForWrite"/> gave for <see cref="Name"/> (null: no record).
/// The store applies <see cref="RecordVaultStore.SaveSecrets"/>' rules to it: on the entry's
/// metadata and held sections when it is format 3, on its plaintext when it was decoded whole.
/// </summary>
internal abstract record PendingWrite(string Name, SecretEntry? Entry);

/// <summary>
/// A value: a new version when there is no live record, when <paramref name="Always"/> (rotate,
/// restore), or when <paramref name="Value"/> differs from the current one (add). The caller owns
/// <paramref name="Value"/> and zeroes it after the commit.
/// </summary>
/// <param name="Restored"><c>restore</c>: the previous value's burns become outstanding again.</param>
/// <param name="Created">The creation time of a secret that has no live record.</param>
/// <param name="ImportedBurnAt">An imported burn, kept on the new version with its own time.</param>
/// <param name="RestoredDiscarded">
/// Brief T60 (#312): <c>restore --discarded</c> of this entry (<paramref name="Value"/> is its plaintext): the entry's own
/// burn is issued again on the new version and the entry is retired.
/// </param>
internal sealed record ValueWrite(string Name, SecretEntry? Entry, byte[] Value, bool Always, bool Restored, DateTime Created,
    DateTime? ImportedBurnAt = null, string? ImportedBurnReason = null, IReadOnlyList<FieldEdit>? Fields = null, FieldWho? Who = null,
    bool CheckFieldCaps = true, Stamp? RestoredDiscarded = null)
    : PendingWrite(Name, Entry);

/// <summary>A burn of the current version (nothing is written when it is burned already).</summary>
internal sealed record BurnWrite(string Name, SecretEntry Entry, string? Reason) : PendingWrite(Name, Entry);

/// <summary>A delete: a tombstone over the live record.</summary>
internal sealed record DeleteWrite(string Name, SecretEntry Entry) : PendingWrite(Name, Entry);

/// <summary>
/// Issue #311: a metadata-only field write on a live record (<see cref="RecordWrites.SetFields"/>):
/// the value, its version and its sections stay as they are; nothing is written when no edit changes anything.
/// </summary>
internal sealed record FieldsWrite(string Name, SecretEntry Entry, IReadOnlyList<FieldEdit> Edits, FieldWho Who) : PendingWrite(Name, Entry);

/// <summary>
/// Brief T60 (#312), Task 3: an edit of the record's value lineage alone (<c>conflicts --ack</c>, <c>--clear</c>), live
/// record or tombstone; nothing is written when it changes nothing.
/// </summary>
internal sealed record LineageWrite(string Name, SecretEntry Entry, LineageEdit Edit) : PendingWrite(Name, Entry);

/// <summary>Brief T60 (#312): what a <see cref="LineageWrite"/> does to the lineage.</summary>
internal abstract record LineageEdit;

/// <summary><c>conflicts --ack</c>: an acknowledgement, stamped at the commit, on each named entry.</summary>
internal sealed record AckEdit(IReadOnlyList<Stamp> Entries, string? By) : LineageEdit;

/// <summary><c>conflicts --clear</c>: each named entry retired and removed.</summary>
internal sealed record ClearEdit(IReadOnlyList<Stamp> Entries) : LineageEdit;
