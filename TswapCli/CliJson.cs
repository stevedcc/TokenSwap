using System.Text.Json;
using System.Text.Json.Serialization;

namespace TswapCli;

/// <summary>
/// Machine-readable output DTOs and the source-generated serialiser context backing
/// the <c>--json</c> flag on <c>names</c>, <c>burned</c>, and <c>check</c>. Kept in the
/// CLI layer because these shapes are a presentation concern, not part of the on-disk
/// vault format. Property names serialise as camelCase; null fields are omitted.
/// </summary>
/// <param name="Kind">Brief T58 (#374): <c>"totp"</c> or <c>"otpauth-unusable"</c> for a marked otpauth record; null (omitted) otherwise.</param>
/// <param name="Conflict">Brief T60 (#312), Task 4: true when the secret holds a value a merge set aside that warns; null (omitted) otherwise.</param>
public sealed record NameEntry(string Name, bool Burned, DateTime? BurnedAt, string? Kind = null, bool? Conflict = null);

/// <param name="Status">Brief T6: "outstanding", or "rotated" for a burn a newer value superseded.</param>
public sealed record BurnedEntry(string Name, DateTime? BurnedAt, string? Reason, string? Status = null);

/// <param name="Words">Brief T73 (D8): the marker words joined with ':'; null (omitted) for none.</param>
/// <param name="Problem">Brief T73 (D8): why a <c>bad-marker</c> entry is bad; null (omitted) otherwise.</param>
public sealed record CheckEntry(string File, int Line, string Name, string Status, string? Words = null, string? Problem = null);

/// <param name="Plaintext">Brief B6: the counts <c>check --plaintext</c> adds; null (omitted) in plain <c>check</c>.</param>
public sealed record CheckReport(List<CheckEntry> Results, int Ok, int Warning, int Missing,
    int? Plaintext = null, int? Unreadable = null, int? Scanned = null, int? SkippedLinks = null, int? SkippedGit = null);

/// <summary>
/// Issue #311: one state of a field in <c>field show --history --json</c>: the current state first, then each replaced
/// state, newest first. <see cref="Value"/> is absent and <see cref="Removed"/> true for a removal.
/// </summary>
public sealed record FieldHistoryEntry(string Time, string? User, bool Elevated, bool Terminal, string? By, string Origin, string? Value, bool Removed);

/// <summary>Issue #311: <c>field show --history --json</c>, the fields (as <c>field show --json</c> prints them) and their histories.</summary>
public sealed record FieldHistoryReport(Dictionary<string, string> Fields, Dictionary<string, List<FieldHistoryEntry>> History);

/// <summary>
/// Brief T60 (#312), Task 5: <c>conflicts --json</c>: the open count (entries that warn) and each secret with values a merge
/// set aside. Nullable properties are written as null (ruling R9), so the shape is stable.
/// </summary>
public sealed record ConflictsReport(int Open, List<ConflictJson> Conflicts);

/// <param name="Current">The current version; null for a tombstone.</param>
public sealed record ConflictJson(string Name, bool Deleted,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] ConflictVersionJson? Current, List<DiscardedJson> Discarded);

/// <param name="Stamp">In full, <c>&lt;ms&gt;.&lt;logical&gt;@&lt;32 hex&gt;</c>.</param>
public sealed record ConflictVersionJson(string Stamp, string Machine, bool ThisMachine, string Time);

/// <param name="Open">Whether the entry warns here; false for a silent one.</param>
/// <param name="SameAs"><c>"current"</c>, <c>"previous"</c>, <c>"superseded"</c> or null: why a silent entry doesn't warn.</param>
public sealed record DiscardedJson(string Stamp, string Machine, bool ThisMachine, string Time, bool EarlierLife, bool Burned,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] BurnJson? Burn, bool Open, bool Fingerprinted,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? SameAs, List<AckJson> Acknowledged);

/// <param name="Reason">The stored reason, as given.</param>
public sealed record BurnJson(string Time, [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? Reason);

public sealed record AckJson(string Time, string Machine, [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? By);

/// <summary>Brief T72b (#171), D11: <c>extract --dry-run --json</c>, one object.</summary>
public sealed record ExtractReport(bool DryRun, bool GitWorkTree, string OperatorRules, string? OperatorRulesReason,
    List<ExtractFileJson> Files, List<ExtractItemJson> Items, List<ExtractNoteJson> Notes, List<ExtractSettingJson> PossiblySettings,
    ExtractSummaryJson Summary)
{
    /// <summary>Brief B5g (#557), item 0: with <c>-v</c>, the values a rule hit that ended with no item (omitted without).</summary>
    public List<ExtractSilencedJson>? Silenced { get; init; }
}

/// <summary>
/// Brief B5g (#557), item 0: why an item is one, or why a value a rule hit is not (<c>-v</c> only). Rules only, never a
/// value: <paramref name="Hits"/> the hits' stable names (k, v, entropy, kubernetes, capability-url, capability-word,
/// fallback, f, chosen), <paramref name="KeyWords"/> the K words as the key path prints them, <paramref name="Row"/> the
/// table row (none, value-exclusion, operator-exclusion, built-in-exclusion).
/// </summary>
public sealed record ExtractWhyJson(List<string> Hits, List<string> KeyWords, string Row)
{
    /// <summary>The exclusion row's word (operator or built-in), as the key path prints it.</summary>
    public string? ExclusionWord { get; init; }

    /// <summary>An F hit's value as this run stores it elsewhere.</summary>
    public ExtractEqualToJson? EqualTo { get; init; }

    /// <summary>An F hit's value as the vault holds it: the secret's name, as an item's name prints.</summary>
    public string? EqualToVault { get; init; }

    /// <summary>
    /// The final review's fix 2: a setting revived by a value this run stores or flags: where the first scalar holding it
    /// is (never the value).
    /// </summary>
    public ExtractEqualToJson? RevivedBy { get; init; }

    /// <summary>The final review's fix 2: a setting revived by a vault value: the secret's name, as an item's name prints.</summary>
    public string? RevivedByVault { get; init; }

    /// <summary>The K-only silencer (placeholder, configuration-word, count, template, duration, quoted-boolean, reference).</summary>
    public string? SilencedBy { get; init; }

    /// <summary>setting, comment, elsewhere, embedded-config, undecodable or short-repeat; omitted for an item its hits decide.</summary>
    public string? Basis { get; init; }

    /// <summary>Brief B6b-3 (#580), item 2: the cell row of the table's judgement; omitted with none.</summary>
    public string? CellRow { get; init; }

    /// <summary>Brief B6b-3 (#580), item 2: what decided: an override row, a pass or a judge id.</summary>
    public string DecidedBy { get; init; } = "";

    /// <summary>
    /// Brief B6b-3 (#580), item 2: the scalar facts and run facts that held; omitted unless the decider is an override row
    /// other than <c>override.nothing</c> or a cell row is named.
    /// </summary>
    public List<string>? Facts { get; init; }
}

/// <summary>Brief B5g (#557), item 0: where the value an F hit equals is stored in this run (its line as read).</summary>
public sealed record ExtractEqualToJson(string Path, int Line, int Column);

/// <summary>Brief B5g (#557), item 0: a value a rule hit that ended with no item, and why.</summary>
public sealed record ExtractSilencedJson(string Path, int Line, int Column, string KeyPath, int Document, int Duplicate, ExtractWhyJson Why);

/// <param name="Status"><c>converted</c>, <c>unchanged</c> or <c>not-read</c>.</param>
public sealed record ExtractFileJson(string Path, string Status, string? Reason, int? Line, int? Column);

/// <param name="Action"><c>converted</c>, <c>left-in-place</c>, <c>suspicious</c>, <c>would-attach</c> or (B3b) <c>attached</c>.</param>
public sealed record ExtractItemJson(string Path, int Line, int Column, string KeyPath, int Document, int Duplicate, string Action,
    string? Cause, string? Name, string? Reused, string? Reason, string? Field)
{
    /// <summary>Brief B5f (#557), item A: on an <c>elsewhere</c> item, the number of its value's repeats in its file.</summary>
    public int? Repeats { get; init; }

    /// <summary>Brief B5g (#557), item 0: with <c>-v</c>, why it is an item (omitted without).</summary>
    public ExtractWhyJson? Why { get; init; }
}

/// <param name="Code"><c>attach-refused</c>, or B3a's <c>consumers-skipped</c> (with <paramref name="Name"/>; the reason <c>line-break</c> or none), or one of B3b's seven
/// field codes (with <paramref name="Name"/>, a field and maybe a label, no reason).</param>
public sealed record ExtractNoteJson(string Code, string Path, int? Line, string? KeyPath, int? Document, int? Duplicate, string? Reason,
    string? Name = null)
{
    /// <summary>Brief B3a (#171), D10.4: a replace outcome's copies (paths), for the outcome codes that have them.</summary>
    public ExtractCopiesJson? Copies { get; init; }

    /// <summary>Brief B3b (#171), D7: a field note's field name.</summary>
    public string? Field { get; init; }

    /// <summary>Brief B3b (#171), D7: a <c>field-kept</c> note's existing label (omitted for none).</summary>
    public string? Label { get; init; }
}

/// <summary>Brief B3a (#171), D10.4: where each copy of a file is (paths, terminal-safe); a member only where it applies.</summary>
public sealed record ExtractCopiesJson(string? Target, string? Temporary, string? Backup);

/// <param name="Rule">The rule line's command, or null with <paramref name="RuleNote"/> holding the text that replaced it.</param>
public sealed record ExtractSettingJson(string Path, int Line, string KeyPath, int Document, int Duplicate,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? Name, string Shape,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? Rule, string? RuleNote)
{
    /// <summary>Brief B5d (#557), decision 1: the suggestion's ID (<c>s-3f9a</c>).</summary>
    public string Id { get; init; } = "";

    /// <summary>Brief B5d (#557), decision 1: the option that would store it (<c>--convert s-3f9a</c>).</summary>
    public string Convert { get; init; } = "";

    /// <summary>Brief B5g (#557), item 0: with <c>-v</c>, why it is a suggestion (omitted without).</summary>
    public ExtractWhyJson? Why { get; init; }
}

public sealed record ExtractSummaryJson(int Converted, int New, int Reused, int LeftInPlace, int NotStored, int Suspicious, int FilesRead,
    int FilesNotRead, int OtherFilesNotRead);

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(List<NameEntry>))]
[JsonSerializable(typeof(List<BurnedEntry>))]
[JsonSerializable(typeof(CheckReport))]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(FieldHistoryReport))]
[JsonSerializable(typeof(ConflictsReport))]
[JsonSerializable(typeof(ExtractReport))]
public partial class CliJsonContext : JsonSerializerContext { }

/// <summary>Helpers for the shared <c>--json</c> flag.</summary>
public static class JsonFlag
{
    /// <summary>
    /// Returns whether <c>--json</c> is present in <paramref name="args"/> and, when it
    /// is, replaces <paramref name="args"/> with the remaining (positional) arguments so
    /// the command can parse them as if the flag were never there.
    /// </summary>
    public static bool Consume(ref string[] args) => CliArgs.Consume(ref args, "--json");
}
