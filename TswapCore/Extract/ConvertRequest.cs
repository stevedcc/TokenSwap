using System.Globalization;

namespace TswapCore.Extract;

/// <summary>
/// Brief B5d (#557), decision 2: one thing a <c>--convert</c> value names: a suggestion's ID, or one full location
/// (<c>&lt;absolute real path&gt;#&lt;key path&gt;@&lt;document&gt;[~&lt;ordinal&gt;]</c>). <see cref="Position"/> is the 1-based
/// position of the <c>--convert</c> value it came from. <see cref="ToString"/> prints the position only, never the text.
/// </summary>
public sealed record ConvertTarget(int Position, string? Id, string? Location)
{
    public override string ToString() => $"ConvertTarget(position {Position}, {(Id is not null ? "id" : "location")})";
}

/// <summary>
/// Brief B5d (#557), decisions 2 and 6: what to convert in this run: <see cref="All"/> (every ID of the run's map), or the
/// <see cref="Targets"/> (each ID and location once). <see cref="FromPrompt"/>: the IDs were chosen at the prompt, so an
/// ID the run doesn't generate means a file changed while the user was choosing. ToString prints counts only.
/// </summary>
public sealed record ConvertRequest(bool All, IReadOnlyList<ConvertTarget> Targets)
{
    public bool FromPrompt { get; init; }

    public override string ToString() => $"ConvertRequest(all {All}, {Targets.Count} targets, prompt {FromPrompt})";

    // ------------------------------------------------------------------ the error texts (no typed text, ever)

    private static string At(int position) => "--convert's value at position " + position.ToString(CultureInfo.InvariantCulture);

    public static string NotAnId(int position) =>
        $"{At(position)} isn't a suggestion ID (s- and lower-case hex), 'all', or a full location given as its own --convert value. Nothing was changed.";

    public static string LocationNotAlone(int position) =>
        $"{At(position)} holds a full location among other values: a full location must be its own --convert value. Nothing was changed.";

    public static string MalformedLocation(int position, string reason) =>
        $"{At(position)} isn't a well-formed full location: it {reason}. Nothing was changed.";

    /// <summary>Round 1 (GLM M1): <paramref name="position"/> is the first value naming an ID or a full location.</summary>
    public static string AllMixed(int position) =>
        $"{At(position)} names an ID or a full location beside all: all already means every suggestion, so it can't be given with IDs or full locations. Nothing was changed.";

    public static string UnknownId(int position) =>
        $"{At(position)} is an ID this run doesn't have: run extract --dry-run for the current IDs (an ID also changes when a suggestion that shared its short form appears or goes). Nothing was changed.";

    public static string NamesNothing(int position) =>
        $"{At(position)} names no value extract read: no file read in this run has that real path, or nothing there has that key path, document and ordinal. Nothing was changed.";

    public static string HoldsMarker(int position) =>
        $"{At(position)} names a value that already has a tswap marker, and a value takes only one: if that marker is wrong, take it out of the file first. Nothing was changed.";

    /// <summary>
    /// Brief B6c (#580), item 3: a Kubernetes Secret's <c>kind</c>, or the <c>kind</c> or <c>apiVersion</c> of a document
    /// holding both at depth 1: converting it would stop the next run reading the manifest.
    /// </summary>
    public static string ManifestHead(int position) =>
        $"{At(position)} names a Kubernetes manifest's kind or apiVersion, not a value to store. Nothing was changed.";

    public static string NeverStores(int position) =>
        $"{At(position)} names a value extract never stores (empty, a null, a boolean, a reference, a template or a placeholder): a placeholder is not a secret, a template action would break when the file is filled, and storing any other would store that text while the file stays unchanged. Edit the file by hand instead. Nothing was changed.";

    public static string CantStore(int position) =>
        $"{At(position)} names a value extract can't store (too long, or a JSON string it can't decode): move it out by hand. Nothing was changed.";

    /// <summary>A Compose list entry that is a suggestion: <paramref name="id"/> is its ID, rendered.</summary>
    public static string EnvEntryWithId(int position, string id) =>
        $"{At(position)} names a Compose list entry: a full location can't name one; convert it by its ID instead: --convert {id}. Nothing was changed.";

    /// <summary>Round 1 (GLM M2): a Compose list entry this run stores itself (with its <c>:env</c> marker).</summary>
    public static string EnvEntryStored(int position) =>
        $"{At(position)} names a Compose list entry this run already stores as a secret: drop this --convert value. Nothing was changed.";

    public static string EnvEntryNoId(int position) =>
        $"{At(position)} names a Compose list entry, and a full location can't name one; it isn't a suggestion, so it has no ID either: store its value with tswap ingest and edit the entry by hand. Nothing was changed.";

    public const string ChangedWhileChoosing =
        "A file changed while you were choosing: a suggestion you chose is gone or has another ID now. Nothing was written; run extract again.";

    /// <summary>
    /// Decision 2: parses the <c>--convert</c> values in order. A value whose text, trimmed, starts as a full path does
    /// (<see cref="StartsAPath"/>) is one full location (never split; checked against the attach entries' grammar); any
    /// other is split on commas and white space into pieces, each an ID or <c>all</c> (lower case only), a piece starting
    /// as a full path refused. The same ID or location twice counts once; <c>all</c> twice is <c>all</c>; <c>all</c> with
    /// anything else is refused. <paramref name="windows"/>: a seam; null is this machine.
    /// </summary>
    public static ConvertRequest Parse(IReadOnlyList<string> values, bool? windows = null)
    {
        var onWindows = windows ?? OperatingSystem.IsWindows();
        var all = false;
        var targets = new List<ConvertTarget>();
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var seenLocations = new HashSet<string>(StringComparer.Ordinal);
        int? firstNamed = null;
        for (var k = 0; k < values.Count; k++)
        {
            var position = k + 1;
            var value = values[k];
            var trimmed = value.Trim();
            if (StartsAPath(trimmed, onWindows))
            {
                // #593: only the file's separators change; in the key part a backslash is an escape.
                if (onWindows && trimmed.IndexOf('#') is var hash and >= 0)
                    trimmed = AttachEntry.WindowsFile(trimmed[..hash]) + trimmed[hash..];
                if (AttachEntry.LocationReason(trimmed, onWindows) is { } reason)
                    throw new TswapException(MalformedLocation(position, reason));
                firstNamed ??= position;
                if (seenLocations.Add(trimmed))
                    targets.Add(new ConvertTarget(position, null, trimmed));
                continue;
            }
            var pieces = Pieces(value);
            if (pieces.Count == 0)
                throw new TswapException(NotAnId(position));
            foreach (var piece in pieces)
            {
                if (StartsAPath(piece, onWindows))
                    throw new TswapException(LocationNotAlone(position));
                if (piece == "all")
                {
                    all = true;
                    continue;
                }
                if (!SuggestionIds.Shape.IsMatch(piece))
                    throw new TswapException(NotAnId(position));
                firstNamed ??= position;
                if (seenIds.Add(piece))
                    targets.Add(new ConvertTarget(position, piece, null));
            }
        }
        if (all && firstNamed is { } named)
            throw new TswapException(AllMixed(named));
        return new ConvertRequest(all, targets);
    }

    /// <summary>
    /// Whether a value is meant as a full location: it starts with <c>/</c> or, on Windows (#593), with <c>\</c>, <c>C:\</c>
    /// or <c>C:/</c>.
    /// </summary>
    private static bool StartsAPath(string text, bool windows) =>
        text.StartsWith('/') || (windows && (text.StartsWith('\\') || (text is [var drive, ':', '/' or '\\', ..] && char.IsAsciiLetter(drive))));

    /// <summary>
    /// The index in <paramref name="realPaths"/> of the file a location names, or -1. On Windows (#593) a real path's
    /// separators are read as <c>/</c> and its case is ignored, as Windows does; where files differ only in case (a
    /// case-sensitive folder), only the exact spelling names one.
    /// </summary>
    internal static int FileNamed(IReadOnlyList<string?> realPaths, string file, bool windows)
    {
        int? other = null;
        var others = 0;
        for (var i = 0; i < realPaths.Count; i++)
        {
            if (realPaths[i] is not { } real)
                continue;
            if (windows)
                real = AttachEntry.WindowsFile(real);
            if (string.Equals(real, file, StringComparison.Ordinal))
                return i;
            if (windows && string.Equals(real, file, StringComparison.OrdinalIgnoreCase))
            {
                other ??= i;
                others++;
            }
        }
        return others == 1 ? other!.Value : -1;
    }

    /// <summary>The pieces of a value split on commas and white space (any Unicode white space), empty pieces dropped.</summary>
    private static List<string> Pieces(string value)
    {
        var pieces = new List<string>();
        var start = 0;
        for (var i = 0; i <= value.Length; i++)
        {
            if (i < value.Length && value[i] != ',' && !char.IsWhiteSpace(value[i]))
                continue;
            if (i > start)
                pieces.Add(value[start..i]);
            start = i + 1;
        }
        return pieces;
    }
}
