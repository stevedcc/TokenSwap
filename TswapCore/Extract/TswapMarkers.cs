using System.Text.RegularExpressions;
using SecretLocator;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D6: tswap's marker shapes, and (stage B of docs/design/2026-12-secretlocator-plan.md, cut B2) the
/// <see cref="HostReferences"/> extract gives the detection (<see cref="ExtractRules.BuiltIn"/>).
/// </summary>
public sealed class TswapMarkers : HostReferences
{
    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    public static TswapMarkers Instance { get; } = new();

    private TswapMarkers()
    {
    }

    /// <summary>The marker shape over a YAML comment's text (no <c>#</c>), whole.</summary>
    public static readonly Regex YamlMarker = new(
        @"\A\s*tswap\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?<words>(?::[a-z0-9]+)*)\s*\z", Options);

    /// <summary>The marker shape's prefix (without <c>\z</c>), for D4's comment rule.</summary>
    public static readonly Regex YamlMarkerPrefix = new(
        @"\A\s*tswap\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?<words>(?::[a-z0-9]+)*)", Options);

    /// <summary>The marker shape with a required leading <c>#</c>, over a JSON string's decoded value.</summary>
    public static readonly Regex JsonMarker = new(
        @"\A#\s*tswap\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?<words>(?::[a-z0-9]+)*)\s*\z", Options);

    /// <summary>D6's marker-text row: marker-shaped text anywhere on a line.</summary>
    public static readonly Regex MarkerText = new(@"#\s*tswap\s*:", Options);

    /// <summary>The words of a marker match (<c>:a:b</c> gives <c>a</c>, <c>b</c>).</summary>
    public static IReadOnlyList<string> MarkerWords(Match marker) =>
        marker.Groups["words"].Value.Split(':', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>
    /// A marker string, with the word <c>json</c> or (#662) without it: that one can't be filled, but it is a
    /// reference all the same, so it is never converted: it is left as it is and reported (<see cref="IsJsonMarkerWithoutWord"/>).
    /// </summary>
    public override bool IsWholeJsonString(string value) => JsonMarker.IsMatch(value);

    /// <summary>#662: a JSON string that is a marker but for the word <c>json</c>, which <c>apply</c> and <c>run</c> refuse.</summary>
    public static bool IsJsonMarkerWithoutWord(string value) =>
        JsonMarker.Match(value) is { Success: true } marker && !MarkerWords(marker).Contains("json");

    /// <summary><see cref="MarkerText"/> anywhere on the line.</summary>
    public override bool IsOnLine(ReadOnlySpan<char> line) => MarkerText.IsMatch(line);

    /// <summary>The marker at the comment's start (<see cref="YamlMarkerPrefix"/>).</summary>
    public override HostReferencePrefix? AtCommentStart(string comment) =>
        YamlMarkerPrefix.Match(comment) is { Success: true } marker
            ? new HostReferencePrefix(marker.Groups["name"].Index, marker.Groups["name"].Length, marker.Length) : null;
}
