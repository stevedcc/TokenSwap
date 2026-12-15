using System.Text.RegularExpressions;

namespace TswapCore.Extract;

/// <summary>
/// Brief B5g (#557), item 1 (the owner's decision of 2026-12-15): the values a repeat alone never converts, and that
/// never revive a setting by containment: all digits (optionally a leading <c>-</c> and one <c>.</c>, any length), or
/// shorter than <see cref="MinLength"/> characters (.NET's <see cref="string.Length"/>).
/// </summary>
public static class ShortValues
{
    /// <summary>A value of this many characters or more that isn't all digits is long enough.</summary>
    public const int MinLength = 8;

    private static readonly Regex Numeric = new(@"\A-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>All digits (a leading <c>-</c> and one <c>.</c> allowed), or shorter than <see cref="MinLength"/>.</summary>
    public static bool IsShortOrNumeric(string value) => value.Length < MinLength || Numeric.IsMatch(value);

    /// <summary>The hits that give a value a secret's shape of its own: such a repeat is never held back.</summary>
    public const RuleHits ShapeHits = RuleHits.V | RuleHits.Entropy | RuleHits.Kubernetes | RuleHits.CapabilityUrl | RuleHits.CapabilityWord;
}
