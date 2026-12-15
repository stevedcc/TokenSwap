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

    /// <summary>
    /// All digits (a leading <c>-</c> and one <c>.</c> allowed), or shorter than <see cref="MinLength"/>. A digit is
    /// <see cref="char.IsDigit(char)"/>'s (any script's decimal digit; the final review's fix 3).
    /// </summary>
    public static bool IsShortOrNumeric(string value) => value.Length < MinLength || IsNumeric(value);

    /// <summary><c>-?(digits(.digits*)?|.digits)</c>, with digits per <see cref="char.IsDigit(char)"/>.</summary>
    private static bool IsNumeric(string value)
    {
        var i = value.StartsWith('-') ? 1 : 0;
        var digits = 0;
        var point = false;
        for (; i < value.Length; i++)
        {
            if (char.IsDigit(value[i]))
                digits++;
            else if (value[i] == '.' && !point)
                point = true;
            else
                return false;
        }
        return digits > 0;
    }

    /// <summary>The hits that give a value a secret's shape of its own: such a repeat is never held back.</summary>
    public const RuleHits ShapeHits = RuleHits.V | RuleHits.Entropy | RuleHits.Kubernetes | RuleHits.CapabilityUrl | RuleHits.CapabilityWord;
}
