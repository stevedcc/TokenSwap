namespace TswapCore.Markers;

/// <summary>Brief T73 (#171), D4, D6 and D7: the YAML engine's fill of worded markers.</summary>
internal static class MarkerFill
{
    // P4: YAML 1.2's c-indicators, none of which may start a plain value here (a leading ':' is refused as well, my call
    // in the brief, beyond the design's row).
    private const string Indicators = "-?:,[]{}#&*!|>'\"%@`";

    /// <summary>
    /// D6, block context only: P1 not empty; P2 no control character (Apply.IsControlCharacter), U+FEFF or lone
    /// surrogate; P3 no white space first or last; P4 no c-indicator first; P5 no '#' after white space, no ':' before
    /// white space, no ':' last. A pre-filter: the re-parse (D7) decides.
    /// </summary>
    public static bool PlainSafe(string value)
    {
        if (value.Length == 0) return false;
        if (!SingleSafe(value)) return false;
        if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1])) return false;
        if (Indicators.Contains(value[0])) return false;
        if (value[^1] == ':') return false;
        for (var i = 1; i < value.Length; i++)
        {
            if (value[i] == '#' && char.IsWhiteSpace(value[i - 1])) return false;
            if (value[i - 1] == ':' && char.IsWhiteSpace(value[i])) return false;
        }
        return true;
    }

    /// <summary>D6: P2 alone (the empty value allowed): what a single-quoted scalar can carry exactly.</summary>
    public static bool SingleSafe(string value) =>
        !value.Any(c => Apply.IsControlCharacter(c) || c == '﻿') && UnicodeText.FindLoneSurrogate(value) is null;
}
