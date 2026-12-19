using System.Text.RegularExpressions;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D6: the YAML plain-scalar answers T72b needs (YAML 1.2.2 core null, bool, int and float, YAML 1.1
/// null and bool, and the leading-zero integer). Brief B3a (#171, D7, #518's cross-check): re-implemented over T73's
/// resolvers (<see cref="Markers.YamlTypes.Resolve12"/>, <see cref="Markers.YamlTypes.Resolve11"/>), so extract's
/// exclusions and the fill resolve with one table. The leading-zero pattern is T73's (<c>[-+]?0[0-9]+</c>, private in
/// YamlTypes, the same text).
/// </summary>
public static class PlainScalarTypes
{
    private static readonly Regex LeadingZero = new(@"\A[-+]?0[0-9]+\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>Null or bool under YAML 1.2 or 1.1 (D6's value exclusion).</summary>
    public static bool IsNullOrBool(string plain) =>
        Markers.YamlTypes.Resolve12(plain) is "null" or "bool" || Markers.YamlTypes.Resolve11(plain) is "null" or "bool";

    /// <summary>Typed as null, bool, int or float by YAML 1.2 core, or null or bool by 1.1 (D5's fallback, D10).</summary>
    public static bool IsTyped(string plain) => IsNullOrBool(plain) || Markers.YamlTypes.Resolve12(plain) is "int" or "float";

    /// <summary><c>[-+]?0[0-9]+</c>: YAML 1.2 and 1.1 read it differently (D6's <c>ambiguous-number</c>).</summary>
    public static bool IsLeadingZeroInteger(string plain) => LeadingZero.IsMatch(plain);
}
