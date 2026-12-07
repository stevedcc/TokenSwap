using System.Text.RegularExpressions;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D6: the YAML plain-scalar resolvers T72b needs, exactly as the design's <c>plain-type</c> section
/// pins them: YAML 1.2.2 core null, bool, int and float, YAML 1.1 null and bool, and the leading-zero integer. T73's
/// full resolvers are T73's.
/// </summary>
public static class PlainScalarTypes
{
    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    private static readonly Regex Null12 = new(@"\A(?:null|Null|NULL|~)?\z", Options);
    private static readonly Regex Bool12 = new(@"\A(?:true|True|TRUE|false|False|FALSE)\z", Options);
    private static readonly Regex Int12 = new(@"\A(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)\z", Options);
    private static readonly Regex Float12 = new(
        @"\A(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?|[-+]?(?:\.inf|\.Inf|\.INF)|\.nan|\.NaN|\.NAN)\z", Options);
    private static readonly Regex Null11 = new(@"\A(?:~|null|Null|NULL)?\z", Options);
    private static readonly Regex Bool11 = new(
        @"\A(?:y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)\z", Options);
    private static readonly Regex LeadingZero = new(@"\A[-+]?0[0-9]+\z", Options);

    /// <summary>Null or bool under YAML 1.2 or 1.1 (D6's value exclusion).</summary>
    public static bool IsNullOrBool(string plain) =>
        Null12.IsMatch(plain) || Bool12.IsMatch(plain) || Null11.IsMatch(plain) || Bool11.IsMatch(plain);

    /// <summary>Typed as null, bool, int or float by YAML 1.2 core, or null or bool by 1.1 (D5's fallback, D10).</summary>
    public static bool IsTyped(string plain) => IsNullOrBool(plain) || Int12.IsMatch(plain) || Float12.IsMatch(plain);

    /// <summary><c>[-+]?0[0-9]+</c>: YAML 1.2 and 1.1 read it differently (D6's <c>ambiguous-number</c>).</summary>
    public static bool IsLeadingZeroInteger(string plain) => LeadingZero.IsMatch(plain);
}
