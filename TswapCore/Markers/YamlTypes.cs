using System.Text.RegularExpressions;

namespace TswapCore.Markers;

/// <summary>
/// Brief T73 (#171), D9 (ruling R3): the type a plain YAML scalar resolves to under YAML 1.2.2's core schema
/// (section 10.3.2) and under YAML 1.1's type pages (yaml.org/type), and the <c>plain-type</c> field
/// (<c>&lt;1.2 type&gt;/&lt;1.1 type&gt;</c>) a <c>:plain</c> marker is checked against. Every pattern is anchored as
/// <c>\A(?:…)\z</c> (.NET <c>$</c> also matches before a final line feed); patterns are tried in order, int before float;
/// anything else is <c>str</c>. Never prints or keeps a value.
/// </summary>
public static class YamlTypes
{
    private const RegexOptions Options = RegexOptions.CultureInvariant;

    private static Regex Anchored(params string[] alternatives) => new(@"\A(?:" + string.Join("|", alternatives) + @")\z", Options);

    // YAML 1.2.2, section 10.3.2, the core schema table, verbatim with the spec's spacing removed. The empty value is null.
    private static readonly (string Type, Regex Pattern)[] Core12 =
    [
        ("null", Anchored("null|Null|NULL|~", "")),
        ("bool", Anchored("true|True|TRUE|false|False|FALSE")),
        ("int", Anchored("[-+]?[0-9]+", "0o[0-7]+", "0x[0-9a-fA-F]+")),
        ("float", Anchored(@"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?", @"[-+]?(\.inf|\.Inf|\.INF)", @"\.nan|\.NaN|\.NAN")),
    ];

    // YAML 1.1, the "Regexp" of each yaml.org/type page, copied 2026-12-04, verbatim except for three widenings (brief
    // T73 D9, controller ruling 2026-12-06), each a superset of the page's pattern that matches its page's examples:
    // the float fraction [0-9._]* (the page has [0-9.]*, which misses its own 685.230_15e+03); the date-only timestamp
    // with a one-digit month and day (the page demands two, against its own definition); and the zone group
    // ([ \t]*(Z|…))? (the page's [ \t]* sits inside the Z alternative only, missing its own 2001-12-14 21:59:43.10 -5).
    // binary is not implicit (its page's "Regexp" is prose); str, seq, map, omap, pairs and set resolve nothing.
    private static readonly (string Type, Regex Pattern)[] Types11 =
    [
        ("null", Anchored("~|null|Null|NULL", "")),
        ("bool", Anchored("y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF")),
        ("int", Anchored("[-+]?0b[0-1_]+", "[-+]?0[0-7_]+", "[-+]?(0|[1-9][0-9_]*)", "[-+]?0x[0-9a-fA-F_]+",
            "[-+]?[1-9][0-9_]*(:[0-5]?[0-9])+")),
        ("float", Anchored(@"[-+]?([0-9][0-9_]*)?\.[0-9._]*([eE][-+][0-9]+)?", @"[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+\.[0-9_]*",
            @"[-+]?\.(inf|Inf|INF)", @"\.(nan|NaN|NAN)")),
        ("timestamp", Anchored("[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?",
            @"[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?([Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](\.[0-9]*)?([ \t]*(Z|[-+][0-9][0-9]?(:[0-9][0-9])?))?")),
        ("merge", Anchored("<<")),
        ("value", Anchored("=")),
    ];

    /// <summary>The parts a plain-type may record: 1.2 str, int, float; 1.1 also timestamp.</summary>
    private static readonly string[] Allowed12 = ["str", "int", "float"];
    private static readonly string[] Allowed11 = ["str", "int", "float", "timestamp"];

    // The design's leading-zero rule: YAML 1.2 reads such a value as decimal, 1.1 as octal or a string.
    private static readonly Regex LeadingZero = Anchored("[-+]?0[0-9]+");

    // The number-shape rule (brief T73 D9, MiMo r3 C2): spellings readers in use take as numbers, after every '_' and ','
    // is removed.
    private static readonly Regex NumberShape = new(
        @"\A(?:[-+]?(0[xob][0-9a-f.]*(p[-+]?[0-9]+)?|([0-9]+(\.[0-9]*)?|\.[0-9]+)(e[-+]?[0-9]+)?|[0-9]+(:[0-9]+)+(\.[0-9]*)?|\.(inf|nan))|[-+](inf(inity)?|nan))\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static string Resolve(string value, (string Type, Regex Pattern)[] table)
    {
        foreach (var (type, pattern) in table)
            if (pattern.IsMatch(value))
                return type;
        return "str";
    }

    /// <summary>The YAML 1.2.2 core schema type of a plain scalar's text.</summary>
    public static string Resolve12(string value) => Resolve(value, Core12);

    /// <summary>The YAML 1.1 type of a plain scalar's text (D9's widened patterns).</summary>
    public static string Resolve11(string value) => Resolve(value, Types11);

    /// <summary>Both resolutions as a plain-type: <c>Resolve12/Resolve11</c>.</summary>
    public static string PlainTypeOf(string value) => $"{Resolve12(value)}/{Resolve11(value)}";

    /// <summary>True when, with every '_' and ',' removed, the value has a number's shape to some reader in use (D9).</summary>
    public static bool NumberShaped(string value) => NumberShape.IsMatch(value.Replace("_", "").Replace(",", ""));

    /// <summary>
    /// D9: true when <paramref name="value"/> can be written as a plain scalar that every reader takes as
    /// <paramref name="plainType"/>: plain-safe, both resolutions equal the plain-type's halves, no leading-zero integer,
    /// and for <c>str/str</c> not number-shaped. False for a plain-type that can't be read.
    /// </summary>
    public static bool FitsPlain(string value, string plainType)
    {
        if (!TryParsePlainType(plainType, out var v12, out var v11))
            return false;
        if (!MarkerFill.PlainSafe(value) || LeadingZero.IsMatch(value))
            return false;
        if (Resolve12(value) != v12 || Resolve11(value) != v11)
            return false;
        return !(v12 == "str" && v11 == "str" && NumberShaped(value));
    }

    /// <summary>A plain-type's two halves: exactly one '/', both parts lower case and allowed for their schema.</summary>
    public static bool TryParsePlainType(string value, out string v12, out string v11)
    {
        v12 = v11 = "";
        var parts = value.Split('/');
        if (parts.Length != 2 || !Allowed12.Contains(parts[0], StringComparer.Ordinal) || !Allowed11.Contains(parts[1], StringComparer.Ordinal))
            return false;
        (v12, v11) = (parts[0], parts[1]);
        return true;
    }
}
