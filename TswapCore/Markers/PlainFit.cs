using SecretLocator.Yaml;
using SecretLocator;

namespace TswapCore.Markers;

/// <summary>
/// Brief T73 (#171), D9: whether a value can be written as a plain YAML scalar of a given <c>plain-type</c>. It stands
/// beside the fill and not in <see cref="YamlTypes"/> because it asks <see cref="MarkerFill.PlainSafe"/>: YamlTypes is
/// YAML's typing alone and names nothing of the fill's. Never prints or keeps a value.
/// </summary>
public static class PlainFit
{
    /// <summary>
    /// D9: true when <paramref name="value"/> can be written as a plain scalar that every reader takes as
    /// <paramref name="plainType"/>: plain-safe, both resolutions equal the plain-type's halves, no leading-zero integer,
    /// and for <c>str/str</c> not number-shaped. False for a plain-type that can't be read.
    /// </summary>
    public static bool FitsPlain(string value, string plainType)
    {
        if (!YamlTypes.TryParsePlainType(plainType, out var v12, out var v11))
            return false;
        if (!MarkerFill.PlainSafe(value) || PlainScalarTypes.IsLeadingZeroInteger(value))
            return false;
        if (YamlTypes.Resolve12(value) != v12 || YamlTypes.Resolve11(value) != v11)
            return false;
        return !(v12 == "str" && v11 == "str" && YamlTypes.NumberShaped(value));
    }
}
