using SecretLocator;

namespace TswapCore.Extract;

/// <summary>
/// The detection rules as tswap uses them (stage B of docs/design/2026-12-secretlocator-plan.md, cuts B2 and B3): the
/// built-in rules with tswap's markers and the longest value its vault takes. Every rule set in tswap starts here:
/// <see cref="DetectionRules.BuiltIn"/> knows no markers, so extract would report its own (ExtractRulesTests scans for it).
/// </summary>
public static class ExtractRules
{
    public static DetectionRules BuiltIn { get; } = DetectionRules.BuiltIn with
    {
        References = TswapMarkers.Instance,
        MaxValueLength = Validation.MaxIngestedLength,
    };
}
