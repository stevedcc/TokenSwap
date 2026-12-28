using TswapCore.Fingerprints;

namespace TswapCore;

/// <summary>
/// Replaces secret values with <c>[REDACTED: name]</c> (or base64 variant labels).
/// Used by <c>tswap redact</c> to produce agent-safe file output on stdout; the matching is
/// <see cref="SecretMatcher.Redact"/>'s.
/// </summary>
public static class RedactProcessor
{
    /// <summary>
    /// The label of a match of <paramref name="token"/> (<c>name</c> or <c>name:previous</c>) in the
    /// variant <paramref name="kind"/>: the one definition of <c>redact</c>'s labels. A form kind (brief T54)
    /// has its base kind's label: a label never says which Unicode spelling was found. The name is printable (#459).
    /// </summary>
    internal static string Label(string token, VariantKind kind) => kind.BaseKind() switch
    {
        VariantKind.Base64 => $"[REDACTED: {Validation.Printable(token)} (base64)]",
        VariantKind.Base64Url => $"[REDACTED: {Validation.Printable(token)} (base64url)]",
        _ => $"[REDACTED: {Validation.Printable(token)}]",
    };
}
