using System.Runtime.CompilerServices;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief B3c (#171), review r1 (GLM Minor 9, MiMo Minor 1): text assertions whose failure message is the row's name
/// only, never either text, so a failing row can't print a value from a scanned file, the vault or a typed answer.
/// </summary>
internal static class TextAssert
{
    public static void Has(string text, string part, [CallerMemberName] string row = "") =>
        Assert.True(text.Contains(part, StringComparison.Ordinal), $"{row}: an expected text is missing");

    public static void Lacks(string text, string part, [CallerMemberName] string row = "") =>
        Assert.True(!text.Contains(part, StringComparison.Ordinal), $"{row}: a text that must not appear is there");

    public static void Same(string text, string expected, [CallerMemberName] string row = "") =>
        Assert.True(string.Equals(text, expected, StringComparison.Ordinal), $"{row}: the text differs from the expected one");
}
