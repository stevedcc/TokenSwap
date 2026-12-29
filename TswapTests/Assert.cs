namespace TswapTests;

/// <summary>
/// #480: xUnit's assertions, with the four that search a string made ordinal. xUnit's own compare with the current
/// culture, and under ICU that ignores control and format characters on both sides: <c>Assert.Contains("a b", output)</c>
/// passes for <c>"a \x1bb"</c>, and an NFD text matches its NFC form. Every test in this namespace (and those below it)
/// finds this class before <c>Xunit.Assert</c>; <c>OrdinalAssertTests</c> checks that no test goes round it.
/// </summary>
public class Assert : Xunit.Assert
{
    public static new void Contains(string expectedSubstring, string? actualString) =>
        Contains(expectedSubstring, actualString, StringComparison.Ordinal);

    public static new void DoesNotContain(string expectedSubstring, string? actualString) =>
        DoesNotContain(expectedSubstring, actualString, StringComparison.Ordinal);

    public static new void StartsWith(string? expectedStartString, string? actualString) =>
        StartsWith(expectedStartString, actualString, StringComparison.Ordinal);

    public static new void EndsWith(string? expectedEndString, string? actualString) =>
        EndsWith(expectedEndString, actualString, StringComparison.Ordinal);
}
