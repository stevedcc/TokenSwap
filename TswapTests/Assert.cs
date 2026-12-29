namespace TswapTests;

/// <summary>
/// #480: xUnit's assertions, with the four that search a string made ordinal. xUnit's own compare with the current
/// culture, and under ICU that ignores control and format characters on both sides: <c>Assert.Contains("a b", output)</c>
/// passes for <c>"a \x1bb"</c>, and an NFD text matches its NFC form. Every test in this namespace (and those below it)
/// finds this class before <c>Xunit.Assert</c>; <c>OrdinalAssertTests</c> checks that no test goes round it. xUnit's
/// overloads for spans and memories compare the same way; the read-only ones here take the writable ones' calls too,
/// since C# looks in the base class only when nothing here fits.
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

    public static new void Contains(ReadOnlySpan<char> expectedSubstring, ReadOnlySpan<char> actualString) =>
        Contains(expectedSubstring, actualString, StringComparison.Ordinal);

    public static new void Contains(ReadOnlyMemory<char> expectedSubstring, ReadOnlyMemory<char> actualString) =>
        Contains(expectedSubstring, actualString, StringComparison.Ordinal);

    public static new void DoesNotContain(ReadOnlySpan<char> expectedSubstring, ReadOnlySpan<char> actualString) =>
        DoesNotContain(expectedSubstring, actualString, StringComparison.Ordinal);

    public static new void DoesNotContain(ReadOnlyMemory<char> expectedSubstring, ReadOnlyMemory<char> actualString) =>
        DoesNotContain(expectedSubstring, actualString, StringComparison.Ordinal);

    public static new void StartsWith(ReadOnlySpan<char> expectedStartString, ReadOnlySpan<char> actualString) =>
        StartsWith(expectedStartString, actualString, StringComparison.Ordinal);

    public static new void StartsWith(ReadOnlyMemory<char> expectedStartString, ReadOnlyMemory<char> actualString) =>
        StartsWith(expectedStartString, actualString, StringComparison.Ordinal);

    public static new void EndsWith(ReadOnlySpan<char> expectedEndString, ReadOnlySpan<char> actualString) =>
        EndsWith(expectedEndString, actualString, StringComparison.Ordinal);

    public static new void EndsWith(ReadOnlyMemory<char> expectedEndString, ReadOnlyMemory<char> actualString) =>
        EndsWith(expectedEndString, actualString, StringComparison.Ordinal);
}
