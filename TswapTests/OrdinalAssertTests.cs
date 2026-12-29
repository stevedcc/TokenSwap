using System.Reflection;
using System.Text.RegularExpressions;
using Xunit.Sdk;
using Xunit;

namespace TswapTests;

/// <summary>#480: the string assertions of every test compare ordinally (<see cref="Assert"/>).</summary>
public sealed class OrdinalAssertTests
{
    /// <summary>A control or format character inside the text, or the text in another normal form, is a difference.</summary>
    [Theory]
    [InlineData("a b", "a \u001bb")]
    [InlineData("a b", "a \u202eb")]
    [InlineData("a b", "a \u200bb")]
    [InlineData("\u00e9t\u00e9", "e\u0301te\u0301")]
    public void TextsThatOnlyACultureComparisonTakesForEqual_Differ(string expected, string actual)
    {
        Assert.Throws<ContainsException>(() => Assert.Contains(expected, actual));
        Assert.Throws<StartsWithException>(() => Assert.StartsWith(expected, actual));
        Assert.Throws<EndsWithException>(() => Assert.EndsWith(expected, actual));
        Assert.DoesNotContain(expected, actual);
    }

    /// <summary>A character a culture comparison ignores isn't found where it is missing, and is where it stands.</summary>
    [Fact]
    public void AControlCharacter_IsSearchedFor()
    {
        var escape = ((char)27).ToString();
        var coloured = $"x {escape}[31m";

        Assert.Throws<ContainsException>(() => Assert.Contains(escape, "plain"));
        Assert.Throws<StartsWithException>(() => Assert.StartsWith(escape, "plain"));
        Assert.Throws<EndsWithException>(() => Assert.EndsWith(escape, "plain"));
        Assert.DoesNotContain(escape, "plain");
        Assert.Contains(escape, coloured);
        Assert.Throws<DoesNotContainException>(() => Assert.DoesNotContain(escape, coloured));
    }

    /// <summary>Each looks for the first text in the second, not the other way round, and finds it.</summary>
    [Fact]
    public void ATextThatIsThere_IsFound()
    {
        Assert.Contains("b c", "a b c d");
        Assert.StartsWith("a b", "a b c d");
        Assert.EndsWith("c d", "a b c d");
        Assert.Throws<DoesNotContainException>(() => Assert.DoesNotContain("b c", "a b c d"));
        Assert.Contains("b c".AsSpan(), "a b c d".AsSpan());
        Assert.StartsWith("a b".AsSpan(), "a b c d".AsSpan());
        Assert.EndsWith("c d".AsSpan(), "a b c d".AsSpan());
        Assert.Throws<DoesNotContainException>(() => Assert.DoesNotContain("b c".AsSpan(), "a b c d".AsSpan()));
        Assert.Contains("b c".AsMemory(), "a b c d".AsMemory());
        Assert.StartsWith("a b".AsMemory(), "a b c d".AsMemory());
        Assert.EndsWith("c d".AsMemory(), "a b c d".AsMemory());
        Assert.Throws<DoesNotContainException>(() => Assert.DoesNotContain("b c".AsMemory(), "a b c d".AsMemory()));
    }

    /// <summary>The same for spans and memories, writable ones included.</summary>
    [Fact]
    public void SpansAndMemories_CompareOrdinallyToo()
    {
        var (expected, actual) = ("a b", $"a {(char)27}b");

        Assert.Throws<ContainsException>(() => Assert.Contains(expected.AsSpan(), actual.AsSpan()));
        Assert.Throws<StartsWithException>(() => Assert.StartsWith(expected.AsSpan(), actual.AsSpan()));
        Assert.Throws<EndsWithException>(() => Assert.EndsWith(expected.AsSpan(), actual.AsSpan()));
        Assert.DoesNotContain(expected.AsSpan(), actual.AsSpan());
        Assert.Throws<ContainsException>(() => Assert.Contains(expected.AsMemory(), actual.AsMemory()));
        Assert.Throws<StartsWithException>(() => Assert.StartsWith(expected.AsMemory(), actual.AsMemory()));
        Assert.Throws<EndsWithException>(() => Assert.EndsWith(expected.AsMemory(), actual.AsMemory()));
        Assert.DoesNotContain(expected.AsMemory(), actual.AsMemory());

        Assert.DoesNotContain(expected.ToCharArray().AsSpan(), actual.ToCharArray().AsSpan());
        Assert.DoesNotContain(expected.ToCharArray().AsSpan(), actual.AsSpan());
        Assert.DoesNotContain(expected.AsSpan(), actual.ToCharArray().AsSpan());
        Assert.DoesNotContain(expected.ToCharArray().AsMemory(), actual.ToCharArray().AsMemory());
        Assert.DoesNotContain(expected.ToCharArray().AsMemory(), actual.AsMemory());
        Assert.DoesNotContain(expected.AsMemory(), actual.ToCharArray().AsMemory());
    }

    /// <summary>
    /// Every xUnit assertion that compares two texts (strings, or spans or memories of characters) and takes a
    /// <see cref="StringComparison"/>, so that a call without one gets the culture's, is one <see cref="Assert"/> hides,
    /// for all three kinds of text: an xUnit update that adds another fails here.
    /// </summary>
    [Fact]
    public void EveryCultureSensitiveAssertion_IsHidden()
    {
        Type[] texts = [typeof(string), typeof(ReadOnlySpan<char>), typeof(Span<char>), typeof(ReadOnlyMemory<char>), typeof(Memory<char>)];
        Type[] hidden = [typeof(string), typeof(ReadOnlySpan<char>), typeof(ReadOnlyMemory<char>)];
        const BindingFlags Own = BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly;
        var sensitive = typeof(Xunit.Assert).GetMethods(Own)
            .Where(m => m.GetParameters() is [var a, var b, .. var rest] && texts.Contains(a.ParameterType) && texts.Contains(b.ParameterType)
                && rest.Any(p => p.ParameterType == typeof(StringComparison)))
            .Select(m => m.Name).Distinct().Order(StringComparer.Ordinal);

        Assert.Equal(["Contains", "DoesNotContain", "EndsWith", "StartsWith"], sensitive);
        foreach (var name in sensitive)
            foreach (var text in hidden)
                Assert.NotNull(typeof(Assert).GetMethod(name, Own, [text, text]));
    }

    /// <summary>
    /// No test type goes round <see cref="Assert"/>: its name is found first only from the namespace <c>TswapTests</c>
    /// or one below it, and a file could still name xUnit's.
    /// </summary>
    [Fact]
    public void EveryTest_UsesIt()
    {
        const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static;
        var outside = typeof(OrdinalAssertTests).Assembly.GetTypes()
            .Where(t => t.GetMethods(All).Any(m => m.GetCustomAttributes<FactAttribute>(inherit: true).Any()))
            .Where(t => t.Namespace != "TswapTests" && t.Namespace?.StartsWith("TswapTests.", StringComparison.Ordinal) != true)
            .Select(t => t.FullName).ToList();
        Assert.Equal([], outside);

        var tests = Path.Combine(Docs.MarkdownLinks.RepoRoot(), "TswapTests");
        var files = Directory.EnumerateFiles(tests, "*.cs", SearchOption.AllDirectories)
            .Where(f => !Path.GetRelativePath(tests, f).Split(Path.DirectorySeparatorChar).Any(p => p is "bin" or "obj")
                && Path.GetRelativePath(tests, f) is not ("Assert.cs" or "OrdinalAssertTests.cs" or "OrdinalControlCharacterScanTests.cs")) // the last names one in a comment
            .ToList();
        Assert.NotEmpty(files);
        var round = new Regex(@"\bXunit\s*\.\s*Assert\b|\busing\s+static\s+(global\s*::\s*)?Xunit\b|\bStringComparison\s*\.\s*CurrentCulture");
        // A using inside a namespace is looked at before the names of the namespaces around it: xUnit's Assert again.
        var inner = new Regex(@"^\s*namespace\b[\s\S]*^\s*using\s+(static\s+)?(global\s*::\s*)?Xunit\s*[;.]", RegexOptions.Multiline);
        Assert.Equal([], files.Where(f => inner.IsMatch(File.ReadAllText(f))).Select(f => Path.GetRelativePath(tests, f)));
        Assert.Equal([], files.Where(f => round.IsMatch(File.ReadAllText(f))).Select(f => Path.GetRelativePath(tests, f)));
    }
}
