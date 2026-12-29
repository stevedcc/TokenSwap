using System.Reflection;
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
        Assert.DoesNotContain("\u001b", "plain", StringComparison.Ordinal);
        Assert.Throws<DoesNotContainException>(() => Assert.DoesNotContain("\u001b[", "x \u001b[31m", StringComparison.Ordinal));
    }

    /// <summary>
    /// Every xUnit assertion that takes two strings and has an overload with a <see cref="StringComparison"/> is one
    /// <see cref="Assert"/> hides: an xUnit update that adds another fails here.
    /// </summary>
    [Fact]
    public void EveryCultureSensitiveAssertion_IsHidden()
    {
        static bool TakesTwoStrings(MethodInfo m) => m.GetParameters() is [var a, var b]
            && a.ParameterType == typeof(string) && b.ParameterType == typeof(string);
        const BindingFlags Own = BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly;
        var xunit = typeof(Xunit.Assert).GetMethods(Own);
        var sensitive = xunit.Where(TakesTwoStrings).Select(m => m.Name)
            .Where(n => xunit.Any(m => m.Name == n && m.GetParameters().Any(p => p.ParameterType == typeof(StringComparison))))
            .Order(StringComparer.Ordinal);

        Assert.Equal(["Contains", "DoesNotContain", "EndsWith", "StartsWith"], sensitive);
        Assert.Equal(sensitive, typeof(Assert).GetMethods(Own).Where(TakesTwoStrings).Select(m => m.Name).Order(StringComparer.Ordinal));
    }

    /// <summary>
    /// No test type goes round <see cref="Assert"/>: its name is found first only from the namespace <c>TswapTests</c>
    /// or one below it, and a file could still name xUnit's.
    /// </summary>
    [Fact]
    public void EveryTest_UsesIt()
    {
        Assert.Empty(typeof(OrdinalAssertTests).Assembly.GetTypes()
            .Where(t => t.GetMethods().Any(m => m.GetCustomAttributes<FactAttribute>().Any()))
            .Where(t => t.Namespace != "TswapTests" && t.Namespace?.StartsWith("TswapTests.", StringComparison.Ordinal) != true));

        var tests = Path.Combine(Docs.MarkdownLinks.RepoRoot(), "TswapTests");
        var files = Directory.EnumerateFiles(tests, "*.cs", SearchOption.AllDirectories)
            .Where(f => !Path.GetRelativePath(tests, f).Split(Path.DirectorySeparatorChar).Any(p => p is "bin" or "obj")
                && Path.GetFileName(f) is not ("Assert.cs" or "OrdinalAssertTests.cs"))
            .ToList();
        Assert.NotEmpty(files);
        Assert.Empty(files.Where(f => File.ReadAllText(f) is var text
            && (text.Contains("Xunit.Assert", StringComparison.Ordinal) || text.Contains("using static Xunit", StringComparison.Ordinal))));
    }
}
