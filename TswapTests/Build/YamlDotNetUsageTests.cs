using System.Text.RegularExpressions;
using System.Xml.Linq;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Build;

/// <summary>
/// Brief T72 (#171): YamlDotNet is used for its low-level parser only. Its reflection serialiser gives trim and AOT
/// warnings (the #171 spike measured 35) and is never referenced, so the only lines of product code that may name
/// YamlDotNet are usings of <c>YamlDotNet.Core</c>, <c>YamlDotNet.Core.Events</c> and <c>YamlDotNet.Core.Tokens</c>
/// (an alias allowed), in <c>TswapCore/</c> only; and the package is referenced once, by TswapCore, at the exact
/// version. File reads only (<see cref="MarkdownLinks.AllTracked"/>, which also lists untracked, not ignored files);
/// each forbidden form has a row proving the scan finds it.
/// </summary>
public partial class YamlDotNetUsageTests
{
    private static readonly string Root = MarkdownLinks.RepoRoot();

    [GeneratedRegex(@"^\s*using\s+(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?YamlDotNet\.Core(?:\.Events|\.Tokens)?\s*;\s*$")]
    private static partial Regex ParserUsing();

    /// <summary>A whole-line comment: its first non-space characters are <c>//</c>, <c>/*</c> or <c>*</c>.</summary>
    private static bool IsWholeLineComment(string line)
    {
        var t = line.TrimStart();
        return t.StartsWith("//", StringComparison.Ordinal) || t.StartsWith("/*", StringComparison.Ordinal)
               || t.StartsWith('*');
    }

    /// <summary>The lines of <paramref name="text"/> (a file at repo-relative <paramref name="path"/>) that break the rule, as <c>path:line</c>.</summary>
    internal static IEnumerable<string> Violations(string path, string text)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n');
        var inCli = path.StartsWith("TswapCli/", StringComparison.Ordinal);
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            if (!line.Contains("YamlDotNet", StringComparison.Ordinal) || IsWholeLineComment(line)) continue;
            if (inCli || !ParserUsing().IsMatch(line)) yield return $"{path}:{i + 1}";
        }
    }

    [Fact]
    public void ProductCode_NamesYamlDotNetOnlyInParserUsings()
    {
        var files = MarkdownLinks.AllTracked()
            .Where(f => f.EndsWith(".cs", StringComparison.Ordinal)
                        && (f.StartsWith("TswapCore/", StringComparison.Ordinal) || f.StartsWith("TswapCli/", StringComparison.Ordinal)))
            .ToList();
        Assert.Contains("TswapCli/Program.cs", files);
        var found = files.SelectMany(f => Violations(f, File.ReadAllText(Path.Combine(Root, f)))).ToList();
        Assert.True(found.Count == 0,
            "Product code may name YamlDotNet only in `using YamlDotNet.Core;`, `.Core.Events;` or `.Core.Tokens;` (an alias " +
            $"allowed), in TswapCore only (brief T72): {string.Join("; ", found)}");
    }

    [Theory]
    [InlineData("TswapCore/X.cs", "using YamlDotNet.Serialization;")]
    [InlineData("TswapCore/X.cs", "var d = new YamlDotNet.Serialization.DeserializerBuilder();")]
    [InlineData("TswapCore/X.cs", "using Y = YamlDotNet;")]
    [InlineData("TswapCore/X.cs", "global::YamlDotNet.RepresentationModel.YamlStream s;")]
    [InlineData("TswapCore/X.cs", "using YamlDotNet.Core2;")]
    [InlineData("TswapCore/X.cs", "using YamlDotNet.Core.ObjectPool;")]
    [InlineData("TswapCore/X.cs", "var s = new YamlDotNet.Core.Scanner(r); // YamlDotNet scanner")]
    [InlineData("TswapCore/X.cs", "using YamlDotNet.Core; // the parser")]
    [InlineData("TswapCli/X.cs", "using YamlDotNet.Core;")]
    [InlineData("TswapCore/X.cs", "global using YamlDotNet.Core;")]
    [InlineData("TswapCore/X.cs", "var p = new YamlDotNet.Core.Parser(r);")]
    public void Scan_FindsEachForbiddenForm(string path, string line) =>
        Assert.Equal([$"{path}:2"], Violations(path, "namespace X;\n" + line + "\n").ToList());

    [Theory]
    [InlineData("using YamlDotNet.Core;")]
    [InlineData("using YamlDotNet.Core.Events;")]
    [InlineData("using YamlDotNet.Core.Tokens;")]
    [InlineData("using YEvents = YamlDotNet.Core.Events;")]
    [InlineData("// YamlDotNet's Scanner never runs without the Parser")]
    [InlineData("/// <see> YamlDotNet docs")]
    [InlineData(" * YamlDotNet")]
    public void Scan_AllowsTheParserUsings(string line) =>
        Assert.Empty(Violations("TswapCore/X.cs", "namespace X;\n" + line + "\n"));

    [Fact]
    public void OnlyTswapCore_ReferencesYamlDotNet_AtTheExactVersion()
    {
        var projects = MarkdownLinks.AllTracked().Where(f => f.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)
                                                             || f.EndsWith(".props", StringComparison.OrdinalIgnoreCase)
                                                             || f.EndsWith(".targets", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.Contains("TswapCore/TswapCore.csproj", projects);
        var references = (
            from p in projects
            from e in XDocument.Parse(File.ReadAllText(Path.Combine(Root, p))).Descendants()
            where e.Name.LocalName is "PackageReference" or "PackageVersion"
            let name = (string?)e.Attribute("Include") ?? (string?)e.Attribute("Update") ?? ""
            where name.StartsWith("YamlDotNet", StringComparison.OrdinalIgnoreCase)
            let version = (string?)e.Attribute("Version") ?? e.Elements().FirstOrDefault(v => v.Name.LocalName == "Version")?.Value
            select $"{p}: {e.Name.LocalName} {name} {version}").ToList();
        Assert.True(references is ["TswapCore/TswapCore.csproj: PackageReference YamlDotNet [18.1.0]"],
            "YamlDotNet is referenced once, by TswapCore/TswapCore.csproj, as Version=\"[18.1.0]\" (brief T72); found: " +
            string.Join("; ", references));
    }
}
