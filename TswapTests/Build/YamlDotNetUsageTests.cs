using System.Text.RegularExpressions;
using System.Xml.Linq;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Build;

/// <summary>
/// Brief T72 (#171): YamlDotNet is used for its low-level parser only. Its reflection serialiser gives trim and AOT
/// warnings (the #171 spike measured 35) and is never referenced, so the only lines of product code that may name
/// YamlDotNet are usings of <c>YamlDotNet.Core</c>, <c>YamlDotNet.Core.Events</c> and <c>YamlDotNet.Core.Tokens</c>
/// (an alias allowed), in <c>SecretLocator/</c> and <c>TswapCore/</c> only; and the package is referenced once, by SecretLocator, at the exact
/// version. File reads only (<see cref="MarkdownLinks.AllTracked"/>, which also lists untracked, not ignored files);
/// each forbidden form has a row proving the scan finds it.
/// </summary>
public partial class YamlDotNetUsageTests
{
    private static readonly string Root = MarkdownLinks.RepoRoot();

    [GeneratedRegex(@"(?<![A-Za-z0-9_])Scanner(?![A-Za-z0-9_])")]
    private static partial Regex BareScannerWord();

    private const string YamlSourceFile = "SecretLocator/Yaml/YamlSource.cs";

    [GeneratedRegex(@"^\s*using\s+(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?YamlDotNet\.Core(?:\.Events|\.Tokens)?\s*;\s*$")]
    private static partial Regex ParserUsing();

    /// <summary>
    /// A whole-line comment: its first non-space characters are <c>//</c>, <c>/*</c> or <c>*</c>, and a <c>/*</c> or
    /// <c>*</c> line has no code after a closing <c>*/</c> (PR #516 review, GLM r1 M2: <c>/* x */ code</c> is code).
    /// </summary>
    private static bool IsWholeLineComment(string line)
    {
        var t = line.TrimStart();
        if (t.StartsWith("//", StringComparison.Ordinal)) return true;
        if (!t.StartsWith("/*", StringComparison.Ordinal) && !t.StartsWith('*')) return false;
        var close = t.IndexOf("*/", StringComparison.Ordinal);
        return close < 0 || t[(close + 2)..].Trim().Length == 0;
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
                        && (f.StartsWith("SecretLocator/", StringComparison.Ordinal) || f.StartsWith("TswapCore/", StringComparison.Ordinal)
                            || f.StartsWith("TswapCli/", StringComparison.Ordinal)))
            .ToList();
        Assert.Contains("TswapCli/Program.cs", files);
        var found = files.SelectMany(f => Violations(f, File.ReadAllText(Path.Combine(Root, f)))).ToList();
        Assert.True(found.Count == 0,
            "Product code may name YamlDotNet only in `using YamlDotNet.Core;`, `.Core.Events;` or `.Core.Tokens;` (an alias " +
            $"allowed), in SecretLocator and TswapCore only (brief T72): {string.Join("; ", found)}");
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
    [InlineData("TswapCore/X.cs", "/* x */ using YamlDotNet.Serialization;")]
    public void Scan_FindsEachForbiddenForm(string path, string line) =>
        Assert.Equal([$"{path}:2"], Violations(path, "namespace X;\n" + line + "\n").ToList());

    [Theory]
    [InlineData("using YamlDotNet.Core;")]
    [InlineData("using YamlDotNet.Core.Events;")]
    [InlineData("using YamlDotNet.Core.Tokens;")]
    [InlineData("using YEvents = YamlDotNet.Core.Events;")]
    [InlineData("// YamlDotNet's bare Scanner runs only in ScanComments")]
    [InlineData("/// <see> YamlDotNet docs")]
    [InlineData(" * YamlDotNet")]
    public void Scan_AllowsTheParserUsings(string line) =>
        Assert.Empty(Violations("TswapCore/X.cs", "namespace X;\n" + line + "\n"));

    /// <summary>
    /// Brief T72 amendment 1: the lines of <paramref name="text"/> that name YamlDotNet's <c>Scanner</c> as a word, as
    /// <c>path:line: message</c>. Whole-line comments are exempt, as in <see cref="Violations"/>.
    /// </summary>
    internal static IEnumerable<string> BareScannerViolations(string path, string text)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            if (IsWholeLineComment(lines[i]) || !BareScannerWord().IsMatch(lines[i])) continue;
            yield return $"{path}:{i + 1}: names YamlDotNet's Scanner outside {YamlSourceFile}; a bare Scanner loops without " +
                         "end on malformed input, so only YamlSource.ScanComments may run one (D3).";
        }
    }

    [Fact]
    public void BareScanner_OnlyInYamlSource()
    {
        var files = MarkdownLinks.AllTracked()
            .Where(f => f.EndsWith(".cs", StringComparison.Ordinal)
                        && (f.StartsWith("SecretLocator/", StringComparison.Ordinal) || f.StartsWith("TswapCore/", StringComparison.Ordinal)
                            || f.StartsWith("TswapCli/", StringComparison.Ordinal)))
            .ToList();
        Assert.Contains(YamlSourceFile, files);
        var found = files.Where(f => f != YamlSourceFile)
            .SelectMany(f => BareScannerViolations(f, File.ReadAllText(Path.Combine(Root, f)))).ToList();
        Assert.True(found.Count == 0, string.Join("\n", found));
    }

    [Theory]
    [InlineData("var s = new Scanner(r, true);")]
    [InlineData("var s = new Y.Scanner(r);")]
    [InlineData("Scanner s = new(r);")]
    [InlineData("IScanner s = new Scanner(r);")]
    [InlineData("var s = (Scanner)x;")]
    [InlineData("var s = new global::YamlDotNet.Core.Scanner(r);")]
    [InlineData("using S = YamlDotNet.Core.Scanner;")]
    [InlineData("var p = new Parser(r); // a bare Scanner here")]
    [InlineData("/* x */ var s = new Scanner(r);")]
    public void BareScannerScan_FindsEachForm(string line) =>
        Assert.Single(BareScannerViolations("TswapCore/X.cs", "namespace X;\n" + line + "\n"));

    [Theory]
    [InlineData("IScanner s = inner;")]
    [InlineData("var w = new SpanRecordingScanner(inner);")]
    [InlineData("FingerprintScanner f;")]
    [InlineData("RecordDirectoryScanner d;")]
    [InlineData("// a bare Scanner runs only in ScanComments")]
    [InlineData(" * Scanner")]
    [InlineData("/* a bare Scanner */")]
    public void BareScannerScan_AllowsTheRest(string line) =>
        Assert.Empty(BareScannerViolations("TswapCore/X.cs", "namespace X;\n" + line + "\n"));

    [Fact]
    public void OnlySecretLocator_ReferencesYamlDotNet_AtTheExactVersion()
    {
        var projects = MarkdownLinks.AllTracked().Where(f => f.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)
                                                             || f.EndsWith(".props", StringComparison.OrdinalIgnoreCase)
                                                             || f.EndsWith(".targets", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.Contains("SecretLocator/SecretLocator.csproj", projects);
        var references = (
            from p in projects
            from e in XDocument.Parse(File.ReadAllText(Path.Combine(Root, p))).Descendants()
            // A <Using Include="YamlDotNet..."/> item is a global using the line scan can't see (PR #516 review, GLM r1 M2).
            where e.Name.LocalName is "PackageReference" or "PackageVersion" or "Using"
            let name = (string?)e.Attribute("Include") ?? (string?)e.Attribute("Update") ?? ""
            where name.StartsWith("YamlDotNet", StringComparison.OrdinalIgnoreCase)
            let version = (string?)e.Attribute("Version") ?? e.Elements().FirstOrDefault(v => v.Name.LocalName == "Version")?.Value
            select $"{p}: {e.Name.LocalName} {name} {version}").ToList();
        Assert.True(references is ["SecretLocator/SecretLocator.csproj: PackageReference YamlDotNet [18.1.1]"],
            "YamlDotNet is referenced once, by SecretLocator/SecretLocator.csproj, as Version=\"[18.1.1]\" (brief T72); found: " +
            string.Join("; ", references));
    }
}
