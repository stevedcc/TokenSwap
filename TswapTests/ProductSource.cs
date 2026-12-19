using Xunit;

namespace TswapTests;

/// <summary>
/// The folders that hold the product's source, for every test that scans it for a forbidden or required form. One list,
/// so a project added to the solution joins every such scan at once: when the reading layer moved to SecretLocator, six
/// scans that each listed "TswapCli" and "TswapCore" themselves went on passing without reading the moved files.
/// Each way in asserts that what it hands back reaches into SecretLocator, so a scan can't be empty there unnoticed.
/// </summary>
internal static class ProductSource
{
    /// <summary>The product's projects, by folder at the repository root (ordinal order).</summary>
    public static readonly IReadOnlyList<string> Folders = ["SecretLocator", "TswapCli", "TswapCore"];

    /// <summary>A file every scan must reach: the newest project's, so a list that lost it fails here.</summary>
    public const string Witness = "SecretLocator/Yaml/YamlSource.cs";

    /// <summary>Every <c>.cs</c> file under <see cref="Folders"/> below <paramref name="root"/>, as full paths, without bin and obj.</summary>
    public static IReadOnlyList<string> Files(string root)
    {
        var files = Folders
            .SelectMany(folder => Directory.EnumerateFiles(Path.Combine(root, folder), "*.cs", SearchOption.AllDirectories))
            .Where(file => !Path.GetRelativePath(root, file).Replace('\\', '/').Split('/').Any(part => part is "bin" or "obj"))
            .ToList();
        AssertReaches(files.Select(file => Path.GetRelativePath(root, file).Replace('\\', '/')));
        return files;
    }

    /// <summary>True for a repository-relative path (forward slashes) under one of <see cref="Folders"/>.</summary>
    public static bool Holds(string repoRelativePath) =>
        Folders.Any(folder => repoRelativePath.StartsWith(folder + "/", StringComparison.Ordinal));

    /// <summary>The scan's files (repository-relative, forward slashes) include <see cref="Witness"/>.</summary>
    public static void AssertReaches(IEnumerable<string> repoRelativePaths) =>
        Assert.True(repoRelativePaths.Contains(Witness, StringComparer.Ordinal),
            $"the product-source scan does not reach {Witness}: it would pass without reading SecretLocator/");
}
