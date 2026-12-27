using Xunit;

namespace SecretLocator.Tests;

/// <summary>The classes that set a static seam (<c>YamlSource.CommentScannerForTests</c>) or need to run alone.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class StaticSeamCollection
{
    public const string Name = "Static test seams";
}
