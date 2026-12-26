using System.Text.RegularExpressions;

namespace SecretLocator.Tests;

/// <summary>
/// A host with references of its own, for the tests that need one: a comment <c># app: name</c>, or a whole JSON string
/// <c># app: name:json</c>.
/// </summary>
internal sealed class SampleHost : HostReferences
{
    private static readonly Regex Json = new(@"\A#\s*app\s*:\s*[A-Za-z0-9_-]{1,64}:json\s*\z", RegexOptions.CultureInvariant);
    private static readonly Regex Line = new(@"#\s*app\s*:", RegexOptions.CultureInvariant);
    private static readonly Regex Comment = new(@"\A\s*app\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?::[a-z0-9]+)*", RegexOptions.CultureInvariant);

    /// <summary>The built-in rules with this host's references.</summary>
    public static DetectionRules Rules { get; } = DetectionRules.BuiltIn with { References = new SampleHost() };

    public override bool IsWholeJsonString(string value) => Json.IsMatch(value);

    public override bool IsOnLine(ReadOnlySpan<char> line) => Line.IsMatch(line);

    public override HostReferencePrefix? AtCommentStart(string comment) =>
        Comment.Match(comment) is { Success: true } m ? new(m.Groups["name"].Index, m.Groups["name"].Length, m.Length) : null;
}
