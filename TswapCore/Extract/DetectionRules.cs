namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D3-D6 and D9: the rules a judgement applies beyond the built-in lists (<see cref="KeyWords"/>,
/// <see cref="ValueShapes"/>, <see cref="Exclusions"/>): the operator rules file's lists, applied only where D8 and D9
/// allow, and the repository files' <c>key_words</c>. <see cref="ToString"/> prints counts only.
/// </summary>
public sealed record DetectionRules
{
    /// <summary>The built-in rules alone.</summary>
    public static DetectionRules BuiltIn { get; } = new();

    /// <summary>Extra <c>key_words</c> (operator and repository; one word, or a pair with one space).</summary>
    public IReadOnlySet<string> KeyWords { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>The operator's <c>value_prefixes</c>.</summary>
    public IReadOnlyList<string> ValuePrefixes { get; init; } = [];

    /// <summary>The operator's <c>exclude_keys</c>.</summary>
    public IReadOnlySet<string> ExcludeKeys { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>The operator's <c>exclude_paths</c>.</summary>
    public IReadOnlyList<string> ExcludePaths { get; init; } = [];

    /// <summary>These rules with <paramref name="words"/> added to <see cref="KeyWords"/> (a repository file's).</summary>
    public DetectionRules WithKeyWords(IEnumerable<string> words) =>
        this with { KeyWords = new HashSet<string>(KeyWords.Concat(words), StringComparer.Ordinal) };

    public override string ToString() =>
        $"DetectionRules({KeyWords.Count} key words, {ValuePrefixes.Count} prefixes, {ExcludeKeys.Count} exclude keys, {ExcludePaths.Count} exclude paths)";
}
