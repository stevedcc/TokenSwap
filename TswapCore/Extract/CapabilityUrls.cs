namespace TswapCore.Extract;

/// <summary>Brief T72b (#171), D5: rule C. A stub until Task 3: no hit.</summary>
public static class CapabilityUrls
{
    /// <summary>The C columns of a value scalar: trigger 1 or 2, trigger 3 only, or the fallback.</summary>
    public static RuleHits Judge(ScannedScalar s, ScalarContext context) => RuleHits.None;

    /// <summary>A comment's trigger-1 matches (a listed host and its URL), in <paramref name="text"/>.</summary>
    public static IReadOnlyList<(int Start, int End)> CommentMatches(string text) => [];
}
