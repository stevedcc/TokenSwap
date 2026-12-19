namespace TswapTests;

/// <summary>Counting a text in a command's output.</summary>
internal static class TextCount
{
    /// <summary>
    /// How many times <paramref name="part"/> is in <paramref name="text"/>: ordinal, from the left, an occurrence
    /// starting only after the one before it has ended (so <c>aa</c> is once in <c>aaa</c>). An empty
    /// <paramref name="part"/> counts 0.
    /// </summary>
    public static int Count(string text, string part) => text.Split(part).Length - 1;
}
