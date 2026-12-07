using System.Text;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D7: the key-path text's form, unredacted: the canonical text duplicates are counted on (the
/// rendered text, <see cref="OutputRedaction.KeyPath"/>, is the same form with D7's output rule applied).
/// </summary>
public static class KeyPathText
{
    private const string Escapes = "\\.#[]~@";

    /// <summary>A key's text with <c>\ . # [ ] ~ @</c> escaped.</summary>
    public static string Escape(string key)
    {
        var builder = new StringBuilder(key.Length);
        foreach (var ch in key)
        {
            if (Escapes.Contains(ch))
                builder.Append('\\');
            builder.Append(ch);
        }
        return builder.ToString();
    }

    /// <summary>The canonical text: segments joined by <c>.</c>, indices <c>[n]</c>, <c>[key]</c>, <c>[complex]</c>, <c>[alias]</c>, <c>(root)</c>.</summary>
    public static string Canonical(KeyPath path)
    {
        var segments = path.Segments();
        if (segments.Count == 0)
            return "(root)";
        var builder = new StringBuilder();
        foreach (var segment in segments)
        {
            if (segment.Index is { } index)
            {
                builder.Append('[').Append(index).Append(']');
                continue;
            }
            if (builder.Length > 0)
                builder.Append('.');
            builder.Append(segment.Text is { } text ? Escape(text) : segment.Complex ? "[complex]" : segment.Alias ? "[alias]" : "[key]");
        }
        return builder.ToString();
    }
}
