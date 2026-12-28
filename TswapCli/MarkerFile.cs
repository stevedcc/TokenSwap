using System.Text;

namespace TswapCli;

/// <summary>
/// #527: a text file that <c>apply</c>, <c>run</c>'s <c>{{@file}}</c> or <c>tocomment</c> reads and writes again. Read as
/// <see cref="File.ReadAllText(string)"/> decodes it, with a UTF-8 byte order mark handed back so that the copy keeps it.
/// </summary>
/// <param name="Text">The text, without the byte order mark.</param>
/// <param name="Bom">The UTF-8 byte order mark as text (U+FEFF), or "": put it before the text that is written, as UTF-8.</param>
internal readonly record struct MarkerFile(string Text, string Bom)
{
    public static MarkerFile Read(string path)
    {
        var bytes = File.ReadAllBytes(path);
        using var reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return new(reader.ReadToEnd(), bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? "\uFEFF" : "");
    }

    // A file's text is never printed by accident.
    public override string ToString() => nameof(MarkerFile);
}
