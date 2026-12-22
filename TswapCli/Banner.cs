namespace TswapCli;

/// <summary>The boxed banner above a command's opening and closing text.</summary>
internal static class Banner
{
    /// <summary>
    /// Writes a blank line, the box around <paramref name="title"/> (two spaces in, padded to <paramref name="width"/>
    /// columns between the sides) and a blank line. The blank lines are a bare <c>\n</c> on every platform, as the
    /// hand-written banners had them. A title longer than <c>width - 2</c> is refused: it would not fit the box.
    /// </summary>
    public static void Write(TextWriter output, string title, int width = 40)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(title.Length, width - 2); // a longer title would break the box
        var rule = new string('═', width);
        output.WriteLine("\n╔" + rule + "╗");
        output.WriteLine("║  " + title.PadRight(width - 2) + "║");
        output.WriteLine("╚" + rule + "╝\n");
    }
}
