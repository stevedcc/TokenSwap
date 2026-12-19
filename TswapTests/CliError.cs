namespace TswapTests;

/// <summary>The text tswap prints for a refused command, as the tests of its stderr spell it.</summary>
internal static class CliError
{
    /// <summary>The line <c>CliRunner</c> writes to stderr for <paramref name="message"/>: a blank line, the marker, the message, a line break.</summary>
    public static string ErrorLine(string message) => $"\n❌ Error: {message}{Environment.NewLine}";
}
