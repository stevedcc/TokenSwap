using SecretLocator;
using SecretLocator.Yaml;

namespace TswapCore.Markers;

/// <summary>
/// Brief T73 (#171), D5: the marker fill's read of a YAML text (<see cref="YamlStructure.Read"/>), its failures in D4.1's
/// fixed texts. For anything in a text it throws <see cref="TswapException"/> only: no parser message and no exception is ever kept (the input can
/// hold secret values).
/// </summary>
internal static class MarkerYaml
{
    internal const string NotValidText = "The file isn't valid YAML, so its marker words can't be filled; nothing was filled.";
    internal const string TooDeepText = "The file nests deeper than 64 levels; nothing was filled.";
    internal const string IncompleteText =
        "The file's YAML couldn't be read completely, so its marker words can't be filled; nothing was filled.";

    /// <summary>The structure of <paramref name="text"/>, complete, or D4.1's refusal.</summary>
    public static YamlStructure Read(string text)
    {
        var read = YamlStructure.Read(text);
        return read.Failure is { } failure ? throw new TswapException(Refusal(failure)) : read;
    }

    internal static string Refusal(ReadFailure failure) =>
        (failure.Reason, failure.Line, failure.Column) switch
        {
            (FailureReasons.ParseError, { } line, { } column) =>
                $"Line {line}, column {column}: the file isn't valid YAML, so its marker words can't be filled; nothing was filled.",
            (FailureReasons.ParseError, _, _) => NotValidText,
            (FailureReasons.TooDeep, { } line, { } column) =>
                $"Line {line}, column {column}: the file nests deeper than 64 levels; nothing was filled.",
            (FailureReasons.TooDeep, _, _) => TooDeepText,
            _ => IncompleteText,
        };
}
