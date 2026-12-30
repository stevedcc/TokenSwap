using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using TswapCore.Fingerprints;
using TswapCore.Markers;

namespace TswapCore;

public sealed partial class SecretMatcher
{
    /// <summary>
    /// #500: <c>tocomment</c> for a JSON-family file. Every JSON string value that is, once decoded, exactly a stored value
    /// becomes <c>"# tswap: NAME:json"</c>, the marker <see cref="JsonMarkerFill"/> fills; nothing else of the text changes,
    /// its line ends included. Every other occurrence <c>redact</c> would label (a property name, part of a longer string,
    /// a number, a comment, an encoded form) stays and is reported once per line and token.
    /// <para>
    /// Fails closed: a text the fill can't read as one JSON text is refused, and so is one the fill would refuse with the
    /// new markers in it (other marker-shaped text). The result is filled and compared with the original before it is
    /// returned. The refusals hold no value.
    /// </para>
    /// </summary>
    public ToCommentReport ToCommentJsonReport(string content, string fileName)
    {
        var file = Validation.Printable(Path.GetFileName(fileName));
        var strings = JsonMarkerFill.ReadStrings(content, out var problem)
                      ?? throw new TswapException(
                          $"{file} can't be read as one JSON text ({problem}), so 'apply' and 'run' couldn't fill a marker in it. File unchanged.");

        // The whole string values, and the text with their markers.
        List<(int Start, int End, string Token)> converted = [];
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var rewritten = new StringBuilder(content.Length);
        HashSet<int> markerStarts = [];
        var from = 0;
        foreach (var (start, end, isKey, value) in strings)
        {
            if (isKey || string.IsNullOrEmpty(value) || WholeValueToken(value, discarded: false, exact: true) is not { } token)
                continue;
            converted.Add((start, end, token));
            values.TryAdd(token, value);
            rewritten.Append(content, from, start - from);
            markerStarts.Add(rewritten.Length);
            rewritten.Append(JsonMarker(token));
            from = end;
        }
        rewritten.Append(content, from, content.Length - from);
        var result = rewritten.ToString();
        IReadOnlyList<string> names = [.. converted.Select(static c => BaseName(c.Token)).Distinct().Order(StringComparer.Ordinal)];

        // #459: a name no marker can hold is refused by the command, which names it; such a marker can't be tried here.
        var usable = names.All(Validation.HasNameCharacters);
        CheckTheFillTakes(usable ? result : content, file);
        if (converted.Count > 0 && usable)
            CheckItFillsBack(content, result, markerStarts, converted, values, file);

        var starts = PlaintextScan.LineStarts(content);
        return new ToCommentReport(result, JsonDiffs(content, starts, converted), [], JsonLeftovers(content, starts, converted), names);
    }

    private static string JsonMarker(string token) => $"\"# tswap: {token}:json\"";

    /// <summary>Refuses a text with marker-shaped text the fill refuses, whether or not it holds a stored value.</summary>
    private void CheckTheFillTakes(string text, string file)
    {
        try
        {
            JsonMarkerFill.CheckMarkers(text);
        }
        catch (TswapException ex)
        {
            // It quotes the marker-shaped text, which can hold a stored value (one pasted where a name belongs).
            throw new TswapException(
                $"'apply' and 'run' refuse to fill {file} as it is, so a marker in it would be no use. File unchanged. Their reason: {Redact(ex.Message)}");
        }
    }

    private static void CheckItFillsBack(string content, string result, HashSet<int> markerStarts,
        List<(int Start, int End, string Token)> converted, Dictionary<string, string> values, string file)
    {
        string filled;
        try
        {
            filled = JsonMarkerFill.FillInserted(result, markerStarts, new FileValues(values));
        }
        catch (TswapException)
        {
            filled = "";
        }
        var targets = converted.Select(c => new JsonFillTarget(c.Start, c.End,
            $"\"{JsonEncodedText.Encode(values[c.Token], JavaScriptEncoder.UnsafeRelaxedJsonEscaping).Value}\"", Plain: false, values[c.Token])).ToList();
        if (JsonMarkerFill.Verify(content, filled, targets) >= 0)
            throw new TswapException($"The markers tocomment would write in {file} don't fill back to the same JSON. File unchanged.");
    }

    /// <summary>One change per line (a JSON string never holds a raw line break), the replaced values already labelled.</summary>
    private static List<LineDiff> JsonDiffs(string content, List<int> starts, List<(int Start, int End, string Token)> converted)
    {
        List<LineDiff> diffs = [];
        foreach (var line in converted.GroupBy(c => LineIndex(starts, c.Start)))
        {
            var end = line.Key + 1 < starts.Count ? starts[line.Key + 1] : content.Length;
            while (end > starts[line.Key] && content[end - 1] is '\r' or '\n')
                end--;
            var (before, after) = (new StringBuilder(), new StringBuilder());
            var from = starts[line.Key];
            foreach (var (start, stop, token) in line)
            {
                before.Append(content, from, start - from).Append($"\"{RedactProcessor.Label(token, VariantKind.Plain)}\"");
                after.Append(content, from, start - from).Append(JsonMarker(token));
                from = stop;
            }
            before.Append(content, from, end - from);
            after.Append(content, from, end - from);
            diffs.Add(new LineDiff(line.Key + 1, before.ToString(), after.ToString()));
        }
        return diffs;
    }

    private List<SkippedValue> JsonLeftovers(string content, List<int> starts, List<(int Start, int End, string Token)> converted)
    {
        HashSet<SkippedValue> skipped = [];
        var next = 0;
        foreach (var span in Matches(content))
        {
            while (next < converted.Count && converted[next].End <= span.Start)
                next++;
            if (next < converted.Count && converted[next].Start <= span.Start && span.End <= converted[next].End)
                continue;
            skipped.Add(new SkippedValue(LineIndex(starts, span.Start) + 1, LineIndex(starts, span.End - 1) + 1, span.Token,
                IsDiscarded(span.Token) ? SkippedReason.SetAside : SkippedReason.NotWholeJsonString));
        }
        return [.. skipped.OrderBy(static s => s.FirstLine).ThenBy(static s => s.LastLine).ThenBy(static s => s.Token, StringComparer.Ordinal)];
    }

    /// <summary>The replaced values as the file holds them, by token: what <see cref="CheckItFillsBack"/> fills with.</summary>
    private sealed class FileValues(Dictionary<string, string> values) : ISecretLookup
    {
        public bool Contains(string name) => true;

        public bool HasPreviousValue(string name) => true;

        public bool IsBurnedToken(string token) => false;

        public string ResolveToken(string token, string? where = null) => values[token];

        public void ThrowIfUnreadable(string name)
        {
        }
    }
}
