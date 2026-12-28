using System.Text.RegularExpressions;
using TswapCore.Markers;

namespace TswapCore;

public static class Check
{
    /// <summary>
    /// One marker. Brief T20 (#315): <paramref name="UnderSecretData"/> when the marker line is inside a
    /// <c>data:</c> mapping of a document with <c>kind: Secret</c> (base64 expected; the marker writes the
    /// raw value). Brief T73 (D8): <paramref name="Tail"/> is the marker's tail as written; <paramref name="SecretName"/>
    /// the name plus suffix (for an accepted tail) or the name part; <paramref name="Words"/> its marker words, if any;
    /// <paramref name="Problem"/>, when set, why it is a bad marker (decided before any vault lookup).
    /// </summary>
    public record MarkerRef(string FilePath, int LineNumber, string SecretName, bool UnderSecretData = false, string Tail = "",
        IReadOnlyList<string>? Words = null, string? Problem = null)
    {
        /// <summary>What check prints for the marker: its tail, printable ASCII only; empty for a bad marker, whose text can
        /// hold a stored value (#523).</summary>
        public string Shown => Problem is not null ? "" : Validation.Printable(Tail.Length > 0 ? Tail : SecretName);
    }

    internal const string FieldProblem = "Fields aren't substituted.";
    internal const string JsonNeedsWord = "A JSON file's marker carries ':json'.";
    internal const string JsonWordElsewhere = "':json' marks a JSON file's marker.";
    internal const string NotJson = "The file isn't valid JSON, so its markers can't be filled.";

    /// <summary>
    /// Scan a single file for <c># tswap: &lt;name&gt;</c> markers.
    /// Returns one entry per marker found, with line number.
    /// Optional whitespace is permitted before and after the colon,
    /// so both <c># tswap: name</c> and <c># tswap : name</c> are recognised.
    /// Binary files and files that cannot be read are silently skipped (empty list returned).
    /// </summary>
    public static List<MarkerRef> ScanFile(string filePath)
    {
        List<MarkerRef> results = [];
        string[] lines;
        try
        {
            lines = File.ReadAllLines(filePath);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Skip unreadable or binary files
            return results;
        }

        return ScanLines(filePath, lines);
    }

    /// <summary>
    /// Brief B6 (#171): <see cref="ScanFile"/>'s marker rules over text already read (<c>check --plaintext</c> reads each
    /// file once). The text is split as <see cref="File.ReadAllLines(string)"/> splits it.
    /// </summary>
    public static List<MarkerRef> ScanContent(string filePath, string content) => ScanLines(filePath, SplitLines(content));

    /// <summary>
    /// Splits as <see cref="StreamReader.ReadLine"/> does: on <c>\r\n</c>, <c>\n</c> and a lone <c>\r</c>; a final line
    /// without a break is kept, a break at the end adds no empty line, and empty text gives no lines.
    /// </summary>
    private static string[] SplitLines(string content)
    {
        List<string> lines = [];
        var start = 0;
        for (var i = 0; i < content.Length; i++)
        {
            var c = content[i];
            if (c is not ('\r' or '\n'))
                continue;
            lines.Add(content[start..i]);
            if (c == '\r' && i + 1 < content.Length && content[i + 1] == '\n')
                i++;
            start = i + 1;
        }
        if (start < content.Length)
            lines.Add(content[start..]);
        return [.. lines];
    }

    /// <summary>
    /// Brief B6 (D8): true when a folder part of <paramref name="relativePath"/> (not its file name) is one plain
    /// <c>check</c> skips (<c>.git</c>, <c>bin</c>, <c>obj</c>, <c>node_modules</c>, ignoring case).
    /// </summary>
    public static bool SkipsForMarkers(string relativePath)
    {
        var parts = relativePath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return parts[..^1].Any(ExcludedDirs.Contains);
    }

    /// <summary>ScanFile's marker rules over the lines of one file.</summary>
    private static List<MarkerRef> ScanLines(string filePath, string[] lines)
    {
        List<MarkerRef> results = [];

        // Brief T73 (D8): a JSON-family file holding marker-shaped text is read as the fill reads it (D3).
        var isJson = CommentlessFiles.ByName(filePath)?.Format == "JSON";
        if (isJson && lines.Any(l => MarkerSyntax.MarkerShaped.IsMatch(l)))
            return ScanJson(filePath, string.Join('\n', lines));

        // GLM code review: the Secret-document map is built only once a line has a marker (most
        // files a recursive check scans have none).
        int[]? secretDocuments = null;
        for (int i = 0; i < lines.Length; i++)
        {
            // Brief T73 (D8): every dotted and any-marker match; a dotted match replaces the any-match at its index.
            var dotted = MarkerSyntax.DottedMarker.Matches(lines[i]).ToDictionary(m => m.Index);
            var any = MarkerSyntax.AnyMarker.Matches(lines[i]).Where(m => !dotted.ContainsKey(m.Index));
            var matches = dotted.Values.Concat(any).OrderBy(m => m.Index).ToList();
            if (matches.Count == 0)
                continue;
            secretDocuments ??= SecretDocumentStarts(lines);
            var underSecretData = IsUnderSecretData(lines, i, secretDocuments);
            foreach (var match in matches)
                results.Add(dotted.ContainsKey(match.Index)
                    ? Dotted(filePath, i + 1, match, underSecretData)
                    : Judge(filePath, i + 1, match.Groups[1].Value, isJson, underSecretData));
        }

        return results;
    }

    private static MarkerRef Dotted(string filePath, int line, Match dotted, bool underSecretData) =>
        new(filePath, line, dotted.Groups[1].Value, underSecretData, $"{dotted.Groups[1].Value}.{dotted.Groups[2].Value}",
            Problem: FieldProblem);

    /// <summary>A tail by the grammar (D1) and the file rules (D8): JSON files need ':json', other files refuse it.</summary>
    private static MarkerRef Judge(string filePath, int line, string tail, bool isJson, bool underSecretData)
    {
        var parsed = MarkerSyntax.Parse(tail, out var problem);
        if (parsed is null)
            return new MarkerRef(filePath, line, tail.Split(':')[0], underSecretData, tail, Problem: problem);
        var json = parsed.Words.Contains("json");
        var words = parsed.Words.Count > 0 ? parsed.Words : null;
        // A wordless tail equals SecretName; Tail is left empty for it, so such a marker is the MarkerRef it was before
        // (Shown prints SecretName).
        var fileProblem = isJson && !json ? JsonNeedsWord : !isJson && json ? JsonWordElsewhere : null;
        return new MarkerRef(filePath, line, parsed.Token, underSecretData, tail == parsed.Token && fileProblem is null ? "" : tail,
            words, fileProblem);
    }

    /// <summary>D8: a JSON file's markers, from its string tokens (never its lines), as the fill's JSON path reads them.</summary>
    private static List<MarkerRef> ScanJson(string filePath, string content)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(content);
        SecretLocator.ReadResult read;
        try
        {
            read = SecretLocator.JsonScalarReader.Read(bytes);
        }
        finally
        {
            Array.Clear(bytes);
        }
        if (read.Failure is { } failure)
            return [new MarkerRef(filePath, failure.Line ?? 0, "", Problem: NotJson)];

        List<MarkerRef> results = [];
        foreach (var scalar in read.Scalars.OrderBy(s => s.Start))
        {
            if (scalar.Value is not { } value || MarkerSyntax.MarkerShaped.Match(value) is not { Success: true, Index: 0 })
                continue;
            if (MarkerSyntax.DottedMarker.Match(value) is { Success: true, Index: 0 } dotted)
                results.Add(Dotted(filePath, scalar.Line, dotted, false));
            else if (MarkerSyntax.AnyMarker.Match(value) is { Success: true, Index: 0 } any)
                results.Add(Judge(filePath, scalar.Line, any.Groups[1].Value, isJson: true, underSecretData: false));
            else
                results.Add(new MarkerRef(filePath, scalar.Line, "", false, MarkerFill.JsonTailWithoutName(value),
                    Problem: MarkerSyntax.UnknownPartReason));
        }
        return results;
    }

    // Brief T20 (#315): a document split, a Secret's kind line, a 'data:' key line, a comment-only line.
    private static readonly Regex DocumentSplit = new(@"^---\s*(#.*)?$");
    private static readonly Regex SecretKind = new(@"^kind:\s*Secret\s*(#.*)?$");
    private static readonly Regex DataKey = new(@"^\s*data:\s*(#.*)?$");
    private static readonly Regex CommentOnly = new(@"^\s*#");

    /// <summary>
    /// For each line, the index of the first line of its document (documents split on <c>---</c>) when
    /// that document has a <c>kind: Secret</c> line, else -1.
    /// </summary>
    private static int[] SecretDocumentStarts(string[] lines)
    {
        var starts = new int[lines.Length];
        var start = 0;
        while (start < lines.Length)
        {
            var end = start;
            while (end < lines.Length && (end == start || !DocumentSplit.IsMatch(lines[end])))
                end++;
            var isSecret = false;
            for (var j = start; j < end && !isSecret; j++)
                isSecret = SecretKind.IsMatch(lines[j]);
            for (var j = start; j < end; j++)
                starts[j] = isSecret ? start : -1;
            start = end;
        }
        return starts;
    }

    /// <summary>
    /// Brief T20: true when line <paramref name="index"/> is in a Secret document and, walking back over
    /// blank and comment-only lines, the nearest preceding line indented less is <c>data:</c>.
    /// </summary>
    private static bool IsUnderSecretData(string[] lines, int index, int[] secretDocuments)
    {
        var documentStart = secretDocuments[index];
        if (documentStart < 0)
            return false;
        var indent = Indentation.LeadingWhitespace(lines[index]);
        for (var j = index - 1; j >= documentStart; j--)
        {
            var line = lines[j];
            if (string.IsNullOrWhiteSpace(line) || CommentOnly.IsMatch(line))
                continue;
            if (Indentation.LeadingWhitespace(line) < indent)
                return DataKey.IsMatch(line);
        }
        return false;
    }

    private static readonly HashSet<string> ExcludedDirs = new(StringComparer.OrdinalIgnoreCase)
        { ".git", "bin", "obj", "node_modules" };

    /// <summary>
    /// Scan a file or directory (recursively) for <c># tswap: &lt;name&gt;</c> markers.
    /// Skips <c>.git</c>, <c>bin</c>, <c>obj</c>, and <c>node_modules</c> directories.
    /// Throws if path does not exist.
    /// </summary>
    public static List<MarkerRef> ScanPath(string path)
    {
        if (File.Exists(path))
            return ScanFile(path);

        if (Directory.Exists(path))
        {
            List<MarkerRef> results = [];
            foreach (var file in EnumerateFiles(path))
                results.AddRange(ScanFile(file));
            return results;
        }

        throw new Exception($"Path not found: {Validation.TerminalSafeLine(path)}");
    }

    private static IEnumerable<string> EnumerateFiles(string root)
    {
        foreach (var file in Directory.EnumerateFiles(root))
            yield return file;

        foreach (var dir in Directory.EnumerateDirectories(root))
        {
            if (ExcludedDirs.Contains(Path.GetFileName(dir)))
                continue;
            foreach (var file in EnumerateFiles(dir))
                yield return file;
        }
    }

    /// <summary>A marker's status. Brief T20: <see cref="DataNotBase64"/> is a marker under <c>data:</c> in a Secret (a warning).</summary>
    public enum SecretStatus { Ok, Burned, Missing, DataNotBase64, BadMarker }

    public record CheckResult(MarkerRef Marker, SecretStatus Status);

    /// <summary>
    /// Check each marker reference against the vault (a loaded <see cref="SecretsDb"/>, or a
    /// <see cref="VaultView"/> that decrypts no value for it).
    /// </summary>
    public static List<CheckResult> CheckMarkers(List<MarkerRef> markers, ISecretLookup db)
    {
        return markers.Select(marker =>
        {
            // Brief T73 (D8): a bad marker is decided before any vault lookup.
            if (marker.Problem is not null)
                return new CheckResult(marker, SecretStatus.BadMarker);
            var previous = marker.SecretName.EndsWith(SecretsDb.PreviousSuffix, StringComparison.Ordinal);
            // Brief T58: a ':totp' marker is checked from metadata like a plain one; the seed itself isn't tested.
            // Brief T60 (#312): a ':discarded' marker is Missing when the secret is, or when it holds no value a merge set
            // aside (from metadata; a newer-format lineage, which this build can't list, holds none it can use).
            var discarded = marker.SecretName.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal);
            var name = previous ? marker.SecretName[..^SecretsDb.PreviousSuffix.Length]
                : marker.SecretName.EndsWith(SecretsDb.TotpSuffix, StringComparison.Ordinal) ? marker.SecretName[..^SecretsDb.TotpSuffix.Length]
                : discarded ? marker.SecretName[..^SecretsDb.DiscardedSuffix.Length]
                : marker.SecretName;
            if (!db.Contains(name))
            {
                db.ThrowIfUnreadable(name);
                return new CheckResult(marker, SecretStatus.Missing);
            }
            if (previous && !db.HasPreviousValue(name))
                return new CheckResult(marker, SecretStatus.Missing);
            if (discarded && !db.HasDiscardedValue(name))
                return new CheckResult(marker, SecretStatus.Missing);
            // Brief T20 (#315): missing > data-not-base64 > burned > ok.
            if (marker.UnderSecretData)
                return new CheckResult(marker, SecretStatus.DataNotBase64);
            if (previous)
                return new CheckResult(marker, SecretStatus.Ok);
            // Brief T60 (MiMo r15 M2): the whole token for ':discarded' (the entry's burn, not the current value's).
            return new CheckResult(marker, db.IsBurnedToken(discarded ? marker.SecretName : name) ? SecretStatus.Burned : SecretStatus.Ok);
        }).ToList();
    }
}
