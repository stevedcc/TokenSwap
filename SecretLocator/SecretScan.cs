using System.Security.Cryptography;
using System.Text;
using System.Text.Unicode;

namespace SecretLocator;

/// <summary>One scalar (a key or a value) of a judged text.</summary>
/// <param name="Scalar">The scalar; a Compose list entry <c>NAME=value</c> as its mapping form (<see cref="ScannedScalar.Env"/> set).</param>
/// <param name="Context">What a value scalar was judged with; null for a key.</param>
/// <param name="Judgement">Its first judgement.</param>
/// <param name="Duplicate">1-based: which of the scalars with this key path in this document it is.</param>
public sealed record LocatedScalar(ScannedScalar Scalar, ScalarContext? Context, Judgement Judgement, int Duplicate)
{
    /// <summary>
    /// The secret values inside a literal or folded block that reads as configuration, and their decoded copies: for a
    /// report's redaction only, never items of their own.
    /// </summary>
    public IReadOnlyList<InnerText> InnerTexts { get; init; } = [];

    public override string ToString() => $"LocatedScalar({Scalar}, {Judgement}, duplicate {Duplicate}, {InnerTexts.Count} inner texts)";
}

/// <summary>
/// One inner text of an embedded block. <see cref="Short"/>: every inner value it is a copy of is short or numeric once
/// unwrapped (<see cref="ShortValues.IsShortOrNumeric"/>), so it doesn't hide an ordinary key name.
/// </summary>
public sealed record InnerText(string Text, bool Short)
{
    public override string ToString() => $"InnerText(short {Short})";
}

/// <summary>A suspicious comment of a judged text.</summary>
public sealed record LocatedComment(ScannedComment Comment, CommentJudgement Judgement)
{
    public override string ToString() => $"LocatedComment({Comment}, {Judgement})";
}

/// <summary>
/// A judged text: every scalar in the text's order, whether or not a rule hit it, and the suspicious comments; or
/// <see cref="Failure"/>, with both lists empty.
/// </summary>
public sealed record SecretScanResult(IReadOnlyList<LocatedScalar> Scalars, IReadOnlyList<LocatedComment> Comments, ReadFailure? Failure)
{
    public override string ToString() => $"SecretScanResult({Scalars.Count} scalars, {Comments.Count} comments, {Failure?.ToString() ?? "read"})";
}

/// <summary>
/// The entry point of the detection (stage B of docs/design/2026-12-secretlocator-plan.md, cut B6): judges every scalar, key
/// and comment of one text. It takes a text, a format and rules, never a path. These are first judgements, each made
/// from its own text alone: <see cref="RunScan.JudgeRepeats"/> then judges again every value equal to one the run stores or
/// its host holds. tswap also judges again every setting that holds such a value inside a longer text.
/// </summary>
public static class SecretScan
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>
    /// Reads and judges UTF-8 bytes (a BOM allowed). Bytes that aren't UTF-8 are a <c>parse-error</c>. The positions are the
    /// readers' (<see cref="ScannedScalar"/>): UTF-16 code units of the decoded text for YAML, bytes for JSON. There is no
    /// size limit: the caller decides how much it reads.
    /// </summary>
    public static SecretScanResult Judge(ReadOnlySpan<byte> utf8, InputFormat format, DetectionRules rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        RequireKnown(format);
        if (!Utf8.IsValid(utf8))
            return NotUnicode();
        if (format is InputFormat.Json)
            return Judge(JsonScalarReader.Read(utf8), format, null, rules);
        var text = Encoding.UTF8.GetString(utf8);
        return Judge(YamlScalarReader.Read(text), format, text, rules);
    }

    /// <summary>
    /// Reads and judges a text. The positions index <paramref name="text"/> itself (UTF-16 code units), for JSON too. A JSON
    /// text with half of a surrogate pair has no UTF-8 form and is a <c>parse-error</c>; in YAML such a half is read as it is.
    /// </summary>
    public static SecretScanResult Judge(string text, InputFormat format, DetectionRules rules)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(rules);
        RequireKnown(format);
        if (format is InputFormat.Yaml)
            return Judge(YamlScalarReader.Read(text), format, text, rules);
        byte[] utf8;
        try
        {
            utf8 = StrictUtf8.GetBytes(text);
        }
        catch (EncoderFallbackException)
        {
            return NotUnicode();
        }
        try
        {
            return Judge(InTextPositions(JsonScalarReader.Read(utf8), text), format, null, rules);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    private static void RequireKnown(InputFormat format)
    {
        if (format is not (InputFormat.Yaml or InputFormat.Json))
            throw new ArgumentOutOfRangeException(nameof(format));
    }

    /// <summary>A JSON read's byte positions as positions of the text its bytes were made from.</summary>
    private static ReadResult InTextPositions(ReadResult read, string text)
    {
        if (read.Failure is not null || Ascii.IsValid(text))
            return read;
        var scalars = new TextPosition(text);
        var comments = new TextPosition(text);
        return read with
        {
            Scalars = read.Scalars.Select(s => s with { Start = scalars.Of(s.Start), End = scalars.Of(s.End) }).ToList(),
            Comments = read.Comments.Select(c => c with { Start = comments.Of(c.Start), End = comments.Of(c.End) }).ToList(),
        };
    }

    /// <summary>
    /// Turns byte offsets of a text's UTF-8 form into the text's own, in one pass: the offsets asked for must not go down
    /// (the JSON reader returns its scalars, and its comments, in order and without overlap).
    /// </summary>
    private sealed class TextPosition(string text)
    {
        private int _bytes;
        private int _chars;

        public int Of(int bytes)
        {
            if (bytes < _bytes)
                throw new InvalidOperationException("The offsets go down.");
            while (_bytes < bytes)
            {
                Rune.DecodeFromUtf16(text.AsSpan(_chars), out var rune, out var consumed);
                _bytes += rune.Utf8SequenceLength;
                _chars += consumed;
            }
            return _chars;
        }
    }

    private static SecretScanResult NotUnicode() => new([], [], ReadResult.Failed(FailureReasons.ParseError).Failure);

    /// <summary>
    /// Judges a text the caller read itself (<see cref="YamlScalarReader"/>, <see cref="JsonScalarReader"/>), for one that
    /// needs the read too. The positions are the read's.
    /// </summary>
    /// <param name="yamlText">For YAML the text <paramref name="read"/> is of (required, unless the read failed); null for JSON.</param>
    public static SecretScanResult Judge(ReadResult read, InputFormat format, string? yamlText, DetectionRules rules)
    {
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(rules);
        RequireKnown(format);
        if (format is InputFormat.Json && yamlText is not null)
            throw new ArgumentException("A JSON read has no YAML text.", nameof(yamlText)); // its positions are bytes: read against a text, they judge comments wrongly
        if (read.Failure is { } failure)
            return new SecretScanResult([], [], failure);
        if (format is InputFormat.Yaml)
            ArgumentNullException.ThrowIfNull(yamlText);
        var secrets = Detection.SecretDocuments(read);
        var counts = new Dictionary<(int, string), int>();
        var scalars = new List<LocatedScalar>();
        foreach (var scalar in read.Scalars)
        {
            // Brief B5c (#557 finding 3), D3: a Compose list entry is judged, and its duplicate counted, as its mapping form.
            var context = scalar.IsKey ? null : new ScalarContext(format, secrets.Contains(scalar.Document), yamlText);
            var (judged, judgement) = scalar.IsKey ? (scalar, Detection.JudgeKey(scalar, rules)) : EnvEntries.Judge(scalar, context!, rules);
            var key = (judged.Document, KeyPathText.Canonical(judged.Path) + (judged.IsKey ? ".[key]" : ""));
            var duplicate = counts[key] = counts.GetValueOrDefault(key) + 1;
            // Brief B5c (#557 finding 5), D5: a literal or folded block that reads as configuration with a secret-named key
            // is one suspicious item; its inner values are returned beside it. Brief B6c (#580), item 4: a block a rule
            // already judges (stored, left in place as a block) is read too, and its own judgement doesn't change.
            var inner = (IReadOnlyList<string>)[];
            if (!judged.IsKey && format is InputFormat.Yaml && yamlText is not null
                && judged.Style is ScannedStyle.Literal or ScannedStyle.Folded && EmbeddedConfig.Judge(judged, yamlText, rules) is (true, var values))
            {
                if (judgement.Action is ItemAction.None)
                    judgement = new Judgement(RuleHits.None, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, EmbeddedConfig.Reason, false);
                inner = values;
            }
            scalars.Add(new LocatedScalar(judged, context, judgement, duplicate) { InnerTexts = InnerTextsOf(inner) });
        }
        // Brief B5b (#557), item 8: the file's comments judged together (an own-line PEM header needs a body in its block).
        var comments = read.Comments.Zip(Detection.JudgeComments(read.Comments, yamlText, rules))
            .Where(c => c.Second.Suspicious).Select(c => new LocatedComment(c.First, c.Second)).ToList();
        return new SecretScanResult(scalars, comments, null);
    }

    /// <summary>
    /// Brief B5e (#557) item 1, the owner's decision of 2026-12-14: every inner value and copy, whatever its length, once
    /// each in order. Brief B6d (#580), the owner's decision of 2026-12-23: a text is short when every inner value it is a
    /// copy of is short once unwrapped; a copy of any long inner value is not, whatever its own length.
    /// </summary>
    private static IReadOnlyList<InnerText> InnerTextsOf(IReadOnlyList<string> values)
    {
        if (values.Count == 0)
            return [];
        var texts = new List<string>();
        var longCopies = new HashSet<string>(StringComparer.Ordinal);
        foreach (var value in values)
        {
            var isLong = !ShortValues.IsShortOrNumeric(Unwrapped(value));
            foreach (var text in ValueShapes.Copies(value).Select(c => c.Text).Where(t => t.Length > 0))
            {
                if (!texts.Contains(text, StringComparer.Ordinal))
                    texts.Add(text);
                if (isLong)
                    longCopies.Add(text);
            }
        }
        return [.. texts.Select(t => new InnerText(t, !longCopies.Contains(t)))];
    }

    /// <summary>
    /// Brief B6d (#580): an inner value as its length is judged: surrounding whitespace and line breaks trimmed, then one
    /// pair of matching <c>"</c> or <c>'</c> removed, then trimmed again (<c>"  root  "</c> is <c>root</c>).
    /// </summary>
    private static string Unwrapped(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Length >= 2 && trimmed[0] is '"' or '\'' && trimmed[^1] == trimmed[0])
            trimmed = trimmed[1..^1].Trim();
        return trimmed;
    }
}
