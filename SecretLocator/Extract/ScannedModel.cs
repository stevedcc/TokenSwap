using System.Text.Json;

namespace TswapCore.Extract;

// Brief T72 (#171, tswap extract), D2: what YamlScalarReader and JsonScalarReader return. Public because T72b's command
// lives in TswapCli, and TswapCore's internals are visible to TswapTests only; the YAML layer in TswapCore/Yaml stays
// internal. No type here holds an exception, a message or a byte buffer, and each ToString() prints positions and kinds
// only, never a value, a comment's text, a pair name, a tag, an anchor or a key's text, so a failing assertion can't
// print one.

/// <summary>Where a scalar sits in its file (D3's table; JSON scalars are all <see cref="Json"/>).</summary>
public enum ScalarPosition { KeyLine, Properties, OwnLine, SequenceEntry, Flow, DocumentRoot, Json, EnvEntry }

/// <summary>
/// Brief B5c (#557 finding 3), D3: where a split Compose list entry's value part lies in the file's text, and where a
/// marker would be inserted (null when the entry can't be rewritten). Offsets only.
/// </summary>
public sealed record EnvEntrySpan(int ValueStart, int ValueEnd, int? InsertAt)
{
    public override string ToString() => $"EnvEntrySpan([{ValueStart},{ValueEnd}) insert at {InsertAt?.ToString() ?? "none"})";
}

/// <summary>
/// YamlDotNet's ScalarStyle mapped to tswap's own enum, so no YamlDotNet type is on TswapCore's public surface. Mapped by
/// name, never by number (YamlDotNet's enum starts with Any): Plain, SingleQuoted, DoubleQuoted, Literal and Folded to
/// the same names; Any and ForcePlain to Plain (the 18.1.0 parser emits neither; pinned by a direct test). Null for JSON.
/// </summary>
public enum ScannedStyle { Plain, SingleQuoted, DoubleQuoted, Literal, Folded }

/// <summary>
/// One step of a key path, exactly one kind: <see cref="Text"/> (a scalar key), <see cref="Index"/> (a sequence
/// index), or one of <see cref="Complex"/>, <see cref="Alias"/>, <see cref="Undecodable"/> with both null.
/// </summary>
public readonly record struct KeySegment(string? Text, int? Index, bool Complex = false, bool Alias = false, bool Undecodable = false)
{
    /// <summary>The segment's kind only (an index is a position, so it is printed); never a key's text.</summary>
    public override string ToString() =>
        Text is not null ? "KeySegment(text)"
        : Index is { } i ? $"KeySegment(index {i})"
        : Complex ? "KeySegment(complex)"
        : Alias ? "KeySegment(alias)"
        : Undecodable ? "KeySegment(undecodable)"
        : "KeySegment(none)";
}

/// <summary>
/// A key path shared between scalars: each node points at its parent, so memory grows with the number of keys, not
/// keys times depth.
/// </summary>
public sealed class KeyPath
{
    private KeyPath(KeyPath? parent, KeySegment? segment, int depth)
    {
        Parent = parent;
        Segment = segment;
        Depth = depth;
    }

    public static KeyPath Root { get; } = new(null, null, 0);

    public KeyPath? Parent { get; }

    /// <summary>Null only for <see cref="Root"/>.</summary>
    public KeySegment? Segment { get; }

    /// <summary>The number of segments (0 for <see cref="Root"/>).</summary>
    internal int Depth { get; }

    public KeyPath Append(KeySegment segment) => new(this, segment, Depth + 1);

    /// <summary>The segments, root first, made on demand.</summary>
    public IReadOnlyList<KeySegment> Segments()
    {
        var segments = new KeySegment[Depth];
        var i = Depth;
        for (var node = this; node.Segment is { } segment; node = node.Parent!) segments[--i] = segment;
        return segments;
    }

    /// <summary>The segments' kinds only, never a key's text.</summary>
    public override string ToString() => $"KeyPath[{string.Join(", ", Segments())}]";
}

/// <summary>
/// One scalar of a read file. Start/End: YAML, UTF-16 code units in the decoded text (BOM included); JSON, bytes of the
/// input (BOM included), or UTF-16 code units of the text when <see cref="SecretScan"/> was given one. Line and Column are 1-based; Column counts UTF-16 code units and never the BOM.
/// </summary>
public sealed record ScannedScalar(int Start, int End, int Line, int Column, int Document, KeyPath Path, bool IsKey,
    string? Value, bool Empty, ScannedStyle? Style, string? Tag, string? Anchor, ScalarPosition Position,
    bool DuplicateKey, string? PairName, JsonTokenType? JsonType)
{
    /// <summary>Brief B5c D3: set on a Compose list entry split into its name and value (<see cref="EnvEntries"/>).</summary>
    public EnvEntrySpan? Env { get; init; }

    /// <summary>Positions and kinds only: no value, pair name, tag, anchor or key text.</summary>
    public override string ToString() =>
        $"ScannedScalar([{Start},{End}) line {Line} column {Column}, document {Document}, {Position}, " +
        $"{(IsKey ? "key" : "value")}, depth {Path.Depth}, style {Style?.ToString() ?? "none"}, " +
        $"json {JsonType?.ToString() ?? "none"}, empty {Empty}, null value {Value is null}, duplicate {DuplicateKey}, " +
        $"tag {Tag is not null}, anchor {Anchor is not null}, pair name {PairName is not null}, env {Env is not null})";
}

/// <summary>One comment: its span (from the <c>#</c>, <c>//</c> or <c>/*</c>), its 1-based line and column, and the library's own text.</summary>
public sealed record ScannedComment(int Start, int End, int Line, int Column, string Text)
{
    /// <summary>Positions only, never the comment's text.</summary>
    public override string ToString() => $"ScannedComment([{Start},{End}) line {Line} column {Column})";
}

/// <summary>Why the input couldn't be read: "parse-error", "too-deep" or "internal-error"; Line/Column only when known.</summary>
public sealed record ReadFailure(string Reason, int? Line, int? Column)
{
    /// <summary>
    /// Prints the reason only when it is one of the three known ones, so a failing assertion can't print a message a
    /// regression put there (the reader's own reasons are constants; a parser message could hold the input).
    /// </summary>
    public override string ToString() =>
        $"ReadFailure({(Reason is FailureReasons.ParseError or FailureReasons.TooDeep or FailureReasons.InternalError ? Reason : "unknown reason")}, " +
        $"line {Line?.ToString() ?? "none"}, column {Column?.ToString() ?? "none"})";
}

/// <summary>The three <see cref="ReadFailure.Reason"/>s (kept off ReadFailure, whose only string is its Reason).</summary>
internal static class FailureReasons
{
    public const string ParseError = "parse-error";
    public const string TooDeep = "too-deep";
    public const string InternalError = "internal-error";
}

/// <summary>Either Failure is null and the read completed over the whole input, or Failure is set and both lists are empty.</summary>
public sealed record ReadResult(IReadOnlyList<ScannedScalar> Scalars, IReadOnlyList<ScannedComment> Comments, ReadFailure? Failure)
{
    internal static ReadResult Failed(string reason, int? line = null, int? column = null) =>
        new([], [], new ReadFailure(reason, line, column));
}
