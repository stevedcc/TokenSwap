using YamlDotNet.Core;
using YTokens = YamlDotNet.Core.Tokens;

namespace SecretLocator.Yaml;

// Brief T72 (#171): the shared YAML layer that the extract readers, the marker fill (T73) and tocomment on the parser
// (B7) read through. YamlDotNet's low-level Scanner and Parser only; its serialiser is never used
// (TswapTests/Build/YamlDotNetUsageTests.cs).

/// <summary>
/// The kind of a recorded scanner token. <see cref="Comment"/> stays last but is reserved and never produced (A2):
/// <see cref="YamlSource.Open"/> parses with comments off, and comments come from <see cref="YamlSource.ScanComments"/>.
/// </summary>
internal enum YamlTokenKind { Scalar, Key, Value, BlockEntry, FlowEntry, Anchor, Tag, Alias, Other, Comment }

/// <summary>One scanner token: Start/End in UTF-16 code units of the text the Scanner read; Line/Column of Start, 1-based.</summary>
internal readonly record struct YamlTokenSpan(YamlTokenKind Kind, int Start, int End, int Line, int Column);

/// <summary>
/// An <see cref="IScanner"/> decorator: delegates every member to <paramref name="inner"/>; records each token once,
/// the first time <see cref="Current"/> returns it (reference identity), in scan order. It only ever runs under the
/// Parser (<see cref="YamlSource.Open"/> makes it); nothing iterates it on its own.
/// </summary>
internal sealed class SpanRecordingScanner(IScanner inner) : IScanner
{
    private readonly List<YamlTokenSpan> tokens = [];
    // End index -> the index in tokens of the first Scalar token with that End (TryFindScalar in linear time overall).
    private readonly Dictionary<int, int> scalarByEnd = [];
    private YTokens.Token? lastRecorded;

    public IReadOnlyList<YamlTokenSpan> Tokens => tokens;

    public Mark CurrentPosition => inner.CurrentPosition;

    public YTokens.Token? Current
    {
        get
        {
            var current = inner.Current;
            // A token stays Current until it is consumed and never comes back, so comparing with the last one
            // recorded is reference identity over the whole scan.
            if (current is not null && !ReferenceEquals(current, lastRecorded))
            {
                Record(current);
                lastRecorded = current;
            }
            return current;
        }
    }

    public bool MoveNext() => inner.MoveNext();

    public bool MoveNextWithoutConsuming() => inner.MoveNextWithoutConsuming();

    public void ConsumeCurrent() => inner.ConsumeCurrent();

    /// <summary>
    /// The index in <see cref="Tokens"/> of the Scalar token whose End equals <paramref name="endIndex"/> and whose
    /// Start is not before <paramref name="startIndex"/> (a scalar event's End.Index and Start.Index); false when there
    /// is none (an empty scalar). If two Scalar tokens ever shared an End, the first is taken.
    /// </summary>
    public bool TryFindScalar(long startIndex, long endIndex, out int tokenIndex)
    {
        if (endIndex is >= int.MinValue and <= int.MaxValue
            && scalarByEnd.TryGetValue((int)endIndex, out var index) && tokens[index].Start >= startIndex)
        {
            tokenIndex = index;
            return true;
        }
        tokenIndex = -1;
        return false;
    }

    /// <summary>The last Anchor or Tag token inside [start, end), a scalar event's span.</summary>
    public YamlTokenSpan? LastProperty(long start, long end)
    {
        for (var i = tokens.Count - 1; i >= 0; i--)
        {
            var t = tokens[i];
            if (t.Start < start) break;
            if (t.Kind is YamlTokenKind.Anchor or YamlTokenKind.Tag && t.End <= end) return t;
        }
        return null;
    }

    private void Record(YTokens.Token token)
    {
        var kind = token switch
        {
            YTokens.Scalar => YamlTokenKind.Scalar,
            YTokens.Key => YamlTokenKind.Key,
            YTokens.Value => YamlTokenKind.Value,
            YTokens.BlockEntry => YamlTokenKind.BlockEntry,
            YTokens.FlowEntry => YamlTokenKind.FlowEntry,
            YTokens.Anchor => YamlTokenKind.Anchor,
            YTokens.Tag => YamlTokenKind.Tag,
            YTokens.AnchorAlias => YamlTokenKind.Alias,
            YTokens.Comment => YamlTokenKind.Comment,
            _ => YamlTokenKind.Other,
        };
        // Checked: an overflow here happens under the Parser's call, so the reader reports it as a parse error.
        var span = new YamlTokenSpan(kind, checked((int)token.Start.Index), checked((int)token.End.Index),
            checked((int)token.Start.Line), checked((int)token.Start.Column));
        if (kind == YamlTokenKind.Scalar) scalarByEnd.TryAdd(span.End, tokens.Count);
        tokens.Add(span);
    }
}
