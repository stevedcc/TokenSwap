using TswapCore.Extract;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YTokens = YamlDotNet.Core.Tokens;

namespace TswapCore.Yaml;

/// <summary>Brief T72 (#171): how every YAML reader in tswap opens a text and reads its comments (D3, A1-A3).</summary>
internal static class YamlSource
{
    /// <summary>The deepest nesting of mappings and sequences read; both reads' depth checks use it.</summary>
    public const int MaxDepth = 64;

    /// <summary>Strips one leading U+FEFF; Offset (0 or 1) is added to every index reported against the original text.</summary>
    public static (string Text, int Offset) WithoutBom(string decoded) =>
        decoded.Length > 0 && decoded[0] == '\uFEFF' ? (decoded[1..], 1) : (decoded, 0);

    /// <summary>
    /// A Parser over a <see cref="SpanRecordingScanner"/> over a Scanner of <paramref name="textWithoutBom"/>, with
    /// comments off. Comments are never parsed: YamlDotNet's Parser (18.1.0 to 18.1.2) fails on valid YAML with them, or drops one
    /// silently (see <see cref="ScanComments"/>). The token spans index <paramref name="textWithoutBom"/>: a consumer
    /// adds <see cref="WithoutBom"/>'s Offset itself.
    /// </summary>
    public static Parser Open(string textWithoutBom, out SpanRecordingScanner scanner)
    {
        scanner = new SpanRecordingScanner(new Scanner(new StringReader(textWithoutBom), skipComments: true));
        return new Parser(scanner);
    }

    /// <summary>A parse-pass exception as a failure: positioned unless both marks are <see cref="Mark.Empty"/> or it isn't a YamlException.</summary>
    public static ReadFailure ParseFailure(Exception ex) =>
        ex is YamlException y && !(y.Start.Equals(Mark.Empty) && y.End.Equals(Mark.Empty))
            ? new ReadFailure(FailureReasons.ParseError, checked((int)y.Start.Line), checked((int)y.Start.Column))
            : new ReadFailure(FailureReasons.ParseError, null, null);

    /// <summary>
    /// The failure at the collection start that nests past <see cref="MaxDepth"/>. An implicit single-pair mapping in a flow
    /// sequence (<c>[a: b]</c>) is built without marks (<see cref="Mark.Empty"/>): its position is unknown, not line 1,
    /// column 1 (PR #516 review, GLM r1 M6).
    /// </summary>
    public static ReadFailure TooDeep(ParsingEvent start) =>
        start.Start.Equals(Mark.Empty) && start.End.Equals(Mark.Empty)
            ? new ReadFailure(FailureReasons.TooDeep, null, null)
            : new ReadFailure(FailureReasons.TooDeep, checked((int)start.Start.Line), checked((int)start.Start.Column));

    /// <summary>
    /// Test seam (Debug and Release alike, like the readers' WalkFaultForTests): when set, <see cref="ScanComments"/>
    /// wraps the scanner it builds with this function. Tests that set it run in StaticSeamCollection and reset it.
    /// </summary>
    internal static Func<IScanner, IScanner>? CommentScannerForTests;

    // WORKAROUND for YamlDotNet/YamlDotNet#1171 (related: #1004, open; #260, closed), YamlDotNet 18.1.0 to 18.1.2. A Parser over a
    // Scanner with skipComments: false throws SemanticErrorException on valid YAML when a comment token is the next
    // token one of three look-aheads reads, bypassing the Parser's comment handling: after a flow sequence's `]`
    // (`q: [x, y] # c`, `q: [x]⏎# c⏎r: x`, `args: ["--port", "80"]  # the port`: brief T72 rows F1-F9), after a
    // scalar with an anchor (`a: &x v # c`), and after a flow-mapping value (`q: {x: y # c⏎}`). Two look-aheads in a
    // row drop a comment silently: `q: {x: &a v # c⏎}⏎` parses with comments on and gives no Comment event. So
    // structure comes from a comments-off parse (Open) and comments from this second pass over the same text, run only
    // after that parse and the caller's walk succeeded. A bare Scanner yields Error tokens without end on malformed
    // input, so this pass stops at the first Error token, at any exception and after 8 × length + 64 moves, and
    // returns null for each: the caller fails the whole read. TswapTests/Yaml/YamlSourceTests.cs'
    // ParserWithComments_StillFails and ParserWithComments_StillDropsAComment are the tripwires for an upstream fix.

    /// <summary>
    /// The comment pass (D3): call only after the first pass over the same text (Open's parse and the caller's walk)
    /// ended without a failure. Never throws. Null means the pass failed (an Error token, an exception, the
    /// 8 × length + 64 move bound, or an end without the StreamEnd token); the caller then fails the whole read. Indices are in <paramref name="textWithoutBom"/>.
    /// </summary>
    public static IReadOnlyList<YamlComment>? ScanComments(string textWithoutBom)
    {
        try
        {
            IScanner scanner = new Scanner(new StringReader(textWithoutBom), skipComments: false);
            if (CommentScannerForTests is { } wrap) scanner = wrap(scanner);
            var bound = 8L * textWithoutBom.Length + 64;
            var comments = new List<YamlComment>();
            var streamEnd = false;
            for (var moves = 0L; ; moves++)
            {
                if (moves >= bound) return null;
                // The pass is complete only when the Scanner's StreamEnd token was seen, not merely when MoveNext
                // returns false (PR #516 review, GLM r1 M1: the end of the input is what YamlDotNet#1158 got wrong).
                if (!scanner.MoveNext()) return streamEnd ? comments : null;
                switch (scanner.Current)
                {
                    case YTokens.StreamEnd:
                        streamEnd = true;
                        break;
                    case YTokens.Error:
                        return null;
                    case YTokens.Comment c:
                        comments.Add(new YamlComment(checked((int)c.Start.Index), checked((int)c.End.Index),
                            checked((int)c.Start.Line), checked((int)c.Start.Column), c.Value, c.IsInline));
                        break;
                }
            }
        }
        catch (Exception)
        {
            // One catch for the whole pass (controller ruling, amendment 1 round 3); no message is kept.
            return null;
        }
    }
}

/// <summary>
/// One comment token: Start/End in UTF-16 code units of the BOM-stripped text scanned; Line/Column 1-based; Text the
/// rest of the line after '#' and the spaces after it; IsInline as YamlDotNet reports it. ToString() prints positions
/// only, never Text.
/// </summary>
internal sealed record YamlComment(int Start, int End, int Line, int Column, string Text, bool IsInline)
{
    public override string ToString() => $"YamlComment([{Start},{End}) line {Line} column {Column}, inline {IsInline})";
}
