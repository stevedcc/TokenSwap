using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using TswapCore.Extract;

namespace TswapTests.Extract;

/// <summary>One comment the generator planted: its span, line and column, and the reader's expected text.</summary>
internal sealed record PlantedComment(int Start, int End, int Line, int Column, string Text);

/// <summary>
/// One generated file and the one value planted in it. <see cref="Labels"/> name the shape (never a value), for the
/// floors and for failure messages. YAML files are text (<see cref="Yaml"/>, a BOM included when the shape has one);
/// JSON files are bytes. Positions are what the reader must report: YAML in UTF-16 units of the text, JSON in bytes.
/// </summary>
internal sealed record GeneratedFile(
    bool IsYaml, string CaseName, string? Yaml, byte[]? Json,
    int Start, int End, int Line, int Column, string Token, string? Value,
    ScalarPosition Position, ScannedStyle? Style, string Path, int Document, bool Duplicate, string? PairName,
    JsonTokenType? JsonType, IReadOnlyList<PlantedComment> Comments, IReadOnlyList<string> Labels)
{
    public string Shape => string.Join(" ", Labels);
}

/// <summary>
/// Brief T72 Task 4 (#171): one deterministic generator of YAML and JSON files over the input shapes, each file with one
/// planted value at a known span. A reusable helper: T72b's command-level invariant feeds the same files. It plants no
/// faults; failures are pinned per format by the reader tables.
/// </summary>
internal static partial class ReaderShapes
{
    public const string PairNameValue = "DB_PASSWORD";

    // ---- the explicit lists the floors count against ----

    public static readonly string[] YamlStyles = ["plain", "single", "double", "literal", "folded"];
    public static readonly string[] YamlPositions = ["key-line", "explicit-key", "sequence-entry", "own-line", "flow-one-line", "flow-over-lines", "document-root"];
    private static readonly string[] BlockPositions = ["key-line", "explicit-key", "sequence-entry", "own-line", "document-root"];

    /// <summary>The (style, position) pairs: plain, single and double with every position; blocks never in a flow collection.</summary>
    public static readonly string[] YamlPairs =
    [
        .. new[] { "plain", "single", "double" }.SelectMany(s => YamlPositions.Select(p => $"pair={s}/{p}")),
        .. new[] { "literal", "folded" }.SelectMany(s => BlockPositions.Select(p => $"pair={s}/{p}")),
    ];

    /// <summary>Every other YAML dimension's values. "comment=leading" (a comment line before the document's first key)
    /// is the implementer's addition, so a comment before the first scalar is generated too.</summary>
    public static readonly string[] YamlDimensions =
    [
        .. YamlStyles.Select(s => $"style={s}"), .. YamlPositions.Select(p => $"position={p}"),
        "chomp=clip", "chomp=strip", "chomp=keep", "indent=none", "indent=2",
        "props=none", "props=anchor", "props=tag", "props=both", "props=anchored-parent",
        "comment=none", "comment=trailing", "comment=leading",
        "newline=lf", "newline=crlf", "bom=no", "bom=yes", "docs=1", "docs=3",
        "extra=none", "extra=duplicate", "extra=pair", "extra=empty",
    ];

    public static readonly string[] JsonDimensions =
    [
        "position=object-member", "position=nested-member", "position=array-element", "position=root",
        "type=string", "type=number", "spelling=plain", "spelling=uxxxx", "spelling=slash",
        "comment-before=no", "comment-before=yes", "comment-after=no", "comment-after=yes",
        "trailing-comma=no", "trailing-comma=yes", "bom=no", "bom=yes", "newline=lf", "newline=crlf",
        "extra=none", "extra=duplicate", "extra=lone-surrogate", "extra=pair",
    ];

    /// <summary>The values: every corpus case, a 10-digit number, 16 letters and digits, one holding '/', and an empty one.</summary>
    public static readonly IReadOnlyList<(string Name, string Value)> Values =
    [
        .. EvilValues.Cases.Select(c => (c.Name, c.Value)),
        ("ten-digits", "1234567890"), ("letters-digits-16", "aB3dE5fG7hJ9kL1m"), ("slash", "abc/def/ghi-12345"), ("empty", ""),
    ];

    // ---- what each style can write exactly (the brief's generator rules) ----

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_.-]*\z")]
    private static partial Regex PlainValue();

    private static bool IsYamlBreak(char c) => c is '\n' or '\r' or '\u0085' or '\u2028' or '\u2029';

    private static bool CanPlain(string v) => PlainValue().IsMatch(v);

    // U+FEFF is excluded too: YAML's printable set leaves out the byte order mark inside a document.
    private static bool CanSingle(string v) => v.Length > 0 && !v.Any(c => char.IsControl(c) || IsYamlBreak(c) || c == '\uFEFF');

    private static bool CanDouble(string v) => v.Length > 0;

    /// <summary>The lines a block would hold (the final LF removed for clip and keep), or null when no block can write it.</summary>
    private static string[]? BlockLines(string v, string chomp)
    {
        if (v.Length == 0) return null;
        var endsInLf = v.EndsWith('\n');
        if (chomp == "strip" ? endsInLf : !endsInLf || v.EndsWith("\n\n", StringComparison.Ordinal)) return null;
        var body = endsInLf ? v[..^1] : v;
        var lines = body.Split('\n');
        foreach (var line in lines)
            if (line.Length == 0 || line.Trim().Length == 0 || line.Any(c => (char.IsControl(c) && c != '\t') || IsYamlBreak(c) || c == '\uFEFF')
                || line[0] == '\t')
                return null;
        return lines;
    }

    private static string DoubleQuoted(string v)
    {
        var b = new StringBuilder("\"");
        foreach (var c in v)
        {
            b.Append(c switch
            {
                '\\' => "\\\\",
                '"' => "\\\"",
                '\u0085' => "\\N",
                '\u2028' => "\\L",
                '\u2029' => "\\P",
                '\uFEFF' => "\\uFEFF",
                '\u007F' => "\\x7F",
                _ when c < 0x20 || (c >= 0x80 && c <= 0x9F) => $"\\x{(int)c:X2}",
                _ => c.ToString(),
            });
        }
        return b.Append('"').ToString();
    }

    // ---- the writer ----

    private sealed class Writer(string newline)
    {
        private readonly StringBuilder text = new();
        public readonly List<(int Start, int End, string Text)> Comments = [];
        public int TokenStart = -1, TokenEnd = -1;
        public int Length => text.Length;
        public Writer A(string s) { text.Append(s); return this; }
        public Writer Nl() { text.Append(newline); return this; }
        public void Comment(string body, string expectedText)
        {
            Comments.Add((text.Length, text.Length + body.Length, expectedText));
            text.Append(body);
        }
        public override string ToString() => text.ToString();
    }

    private static T Pick<T>(Random r, IReadOnlyList<T> items) => items[r.Next(items.Count)];

    /// <summary>Line (on LF) and UTF-16 column of <paramref name="index"/> in <paramref name="text"/>.</summary>
    private static (int Line, int Column) LineColumn(string text, int index)
    {
        var line = 1;
        var lineStart = 0;
        for (var i = 0; i < index; i++)
            if (text[i] == '\n') { line++; lineStart = i + 1; }
        return (line, index - lineStart + 1);
    }

    // ---- YAML ----

    /// <summary>One YAML file; <paramref name="forced"/> names a value to plant when the shape can write it.</summary>
    public static GeneratedFile Yaml(Random r, (string Name, string Value)? forced = null)
    {
        while (true)
        {
            var file = TryYaml(r, forced);
            if (file is not null) return file;
        }
    }

    private static GeneratedFile? TryYaml(Random r, (string Name, string Value)? forced)
    {
        var style = Pick(r, YamlStyles);
        var isBlock = style is "literal" or "folded";
        var position = Pick(r, isBlock ? BlockPositions : YamlPositions);
        var extra = Pick(r, ["none", "none", "duplicate", "pair", "empty"]);
        if (extra is "duplicate" or "pair" && position is "sequence-entry" or "document-root") extra = "none";
        if (extra == "empty" && (isBlock || position is not ("key-line" or "explicit-key" or "sequence-entry"))) extra = "none";
        if (extra == "empty") style = "plain";
        var props = extra == "empty" ? "none" : Pick(r, ["none", "none", "anchor", "tag", "both", "anchored-parent"]);
        if (props == "anchored-parent" && position == "document-root") props = "none";
        var comment = extra == "empty" ? Pick(r, ["none", "leading"]) : Pick(r, ["none", "trailing", "leading"]);
        if (comment == "leading" && position == "document-root") comment = "none";
        var crlf = r.Next(2) == 1;
        var bom = r.Next(2) == 1;
        var docs = r.Next(3) == 0 ? 3 : 1;
        var document = docs == 3 ? r.Next(1, 4) : 1;
        var chomp = isBlock ? Pick(r, ["clip", "strip", "keep"]) : "";
        if (style == "folded" && chomp == "keep") chomp = Pick(r, ["clip", "keep"]);
        var indent2 = isBlock && position is "key-line" or "explicit-key" && r.Next(2) == 1;

        // The value: forced, or any value this shape can write exactly.
        bool Fits((string Name, string Value) v) => extra == "empty" ? v.Value.Length == 0 : style switch
        {
            "plain" => CanPlain(v.Value),
            "single" => CanSingle(v.Value),
            "double" => CanDouble(v.Value),
            _ => BlockLines(v.Value, chomp) is { } lines
                 && (style == "literal" || (lines.Length == 1 && lines[0][0] != ' '))
                 && (lines[0][0] != ' ' || indent2),
        };
        (string Name, string Value) planted;
        if (forced is { } f)
        {
            if (!Fits(f)) return null;
            planted = f;
        }
        else
        {
            var candidates = Values.Where(Fits).ToList();
            if (candidates.Count == 0) return null;
            planted = Pick(r, candidates);
        }

        var nl = crlf ? "\r\n" : "\n";
        var w = new Writer(nl);
        var key = extra == "pair" ? "value" : "k";
        var anchoredParent = props == "anchored-parent";
        var ind = anchoredParent ? "  " : "";
        var prefix = anchoredParent ? "base." : "";
        var propText = props switch { "anchor" => "&a1 ", "tag" => "!t ", "both" => "&a1 !t ", _ => "" };
        var pairAfter = r.Next(2) == 1;
        string path;

        // The token: a quoted or plain scalar on one line, or a block from its indicator through its content lines.
        string chompChar = chomp switch { "strip" => "-", "keep" => "+", _ => "" };
        void Token(string contentIndent, bool trailingComment)
        {
            w.TokenStart = w.Length;
            if (extra == "empty")
            {
                w.TokenEnd = w.Length;
                return;
            }
            if (!isBlock)
            {
                w.A(style switch
                {
                    "plain" => planted.Value,
                    "single" => "'" + planted.Value.Replace("'", "''") + "'",
                    _ => DoubleQuoted(planted.Value),
                });
                w.TokenEnd = w.Length;
                return;
            }
            w.A((style == "literal" ? "|" : ">") + chompChar + (indent2 ? "2" : ""));
            if (trailingComment) { w.A(" "); w.Comment("# note", "note"); }
            w.Nl();
            foreach (var line in BlockLines(planted.Value, chomp)!) w.A(contentIndent).A(line).Nl();
            w.TokenEnd = w.Length;
        }
        void After(bool trailingComment)
        {
            if (trailingComment && !isBlock) { w.A(" "); w.Comment("# note", "note"); }
            if (!isBlock) w.Nl();
        }
        var trailing = comment == "trailing";
        void Sibling()
        {
            if (extra == "duplicate") w.A(ind).A("k: dup").Nl();
            else if (extra == "pair") w.A(ind).A("name: " + PairNameValue).Nl();
        }

        void Planted()
        {
            if (comment == "leading") { w.Comment("# lead", "lead"); w.Nl(); }
            if (anchoredParent) w.A("base: &p").Nl();
            switch (position)
            {
                case "key-line":
                    if (!pairAfter || extra != "pair") Sibling();
                    w.A(ind).A(key).A(":");
                    if (extra != "empty") w.A(" ").A(propText);
                    Token(ind + "  ", trailing);
                    After(trailing);
                    if (pairAfter && extra == "pair") Sibling();
                    path = prefix + key;
                    break;
                case "explicit-key":
                    Sibling();
                    w.A(ind).A("? ").A(key).Nl().A(ind).A(":");
                    if (extra != "empty") w.A(" ").A(propText);
                    Token(ind + "  ", trailing);
                    After(trailing);
                    path = prefix + key;
                    break;
                case "own-line":
                    Sibling();
                    w.A(ind).A(key).A(":").Nl().A(ind).A("  ").A(propText);
                    Token(ind + "    ", trailing);
                    After(trailing);
                    path = prefix + key;
                    break;
                case "sequence-entry":
                    w.A(ind).A("seq:").Nl().A(ind).A("  -");
                    if (extra != "empty") w.A(" ").A(propText);
                    Token(ind + "    ", trailing);
                    if (extra == "empty") w.A(" ");
                    After(trailing);
                    path = prefix + "seq[0]";
                    break;
                case "flow-one-line":
                    if (extra != "none" || r.Next(2) == 1)
                    {
                        w.A(ind).A("flow: {");
                        if (extra == "duplicate") w.A("k: dup, ");
                        else if (extra == "pair") w.A("name: " + PairNameValue + ", ");
                        w.A(key).A(": ").A(propText);
                        Token("", false);
                        w.A("}");
                        path = prefix + "flow." + key;
                    }
                    else
                    {
                        w.A(ind).A("flow: [").A(propText);
                        Token("", false);
                        w.A("]");
                        path = prefix + "flow[0]";
                    }
                    After(trailing);
                    break;
                case "flow-over-lines":
                    if (extra != "none" || r.Next(2) == 1)
                    {
                        // YamlDotNet 18.1.0 and 18.1.1 refuse an anchored scalar value followed by another entry in a flow
                        // mapping (`{a: &x v, b: c}` is a SemanticErrorException at `b`; pinned by
                        // YamlScalarReaderTests.AnchoredFlowMappingValue_BeforeAnotherEntry_IsAParseError), so an
                        // anchored planted value is the mapping's last entry.
                        var anchoredLast = propText.Contains('&');
                        w.A(ind).A("flow: {").Nl();
                        if (anchoredLast) w.A(ind).A("  z: end,").Nl();
                        if (extra == "duplicate") w.A(ind).A("  k: dup,").Nl();
                        else if (extra == "pair") w.A(ind).A("  name: " + PairNameValue + ",").Nl();
                        w.A(ind).A("  ").A(key).A(": ").A(propText);
                        Token("", false);
                        if (!anchoredLast) w.A(",");
                        After(trailing);
                        if (!anchoredLast) w.A(ind).A("  z: end").Nl();
                        w.A(ind).A("}").Nl();
                        path = prefix + "flow." + key;
                    }
                    else
                    {
                        w.A(ind).A("flow: [").Nl().A(ind).A("  ").A(propText);
                        Token("", false);
                        w.A(",");
                        After(trailing);
                        w.A(ind).A("  end").Nl().A(ind).A("]").Nl();
                        path = prefix + "flow[0]";
                    }
                    break;
                default: // document-root
                    w.A("--- ").A(propText);
                    Token("  ", trailing);
                    After(trailing);
                    path = "";
                    break;
            }
            if (anchoredParent) w.A("copy: *p").Nl();
        }

        path = "";
        for (var d = 1; d <= docs; d++)
        {
            if (d == document)
            {
                if (d > 1 && position != "document-root") w.A("---").Nl();
                Planted();
            }
            else
            {
                if (d > 1) w.A("---").Nl();
                w.A($"f{d}: x").Nl();
            }
        }

        var body = w.ToString();
        var offset = bom ? 1 : 0;
        var (line, column) = LineColumn(body, w.TokenStart);
        var token = body[w.TokenStart..w.TokenEnd];
        var expectedPosition = position is "flow-one-line" or "flow-over-lines" ? ScalarPosition.Flow
            : props is "anchor" or "tag" or "both" ? ScalarPosition.Properties
            : position switch
            {
                "document-root" => ScalarPosition.DocumentRoot,
                "sequence-entry" => ScalarPosition.SequenceEntry,
                "own-line" => ScalarPosition.OwnLine,
                _ => ScalarPosition.KeyLine,
            };
        var expectedStyle = style switch
        {
            "single" => ScannedStyle.SingleQuoted,
            "double" => ScannedStyle.DoubleQuoted,
            "literal" => ScannedStyle.Literal,
            "folded" => ScannedStyle.Folded,
            _ => ScannedStyle.Plain,
        };
        var comments = w.Comments.Select(c =>
        {
            var (cl, cc) = LineColumn(body, c.Start);
            return new PlantedComment(c.Start + offset, c.End + offset, cl, cc, c.Text);
        }).ToList();
        List<string> labels =
        [
            $"style={style}", $"position={position}", $"pair={style}/{position}", $"props={props}", $"comment={comment}",
            $"newline={(crlf ? "crlf" : "lf")}", $"bom={(bom ? "yes" : "no")}", $"docs={docs}", $"extra={extra}",
        ];
        if (isBlock) labels.AddRange([$"chomp={chomp}", $"indent={(indent2 ? "2" : "none")}"]);
        return new GeneratedFile(true, planted.Name, (bom ? "\uFEFF" : "") + body, null,
            w.TokenStart + offset, w.TokenEnd + offset, line, column, token, planted.Value, expectedPosition, expectedStyle,
            path, document, extra == "duplicate", extra == "pair" ? PairNameValue : null, null, comments, labels);
    }

    // ---- JSON ----

    public static GeneratedFile Json(Random r, (string Name, string Value)? forced = null)
    {
        while (true)
        {
            var file = TryJson(r, forced);
            if (file is not null) return file;
        }
    }

    private static GeneratedFile? TryJson(Random r, (string Name, string Value)? forced)
    {
        var position = Pick(r, ["object-member", "nested-member", "array-element", "root"]);
        var extra = Pick(r, ["none", "none", "duplicate", "lone-surrogate", "pair"]);
        if (extra is "duplicate" or "pair" && position is "array-element" or "root") extra = "none";
        var type = extra == "lone-surrogate" ? "string" : r.Next(5) == 0 ? "number" : "string";
        var spelling = type == "number" || extra == "lone-surrogate" ? "" : Pick(r, ["plain", "uxxxx", "slash"]);
        var before = r.Next(2) == 1;
        var after = r.Next(2) == 1;
        var trailingComma = position != "root" && r.Next(2) == 1;
        var bom = r.Next(2) == 1;
        var crlf = r.Next(2) == 1;

        (string Name, string Value) planted;
        bool Fits((string Name, string Value) v) =>
            type == "number" ? v.Name == "ten-digits" : spelling != "slash" || v.Value.Contains('/');
        if (extra == "lone-surrogate") planted = ("lone-surrogate", "x\uD800");
        else if (forced is { } f)
        {
            if (!Fits(f)) return null;
            planted = f;
        }
        else
        {
            var candidates = Values.Where(Fits).ToList();
            if (candidates.Count == 0) return null;
            planted = Pick(r, candidates);
        }

        var token = extra == "lone-surrogate" ? "\"x\\uD800\""
            : type == "number" ? planted.Value
            : spelling switch
            {
                "uxxxx" => "\"" + JsonEncodedText.Encode(planted.Value, JavaScriptEncoder.Default) + "\"",
                "slash" => "\"" + JsonEncodedText.Encode(planted.Value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping).ToString().Replace("/", "\\/") + "\"",
                _ => "\"" + JsonEncodedText.Encode(planted.Value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping) + "\"",
            };
        var nl = crlf ? "\r\n" : "\n";
        var w = new Writer(nl);
        var key = extra == "pair" ? "value" : "k";
        string path;

        void Value(string indent, bool more)
        {
            if (before) { w.Comment("/* before */", " before "); w.A(" "); }
            w.TokenStart = w.Length;
            w.A(token);
            w.TokenEnd = w.Length;
            if (more || trailingComma) w.A(",");
            if (after) { w.A(" "); w.Comment("// after", " after"); }
        }
        void Siblings(string indent)
        {
            if (extra == "duplicate") w.A(indent).A("\"k\": \"dup\",").Nl();
            else if (extra == "pair") w.A(indent).A("\"name\": \"" + PairNameValue + "\",").Nl();
        }

        switch (position)
        {
            case "object-member":
                w.A("{").Nl().A("  \"pre\": 1,").Nl();
                Siblings("  ");
                w.A("  \"").A(key).A("\": ");
                Value("  ", false);
                w.Nl().A("}");
                path = key;
                break;
            case "nested-member":
                w.A("{").Nl().A("  \"o\": {").Nl();
                Siblings("    ");
                w.A("    \"").A(key).A("\": ");
                Value("    ", false);
                w.Nl().A("  }").Nl().A("}");
                path = "o." + key;
                break;
            case "array-element":
                w.A("{").Nl().A("  \"arr\": [1,").Nl().A("    ");
                Value("    ", false);
                w.Nl().A("  ]").Nl().A("}");
                path = "arr[1]";
                break;
            default:
                Value("", false);
                path = "";
                break;
        }

        var body = w.ToString();
        var offset = bom ? 3 : 0;
        int Bytes(int index) => Encoding.UTF8.GetByteCount(body.AsSpan(0, index)) + offset;
        var (line, column) = LineColumn(body, w.TokenStart);
        var comments = w.Comments.Select(c =>
        {
            var (cl, cc) = LineColumn(body, c.Start);
            return new PlantedComment(Bytes(c.Start), Bytes(c.End), cl, cc, c.Text);
        }).ToList();
        List<string> labels =
        [
            $"position={position}", $"type={type}", $"comment-before={(before ? "yes" : "no")}", $"comment-after={(after ? "yes" : "no")}",
            $"trailing-comma={(trailingComma ? "yes" : "no")}", $"bom={(bom ? "yes" : "no")}", $"newline={(crlf ? "crlf" : "lf")}",
            $"extra={extra}",
        ];
        if (spelling.Length > 0) labels.Add($"spelling={spelling}");
        byte[] bytes = [.. (bom ? "\uFEFF"u8.ToArray() : []), .. Encoding.UTF8.GetBytes(body)];
        return new GeneratedFile(false, planted.Name, null, bytes, Bytes(w.TokenStart), Bytes(w.TokenEnd), line, column, token,
            extra == "lone-surrogate" ? null : planted.Value, ScalarPosition.Json, null, path, 1, extra == "duplicate",
            extra == "pair" ? PairNameValue : null, type == "number" ? JsonTokenType.Number : JsonTokenType.String, comments, labels);
    }
}
