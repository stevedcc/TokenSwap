using System.Text;
using SecretLocator;
using TswapCore.Markers;

namespace TswapTests.Extract.Harness;

// Brief B6a (#580), item 1: the generated run's model. A run is files (YAML documents or one JSON document each), a vault,
// the operator's rules, the repository's key words and the --convert choice. Every scalar, key and comment has an id that
// survives cloning, shrinking and the metamorphic rewrites, so a scalar can be paired across them. Generated values are
// inert and every one that may be secret carries the sentinel (Sentinel.Mark); failure output may print them.

/// <summary>The sentinel every generated value that can be secret carries (ignoring case), as the invariant suites' <c>Zq9</c>.</summary>
internal static class Sentinel
{
    public const string Mark = "Zq9";

    public static bool Carries(string? value) => value is not null && value.Contains(Mark, StringComparison.OrdinalIgnoreCase);
}

internal enum GenFormat { Yaml, Json, Jsonc }

/// <summary>How a scalar is written: YAML styles, or a JSON string, number or literal, or raw JSON string content.</summary>
internal enum GenStyle { Plain, Single, Double, Literal, Folded, JsonString, JsonNumber, JsonLiteral, JsonRaw }

internal abstract class GenNode
{
    public abstract GenNode Clone();
}

/// <summary>
/// A scalar: <see cref="Text"/> is what it means (a block scalar's text without its final line break; a JSON raw string's
/// content as written), <see cref="Kind"/> the generator's value kind (a label only), <see cref="Tag"/> a YAML tag or null.
/// </summary>
internal sealed class GenScalar : GenNode
{
    public required int Id { get; set; }
    public required string Text { get; set; }
    public required GenStyle Style { get; set; }
    public string Kind { get; set; } = "";
    public string? Tag { get; set; }

    public override GenNode Clone() => new GenScalar { Id = Id, Text = Text, Style = Style, Kind = Kind, Tag = Tag };

    /// <summary>
    /// The value the reader gives when written in <paramref name="style"/> (the style it was written in: see
    /// <see cref="GenRendered.Styles"/>): a block scalar keeps its final line break; JSON raw content is undecodable.
    /// </summary>
    public string? ReadValue(GenStyle style) => style switch
    {
        GenStyle.Literal => Text + "\n",
        GenStyle.Folded => string.Join(" ", Text.Split('\n')) + "\n",
        GenStyle.JsonRaw => null,
        _ => Text,
    };
}

internal sealed class GenEntry
{
    public required int KeyId { get; set; }
    public required string Key { get; set; }
    public bool KeyQuoted { get; set; }
    public required GenNode Value { get; set; }

    /// <summary>A comment line before the entry (its text after <c># </c> or <c>// </c>), and its id.</summary>
    public string? Comment { get; set; }
    public int CommentId { get; set; }

    /// <summary>A comment after a scalar value on its line (YAML only), and its id.</summary>
    public string? Trailing { get; set; }
    public int TrailingId { get; set; }

    public GenEntry Clone() => new()
    {
        KeyId = KeyId, Key = Key, KeyQuoted = KeyQuoted, Value = Value.Clone(), Comment = Comment, CommentId = CommentId, Trailing = Trailing,
        TrailingId = TrailingId,
    };
}

internal sealed class GenMap : GenNode
{
    public List<GenEntry> Entries { get; set; } = [];
    public bool Flow { get; set; }

    public override GenNode Clone() => new GenMap { Entries = [.. Entries.Select(e => e.Clone())], Flow = Flow };
}

internal sealed class GenSeq : GenNode
{
    public List<GenNode> Items { get; set; } = [];
    public bool Flow { get; set; }

    public override GenNode Clone() => new GenSeq { Items = [.. Items.Select(i => i.Clone())], Flow = Flow };
}

internal sealed class GenDoc
{
    public required GenMap Root { get; set; }

    /// <summary>What the document is (a label: plain, secret, compose, configmap).</summary>
    public string Kind { get; set; } = "plain";

    public GenDoc Clone() => new() { Root = (GenMap)Root.Clone(), Kind = Kind };
}

internal sealed class GenFile
{
    public required string Name { get; set; }
    public required GenFormat Format { get; set; }
    public List<GenDoc> Docs { get; set; } = [];

    public GenFile Clone() => new() { Name = Name, Format = Format, Docs = [.. Docs.Select(d => d.Clone())] };
}

/// <summary>How a value is in the vault before the run.</summary>
internal enum GenVaultKind { Current, Previous, Burned, SetAside }

/// <summary>A vault secret: <see cref="Value"/> is held as <see cref="Kind"/> (a previous value's secret holds <see cref="Other"/> as current).</summary>
internal sealed record GenVaultEntry(string Name, string Value, GenVaultKind Kind, string Other)
{
    public override string ToString() => $"{Kind} {Name} = \"{Value}\"" + (Kind is GenVaultKind.Previous or GenVaultKind.SetAside ? $" (current \"{Other}\")" : "");
}

internal sealed class GenRules
{
    public List<string> KeyWords { get; set; } = [];
    public List<string> ExcludeKeys { get; set; } = [];
    public List<string> ExcludePaths { get; set; } = [];
    public List<string> ValuePrefixes { get; set; } = [];

    public bool IsEmpty => KeyWords.Count + ExcludeKeys.Count + ExcludePaths.Count + ValuePrefixes.Count == 0;

    public GenRules Clone() => new() { KeyWords = [.. KeyWords], ExcludeKeys = [.. ExcludeKeys], ExcludePaths = [.. ExcludePaths], ValuePrefixes = [.. ValuePrefixes] };

    public string Json()
    {
        static string List(List<string> l) => "[" + string.Join(", ", l.Select(w => "\"" + w + "\"")) + "]";
        var parts = new List<string>();
        if (KeyWords.Count > 0) parts.Add("\"key_words\": " + List(KeyWords));
        if (ExcludeKeys.Count > 0) parts.Add("\"exclude_keys\": " + List(ExcludeKeys));
        if (ExcludePaths.Count > 0) parts.Add("\"exclude_paths\": " + List(ExcludePaths));
        if (ValuePrefixes.Count > 0) parts.Add("\"value_prefixes\": " + List(ValuePrefixes));
        return "{" + string.Join(", ", parts) + "}";
    }
}

/// <summary>
/// The <c>--convert</c> choice: none, <c>all</c>, suggestion IDs from a first dry run (by their index in its suggestions),
/// or full locations of value scalars (by model id; Unix only, as full locations are POSIX paths).
/// </summary>
internal enum GenConvertKind { None, All, Ids, Locations }

internal sealed class GenConvert
{
    public GenConvertKind Kind { get; set; }

    /// <summary>For <see cref="GenConvertKind.Ids"/>: indexes into the first dry run's suggestions (modulo their count).</summary>
    public List<int> Picks { get; set; } = [];

    /// <summary>For <see cref="GenConvertKind.Locations"/>: the model ids of the chosen value scalars.</summary>
    public List<int> Scalars { get; set; } = [];

    /// <summary>
    /// Brief B6a item 4: for <see cref="GenConvertKind.Ids"/>, the IDs pinned to the model ids of their suggestions' scalars
    /// (a rewrite moves suggestions, so an index no longer names the same one); null when the picks are indexes.
    /// </summary>
    public List<int>? Suggested { get; set; }

    public GenConvert Clone() => new() { Kind = Kind, Picks = [.. Picks], Scalars = [.. Scalars], Suggested = Suggested is null ? null : [.. Suggested] };

    public override string ToString() => Kind switch
    {
        GenConvertKind.None => "none",
        GenConvertKind.All => "all",
        GenConvertKind.Ids when Suggested is { } pinned => "ids of the suggestions at scalars " + string.Join(",", pinned),
        GenConvertKind.Ids => "ids " + string.Join(",", Picks),
        _ => "locations of scalars " + string.Join(",", Scalars),
    };
}

internal sealed class GenRun
{
    public int Seed { get; set; }
    public string Label { get; set; } = "";
    public List<GenFile> Files { get; set; } = [];
    public List<GenVaultEntry> Vault { get; set; } = [];
    public GenRules? Operator { get; set; }
    public List<string>? RepositoryWords { get; set; }
    public GenConvert Convert { get; set; } = new();

    public GenRun Clone() => new()
    {
        Seed = Seed, Label = Label, Files = [.. Files.Select(f => f.Clone())], Vault = [.. Vault], Operator = Operator?.Clone(),
        RepositoryWords = RepositoryWords is null ? null : [.. RepositoryWords], Convert = Convert.Clone(),
    };

    /// <summary>Every scalar node (values, in file order).</summary>
    public IEnumerable<(GenFile File, GenScalar Scalar)> Scalars() =>
        Files.SelectMany(f => f.Docs.SelectMany(d => Nodes(d.Root)).OfType<GenScalar>().Select(s => (f, s)));

    /// <summary>Every entry (keys), in file order.</summary>
    public IEnumerable<(GenFile File, GenEntry Entry)> Entries() =>
        Files.SelectMany(f => f.Docs.SelectMany(d => Nodes(d.Root)).OfType<GenMap>().SelectMany(m => m.Entries).Select(e => (f, e)));

    public static IEnumerable<GenNode> Nodes(GenNode node)
    {
        yield return node;
        var children = node switch
        {
            GenMap m => m.Entries.Select(e => e.Value),
            GenSeq s => s.Items,
            _ => [],
        };
        foreach (var child in children)
            foreach (var n in Nodes(child))
                yield return n;
    }

    /// <summary>Every key path of the run, its keys joined with <c>.</c> (as a report prints a key path).</summary>
    public IEnumerable<string> KeyPaths()
    {
        IEnumerable<string> Walk(GenNode node, string prefix) => node switch
        {
            GenMap m => m.Entries.SelectMany(e => new[] { prefix + e.Key }.Concat(Walk(e.Value, prefix + e.Key + "."))),
            GenSeq q => q.Items.SelectMany(i => Walk(i, prefix)),
            _ => [],
        };
        return Files.SelectMany(f => f.Docs).SelectMany(d => Walk(d.Root, ""));
    }

    /// <summary>Every text the run holds that may be a value: scalar values, keys and comments' texts.</summary>
    public IEnumerable<string> Texts() =>
        Scalars().Select(s => s.Scalar.Text)
            .Concat(Entries().Select(e => e.Entry.Key))
            .Concat(Entries().SelectMany(e => new[] { e.Entry.Comment, e.Entry.Trailing }).OfType<string>());

    /// <summary>The run as text: each file as written, the vault, the rules and the choice (failure output; values are inert).</summary>
    public string Describe()
    {
        var b = new StringBuilder();
        b.Append("run ").Append(Label).Append(" (seed ").Append(Seed).Append(")\n");
        foreach (var file in Files)
        {
            var rendered = GenRender.Render(file);
            b.Append("--- file ").Append(file.Name).Append(" ---\n").Append(rendered.Text);
            if (!rendered.Text.EndsWith('\n'))
                b.Append('\n');
        }
        b.Append("--- vault ---\n");
        foreach (var v in Vault)
            b.Append(v).Append('\n');
        if (Operator is { } rules)
            b.Append("--- operator rules ---\n").Append(rules.Json()).Append('\n');
        if (RepositoryWords is { } words)
            b.Append("--- .tswap/detection.json ---\n").Append("{\"key_words\": [" + string.Join(", ", words.Select(w => "\"" + w + "\"")) + "]}\n");
        b.Append("--- convert: ").Append(Convert).Append('\n');
        return b.ToString();
    }
}

/// <summary>Where each model id was written: its span in the file's text (YAML: characters; JSON: bytes, as the readers count).</summary>
internal sealed record GenRendered(string Text, IReadOnlyList<(int Start, int End, int Id, bool Comment)> Spans)
{
    /// <summary>The style each scalar was written in (its own, or double-quoted where its own can't carry the text).</summary>
    public IReadOnlyDictionary<int, GenStyle> Styles { get; init; } = new Dictionary<int, GenStyle>();

    /// <summary>The model id whose span holds <paramref name="start"/> (the innermost: the last span written that holds it).</summary>
    public int? IdAt(int start, bool comment)
    {
        int? found = null;
        foreach (var s in Spans)
            if (s.Comment == comment && s.Start <= start && start < Math.Max(s.End, s.Start + 1))
                found = s.Id;
        return found;
    }
}

/// <summary>Writes a model file as YAML or JSON, recording each id's span.</summary>
internal static class GenRender
{
    public static GenRendered Render(GenFile file) => file.Format is GenFormat.Yaml ? Yaml(file) : Json(file);

    // ------------------------------------------------------------------ YAML

    private static GenRendered Yaml(GenFile file)
    {
        var w = new Writer();
        for (var d = 0; d < file.Docs.Count; d++)
        {
            if (d > 0)
                w.Line("---");
            var root = file.Docs[d].Root;
            if (root.Entries.Count == 0)
                w.Line("{}");
            else
                YamlMap(w, root, 0);
        }
        return new GenRendered(w.Text, w.Spans) { Styles = w.Styles };
    }

    private static void YamlMap(Writer w, GenMap map, int indent)
    {
        var pad = new string(' ', indent);
        foreach (var e in map.Entries)
        {
            if (e.Comment is { } comment)
            {
                w.Append(pad);
                w.Mark(e.CommentId, true, () => w.Append("# " + comment));
                w.Append("\n");
            }
            w.Append(pad);
            w.Mark(e.KeyId, false, () => w.Append(YamlKey(e)));
            w.Append(":");
            switch (e.Value)
            {
                case GenScalar s:
                    w.Append(" ");
                    YamlScalar(w, s, indent, flow: false);
                    if (e.Trailing is { } trailing && s.Style is not (GenStyle.Literal or GenStyle.Folded))
                    {
                        w.Append("  ");
                        w.Mark(e.TrailingId, true, () => w.Append("# " + trailing));
                    }
                    w.Append("\n");
                    break;
                case GenMap m when m.Flow || m.Entries.Count == 0:
                    w.Append(" ");
                    YamlFlow(w, m);
                    w.Append("\n");
                    break;
                case GenSeq q when q.Flow || q.Items.Count == 0:
                    w.Append(" ");
                    YamlFlow(w, q);
                    w.Append("\n");
                    break;
                case GenMap m:
                    w.Append("\n");
                    YamlMap(w, m, indent + 2);
                    break;
                case GenSeq q:
                    w.Append("\n");
                    YamlSeq(w, q, indent + 2);
                    break;
            }
        }
    }

    private static void YamlSeq(Writer w, GenSeq seq, int indent)
    {
        var pad = new string(' ', indent);
        foreach (var item in seq.Items)
        {
            w.Append(pad + "-");
            switch (item)
            {
                case GenScalar s:
                    w.Append(" ");
                    YamlScalar(w, s, indent, flow: false);
                    w.Append("\n");
                    break;
                case GenMap m when !m.Flow && m.Entries.Count > 0:
                    w.Append("\n");
                    YamlMap(w, m, indent + 2);
                    break;
                case GenSeq q when !q.Flow && q.Items.Count > 0:
                    w.Append("\n");
                    YamlSeq(w, q, indent + 2);
                    break;
                default:
                    w.Append(" ");
                    YamlFlow(w, item);
                    w.Append("\n");
                    break;
            }
        }
    }

    private static void YamlFlow(Writer w, GenNode node)
    {
        switch (node)
        {
            case GenScalar s:
                YamlScalar(w, s, 0, flow: true);
                break;
            case GenMap m:
                w.Append("{");
                for (var i = 0; i < m.Entries.Count; i++)
                {
                    if (i > 0) w.Append(", ");
                    var e = m.Entries[i];
                    w.Mark(e.KeyId, false, () => w.Append(YamlKey(e, flow: true)));
                    w.Append(": ");
                    YamlFlow(w, e.Value);
                }
                w.Append("}");
                break;
            case GenSeq q:
                w.Append("[");
                for (var i = 0; i < q.Items.Count; i++)
                {
                    if (i > 0) w.Append(", ");
                    YamlFlow(w, q.Items[i]);
                }
                w.Append("]");
                break;
        }
    }

    private static string YamlKey(GenEntry e, bool flow = false) =>
        !e.KeyQuoted && YamlPlainOk(e.Key, flow) ? e.Key : Double(e.Key);

    /// <summary>The style a scalar is written in: its own, or double-quoted where that one can't carry the text exactly.</summary>
    public static GenStyle YamlStyleOf(GenScalar s, bool flow)
    {
        var style = s.Style switch
        {
            GenStyle.JsonString or GenStyle.JsonRaw => GenStyle.Double,
            GenStyle.JsonNumber or GenStyle.JsonLiteral => GenStyle.Plain,
            _ => s.Style,
        };
        if (style is GenStyle.Plain && !YamlPlainOk(s.Text, flow))
            style = GenStyle.Double;
        if (style is GenStyle.Single && (!MarkerFill.SingleSafe(s.Text.Replace('\t', 'x').Replace('\uFEFF', 'x')) || s.Text.Contains('\n')))
            style = GenStyle.Double;
        if (style is GenStyle.Literal or GenStyle.Folded && (flow || !BlockOk(s.Text)))
            style = GenStyle.Double;
        return style;
    }

    private static void YamlScalar(Writer w, GenScalar s, int indent, bool flow)
    {
        var style = YamlStyleOf(s, flow);
        w.Styles[s.Id] = style;
        w.Mark(s.Id, false, () =>
        {
            if (s.Tag is { } tag)
                w.Append(tag + " ");
            switch (style)
            {
                case GenStyle.Plain:
                    w.Append(s.Text);
                    break;
                case GenStyle.Single:
                    w.Append("'" + s.Text.Replace("'", "''") + "'");
                    break;
                case GenStyle.Literal or GenStyle.Folded:
                    w.Append(style is GenStyle.Literal ? "|" : ">");
                    var pad = new string(' ', indent + 2);
                    foreach (var line in s.Text.Split('\n'))
                        w.Append("\n" + (line.Length == 0 ? "" : pad + line));
                    break;
                default:
                    w.Append(Double(s.Text));
                    break;
            }
        });
    }

    /// <summary>A plain scalar carries the text exactly (a tab or U+FEFF inside allowed: the style trial's rows).</summary>
    public static bool YamlPlainOk(string text, bool flow)
    {
        if (text.Length == 0 || text.Contains('\n') || text.Contains('\r'))
            return false;
        if (text[0] is '\t' or '\uFEFF' || text[^1] is '\t' or '\uFEFF')
            return false;
        if (!MarkerFill.PlainSafe(text.Replace('\t', 'x').Replace('\uFEFF', 'x')))
            return false;
        if (flow && text.IndexOfAny([',', '[', ']', '{', '}']) >= 0)
            return false;
        // A text YAML would read as something else than a string still reads back as its own text; only a key matters.
        return !text.StartsWith("---", StringComparison.Ordinal) && !text.StartsWith("...", StringComparison.Ordinal);
    }

    /// <summary>A literal block can carry the text: lines without a leading space or tab, no control character, and a non-blank line.</summary>
    private static bool BlockOk(string text) =>
        text.Length > 0 && text.Split('\n').All(l => l.Length == 0 || (l[0] is not (' ' or '\t') && MarkerFill.SingleSafe(l) && l[^1] is not (' ' or '\t')))
        && text.Split('\n').Any(l => l.Length > 0) && !text.StartsWith('\n') && !text.EndsWith('\n');

    private static string Double(string text)
    {
        var b = new StringBuilder("\"");
        foreach (var c in text)
        {
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                case '\uFEFF': b.Append("\\uFEFF"); break;
                default:
                    if (c < ' ' || c == '\u007F' || char.IsSurrogate(c))
                        b.Append("\\u").Append(((int)c).ToString("X4"));
                    else
                        b.Append(c);
                    break;
            }
        }
        return b.Append('"').ToString();
    }

    // ------------------------------------------------------------------ JSON

    private static GenRendered Json(GenFile file)
    {
        var w = new Writer { Bytes = true };
        var root = file.Docs.Count > 0 ? file.Docs[0].Root : new GenMap();
        JsonNode(w, root, 0, file.Format is GenFormat.Jsonc);
        w.Append("\n");
        return new GenRendered(w.Text, w.Spans) { Styles = w.Styles };
    }

    private static void JsonNode(Writer w, GenNode node, int indent, bool comments)
    {
        var pad = new string(' ', indent + 2);
        switch (node)
        {
            case GenScalar s:
                w.Styles[s.Id] = s.Style is GenStyle.JsonRaw ? GenStyle.JsonRaw : GenStyle.JsonString;
                w.Mark(s.Id, false, () => w.Append(JsonScalar(s)));
                break;
            case GenMap m:
                if (m.Entries.Count == 0)
                {
                    w.Append("{}");
                    break;
                }
                w.Append("{\n");
                for (var i = 0; i < m.Entries.Count; i++)
                {
                    var e = m.Entries[i];
                    if (comments && e.Comment is { } comment)
                    {
                        w.Append(pad);
                        w.Mark(e.CommentId, true, () => w.Append("// " + comment));
                        w.Append("\n");
                    }
                    w.Append(pad);
                    w.Mark(e.KeyId, false, () => w.Append(JsonString(e.Key)));
                    w.Append(": ");
                    JsonNode(w, e.Value, indent + 2, comments);
                    w.Append(i + 1 < m.Entries.Count ? ",\n" : "\n");
                }
                w.Append(new string(' ', indent) + "}");
                break;
            case GenSeq q:
                if (q.Items.Count == 0)
                {
                    w.Append("[]");
                    break;
                }
                w.Append("[\n");
                for (var i = 0; i < q.Items.Count; i++)
                {
                    w.Append(pad);
                    JsonNode(w, q.Items[i], indent + 2, comments);
                    w.Append(i + 1 < q.Items.Count ? ",\n" : "\n");
                }
                w.Append(new string(' ', indent) + "]");
                break;
        }
    }

    /// <summary>A scalar as JSON: a number or literal as written when it is one, raw content as written, else a string.</summary>
    public static string JsonScalar(GenScalar s) => s.Style switch
    {
        GenStyle.JsonNumber when IsJsonNumber(s.Text) => s.Text,
        GenStyle.JsonLiteral when s.Text is "true" or "false" or "null" => s.Text,
        GenStyle.JsonRaw => "\"" + s.Text + "\"",
        _ => JsonString(s.Text),
    };

    public static bool IsJsonNumber(string text) =>
        System.Text.RegularExpressions.Regex.IsMatch(text, @"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\z");

    public static string JsonString(string text)
    {
        var b = new StringBuilder("\"");
        foreach (var c in text)
        {
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default:
                    if (c < ' ' || char.IsSurrogate(c) || c == '\uFEFF')
                        b.Append("\\u").Append(((int)c).ToString("x4"));
                    else
                        b.Append(c);
                    break;
            }
        }
        return b.Append('"').ToString();
    }

    /// <summary>Text with each id's span, in characters or (JSON) UTF-8 bytes.</summary>
    private sealed class Writer
    {
        private readonly StringBuilder _b = new();
        private int _bytes;
        public bool Bytes { get; init; }
        public List<(int Start, int End, int Id, bool Comment)> Spans { get; } = [];
        public Dictionary<int, GenStyle> Styles { get; } = [];
        public string Text => _b.ToString();
        private int Offset => Bytes ? _bytes : _b.Length;

        public void Append(string text)
        {
            _b.Append(text);
            if (Bytes)
                _bytes += Encoding.UTF8.GetByteCount(text);
        }

        public void Line(string text) => Append(text + "\n");

        public void Mark(int id, bool comment, Action write)
        {
            var start = Offset;
            write();
            Spans.Add((start, Offset, id, comment));
        }
    }
}
