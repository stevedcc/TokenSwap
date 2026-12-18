using System.Text.RegularExpressions;

namespace TswapTests.Extract.Harness.Frozen;

using TswapCore.Extract;

/// <summary>
/// Brief B5c (#557 finding 5), D5: a literal or folded block whose content reads as configuration and holds a key that
/// may name a secret is flagged (one suspicious item, fail-closed); nothing in it is parsed into markers or stored. It
/// prints and keeps no text beyond the values it returns, which only ever join the report's redaction set.
/// </summary>
public static class EmbeddedConfig
{
    /// <summary>The item's reason (<c>--json</c>'s <c>"reason"</c>; a suspicious item's only reason).</summary>
    public const string Reason = "embedded";

    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    /// <summary>A copy of <c>Exclusions.DollarBrace</c>'s pattern and options (that one is B5b's and private).</summary>
    private static readonly Regex DollarBrace = new(@"\A\$\{[A-Za-z_][A-Za-z0-9_.-]*\}\z", Options);

    private static readonly Regex CommentLine = new(@"\A[ \t]*(?:#|;|//)", Options);
    private static readonly Regex TemplateOnly = new(@"\A[ \t]*\{\{.*\}\}[ \t]*\z", Options);
    private static readonly Regex ConfigLine = new(@"\A[ \t]*(?:-[ \t]+)?[A-Za-z_][A-Za-z0-9_.-]*[ \t]*[:=]", Options);
    private static readonly Regex SectionHeader = new(@"\A[ \t]*\[[^\]\r\n]+\][ \t]*\z", Options);
    private static readonly Regex KeyValueLine =
        new(@"\A[ \t]*(?:-[ \t]+)?(?<k>[A-Za-z_][A-Za-z0-9_.-]*)[ \t]*[:=][ \t]*(?<v>\S.*?)[ \t]*\z", Options);

    /// <summary>
    /// D5: whether <paramref name="block"/> (a literal or folded value scalar of <paramref name="yamlText"/>) is flagged, and
    /// the inner values that counted (for the report's redaction only).
    /// </summary>
    internal static (bool Flag, IReadOnlyList<string> InnerValues) Judge(ScannedScalar block, string yamlText, DetectionRules rules)
    {
        if (ContentLines(block, yamlText) is not { } lines)
            return (false, []);
        var text = string.Join("\n", lines);
        var read = YamlScalarReader.Read(text);
        if (read.Failure is null && read.Scalars.Any(s => !s.IsKey && s.Position is not ScalarPosition.DocumentRoot))
            return Parsed(read, text, rules);
        return Lines(block, lines, rules);
    }

    /// <summary>
    /// D5: the block's content lines as written: the raw span after its header line, line ends normalised to '\n', the
    /// common leading spaces of the non-blank lines removed, blank lines empty. Null when no line is non-blank.
    /// </summary>
    internal static IReadOnlyList<string>? ContentLines(ScannedScalar block, string yamlText)
    {
        if (block.Start < 0 || block.End > yamlText.Length || block.Start >= block.End)
            return null;
        var raw = yamlText[block.Start..block.End].Replace("\r\n", "\n").Replace('\r', '\n');
        var header = raw.IndexOf('\n');
        if (header < 0)
            return null;
        var lines = raw[(header + 1)..].Split('\n');
        var nonBlank = lines.Where(l => !string.IsNullOrWhiteSpace(l)).ToList();
        if (nonBlank.Count == 0)
            return null;
        var indent = nonBlank.Min(l => l.Length - l.TrimStart(' ').Length);
        return [.. lines.Select(l => string.IsNullOrWhiteSpace(l) ? "" : l[indent..])];
    }

    /// <summary>Pass 1: every inner value scalar judged with the full rule set (one level: no inner block is judged again).</summary>
    private static (bool, IReadOnlyList<string>) Parsed(ReadResult read, string text, DetectionRules rules)
    {
        var secrets = Detection.SecretDocuments(read);
        var values = new List<string>();
        foreach (var inner in read.Scalars.Where(s => !s.IsKey))
        {
            var judgement = Detection.Judge(inner, new ScalarContext(InputFormat.Yaml, secrets.Contains(inner.Document), text), rules);
            if (judgement.IsItem && judgement.Action is not ItemAction.Setting && inner.Value is { } value
                && !value.Contains("{{", StringComparison.Ordinal))
                values.Add(value);
        }
        return (values.Count > 0, values);
    }

    /// <summary>Pass 2: config-shaped text only (the floor and the gate), each line or name/value pair judged by D5's checks.</summary>
    private static (bool, IReadOnlyList<string>) Lines(ScannedScalar block, IReadOnlyList<string> lines, DetectionRules rules)
    {
        var nonBlank = lines.Where(l => l.Length > 0).ToList();
        if (nonBlank.Count < 2)
            return (false, []);
        // Owner decision 2026-12-14 (GLM M1): a template-only line counts toward the gate as a config line, so a templated
        // block whose one other line is a static secret is judged; values are still only counted from name/value lines.
        var judged = nonBlank.Where(l => !CommentLine.IsMatch(l)).ToList();
        var config = judged.Count(l => ConfigLine.IsMatch(l) || SectionHeader.IsMatch(l) || TemplateOnly.IsMatch(l));
        if (config < 2 || config * 2 < judged.Count)
            return (false, []);
        var values = new List<string>();
        for (var i = 0; i < nonBlank.Count; i++)
        {
            if (KeyValueLine.Match(nonBlank[i]) is not { Success: true } m)
                continue;
            var (k, v) = (m.Groups["k"].Value, m.Groups["v"].Value);
            if (KeyCounts(k, rules) && ValueCounts(block, k, v, values))
                continue;
            if (k.Equals("name", StringComparison.OrdinalIgnoreCase) && KeyCounts(v, rules) && i + 1 < nonBlank.Count
                && KeyValueLine.Match(nonBlank[i + 1]) is { Success: true } next
                && next.Groups["k"].Value.Equals("value", StringComparison.OrdinalIgnoreCase))
                ValueCounts(block, v, next.Groups["v"].Value, values);
        }
        return (values.Count > 0, values);
    }

    private static bool KeyCounts(string key, DetectionRules rules)
    {
        var words = KeyWords.Words(key);
        return KeyWords.Hits(words, rules.KeyWords) && !Exclusions.IsBuiltInKeyExclusion(words)
            && !Exclusions.IsOperatorKeyExclusion(words, rules.ExcludeKeys);
    }

    /// <summary>
    /// D5's value checks; a counted value (unwrapped, and also as written when it was quoted) is added. Owner decision
    /// 2026-12-14 (GLM M2): pass 1's K-only silencers apply too, judged under <paramref name="key"/> (the name of a
    /// name/value pair): a placeholder, a configuration word, a count, and B5b's setting rule (pass 1's predicate drops
    /// a setting).
    /// </summary>
    private static bool ValueCounts(ScannedScalar block, string key, string v, List<string> values)
    {
        var quoted = v.Length >= 2 && (v[0] is '"' or '\'') && v[^1] == v[0];
        var u = quoted ? v[1..^1] : v;
        if (u.Length == 0 || u.Contains("{{", StringComparison.Ordinal) || DollarBrace.IsMatch(u))
            return false;
        if (!quoted && PlainScalarTypes.IsNullOrBool(u))
            return false;
        var words = KeyWords.Words(key);
        // Brief B5e (#557) item 4 (MiMo M2 on B5c): judged at the inner path, as pass 1 judges an inner scalar at the inner
        // document's own path, so a PIN or capability word on the outer key doesn't change pass 2's outcome. Ruling: a
        // name/value pair is judged at its name, as a Compose list entry NAME=value is judged as NAME: value.
        var inner = block with { Value = u, Style = quoted ? ScannedStyle.DoubleQuoted : ScannedStyle.Plain, Path = KeyPath.Root.Append(new KeySegment(key, null)) };
        if (Exclusions.IsPlaceholder(u) || Exclusions.IsConfigurationWord(u) || Exclusions.IsCount(inner, words)
            || SettingShapes.IsSetting(u, inner.Path, words))
            return false;
        values.Add(u);
        if (quoted)
            values.Add(v);
        return true;
    }
}
