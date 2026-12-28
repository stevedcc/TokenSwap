using System.Text.RegularExpressions;
using TswapCore.Markers;

namespace TswapCore;

public static class Apply
{
    /// <summary>Brief T73 D3: the reason a worded tail is refused by the line engine.</summary>
    internal const string WordsNotFilledHere = "Marker words aren't filled by this engine.";

    // Fix round 1, B: '# tswap: name:previous' names the value the last rotation replaced. Brief T58 (#374):
    // '# tswap: name:totp' the current code of a TOTP seed. Brief T60 (#312): '# tswap: name:discarded' the value a
    // merge set aside. One suffix at most.
    private static readonly Regex MarkerRegex = new(@"#\s*tswap\s*:\s*([a-zA-Z0-9_-]+(?::previous|:totp|:discarded)?)");

    // Fix round 3/4: every marker on a line must be 'name', 'name:previous', 'name:totp' or 'name:discarded'; any other
    // ':suffix' is a typo, refused (naming it) instead of applying 'name'. Brief T73: the tails are read by
    // MarkerSyntax.Parse, which also knows the marker words; its AnyMarker and DottedMarker are the regexes that were here.
    
    // Match empty string patterns with quotes: key: "" or key: ''
    private static readonly Regex EmptyValueRegex = new(@"^(.*[:=]\s*)([""'])\2(\s*)$");
    
    // Match unquoted pattern: key: (followed by marker)
    private static readonly Regex UnquotedRegex = new(@"^(.*[:=]\s*)$");

    /// <summary>
    /// Apply secret values to a file containing <c># tswap: &lt;name&gt;</c> markers.
    /// Finds lines with empty values (e.g., <c>password: ""  # tswap: db-password</c>)
    /// and replaces the empty value with the actual secret value.
    /// Returns the modified content. Warnings are written to <paramref name="warnings"/>
    /// (discarded when null — callers that surface warnings must pass a writer). Brief T16-S2: a
    /// value is resolved through <paramref name="db"/> only for a line it fills.
    /// </summary>
    public static string ApplySecrets(string content, ISecretLookup db, TextWriter? warnings = null, string? fileName = null)
        => ApplySecretsReporting(content, db, warnings, fileName).Content;

    /// <summary>True when <paramref name="content"/> has at least one <c># tswap: &lt;name&gt;</c> marker.</summary>
    public static bool HasMarkers(string content) => MarkerRegex.IsMatch(content);

    /// <summary>
    /// <see cref="ApplySecrets"/>, also reporting what it substituted (issue #251: <c>run</c>'s
    /// <c>{{@file}}</c> token redacts every form it wrote): one row per secret used, in the order of
    /// first use, with its marker name (<c>name</c>, <c>name:previous</c> or <c>name:totp</c>), its raw value and every
    /// distinct string written into the file for it (the value escaped for its quotes).
    /// </summary>
    public static (string Content, IReadOnlyList<(string Name, string Raw, IReadOnlyList<string> WrittenForms)> Applied)
        ApplySecretsReporting(string content, ISecretLookup db, TextWriter? warnings, string? fileName = null)
    {
        warnings ??= TextWriter.Null;
        List<(string Name, string Raw, List<string> WrittenForms)> applied = [];
        void Report(string name, string raw, string written)
        {
            var row = applied.FindIndex(r => r.Name == name);
            if (row < 0)
                applied.Add((name, raw, [written]));
            else if (!applied[row].WrittenForms.Contains(written))
                applied[row].WrittenForms.Add(written);
        }
        // Brief T73 (D3): which engine fills the file. A JSON-family file holding marker-shaped text is filled by the
        // JSON engine (brief B4a); a file whose markers carry words is filled by the YAML engine; anything else as before.
        if (MarkerFill.IsJsonPath(content, fileName))
        {
            var (filled, rows) = JsonMarkerFill.Fill(content, db, warnings, fileName!);
            foreach (var (token, raw, written) in rows)
                Report(token, raw, written);
            return (filled, applied.Select(r => (r.Name, r.Raw, (IReadOnlyList<string>)r.WrittenForms)).ToList());
        }
        if (MarkerSyntax.UsesWords(content))
        {
            var (filled, rows) = MarkerFill.Fill(content, db, warnings);
            foreach (var (token, raw, written) in rows)
                Report(token, raw, written);
            return (filled, applied.Select(r => (r.Name, r.Raw, (IReadOnlyList<string>)r.WrittenForms)).ToList());
        }

        // A lone CR ends a line too, as YAML and check read it: in a file with no other line break, only the first marker was
        // filled, and nothing said so. It is written back as it was.
        content = content.Replace("\r\n", "\n");
        var lines = content.Split('\n', '\r');

        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var markerMatch = MarkerRegex.Match(line);

            if (!markerMatch.Success)
                continue;

            // #311 (owner decision A): '# tswap: NAME.…' used to fill NAME's value silently; refuse it.
            foreach (Match dotted in MarkerSyntax.DottedMarker.Matches(line))
                throw DottedRefusal(dotted, i + 1);

            // Brief T73 (D2, D3): a tail Parse refuses gets D2's refusal; an accepted tail with marker words never reaches
            // this engine once the dispatch exists, and is refused here; a space-form word after a tail is warned about.
            foreach (Match marker in MarkerSyntax.AnyMarker.Matches(line))
            {
                var tail = marker.Groups[1].Value;
                var parsed = MarkerSyntax.Parse(tail, out var problem);
                if (parsed is null)
                    throw new TswapException(MarkerSyntax.Refusal(tail, i + 1, problem!));
                if (parsed.Words.Count > 0)
                    throw new TswapException(MarkerSyntax.Refusal(tail, i + 1, WordsNotFilledHere));
                if (MarkerSyntax.SpaceFormWarning(tail, line[(marker.Index + marker.Length)..], i + 1) is { } spaceForm)
                    warnings.WriteLine(spaceForm);
            }

            var secretName = markerMatch.Groups[1].Value;

            // Check the secret exists (and, for name:previous, that it has a previous value).
            var previous = secretName.EndsWith(SecretsDb.PreviousSuffix, StringComparison.Ordinal);
            var baseName = previous ? secretName[..^SecretsDb.PreviousSuffix.Length]
                : secretName.EndsWith(SecretsDb.TotpSuffix, StringComparison.Ordinal) ? secretName[..^SecretsDb.TotpSuffix.Length]
                : secretName.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal) ? secretName[..^SecretsDb.DiscardedSuffix.Length]
                : secretName;
            if (!db.Contains(baseName))
            {
                db.ThrowIfUnreadable(baseName);
                throw new Exception($"Secret '{baseName}' not found (line {i + 1})");
            }
            // Brief T16-S2: ':previous' without a previous value fails here, in today's order, from
            // metadata; the value itself is decrypted only for a line that is filled in (Value()).
            var where = $" (line {i + 1})";
            if (previous && !db.HasPreviousValue(baseName))
                db.ResolveToken(secretName, where); // throws the "no previous value" text
            string Value() => db.ResolveToken(secretName, where);
            var burned = db.IsBurnedToken(secretName);

            // Find and replace empty value patterns before the marker
            // Patterns to match:
            // - key: ""  # tswap: name
            // - key: ''  # tswap: name
            // - key: ""# tswap: name
            // - key: ''# tswap: name
            // Also handle YAML/JSON formats with or without quotes

            var beforeMarker = line.Substring(0, markerMatch.Index);
            var markerPart = line.Substring(markerMatch.Index);

            // Try to match empty string patterns (with quotes)
            var match = EmptyValueRegex.Match(beforeMarker);

            if (match.Success)
            {
                var prefix = match.Groups[1].Value;  // "key: "
                var quote = match.Groups[2].Value;   // " or '
                var whitespace = match.Groups[3].Value;  // optional whitespace

                // Escape the secret value for the appropriate quote style
                var value = Value();
                RefuseControlCharactersOnEnvLine(prefix, value, secretName, i + 1);
                // Brief T20 (#315): a single-quoted scalar can't carry a line break or a control
                // character, so such a value is written double-quoted, escaped.
                if (quote == "'" && HasControlCharacter(value))
                    quote = "\"";
                var escapedValue = EscapeForQuote(value, quote);
                if (burned)
                    warnings.WriteLine($"Warning: Secret '{secretName}' is burned (line {i + 1}) — applying anyway; {BurnedAdvice(db, secretName)}");
                // Ensure at least one space before the marker so '#' is a valid YAML comment
                // (without whitespace, key: "value"# tswap: name is not a comment in YAML)
                var sep = whitespace.Length > 0 ? whitespace : " ";
                lines[i] = $"{prefix}{quote}{escapedValue}{quote}{sep}{markerPart}";
                Report(secretName, value, escapedValue);
            }
            else
            {
                // Check for unquoted empty or placeholder pattern
                var unquotedMatch = UnquotedRegex.Match(beforeMarker);

                if (unquotedMatch.Success)
                {
                    var prefix = unquotedMatch.Groups[1].Value;
                    // Default to double quotes for safety
                    var value = Value();
                    RefuseControlCharactersOnEnvLine(prefix, value, secretName, i + 1);
                    var escapedValue = EscapeForQuote(value, "\"");
                    if (burned)
                        warnings.WriteLine($"Warning: Secret '{secretName}' is burned (line {i + 1}) — applying anyway; {BurnedAdvice(db, secretName)}");
                    lines[i] = $"{prefix}\"{escapedValue}\"  {markerPart}";
                    Report(secretName, value, escapedValue);
                }
                else
                {
                    // Value already populated - warn user
                    warnings.WriteLine($"Warning: Line {i + 1} has marker '# tswap: {secretName}' but value appears already populated. Skipping substitution.");
                }
            }
        }

        var text = new System.Text.StringBuilder(content.Length + 64);
        var at = 0;
        foreach (var ch in content)
            if (ch is '\n' or '\r')
                text.Append(lines[at++]).Append(ch);
        text.Append(lines[at]);
        return (text.ToString(),
            applied.Select(r => (r.Name, r.Raw, (IReadOnlyList<string>)r.WrittenForms)).ToList());
    }

    /// <summary>#311: the refusal of a dotted marker (a field, or a typo), naming its line. Brief T73: shared with the
    /// YAML engine and the JSON path.</summary>
    internal static TswapException DottedRefusal(Match dotted, int line)
    {
        var shown = Validation.Printable(dotted.Value);
        return new TswapException((Validation.IsFieldName(dotted.Groups[2].Value)
            ? Validation.FieldTokenMessage(shown, dotted.Groups[1].Value)
            : $"'{shown}' is not a valid marker: a marker is # tswap: NAME, # tswap: NAME:previous, # tswap: NAME:totp or # tswap: NAME:discarded, " +
              "and fields aren't substituted into commands.") + $" (line {line})");
    }

    /// <summary>
    /// The end of a burned line's warning: rotate, or for a marker that gave a TOTP code (code review round 1), the
    /// advice to replace the seed, which can't be rotated; brief T60 (#312): for a <c>:discarded</c> marker, the advice to
    /// drop the value a merge set aside (<see cref="Totp.CommandValues.BurnedAdvice"/>).
    /// </summary>
    internal static string BurnedAdvice(ISecretLookup db, string marker) =>
        (db as Totp.CommandValues)?.BurnedAdvice(marker) ?? "rotate this secret after use";

    /// <summary>
    /// Brief T20 (#315): a line whose separator (the last non-space character of the prefix) is
    /// <c>=</c> is .env-style, where parsers disagree on escapes (Docker's <c>--env-file</c> reads quotes
    /// literally), so a value with a control character can't be written correctly there. The refusal
    /// names the line and the marker, never the value.
    /// </summary>
    private static void RefuseControlCharactersOnEnvLine(string prefix, string value, string marker, int line)
    {
        if (prefix.TrimEnd() is [.., '='] && HasControlCharacter(value))
            throw new TswapException(
                $"Line {line}: '# tswap: {marker}' is on a KEY= line, which can't carry a value with line breaks or control characters. Use a YAML file, or pass the value with a {{{{{marker}}}}} token.");
    }

    private static string EscapeForQuote(string value, string quoteChar) => quoteChar switch
    {
        "\"" => EscapeForDoubleQuotes(value),
        // Escape single quotes for YAML: ' becomes ''
        // Backslashes don't need escaping in YAML single quotes
        "'" => value.Replace("'", "''"),
        _ => value,
    };

    /// <summary>
    /// Brief T20 (#315): a character a quoted scalar can't carry raw — below U+0020, U+007F, the
    /// three YAML also folds as line breaks inside double quotes (U+0085, U+2028, U+2029), and the rest
    /// of YAML's non-printables (the C1 controls U+0080–U+009F, U+FFFE, U+FFFF; GLM code review).
    /// </summary>
    internal static bool IsControlCharacter(char c) =>
        c < ' ' || c is >= '\u007F' and <= '\u009F' or '\u2028' or '\u2029' or '\uFFFE' or '\uFFFF';

    internal static bool HasControlCharacter(string value) => value.Any(IsControlCharacter);

    /// <summary>
    /// The value as the inside of a double-quoted string, which YAML double quotes and JSON strings
    /// both decode back byte for byte: <c>\</c> and <c>"</c> escaped, LF, CR and TAB as <c>\n</c>,
    /// <c>\r</c>, <c>\t</c>, every other control character as <c>\uXXXX</c>. A value without a control
    /// character is escaped as before (backslash first, then the quote).
    /// </summary>
    internal static string EscapeForDoubleQuotes(string value)
    {
        var sb = new System.Text.StringBuilder(value.Length + 8);
        foreach (var c in value)
        {
            switch (c)
            {
                case '\\': sb.Append(@"\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append(@"\n"); break;
                case '\r': sb.Append(@"\r"); break;
                case '\t': sb.Append(@"\t"); break;
                case var _ when IsControlCharacter(c): sb.Append($@"\u{(int)c:X4}"); break;
                default: sb.Append(c); break;
            }
        }
        return sb.ToString();
    }
}
