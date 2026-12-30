using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecretLocator;
using SecretLocator.Yaml;

namespace TswapCore.Markers;

/// <summary>
/// Brief B4a (#171), D3: the JSON engine, the JSON half of T73 D4. Parser-first: it reads with
/// <see cref="JsonScalarReader"/>, and every marker is a whole string value that reader returns, never a line. Every value
/// is written in the relaxed encoder's spelling, the result re-read and compared with the original, and nothing filled,
/// warned or reported unless every step passes. A refusal names lines, markers, tokens and fields only, never a value.
/// </summary>
internal static class JsonMarkerFill
{
    private sealed record Marker(int Line, string Tail, MarkerSyntax.ParsedMarker Parsed, int Start, int End, string RestOfValue);

    /// <summary>A string scalar or a comment with its span in characters of the decoded text.</summary>
    private sealed record Spanned(ScannedScalar? Scalar, ScannedComment? Comment, int Start, int End);

    private static string JK(int line, string tail) =>
        $"Line {line}: '# tswap: {Validation.Printable(tail)}' is a JSON property name; a marker fills a value (\"key\": \"# tswap: {Validation.Printable(tail)}\"), so nothing was filled.";

    private static string JM(int line) =>
        $"Line {line}: '# tswap:' text in a JSON string or comment that isn't a whole marker string (\"key\": \"# tswap: NAME:json\"); nothing was filled.";

    private static JsonFillStyleException PlainRefusal(int line, string tail, string token, string plainType) =>
        new($"Line {line}: '# tswap: {Validation.Printable(tail)}': the value of '{token}' can't be written exactly as a JSON " +
            $"number of its plain-type ({plainType}), so nothing was filled. Drop ':plain' to fill it as a JSON string.");

    private static JsonFillStyleException StringRefusal(int line, string tail, string token) =>
        new($"Line {line}: '# tswap: {Validation.Printable(tail)}': the value of '{token}' can't be written exactly as a JSON " +
            "string, so nothing was filled.");

    /// <summary>
    /// Brief B4a: fills a JSON-family file's markers (T73 D3's path, step 3). Same contract as
    /// <see cref="MarkerFill.Fill"/>: the filled text (every character outside the marker tokens kept, a leading U+FEFF
    /// included) and the report rows for run's masking (token, value, one row per <see cref="Spellings"/> entry) in file
    /// order; the warnings only once everything passed.
    /// </summary>
    public static (string Content, List<(string Token, string Raw, string Written)> Applied) Fill(
        string content, ISecretLookup db, TextWriter warnings, string fileName) =>
        Run(content, db, warnings, fileName, null);

    /// <summary>
    /// Brief B4a: the one core. <paramref name="only"/> null: every marker (<see cref="Fill"/>). Otherwise only the
    /// marker tokens whose opening quote is at a character offset in <paramref name="only"/>: steps 0, 1, 3, 4 and 5 for
    /// them, step 2 judging only them, every other string, comment or marker-shaped text left alone (B4b's FillInserted
    /// builds on it). An offset in <paramref name="only"/> that isn't a string token holding marker text is a planning
    /// bug: <see cref="InvalidOperationException"/>.
    /// </summary>
    internal static (string Content, List<(string Token, string Raw, string Written)> Applied) Run(
        string content, ISecretLookup db, TextWriter warnings, string fileName, IReadOnlySet<int>? only)
    {
        // 0. Size and text.
        if (content.Length > MarkerFill.MaxLength)
            throw new TswapException(MarkerFill.SizeText);
        var file = Validation.Printable(Path.GetFileName(fileName));
        if (UnicodeText.FindLoneSurrogate(content) is not null)
            throw new TswapException(Unreadable(file));

        // 1. Read.
        var read = Read(content);
        string At(int? line) => line is { } l ? $" (line {l})" : "";
        switch (read.Failure?.Reason)
        {
            case "parse-error":
                throw new TswapException($"{file} isn't valid JSON{At(read.Failure.Line)}, so its markers can't be filled. Make it JSON, or give it an extension tswap fills line by line.");
            case "too-deep":
                throw new TswapException($"{file} nests deeper than 64 levels{At(read.Failure.Line)}, so its markers can't be filled.");
            case not null:
                throw new TswapException(Unreadable(file));
        }
        var items = Spans(content, read);

        // 2. Markers: one pass over the string scalars and comments in Start order.
        var markers = only is null ? JudgeAll(content, items) : JudgeOnly(content, items, only);

        // 3. Values, per marker in file order.
        var targets = new List<JsonFillTarget>();
        var reports = new List<(string Token, string Raw, string Written)>();
        var burned = new List<bool>();
        var plainTypes = new List<string?>();
        foreach (var (line, tail, parsed, start, end, _) in markers)
        {
            var token = parsed.Token;
            if (!db.Contains(parsed.Name))
            {
                db.ThrowIfUnreadable(parsed.Name);
                throw new Exception($"Secret '{parsed.Name}' not found (line {line})");
            }
            var where = $" (line {line})";
            if (parsed.Suffix == "previous" && !db.HasPreviousValue(parsed.Name))
                db.ResolveToken(token, where); // throws the "no previous value" text

            string value, written;
            string? plainType = null;
            var plain = parsed.Words.Contains("plain");
            if (plain)
            {
                // The field first, metadata only: a marker refused for it decrypts nothing (T73 D4.5). The YAML engine's texts.
                plainType = db.FieldValue(parsed.Name, Fields.FieldRules.PlainTypeField);
                if (plainType is null)
                    throw new TswapException(
                        $"Line {line}: '# tswap: {Validation.Printable(tail)}': '{parsed.Name}' has no plain-type field, so its value can't be written unquoted; nothing was filled. Set it with 'tswap field set {parsed.Name} plain-type=…' (docs/commands.md, \"Marker words\").");
                if (!YamlTypes.TryParsePlainType(plainType, out _, out _))
                    throw new TswapException(
                        $"Line {line}: '# tswap: {Validation.Printable(tail)}': '{parsed.Name}' has the field plain-type '{Fields.FieldRules.Escape(plainType)}', which tswap can't read, so its value can't be written unquoted; nothing was filled. Fix it with 'tswap field set {parsed.Name} plain-type=…'.");
                value = db.ResolveToken(token, where);
                // D4: a JSON number is resolved on its token text; JSON's own grammar is checked by the re-read (step 5).
                if (YamlTypes.PlainTypeOf(value) != plainType)
                    throw PlainRefusal(line, tail, token, plainType);
                written = value;
                reports.Add((token, value, value));
            }
            else
            {
                value = db.ResolveToken(token, where);
                string encoded;
                try
                {
                    encoded = JsonEncodedText.Encode(value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping).Value;
                }
                catch (Exception)
                {
                    // A lone surrogate (ArgumentException) or any other failure; the exception and its text are dropped.
                    throw StringRefusal(line, tail, token);
                }
                written = "\"" + encoded + "\"";
                foreach (var spelling in Spellings(value))
                    reports.Add((token, value, spelling));
            }
            targets.Add(new JsonFillTarget(start, end, written, plain, value));
            burned.Add(db.IsBurnedToken(token));
            plainTypes.Add(plainType);
        }

        // 4. Write, last span first.
        var filled = Write(content, targets);

        // 5. Verify.
        var culprit = Verify(content, filled, targets);
        if (culprit >= 0)
        {
            var (line, tail, parsed, _, _, _) = markers[culprit];
            if (parsed.Words.Contains("plain"))
                throw PlainRefusal(line, tail, parsed.Token, plainTypes[culprit]!);
            throw new JsonFillStyleException(MarkerFill.StructureRefusal(line, tail));
        }

        // 6. Only then, and only for Fill: the warnings, in file order.
        if (only is null)
        {
            for (var i = 0; i < markers.Count; i++)
            {
                var m = markers[i];
                if (MarkerSyntax.SpaceFormWarning(m.Tail, m.RestOfValue, m.Line) is { } spaceForm)
                    warnings.WriteLine(spaceForm);
                if (burned[i])
                    warnings.WriteLine($"Warning: Secret '{m.Parsed.Token}' is burned (line {m.Line}) — applying anyway; {Apply.BurnedAdvice(db, m.Parsed.Token)}");
            }
        }
        return (filled, reports);
    }

    /// <summary>Brief B4b: Fill restricted to the marker tokens whose opening quote is at a character offset in markerStarts
    /// (B3a D7's FillInserted for JSON). Style refusals throw MarkerStyleException.</summary>
    internal static string FillInserted(string content, IReadOnlySet<int> markerStarts, ISecretLookup lookup)
    {
        try
        {
            return Run(content, lookup, TextWriter.Null, "<extract plan>.json", markerStarts).Content;
        }
        catch (JsonFillStyleException ex)
        {
            // B4b D4: MarkerStyleException is sealed, so B4a's type is rethrown as it, with the same text and no inner exception.
            throw new MarkerStyleException(ex.Message);
        }
    }

    /// <summary>
    /// #500: every string of <paramref name="content"/> (property names included; the value null when it can't be decoded)
    /// with its span in characters, quotes included, in file order; or null and the <paramref name="problem"/> when the
    /// fill couldn't read the text.
    /// </summary>
    internal static List<(int Start, int End, bool IsKey, string? Value)>? ReadStrings(string content, out string problem)
    {
        problem = "";
        if (content.Length > MarkerFill.MaxLength)
            problem = "it is larger than 4 MiB";
        else if (UnicodeText.FindLoneSurrogate(content) is not null)
            problem = "it holds a lone surrogate";
        if (problem.Length > 0)
            return null;
        var read = Read(content);
        if (read.Failure is { } failure)
        {
            problem = (failure.Reason == "too-deep" ? "it nests deeper than 64 levels" : "it isn't valid JSON")
                      + (failure.Line is { } line ? $", line {line}" : "");
            return null;
        }
        return [.. Spans(content, read).Where(static s => s.Scalar is not null)
            .Select(static s => (s.Start, s.End, s.Scalar!.IsKey, s.Scalar.Value))];
    }

    /// <summary>#500: steps 0 to 2 of <see cref="Fill"/> alone: throws what it would throw for the text's markers, looking nothing up.</summary>
    internal static void CheckMarkers(string content)
    {
        if (content.Length > MarkerFill.MaxLength)
            throw new TswapException(MarkerFill.SizeText);
        JudgeAll(content, Spans(content, Read(content)));
    }

    private static string Unreadable(string file) => $"{file} couldn't be read as JSON, so its markers can't be filled.";

    /// <summary>The one read: the text's UTF-8 bytes, read, and zeroed in a finally (GLM r1 m7).</summary>
    private static ReadResult Read(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        try
        {
            return JsonScalarReader.Read(bytes);
        }
        finally
        {
            Array.Clear(bytes);
        }
    }

    private static bool IsString(ScannedScalar s) => s.JsonType is JsonTokenType.String or JsonTokenType.PropertyName;

    /// <summary>D2: every string scalar and comment of a completed read, with character spans, in Start order.</summary>
    private static List<Spanned> Spans(string text, ReadResult read)
    {
        var strings = read.Scalars.Where(IsString).ToList();
        var offsets = strings.SelectMany(s => new[] { s.Start, s.End })
            .Concat(read.Comments.SelectMany(c => new[] { c.Start, c.End }))
            .Distinct().Order().ToList();
        var chars = Utf8Offsets.ToChars(text, offsets);
        var at = new Dictionary<int, int>(offsets.Count);
        for (var i = 0; i < offsets.Count; i++)
            at[offsets[i]] = chars[i];
        return strings.Select(s => new Spanned(s, null, at[s.Start], at[s.End]))
            .Concat(read.Comments.Select(c => new Spanned(null, c, at[c.Start], at[c.End])))
            .OrderBy(x => x.Start).ToList();
    }

    /// <summary>Step 2 for Fill: every string and comment is judged; any marker-shaped text that isn't a whole marker string is JM.</summary>
    private static List<Marker> JudgeAll(string content, List<Spanned> items)
    {
        var markers = new List<Marker>();
        foreach (var item in items)
        {
            if (item.Comment is { } comment)
            {
                if (MarkerSyntax.MarkerShaped.IsMatch(comment.Text))
                    throw new TswapException(JM(comment.Line));
                continue;
            }
            if (Judge(content, item) is { } marker)
                markers.Add(marker);
        }
        return markers;
    }

    /// <summary>Step 2 for Run with only: the listed tokens alone are judged; each must hold marker-shaped text.</summary>
    private static List<Marker> JudgeOnly(string content, List<Spanned> items, IReadOnlySet<int> only)
    {
        var listed = items.Where(x => x.Scalar is not null && only.Contains(x.Start)).ToList();
        if (listed.Count != only.Count)
            throw new InvalidOperationException("An offset to fill isn't the opening quote of a string token.");
        var markers = new List<Marker>();
        foreach (var item in listed)
            markers.Add(Judge(content, item)
                        ?? throw new InvalidOperationException("A token to fill holds no marker text."));
        return markers;
    }

    /// <summary>
    /// One string token: null when it holds no marker-shaped text; the marker when its decoded value is a whole marker
    /// string; otherwise the refusal (T73 D3.2's checks, then JK, JW and the json check; any other marker-shaped text JM).
    /// </summary>
    private static Marker? Judge(string content, Spanned item)
    {
        var scalar = item.Scalar!;
        if (scalar.Value is not { } value)
        {
            // An undecodable string (a lone surrogate escape): its raw text decides.
            if (MarkerSyntax.MarkerShaped.Match(content, item.Start, item.End - item.Start).Success)
                throw new TswapException(JM(scalar.Line));
            return null;
        }
        var shaped = MarkerSyntax.MarkerShaped.Match(value);
        if (!shaped.Success)
            return null;
        if (shaped.Index != 0)
            throw new TswapException(JM(scalar.Line));

        var line = scalar.Line;
        if (MarkerSyntax.DottedMarker.Match(value) is { Success: true, Index: 0 } dotted)
            throw Apply.DottedRefusal(dotted, line);
        var any = MarkerSyntax.AnyMarker.Match(value);
        if (!any.Success || any.Index != 0)
            throw new TswapException(MarkerSyntax.Refusal(MarkerFill.JsonTailWithoutName(value), line, MarkerSyntax.UnknownPartReason));
        var tail = any.Groups[1].Value;
        var parsed = MarkerSyntax.Parse(tail, out var problem)
                     ?? throw new TswapException(MarkerSyntax.Refusal(tail, line, problem!));
        // JK before the json check, so a property name is never told to add ':json' (GLM r1 m11).
        if (scalar.IsKey)
            throw new TswapException(JK(line, tail));
        // JW: the whole decoded value is the marker; anything but white space after it gets JM's text.
        var rest = value[(any.Index + any.Length)..];
        if (rest.Any(c => !char.IsWhiteSpace(c)))
            throw new TswapException(JM(line));
        if (!parsed.Words.Contains("json"))
        {
            var shown = Validation.Printable(tail);
            throw MarkerSyntax.Parse($"{tail}:json", out _) is null
                ? new TswapException($"'# tswap: {shown}' in a JSON file needs the json word (line {line}).")
                : new TswapException($"'# tswap: {shown}' in a JSON file needs the json word: \"# tswap: {shown}:json\" (line {line}).");
        }
        return new Marker(line, tail, parsed, item.Start, item.End, rest);
    }

    private static string Write(string original, IEnumerable<JsonFillTarget> targets)
    {
        var text = original;
        foreach (var t in targets.OrderByDescending(t => t.Start))
            text = string.Concat(text.AsSpan(0, t.Start), t.Written, text.AsSpan(t.End));
        return text;
    }

    /// <summary>
    /// D3 step 5, the JSON form of T73 D7: the index of the first target whose fill alone fails (the whole fill first;
    /// then each target alone, in order; the first target when none fails alone), or -1 when <paramref name="filled"/>
    /// verifies. A read failure is a failure, its reason dropped.
    /// </summary>
    internal static int Verify(string original, string filled, IReadOnlyList<JsonFillTarget> targets)
    {
        if (UnicodeText.FindLoneSurrogate(original) is not null)
            return targets.Count > 0 ? 0 : -1;
        var before = Read(original);
        if (before.Failure is not null)
            return targets.Count > 0 ? 0 : -1;
        var spans = ScalarSpans(original, before);
        if (Holds(original, before, spans, filled, targets))
            return -1;
        for (var i = 0; i < targets.Count; i++)
            if (!Holds(original, before, spans, Write(original, [targets[i]]), [targets[i]]))
                return i;
        return 0;
    }

    /// <summary>Every scalar's span in characters, in the read's order.</summary>
    private static List<(int Start, int End)> ScalarSpans(string text, ReadResult read)
    {
        var offsets = read.Scalars.SelectMany(s => new[] { s.Start, s.End }).Distinct().Order().ToList();
        var chars = Utf8Offsets.ToChars(text, offsets);
        var at = new Dictionary<int, int>(offsets.Count);
        for (var i = 0; i < offsets.Count; i++)
            at[offsets[i]] = chars[i];
        return read.Scalars.Select(s => (at[s.Start], at[s.End])).ToList();
    }

    private static bool Holds(string original, ReadResult before, List<(int Start, int End)> spans, string filled,
        IReadOnlyList<JsonFillTarget> targets)
    {
        if (UnicodeText.FindLoneSurrogate(filled) is not null)
            return false;
        var after = Read(filled);
        if (after.Failure is not null)
            return false;

        // Each target is a string value of the original, at its span.
        var byScalar = new Dictionary<int, JsonFillTarget>();
        foreach (var t in targets)
        {
            var index = spans.FindIndex(s => s.Start == t.Start && s.End == t.End);
            if (index < 0 || before.Scalars[index] is not { IsKey: false, JsonType: JsonTokenType.String })
                return false;
            byScalar[index] = t;
        }

        // The scalars pair one to one, in order: kind, duplicate flag and path; untouched ones keep type and value.
        if (before.Scalars.Count != after.Scalars.Count)
            return false;
        for (var i = 0; i < before.Scalars.Count; i++)
        {
            var (b, a) = (before.Scalars[i], after.Scalars[i]);
            if (b.IsKey != a.IsKey || b.DuplicateKey != a.DuplicateKey || !b.Path.Segments().SequenceEqual(a.Path.Segments()))
                return false;
            if (byScalar.TryGetValue(i, out var t))
            {
                var type = t.Plain ? JsonTokenType.Number : JsonTokenType.String;
                if (a.JsonType != type || !string.Equals(a.Value, t.Value, StringComparison.Ordinal))
                    return false;
            }
            else if (a.JsonType != b.JsonType || !string.Equals(a.Value, b.Value, StringComparison.Ordinal))
            {
                return false;
            }
        }

        // The comments pair one to one with equal text.
        if (before.Comments.Count != after.Comments.Count)
            return false;
        for (var i = 0; i < before.Comments.Count; i++)
            if (!string.Equals(before.Comments[i].Text, after.Comments[i].Text, StringComparison.Ordinal))
                return false;

        // Untouched text: the marker tokens put back over the written spans give the original.
        var rebuilt = new StringBuilder(original.Length);
        var from = 0;
        var shift = 0;
        foreach (var t in targets.OrderBy(t => t.Start))
        {
            var start = t.Start + shift;
            var end = start + t.Written.Length;
            if (start < from || end > filled.Length)
                return false;
            rebuilt.Append(filled, from, start - from).Append(original, t.Start, t.End - t.Start);
            from = end;
            shift += t.Written.Length - (t.End - t.Start);
        }
        rebuilt.Append(filled, from, filled.Length - from);
        return string.Equals(rebuilt.ToString(), original, StringComparison.Ordinal);
    }

    // ---- the reported spellings (D3 step 3, controller ruling on MiMo r1 C-1 and r2 C-1) ----

    /// <summary>
    /// The spellings of a string value that <c>run</c> masks, deduplicated (ordinal), in D3's order: 1 the value; 2 the
    /// relaxed encoder's (what the fill writes); 3 .NET's default encoder's; 4 that with every <c>\uXXXX</c> escape's hex
    /// lower-cased; 5 and 6 Python's ensure_ascii form, lower- and upper-case hex; 7 tswap's YAML double-quoted spelling;
    /// 8 Go's encoding/json (1.22 and later); 9 Go before 1.22; 10 PHP's json_encode, default flags; 11 JavaScript's
    /// JSON.stringify. Every spelling is the inside of the string, without its quotes. The value holds no lone surrogate
    /// (the fill refuses one first). Since T77 (0.3.5), run also matches every escaped spelling through the decoded
    /// view; this list is a fast path.
    /// </summary>
    internal static IReadOnlyList<string> Spellings(string value)
    {
        var dotnetDefault = JsonEncodedText.Encode(value).Value;
        string[] all =
        [
            value,
            JsonEncodedText.Encode(value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping).Value,
            dotnetDefault,
            LowerCaseUnicodeEscapes(dotnetDefault),
            EnsureAscii(value, upperCase: false),
            EnsureAscii(value, upperCase: true),
            Apply.EscapeForDoubleQuotes(value),
            GoMarshal(value, shortBackspaceAndFormFeed: true),
            GoMarshal(value, shortBackspaceAndFormFeed: false),
            PhpJsonEncode(value),
            JavaScriptStringify(value),
        ];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return all.Where(seen.Add).ToList();
    }

    // A backslash and 'u', kept apart in the source so no tool turns them into a character.
    private const string BackslashU = "\\" + "u";

    private static string Escape4(int unit, bool upperCase) => BackslashU + unit.ToString(upperCase ? "X4" : "x4");

    /// <summary>Spelling 4: escapes scanned left to right; a <c>\\</c> pair (or any other two-character escape) is skipped.</summary>
    private static string LowerCaseUnicodeEscapes(string escaped)
    {
        var sb = new StringBuilder(escaped.Length);
        for (var i = 0; i < escaped.Length;)
        {
            if (escaped[i] == '\\' && i + 1 < escaped.Length)
            {
                if (escaped[i + 1] == 'u' && i + 6 <= escaped.Length)
                {
                    sb.Append(BackslashU).Append(escaped.AsSpan(i + 2, 4).ToString().ToLowerInvariant());
                    i += 6;
                }
                else
                {
                    sb.Append(escaped, i, 2);
                    i += 2;
                }
            }
            else
            {
                sb.Append(escaped[i]);
                i++;
            }
        }
        return sb.ToString();
    }

    /// <summary>The short escapes the JSON grammar has for control characters.</summary>
    private static string? ShortControl(char c) => c switch
    {
        '\b' => "\\b",
        '\f' => "\\f",
        '\n' => "\\n",
        '\r' => "\\r",
        '\t' => "\\t",
        _ => null,
    };

    /// <summary>
    /// Spellings 5 and 6, CPython's py_encode_basestring_ascii: <c>"</c> and <c>\</c> escaped, the five short forms,
    /// every other UTF-16 unit outside U+0020-U+007E as <c>\uXXXX</c>, the rest raw.
    /// </summary>
    private static string EnsureAscii(string value, bool upperCase)
    {
        var sb = new StringBuilder(value.Length + 16);
        foreach (var c in value)
        {
            if (c == '"') sb.Append("\\\"");
            else if (c == '\\') sb.Append("\\\\");
            else if (ShortControl(c) is { } s) sb.Append(s);
            else if (c is >= ' ' and <= '~') sb.Append(c);
            else sb.Append(Escape4(c, upperCase));
        }
        return sb.ToString();
    }

    /// <summary>
    /// Spellings 8 and 9, Go's encoding/json appendString with HTML escaping on: <c>"</c> and <c>\</c> escaped;
    /// <c>\n \r \t</c> short, and <c>\b \f</c> short from Go 1.22 (before it <c>\u0008</c>, <c>\u000c</c>); every other C0
    /// control as <c>\u00xx</c>; <c>&lt; &gt; &amp;</c> as <c>< > &</c>; U+2028 and U+2029 escaped;
    /// everything else raw (DEL included).
    /// </summary>
    private static string GoMarshal(string value, bool shortBackspaceAndFormFeed)
    {
        var sb = new StringBuilder(value.Length + 16);
        foreach (var c in value)
        {
            if (c == '"') sb.Append("\\\"");
            else if (c == '\\') sb.Append("\\\\");
            else if (c is '\n' or '\r' or '\t' || (shortBackspaceAndFormFeed && c is '\b' or '\f')) sb.Append(ShortControl(c));
            else if (c < ' ' || c is '<' or '>' or '&' || c == (char)0x2028 || c == (char)0x2029) sb.Append(Escape4(c, upperCase: false));
            else sb.Append(c);
        }
        return sb.ToString();
    }

    /// <summary>
    /// Spelling 10, php-src's php_json_escape_string with default flags: <c>"</c>, <c>\</c> and <c>/</c> escaped, the
    /// five short forms, every other C0 control and every non-ASCII UTF-16 unit as <c>\uxxxx</c>, the rest raw (DEL
    /// included).
    /// </summary>
    private static string PhpJsonEncode(string value)
    {
        var sb = new StringBuilder(value.Length + 16);
        foreach (var c in value)
        {
            if (c == '"') sb.Append("\\\"");
            else if (c == '\\') sb.Append("\\\\");
            else if (c == '/') sb.Append("\\/");
            else if (ShortControl(c) is { } s) sb.Append(s);
            else if (c < ' ' || c >= (char)0x80) sb.Append(Escape4(c, upperCase: false));
            else sb.Append(c);
        }
        return sb.ToString();
    }

    /// <summary>
    /// Spelling 11, ECMA-262's QuoteJSONString: <c>"</c> and <c>\</c> escaped, the five short forms, every other code unit
    /// below U+0020 as <c>\uxxxx</c> (lower-case), everything else raw.
    /// </summary>
    private static string JavaScriptStringify(string value)
    {
        var sb = new StringBuilder(value.Length + 16);
        foreach (var c in value)
        {
            if (c == '"') sb.Append("\\\"");
            else if (c == '\\') sb.Append("\\\\");
            else if (ShortControl(c) is { } s) sb.Append(s);
            else if (c < ' ') sb.Append(Escape4(c, upperCase: false));
            else sb.Append(c);
        }
        return sb.ToString();
    }
}

/// <summary>
/// Brief B4a, D3 step 5: one write. Start and End are character offsets of the marker token (quotes included) in the
/// original; Written is the text written over it; Plain says it must read back as a Number whose token text is Value,
/// otherwise as a String whose value is Value.
/// </summary>
internal sealed record JsonFillTarget(int Start, int End, string Written, bool Plain, string Value);

/// <summary>
/// Brief B4a: JsonPlainRefusal, JsonStringRefusal and the structure refusal, typed so B4b can tell a style refusal from a
/// planning bug (B3a D7). Never given an inner exception (GLM r2 m9).
/// </summary>
internal sealed class JsonFillStyleException(string message) : TswapException(message);
