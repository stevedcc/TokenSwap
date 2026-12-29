using SecretLocator;
using TswapCore.Agent;
using TswapCore.Extract;

namespace TswapCli;

/// <summary>
/// Brief T72b (#171), D11: the report's line templates. <c>&lt;x&gt;</c> is a hole for one rendered component (a
/// <see cref="RedactedText"/>), <c>&lt;n&gt;</c> for a number. The renderer fills these very templates
/// (<see cref="Fill"/>), and the invariant test compares every printed line with them, so there is no test copy to drift.
/// </summary>
internal static class ReportTemplates
{
    public const string X = "<x>";
    public const string N = "<n>";

    public const string FileHeader = "<x>:";
    public const string ConvertedNew = "  ✓ line <n>  <x> -> <x> (new): would convert";
    public const string ConvertedRun = "  ✓ line <n>  <x> -> <x> (same value as earlier in this run): would convert";
    public const string ConvertedCapability = "  ✓ line <n>  <x> -> <x> (new; a capability URL): would convert";

    // Brief B3a (#171), D11: reuse from the vault (a dry run appends ": would convert").
    public const string ConvertedVault = "  ✓ line <n>  <x> -> <x> (already in the vault): would convert";
    public const string ConvertedVaultBurned = "  ✓ line <n>  <x> -> <x> (already in the vault, burned: rotate it): would convert";
    public const string ConvertedPrevious =
        "  ✓ line <n>  <x> -> <x>:previous (already in the vault as the value before <x>'s last rotation): would convert";
    public const string ConvertedPreviousBurned =
        "  ✓ line <n>  <x> -> <x>:previous (already in the vault as the value before <x>'s last rotation, burned: rotate it): would convert";

    /// <summary>D11 (MiMo r2 M-7): a value a merge set aside; its reason stays <c>not-storable</c>.</summary>
    public const string SetAside =
        "  ⚠ line <n>  <x>: plaintext secret would be left in place: it is a value a merge set aside on <x> (see 'tswap conflicts <x>'). Move it out by hand, before anything else reads this file.";
    public const string WouldAttach = "      would attach (if the value is the one typed at rule add) to <x> as field <x>";
    public const string LeftStored = "  ⚠ line <n>  <x> -> <x>: plaintext secret would be left in place (would be stored). {0} {1}";

    /// <summary>
    /// Brief B5f (#557), item A: a value's <c>elsewhere</c> repeats in one file, one line: its secret's name, the number of
    /// repeats ({0}: <c>time</c> or <c>times</c>) and their lines ({1}: <c>line</c> or <c>lines</c>; the hole holds the line
    /// numbers, comma-separated); {2} the reason sentence, {3} the advice.
    /// </summary>
    public const string ElsewhereRepeats =
        "  ⚠ <x>: repeated <n> {0} elsewhere ({1} <x>): plaintext secret would be left in place (would be stored). {2} {3}";

    /// <summary>Brief B5f (#557), item A: <see cref="ElsewhereRepeats"/> filled but for its holes.</summary>
    public static string ElsewhereRepeatsLine(int count, int lines) =>
        string.Format(ElsewhereRepeats, count == 1 ? "time" : "times", lines == 1 ? "line" : "lines", ReasonSentences[ItemReasons.Elsewhere], MoveOut);
    public const string NotStored =
        "  ⚠ line <n>  <x>: plaintext secret would be left in place, not stored: tswap can't store this value exactly. Move it out by hand, before anything else reads this file.";
    public const string Suspicious =
        "  ? line <n>  <x>: may be a secret; would not be stored. If it is one, store it with 'tswap ingest' and replace it by hand.";
    /// <summary>Brief B5c (#557 finding 5), D5: a text block that reads as configuration (never its text).</summary>
    public const string SuspiciousEmbedded =
        "  ? line <n>  <x>: a text block that reads as configuration holds a key that may name a secret; nothing in it would be stored. Move its secrets out by hand (tswap ingest) and run extract again.";
    public const string Note = "  · line <n>  <x>: the attach rule for this location does nothing ({0})";
    /// <summary>B3a D6: a <c>consumers</c> line not recorded (the key path and the record's name, never the line).</summary>
    public const string ConsumersSkipped =
        "  · line <n>  <x>: not recorded in <x>'s consumers field (too long, a character a field can't hold, or a stored value in it)";
    /// <summary>#534: the same note for a file path with a line break in it: the field has one entry per line.</summary>
    public const string ConsumersLineBreak =
        "  · line <n>  <x>: not recorded in <x>'s consumers field (a line break in the file's path; the field has one entry per line)";
    /// <summary>#662: a JSON marker without the word <c>json</c> (never its text).</summary>
    public const string MarkerWithoutJson =
        "  · line <n>  <x>: a tswap marker without the word 'json', left as it is. apply and run refuse this file until the marker has it, right after its name: '# tswap: NAME:json'.";
    /// <summary>Brief B3b (#171), D7: a real run's attached item, then one line per surviving attachment.</summary>
    public const string Attached = "  ✓ line <n>  <x>: kept in place as a setting (an operator rule; not stored)";
    public const string AttachedTo = "      attached to <x> as field <x>";

    /// <summary>Brief B5g (#557), item 0: under an item, with <c>-v</c>: every rule that made it one (rules, never a value).</summary>
    public const string WhyLine = "      why: <x>";

    /// <summary>Brief B5g (#557), item 0: under a collapsed elsewhere line, with <c>-v</c>: one repeat's explanation.</summary>
    public const string WhyRepeatLine = "      why, line <n>: <x>";

    /// <summary>Brief B5g (#557), item 0: with <c>-v</c>, a value a rule hit that ended with no item, and what silenced it.</summary>
    public const string SilencedLine = "  · line <n>  <x>: silenced: <x>";

    /// <summary>Brief B3b (#171), D7: a field note; <c>{0}</c> from <see cref="FieldNoteTexts"/>.</summary>
    public const string FieldNote = "  · line <n>  <x>: not attached to <x> as field <x> ({0})";

    /// <summary>Brief B3b (#171), D7: the field notes' texts, by code (<c>field-kept</c>'s hole is the label, or <c>none</c>).</summary>
    public static readonly IReadOnlyDictionary<string, string> FieldNoteTexts = new Dictionary<string, string>
    {
        ["field-kept"] = "that field there has another label (<x>) or was deleted, and tswap keeps it",
        ["field-name-collision"] = "another rule's value took that field first",
        ["field-skipped-name"] = "the key doesn't make a valid field name",
        ["field-skipped-value"] = "the value can't be held in a field",
        ["field-skipped-label"] = "the rule's label can't be a field label",
        ["field-skipped-secret"] = "the value holds a stored or planned secret value",
        ["field-skipped-cap"] = "the secret's fields would be over their limits",
    };

    public const string NoteNotInFile = "  · <x>: the attach rule for this location does nothing (no value at this location in the file)";
    public const string NotRead = "<x>: not read ({0})";
    public const string NotReadLine = "<x>: not read ({0}, line <n>)";
    public const string NotReadLineColumn = "<x>: not read ({0}, line <n>, column <n>)";

    /// <summary>Brief B5b (#557), item 1: settings are left in the file, not stored; a setting line names no secret.</summary>
    public const string SettingsHeading =
        "Possibly settings (left in the file, not stored as secrets; the rule shown lets the operator keep one as a field on the secret beside it):";
    public const string SettingLine = "  <x> line <n>: <x> ({0})";

    /// <summary>Brief B5d (#557), decision 1: a suggestion's ID and the option that would store it (both generated).</summary>
    public const string ConvertLine = "    <x>: to store it as a secret, run extract with --convert <x>";

    /// <summary>Brief B5b (#557), item 1: a setting with no target: the JSON <c>ruleNote</c>, and (indented) the text line.</summary>
    public const string NoTargetNote = SettingShapes.NoTargetNote;
    public const string NoTargetLine = "    " + NoTargetNote;
    public const string RuleLine = "    sudo tswap extract rule add attach-setting '<x>'";
    public const string RuleNoteLine = "    {0}";

    public const string Summary =
        "Summary (dry run): <n> would be converted (<n> new, <n> same value as earlier in this run{4}), <n> {0} would be left in place (<n> not stored), <n> {1} would not be stored, <n> {2} not read, <n> other {3} not read (extract reads YAML and JSON only).";

    /// <summary>Brief B3a (#171), D11: a real run's summary.</summary>
    public const string RealSummary =
        "Summary: <n> converted (<n> new, <n> same value as earlier in this run{4}){5}, <n> {0} left in place (<n> not stored), <n> {1} not stored, <n> {2} not read, <n> other {3} not read (extract reads YAML and JSON only).";

    /// <summary>
    /// Brief B3a (#171), D11: an item template as a real run prints it: without <c>: would convert</c>, "would be left in
    /// place" and "would be stored".
    /// </summary>
    public static string Real(string template) => template
        .Replace(": would convert", "", StringComparison.Ordinal)
        .Replace("plaintext secret would be left in place (would be stored)", "plaintext secret left in place (stored)", StringComparison.Ordinal)
        .Replace("plaintext secret would be left in place", "plaintext secret left in place", StringComparison.Ordinal)
        .Replace("may be a secret; would not be stored.", "may be a secret; not stored.", StringComparison.Ordinal)
        .Replace("nothing in it would be stored.", "nothing in it was stored.", StringComparison.Ordinal);

    /// <summary>D11: a left-in-place line with no advice (a <c>changed</c> item: run extract again).</summary>
    public const string LeftStoredNoAdvice = "  ⚠ line <n>  <x> -> <x>: plaintext secret would be left in place (would be stored). {0}";

    public const string ChangedSentence = "The file changed while extract ran, so it wasn't rewritten; run extract again.";

    // D10.4 and D11: a planned file's lines, before its items.
    public const string FileChanged = "<x>: not rewritten (it changed while extract ran)";
    public const string FileNotRewritten = "<x>: not rewritten ({0})";
    public const string WriteFailedText = "the write failed";
    public const string GroupText = "tswap can't set this file's group back to <x>, so it didn't rewrite it";
    public const string ModeText = "tswap can't keep this file's mode, so it didn't rewrite it";
    public const string OriginalAtBackupText =
        "Windows couldn't finish replacing it: the original is now <x> and the rewritten copy <x>. Rename <x> back to <x>; tswap deleted neither.";
    public const string UnknownText = "the replace failed and tswap couldn't tell which copy is where; it deleted nothing. Check <x>, <x> and <x>.";
    public const string UnknownTextUnix = "the replace failed and tswap couldn't tell which copy is where; it deleted nothing. Check <x> and <x>.";
    public const string BackupLeftLine = "<x>: rewritten, but tswap couldn't delete <x>, which still holds the original with its secrets: delete it.";
    public const string TemporaryLeftLine =
        "<x>: tswap couldn't delete its temporary copy <x>, which holds this file's values left in place: delete it by hand.";

    /// <summary>D11 (B3a): the summary's <c>{4}</c> when a converted item reuses a vault value.</summary>
    public const string VaultClause = ", <n> already in the vault";

    /// <summary>Brief B3b (#171), D7: the real summary's <c>{5}</c> when a run attached any setting (empty otherwise).</summary>
    public const string AttachedClause = ", <n> kept as settings";

    /// <summary>Test seam (B3a, D1.10): called before each rendering of the report (1: before any write; 2: after them).</summary>
    internal static Action<int>? RenderFaultForTests;
    public const string GitWarning =
        "Warning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.";
    public const string DryRunLine = "Nothing was changed: these files still hold every value listed.";

    public const string MoveOut = "Move it out by hand, before anything else reads this file.";

    // Brief B3a (#171), D5: the advice of a k8s-data item, by how its value was stored.
    public const string K8sDecoded =
        "Move this key to stringData: and write a marker there by hand (key: \"\"  # tswap: NAME); tswap stored the decoded value.";
    /// <summary>Brief B4b (#171), D9: <see cref="K8sDecoded"/> for a JSON file (a JSON string marker; never <c>:plain</c>).</summary>
    public const string K8sDecodedJson =
        "Move this key to stringData and write a marker there by hand (\"key\": \"# tswap: NAME:json\"); tswap stored the decoded value.";
    public const string K8sAsWritten =
        "Its stored value is the base64 text, not the secret itself: keep it under data:, and don't fill it into stringData:. Move it out by hand.";
    public const string EditYaml = "Edit that value to a marker by hand (<x>: \"\"  # tswap: <x>) or move it out, before anything else reads this file.";
    public const string EditJson = "Edit that value to a marker by hand (<x>: \"# tswap: <x>:json\") or move it out, before anything else reads this file.";

    /// <summary>D11's reason sentences.</summary>
    public static readonly IReadOnlyDictionary<string, string> ReasonSentences = new Dictionary<string, string>
    {
        [ItemReasons.Block] = "A literal or folded block tswap can't write back yet.",
        [ItemReasons.Position] = "Its position (a sequence entry, a value with an anchor or tag, a value on its own line, or a document root) can't be written back yet.",
        [ItemReasons.Flow] = "A value inside a flow collection can't be written back yet.",
        [ItemReasons.MarkerText] = "Marker-shaped text on its line would make older tswap versions fill the wrong secret.",
        [ItemReasons.AmbiguousNumber] = "A number with a leading zero reads differently in YAML 1.1 and 1.2.",
        [ItemReasons.K8sData] = "It is base64 under data: in a Kubernetes Secret.",
        [ItemReasons.ExcludedShape] = "It has a secret's shape, a stored secret's value or a place in a Kubernetes Secret, but sits where tswap doesn't convert values.",
        [ItemReasons.Key] = "It is a mapping key, which a marker can't replace.",
        // Brief B3a (#171), D11.
        [ItemReasons.StyleNotExact] = "Its quoting or type can't be written back exactly.",
        [ItemReasons.TypeConflict] = "The secret it matches holds a value of another type for unquoted use.",
        // Brief B5g (#557), item 1: a whole value too (a short or numeric repeat, held back from converting).
        [ItemReasons.Elsewhere] =
            "It is a stored value inside a comment, a key or a larger value, which a marker can't name, or a short or all-digit value equal to one stored elsewhere, which tswap doesn't convert on that alone: check whether it is the secret.",
        [ItemReasons.WriteFailed] = "The file couldn't be rewritten.",
    };

    /// <summary>D11 (GLM r2 M5): the reasons whose advice is always <see cref="MoveOut"/> (a hand-written marker would be wrong).</summary>
    public static bool MovesOut(string reason) =>
        reason is ItemReasons.Key or ItemReasons.StyleNotExact or ItemReasons.TypeConflict or ItemReasons.Elsewhere or ItemReasons.WriteFailed;

    /// <summary>D11's file reason texts (parse errors by format).</summary>
    public static string FileReason(string reason, InputFormat? format) => reason switch
    {
        InputReasons.GitFolder => "inside a .git folder",
        InputReasons.Symlink => "a symbolic link; name its target instead",
        InputReasons.Excluded => "excluded by the operator's detection rules",
        // Brief B3a (MiMo r5 I-1): a crash temporary may be a replace's backup or temporary copy.
        InputReasons.CrashTemporary => "a temporary file a crashed tswap write left; it may hold a file's original plaintext secrets: check it, then delete it by hand",
        InputReasons.HelmTemplate => "a Helm template",
        InputReasons.ConfigLike or InputReasons.UnsupportedType => "extract reads YAML and JSON only; check it by hand",
        InputReasons.HardLink => "it has more than one hard link",
        InputReasons.NotOwner => "not owned by you",
        InputReasons.ReadOnly => "read-only",
        InputReasons.TooLarge => "larger than 4 MiB",
        InputReasons.Unreadable => "can't be read",
        InputReasons.NotUtf8 => "not valid UTF-8",
        "parse-error" => format is InputFormat.Json ? "not valid JSON" : "not valid YAML",
        "too-deep" => "nested deeper than 64 levels",
        _ => "tswap couldn't read it (an internal error)",
    };

    private static readonly string[] FileReasons =
    [
        InputReasons.GitFolder, InputReasons.Symlink, InputReasons.Excluded, InputReasons.CrashTemporary, InputReasons.HelmTemplate,
        InputReasons.ConfigLike, InputReasons.HardLink, InputReasons.NotOwner, InputReasons.ReadOnly, InputReasons.TooLarge,
        InputReasons.Unreadable, InputReasons.NotUtf8, "too-deep", "internal-error",
    ];

    /// <summary>D11's attach-refused note texts (Task 7); a location in a note is a hole.</summary>
    public static readonly IReadOnlyDictionary<string, string> NoteTexts = new Dictionary<string, string>
    {
        ["not-a-setting-key"] = "the value there isn't under a secret word key ending in a setting word",
        ["no-shape"] = "the value there doesn't have a setting's shape",
        ["no-target"] = "no secret sits beside it",
        // Brief B3b (#171), D7: a real run's MAC check.
        ["value-changed"] = "the value, or the vault key, differs from the one typed at rule add; if the setting is right, add the location again",
        // Brief B5d (#557), decision 5: --convert wins over the entry for that run.
        [SettingShapes.ConvertOption] = "--convert stores this value as a secret in this run",
    };

    /// <summary>
    /// Brief B3c (#171), D5.7: why a location can't have an attach entry, as the <c>&lt;text&gt;</c> of
    /// <c>AttachLocationRead.CantAttach</c> (GLM r4 M3: the note constants aren't these sentences).
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> LocationRefusalTexts = new Dictionary<string, string>
    {
        ["not-in-file"] = "there is no value at this location in the file",
        ["not-a-setting-key"] = NoteTexts["not-a-setting-key"],
        ["never-suggest"] = "the value there may be a secret",
        ["no-shape"] = NoteTexts["no-shape"],
        ["field-value"] = "the value there can't be held in a field",
    };

    public const string NeverSuggestNote =
        "the value there may be a secret; if this value is a secret, remove the entry: sudo tswap extract rule remove attach-setting '<x>'";
    public const string NeverSuggestNoteUnprintable =
        "the value there may be a secret; if this value is a secret, remove its entry (sudo tswap extract rule list shows it)";

    /// <summary>D10's rule-line replacements (Task 7).</summary>
    public static string NotAppliedHere(string reason) => $"(operator rules aren't applied here: {reason})";
    public const string MacOsNote = "(attach entries can't be made on macOS: rule add attach-setting needs Linux)";
    public const string NoRuleNote = "(no rule can be printed for this location)";

    /// <summary>D10's shapes (Task 7).</summary>
    public static readonly IReadOnlyList<string> Shapes = ["url", "number", "boolean", "identifier", "host", "kubernetes-type"];

    /// <summary>D8's reasons an operator rules file is not applied.</summary>
    public static IEnumerable<string> ProbeReasons() =>
        [NamespaceProbe.KernelReason, NamespaceProbe.UserReason, NamespaceProbe.MountReason, NamespaceProbe.CatchAllReason];

    /// <summary>D9's reasons a file is ignored, with the path as a hole.</summary>
    public static IEnumerable<string> TrustReasons() => DetectionRulesFile.TrustPhrases.Select(p => "<x> " + p);

    /// <summary>Every reason an operator rules file is not applied, ignored or unsupported (D8, D9).</summary>
    public static IEnumerable<string> RulesReasons() => ProbeReasons().Concat(TrustReasons()).Append("not supported on Windows");

    /// <summary>Every template of a stdout line (the possible texts of each), in the form the invariant test compares.</summary>
    public static IReadOnlyList<string> Lines { get; } = BuildLines();

    private static List<string> BuildLines()
    {
        var lines = new List<string>
        {
            FileHeader, ConvertedNew, ConvertedRun, ConvertedCapability, ConvertedVault, ConvertedVaultBurned, ConvertedPrevious,
            ConvertedPreviousBurned, SetAside, ConsumersSkipped, ConsumersLineBreak, WouldAttach, NotStored, Suspicious, NoteNotInFile, MarkerWithoutJson,
            SettingsHeading, ConvertLine, RuleLine, NoTargetLine, GitWarning, DryRunLine, "",
        };
        // Brief B5f (#557), item A: an elsewhere item is printed only as its value's collapsed line.
        foreach (var (reason, sentence) in ReasonSentences.Where(r => r.Key is not ItemReasons.Elsewhere))
        {
            var todos = MovesOut(reason) ? [MoveOut]
                : reason is ItemReasons.K8sData ? [K8sDecoded, K8sDecodedJson, K8sAsWritten]
                : new[] { MoveOut, EditYaml, EditJson };
            foreach (var todo in todos)
                lines.Add(string.Format(LeftStored, sentence, todo));
        }
        lines.Add(string.Format(LeftStored, ExtractPlan.TooLongSentence, MoveOut));
        foreach (var count in new[] { 1, 2 })
            foreach (var lineCount in new[] { 1, 2 })
                lines.Add(ElsewhereRepeatsLine(count, lineCount));
        // Brief B3b (#171), D7: the attached lines and the field notes (a real run's only).
        lines.Add(Attached);
        lines.Add(SuspiciousEmbedded);
        lines.Add(AttachedTo);
        lines.Add(WhyLine);
        lines.Add(WhyRepeatLine);
        lines.Add(SilencedLine);
        foreach (var text in FieldNoteTexts.Values)
            lines.Add(string.Format(FieldNote, text));
        foreach (var note in NoteTexts.Values.Append(NeverSuggestNote).Append(NeverSuggestNoteUnprintable))
            lines.Add(string.Format(Note, note));
        foreach (var reason in FileReasons)
            lines.Add(string.Format(NotRead, FileReason(reason, null)));
        foreach (var parse in new[] { "not valid YAML", "not valid JSON" })
        {
            lines.Add(string.Format(NotRead, parse));
            lines.Add(string.Format(NotReadLine, parse));
            lines.Add(string.Format(NotReadLineColumn, parse));
        }
        foreach (var shape in Shapes)
            lines.Add(string.Format(SettingLine, shape));
        foreach (var note in RulesReasons().Select(NotAppliedHere).Append(MacOsNote).Append(NoRuleNote))
            lines.Add(string.Format(RuleNoteLine, note));
        foreach (var a in new[] { "plaintext secret", "plaintext secrets" })
            foreach (var b in new[] { "suspicious value", "suspicious values" })
                foreach (var c in new[] { "file", "files" })
                    foreach (var d in new[] { "file", "files" })
                        foreach (var e in new[] { "", VaultClause })
                        {
                            lines.Add(string.Format(Summary, a, b, c, d, e));
                            // Brief B3b (#171), D7: a real summary with and without the attached clause.
                            foreach (var attached in new[] { "", AttachedClause })
                                lines.Add(string.Format(RealSummary, a, b, c, d, e, attached));
                        }
        // Brief B3a (#171), D11: every item line as a real run prints it, and the file lines of D10.4.
        lines.AddRange(lines.Where(l => l.StartsWith("  ", StringComparison.Ordinal)).Select(Real).ToList());
        lines.Add(Real(string.Format(LeftStoredNoAdvice, ChangedSentence)));
        lines.Add(FileChanged);
        foreach (var text in new[] { WriteFailedText, GroupText, ModeText, OriginalAtBackupText, UnknownText, UnknownTextUnix })
            lines.Add(string.Format(FileNotRewritten, text));
        lines.Add(BackupLeftLine);
        lines.Add(TemporaryLeftLine);
        lines.AddRange(ProbeReasons().Select(DetectionRulesFile.NotAppliedWarningTemplate));
        lines.AddRange(TrustReasons().Select(DetectionRulesFile.IgnoredWarningTemplate));
        return lines;
    }

    /// <summary>The list names a rules-file message quotes (or <c>property &lt;n&gt;</c>), normalised to <c>'&lt;k&gt;'</c>.</summary>
    public static readonly IReadOnlyList<string> QuotedKeys =
        [
            "key_words", "value_prefixes", "exclude_keys", "exclude_paths", "attach_settings",
            // Brief B3d (#171), D1: the policy keys.
            "attach_ptrace_check", "attach_allow_terminals", "attach_terminal_variables", "attach_terminal_programs", "property <n>",
        ];

    /// <summary>
    /// Every template of a stderr line extract writes itself (Task 8): a pinned copy, since TswapCore writes some of them
    /// (StderrTemplatesTests produces each through its code path and catches drift).
    /// </summary>
    public static IReadOnlyList<string> StderrLines { get; } = BuildStderr();

    private static List<string> BuildStderr()
    {
        // Pinned: every text is written out here, not taken from the code that prints it, so a change to either shows.
        var lines = new List<string>
        {
            "Warning: couldn't make this process non-dumpable (prctl PR_SET_DUMPABLE failed); a process of this user may be able to read the values extract parses.",
            "Warning: ptrace(PT_DENY_ATTACH) failed; a debugger of this user could attach to this process.",
            "Warning: couldn't set this process's DACL to deny memory access to other processes of this user.",
            "Warning: tswap can't prove this is the system's own mount namespace (Linux 6.17 or later, outside any container). The rules file seen here may not be the host's, and extract applies it only where it can prove both.",
            "Warning: <x>: '<k>'[<n>] repeats '<k>'[<n>]; it counts once.",
            "Warning: <x>: 'key_words'[<n>] is built in already.",
            // Brief B3a (#171), D1: the after-commit line.
            ExtractWrite.PartialLine(0, 0, 0),
            // Brief B3a (#171), D1 (B6's D8a): the vault's held lines withheld when the matcher was never built.
            Commands.ExtractCommand.WithheldLine("tswap", 0),
            // Brief B5d (#557), decision 6: the prompt's lines.
            "Possibly settings, left in the files and not stored unless you choose them:",
            "  <x>  <x> line <n>: <x>",
            "Store any as secrets? Type their IDs separated by spaces, 'all' for every one listed, or press Enter for none:",
            "That isn't IDs from the list separated by spaces, 'all', or nothing; one more try.",
        };
        string[] probe =
        [
            "this kernel can't prove it (Linux 6.17 or later is needed)",
            "extract isn't running in the system's own user namespace (a container, a sandbox or 'unshare')",
            "this kernel can't prove the mount namespace, or extract runs in a container (Linux 6.17 or later is needed)",
            "the check couldn't be completed here (a sandbox may block it, or the kernel lacks user namespaces)",
        ];
        foreach (var reason in probe)
            lines.Add($"Warning: tswap's operator detection rules (<x>) were not applied: {reason}. extract used its built-in rules only, so the operator's extra rules and exclusions don't apply.");
        string[] trust =
        [
            "is a symbolic link", "is not owned by root", "is writable by its group or others", "can't be checked", "isn't a regular file",
            "can't be opened", "can't be read", "can't be resolved",
            "can't be opened without following a link: tswap doesn't know this platform's open flags",
        ];
        foreach (var phrase in trust)
            lines.Add($"Warning: <x> (<x>) is ignored: <x> {phrase}; extract applies the built-in rules only, so the operator's extra rules and exclusions don't apply, and excluded files are read.");
        return lines;
    }

    /// <summary>
    /// Every template of an exception text extract throws (D1, D2, D9, D12 and the <c>rule</c> commands), checked at the
    /// throw, never on stderr. <c>&lt;t&gt;</c> is D12's one unmarked hole (an exception type's name); <c>&lt;k&gt;</c> a quoted
    /// list name; <c>&lt;r&gt;</c> an <see cref="AttachEntry"/> reason (Task 8).
    /// </summary>
    public static IReadOnlyList<string> ExceptionLines { get; } = BuildExceptions();

    /// <summary>
    /// Brief B3c (#171), D1: every text rule add|move attach-setting throws or prints on stdout after the vault opens, a
    /// pinned copy (AttachRuleTemplatesTests produces each through the command). <c>&lt;x&gt;</c> is a location or a path;
    /// <c>&lt;reason&gt;</c> one of <see cref="FileReason"/>'s texts. <see cref="AttachRuleChecks.ForegroundRefusal"/> is in
    /// <see cref="ExceptionLines"/> too (GLM r3 M5): the early check gives it before the vault opens, the read after.
    /// </summary>
    public static IReadOnlyList<string> AttachRuleLines { get; } =
    [
        "cancelled; nothing was recorded.",
        "the terminal was taken over during the read; nothing was recorded.",
        "that answer was pasted or held control characters; type the value by hand. Nothing was recorded.",
        "the value typed doesn't match the value at <x>; nothing was recorded. If you typed it from the file, the file may have been changed: check it against a source the agent can't write.",
        "'<x>' was recorded in attach_settings, but its confirmation couldn't be shown; check it with tswap extract rule list.",
        "rule add|move isn't in its terminal's foreground: run it directly from an interactive shell, not in the background (&), not in a pipeline, and not under a wrapper that starts its own process group; nothing was recorded.",
        "<x>'s file isn't its own real path (a link or a moved file); nothing was read.",
        "<x> isn't a regular file; nothing was opened.",
        "<x>'s file isn't one extract reads (<reason>); its entry would never act. Nothing was recorded.",
        "<x> holds a tswap marker: an earlier run stored this value. Take it back first (see \"Taking a stored value back\").",
        "<x> can't have an attach entry: there is no value at this location in the file. Nothing was recorded.",
        "<x> can't have an attach entry: the value there isn't under a secret word key ending in a setting word. Nothing was recorded.",
        "<x> can't have an attach entry: the value there may be a secret. Nothing was recorded.",
        "<x> can't have an attach entry: the value there doesn't have a setting's shape. Nothing was recorded.",
        "<x> can't have an attach entry: the value there can't be held in a field. Nothing was recorded.",
        "Added '<x>' to attach_settings in <x>.",
        "'<x>' already holds this value in attach_settings; nothing changed.",
        // Brief B3c (#171), D7: rule move's.
        "the value typed doesn't match the value recorded for <x>, or the vault key changed; nothing was recorded. Use rule add at the new location.",
        "the rules changed while rule move ran; nothing was recorded. Run it again.",
        "Moved '<x>' to '<x>' in attach_settings in <x>.",
    ];

    /// <summary>
    /// Brief B3d (#171), D2 and D4: every warning rule add|move attach-setting prints before the vault opens, a pinned copy
    /// (AttachWarningTemplatesTests produces each through the checks' <c>Warnings</c>).
    /// </summary>
    public static IReadOnlyList<string> AttachWarningLines { get; } =
    [
        "Warning: kernel.yama.ptrace_scope is 0, so any program running as you can attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator sets this check with sudo tswap extract rule set ptrace-check off|warn|refuse.",
        "Warning: /proc/sys/kernel/yama/ptrace_scope can't be read, so Yama is probably off in this kernel: any program running as you can attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: run a kernel with the Yama security module enabled (yama listed in /sys/kernel/security/lsm), then set kernel.yama.ptrace_scope to 1; or, if you accept this, keep the warning or turn it off with sudo tswap extract rule set ptrace-check off.",
        "Warning: /proc/sys/kernel/yama/ptrace_scope holds something other than 0, 1, 2 or 3, so tswap takes it as 0: any program running as you may be able to attach to your terminal emulator or shell and type into it, and the terminal checks prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator sets this check with sudo tswap extract rule set ptrace-check off|warn|refuse.",
        // Brief B3d (#171), D4: an allowed terminal, one per name.
        "Warning: this runs inside tmux, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside GNU Screen, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside Zellij, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside dtach, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside abduco, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside VS Code's terminal, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside a JetBrains IDE's terminal, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside kitty, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside WezTerm, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside Konsole, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside Neovim's terminal, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside Vim's terminal, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
        "Warning: this runs inside an Emacs terminal or shell, which the operator's rules allow (attach_allow_terminals); other programs can type into it, so the checks can't show that the value was typed by you.",
    ];

    /// <summary>The attach-entry reasons, normalised to <c>&lt;r&gt;</c>.</summary>
    public static readonly IReadOnlyList<string> AttachReasons =
    [
        AttachEntry.NotAnObject, AttachEntry.WrongMembers, AttachEntry.MalformedId, AttachEntry.MalformedMac, AttachEntry.BadLocationText,
        AttachEntry.NoHash, AttachEntry.BadFile, AttachEntry.BadKeyPart,
    ];

    private static List<string> BuildExceptions()
    {
        const string ScanUsage = "Usage: tswap extract [--dry-run] [--json] [--prefix P] [--convert <ID,...|all|location> ...] <file-or-folder ...> | extract rule list | extract rule <add|remove> <kind> <text> | extract rule set ptrace-check <setting> | extract rule move attach-setting <old> <new>";
        var lines = new List<string>
        {
            Commands.ExtractCommand.PrivilegeRefusal, Commands.ExtractCommand.PrefixEmpty, ScanUsage,
            // Brief B5d (#557), decision 2: --convert's errors (a position, never the typed text).
            ConvertRequest.NotAnId(0), ConvertRequest.LocationNotAlone(0), ConvertRequest.MalformedLocation(0, "<r>"), ConvertRequest.AllMixed(0),
            ConvertRequest.UnknownId(0),
            // Brief B5d (#557), decision 3: a full location's refusals (an env entry's ID a generated hole).
            ConvertRequest.NamesNothing(0), ConvertRequest.HoldsMarker(0), ConvertRequest.ManifestHead(0), ConvertRequest.NeverStores(0),
            ConvertRequest.CantStore(0),
            ConvertRequest.EnvEntryWithId(0, X), ConvertRequest.EnvEntryStored(0), ConvertRequest.EnvEntryNoId(0),
            // Brief B5d (#557), decision 6: the prompt's errors.
            ExtractConvertPrompt.TwoBadAnswers, ConvertRequest.ChangedWhileChoosing,
            // Brief B3a (#171), D11: the real run's texts; DryRunOnly is gone.
            string.Format(ExtractPlan.VerifyFailedFormat, "<x>"),
            "The vault changed while extract ran ('<x>'); nothing was written. Run extract again.", ExtractWrite.VaultStageFailed,
            ExtractWrite.VaultWriteFailed,
            "Usage: tswap extract rule list | sudo tswap extract rule <add|remove> <key-word|value-prefix|exclude-key|exclude-path|allow-terminal|terminal-variable|terminal-program> <text> | sudo tswap extract rule set ptrace-check <off|warn|refuse> | sudo tswap extract rule remove attach-setting <location> | sudo tswap extract rule add attach-setting <location> | sudo tswap extract rule move attach-setting <old location> <new location>\n"
                + Commands.ExtractCommand.HelpSentence,
            Commands.ExtractCommand.WindowsRefusal, Commands.ExtractCommand.ForeignNamespaceRefusal,
            Commands.ExtractCommand.KernelRefusal,
            "The 'extract rule add' command requires sudo.\nRun: sudo tswap extract rule add ...",
            "<x>: no such file or folder; nothing was read.",
            "extract stopped on an internal error (<t>); nothing was changed.",
            "<x> is a symlink; detection.json must be a regular file.",
            DetectionRulesFile.BusyText,
            "A key-word " + DetectionRulesFile.WordsRule, "A exclude-key " + DetectionRulesFile.WordsRule,
            "A value-prefix " + DetectionRulesFile.PrefixRule, "A exclude-path " + DetectionRulesFile.PathRule,
            "The key-word is empty.", "The location isn't valid: it <r>.",
            // Brief B3d (#171), D5: the policy commands.
            "A allow-terminal must be one of tmux, screen, zellij, dtach, abduco, vscode, jetbrains, kitty, wezterm, konsole, neovim, vim, emacs.",
            "A terminal-variable must be an environment variable name (a letter or underscore, then letters, digits or underscores, at most 128 characters), alone or followed by = and a value of 1 to 128 printable ASCII characters without spaces or apostrophes.",
            "A terminal-program must be 1 to 15 characters of letters, digits, spaces and . _ + - :, not starting or ending with a space.",
            "A ptrace-check must be off, warn or refuse.",
            "The 'extract rule set' command requires sudo.\nRun: sudo tswap extract rule set ...",
            // Brief B3c (#171), D1: rule add|move attach-setting's refusals before the vault opens.
            AttachRuleChecks.MacOsRefusal, AttachRuleChecks.IncompleteRefusal, AttachRuleChecks.MountRefusal, AttachRuleChecks.SudoUserRefusal,
            AttachRuleChecks.NoInvokingUserRefusal, AttachRuleChecks.TiocstiRefusal, AttachRuleChecks.NoTerminalRefusal,
            AttachRuleChecks.ForegroundRefusal, AttachRuleChecks.ChainUnreadableRefusal,
            AttachRuleChecks.ArchitectureRefusal,
            // Brief B3c (#171), D7: rule move's refusals before the vault opens.
            AttachRuleChecks.MoveSameRefusal, "<x> has no attach entry; nothing was recorded.",
            "<x> has an attach entry already; remove it first or use rule add there. Nothing was recorded.",
            "The 'extract rule move' command requires sudo.\nRun: sudo tswap extract rule move ...",
            // Brief B3d (#171), D2: the ptrace check under refuse.
            "rule add|move attach-setting refuses while kernel.yama.ptrace_scope is 0: any program running as you can attach to your terminal emulator or shell and type into it, so the terminal checks would prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator's rules set attach_ptrace_check to refuse; sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.",
            // Brief B3d (#171), D4: the chain check with the policy (B3c's MultiplexerRefusal replaced by one text per terminal).
            "rule add|move attach-setting refuses to run inside tmux: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal tmux (the entry 'tmux' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside GNU Screen: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal screen (the entry 'screen' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside Zellij: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal zellij (the entry 'zellij' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside dtach: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal dtach (the entry 'dtach' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside abduco: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal abduco (the entry 'abduco' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside VS Code's terminal: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal vscode (the entry 'vscode' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside a JetBrains IDE's terminal: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal jetbrains (the entry 'jetbrains' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside kitty: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal kitty (the entry 'kitty' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside WezTerm: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal wezterm (the entry 'wezterm' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside Konsole: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal konsole (the entry 'konsole' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside Neovim's terminal: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal neovim (the entry 'neovim' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside Vim's terminal: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal vim (the entry 'vim' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run inside an Emacs terminal or shell: other programs can type into it. Run it in a plain terminal, or, if you accept that, allow it in the operator's rules: sudo tswap extract rule add allow-terminal emacs (the entry 'emacs' in attach_allow_terminals in <x>). Nothing was recorded.",
            "rule add|move attach-setting refuses to run here: a process this terminal runs under matches '<x>', which the operator's rules list in attach_terminal_variables in <x>. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-variable '<x>'. Nothing was recorded.",
            "rule add|move attach-setting refuses to run here: a process this terminal runs under is named with '<x>', which the operator's rules list in attach_terminal_programs in <x>. If this terminal is safe, remove it: sudo tswap extract rule remove terminal-program '<x>'. Nothing was recorded.",
            "rule add|move attach-setting refuses: /proc/sys/kernel/yama/ptrace_scope can't be read, so Yama is probably off in this kernel and any program running as you can attach to your terminal emulator or shell and type into it. Fix: run a kernel with the Yama security module enabled (yama listed in /sys/kernel/security/lsm), then set kernel.yama.ptrace_scope to 1; or, if you accept this, sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.",
            "rule add|move attach-setting refuses: /proc/sys/kernel/yama/ptrace_scope holds something other than 0, 1, 2 or 3, so tswap takes it as 0: any program running as you may be able to attach to your terminal emulator or shell and type into it, so the terminal checks would prove nothing. Fix: sudo sysctl -w kernel.yama.ptrace_scope=1, and keep it in a file under /etc/sysctl.d/ (for example kernel.yama.ptrace_scope = 1 in /etc/sysctl.d/90-ptrace.conf). The operator's rules set attach_ptrace_check to refuse; sudo tswap extract rule set ptrace-check warn makes this a warning. Nothing was recorded.",
        };
        string[] validation =
        [
            "<x>: larger than 64 KiB.", "<x>: not valid JSON (line <n>).", "<x>: not valid JSON.", "<x>: the top level must be a JSON object.",
            "<x>: '<k>' appears twice.",
            "<x>: '<k>' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …).",
            "<x>: '<k>' isn't one of key_words, value_prefixes, exclude_keys, exclude_paths, attach_settings, attach_ptrace_check, attach_allow_terminals, attach_terminal_variables, attach_terminal_programs.",
            "<x>: '<k>' must be a list.", "<x>: '<k>'[<n>] isn't a string.", "<x>: '<k>'[<n>] is empty.",
            "<x>: '<k>'[<n>] " + DetectionRulesFile.WordsRule, "<x>: '<k>'[<n>] " + DetectionRulesFile.PrefixRule,
            "<x>: '<k>'[<n>] " + DetectionRulesFile.PathRule, "<x>: '<k>'[<n>] <r>.",
            "<x>: '<k>'[<n>] repeats the location of [<n>].", "<x>: '<k>'[<n>] repeats the id of [<n>].",
            // Brief B3d (#171), D1: the policy's rules.
            "<x>: '<k>' must be off, warn or refuse.",
            "<x>: '<k>'[<n>] must be one of tmux, screen, zellij, dtach, abduco, vscode, jetbrains, kitty, wezterm, konsole, neovim, vim, emacs.",
            "<x>: '<k>'[<n>] must be an environment variable name (a letter or underscore, then letters, digits or underscores, at most 128 characters), alone or followed by = and a value of 1 to 128 printable ASCII characters without spaces or apostrophes.",
            "<x>: '<k>'[<n>] must be 1 to 15 characters of letters, digits, spaces and . _ + - :, not starting or ending with a space.",
        ];
        lines.AddRange(validation);
        foreach (var reason in new[]
        {
            "<x> is a symbolic link", "<x> is not owned by root", "<x> is writable by its group or others", "<x> can't be checked",
            "<x> isn't a regular file", "<x> can't be opened", "<x> can't be read", "<x> can't be resolved",
            "<x> " + DetectionRulesFile.UnknownFlagsPhrase,
            "<x> isn't root's 0600 regular file", "the new <x> couldn't be renamed into place",
            "<x> can't be made", "<x> can't be made 0755", "<x> can't be locked", "<x> can't be written", "<x> can't be made 0644",
            "<x>: the top level must be a JSON object",
        })
            lines.Add(DetectionRulesFile.Refusal(reason));
        return lines;
    }

    /// <summary>
    /// Fills a template: each <c>&lt;x&gt;</c> with the next component's text, each <c>&lt;n&gt;</c> with the next number,
    /// in order of appearance (components and numbers are passed in that order, mixed).
    /// </summary>
    public static string Fill(string template, params object[] values)
    {
        var builder = new System.Text.StringBuilder(template.Length + 32);
        var next = 0;
        var i = 0;
        while (i < template.Length)
        {
            if (template.AsSpan(i).StartsWith(X) || template.AsSpan(i).StartsWith(N))
            {
                builder.Append(values[next++] switch
                {
                    RedactedText text => text.Text,
                    int number => number.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    var other => throw new ArgumentException($"a template hole takes a RedactedText or an int, not {other.GetType().Name}"),
                });
                i += 3;
                continue;
            }
            builder.Append(template[i++]);
        }
        if (next != values.Length)
            throw new ArgumentException($"the template has {next} holes, {values.Length} values were given");
        return builder.ToString();
    }
}
