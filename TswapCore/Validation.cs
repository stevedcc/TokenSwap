using System.Text.RegularExpressions;

namespace TswapCore;

public static class Validation
{
    // Fix round 1, B: '{{name:previous}}' names the value the last rotation replaced. ':' is not a
    // name character (ValidNameRegex), so the suffix can't collide with a secret name. Brief T58 (#374):
    // '{{name:totp}}' names the current code of a TOTP seed. Brief T60 (#312): '{{name:discarded}}' names the value a
    // merge set aside. One suffix at most.
    public static readonly Regex TokenRegex = new(@"\{\{([a-zA-Z0-9_-]+(?::previous|:totp|:discarded)?)\}\}");

    // Fix round 3: any other '{{name:suffix}}' is a typo, never passed through as literal text.
    private static readonly Regex SuffixedTokenRegex = new(@"\{\{([a-zA-Z0-9_-]+:[^{}]*)\}\}");

    /// <summary>
    /// Throws for a <c>{{name:suffix}}</c> token whose suffix is not <c>previous</c>, <c>totp</c> or <c>discarded</c> (one suffix
    /// at most: <c>{{name:previous:totp}}</c> is unknown), naming it.
    /// </summary>
    public static void ThrowIfUnknownTokenSuffix(string command)
    {
        foreach (Match m in SuffixedTokenRegex.Matches(command))
        {
            var inner = m.Groups[1].Value;
            if (inner.Count(ch => ch == ':') != 1
                || !(inner.EndsWith(SecretsDb.PreviousSuffix, StringComparison.Ordinal) || inner.EndsWith(SecretsDb.TotpSuffix, StringComparison.Ordinal)
                    || inner.EndsWith(SecretsDb.DiscardedSuffix, StringComparison.Ordinal)))
                throw new TswapException(
                    $"Unknown token '{{{{{Printable(inner)}}}}}': the suffixes are ':previous' (the value the last rotation replaced), ':totp' (the current code of a TOTP seed) " +
                    "and ':discarded' (a value a merge set aside).");
        }
    }

    // A '{{…}}' without braces inside that starts with a secret name followed by a dot. Anything else with a dot
    // ('{{.State.Pid}}', '{{range .items}}', '{{ .Name }}', a '{{@file}}' token) is left alone, as before #311.
    private static readonly Regex DottedTokenRegex = new(@"\{\{([a-zA-Z0-9_-]+\.[^{}]*)\}\}");

    /// <summary>
    /// #311 (owner decision A): commands never substitute fields. Throws for a <c>{{…}}</c> token that starts
    /// with a secret name and a dot: <c>{{NAME.FIELD}}</c> (a valid field name) with the field message, any
    /// other such shape (<c>{{a.b.c}}</c>, <c>{{x.}}</c>, <c>{{a.B}}</c>, <c>{{a.b:previous}}</c>) as not a valid
    /// token. Final review I1 (ruling): text with no secret name right after <c>{{</c> (<c>{{.x}}</c>, Go
    /// templates such as <c>{{.State.Pid}}</c> or <c>{{range .items}}</c>) passes through literally.
    /// </summary>
    public static void ThrowIfFieldOrMalformedToken(string command)
    {
        foreach (Match m in DottedTokenRegex.Matches(command))
        {
            var inner = m.Groups[1].Value;
            var shown = Printable(m.Value);
            var dot = inner.IndexOf('.');
            var name = inner[..dot];
            var field = inner[(dot + 1)..];
            if (inner.Count(ch => ch == '.') == 1 && ValidNameRegex.IsMatch(name) && IsFieldName(field))
                throw new TswapException(FieldTokenMessage(shown, name));
            throw new TswapException(
                $"'{shown}' is not a valid token: a token is {{{{NAME}}}}, {{{{NAME:previous}}}}, {{{{NAME:totp}}}} or {{{{NAME:discarded}}}}, " +
                "and fields aren't substituted into commands.");
        }
    }

    /// <summary>Text echoed in a message: anything outside printable ASCII becomes '?' (no terminal or log injection).</summary>
    public static string Printable(string text) => Regex.Replace(text, @"[^\x20-\x7E]", "?");

    /// <summary>
    /// The characters <see cref="TerminalSafe"/> turns into '?' in the BMP (built once; the astral ones, such as the tag
    /// characters, are checked per rune): see <see cref="IsTerminalUnsafe"/>.
    /// </summary>
    private static readonly System.Buffers.SearchValues<char> TerminalUnsafeBmp = System.Buffers.SearchValues.Create(
        Enumerable.Range(0, 0x10000).Where(c => c is < 0xD800 or > 0xDFFF && IsTerminalUnsafe(new System.Text.Rune(c)))
            .Select(c => (char)c).ToArray());

    /// <summary>
    /// Text printed to the terminal as it is otherwise (an exception's message): unlike <see cref="Printable"/> (printable
    /// ASCII only), only control and format characters become '?', one per character (<see cref="IsTerminalUnsafe"/>:
    /// Cc and Cf, astral tag characters included, U+180E, LS and PS; not TAB, LF or a CR right before LF). The rest of
    /// Unicode stays readable.
    /// </summary>
    public static string TerminalSafe(string text)
    {
        var span = text.AsSpan();
        if (!span.ContainsAny(TerminalUnsafeBmp) && !span.ContainsAnyInRange((char)0xD800, (char)0xDBFF))
            return text;
        var shown = new System.Text.StringBuilder(text.Length);
        for (var i = 0; i < text.Length;)
        {
            if (System.Text.Rune.DecodeFromUtf16(span[i..], out var rune, out var used) != System.Buffers.OperationStatus.Done)
            {
                shown.Append(text[i]); // a lone surrogate: not a control or format character
                i++;
                continue;
            }
            var lineEnding = rune.Value == '\r' && i + 1 < text.Length && text[i + 1] == '\n'; // Environment.NewLine on Windows
            if (IsTerminalUnsafe(rune) && !lineEnding)
                shown.Append('?');
            else
                shown.Append(span.Slice(i, used));
            i += used;
        }
        return shown.ToString();
    }

    /// <summary>
    /// Brief T71 (#493): caller-controlled text inside one line of output, such as a path in a prompt (#482 item 2: Unix
    /// allows LF in file names). Each CR, LF and TAB becomes '?', then <see cref="TerminalSafe"/> applies, so no line
    /// ending survives and every control and format character (Cc, Cf, U+180E, LS, PS) becomes '?', one per character.
    /// </summary>
    public static string TerminalSafeLine(string text) =>
        TerminalSafe(text.Replace('\r', '?').Replace('\n', '?').Replace('\t', '?'));

    /// <summary>
    /// A character <see cref="TerminalSafe"/> doesn't print: Unicode categories Cc and Cf (C0, DEL, C1, the bidi controls
    /// U+061C, U+200E-F, U+202A-E and U+2066-9, zero-width characters, the BOM, the tag characters...), plus U+180E
    /// MONGOLIAN VOWEL SEPARATOR, listed explicitly because its category changed between Unicode versions (Zs until
    /// Unicode 6.3, Cf since), and the line and paragraph separators (Zl, Zp); except TAB and LF.
    /// </summary>
    private static bool IsTerminalUnsafe(System.Text.Rune rune) =>
        rune.Value is not ('\t' or '\n')
        && (rune.Value is 0x180E or 0x2028 or 0x2029
            || System.Text.Rune.GetUnicodeCategory(rune) is System.Globalization.UnicodeCategory.Control
                or System.Globalization.UnicodeCategory.Format);

    /// <summary>True when <paramref name="text"/> is a valid field name.</summary>
    public static bool IsFieldName(string text) => TswapCore.Fields.FieldRules.ValidateName(text) is null;

    /// <summary>The refusal for a field named where a command (token or marker) would substitute it.</summary>
    public static string FieldTokenMessage(string shown, string name) =>
        $"'{shown}' is a field: fields aren't substituted into commands. " +
        $"Read it with 'tswap field show {name}' and write the value into the command.";

    private static readonly Regex ValidNameRegex = new(@"\A[a-zA-Z0-9_-]+\z"); // not '$', which also matches before a final LF (#459)
    private const int MaxNameLength = 64;
    /// <summary>The longest value create and rotate generate (brief T73: also the str/str range's maximum).</summary>
    public const int MaxGeneratedLength = 4096;
    internal const int MaxIngestedLength = 65536;

    private static readonly HashSet<string> BlockedCommands = new(StringComparer.OrdinalIgnoreCase)
        { "echo", "printf", "cat", "env", "printenv", "set", "tee" };

    /// <summary>
    /// #459: whether every character of <paramref name="name"/> is one a secret name can have. False only for a name an
    /// older version stored (import didn't check names); no marker or token can name such a secret.
    /// </summary>
    public static bool HasNameCharacters(string name) => ValidNameRegex.IsMatch(name);

    /// <summary>#459: whether <see cref="ValidateName"/> accepts <paramref name="name"/>.</summary>
    public static bool IsName(string name) => name.Length <= MaxNameLength && HasNameCharacters(name);

    /// <summary>
    /// Validate a secret name: must be non-empty and contain only [a-zA-Z0-9_-].
    /// Throws a user-friendly exception on failure.
    /// </summary>
    public static void ValidateName(string name)
    {
        if (string.IsNullOrEmpty(name))
            throw new Exception("Secret name must not be empty.");
        if (name.Length > MaxNameLength)
            throw new Exception($"Secret name is too long ({name.Length} chars). Maximum allowed is {MaxNameLength} characters.");
        if (!ValidNameRegex.IsMatch(name))
        {
            // Escape the user-supplied value before embedding in the message to prevent
            // terminal/log injection via control characters or ANSI escape sequences.
            var safe = Regex.Replace(name, @"[^\x20-\x7E]", "?");
            throw new Exception($"Invalid secret name '{safe}'. Names must contain only letters, digits, underscores, and hyphens ([a-zA-Z0-9_-]).");
        }
    }

    /// <summary>
    /// Brief T16-S2b (owner decision 5): true when <paramref name="value"/>'s last character is
    /// whitespace (<see cref="char.IsWhiteSpace(char)"/>), so also for a value of whitespace only;
    /// false for an empty value. <c>add</c> warns about such a value (usually a paste mistake).
    /// </summary>
    public static bool EndsInWhitespace(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Length > 0 && char.IsWhiteSpace(value[^1]);
    }

    /// <summary>
    /// Brief T21 (#314): values shorter than this many characters (UTF-16 code units, the unit
    /// <c>create</c>'s length uses) get a warning when they are stored. Brief T30: <c>run</c> and
    /// <c>redact</c> match such a value, in every form, only where it stands as a whole word or number
    /// (<see cref="Fingerprints.TokenBoundary"/>), and longer values anywhere; <c>tocomment</c>'s own
    /// boundary applies to every value. One threshold for the warning and the matching.
    /// </summary>
    public const int ShortValueLength = 8;

    /// <summary>Brief T21: true when <paramref name="value"/> is shorter than <see cref="ShortValueLength"/>.</summary>
    public static bool IsShortValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Length < ShortValueLength;
    }

    /// <summary>
    /// Validate a requested secret length: must be between 1 and 4096.
    /// Throws a user-friendly exception on failure.
    /// </summary>
    public static void ValidateLength(int length)
    {
        if (length < 1)
            throw new Exception($"Secret length must be at least 1 character (got {length}).");
        if (length > MaxGeneratedLength)
            throw new Exception($"Secret length must be at most {MaxGeneratedLength} characters (got {length}).");
    }

    /// <summary>
    /// Read from <paramref name="reader"/> up to <see cref="MaxIngestedLength"/> characters,
    /// then trim trailing whitespace. Throws immediately if the stream exceeds the limit,
    /// so the process never allocates more than MaxIngestedLength + 1 characters from stdin.
    /// </summary>
    public static string ReadBoundedStdin(TextReader reader)
    {
        var buf = new char[MaxIngestedLength + 1];
        int total = 0;
        int read;
        while ((read = reader.Read(buf, total, buf.Length - total)) > 0)
        {
            total += read;
            if (total > MaxIngestedLength)
                throw new Exception($"Secret value is too long. Maximum allowed is {MaxIngestedLength} characters.");
        }
        var value = new string(buf, 0, total).TrimEnd();
        if (value.Contains('\0'))
            throw new Exception(
                "Secret value contains a NUL byte (\\0), which cannot be used as a " +
                "process argument. Re-ingest the secret without embedded NUL bytes.");
        return value;
    }

    /// <summary>
    /// Extract distinct token names from a command string.
    /// </summary>
    public static List<string> ExtractTokens(string command)
    {
        return TokenRegex.Matches(command)
            .Select(m => m.Groups[1].Value)
            .Distinct()
            .ToList();
    }

    // Issue #251: '{{@path}}' hands the child a filled copy of the file. '@' can't start a secret
    // name, so the two token kinds never collide.
    public static readonly Regex FileTokenRegex = new(@"\{\{@([^{}]+)\}\}");

    // Both token kinds, for the one substitution pass over the command as typed.
    private static readonly Regex AnyTokenRegex = new(@"\{\{(?:@([^{}]+)|([a-zA-Z0-9_-]+(?::previous|:totp|:discarded)?))\}\}");

    /// <summary>The distinct paths of the <c>{{@path}}</c> tokens in <paramref name="command"/>, in order.</summary>
    public static IReadOnlyList<string> ExtractFileTokens(string command) =>
        FileTokenRegex.Matches(command).Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>
    /// Scans every <c>{{@</c> in <paramref name="command"/> (<see cref="FileTokenRegex"/> can't see a
    /// malformed one) and throws, naming the token, for an empty <c>{{@}}</c>, one with nested or
    /// unbalanced braces, or one that is never closed.
    /// </summary>
    public static void ValidateFileTokens(string command)
    {
        for (var start = command.IndexOf("{{@", StringComparison.Ordinal); start >= 0;
             start = command.IndexOf("{{@", start + 3, StringComparison.Ordinal))
        {
            var close = command.IndexOf("}}", start + 3, StringComparison.Ordinal);
            if (close < 0)
                throw MalformedFileToken(command[start..], "it is never closed with '}}'");
            var token = command[start..(close + 2)];
            var path = command[(start + 3)..close];
            if (path.Length == 0)
                throw MalformedFileToken(token, "it names no file");
            if (path.IndexOfAny(['{', '}']) >= 0)
                throw MalformedFileToken(token, "it has nested or unbalanced braces");
            if (close + 2 < command.Length && command[close + 2] == '}')
                throw MalformedFileToken(token + "}", "it has unbalanced braces");
        }
    }

    private static TswapException MalformedFileToken(string token, string reason) =>
        new($"Malformed file token '{Printable(token)}': {reason}. A file token is {{{{@path}}}}, the path without braces.");

    // Issue #251: with a {{@file}} token, any word of the command that prints, encodes or copies a
    // file refuses (the filled copy is data for a tool, never something to show). A shallow guard
    // (docs/security-model.md): it refuses the obvious one-step printers, nothing more.
    private static readonly HashSet<string> FilePrinters = new(StringComparer.OrdinalIgnoreCase)
    {
        "cat", "echo", "printf", "tee", "base64", "base32", "basenc", "xxd", "od", "hexdump", "hd", "strings",
        "uuencode", "iconv", "cp", "mv", "dd", "rsync", "scp", "tar", "zip", "gzip", "bzip2", "xz",
        "zstd", "openssl", "gpg", "less", "more", "head", "tail", "nl", "sort", "uniq", "rev", "tac", "split", "ln",
        "certutil",
    };

    // Copiers refused only as the program (argv[0], or the command a wrapper or find -exec runs): as an
    // argument the word is common and harmless ('helm install app ./chart', owner decision 2026-11-07).
    private static readonly HashSet<string> FileProgramPrinters = new(StringComparer.OrdinalIgnoreCase) { "install" };

    /// <summary>
    /// Issue #251: the extra check for a command with a <c>{{@file}}</c> token. Refused: a file token as
    /// the program; <c>install</c> as the program, also behind simple wrappers (<c>nice -n 5 install</c>)
    /// and as the command <c>find -exec</c> runs;
    /// and any word (the basename of each argument as typed, a file token counting as its
    /// file's basename) that is a printer, encoder or copier, in the existing blocklist, or a shell or
    /// interpreter (sed included; a lower-case <c>r</c> or <c>coffee</c> only as the program, #491). Null when allowed.
    /// </summary>
    public static BlockedInvocation? GetFileTokenRefusal(IReadOnlyList<string> argv)
    {
        if (argv.Count == 0)
            return null;
        if (FileTokenRegex.IsMatch(argv[0]))
            return new(argv[0], "A {{@file}} token can't be the program: the file is data for a tool, never a program to run.");
        var programs = FileProgramPositions(argv);
        foreach (var (position, wrapper) in programs)
            if (ProgramName(argv[position]) is var program && FileProgramPrinters.Contains(program))
                return new(program, $"'{program}' copies files, which would expose the filled copy of a {{{{@file}}}} token. " +
                    "The file is data for a tool, never something to copy." +
                    (wrapper is null ? "" : $" '{wrapper}' has an option tswap doesn't know, so it can't tell whether '{program}' " +
                        "is the program or an argument: put the command in a script."));
        for (var i = 0; i < argv.Count; i++)
        {
            var arg = argv[i];
            var files = FileTokenRegex.Matches(arg).Select(m => ProgramName(m.Groups[1].Value));
            var words = FileTokenRegex.Match(arg) is { Success: true } whole && whole.Length == arg.Length
                ? files
                : files.Prepend(ProgramName(arg));
            foreach (var word in words)
            {
                if (FilePrinters.Contains(word) || BlockedCommands.Contains(word))
                    return new(word, $"'{word}' prints, encodes or copies files, which would expose the filled copy of a {{{{@file}}}} token. " +
                        FileTokenWayOut(word));
                // #491: 'r' is a common argument ('helm upgrade r ./chart'), so, like 'install', it counts only as the program.
                // 'R', the name of R's own binary, counts anywhere. 'coffee' is an ordinary word too.
                if (word is "r" or "coffee" && !programs.ContainsKey(i))
                    continue;
                if (IsInterpreter(word) || (programs.ContainsKey(i) && VersionedInterpreter(word) is not null) || word.Equals("sed", StringComparison.OrdinalIgnoreCase))
                    return new(word, $"'{word}' is a shell or interpreter, which can print the filled copy of a {{{{@file}}}} token past redaction. " +
                        FileTokenWayOut(word));
            }
        }
        return null;
    }

    /// <summary>
    /// #491: the positions in <paramref name="argv"/> of the words that are, or may be, a program for
    /// <see cref="GetFileTokenRefusal"/>: those of <see cref="ProgramPositions"/> (value null), and every word after a wrapper
    /// <c>run</c> doesn't trust (<see cref="TrustedWrappers"/>) that has an option its table doesn't explain
    /// (<see cref="WrapperOptionExplained"/>), with that wrapper's name: the option may take the next word as its value, so
    /// where the command starts can't be told. The tools with subcommands end the walk as before, and wsl and wslg have
    /// complete tables. The broker's rules keep reading <see cref="ProgramPositions"/>.
    /// </summary>
    private static SortedDictionary<int, string?> FileProgramPositions(IReadOnlyList<string> argv)
    {
        SortedDictionary<int, string?> positions = [];
        foreach (var position in ProgramPositions(argv))
            positions.TryAdd(position, null);
        foreach (var position in positions.Keys.ToList())
        {
            var program = ProgramName(argv[position]);
            if (!Wrappers.Contains(program) || TrustedWrappers.Contains(program) || SubcommandTools.Contains(program)
                || program.Equals("wsl", StringComparison.OrdinalIgnoreCase) || program.Equals("wslg", StringComparison.OrdinalIgnoreCase)
                || OwnOptionWords(program, argv, position + 1, argv.Count).All(o => WrapperOptionExplained(program, o.Word)))
                continue;
            for (var i = position + 1; i < argv.Count; i++)
                positions.TryAdd(i, program);
            break;
        }
        return positions;
    }

    // argv[0] and, through simple wrappers (nice, timeout, sudo, ...: their options and leading
    // positional skipped as CheckWrapper does) and find's -exec family, the command each runs. Tools
    // with subcommands (docker, npm, ...) end the walk: their later words aren't a program on this machine.
    // Normalised (ProgramName), for GetFileTokenRefusal; ProgramPositions keeps the raw word (brief T47, A20).
    internal static IEnumerable<string> ProgramWords(IReadOnlyList<string> argv) =>
        ProgramPositions(argv).Select(i => ProgramName(argv[i]));

    /// <summary>Brief T47 (A20): the walk of <see cref="ProgramWords"/>, as positions in <paramref name="argv"/>.</summary>
    internal static IEnumerable<int> ProgramPositions(IReadOnlyList<string> argv)
    {
        var i = 0;
        while (i < argv.Count)
        {
            var program = ProgramName(argv[i]);
            yield return i;
            if (program.Equals("find", StringComparison.OrdinalIgnoreCase))
            {
                for (var j = i + 1; j < argv.Count; j++)
                    if (FindExecOptions.Contains(argv[j]))
                        foreach (var position in ProgramPositions(argv.Skip(j + 1).TakeWhile(a => a is not (";" or "+")).ToList()))
                            yield return j + 1 + position;
                yield break;
            }
            if (!Wrappers.Contains(program) || SubcommandTools.Contains(program))
                yield break;
            if (TasksetOptionsUnclean(program, argv.Skip(i + 1)))
            {
                // Brief T64 review round 2 (C-F1): where its command is can't be told, so every later word is one.
                for (var j = i + 1; j < argv.Count; j++)
                    yield return j;
                yield break;
            }
            if (WrappedCommand(argv, i, argv.Count, program) is not { } next)
                yield break;
            i = next;
        }
    }

    /// <summary>Brief T68: whether <paramref name="word"/>, at a program position, runs a later word or reads options that
    /// decide where its command starts: <c>find</c>, or a <see cref="Wrappers"/> name.</summary>
    internal static bool RunsALaterWord(string word) =>
        ProgramName(word) is var p && (p.Equals("find", StringComparison.OrdinalIgnoreCase) || Wrappers.Contains(p));

    /// <summary>Brief T68: an interpreter <c>run</c> checks for inline code (<see cref="IsInterpreter"/>).</summary>
    internal static bool IsInterpreterWord(string word) => IsInterpreter(ProgramName(word));

    /// <summary>Brief T68: a tool with subcommands (<see cref="SubcommandTools"/>).</summary>
    internal static bool IsSubcommandTool(string word) => SubcommandTools.Contains(ProgramName(word));

    /// <summary>Brief T68: a command-running subcommand (<see cref="ExecSubcommands"/>), the word normalised as a
    /// program name is (<c>run.</c> and <c>/x/run</c> are <c>run</c>).</summary>
    internal static bool IsExecSubcommand(string word) => ExecSubcommands.Contains(ProgramName(word));

    /// <summary>Brief T68: <see cref="ProgramName"/>, for the broker's own lists.</summary>
    internal static string ProgramNameOf(string word) => ProgramName(word);

    /// <summary>Brief T68: whether ssh's option letter <paramref name="letter"/> takes a value (<see cref="SshValued"/>).</summary>
    internal static bool SshTakesValue(char letter) => SshValued.Contains(letter);

    /// <summary>Brief T68 (round 14): a find option that starts a command group (<see cref="FindExecOptions"/>), so the
    /// broker's <c>R(k)</c> and rule C read <c>run</c>'s list instead of a copy that could drift fail-open.</summary>
    internal static bool IsFindExecOption(string word) => FindExecOptions.Contains(word);

    /// <summary>Brief T68 (round 11): whether <paramref name="option"/> takes a separate value after the wrapper
    /// <paramref name="wrapper"/> (<see cref="WrapperValued"/>; chroot's <c>--userspec</c>, <c>--groups</c>), so rule F
    /// reads <c>run</c>'s list instead of a copy that could drift fail-open.</summary>
    internal static bool WrapperTakesValue(string wrapper, string option) =>
        WrapperValued.TryGetValue(ProgramName(wrapper), out var values) && values.Contains(option);

    /// <summary>Brief T68: every program name <c>run</c>'s walks know, for the broker's family match: <see cref="Wrappers"/>
    /// (<see cref="SubcommandTools"/> is a subset, named again only for clarity), the <see cref="Interpreters"/> keys, <see cref="AwkNames"/>, <see cref="CodeRunners"/>,
    /// <see cref="BlockedCommands"/>, <see cref="ShellAsUser"/>, <c>python</c>, <c>pypy</c>, <c>pwsh</c>, <c>powershell</c>,
    /// <c>cmd</c>, <c>deno</c>, <c>find</c>, <c>ssh</c>, <c>rsync</c>. Built on first use: the sets it reads are declared
    /// later in this file, and a static initialiser here would read them while still null.</summary>
    internal static IReadOnlySet<string> KnownProgramNames =>
        field ??= new HashSet<string>(
            [.. Wrappers, .. SubcommandTools, .. Interpreters.Keys, .. AwkNames, .. CodeRunners, .. BlockedCommands, .. ShellAsUser,
             "python", "pypy", "pwsh", "powershell", "cmd", "deno", "find", "ssh", "rsync"],
            StringComparer.OrdinalIgnoreCase);

    /// <summary>Brief T68: whether every option word <c>run</c>'s walk passes over between the interpreter at
    /// <paramref name="interpreterPos"/> and its script at <paramref name="scriptPos"/> is fully explained by that
    /// interpreter's <c>InterpreterSyntax</c> (<see cref="PythonSyntax"/> for python and pypy): a short cluster's letters are
    /// in <c>Inline</c>, <c>Valued</c>, <c>AttachedOnly</c>, <c>ScriptOption</c> or <c>EndsOptions</c> (read as
    /// <see cref="CheckInterpreter"/> reads them, a valued letter taking the rest of the cluster or the next word, which is
    /// then passed over), a long option (cut at <c>=</c>) is in <c>InlineLong</c> or <c>ValuedLong</c>, and a word that is
    /// exactly <c>--</c> is explained; a <c>+</c> word of a <c>Plus</c> shell is read as a cluster, as
    /// <see cref="CheckInterpreter"/> reads it (its <c>Inline</c> letters too, T69 fix round 1). True when the region holds no word; false at the first word that isn't explained. Rule D calls it only
    /// for an interpreter that isn't in the all-after list (pwsh, powershell, deno and cmd, which have no table, are in that
    /// list, as is awk, which has no table either; expect, jshell and bun have tables but are in it too). For an
    /// interpreter with no table it returns false.</summary>
    internal static bool OptionRegionExplained(IReadOnlyList<string> argv, int interpreterPos, int scriptPos)
    {
        var name = ProgramName(argv[interpreterPos]);
        var syntax = PythonName.IsMatch(name) ? PythonSyntax : Interpreters.GetValueOrDefault(name);
        if (syntax is null)
            return false;
        for (var i = interpreterPos + 1; i < scriptPos; i++)
        {
            var arg = argv[i];
            if (arg == "--")
                continue;
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                var option = arg.Split('=', 2)[0];
                if (syntax.InlineLong.Contains(option, StringComparer.Ordinal))
                    continue;
                if (!syntax.ValuedLong.Contains(option, StringComparer.Ordinal))
                    return false;
                if (!arg.Contains('='))
                    i++;
                continue;
            }
            if (arg.Length < 2 || !(arg.StartsWith('-') || (syntax.Plus && arg.StartsWith('+'))))
                return false;
            for (var j = 1; j < arg.Length; j++)
            {
                var letter = arg[j];
                var last = j == arg.Length - 1;
                if (syntax.EndsOptions is not null && syntax.EndsOptions.Contains(letter))
                    break;
                // Brief T69 Task 3: a NextWordLetters letter takes one next word, passed over, and the cluster goes on.
                if (syntax.NextWordLetters.Contains(letter))
                {
                    i++;
                    continue;
                }
                if (syntax.ScriptOption.Contains(letter) || syntax.Valued.Contains(letter))
                {
                    if (last)
                        i++;
                    break;
                }
                if (syntax.AttachedOnly.Contains(letter))
                    break;
                // Fix round 1: a shell reads a '+' cluster's inline and stdin letters as it reads the '-' cluster's.
                if (syntax.Inline.Contains(letter))
                    continue;
                return false;
            }
        }
        return true;
    }

    /// <summary>Brief T68: for a trusted wrapper at <paramref name="wrapperPos"/>, walk its words (passing over <c>--</c>, a
    /// <see cref="WrapperValued"/> option and its value, sudo's <c>VAR=value</c> operands and the
    /// <see cref="WrapperLeadingPositional"/> word) up to its command, and require every
    /// option word met (a word starting with <c>-</c>) to be exactly <c>--</c>, exactly a <see cref="WrapperValued"/> entry,
    /// exactly a <see cref="WrapperZeroArgFlags"/> entry, or a short cluster every letter of which is one of
    /// <see cref="WrapperZeroArgFlags"/>' letters for that wrapper (never a <see cref="WrapperValued"/> letter, although
    /// run's closing rule, brief T69, explains a cluster ending in one, such as <c>-nu</c>); for
    /// taskset, the clean option words <see cref="TasksetOptionsUnclean"/> accepts (letters <c>apchV</c>, its five long
    /// options) and its mask. A word starting with <c>-</c> is never a <c>VAR=value</c> operand, and a word holding a
    /// placeholder (the broker's <c>{name}</c>, any <c>{</c>) is never an explained option word. False at the first option
    /// word that isn't explained, and false when <see cref="WrappedCommand"/> finds no command (sudo with no command starts
    /// the target user's shell, reading the caller's input: fail closed). True otherwise, and true for a position that
    /// isn't a trusted wrapper. Brief T69: this walk no longer matches <see cref="WrappedCommand"/>'s
    /// (<see cref="CommandIndex"/>): it reads no clusters with <see cref="TakesNextWord"/>, applies neither chrt's priority
    /// and <c>--</c> rule nor flock's <c>--fd</c> rule, and still reads <c>-</c> words after <c>--</c> as options. That
    /// only refuses more (rule T), and run's check, which every caller runs first, has the exact walk.</summary>
    internal static bool WrapperOptionsExplained(IReadOnlyList<string> argv, int wrapperPos)
    {
        var program = ProgramName(argv[wrapperPos]);
        if (!TrustedWrappers.Contains(program))
            return true;
        WrapperValued.TryGetValue(program, out var valued);
        WrapperZeroArgFlags.TryGetValue(program, out var flags);
        var letters = (flags ?? []).Where(f => f.Length == 2 && f[0] == '-' && f[1] != '-').Select(f => f[1]).ToHashSet();
        var skipLeading = WrapperLeadingPositional.Contains(program);
        for (var j = wrapperPos + 1; j < argv.Count; j++)
        {
            var arg = argv[j];
            if (arg == "--")
                continue;
            if (arg.StartsWith('-'))
            {
                if (arg.Contains('{'))
                    return false;
                if (valued is not null && valued.Contains(arg, StringComparer.Ordinal))
                {
                    j++;
                    continue;
                }
                if (flags is not null && flags.Contains(arg, StringComparer.Ordinal))
                    continue;
                if (program.Equals("taskset", StringComparison.OrdinalIgnoreCase) && !TasksetOptionsUnclean(program, [arg]))
                    continue;
                if (arg.Length > 1 && arg[1] != '-' && letters.Count > 0 && arg.Skip(1).All(letters.Contains))
                    continue;
                return false;
            }
            if (arg.Contains('=') && !arg.StartsWith('/') && program.Equals("sudo", StringComparison.OrdinalIgnoreCase))
                continue; // sudo VAR=value
            if (skipLeading)
            {
                skipLeading = false;
                continue;
            }
            return true;
        }
        return false;
    }

    // Brief T68 (round 7): zero-argument flags per trusted wrapper, each verified in that tool's own option parser.
    // Consulted only by WrapperOptionsExplained, after WrapperValued, never by WrappedCommand or CheckWrapper (a word
    // listed in WrapperValued has its next word skipped as a value; a flag must not). sudo: src/parse_args.c,
    // sudo_short_opts = "+Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv", and the matching long options. -e, -i, -s, -l,
    // -v are left out on purpose (they change what the command words mean, or run nothing). Only the bare spellings are
    // zero-argument: -E and --preserve-env take a list when attached (--preserve-env=PATH, optional_argument), which is
    // not listed and stays unknown; -h is h:: (attached, or the next word by parse_args.c's own special case), which is why
    // it is in WrapperValued; glibc getopt_long accepts abbreviations, which are not listed and stay unknown.
    private static readonly Dictionary<string, string[]> WrapperZeroArgFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        ["sudo"] = ["-n", "-E", "-H", "-k", "-K", "--non-interactive", "--preserve-env", "--set-home", "--reset-timestamp",
            "--remove-timestamp"],
    };

    /// <summary>Brief T68: the position where the <c>wsl</c>/<c>wslg</c> word at <paramref name="wslPos"/> starts its
    /// command, as <see cref="WalkWsl"/> finds it (after <c>-e</c>/<c>--exec</c>/<c>--</c>/<c>--shell-type none</c>, or the
    /// first bare word in shell mode; the word at <paramref name="wslPos"/> is wsl or wslg when
    /// <c>NameBashWord(word, windows: false).Kind == BashWord.Wsl</c>, as <c>BashScan</c> does, so <c>wslg.</c> and
    /// <c>wsl.exe:x</c> work, and <c>.Known</c> then carries which of the two), as an argv index
    /// (<c>wslPos + 1 + Command</c>); <c>argv.Count</c> when the walk neither ends nor finds a command; null whenever the
    /// walk ends (<c>Ended</c>), whatever its verdict, and null for a word whose kind isn't <c>BashWord.Wsl</c> (a
    /// family-only member such as <c>wsl2</c>, which rule B matches by family): rule B then refuses every placeholder after
    /// it, fail closed, with no wsl grammar invented for it.</summary>
    internal static int? WslCommandStart(IReadOnlyList<string> argv, int wslPos)
    {
        var (kind, _, known) = NameBashWord(argv[wslPos], windows: false);
        if (kind != BashWord.Wsl)
            return null;
        var walk = WalkWsl(known!, argv.Skip(wslPos + 1).ToList());
        return walk.Ended ? null : wslPos + 1 + walk.Command;
    }

    /// <summary>Brief T68: <paramref name="word"/> names one of <c>run</c>'s trusted wrappers
    /// (<see cref="TrustedWrappers"/>). The broker keeps no copy of that list: a copy could drift fail-open.</summary>
    internal static bool IsTrustedWrapper(string word) => TrustedWrappers.Contains(ProgramName(word));

    /// <summary>Brief T68: <paramref name="word"/> names wsl or wslg, read as the bash-launcher walk reads a word.</summary>
    internal static bool NamesWslOrWslg(string word) => NameBashWord(word, windows: false).Kind == BashWord.Wsl;

    /// <summary>
    /// The position of the command the simple wrapper <paramref name="program"/> at <paramref name="i"/> runs, looking no
    /// further than <paramref name="end"/>: its options and their values skipped, and its operand rules applied
    /// (<see cref="CommandIndex"/>, brief T69); null when it has none.
    /// </summary>
    private static int? WrappedCommand(IReadOnlyList<string> argv, int i, int end, string program) =>
        CommandIndex(argv, i + 1, end, program);

    /// <summary>
    /// Brief T47: a token <c>run</c> substituted into argv: a secret token (<c>name</c>, <c>name:previous</c> or
    /// <c>name:totp</c>) or, with <paramref name="IsFile"/>, a <c>{{@path}}</c> token (<paramref name="Name"/> is the
    /// path as typed); the argv index it went into, and the text it was replaced with (the value, or the filled copy's
    /// path).
    /// </summary>
    public readonly record struct SubstitutedToken(string Name, int ArgIndex, string Value, bool IsFile = false);

    /// <summary>
    /// Brief T47: every token of <paramref name="args"/> (the command as typed) that
    /// <see cref="SubstituteAllTokensInArgs"/> replaces, in argv order, with the text it is replaced with.
    /// </summary>
    public static IReadOnlyList<SubstitutedToken> SubstitutedTokens(IReadOnlyList<string> args,
        IReadOnlyDictionary<string, string> secretValues, IReadOnlyDictionary<string, string> filePaths)
    {
        List<SubstitutedToken> tokens = [];
        for (var i = 0; i < args.Count; i++)
            foreach (Match m in AnyTokenRegex.Matches(args[i]))
            {
                if (m.Groups[1].Success && filePaths.TryGetValue(m.Groups[1].Value, out var path))
                    tokens.Add(new(m.Groups[1].Value, i, path, IsFile: true));
                else if (m.Groups[2].Success && secretValues.TryGetValue(m.Groups[2].Value, out var value))
                    tokens.Add(new(m.Groups[2].Value, i, value));
            }
        return tokens;
    }

    // Brief T47 (A3): what cmd.exe interprets in a batch file's arguments, which it parses again at launch.
    private static readonly System.Buffers.SearchValues<char> BatchCharacters =
        System.Buffers.SearchValues.Create("\"&|<>^%!()\r\n");

    private const string BatchCharacterList = "one of \" & | < > ^ % ! ( ) or a line break";

    /// <summary>
    /// Brief T47 (A4): whether <paramref name="program"/> starts as a batch file or is cmd itself: its last component,
    /// normalised as Windows does (<see cref="WindowsFileName"/>: a drive prefix and trailing dots and spaces dropped,
    /// and a <c>:stream</c> suffix dropped only after a name ending in <c>.exe</c>, <c>.cmd</c>, <c>.bat</c> or
    /// <c>.com</c>, or a head Windows trimmed (F23), reviews F15 and F17), ends in <c>.cmd</c> or <c>.bat</c>, or is <c>cmd</c> (<c>cmd.exe</c>), ignoring
    /// case.
    /// </summary>
    public static bool IsBatchTarget(string program)
    {
        var name = WindowsFileName(program);
        return name.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase)
            || name.EndsWith(".bat", StringComparison.OrdinalIgnoreCase)
            || ProgramName(name).Equals("cmd", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Brief T47 (A13, A20): the refusal of a command line that hands a batch file (or cmd) a substituted text holding
    /// a character cmd.exe interprets (batch files re-parse arguments), or null. Review fix F11: every word of the
    /// command, raw and trimmed, is tested with <see cref="IsBatchTarget"/>, whatever program or position it is in.
    /// With a batch target, every substituted token counts (failing closed: any program's arguments can reach it). Names every refused token in argv order, never a value or which character.
    /// </summary>
    /// <remarks>
    /// The given name is checked, not one resolved through PATH and PATHEXT: neither of run's start paths (RedactingPty's
    /// FallbackPty through .NET's process start, WindowsPty through CreateProcessW with no application name) starts a
    /// batch file from a name without its extension; CreateProcess appends only ".exe". If a start path ever resolves
    /// PATHEXT, this check must resolve the name the same way first, or it fails open.
    /// </remarks>
    public static string? BatchArgumentRefusal(IReadOnlyList<string> argv, IReadOnlyList<SubstitutedToken> tokens)
    {
        if (!BatchTargets(argv).Any())
            return null;
        var refused = tokens.Where(t => t.Value.AsSpan().ContainsAny(BatchCharacters))
            .OrderBy(t => t.ArgIndex)
            .DistinctBy(t => (t.Name, t.IsFile))
            .ToList();
        if (refused.Count == 0)
            return null;

        // Controller ruling 3: a copy's path is the temporary folder and the source's base name; say which holds the
        // character, and never print the folder's path.
        var files = refused.Where(t => t.IsFile).ToList();
        var nameToBlame = files.Any(t => FileNamePart(t.Value).AsSpan().ContainsAny(BatchCharacters));
        var folderToBlame = files.Any(t => t.Value[..^FileNamePart(t.Value).Length].AsSpan().ContainsAny(BatchCharacters));
        var secrets = refused.Where(t => !t.IsFile).ToList();
        if (secrets.Count == 0)
        {
            var copies = $"Refused: tswap won't pass the copy of {string.Join(", ", refused.Select(t => $"'{Printable(t.Name)}'"))} to a batch file: ";
            return folderToBlame
                ? copies + $"the temporary folder's path (%TEMP%) contains characters cmd.exe interprets ({BatchCharacterList}). " +
                  "Set TMP and TEMP to a folder without them, or use a PowerShell script." + (nameToBlame ? " Rename the file." : "")
                : copies + $"its name contains characters cmd.exe interprets ({BatchCharacterList}). Rename the file.";
        }

        var names = string.Join(", ", refused.Select(t => t.IsFile ? $"'{{{{@{Printable(t.Name)}}}}}'" : $"'{t.Name}'"));
        var first = secrets[0].Name;
        var message =
            $"Refused: tswap won't pass secret(s) {names} to a batch file. cmd.exe parses a batch file's arguments again, " +
            $"and their values contain characters it interprets ({BatchCharacterList}; tswap's generated values often do). " +
            $"Use a PowerShell script ('run powershell -File .\\script.ps1 {{{{{first}}}}}', read as $args[0]), or the " +
            $"environment ('run --env PW={{{{{first}}}}} deploy.cmd', read with setlocal EnableDelayedExpansion as !PW!).";
        return message + (nameToBlame ? " Rename the file." : "") +
               (folderToBlame ? " The temporary folder's path (%TEMP%) contains such characters too: set TMP and TEMP to a folder without them." : "");
    }

    // The last component of a path, either separator.
    private static string FileNamePart(string path) => path[(path.LastIndexOfAny(['/', '\\']) + 1)..];

    // Review fix F11 (replaces the program walk and F10's PowerShell rule): every word of the command, raw and
    // trimmed, that is a batch target, whatever program or position it is in. Which program starts a word can't be
    // told from the text (Windows normalises "pwsh.exe.", "pwsh.exe::$DATA", 8.3 names; an unknown wrapper runs its
    // arguments), so failing closed: a batch file's name passed as plain data next to such a secret is refused too.
    private static IEnumerable<int> BatchTargets(IReadOnlyList<string> argv) =>
        Enumerable.Range(0, argv.Count).Where(i => IsBatchTarget(argv[i].Trim()));

    private static string FileTokenWayOut(string word) =>
        $"With a {{{{@file}}}} token no word of the command may be '{word}': rename the file if that is its name, " +
        "or pass the secret with a plain {{name}} token instead.";

    /// <summary>
    /// Substitutes both token kinds in one pass over each argument as typed (issue #251): a
    /// <c>{{name}}</c> gets its raw value from <paramref name="secretValues"/>, a <c>{{@path}}</c> the
    /// filled copy's path from <paramref name="filePaths"/>. Substituted text is never scanned again (a
    /// value containing <c>{{@…}}</c> stays plain text). Values are not shell-quoted: the program is
    /// executed directly, never through a shell. Null and NUL-containing values are refused
    /// (<see cref="TswapException"/>): native APIs would silently truncate them.
    /// </summary>
    public static string[] SubstituteAllTokensInArgs(string[] args, IReadOnlyDictionary<string, string> secretValues,
        IReadOnlyDictionary<string, string> filePaths)
    {
        foreach (var (token, value) in secretValues)
            if (value is null || value.Contains('\0'))
                throw new TswapException(
                    $"Secret '{token}' has a null or NUL-containing value, which cannot be " +
                    "passed as a process argument. Re-ingest the secret with a valid value.");

        return args.Select(arg => AnyTokenRegex.Replace(arg, m =>
            m.Groups[1].Success
                ? filePaths.TryGetValue(m.Groups[1].Value, out var path) ? path : m.Value
                : secretValues.TryGetValue(m.Groups[2].Value, out var value) ? value : m.Value)).ToArray();
    }

    /// <summary>
    /// Check if a base command is blocked for exfiltration prevention.
    /// Returns the blocked command name or null if allowed. Compared by basename, so
    /// <c>/bin/echo</c> counts as <c>echo</c>.
    /// </summary>
    public static string? GetBlockedCommand(string baseCommand)
    {
        var name = ProgramName(baseCommand);
        return BlockedCommands.Contains(name) ? name.ToLowerInvariant() : null;
    }

    /// <summary>A refused <c>run</c> command line: the program and why.</summary>
    public sealed record BlockedInvocation(string Program, string Reason);

    // Issue #105: a shell or interpreter given inline code can transform a substituted secret
    // (split, reverse, encode) before printing it, which run's output redaction can't recognise.
    // So code must come from a file: inline-code options, code from stdin, and programs whose
    // ordinary argument is code are refused. Still a shallow blocklist (docs/security-model.md §Threat model and non-goals):
    // a script file or any other program can misuse a secret it is given.
    // An interpreter's command-line syntax, as far as the check needs it.
    //   Inline:     short option letters that mean "code follows" (in a cluster too: -ec, -nle).
    //   InlineLong: long options that mean the same (--eval, --command).
    //   Valued:     short option letters that take a value, attached (-Ilib, -mcalendar) or as
    //               the next argument (-o pipefail); the rest of the cluster is that value, so
    //               its letters are never read as flags.
    //   ValuedLong: long options whose value is the next argument (--rcfile rc).
    //   EndsOptions: an option that ends option parsing like a script does (python -m module).
    //   Plus:       '+' options exist (bash +o posix).
    //   AttachedOnly: letters whose (optional) value can only be attached (julia -O3, perl -xdir):
    //               the rest of the cluster is the value, never the next argument.
    //   ScriptOption: a letter whose value is the script file (expect -f script.exp), checked
    //               like a script name (stdin is refused).
    // Brief T69 Task 3:
    //   KnownLong:  long options that take no value.
    //   ClosedLong: a --name or --name=... word whose name is in none of InlineLong, ValuedLong and KnownLong is
    //               refused (an option tswap doesn't know, or an abbreviation).
    //   InputValuedLong: long options whose value (separate when the name is in ValuedLong, or after '=') is refused
    //               when it names stdin or the terminal (IsInputPath).
    //   StdinOptionNames: an -o/+o value (separate, or attached where o is Valued) that normalises (ASCII lower case,
    //               '_' and '-' removed) to stdin or shinstdin is refused; with ClosedLong false (zsh), so is a --name
    //               word naming one of them.
    //   NextWordLetters: letters that take the next word as their value while the rest of the cluster is still read
    //               as letters (bash -o/-O, dash -o: bash -oc errexit '...' runs the -c).
    // Brief T69 Task 4:
    //   InputValued: short letters whose value names a file of code or settings: checked by the code-file allow-list,
    //               then for stdin (CodeFileRefusal). A letter here that is neither Valued nor AttachedOnly (bun's c)
    //               has a value only after '='.
    //   KnownLongPrefixes: a long option word starting with one of these is known (ruby's --enable-x; node's
    //               attached-value forms such as --inspect=).
    //   ConditionalValued: letters whose separate value is taken only when it is one of the listed values (julia's
    //               -O and -g); an attached value is always theirs.
    // #491:
    //   KnownShort: when set, the short letters without a value that are known; a letter in no list is refused.
    private sealed record InterpreterSyntax(string Inline, string[] InlineLong, string Valued,
        string[] ValuedLong, string? EndsOptions = null, bool Plus = false, string AttachedOnly = "",
        string ScriptOption = "")
    {
        public string[] KnownLong { get; init; } = [];
        public bool ClosedLong { get; init; }
        public string[] InputValuedLong { get; init; } = [];
        public bool StdinOptionNames { get; init; }
        public string NextWordLetters { get; init; } = "";
        public string InputValued { get; init; } = "";
        public string[] KnownLongPrefixes { get; init; } = [];
        public IReadOnlyDictionary<char, string[]> ConditionalValued { get; init; } = new Dictionary<char, string[]>();
        public string? KnownShort { get; init; }
    }

    // Brief T69 Task 3: one syntax per shell, from each shell's own parser.
    // GNU bash 5.3.9 (Fedora bash-5.3.9-3): bash --help ("-ilrsD or -c command or -O shopt_option", "-abefhkmnptuvxBCEHPT
    // or -o option") and bash(1) OPTIONS; --rcf and --rcfile=x are "invalid option" (no abbreviations, no '=' form).
    // --rpm-requires is Fedora's. sh may be bash or dash: bash's table (dash rejects the long options: over-refusal only).
    private static readonly InterpreterSyntax BashSyntax = new("cs", [], "", ["--rcfile", "--init-file"], Plus: true)
    {
        InputValuedLong = ["--rcfile", "--init-file"],
        KnownLong = ["--debug", "--debugger", "--dump-po-strings", "--dump-strings", "--help", "--login", "--noediting",
            "--noprofile", "--norc", "--posix", "--pretty-print", "--restricted", "--rpm-requires", "--verbose", "--version"],
        ClosedLong = true,
        StdinOptionNames = true,
        NextWordLetters = "oO",
    };

    // dash 0a896bfccbef (git.kernel.org/pub/scm/utils/dash/dash.git), src/options.c:66-80 (optnames, "stdin" at :73),
    // :225-242 (-o takes the next word, minus_o at :234, and the cluster goes on). ash uses dash's table (busybox ash.c
    // was not checked: it may over-refuse there).
    private static readonly InterpreterSyntax DashSyntax = new("cs", [], "", [], Plus: true)
    {
        ClosedLong = true,
        StdinOptionNames = true,
        NextWordLetters = "o",
    };

    // zsh-users/zsh fc0197106219, Src/init.c:428-520 (parseopts: --version, --help, --emulate NAME, any other --name is
    // the option name with '-' as '_'; -o NAME), Src/options.c:248, :279 (shinstdin, its alias stdin), :686-716
    // (optlookup: lower-cased, '_' removed). -O is CORRECTALL, a flag (:324): not Valued. Option names aren't listed, and the
    // table stays open (#491): a --name never takes the next word, and zsh stops at a name it doesn't know.
    private static readonly InterpreterSyntax ZshSyntax = new("cs", [], "o", ["--emulate"], Plus: true)
    {
        KnownLong = ["--help", "--version"],
        StdinOptionNames = true,
    };

    // ksh93/ksh 33b2131cc466, src/cmd/ksh93/sh/args.c:140-215 (A and o take opt_info.arg, R the KIA file),
    // data/builtins.c:1581-1650. No long options known: refused.
    private static readonly InterpreterSyntax KshSyntax = new("cs", [], "oAR", [], Plus: true)
    {
        ClosedLong = true,
        StdinOptionNames = true,
    };

    // MirBSD/mksh 341752823184, sh_flags.opt:32-36 (o:, T:), :151-152 (-s, long name stdin).
    private static readonly InterpreterSyntax MkshSyntax = new("cs", [], "oT", [], Plus: true)
    {
        ClosedLong = true,
        StdinOptionNames = true,
    };

    // tcsh-org/tcsh deb2ee64d601, sh.c:890-897 (--version, --help), :909-1045 (letters: -b ends option parsing only
    // after its word, so it is a plain letter here; -c; -i, -s, -t set nofile), :1048-1052. No -o/-O.
    private static readonly InterpreterSyntax TcshSyntax = new("csti", [], "", [], Plus: true)
    {
        KnownLong = ["--version", "--help"],
        ClosedLong = true,
    };

    // openbsd/src 03d53ff4bb1b, bin/csh/csh.c:335-410 (as tcsh: -i, -s, -t set nofile; an unknown letter is ignored, so
    // no letter may stop the scan), :418. No long options (--version is a cluster of letters to it).
    private static readonly InterpreterSyntax CshSyntax = new("csti", [], "", [], Plus: true)
    {
        ClosedLong = true,
    };

    // fish-shell/fish-shell fedc4bb3ec9f, src/bin/fish.rs:221-244 ("+hPilNnvc:C:p:d:f:D:o:" and the long table);
    // crates/wgetopt/src/lib.rs:431-463, :520-521 (unique abbreviations of long options are accepted: refused here).
    // s stays inline (fish rejects it); fish has no -O.
    private static readonly InterpreterSyntax FishSyntax = new("csC", ["--command", "--init-command"], "opdfD",
        ["--features", "--debug", "--debug-output", "--debug-stack-frames", "--profile", "--profile-startup"], Plus: true)
    {
        KnownLong = ["--interactive", "--login", "--no-config", "--no-execute", "--print-rusage-self",
            "--print-debug-categories", "--private", "--help", "--version"],
        ClosedLong = true,
    };

    // Brief T69 Task 4: node's options, generated mechanically from nodejs/node src/node_options.cc and node_options.h at
    // 8612d93aed94 (main), v20.18.0, v22.20.0 and v24.13.0: every AddOption classified by the type of the member it binds
    // (bool, BOOL_FIELD, NoOp and V8Option{} are flags; any other type takes a value, separate or after '='), every AddAlias
    // by the last token it expands to (a literal value makes it a flag), the union across the pins. An option whose arity
    // differs between pins (--stack-trace-limit, --experimental-config-file) is in neither list: refused bare, its '='
    // form known (NodeAttachedForms). main rewrites the three config-file options' bare forms to '=' forms
    // (node_config_file.cc:25-28, :45-66, :82-86), so --config-file and --experimental-default-config-file are flags.
    // Recheck when a new Node major is released.
    private static readonly string[] NodeValued =
    [
            "--allow-env", "--allow-fs-read", "--allow-fs-write", "--bench-gc", "--bench-isolation",
            "--bench-name-pattern", "--bench-reporter", "--bench-reporter-destination", "--bench-samples",
            "--bench-warmup", "--build-sea", "--build-snapshot-config", "--conditions", "--cpu-prof-dir",
            "--cpu-prof-interval", "--cpu-prof-name", "--debug-port", "--diagnostic-dir", "--disable-proto",
            "--disable-warning", "--dns-result-order", "--env-file", "--env-file-if-exists", "--eval",
            "--experimental-default-type", "--experimental-loader", "--experimental-package-map",
            "--experimental-policy", "--experimental-sea-config", "--experimental-test-isolation",
            "--experimental-test-tag-filter", "--heap-prof-dir", "--heap-prof-interval", "--heap-prof-name",
            "--heapsnapshot-near-heap-limit", "--heapsnapshot-signal", "--icu-data-dir", "--import", "--input-type",
            "--inspect-port", "--inspect-publish-uid", "--loader", "--localstorage-file", "--max-http-header-size",
            "--max-old-space-size-percentage", "--network-family-autoselection-attempt-timeout", "--openssl-config",
            "--policy-integrity", "--process-timeout", "--redirect-warnings", "--report-dir", "--report-directory",
            "--report-filename", "--report-signal", "--require", "--run", "--secure-heap", "--secure-heap-min",
            "--security-revert", "--security-reverts", "--snapshot-blob", "--test-concurrency",
            "--test-coverage-branches", "--test-coverage-exclude", "--test-coverage-functions",
            "--test-coverage-include", "--test-coverage-lines", "--test-global-setup", "--test-isolation",
            "--test-name-pattern", "--test-random-seed", "--test-reporter", "--test-reporter-destination",
            "--test-rerun-failures", "--test-shard", "--test-skip-pattern", "--test-timeout", "--title",
            "--tls-cipher-list", "--tls-keylog", "--trace-event-categories", "--trace-event-file-pattern",
            "--trace-require-module", "--unhandled-rejections", "--use-largepages", "--v8-pool-size", "--vfs-load",
            "--watch-kill-signal", "--watch-path", "-C", "-e", "-pe", "-r"
    ];

    private static readonly string[] NodeFlags =
    [
            "--test-randomize", // spelt as the program spells it
            "--abort-on-uncaught-exception", "--addons", "--allow-addons", "--allow-child-process", "--allow-ffi",
            "--allow-fs-vfs", "--allow-inspector", "--allow-net", "--allow-openssl-store", "--allow-wasi",
            "--allow-worker", "--async-context-frame", "--bench", "--build-snapshot", "--check", "--completion-bash",
            "--config-file", "--cpu-prof", "--debug", "--debug-arraybuffer-allocations", "--debug-brk",
            "--deprecation", "--disable-sigusr1", "--disable-wasm-trap-handler",
            "--disallow-code-generation-from-strings", "--enable-etw-stack-walking", "--enable-fips",
            "--enable-fips-indicator-events", "--enable-network-family-autoselection", "--enable-source-maps",
            "--entry-url", "--es-module-specifier-resolution", "--experimental-abortcontroller",
            "--experimental-addon-modules", "--experimental-async-context-frame", "--experimental-bench",
            "--experimental-default-config-file", "--experimental-detect-module", "--experimental-dtls",
            "--experimental-eventsource", "--experimental-fetch", "--experimental-ffi",
            "--experimental-global-customevent", "--experimental-global-navigator",
            "--experimental-global-webcrypto", "--experimental-import-meta-resolve", "--experimental-import-text",
            "--experimental-inspector-network-resource", "--experimental-json-modules", "--experimental-modules",
            "--experimental-network-imports", "--experimental-network-inspection", "--experimental-permission",
            "--experimental-print-required-tla", "--experimental-quic", "--experimental-repl-await",
            "--experimental-report", "--experimental-require-module", "--experimental-shadow-realm",
            "--experimental-specifier-resolution", "--experimental-sqlite", "--experimental-storage-inspection",
            "--experimental-stream-iter", "--experimental-strip-private-modules", "--experimental-strip-types",
            "--experimental-test-coverage", "--experimental-test-module-mocks", "--experimental-test-snapshots",
            "--experimental-top-level-await", "--experimental-transform-types", "--experimental-vfs",
            "--experimental-vm-modules", "--experimental-wasi-unstable-preview1", "--experimental-wasm-modules",
            "--experimental-web-worker", "--experimental-websocket", "--experimental-webstorage",
            "--experimental-worker", "--experimental-worker-inspection", "--expose-gc", "--expose-internals",
            "--extra-info-on-fatal-exception", "--force-async-hooks-checks", "--force-context-aware", "--force-fips",
            "--force-node-api-uncaught-exceptions-policy", "--frozen-intrinsics", "--global-search-paths",
            "--harmony-shadow-realm", "--heap-prof", "--help", "--hide-internal-stack-frames", "--http-parser",
            "--huge-max-old-generation-size", "--insecure-http-parser", "--inspect", "--inspect-brk",
            "--inspect-brk-node", "--inspect-wait", "--interactive", "--interpreted-frames-native-stack",
            "--jitless", "--max-heap-size", "--max-old-space-size", "--max-semi-space-size", "--napi-modules",
            "--network-family-autoselection", "--node-memory-debug", "--node-snapshot", "--openssl-legacy-provider",
            "--openssl-shared-config", "--pending-deprecation", "--perf-basic-prof",
            "--perf-basic-prof-only-functions", "--perf-prof", "--perf-prof-unwinding-info", "--permission",
            "--permission-audit", "--preserve-symlinks", "--preserve-symlinks-main", "--print",
            "--process-timeout-worker-stacks", "--prof", "--prof-process", "--report-compact",
            "--report-exclude-env", "--report-exclude-network", "--report-on-fatalerror",
            "--report-on-process-timeout", "--report-on-signal", "--report-uncaught-exception", "--require-module",
            "--strip-types", "--test", "--test-coverage-include-all", "--test-forbid-only", "--test-force-exit",
            "--test-only", "--test-udp-no-try-send", "--test-update-snapshots",
            "--throw-deprecation", "--tls-max-v1.2", "--tls-max-v1.3", "--tls-min-v1.0", "--tls-min-v1.1",
            "--tls-min-v1.2", "--tls-min-v1.3", "--trace-atomics-wait", "--trace-deprecation", "--trace-env",
            "--trace-env-js-stack", "--trace-env-native-stack", "--trace-events-enabled", "--trace-exit",
            "--trace-promises", "--trace-sigint", "--trace-sync-io", "--trace-tls", "--trace-uncaught",
            "--trace-warnings", "--track-heap-objects", "--use-bundled-ca", "--use-env-proxy", "--use-openssl-ca",
            "--use-system-ca", "--v8-options", "--verify-base-objects", "--version", "--warnings", "--watch",
            "--watch-preserve-output", "--webstorage", "--worker-snapshot", "--zero-fill-buffers", "-c", "-h", "-i",
            "-p", "-v"
];

    // Node's attached-value registrations (--inspect= and so on): a word --name=value is known. For the first seven the
    // bare --name is a flag; the last two are the arity conflicts, refused bare.
    private static readonly string[] NodeAttachedForms =
    [
            "--debug-brk=", "--debug=", "--force-fips=", "--inspect-brk-node=", "--inspect-brk=", "--inspect-wait=",
            "--inspect=", "--stack-trace-limit=", "--experimental-config-file="
    ];

    // Brief T69 Task 4: node's options that load a module, a script, or a code, config, env or settings file (the
    // code-or-settings set, 20 spellings of 19 options; --loader is --experimental-loader, and -r, --require's letter, is
    // NodeSyntax's InputValued), whose value goes through the code-file allow-list and the stdin check. A name here that
    // isn't in NodeValued never takes the next word: only its '=' value is checked.
    private static readonly string[] NodeCodeOrSettings =
    [
        "--require", "--import", "--experimental-loader", "--loader", "--env-file", "--env-file-if-exists", "--config-file",
        "--experimental-config-file", "--experimental-default-config-file", "--experimental-package-map",
        "--experimental-policy", "--test-reporter", "--bench-reporter", "--test-global-setup", "--snapshot-blob",
        "--build-snapshot-config", "--experimental-sea-config", "--build-sea", "--openssl-config", "--vfs-load",
    ];

    // Brief T69 Task 4: bun's options, generated from oven-sh/bun c24943ad0fae, src/runtime/cli/Arguments.rs (the
    // parse_param! groups at :136-430 and :626-640; commented-out lines skipped): a spec with <...> takes a value (the next
    // word or after '='), <...>? an optional value (a flag here: attached only), none a flag. -d/--define,
    // --jsx-factory and --jsx-fragment are inline code (InlineLong), not listed here.
    private static readonly string[] BunValued =
    [
            "--aot-checked", "--aot-decode-crash-report", "--aot-graph-fd", "--breakpoint-resolve", "--conditions",
            "--console-depth", "--cpu-prof-dir", "--cpu-prof-interval", "--cpu-prof-name", "--cron-period",
            "--cron-title", "--cwd", "--disable-warning", "--dns-result-order", "--drop", "--elide-lines",
            "--env-file", "--eval", "--extension-order", "--feature", "--fetch-preconnect", "--filter",
            "--heap-prof-dir", "--heap-prof-interval", "--heap-prof-name", "--import", "--install",
            "--jsx-import-source", "--jsx-runtime", "--loader", "--main-fields", "--max-http-header-size",
            "--origin", "--port", "--preload", "--print", "--redirect-warnings", "--require", "--shell",
            "--stack-trace-limit", "--title", "--trace-event-categories", "--trace-event-file-pattern",
            "--tsconfig-override", "--unhandled-rejections", "--user-agent", "--watch-kill-signal", "-F", "-e", "-l",
            "-p", "-r", "-u"
    ];

    private static readonly string[] BunFlags =
    [
            "--config", "--disallow-code-generation-from-strings", "--inspect", "--inspect-brk", "--inspect-wait",
            "-c", "--aot", "--aot-allow-code-from-disk", "--aot-build-id", "--aot-huge-heap", "--bun", "--check",
            "--cpu-prof", "--cpu-prof-md", "--debug-aot", "--experimental-http2-fetch", "--experimental-http3-fetch",
            "--experimental-stream-iter", "--expose-gc", "--expose-internals", "--heap-prof", "--heap-prof-md",
            "--help", "--hot", "--if-present", "--ignore-dce-annotations", "--insecure-http-parser", "--interactive",
            "--jsx-side-effects", "--no-addons", "--no-clear-screen", "--no-deprecation", "--no-env-file",
            "--no-exit-on-error", "--no-ffi-cc", "--no-install", "--no-macros", "--no-orphans", "--no-warnings",
            "--parallel", "--pending-deprecation", "--prefer-latest", "--prefer-offline", "--preserve-symlinks",
            "--preserve-symlinks-main", "--redis-preconnect", "--revision", "--sequential", "--silent", "--smol",
            "--sql-preconnect", "--throw-deprecation", "--tls-max-v1.2", "--tls-max-v1.3", "--tls-min-v1.0",
            "--tls-min-v1.1", "--tls-min-v1.2", "--tls-min-v1.3", "--trace-deprecation", "--trace-env",
            "--trace-env-js-stack", "--trace-env-native-stack", "--trace-events-enabled", "--trace-exit",
            "--trace-warnings", "--use-bundled-ca", "--use-openssl-ca", "--use-system-ca", "--version", "--watch",
            "--workspaces", "--zero-fill-buffers", "-b", "-h", "-i", "-v"
    ];

    // Brief T69 Task 4: bun's options that name code or settings (--import is an alias of --preload, Arguments.rs:241-242);
    // --config takes its value only after '='.
    private static readonly string[] BunCodeOrSettings =
        ["--preload", "--require", "--import", "--env-file", "--tsconfig-override", "--jsx-import-source", "--config"];

    /// <summary>Brief T69 Task 4, for the loop test: node's valued options, as the check reads them.</summary>
    internal static IReadOnlyList<string> NodeValuedOptions => NodeValued;

    /// <summary>Brief T69 Task 4, for the loop test: node's code-or-settings options, as the check reads them.</summary>
    internal static IReadOnlyList<string> NodeInputValuedOptions => NodeCodeOrSettings;

    /// <summary>Brief T69 Task 4, for the loop test: bun's valued options, as the check reads them.</summary>
    internal static IReadOnlyList<string> BunValuedOptions => BunValued;

    /// <summary>Brief T69 Task 4, for the loop test: bun's code-or-settings options, as the check reads them.</summary>
    internal static IReadOnlyList<string> BunInputValuedOptions => BunCodeOrSettings;

    // Brief T69 Task 4: Perl/perl5 f3409f8e6576. -d runs the debugger (stdin) and -d:Mod... is compiled into use Devel::...
    // (perl.c:3830-3856); -M/-m's value (attached, or the next word since 5.39.8) is compiled as 'use <value>;'
    // (perl.c:2199-2235): PerlModuleRefusal.
    private static readonly InterpreterSyntax PerlSyntax = new("eEd", [], "IMm", [], AttachedOnly: "x")
    {
        // #491, Perl/perl5 01cfddd18a24 perl.c:2427-2441: any other --name is an error.
        KnownLong = ["--version", "--help"],
        ClosedLong = true,
    };

    // Brief T69 Task 4: ruby/ruby 7d4cb932e33b, ruby.c: proc_options (:1560-1760; -e, and -r, -I, -E, -C, -X with the rest
    // or the next word), proc_long_options (:1424-1550; matched exactly, '=' or the next word). The attached-only letters
    // (F, i, x, 0, W, K) stay read as letters (an over-refusal, kept).
    private static readonly InterpreterSyntax RubySyntax = new("e", [], "IrCEX",
        ["--enable", "--disable", "--encoding", "--internal-encoding", "--external-encoding", "--parser", "--source-encoding",
            "--backtrace-limit", "--crash-report"])
    {
        InputValued = "r",
        KnownLong = ["--copyright", "--version", "--verbose", "--jit", "--yydebug", "--help", "--dump", "--debug", "--yjit",
            "--zjit"],
        KnownLongPrefixes = ["--enable-", "--disable-", "--debug-", "--yjit-", "--zjit-"],
        ClosedLong = true,
    };

    // Brief T69 Task 4: node (-i/--interactive opens the REPL, cli.md:2209-2215). The lists above.
    private static readonly InterpreterSyntax NodeSyntax = new("epi", ["--eval", "--print", "--interactive"], "rC", NodeValued)
    {
        InputValued = "r",
        InputValuedLong = NodeCodeOrSettings,
        KnownLong = NodeFlags,
        KnownLongPrefixes = NodeAttachedForms,
        ClosedLong = true,
    };

    // Brief T69 Task 4: bun (the lists above); its first positional word is a subcommand (CheckInterpreter): exec and repl
    // run inline code (exec_command.rs:6; Arguments.rs:236), x is bunx, run scans on (RUN_PARAMS, run_command.rs:2358-2361).
    private static readonly InterpreterSyntax BunSyntax = new("epd",
        ["--eval", "--print", "--interactive", "--define", "--jsx-factory", "--jsx-fragment"], "rluF", BunValued)
    {
        InputValued = "rc",
        InputValuedLong = BunCodeOrSettings,
        KnownLong = BunFlags,
        ClosedLong = true,
    };

    // Brief T69 Task 4: php/php-src sapi/cli/php_cli.c, php-8.4.0's OPTIONS table (:125-167) and master e2c31dd68796
    // (:115-155), identical but for master dropping -z/--zend-extension (refused here in every spelling). -a reads stdin
    // (:115, :662-673); -f, -F and -c name code or settings (InputValued); -d is PhpDefineRefusal's.
    private static readonly InterpreterSyntax PhpSyntax = new("rBREaz",
        ["--run", "--process-code", "--process-begin", "--process-end", "--interactive", "--zend-extension"], "cdtSFf",
        ["--php-ini", "--define", "--process-file", "--file", "--server", "--docroot"])
    {
        InputValued = "fFc",
        InputValuedLong = ["--file", "--process-file", "--php-ini"],
        KnownLong = ["--no-chdir", "--profile-info", "--help", "--info", "--syntax-check", "--modules", "--no-php-ini",
            "--no-header", "--hide-args", "--syntax-highlight", "--syntax-highlighting", "--strip", "--usage", "--version"],
        ClosedLong = true,
    };

    // Brief T69 Task 4: JuliaLang/julia d920365b4fea, src/jloptions.c: shortopts "+vhqH:e:E:L:J:C:it:p:O:g:m:P:" (:456),
    // longopts :457-531 (required_argument: ValuedLong; no_argument and optional_argument: KnownLong); -O and -g take the
    // next word unconditionally, and julia runs nothing on a value outside its case (:883-894, :600-612). --bug-report
    // shares the cmds block with -e/-m (:472) and can end in a prompt on stdin: inline.
    private static readonly InterpreterSyntax JuliaSyntax = new("eEi", ["--eval", "--print", "--interactive", "--bug-report"],
        "HJLtpCmP",
        [
            "--target-sanitize", // spelt as the program spells it
            "--color", // spelt as the program spells it
            "--banner", "--home", "--module", "--load", "--sysimage", "--sysimage-native-code", "--compiled-modules",
            "--pkgimages", "--cpu-target", "--procs", "--threads", "--gcthreads", "--machine-file",
            "--history-file", "--startup-file", "--compile", "--code-coverage-mode", "--check-bounds", "--output-bc",
            "--output-unopt-bc", "--output-o", "--output-asm", "--output-ji", "--output-incremental", "--depwarn",
            "--warn-overwrite", "--warn-scope", "--inline", "--polly", "--timeout-for-safepoint-straggler",
            "--trace-compile", "--trace-dispatch", "--task-metrics", "--math-mode", "--handle-signals", "--bind-to",
            "--permalloc-pkgimg", "--heap-size-hint", "--hard-heap-limit", "--heap-target-increment",
            "--compress-sysimage"
])
    {
        InputValued = "LJ",
        InputValuedLong = ["--load", "--sysimage"],
        KnownLong =
        [
            "--optimize", // spelt as the program spells it
            "--version", "--help", "--help-hidden", "--quiet", "--project", "--code-coverage", "--track-allocation",
            "--min-optlevel", "--debug-info", "--trace-compile-timing", "--experimental", "--worker",
            "--lisp", "--image-codegen", "--rr-detach", "--strip-metadata", "--strip-ir", "--gc-sweep-always-full",
            "--trim", "--trace-eval"
],
        ClosedLong = true,
        ConditionalValued = new Dictionary<char, string[]> { ['O'] = ["0", "1", "2", "3"], ['g'] = ["0", "1", "2"] },
    };

    // Brief T69 Task 4: wch/r-source 36ee6ce05446, src/unix/Rscript.c:302-335 (Rscript's -e; every other '--' word before
    // the file goes to R, so --file and --interactive are refused) and src/unix/system.c (R: CheckR).
    // #491: R's start script runs the program that -d NAME, --debugger=NAME or --debugger NAME names, and picks R's binary by --arch
    // (wch/r-source bdc96896a614 src/scripts/R.sh.in), so only the options listed are allowed. A name in RValuedLong without '='
    // takes the next word, also when nothing follows the '=' (CommandLineArgs.c 0b68a4247227): from Rscript that is the --file= it adds
    // itself, and R would read stdin, so there only the '=' form is allowed. The start script splits every word before --args at white
    // space ("x -e code"): such a word is refused, and a value is plain (RValue). In the values of -f and --file= it keeps spaces
    // together, but no tab or line end, and Rscript hands its script's name over that way: RSplits.
    private static readonly string[] RFlags =
        ["--help", "--version", "--save", "--no-save", "--no-environ", "--no-site-file", "--no-init-file", "--restore", "--no-restore",
            "--no-restore-data", "--no-restore-history", "--vanilla", "--no-readline", "--quiet", "--silent", "--no-echo", "--slave",
            "--verbose", "--debug-init"];
    private static readonly string[] RValuedLong =
        ["--encoding", "--gui", "--max-connections", "--max-ppsize", "--min-nsize", "--min-vsize"];
    private static readonly Regex RValue = new(@"^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*\z", RegexOptions.CultureInvariant);

    private static BlockedInvocation ROptionRefusal(string program, string word) =>
        new(program, $"'{program} {Printable(word)}': tswap doesn't know '{Printable(word.Split('=', 2)[0])}', or doesn't allow it, since it may run another program or read code. {WayOut}");

    private static BlockedInvocation RValueRefusal(string program, string option) =>
        new(program, $"'{program} {option}' needs a plain value (ASCII letters, digits, '.', '_', ':' and '-'), since R's start script splits other values or takes the next word. {WayOut}");

    private static BlockedInvocation RSplits(string program, string word) =>
        new(program, $"'{program} {Printable(word)}': R splits this word at its white space, and a part can be an option that runs code. Put the script's own arguments after {(program.Equals("rscript", StringComparison.OrdinalIgnoreCase) ? "its name" : "--args")}. {WayOut}");

    private static readonly InterpreterSyntax RscriptSyntax = new("e", [], "", []);
    private static readonly InterpreterSyntax RSyntax = new("e", [], "", [], ScriptOption: "f");

    // Brief T69 Task 4: tcltk/tcl ca997eb7dcf3 generic/tclMain.c:323-345 and tcltk/tk 3815bc3192ef generic/tkMain.c:249-266
    // (CheckTcl); openjdk/jdk 9af29f823dfd jdk.jshell l10n.properties:203-252 (jshell: refused).
    private static readonly InterpreterSyntax TclSyntax = new("", [], "", []);
    private static readonly InterpreterSyntax JshellSyntax = new("", [], "", []);

    // #491: the interpreters below allow only the options listed; the rest print or compile the code, run it for every line of
    // input, or have no use with a secret.

    // irb (ruby/irb 44c2b15bdd1a lib/irb/init.rb): a console, which prints what every expression gives, also with a file: refused.
    private static readonly InterpreterSyntax IrbSyntax = new("", [], "", []);

    // LuaJIT 2c110b7769ba src/luajit.c, collectargs and runargs: -i reads stdin after the script, -b lists or saves bytecode
    // (-be code), -j loads a module unless its value is a jit.* function (LuaJitCommandRefusal), -O's value is attached.
    private static readonly InterpreterSyntax LuaJitSyntax = new("eib", [], "lj", [], AttachedOnly: "O") { KnownShort = "vE", ClosedLong = true };

    // Raku: rakudo/rakudo ef04d4a16936 src/main.nqp and src/Raku/Compiler.nqp, Raku/nqp 7ba0e0cddff2 src/HLL/CommandLine.nqp
    // (a cluster's valued letter takes the rest or the next word; --e is -e). -M is RakuModuleRefusal's.
    private static readonly InterpreterSyntax RakuSyntax = new("e", ["--e"], "IM", ["--encoding"])
    {
        InputValued = "I",
        KnownShort = "cvVh",
        KnownLong = ["--ll-exception", "--stagestats", "--full-cleanup", "--version", "--help"],
        ClosedLong = true,
    };

    // apache/groovy 632f6a26b66b GroovyMain.java, read by picocli (a letter's value is attached, also after '=', or the next
    // word); its options of more than one letter after one dash are in CheckInterpreter. -i, -l and -a take a value or none.
    private static readonly InterpreterSyntax GroovySyntax = new("e", [], "Dcb",
        ["--classpath", "--define", "--disableopt", "--encoding", "--configscript", "--basescript"])
    {
        InputValuedLong = ["--configscript"],
        KnownShort = "dhv",
        KnownLong = ["--debug", "--parameters", "--enable-preview", "--help", "--version", "--compile-static", "--type-checked"],
        ClosedLong = true,
    };

    // CoffeeScript 8d32c713c590 src/command.coffee (SWITCHES) and 4e57ca6833bf src/optparse.coffee (no '=' form, no
    // abbreviations). --nodejs gives node options of its own: inline.
    private static readonly InterpreterSyntax CoffeeSyntax = new("eis", ["--eval", "--interactive", "--stdio", "--nodejs"], "r", ["--require"])
    {
        InputValued = "r",
        InputValuedLong = ["--require"],
        KnownShort = "bltvh",
        KnownLong = ["--bare", "--literate", "--transpile", "--no-header", "--version", "--help"],
        ClosedLong = true,
    };

    // TypeStrong/ts-node 7ff608d1a0f7 src/bin.ts, parseArgv (the arg package: exact names, '=' or the next word). The
    // compiler, the transpiler and the project file name code or settings.
    private static readonly InterpreterSyntax TsNodeSyntax = new("eip", ["--eval", "--interactive", "--print"], "rIPCDO",
        ["--require", "--cwd", "--dir", "--compiler", "--compilerOptions", "--compiler-options", "--project", "--ignoreDiagnostics",
            "--ignore-diagnostics", "--ignore", "--transpiler", "--scopeDir", "--scope-dir", "--experimentalSpecifierResolution",
            "--experimental-specifier-resolution"])
    {
        InputValued = "rPC",
        InputValuedLong = ["--require", "--project", "--compiler", "--transpiler"],
        KnownShort = "hsvTH",
        KnownLong = ["--help", "--cwdMode", "--cwd-mode", "--scriptMode", "--script-mode", "--version", "--showConfig", "--show-config",
            "--esm", "--files", "--transpileOnly", "--transpile-only", "--swc", "--typeCheck", "--type-check", "--compilerHost",
            "--compiler-host", "--pretty", "--skipProject", "--skip-project", "--skipIgnore", "--skip-ignore", "--preferTsExts",
            "--prefer-ts-exts", "--logError", "--log-error", "--emit", "--scope", "--noExperimentalReplAwait",
            "--no-experimental-repl-await"],
        ClosedLong = true,
    };

    // privatenumber/tsx 2c4b2eb22c62 src/cli.ts and src/watch/index.ts: node's options, with these of its own; everything it
    // doesn't take goes to node. A first word watch is its subcommand (CheckInterpreter).
    private static readonly InterpreterSyntax TsxSyntax = NodeSyntax with
    {
        ValuedLong = [.. NodeValued, "--tsconfig", "--include", "--exclude", "--ignore"],
        InputValuedLong = [.. NodeCodeOrSettings, "--tsconfig"],
        KnownLong = [.. NodeFlags, "--no-cache", "--noCache", "--clear-screen", "--clearScreen", "--no-clear-screen"],
    };

    private static readonly Dictionary<string, InterpreterSyntax> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        ["sh"] = BashSyntax, ["bash"] = BashSyntax, ["zsh"] = ZshSyntax, ["dash"] = DashSyntax,
        ["ksh"] = KshSyntax, ["mksh"] = MkshSyntax, ["ash"] = DashSyntax, ["tcsh"] = TcshSyntax,
        ["csh"] = CshSyntax,
        ["fish"] = FishSyntax,
        ["perl"] = PerlSyntax,
        ["ruby"] = RubySyntax,
        ["node"] = NodeSyntax,
        ["nodejs"] = NodeSyntax,
        ["bun"] = BunSyntax,
        ["php"] = PhpSyntax,
        // Brief T69 Task 4: lua's -i reads stdin after the script (lua.c:326-327, :764-765).
        // #491, lua/lua 8cb93bada561 lua.c:309-311: any --name is an error. So it is for osascript and expect, which read their options with getopt.
        ["lua"] = new("ei", [], "l", []) { ClosedLong = true },
        ["julia"] = JuliaSyntax,
        ["rscript"] = RscriptSyntax,
        ["r"] = RSyntax,
        // Brief T69 Task 4: osascript(1) -i: "Interactive mode: osascript will prompt for one line at a time".
        ["osascript"] = new("ei", [], "ls", []) { ClosedLong = true },
        // Brief T69 Task 4: expect 5.45.4 (expect5.45.4.tar.gz, sha256 49a7da83...2c34), exp_main_sub.c:703
        // (getopt "+b:c:dD:f:inN-v"): -b takes the command file as -f does (:745-751) and parsing goes on; -i prompts for
        // commands, -D starts the debugger (both read stdin).
        ["expect"] = new("ciD", [], "", [], ScriptOption: "fb") { ClosedLong = true },
        ["tclsh"] = TclSyntax,
        ["wish"] = TclSyntax,
        ["jshell"] = JshellSyntax,
        ["irb"] = IrbSyntax,
        ["luajit"] = LuaJitSyntax,
        ["raku"] = RakuSyntax, ["rakudo"] = RakuSyntax, ["perl6"] = RakuSyntax,
        ["groovy"] = GroovySyntax,
        ["coffee"] = CoffeeSyntax,
        ["ts-node"] = TsNodeSyntax, ["ts-node-script"] = TsNodeSyntax, ["ts-script"] = TsNodeSyntax, ["ts-node-cwd"] = TsNodeSyntax,
        ["ts-node-esm"] = TsNodeSyntax, ["ts-node-transpile-only"] = TsNodeSyntax,
        ["tsx"] = TsxSyntax,
    };



    // Brief T69 Task 4: CPython's Python/getopt.c SHORT_OPTS ("...W:xX:?": x takes no value), long options matched exactly
    // (:133). -i reads stdin after the script (initconfig.c:407, :3092-3093); Q was Python 2's. -m keeps EndsOptions, with
    // the module check (PythonModuleRefusal) in that branch; -X presite= is checked too.
    private static readonly InterpreterSyntax PythonSyntax = new("ci", [], "WX", ["--check-hash-based-pycs"], EndsOptions: "m")
    {
        KnownLong = ["--help", "--version", "--help-env", "--help-xoptions", "--help-all"],
        ClosedLong = true,
    };

    // Brief T69 Task 4: CPython's Python/stdlib_module_names.h at python/cpython f9704bedd09b961dac0d9485df0eaf53b8cdd6ee
    // (the source of sys.stdlib_module_names), plus test, __hello__ and __phello__, which it leaves out. A module the
    // standard library adds later is a third-party name here: recheck the list when a new CPython is released.
    private static readonly HashSet<string> PythonStdlibModules = new(StringComparer.Ordinal)
    {
        "tokenize", // spelt as the program spells it
        "__future__", "_abc", "_aix_support", "_android_support", "_apple_support", "_ast", "_ast_unparse",
        "_asyncio", "_bisect", "_blake2", "_bz2", "_codecs", "_codecs_cn", "_codecs_hk", "_codecs_iso2022",
        "_codecs_jp", "_codecs_kr", "_codecs_tw", "_collections", "_collections_abc", "_colorize",
        "_compat_pickle", "_contextvars", "_csv", "_ctypes", "_curses", "_curses_panel", "_datetime", "_dbm",
        "_decimal", "_elementtree", "_frozen_importlib", "_frozen_importlib_external", "_functools", "_gdbm",
        "_hashlib", "_heapq", "_hmac", "_imp", "_interpchannels", "_interpqueues", "_interpreters", "_io",
        "_ios_support", "_json", "_locale", "_lsprof", "_lzma", "_markupbase", "_math_integer", "_md5",
        "_multibytecodec", "_multiprocessing", "_opcode", "_opcode_metadata", "_operator", "_osx_support",
        "_overlapped", "_pickle", "_posixshmem", "_posixsubprocess", "_py_abc", "_py_warnings", "_pybuiltins",
        "_pydatetime", "_pydecimal", "_pyio", "_pylong", "_pyrepl", "_queue", "_random", "_remote_debugging",
        "_scproxy", "_sha1", "_sha2", "_sha3", "_signal", "_sitebuiltins", "_socket", "_sqlite3", "_sre", "_ssl",
        "_stat", "_statistics", "_string", "_strptime", "_struct", "_suggestions", "_symtable", "_sysconfig",
        "_thread", "_threading_local", "_tkinter", "_tokenize", "_tracemalloc", "_types", "_typing", "_uuid",
        "_warnings", "_weakref", "_weakrefset", "_winapi", "_wmi", "_zoneinfo", "_zstd", "abc", "annotationlib",
        "antigravity", "argparse", "array", "ast", "asyncio", "atexit", "base64", "bdb", "binascii", "bisect",
        "builtins", "bz2", "cProfile", "calendar", "cmath", "cmd", "code", "codecs", "codeop", "collections",
        "colorsys", "compileall", "compression", "concurrent", "configparser", "contextlib", "contextvars",
        "copy", "copyreg", "csv", "ctypes", "curses", "dataclasses", "datetime", "dbm", "decimal", "difflib",
        "dis", "doctest", "email", "encodings", "ensurepip", "enum", "errno", "faulthandler", "fcntl", "filecmp",
        "fileinput", "fnmatch", "fractions", "ftplib", "functools", "gc", "genericpath", "getopt", "getpass",
        "gettext", "glob", "graphlib", "grp", "gzip", "hashlib", "heapq", "hmac", "html", "http", "idlelib",
        "imaplib", "importlib", "inspect", "io", "ipaddress", "itertools", "json", "keyword", "linecache",
        "locale", "logging", "lzma", "mailbox", "marshal", "math", "mimetypes", "mmap", "modulefinder", "msvcrt",
        "multiprocessing", "netrc", "nt", "ntpath", "nturl2path", "numbers", "opcode", "operator", "optparse",
        "os", "pathlib", "pdb", "pickle", "pickletools", "pkgutil", "platform", "plistlib", "poplib", "posix",
        "posixpath", "pprint", "profile", "profiling", "pstats", "pty", "pwd", "py_compile", "pyclbr", "pydoc",
        "pydoc_data", "pyexpat", "queue", "quopri", "random", "re", "readline", "reprlib", "resource",
        "rlcompleter", "runpy", "sched", "secrets", "select", "selectors", "shelve", "shlex", "shutil", "signal",
        "site", "smtplib", "socket", "socketserver", "sqlite3", "ssl", "stat", "statistics", "string",
        "stringprep", "struct", "subprocess", "symtable", "sys", "sysconfig", "syslog", "tabnanny", "tarfile",
        "tempfile", "termios", "textwrap", "this", "threading", "time", "timeit", "tkinter", "token",
        "tomllib", "trace", "traceback", "tracemalloc", "tty", "turtle", "turtledemo", "types", "typing",
        "unicodedata", "unittest", "urllib", "uuid", "venv", "warnings", "wave", "weakref", "webbrowser",
        "winreg", "winsound", "wsgiref", "xml", "xmlrpc", "zipapp", "zipfile", "zipimport", "zlib", "zoneinfo",
        "test", "__hello__", "__phello__"
};

    // Brief T69 Task 4: standard-library modules that run no code from their arguments or stdin and run no other module.
    // Printers, encoders and copiers, REPLs, debuggers, profilers and module runners are kept off it on purpose.
    private static readonly HashSet<string> PythonModuleAllowList = new(StringComparer.Ordinal)
        { "venv", "ensurepip", "unittest", "compileall", "py_compile", "site", "sysconfig", "platform", "calendar", "zipapp" };
    private static readonly Regex PythonName = new(@"^(python|pypy)[0-9.]*t?$", RegexOptions.IgnoreCase);

    // Their normal argument is code or a command line, or they run it through sh -c internally.
    private static readonly HashSet<string> CodeRunners = new(StringComparer.OrdinalIgnoreCase)
        { "xargs", "busybox", "watch", "parallel", "script" };

    private static readonly HashSet<string> AwkNames = new(StringComparer.OrdinalIgnoreCase)
        { "awk", "gawk", "mawk", "nawk" };

    private static readonly HashSet<string> FindExecOptions = new(StringComparer.Ordinal)
        { "-exec", "-execdir", "-ok", "-okdir" };

    // Run a command that follows them: the check applies to that command. Includes launchers
    // (uv run, poetry run, npx, bundle exec) and container/remote runners (docker run, kubectl exec).
    private static readonly HashSet<string> Wrappers = new(StringComparer.OrdinalIgnoreCase)
        { "nohup", "nice", "timeout", "stdbuf", "setsid", "time", "command", "sudo", "doas",
          "ionice", "chrt", "taskset", "flock", "unbuffer", "exec", "strace", "ltrace", "valgrind",
          "xvfb-run", "dbus-run-session", "systemd-run", "firejail", "bwrap", "unshare", "nsenter",
          "chroot", "caffeinate", "uv", "uvx", "poetry", "pipenv", "pdm", "hatch", "conda", "pixi",
          "npx", "pnpx", "bunx", "npm", "pnpm", "yarn", "bundle", "docker", "podman", "nerdctl",
          "kubectl", "oc", "lxc", "incus", "flatpak", "snap", "machinectl", "toolbox", "distrobox", "wsl",
          // Brief T65 (#448): WSL's second entry point, checked by CheckWsl as wsl is.
          "wslg",
          // Brief T64 Task 2a: so the shared walk (ProgramPositions) reaches runuser's command. GetBlockedInvocation
          // checks ShellAsUser first, so runuser keeps its -c refusal.
          "runuser" };

    // Run their -c/--command argument through the target user's shell.
    private static readonly HashSet<string> ShellAsUser = new(StringComparer.OrdinalIgnoreCase)
        { "su", "runuser" };

    // ssh options that take a value; a non-option argument after the host is a remote command.
    private const string SshValued = "BbcDEeFIiJLlmOoPpQRSWw";

    // Script paths that are really stdin, resolved (IsStdinScript). Review fix G1: compared ignoring case (fail closed:
    // a case-insensitive file system, or /dev/STDIN given on purpose).
    private static readonly HashSet<string> StdinPaths = new(StringComparer.OrdinalIgnoreCase)
        { "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "/proc/thread-self/fd/0" };

    private static readonly Regex ProcPidStdin = new("^/proc/[0-9]+/fd/0$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// Review fix I1: whether <paramref name="word"/>, as a script path, is stdin: <c>-</c> (after trimming), or a path
    /// that resolves to <c>/dev/stdin</c>, <c>/dev/fd/0</c>, <c>/proc/self/fd/0</c>, <c>/proc/thread-self/fd/0</c> or
    /// <c>/proc/&lt;pid&gt;/fd/0</c>, ignoring case. The path is resolved as the kernel walks it (relative to the current
    /// folder, repeated separators and <c>.</c>/<c>..</c> collapsed) with <see cref="Path.GetFullPath(string)"/>, so
    /// <c>/dev/./stdin</c>, <c>//dev//stdin</c> and <c>../../dev/stdin</c> count; a word it can't resolve is no path. A
    /// symbolic link to stdin under another name is not followed. Brief T51: every stdin check of
    /// <see cref="GetBlockedInvocation"/> uses the wider <see cref="IsInputPath"/>, which includes this.
    /// </summary>
    public static bool IsStdinScript(string word)
    {
        var trimmed = word.Trim();
        if (trimmed == "-")
            return true;
        return ResolveScriptPath(trimmed) is { } full && (StdinPaths.Contains(full) || ProcPidStdin.IsMatch(full));
    }

    /// <summary>
    /// Brief T51 (#407): whether <paramref name="word"/>, as a script or program file, can read <c>run</c>'s stdin or
    /// the terminal. True for every <see cref="IsStdinScript"/> word, for a path that resolves (as
    /// <see cref="IsStdinScript"/> resolves it) to <c>/dev</c> or <c>/proc</c> or anything under them, ignoring case,
    /// except <c>/dev/null</c> and <c>/dev/shm/</c> (proc(5): <c>/proc/&lt;pid&gt;/root</c>, <c>cwd</c> and
    /// <c>task/&lt;tid&gt;/</c> reach any path, and under a pseudo-terminal fds 0, 1, 2 and <c>/dev/tty</c> read the
    /// terminal's input), and on every OS for a Win32 device path (<c>\\.\</c>) or a Windows console name (<c>CON</c>,
    /// <c>CONIN$</c>, <c>CONOUT$</c>) as the last component, with a drive prefix, an extension or a stream ignored.
    /// Fail closed: a symbolic link elsewhere isn't followed, and a relative word is resolved against this process's
    /// folder only.
    /// </summary>
    public static bool IsInputPath(string word)
    {
        if (IsStdinScript(word))
            return true;
        var trimmed = word.Trim();
        if (ResolveScriptPath(trimmed) is { } full
            && (full.Equals("/dev", StringComparison.OrdinalIgnoreCase) || full.Equals("/proc", StringComparison.OrdinalIgnoreCase)
                || full.StartsWith("/dev/", StringComparison.OrdinalIgnoreCase) || full.StartsWith("/proc/", StringComparison.OrdinalIgnoreCase))
            && !full.Equals("/dev/null", StringComparison.OrdinalIgnoreCase)
            && !full.StartsWith("/dev/shm/", StringComparison.OrdinalIgnoreCase))
            return true;
        return IsWindowsConsolePath(trimmed);
    }

    // CreateFileW ("Consoles"): CON opened for reading is the console's input, CONIN$ always is, CONOUT$ the screen
    // buffer; a DOS device name ignores a folder, an extension and a stream. Amendment A1: both separators, an X: drive
    // prefix dropped, the last component cut at its first '.' or ':', then trailing dots and spaces trimmed.
    private static readonly HashSet<string> ConsoleNames = new(StringComparer.OrdinalIgnoreCase) { "CON", "CONIN$", "CONOUT$" };

    private static bool IsWindowsConsolePath(string word)
    {
        var path = word.Replace('\\', '/');
        if (path.StartsWith("//./", StringComparison.Ordinal))
            return true; // the Win32 device namespace
        if (path.Length >= 2 && path[1] == ':' && char.IsAsciiLetter(path[0]))
            path = path[2..];
        var name = path[(path.LastIndexOf('/') + 1)..];
        if (name.IndexOfAny(['.', ':']) is var cut and >= 0)
            name = name[..cut];
        return ConsoleNames.Contains(name.TrimEnd('.', ' '));
    }

    // The trimmed word as a path, resolved as the kernel walks it (IsStdinScript); null when it can't be resolved.
    private static string? ResolveScriptPath(string trimmed)
    {
        if (trimmed.Length == 0)
            return null;
        if (OperatingSystem.IsWindows())
        {
            // Windows' GetFullPath maps /dev/stdin to a drive path; resolve a '/'-rooted word by the Unix rules
            // instead, so the check is the same on every OS (fail closed). A relative word has no Unix
            // folder to resolve against there.
            return trimmed[0] == '/' ? ResolveUnixPath(trimmed) : null;
        }
        try
        {
            return Path.GetFullPath(trimmed);
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    // '/'-rooted path, resolved as Path.GetFullPath does on Unix: empty and '.' segments dropped, '..' pops (not past /).
    private static string ResolveUnixPath(string path)
    {
        List<string> parts = [];
        foreach (var segment in path.Split('/'))
        {
            if (segment is "" or ".")
                continue;
            if (segment == "..")
            {
                if (parts.Count > 0)
                    parts.RemoveAt(parts.Count - 1);
                continue;
            }
            parts.Add(segment);
        }
        return "/" + string.Join('/', parts);
    }

    private const string WayOut =
        "Put the commands in a script file and run that instead, e.g. 'run ./script.sh {{secret}}' " +
        "(the script reads the value as $1).";

    // Brief T35 (#348.3): Windows has no ./script.sh or $1. A .ps1 run by Windows PowerShell (on every Windows),
    // never a .cmd, whose cmd.exe would parse a secret's & | ^ % " again.
    private const string WindowsWayOut =
        "Put the commands in a script file and run that instead, e.g. 'run powershell -File .\\script.ps1 {{secret}}' " +
        "(the script reads the value as $args[0]; in PowerShell quote the token: '{{secret}}').";

    /// <summary>
    /// Brief T35: the way out of an inline-code refusal. <see cref="GetBlockedInvocation"/> always appends the Unix
    /// sentence (<paramref name="windows"/> false) whole, at the end of the reason; <c>run</c> swaps it on Windows.
    /// </summary>
    public static string WayOutFor(bool windows) => windows ? WindowsWayOut : WayOut;

    /// <summary>
    /// Checks a whole <c>run</c> command line (issue #105). Returns null when allowed, or the
    /// program and the reason when refused: the existing blocklist (by basename), a shell or
    /// interpreter given inline code or code from stdin, a program whose argument is code
    /// (awk without -f, xargs, busybox, watch, parallel, script), find -exec and ssh running
    /// such a command, and any of these behind a wrapper or launcher (timeout, sudo, uv run,
    /// docker run, kubectl exec ...).
    /// </summary>
    public static BlockedInvocation? GetBlockedInvocation(IReadOnlyList<string> argv)
    {
        if (argv.Count == 0)
            return null;
        argv = WithoutVersions(argv);

        // Review fix F23: an image tag or digest as the program itself (python:3.12 -c ...) is that program.
        var program = ImageProgram(argv[0]) ?? ProgramName(argv[0]);
        var args = argv.Skip(1).ToList();

        if (BlockedCommands.Contains(program))
            return new(program, $"'{program}' would expose secret values. The 'run' command is for programs that *use* secrets, not display them.");

        // Brief T64 Task 2a: before the Wrappers branch, which also holds runuser, so its -c refusal runs first.
        if (ShellAsUser.Contains(program))
        {
            // runuser [-u user] cmd runs cmd: after the -c check below, treat it like a wrapper.
            // su/runuser -c runs shell code; runuser -u user -- cmd runs cmd (checked like a wrapper).
            // Only su's own options count: scanning stops at '--' (runuser -u u -- tar -czf ...).
            var own = args.TakeWhile(a => a != "--").ToList();
            var command = own.FirstOrDefault(a => a is "-c" or "--command" or "--session-command"
                || a.StartsWith("--command=", StringComparison.Ordinal) || a.StartsWith("--session-command=", StringComparison.Ordinal)
                || (a.StartsWith('-') && !a.StartsWith("--", StringComparison.Ordinal) && a.Contains('c')));
            if (command is not null)
                return new(program, InlineReason(program, command));
            // su without -c starts a (login) shell reading stdin; runuser [-u user] cmd runs cmd.
            return program.Equals("runuser", StringComparison.OrdinalIgnoreCase) ? CheckWrapper(program, args)
                : new(program, $"'{program}' without -c starts a shell reading stdin, which can transform and print secrets past redaction. {WayOut}");
        }

        if (Wrappers.Contains(program))
            return CheckWrapper(program, args, argv[0]);

        if (CodeRunners.Contains(program))
            return new(program, $"'{program}' runs code or commands given on its command line, which can transform and print secrets past redaction. {WayOut}");

        if (AwkNames.Contains(program))
        {
            // Program text from a file (-f) is allowed; inline program text or -e/--source isn't.
            // Parse awk's options letter by letter: v, F, W take a value (attached or next),
            // f names a program file (attached or next), e is inline program text (gawk).
            var inlineSource = false;
            List<string> programFiles = [];
            for (var i = 0; i < args.Count; i++)
            {
                var a = args[i];
                if (a == "--")
                    break;
                if (a.StartsWith("--", StringComparison.Ordinal))
                {
                    if (a.StartsWith("--source", StringComparison.Ordinal))
                        inlineSource = true;
                    else if (a.StartsWith("--file=", StringComparison.Ordinal))
                        programFiles.Add(a["--file=".Length..]);
                    else if (a == "--file" && i + 1 < args.Count)
                        programFiles.Add(args[++i]);
                    continue;
                }
                if (!a.StartsWith('-') || a.Length < 2)
                    break; // the program text or the first input file
                for (var j = 1; j < a.Length; j++)
                {
                    var letter = a[j];
                    if (letter == 'e')
                    {
                        inlineSource = true;
                        break;
                    }
                    if (letter is 'f' or 'v' or 'F' or 'W')
                    {
                        var value = j < a.Length - 1 ? a[(j + 1)..] : (i + 1 < args.Count ? args[++i] : "");
                        if (letter == 'f')
                            programFiles.Add(value);
                        break;
                    }
                }
            }
            if (programFiles.Any(f => IsInputPath(f) || f.Length == 0))
                return new(program, $"'{program} -f -' reads its program from stdin or the terminal, which can transform and print secrets past redaction. Put the program in a file.");
            var fromFile = programFiles.Count > 0;
            return fromFile && !inlineSource ? null
                : new(program, $"'{program}' with an inline program can transform and print secrets past redaction. Put the program in a file and use '{program} -f prog.awk'.");
        }

        if (program.Equals("find", StringComparison.OrdinalIgnoreCase))
        {
            // Check the command each -exec runs, up to its ';' or '+'.
            for (var i = 0; i < args.Count; i++)
            {
                if (!FindExecOptions.Contains(args[i]))
                    continue;
                var command = WithImageProgram(args.Skip(i + 1).TakeWhile(a => a is not (";" or "+")).ToList());
                var inner = command.Count == 0 ? null : GetBlockedInvocation(command);
                if (inner is not null)
                    return inner with { Reason = $"'find {args[i]}' runs '{inner.Program}': {inner.Reason}" };
            }
            return null;
        }

        if (program.Equals("ssh", StringComparison.OrdinalIgnoreCase))
            return CheckSsh(args);

        if (program.Equals("deno", StringComparison.OrdinalIgnoreCase))
            return CheckDeno(program, args);

        if (program.Equals("cmd", StringComparison.OrdinalIgnoreCase))
            // Review fix G2: with /c or /k cmd runs inline code; without them it starts a shell reading stdin.
            return args.Any(a => a.Equals("/c", StringComparison.OrdinalIgnoreCase) || a.Equals("/k", StringComparison.OrdinalIgnoreCase))
                ? new(program, InlineReason(program, "/c")) : NoCommandShell(program);

        if (program.Equals("pwsh", StringComparison.OrdinalIgnoreCase) || program.Equals("powershell", StringComparison.OrdinalIgnoreCase))
        {
            var flag = args.FirstOrDefault(IsPowerShellInline);
            if (flag is not null)
                return new(program, InlineReason(program, flag));
            // Review fix H1, brief T51: an input path (IsInputPath) anywhere after PowerShell is refused, whatever
            // parameter comes before it (pwsh reads -i as -Interactive, not -InputFormat), fail closed; a script
            // argument that is literally '-' or an input path is refused too (accepted over-refusal).
            if (args.Any(IsInputPath))
                return PowerShellStdin(program);
            return program.Equals("powershell", StringComparison.OrdinalIgnoreCase)
                ? CheckWindowsPowerShell(program, args) : CheckPwsh(program, args);
        }

        if (PythonName.IsMatch(program))
            return CheckInterpreter(program, args, PythonSyntax);
        if (Interpreters.TryGetValue(program, out var syntax))
            return CheckInterpreter(program, args, syntax);

        return null;
    }

    /// <summary>
    /// Brief T64 (#411): the refusal of a bash that may be WSL's launcher, or null. WSL's bash.exe (System32's, or the WSL
    /// app's bash.exe alias) runs its whole command line as /bin/bash -c "/bin/bash &lt;command line&gt;" (microsoft/WSL
    /// 65719878ad3c, WslClient.cpp BashMain), so a substituted value is parsed again. It looks at program positions only,
    /// the ones CheckWrapper checks (run's program, a wrapper's or runner's command), and, in the exec mode of wsl or
    /// wslg (brief T65, #448), at its command, which runs inside the distribution, where a bash.exe is the launcher again through interop.
    /// </summary>
    /// <remarks>
    /// On Windows a word naming bash is allowed only when it resolves (<see cref="MsysTarget.Resolve"/>, the raw word) to
    /// a file <see cref="MsysTarget.IsMsys2"/> accepts, and behind a wrapper or runner only as an absolute path. Off
    /// Windows, and for the words of a container tool or of wsl's or wslg's exec command, any word naming bash.exe is
    /// refused.
    /// A word with quote characters, white space at either end, a trailing <c>.</c>, <c>\</c> or <c>/</c>, or an NTFS
    /// stream after a bash, wsl or wslg name is refused outright.
    /// </remarks>
    public static BlockedInvocation? BashLauncherRefusal(IReadOnlyList<string> argv, bool windows, MsysTarget.Probe? probe) =>
        argv.Count == 0 ? null : BashLauncherWalk(argv, 0, argv.Count, windows, probe).Verdict;

    private const string BashLauncherWindowsReason =
        @"'bash' here is not a bash.exe that 'run' recognises as Git Bash or MSYS2 (msys-2.0.dll beside it, or Git's bin\bash.exe launcher). It may be WSL's launcher (System32's bash.exe, or the WSL app's bash.exe alias), which runs its whole command line through the Linux shell (/bin/bash -c), so a substituted value is parsed again and can transform and print secrets past redaction. A bash at a program position (run's own program, or the command of a wrapper or runner such as sudo or uv run) is refused unless it is Git Bash or MSYS2's bash; behind a wrapper or runner it must be given by its full path. For WSL give the command after -e: 'wsl -e ./deploy.sh {{secret}}'; for Git Bash name it by its path: 'run ""C:\Program Files\Git\bin\bash.exe"" ./deploy.sh {{secret}}'.";

    private const string BashLauncherReason =
        @"'bash.exe' is a Windows program: under WSL it is System32's bash.exe, WSL's launcher, reached through Windows interop, which runs its whole command line through the Linux shell (/bin/bash -c), so a substituted value is parsed again and can transform and print secrets past redaction. Run the Linux shell instead: 'run bash ./deploy.sh {{secret}}'.";

    private const string PaddedWslReason =
        @"'wsl' written with quote characters, surrounding white space, or a trailing dot, '\' or '/' can't be checked: run reads it as another program, but Windows starts wsl.exe, which runs its command line through the Linux shell. Write it plainly: 'wsl -e ./deploy.sh {{secret}}'.";

    private static readonly BlockedInvocation BashLauncherWindowsRefusal = new("bash", BashLauncherWindowsReason);
    private static readonly BlockedInvocation BashLauncherRefusalOffWindows = new("bash.exe", BashLauncherReason);
    private static readonly BlockedInvocation PaddedWslRefusal = new("wsl", PaddedWslReason);

    private const string PaddedWslgReason =
        @"'wslg' written with quote characters, surrounding white space, or a trailing dot, '\' or '/' can't be checked: run reads it as another program, but Windows starts wslg.exe, which runs its command line through the Linux shell. Write it plainly: 'wslg --shell-type none ./deploy.sh {{secret}}'.";

    private static readonly BlockedInvocation PaddedWslgRefusal = new("wslg", PaddedWslgReason);

    /// <summary>Brief T65 (#448): the padded refusal of the wsl name <paramref name="name"/> (<c>wsl</c> or <c>wslg</c>).</summary>
    private static BlockedInvocation PaddedWslRefusalFor(string name) => name == "wslg" ? PaddedWslgRefusal : PaddedWslRefusal;

    /// <summary>
    /// A walk's verdict; <paramref name="Ended"/> when a wsl or wslg word was reached, whose walk owns the rest.
    /// </summary>
    private readonly record struct BashWalk(BlockedInvocation? Verdict, bool Ended);

    private enum BashWord { Other, Bash, Wsl, Wrapper }

    /// <summary>
    /// What a word at a program position names (bash on Windows, bash.exe off Windows, or wsl or wslg), whether it is
    /// padded, and <c>Known</c>, the set's spelling of a wrapper, a runner, or <c>wsl</c>/<c>wslg</c>
    /// (refused outright). The word is read with every <c>"</c> removed (cmd.exe's quote toggling), white space trimmed at
    /// both ends and trailing <c>.</c>, <c>\</c> and <c>/</c> trimmed; a file-name part holding <c>:</c> is cut at its
    /// first <c>:</c> (an NTFS stream), and a head naming bash, wsl or wslg is padded too.
    /// </summary>
    private static (BashWord Kind, bool Padded, string? Known) NameBashWord(string word, bool windows)
    {
        // Fail closed: white space, '.', '\' and '/' trimmed from the end until none is left (bash. \ names bash too).
        var n = word.Replace("\"", "", StringComparison.Ordinal).TrimStart();
        while (n.Length > 0 && (char.IsWhiteSpace(n[^1]) || n[^1] is '.' or '\\' or '/'))
            n = n[..^1];
        var padded = word.Contains('"')
            || (word.Length > 0 && (char.IsWhiteSpace(word[0]) || char.IsWhiteSpace(word[^1]) || word[^1] is '.' or '\\' or '/'));

        // The stream cut (round 6 I-1): the file-name part is after the last separator, or after an X: drive prefix.
        var separator = n.LastIndexOfAny(['\\', '/']);
        var nameStart = separator >= 0 ? separator + 1
            : n.Length >= 2 && char.IsAsciiLetter(n[0]) && n[1] == ':' ? 2 : 0;
        var colon = n.IndexOf(':', nameStart);
        if (colon >= 0)
        {
            var head = n[..colon];
            var (headKind, headKnown) = Names(head);
            if (headKind != BashWord.Other)
                return (headKind, true, headKnown);
        }
        var (kind, known) = Names(n);
        return (kind, padded, known);

        (BashWord, string?) Names(string name)
        {
            // Brief T65 (#448): wslg too, before the wrapper lookup (it is in Wrappers).
            if (ProgramName(name) is var p && (p.Equals("wsl", StringComparison.OrdinalIgnoreCase)
                    || p.Equals("wslg", StringComparison.OrdinalIgnoreCase)))
                return (BashWord.Wsl, p.Equals("wsl", StringComparison.OrdinalIgnoreCase) ? "wsl" : "wslg");
            if (windows ? ProgramName(name).Equals("bash", StringComparison.OrdinalIgnoreCase)
                    : WindowsFileName(name).Equals("bash.exe", StringComparison.OrdinalIgnoreCase))
                return (BashWord.Bash, null);
            // Code review round 1 (I1): the set's own spelling, never the word's.
            if (Wrappers.TryGetValue(ProgramName(name), out var known) || SubcommandTools.TryGetValue(ProgramName(name), out known))
                return (BashWord.Wrapper, known);
            return (BashWord.Other, null);
        }
    }

    /// <summary>
    /// Brief T64 code review round 1 (I1): a word naming a wrapper or runner (<see cref="Wrappers"/>,
    /// <see cref="SubcommandTools"/>) with quote characters, white space at either end, a trailing <c>.</c>, <c>\</c> or
    /// <c>/</c>, or a stream suffix: the other guards read it as another program and walk no further, but Windows starts
    /// the wrapper, whose command then goes unchecked. <paramref name="wrapper"/> is the set's spelling.
    /// </summary>
    private static BlockedInvocation PaddedWrapperRefusal(string wrapper) => new(wrapper,
        $"'{wrapper}' written with quote characters, surrounding white space, a trailing dot, '\\' or '/', or a stream suffix can't be checked: " +
        $"run reads it as another program, but Windows starts {wrapper}, and the command it runs (a bash that may be WSL's launcher, " +
        "which parses its command line again) is then not checked. Write the name plainly.");

    // C:\..., c:/..., \\server\..., \\?\C:\... ; not \Program Files\... (rooted on the current drive), .\bash or sub\bash.exe.
    private static bool IsAbsoluteWindowsPath(string word) =>
        (word.Length >= 3 && char.IsAsciiLetter(word[0]) && word[1] == ':' && word[2] is '\\' or '/')
        || (word.Length >= 2 && word[0] is '\\' or '/' && word[1] is '\\' or '/');

    /// <summary>
    /// The rule for a word naming bash at a program position: <paramref name="runProgram"/> is run's own program
    /// (argv[0]), <paramref name="windows"/> false the off-Windows rule (also a container tool's words, wsl's or wslg's
    /// command).
    /// </summary>
    private static BlockedInvocation? BashRule(string word, bool padded, bool runProgram, bool windows, MsysTarget.Probe? probe)
    {
        if (!windows)
            return BashLauncherRefusalOffWindows;
        if (padded || probe is null)
            return BashLauncherWindowsRefusal;
        if (!runProgram && !IsAbsoluteWindowsPath(word))
            return BashLauncherWindowsRefusal;
        return MsysTarget.Resolve(word, probe) is { } file && MsysTarget.IsMsys2(file, probe)
            ? null : BashLauncherWindowsRefusal;
    }

    /// <summary>
    /// Rule 4: a wsl or wslg word (<paramref name="name"/>, the set's spelling) at <paramref name="k"/>, its command
    /// checked by the off-Windows rule in exec mode.
    /// </summary>
    private static BlockedInvocation? WslRule(IReadOnlyList<string> argv, int k, int end, string name)
    {
        var args = argv.Skip(k + 1).Take(end - k - 1).ToList();
        var walk = WalkWsl(name, args);
        if (walk.Ended || !walk.Exec || walk.Command >= args.Count)
            return null;
        var inner = args.Skip(walk.Command).ToList();
        return BashLauncherWalk(inner, 0, inner.Count, windows: false, probe: null).Verdict is { } refusal
            ? refusal with { Reason = $"'{name}' runs '{refusal.Program}': {refusal.Reason}" }
            : null;
    }

    /// <summary>
    /// Rules 2 and 3: every word of <paramref name="argv"/> from <paramref name="from"/> to <paramref name="end"/> that
    /// names bash, by the rule of <paramref name="windows"/> as a position behind a wrapper; at the first word naming wsl
    /// or wslg the scan stops and that word's walk decides (round 4 M-5).
    /// </summary>
    private static BashWalk BashScan(IReadOnlyList<string> argv, int from, int end, bool windows, MsysTarget.Probe? probe)
    {
        for (var w = from; w < end; w++)
        {
            var (kind, padded, known) = NameBashWord(argv[w], windows);
            if (kind == BashWord.Wsl)
                return new(padded ? PaddedWslRefusalFor(known!) : WslRule(argv, w, end, known!), Ended: true);
            if (kind == BashWord.Bash && BashRule(argv[w], padded, runProgram: false, windows, probe) is { } refusal)
                return new(refusal, Ended: false);
        }
        return new(null, Ended: false);
    }

    // The container, remote and sandbox tools: their command runs elsewhere, taken to be Linux (round 4 M-2).
    private static readonly HashSet<string> ElsewhereRunners = new(StringComparer.OrdinalIgnoreCase)
        { "docker", "podman", "nerdctl", "kubectl", "oc", "lxc", "incus", "machinectl", "toolbox", "distrobox", "flatpak", "snap" };

    /// <summary>
    /// Rule 1: the program positions of <paramref name="argv"/> from <paramref name="start"/> to <paramref name="end"/>,
    /// as <see cref="ProgramPositions"/> walks them (simple wrappers, <c>find -exec</c>), stopping at <c>command -v</c>,
    /// with rules 2 to 4 at each.
    /// </summary>
    private static BashWalk BashLauncherWalk(IReadOnlyList<string> argv, int start, int end, bool windows, MsysTarget.Probe? probe)
    {
        var i = start;
        while (i < end)
        {
            var (kind, padded, known) = NameBashWord(argv[i], windows);
            if (kind == BashWord.Wrapper && padded)
                return new(PaddedWrapperRefusal(known!), Ended: false);
            if (kind == BashWord.Wsl)
                return new(padded ? PaddedWslRefusalFor(known!) : WslRule(argv, i, end, known!), Ended: true);
            if (kind == BashWord.Bash)
                return new(BashRule(argv[i], padded, runProgram: i == 0, windows, probe), Ended: false);

            var program = ProgramName(argv[i]);
            if (program.Equals("find", StringComparison.OrdinalIgnoreCase))
            {
                for (var j = i + 1; j < end; j++)
                {
                    if (!FindExecOptions.Contains(argv[j]))
                        continue;
                    var sliceEnd = j + 1;
                    while (sliceEnd < end && argv[sliceEnd] is not (";" or "+"))
                        sliceEnd++;
                    if (BashLauncherWalk(argv, j + 1, sliceEnd, windows, probe).Verdict is { } refusal)
                        return new(refusal, Ended: false);
                }
                return new(null, Ended: false);
            }
            if (program.Equals("command", StringComparison.OrdinalIgnoreCase)
                && argv.Skip(i + 1).Take(end - i - 1).Any(a => a is "-v" or "-V"))
                return new(null, Ended: false); // command -v only looks the name up
            if (!Wrappers.Contains(program))
                return new(null, Ended: false);

            if (SubcommandTools.Contains(program))
            {
                var rule = windows && !ElsewhereRunners.Contains(program);
                // Rule 3: an option before the subcommand hides where it is (uv --directory /x run): every later word.
                if (i + 1 < end && argv[i + 1].StartsWith('-'))
                    return BashScan(argv, i + 1, end, rule, probe);
                if (i + 1 < end && ExecSubcommands.Contains(argv[i + 1]))
                    return BashScan(argv, i + 2, end, rule, probe);
                return new(null, Ended: false);
            }

            // Review round 2 (C-F1): taskset with an option it wouldn't accept: every later word.
            if (TasksetOptionsUnclean(program, argv.Skip(i + 1).Take(end - i - 1)))
                return BashScan(argv, i + 1, end, windows, probe);

            // Rule 2: behind a wrapper whose options this check doesn't know completely, every later word.
            if (!TrustedWrappers.Contains(program) && BashScan(argv, i + 1, end, windows, probe) is var scan
                && (scan.Ended || scan.Verdict is not null))
                return scan;

            if (WrappedCommand(argv, i, end, program) is not { } next)
                return new(null, Ended: false);
            i = next;
        }
        return new(null, Ended: false);
    }

    // taskset as util-linux parses it (e57914591653, schedutils/taskset.c): getopt_long(argc, argv, "+apchV", longopts,
    // NULL) (:183), so its options end at its first other word or '--', and none takes a value; longopts (:167-173):
    // all-tasks, pid, cpu-list, help, version. The first positional is the mask (a list with -c) and the next word the
    // command (WrapperLeadingPositional).
    private const string TasksetShortOptions = "apchV";

    private static readonly HashSet<string> TasksetLongOptions = new(StringComparer.Ordinal)
        { "--all-tasks", "--pid", "--cpu-list", "--help", "--version" };

    /// <summary>
    /// Brief T64 code review round 2 (C-F1): whether <paramref name="program"/> is taskset with an option word, before its
    /// first other word or <c>--</c>, that it wouldn't accept as written (<c>-c0-3</c>, <c>--cpu-list=0-3</c>, <c>-ca0</c>,
    /// <c>-x</c>, an abbreviated long option). Then where its command is can't be told, so every guard takes every later
    /// word as a program position (fail closed); real taskset rejects these spellings anyway.
    /// </summary>
    private static bool TasksetOptionsUnclean(string program, IEnumerable<string> args) =>
        program.Equals("taskset", StringComparison.OrdinalIgnoreCase)
        && args.TakeWhile(a => a != "--" && a.Length > 1 && a.StartsWith('-'))
            .Any(a => a.StartsWith("--", StringComparison.Ordinal)
                ? !TasksetLongOptions.Contains(a)
                : !a.Skip(1).All(TasksetShortOptions.Contains));

    // Wrapper options that take a separate value, so the value isn't taken for the command. Brief T69 Task 2: for each
    // trusted wrapper (TrustedWrappers), every option its own parser gives a value, checked against the source named.
    private static readonly Dictionary<string, string[]> WrapperValued = new(StringComparer.OrdinalIgnoreCase)
    {
        // sudo-project/sudo 62dc2ea160e9, src/parse_args.c:110 ("+Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv"), long
        // options :113-146. -h is h:: (an attached value), and sudo itself takes the word after a bare -h as the host when
        // it doesn't start with '-' and isn't VAR=value (:268-277, :370-383); otherwise -h is help and nothing runs. So
        // listing -h here only over-reads where sudo runs nothing: keep it, don't make it attached-only.
        ["sudo"] = ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-R", "-t", "-U", "-T", "--user", "--group",
            "--chdir", "--chroot", "--close-from", "--host", "--prompt", "--role", "--type",
            "--command-timeout", "--other-user", "-a", "--auth-type", "-c", "--login-class"],
        // coreutils 4a2b8aa5d3e3, src/stdbuf.c:50-52, :323 ("+i:o:e:").
        ["stdbuf"] = ["-i", "-o", "-e", "--input", "--output", "--error"],
        // GNU time 1.9 (Fedora time-1.9-28: the binary's option string "+af:o:pqvV" and its --help). --output is
        // getopt_long's abbreviation of --output-file, kept.
        ["time"] = ["-f", "-o", "--format", "--output", "--output-file"],
        // util-linux 902c296f8095, sys-utils/flock.c:237-253, :274 ("+:sexnoFuw:E:hV?"); v2.41 (:212-225, :245) has
        // neither --start, --length nor --fd.
        ["flock"] = ["-w", "-E", "--timeout", "--wait", "--conflict-exit-code", "--start", "--length", "--fd"],
        // openbsd/src 03d53ff4bb1b, usr.bin/doas/doas.c:338 (getopt "a:C:Lnsu:", no long options).
        ["doas"] = ["-u", "-C", "-a"],
        // coreutils 4a2b8aa5d3e3, src/timeout.c:102-107, :599 ("+fk:pqs:v").
        ["timeout"] = ["-s", "-k", "--signal", "--kill-after"],
        // coreutils 4a2b8aa5d3e3, src/nice.c:57-63, :140 ("+n:").
        ["nice"] = ["-n", "--adjustment"],
        // util-linux 902c296f8095, schedutils/ionice.c:141-148, :157 ("+n:c:p:P:u:tVh").
        ["ionice"] = ["-c", "-n", "-p", "--class", "--classdata", "--pid", "-P", "-u", "--pgid", "--uid"],
        ["strace"] = ["-o", "-e", "-p", "-s", "-u"],
        ["ltrace"] = ["-o", "-e", "-p", "-s", "-u"],
        ["nsenter"] = ["-t", "--target"],
        // coreutils 4a2b8aa5d3e3, src/chroot.c:56-58, :246 ("+", long options only).
        ["chroot"] = ["--userspec", "--groups"],
        // util-linux 902c296f8095, schedutils/chrt.c:451-472, :480 ("+abdD:efiphmoOP:T:rRU:X:GvV"); v2.41 :397-413, :421.
        // -s is no chrt option in either version: not listed (don't add it back).
        ["chrt"] = ["-T", "-D", "--sched-runtime", "--sched-period", "--sched-deadline", "-P", "-U", "-X", "--clamp-min",
            "--clamp-max"],
        ["runuser"] = ["-u", "-g", "-G", "--user", "--group", "--supp-group", "-s", "--shell", "-w", "--whitelist-environment"],
        ["npx"] = ["-p", "--package"],
        ["systemd-run"] = ["-p", "--property", "-u", "--unit", "-E", "--setenv", "-M", "--machine"],
        // Review fix F19: wsl's -e/--exec take no value of their own: the word after them is the command. Brief T51:
        // every run option of wsl.exe that takes the next word (WslValued).
        ["wsl"] = ["-d", "--distribution", "--distribution-id", "-u", "--user", "--cd", "--shell-type", "--parent-console"],
        // Brief T65 (#448): wslg.exe's options that take the next word (WslgValued, and --shell-type).
        ["wslg"] = ["-d", "--distribution", "-u", "--user", "--cd", "--shell-type"],
    };

    // Wrappers whose first positional argument is not the command (timeout DURATION cmd,
    // flock FILE cmd, chroot DIR cmd, taskset MASK cmd, chrt PRIO cmd).
    private static readonly HashSet<string> WrapperLeadingPositional = new(StringComparer.OrdinalIgnoreCase)
        { "timeout", "flock", "chroot", "taskset", "chrt" };

    // Brief T69 Task 2: each trusted wrapper's options that take no value, from the same sources as WrapperValued (taskset
    // keeps TasksetOptionsUnclean). Not T68a's narrower WrapperZeroArgFlags (the broker's rule T): don't merge them.
    private static readonly Dictionary<string, string[]> WrapperFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        // sudo-project/sudo 62dc2ea160e9, src/parse_args.c:110, :113-146.
        ["sudo"] = ["-A", "-B", "-b", "-E", "-e", "-H", "-i", "-K", "-k", "-l", "-N", "-n", "-P", "-S", "-s", "-V", "-v",
            "--background", "--preserve-env", "--edit", "--set-home", "--login", "--remove-timestamp", "--list",
            "--preserve-groups", "--shell", "--validate", "--askpass", "--bell", "--help", "--reset-timestamp",
            "--no-update", "--non-interactive", "--stdin", "--version"],
        // openbsd/src 03d53ff4bb1b, usr.bin/doas/doas.c:338.
        ["doas"] = ["-L", "-n", "-s"],
        // coreutils 4a2b8aa5d3e3, src/timeout.c:102-107, :599.
        ["timeout"] = ["-f", "-p", "-q", "-v", "--foreground", "--preserve-status", "--quiet", "--verbose", "--help",
            "--version"],
        // coreutils 4a2b8aa5d3e3, src/nice.c:57-63, :140; the legacy -N/--N/-+N adjustment (:123) is WrapperOptionExplained's.
        ["nice"] = ["--help", "--version"],
        // coreutils 4a2b8aa5d3e3, src/nohup.c:100 (parse_gnu_standard_options_only).
        ["nohup"] = ["--help", "--version"],
        // util-linux 902c296f8095, sys-utils/setsid.c:60-64, :73 ("+Vhcfw").
        ["setsid"] = ["-c", "-f", "-w", "-V", "-h", "--ctty", "--fork", "--wait", "--version", "--help"],
        // GNU time 1.9 (Fedora time-1.9-28, "+af:o:pqvV").
        ["time"] = ["-a", "-p", "-q", "-v", "-V", "--append", "--portability", "--quiet", "--verbose", "--help", "--version"],
        // coreutils 4a2b8aa5d3e3, src/stdbuf.c:50-52, :323.
        ["stdbuf"] = ["--help", "--version"],
        // util-linux 902c296f8095, schedutils/ionice.c:141-148, :157.
        ["ionice"] = ["-t", "-V", "-h", "--ignore", "--help", "--version"],
        // util-linux 902c296f8095, sys-utils/flock.c:237-253, :274 (-c/--command stay FlockRunsShell's).
        ["flock"] = ["-s", "-e", "-x", "-n", "-o", "-F", "-u", "-h", "-V", "--shared", "--exclusive", "--unlock",
            "--nonblocking", "--nb", "--close", "--no-fork", "--verbose", "--fcntl", "--help", "--version"],
        // coreutils 4a2b8aa5d3e3, src/chroot.c:56-58, :246.
        ["chroot"] = ["--skip-chdir", "--help", "--version"],
        // util-linux 902c296f8095, schedutils/chrt.c:451-472, :480; v2.41 :397-413, :421.
        ["chrt"] = ["-a", "-b", "-d", "-e", "-f", "-i", "-p", "-h", "-m", "-o", "-O", "-r", "-R", "-G", "-v", "-V",
            "--all-tasks", "--batch", "--deadline", "--deadline-overrun", "--ext", "--fifo", "--idle", "--pid", "--help",
            "--max", "--other", "--rr", "--reset-on-fork", "--reclaim-grub", "--verbose", "--version"],
    };

    /// <summary>
    /// Brief T69 Task 2: whether the option word <paramref name="word"/> of the wrapper <paramref name="program"/> takes
    /// the next word as its value: exactly a <see cref="WrapperValued"/> entry, or a short cluster (one <c>-</c>, two or
    /// more letters) whose letters before the last are <see cref="WrapperFlags"/> letters and whose last letter is a
    /// <see cref="WrapperValued"/> letter (<c>-nu</c>, <c>-fk</c>, <c>-Eu</c>).
    /// </summary>
    private static bool TakesNextWord(string program, string word)
    {
        if (!WrapperValued.TryGetValue(program, out var valued))
            return false;
        if (valued.Contains(word, StringComparer.Ordinal))
            return true;
        if (word.Length < 3 || word[0] != '-' || word[1] == '-' || !WrapperFlags.TryGetValue(program, out var flags))
            return false;
        for (var j = 1; j < word.Length - 1; j++)
            if (!flags.Contains($"-{word[j]}", StringComparer.Ordinal))
                return false;
        return valued.Contains($"-{word[^1]}", StringComparer.Ordinal);
    }

    /// <summary>Brief T69 Task 2: sudo's <c>is_envar</c> (parse_args.c:275-277): a word that holds <c>=</c> and whose first
    /// character is neither <c>/</c> nor <c>=</c>.</summary>
    private static bool IsEnvVarOperand(string word) => word.Length > 0 && word[0] is not ('/' or '=') && word.Contains('=');

    private static bool IsSudo(string program) => program.Equals("sudo", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Brief T69 Task 2: the option words of the wrapper <paramref name="program"/> in <paramref name="words"/> from
    /// <paramref name="from"/> to <paramref name="end"/>, with their indexes: every word starting with <c>-</c> before its
    /// first other word or <c>--</c>, a value word (<see cref="TakesNextWord"/>) skipped, not yielded, and for sudo the
    /// <c>VAR=value</c> operands (<see cref="IsEnvVarOperand"/>) passed over, since sudo reads options again after them
    /// (parse_args.c:275-300).
    /// </summary>
    private static IEnumerable<(string Word, int Index)> OwnOptionWords(string program, IReadOnlyList<string> words, int from, int end)
    {
        for (var i = from; i < end; i++)
        {
            var word = words[i];
            if (word == "--")
                yield break;
            if (word.StartsWith('-'))
            {
                yield return (word, i);
                if (TakesNextWord(program, word))
                    i++;
                continue;
            }
            if (IsSudo(program) && IsEnvVarOperand(word))
                continue;
            yield break;
        }
    }

    // Brief T69 Task 2: nice's legacy adjustment (-10, --5, -+5), the source's test (coreutils nice.c:123).
    private static readonly Regex NiceLegacyAdjustment = new("^-[-+]?[0-9]", RegexOptions.CultureInvariant);

    /// <summary>
    /// Brief T69 Task 2: whether the closing rule explains the option word <paramref name="word"/> of the trusted wrapper
    /// <paramref name="program"/>: exactly <c>--</c>; <see cref="TakesNextWord"/>; exactly a <see cref="WrapperFlags"/>
    /// entry; <c>--name=value</c> for a value-taking long option, or sudo's <c>--preserve-env=…</c> (optional_argument);
    /// a short cluster of no-value letters, optionally ending in one value-taking letter with its value attached (the rest
    /// of the word is the value: <c>-s9</c>, <c>-hhost</c>, <c>-c2n0</c>); for nice, a legacy adjustment. Anything else is
    /// unexplained: an abbreviated long option, an option the parser doesn't have, a lone <c>-</c>.
    /// </summary>
    private static bool WrapperOptionExplained(string program, string word)
    {
        if (word == "--" || TakesNextWord(program, word))
            return true;
        WrapperValued.TryGetValue(program, out var valued);
        WrapperFlags.TryGetValue(program, out var flags);
        valued ??= [];
        flags ??= [];
        if (flags.Contains(word, StringComparer.Ordinal))
            return true;
        if (program.Equals("nice", StringComparison.OrdinalIgnoreCase) && NiceLegacyAdjustment.IsMatch(word))
            return true;
        if (word.StartsWith("--", StringComparison.Ordinal))
            return word.IndexOf('=') is var eq and > 0 && word[..eq] is var name
                && (valued.Contains(name, StringComparer.Ordinal) || (IsSudo(program) && name == "--preserve-env"));
        if (word.Length < 2)
            return false;
        for (var j = 1; j < word.Length; j++)
        {
            var letter = $"-{word[j]}";
            if (flags.Contains(letter, StringComparer.Ordinal))
                continue;
            return valued.Contains(letter, StringComparer.Ordinal) && j < word.Length - 1;
        }
        return true;
    }

    // Brief T69 Task 2: whether flock's options hold --fd (separate or --fd=N): then it has no lock file, and its first
    // positional is the command (util-linux flock.c:358-381, use_fd).
    private static bool FlockUsesFd(IReadOnlyList<string> words, int from, int end) =>
        OwnOptionWords("flock", words, from, end).Any(o => o.Word == "--fd" || o.Word.StartsWith("--fd=", StringComparison.Ordinal));

    /// <summary>
    /// Brief T69 Task 2: the index of the command the wrapper <paramref name="program"/> runs, searching
    /// <paramref name="words"/> from <paramref name="from"/> to <paramref name="end"/>; null when it has none. Before the
    /// first <c>--</c>, a word starting with <c>-</c> is an option (its value skipped, <see cref="TakesNextWord"/>) and,
    /// for sudo, a <c>VAR=value</c> word an operand passed over; from <c>--</c> on, every word is an operand, as getopt
    /// reads it. Then the operand rules each wrapper applies after getopt: chrt's priority (one or more ASCII digits with
    /// another word after it), then one <c>--</c> chrt skips at exec, then the command (util-linux chrt.c:611-622,
    /// :686-690); flock's lock file unless its options hold <c>--fd</c> (flock.c:358-381); and the leading positional of
    /// the other <see cref="WrapperLeadingPositional"/> wrappers.
    /// </summary>
    private static int? CommandIndex(IReadOnlyList<string> words, int from, int end, string program)
    {
        var chrt = program.Equals("chrt", StringComparison.OrdinalIgnoreCase);
        var skipLeading = !chrt && WrapperLeadingPositional.Contains(program)
            && !(program.Equals("flock", StringComparison.OrdinalIgnoreCase) && FlockUsesFd(words, from, end));
        var ended = false;
        for (var j = from; j < end; j++)
        {
            var arg = words[j];
            if (!ended)
            {
                if (arg == "--")
                {
                    ended = true;
                    continue;
                }
                if (arg.StartsWith('-'))
                {
                    if (TakesNextWord(program, arg))
                        j++;
                    continue;
                }
                if (IsSudo(program) && IsEnvVarOperand(arg))
                    continue; // sudo VAR=value
            }
            if (chrt)
            {
                if (arg.Length > 0 && arg.All(char.IsAsciiDigit) && j + 1 < end)
                    j++;
                if (j < end && words[j] == "--")
                    j++;
                return j < end ? j : null;
            }
            if (skipLeading)
            {
                skipLeading = false;
                continue;
            }
            return j;
        }
        return null;
    }

    // Tools with subcommands: these subcommands run a command, the others don't.
    private static readonly HashSet<string> SubcommandTools = new(StringComparer.OrdinalIgnoreCase)
        { "uv", "poetry", "pipenv", "pdm", "hatch", "conda", "pixi", "npm", "pnpm", "yarn", "bundle",
          "docker", "podman", "nerdctl", "kubectl", "oc", "lxc", "incus", "flatpak", "snap", "machinectl",
          "toolbox", "distrobox" };

    private static readonly HashSet<string> ExecSubcommands = new(StringComparer.OrdinalIgnoreCase)
        { "run", "exec", "x", "dlx", "shell", "enter", "debug", "attach", "start", "create", "compose" };

    // Wrapped command: for a simple wrapper, the first positional argument after its options (and a
    // leading duration/file/dir/mask where the wrapper has one) is the command, checked in full. An
    // ordinary program there (sudo apt install python3) is allowed. For a tool with subcommands, a
    // non-executing subcommand (docker pull python) is allowed; under run/exec the first checked
    // program after it is the command, checked in full, so a bare interpreter reading stdin
    // (docker run -i img python) is refused.
    private static BlockedInvocation? CheckWrapper(string program, List<string> args, string? word = null)
    {
        BlockedInvocation? Wrapped(int from)
        {
            var inner = GetBlockedInvocation(WithImageProgram(args.Skip(from).ToList()));
            return inner is null ? null : inner with { Reason = $"'{program}' runs '{inner.Program}': {inner.Reason}" };
        }

        if (program.Equals("command", StringComparison.OrdinalIgnoreCase) && args.Any(a => a is "-v" or "-V"))
            return null; // command -v only looks the name up

        // Brief T51 Task 4 (#405): wsl by wsl.exe's own walk, terminal (A6): nothing below runs for wsl. Brief T65
        // (#448): wslg by wslg.exe's walk, the same way.
        if (program.Equals("wsl", StringComparison.OrdinalIgnoreCase) || program.Equals("wslg", StringComparison.OrdinalIgnoreCase))
            return CheckWsl(program, args, word ?? program);

        // sudo -s/-i run a shell (with any command through its -c), npx -c and flock -c run shell
        // code. Only the wrapper's own options count, before its command (sudo mv -i a b passes).
        var ownOptions = OwnOptions(program, args);
        if ((program is "sudo" or "doas" && ownOptions.Any(a => a is "--shell" or "--login" || ShortCluster(a, program == "doas" ? "s" : "si", "ugCDhprRtUT")))
            || (program.Equals("npx", StringComparison.OrdinalIgnoreCase) && args.Any(a => a is "-c" or "--call"))
            || (program.Equals("flock", StringComparison.OrdinalIgnoreCase) && FlockRunsShell(args)))
            return new(program, $"'{program}' with a shell option runs shell code, which can transform and print secrets past redaction. {WayOut}");

        if (SubcommandTools.Contains(program))
        {
            // --entrypoint <interpreter>: its code arguments come after the image, which the
            // check can't tell apart from the image name, so refuse it outright.
            for (var e = 0; e < args.Count; e++)
            {
                var entry = args[e] == "--entrypoint" && e + 1 < args.Count ? args[e + 1]
                    : args[e].StartsWith("--entrypoint=", StringComparison.Ordinal) ? args[e]["--entrypoint=".Length..] : null;
                if (entry is not null && IsInterpreter(ProgramName(entry)))
                    return new(program, $"'{program} --entrypoint {entry}' runs an interpreter whose code arguments can't be checked. {WayOut}");
            }
            var sub = args.FindIndex(a => !a.StartsWith('-'));
            if (sub < 0 || !ExecSubcommands.Contains(args[sub]))
                return null; // pull, install, build ...: nothing is run
            if (program.Equals("machinectl", StringComparison.OrdinalIgnoreCase) && args[sub] is "shell" or "login"
                && !args.Skip(sub + 1).Where(a => !a.StartsWith('-')).Skip(1).Any())
                return new(program, $"'machinectl {args[sub]}' with no command starts a shell reading stdin, which can transform and print secrets past redaction. {WayOut}");
            for (var i = sub + 1; i < args.Count; i++)
                if (IsWrappedCheckedProgram(args[i]) && Wrapped(i) is { } blocked)
                    return blocked;
            return null;
        }

        // Brief T69 Task 2: the closing rule. Every option word of a trusted wrapper (taskset keeps its own rule, below)
        // must be one its parser's table explains; any other could take the next word as its value and move where the
        // command starts. A word holding a placeholder is judged after substitution (run checks the substituted argv
        // again; the broker's rule T refuses it).
        if (TrustedWrappers.Contains(program) && !program.Equals("taskset", StringComparison.OrdinalIgnoreCase))
            foreach (var (option, _) in OwnOptionWords(program, args, 0, args.Count))
                if (!option.Contains('{') && !WrapperOptionExplained(program, option))
                    return new(program, $"'{program}' has an option tswap doesn't know ('{Printable(option)}'): it may take " +
                        "the next word as its value, so where its command starts can't be told. Spell the option as " +
                        $"'{program} --help' lists it, not abbreviated, or put the command in a script.");

        // Brief T64 review round 2 (C-F1): taskset with an option it wouldn't accept: every later checked program.
        if (TasksetOptionsUnclean(program, args))
        {
            for (var k = 0; k < args.Count; k++)
                if (IsWrappedCheckedProgram(args[k]) && Wrapped(k) is { } found)
                    return found;
            return null;
        }
        if (CommandIndex(args, 0, args.Count, program) is { } command)
        {
            // The wrapped command, checked in full (a bare interpreter reading stdin is refused).
            if (IsWrappedCheckedProgram(args[command]) && Wrapped(command) is { } wrapped)
                return wrapped;
            // Not a checked program, or one that passes. For a wrapper whose options this check knows
            // completely, it is the command (sudo apt install python3 passes). For any other wrapper it
            // may be the value of an unknown option (bwrap --ro-bind / / python; review fix F22:
            // bwrap --tmpfs /python bash -c ..., whatever word the value is), so keep scanning and refuse
            // any later checked program that would be refused on its own, a bare interpreter reading
            // stdin included: failing closed.
            if (TrustedWrappers.Contains(program))
                return null;
            for (var k = command + 1; k < args.Count; k++)
                if (IsWrappedCheckedProgram(args[k]) && Wrapped(k) is { } later)
                    return later;
            return null;
        }
        // No command at all: these wrappers then start a shell that reads stdin. Brief T69 Task 2 (step 6): sudo too,
        // unless one of its own options sets a mode that runs nothing.
        return ShellWhenNoCommand.Contains(program) && !(IsSudo(program) && SudoModeRunsNothing(args))
            ? NoCommandShell(program) : null;
    }

    /// <summary>
    /// Brief T69 Task 2 (step 6): whether sudo's own options (<see cref="OwnOptionWords"/>) set a mode that runs nothing
    /// when no command follows (sudo-project/sudo 62dc2ea160e9, src/parse_args.c): <c>-e</c>/<c>--edit</c> (:351-354),
    /// <c>-K</c>/<c>--remove-timestamp</c> (:405-408), <c>-k</c>/<c>--reset-timestamp</c> (:536-540), <c>-l</c>/<c>--list</c>
    /// (:416-423), <c>-V</c>/<c>--version</c> (:508-513), <c>-v</c>/<c>--validate</c> (:502-505), <c>--help</c>, and
    /// <c>-h</c> when it is help: ending a cluster (<c>-nh</c>), or exactly <c>-h</c> with no host word after it (none, one
    /// starting with <c>-</c>, or a <c>VAR=value</c> word; :268-277, :377-390). A mode letter counts inside a cluster of
    /// no-value letters (<c>-nk</c>), as getopt reads it.
    /// </summary>
    private static bool SudoModeRunsNothing(List<string> args)
    {
        var flags = WrapperFlags["sudo"];
        foreach (var (word, index) in OwnOptionWords("sudo", args, 0, args.Count))
        {
            if (word is "--edit" or "--remove-timestamp" or "--reset-timestamp" or "--list" or "--version" or "--validate"
                or "--help")
                return true;
            if (word.Length < 2 || word[1] == '-')
                continue;
            for (var j = 1; j < word.Length; j++)
            {
                var letter = word[j];
                if ("eKklVv".Contains(letter))
                    return true;
                if (letter == 'h')
                {
                    if (j < word.Length - 1)
                        break; // -hhost: an attached host
                    if (word.Length > 2)
                        return true; // -nh: help
                    var next = index + 1 < args.Count ? args[index + 1] : null;
                    if (next is null || next.StartsWith('-') || IsEnvVarOperand(next))
                        return true;
                    break; // -h host
                }
                if (!flags.Contains($"-{letter}", StringComparer.Ordinal))
                    break; // a value-taking letter: the rest is its value
            }
        }
        return false;
    }

    // wsl.exe (microsoft/WSL at 65719878ad3c, src/windows/common/WslClient.cpp WslMain and ParseLegacyArguments; names in
    // src/windows/inc/wsl.h): its run options that take the next word as their value.
    private static readonly HashSet<string> WslValued = new(StringComparer.Ordinal)
        { "-d", "--distribution", "--distribution-id", "-u", "--user", "--cd", "--parent-console" };

    // Brief T65 (#448): wslg.exe (microsoft/WSL at f753835d5464, src/windows/common/WslClient.cpp WslgMain :1376-1475,
    // its loop :1387-1441; ParseArgument in src/windows/common/helpers.cpp :664-684): the options that take the next
    // word as their value. --shell-type takes login, standard or none (ParseShellOptionArg :88-107), -- ends the
    // options, and any other word starting with '-' is WSL_E_INVALID_USAGE (:1435): wslg has no -e/--exec, --system,
    // management options, --debug-shell or --install.
    private static readonly HashSet<string> WslgValued = new(StringComparer.Ordinal)
        { "-d", "--distribution", "-u", "--user", "--cd" };

    // Its management options: wsl runs the action and returns, starting no Linux command.
    private static readonly HashSet<string> WslManagement = new(StringComparer.Ordinal)
    {
        "--help", "--list", "-l", "--status", "--version", "-v", "--shutdown", "--terminate", "-t",
        "--set-default", "-s", "--setdefault", "--set-default-version", "--set-version",
        "--export", "--import", "--import-in-place", "--unregister",
        "--mount", "--unmount", "--manage", "--update", "--uninstall",
    };

    private const string WslShellModeReason =
        "'wsl' without -e (or --shell-type none) runs its command line through the Linux shell ($SHELL -c), which parses " +
        "a substituted value again and can transform and print secrets past redaction. Give the command after -e: " +
        "'wsl -e ./deploy.sh {{secret}}'. " + WayOut;

    private const string WslUnknownReason =
        "'wsl': an option or a value this check doesn't know (wsl.exe matches its options exactly, and --shell-type takes " +
        "login, standard or none), so it can't tell what wsl runs. Give the command after -e: " +
        "'wsl -e ./deploy.sh {{secret}}'. " + WayOut;

    private const string WslgShellModeReason =
        "'wslg' without --shell-type none runs its command line through the Linux shell (the user's login shell by " +
        "default), which parses a substituted value again and can transform and print secrets past redaction. Give the " +
        "command after --shell-type none: 'wslg --shell-type none ./deploy.sh {{secret}}'. " + WayOut;

    private const string WslgUnknownReason =
        "'wslg': an option or a value this check doesn't know (wslg.exe takes only -d, --distribution, -u, --user, --cd, " +
        "--shell-type (login, standard or none) and --, matched exactly, and has no -e), so it can't tell what wslg runs. " +
        "Give the command after --shell-type none: 'wslg --shell-type none ./deploy.sh {{secret}}'. " + WayOut;

    // Brief T65 (#448): wsl.exe and wslg.exe read a valued option's value only up to the first space or tab and take
    // what follows as their command line (ParseArgument), so run can't tell which words they run. Code review r1 (MiMo
    // Minor 3): --cd's value (read to its closing quote), an empty value and a value with a '"' or other white space
    // are refused by the same rule although wsl.exe may read them whole, and the text says so.
    private static string WslQuotedValueReason(string name) =>
        $"'{name}': an option's value is empty or holds white space or a double quote. {name}.exe reads a value other " +
        $"than --cd's only up to its first space or tab and takes the rest as its command line, so run can't tell which " +
        "words it runs; every such value is refused, by one rule, also where it would be read whole. Give the value " +
        "without them (cd in a script instead of --cd). " + WayOut;

    /// <summary>
    /// The words whose quoting can split an option's value: empty, or holding white space or a <c>"</c> (code review
    /// r1, MiMo Minor 4: a superset of the characters wsl.exe splits at, space and tab).
    /// </summary>
    private static bool IsQuotedWord(string word) => word.Length == 0 || word.Any(c => c == '"' || char.IsWhiteSpace(c));

    /// <summary>
    /// Brief T51 Task 4 (#405): <c>wsl</c> by wsl.exe's own walk, its words compared exactly and case-sensitively as
    /// wsl.exe compares them. Valued run options skip their value; <c>--shell-type</c> <c>none</c> selects exec mode
    /// and <c>login</c>/<c>standard</c> shell mode (the last wins); <c>--</c> ends the options in the mode so far;
    /// <c>-e</c>/<c>--exec</c> select exec mode and end them; a management option runs no Linux command;
    /// <c>--debug-shell</c> and <c>--install</c> start a shell; any other <c>-</c> word is an error in wsl.exe and
    /// unknown here (fail closed); any other word (a legacy <c>~</c> or GUID included) begins the command. In shell
    /// mode wsl.exe runs a command line as <c>$SHELL -c &lt;commandline&gt;</c> and an empty one as a login shell; in
    /// exec mode it runs the command directly, which is checked as what it runs. Brief T65 (#448): <c>wslg</c> by
    /// wslg.exe's walk (<c>WslgMain</c>, f753835d5464): <c>WslgValued</c>, <c>--shell-type</c> and <c>--</c>, any other
    /// <c>-</c> word unknown (it has no <c>-e</c>). For both, a valued option's value that is empty or holds white space
    /// or a <c>"</c> is refused: wsl.exe and wslg.exe read a value other than <c>--cd</c>'s only up to its first space
    /// or tab (<c>ParseArgument</c>) and take the rest as their command line, so it can't be told which words they run;
    /// every such value is refused, by one rule, also where it would be read whole.
    /// </summary>
    private static BlockedInvocation? CheckWsl(string program, List<string> args, string word)
    {
        var wslg = program.Equals("wslg", StringComparison.OrdinalIgnoreCase);
        // Code review r1 (MiMo Minor 2): a wslg word whose stem isn't wslg (wslg.exe.) starts wslg.exe, but its
        // dispatcher runs WslMain, so the shell-mode text is wsl's: its remedy (-e, which WslMain takes) is the one for
        // the shell-mode case. Code review r2 (MiMo Minor 1): the walk stays wslg's on purpose (fail closed), so -e
        // after such a word is still refused as unknown, an over-refusal declared in docs/security-model.md.
        var wslgText = wslg && WslStem(word).Equals("wslg", StringComparison.OrdinalIgnoreCase);
        var walk = WalkWsl(program, args);
        if (walk.Ended)
            return walk.Verdict;
        var (exec, command) = (walk.Exec, walk.Command);
        // Shell mode with no command: a shell reading stdin (today's wslg.exe refuses an empty command itself; an older
        // build can't be read, so it is refused here too). Exec mode with none: an error, nothing runs.
        if (command >= args.Count)
            return exec ? null : NoCommandShell(program);
        if (!exec)
            return new(program, wslgText ? WslgShellModeReason : WslShellModeReason);
        var inner = GetBlockedInvocation(WithImageProgram(args.Skip(command).ToList()));
        return inner is null ? null : inner with { Reason = $"'{program}' runs '{inner.Program}': {inner.Reason}" };
    }

    /// <summary>
    /// Brief T64: <see cref="CheckWsl"/>'s option walk, shared with <see cref="BashLauncherRefusal"/>. <c>Ended</c>: the
    /// walk decided on its own (an unknown option, a <c>--shell-type</c> other than <c>none</c>, <c>login</c> or
    /// <c>standard</c>, a management option, <c>--debug-shell</c> or <c>--install</c>), with <c>Verdict</c>; otherwise
    /// <c>Exec</c> (exec mode) and <c>Command</c>, the index in <paramref name="args"/> where the command begins.
    /// </summary>
    private readonly record struct WslWalk(bool Ended, BlockedInvocation? Verdict, bool Exec, int Command);

    private static WslWalk WalkWsl(string program, List<string> args)
    {
        // Brief T65 (#448): wslg.exe's grammar is WslgMain's; wsl's branches stay as they are.
        var wslg = program.Equals("wslg", StringComparison.OrdinalIgnoreCase);
        var valued = wslg ? WslgValued : WslValued;
        var unknown = new BlockedInvocation(program, wslg ? WslgUnknownReason : WslUnknownReason);
        var exec = false;
        var command = args.Count;
        for (var i = 0; i < args.Count; i++)
        {
            var word = args[i];
            if (valued.Contains(word))
            {
                // Brief T65 (#448), fail closed: a value run's command line quotes is read by wsl.exe or wslg.exe
                // (whichever grammar this is) only up to its first space or tab, other than --cd's, and what follows
                // is taken as the command line, so the walk can't follow it; every such value is refused by one rule.
                if (i + 1 < args.Count && IsQuotedWord(args[i + 1]))
                    return new(true, new(program, WslQuotedValueReason(wslg ? "wslg" : "wsl")), false, 0);
                i++;
                continue;
            }
            if (word == "--shell-type")
            {
                var mode = i + 1 < args.Count ? args[++i] : null;
                if (mode == "none")
                    exec = true;
                else if (mode is "login" or "standard")
                    exec = false;
                else
                    return new(true, unknown, false, 0);
                continue;
            }
            if (!wslg && word == "--system")
                continue;
            if (word == "--")
            {
                command = i + 1;
                break;
            }
            if (!wslg && word is "-e" or "--exec")
            {
                exec = true;
                command = i + 1;
                break;
            }
            if (!wslg && WslManagement.Contains(word))
                return new(true, null, false, 0);
            if (!wslg && word is "--debug-shell" or "--install")
                return new(true, NoCommandShell(program), false, 0);
            if (word.StartsWith('-'))
                return new(true, unknown, false, 0);
            command = i;
            break;
        }
        return new(false, null, exec, command);
    }

    /// <summary>
    /// Code review r1 (MiMo Minor 2): the stem WSL's dispatcher compares (<c>std::filesystem::path(argv[0]).stem()</c>,
    /// microsoft/WSL f753835d5464 WslClient.cpp :1890-1891), as MSVC's STL computes it for the Windows binary WSL ships
    /// (code review r3: microsoft/STL <c>stl/inc/filesystem</c>, <c>_Parse_stem</c> and <c>_Find_extension</c>): the file
    /// name (after the last <c>\</c> or <c>/</c>, and after an <c>X:</c> drive), with an alternate data stream from its
    /// first <c>:</c> stripped ("strip alternate data streams in intra-filename decomposition"), then cut at its last
    /// <c>.</c> unless that is its first character (the STL also keeps <c>..</c> whole, which is no <c>wslg</c>
    /// word and never gets here). <c>wslg.exe.</c> gives <c>wslg.exe</c>;
    /// <c>wslg.</c>, <c>wslg.exe:x</c> and <c>wslg.exe:x.y</c> give <c>wslg</c>.
    /// </summary>
    private static string WslStem(string word)
    {
        var name = word.Length >= 2 && word[1] == ':' && char.IsAsciiLetter(word[0]) ? word[2..] : word;
        name = name[(name.LastIndexOfAny(['\\', '/']) + 1)..];
        if (name.IndexOf(':') is var colon and >= 0)
            name = name[..colon];
        var dot = name.LastIndexOf('.');
        return dot > 0 ? name[..dot] : name;
    }

    private static BlockedInvocation NoCommandShell(string program) =>
        new(program, $"'{program}' with no command starts a shell reading stdin, which can transform and print secrets past redaction. {WayOut}");

    // Review fix F18: in a wrapper's command (CheckWrapper, find -exec), a word whose last path component, with a
    // trailing '@<digest>' (F21) and ':<tag>' removed, names a checked program is a container image of it (python:3.12,
    // mcr.microsoft.com/powershell:7.4), checked as that program with the words after it as its arguments. Null when
    // the word isn't such a tag, or already names a checked program as it is.
    private static string? ImageProgram(string word)
    {
        if (IsCheckedProgram(ProgramName(word)))
            return null;
        return ImageName(word) is var name && IsCheckedProgram(name) ? name : null;
    }

    private static string ImageName(string word)
    {
        var last = word.Replace('\\', '/');
        last = last[(last.LastIndexOf('/') + 1)..];
        // F21: a digest first (python@sha256:..., python:3.12@sha256:...), then the tag.
        if (last.LastIndexOf('@') is var at and > 0)
            last = last[..at];
        if (last.IndexOf(':') is var colon and > 0)
            last = last[..colon];
        return ProgramName(last);
    }

    private static bool IsWrappedCheckedProgram(string word) =>
        IsCheckedProgram(ProgramName(word)) || ImageProgram(word) is not null;

    // The wrapped command with an image tag's program (ImageProgram) in place of its first word.
    private static List<string> WithImageProgram(List<string> command)
    {
        if (command.Count > 0 && ImageProgram(command[0]) is { } program)
            command[0] = program;
        return command;
    }

    // Brief T69 Task 2 (step 6): sudo with no command and no mode option starts the target user's shell reading stdin
    // (parse_args.c:532-543, :590-593, MODE_IMPLIED_SHELL); CheckWrapper keeps the modes that run nothing.
    private static readonly HashSet<string> ShellWhenNoCommand = new(StringComparer.OrdinalIgnoreCase)
        { "nsenter", "runuser", "doas", "chroot", "unshare", "sudo" };

    // Wrappers whose options WrapperValued covers completely: their first positional argument
    // is the command.
    private static readonly HashSet<string> TrustedWrappers = new(StringComparer.OrdinalIgnoreCase)
        { "sudo", "doas", "timeout", "nice", "nohup", "setsid", "time", "stdbuf", "ionice", "flock",
          "chroot", "taskset", "chrt" };

    // flock [options] FILE -c COMMAND: -c is flock's own when it comes before the file or right
    // after it; a -c further on belongs to the wrapped command (flock FILE git -c x fetch). Brief T69 Task 2: the
    // options' values by TakesNextWord; after '--' the words are operands, and FILE -c COMMAND is still decided after
    // getopt (flock.c:358-381), so the shortcut holds there too; with --fd among its options flock has no lock file, so
    // the first positional is the command and a -c after it is the command's.
    private static bool FlockRunsShell(List<string> args)
    {
        var fd = FlockUsesFd(args, 0, args.Count);
        var ended = false;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (!ended)
            {
                if (a == "--")
                {
                    ended = true;
                    continue;
                }
                if (a is "-c" or "--command" || a.StartsWith("--command=", StringComparison.Ordinal) || ShortCluster(a, "c", "wE"))
                    return true;
                if (a.StartsWith('-'))
                {
                    if (TakesNextWord("flock", a))
                        i++;
                    continue;
                }
            }
            if (fd)
                return false;
            // The lock file: only the argument right after it can still be flock's -c.
            return i + 1 < args.Count && args[i + 1] is "-c" or "--command";
        }
        return false;
    }

    // True when a single-dash option cluster (-Es, -si) contains one of the letters before a
    // letter that takes a value (whose attached rest is that value, not more letters).
    private static bool ShortCluster(string arg, string letters, string valuedLetters)
    {
        if (!arg.StartsWith('-') || arg.StartsWith("--", StringComparison.Ordinal))
            return false;
        foreach (var letter in arg.AsSpan(1))
        {
            if (letters.Contains(letter))
                return true;
            if (valuedLetters.Contains(letter))
                return false;
        }
        return false;
    }

    // The wrapper's own options: everything before its command (the first positional argument,
    // after skipping known option values). Brief T69 Task 2: OwnOptionWords' walk (TakesNextWord, sudo's VAR=value).
    private static List<string> OwnOptions(string program, List<string> args) =>
        [.. OwnOptionWords(program, args, 0, args.Count).Select(o => o.Word)];

    // The same version as the broker's FamilyVersion takes (a build's letter, a distribution's suffix), and also a v and an
    // alpha, beta or rc without a dash; python3-config is a program of its own. Longer names aren't read: the pattern's cost grows with the square of the length.
    private const int MaxVersionedName = 64;
    private static readonly Regex VersionSuffix =
        new(@"^(?<name>.*?)(?<sep>[-_]?)v?[0-9][0-9._]*[dmtu]?((alpha|beta|rc)[0-9.]*)?(-(?!config\z)[a-z0-9._-]+)?\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    // #491: the interpreter a name with a version in it stands for (node-22, perl5.42.3, lua5.4, luajit-2.1.0-beta3), or null.
    // R's needs the separator (R-4.3), since r2 is another program; so is cmd2, and cmd has no such name.
    private static string? VersionedInterpreter(string name) =>
        name.Length <= MaxVersionedName && !IsInterpreter(name) && VersionSuffix.Match(name) is { Success: true } m && m.Groups["name"].Value is var plain
        && IsInterpreter(plain) && !plain.Equals("cmd", StringComparison.OrdinalIgnoreCase) && (plain.Length > 1 || m.Groups["sep"].Length > 0) ? plain : null;

    // #491: argv with such a name replaced by the interpreter's own where a program stands or may stand (FileProgramPositions), and only there:
    // node-1 is a common name of a machine ('kubectl drain node-1').
    private static IReadOnlyList<string> WithoutVersions(IReadOnlyList<string> argv)
    {
        List<string>? copy = null;
        foreach (var position in FileProgramPositions(argv).Keys)
            if ((VersionedInterpreter(ProgramName(argv[position])) ?? VersionedInterpreter(ImageName(argv[position]))) is { } plain) // node-22:1, as node:22
                (copy ??= [.. argv])[position] = plain;
        return copy ?? argv;
    }

    private static bool IsInterpreter(string name) =>
        PythonName.IsMatch(name) || Interpreters.ContainsKey(name) || AwkNames.Contains(name)
        || name.Equals("pwsh", StringComparison.OrdinalIgnoreCase) || name.Equals("powershell", StringComparison.OrdinalIgnoreCase)
        || name.Equals("cmd", StringComparison.OrdinalIgnoreCase) || name.Equals("deno", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Review fix F9: a PowerShell host parameter as PowerShell 7's own parser reads it
    /// (<c>CommandLineParameterParser.GetSwitchKey</c>, <c>CharExtensions.IsDash</c>): surrounding whitespace trimmed,
    /// then every leading <c>/</c>, <c>-</c>, U+2013, U+2014 or U+2015 stripped (any number of them, which fails
    /// closed where Windows PowerShell 5.1's closed parser may take fewer), lower-cased. Null when nothing was stripped
    /// (not a parameter) or nothing is left.
    /// </summary>
    private static string? PowerShellParameterKey(string arg)
    {
        var trimmed = arg.Trim();
        var key = trimmed.TrimStart('/', '-', '\u2013', '\u2014', '\u2015');
        return key.Length == trimmed.Length || key.Length == 0 ? null : key.ToLowerInvariant();
    }

    // PowerShell takes any prefix of a parameter's name down to its short form, and resolves -c and -e (and -co, -en)
    // to -Command and -EncodedCommand itself (F9: PowerShell's own rule, fail closed): every prefix of the three
    // inline-code parameters counts, as do their aliases -ec and -cwa.
    private static bool IsPowerShellInline(string arg) =>
        PowerShellParameterKey(arg) is { } key
        && (key is "ec" or "cwa"
            || "command".StartsWith(key, StringComparison.Ordinal)
            || "encodedcommand".StartsWith(key, StringComparison.Ordinal)
            || "commandwithargs".StartsWith(key, StringComparison.Ordinal));

    /// <summary>
    /// Brief T49 (#401, A1): Windows PowerShell 5.1's own parameters as tswap trusts them, after exactly one leading
    /// <c>-</c> or <c>/</c> (case-insensitive): the full names, and the widely used short forms only. 5.1's parser is
    /// closed source and its docs document no abbreviations, so any other prefix, alias or spelling (a Unicode dash,
    /// <c>--</c>) is not a 5.1 parameter here (fail closed). <c>-Help</c>, <c>-?</c>, <c>/?</c> and
    /// <c>-EncodedArguments</c> are deliberately left out, so they are refused too. The value says whether the
    /// parameter takes the next word as its value.
    /// </summary>
    private static readonly Dictionary<string, (string Name, bool Valued)> WindowsPowerShellParameters =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["PSConsoleFile"] = ("PSConsoleFile", true),
            ["Version"] = ("Version", true),
            ["NoLogo"] = ("NoLogo", false),
            ["nol"] = ("NoLogo", false),
            ["NoExit"] = ("NoExit", false),
            ["noe"] = ("NoExit", false),
            ["Sta"] = ("Sta", false),
            ["Mta"] = ("Mta", false),
            ["NoProfile"] = ("NoProfile", false),
            ["nop"] = ("NoProfile", false),
            ["NonInteractive"] = ("NonInteractive", false),
            ["noni"] = ("NonInteractive", false),
            ["InputFormat"] = ("InputFormat", true),
            ["if"] = ("InputFormat", true),
            ["OutputFormat"] = ("OutputFormat", true),
            ["of"] = ("OutputFormat", true),
            ["WindowStyle"] = ("WindowStyle", true),
            ["w"] = ("WindowStyle", true),
            ["ConfigurationName"] = ("ConfigurationName", true),
            ["ExecutionPolicy"] = ("ExecutionPolicy", true),
            ["ep"] = ("ExecutionPolicy", true),
            ["ex"] = ("ExecutionPolicy", true),
            ["File"] = ("File", true),
            ["f"] = ("File", true),
        };

    // pwsh parameters that take the next word as a value (CommandLineParameterParser), by full name; a key that is a
    // prefix of one of them, or one of the aliases, consumes the next word (fail closed: an ambiguous prefix such as
    // -i, which pwsh reads as -Interactive, then needs a script after the word it consumed).
    private static readonly string[] PwshValuedParameters =
    [
        "configurationname", "configurationfile", "custompipename", "encodedarguments", "executionpolicy",
        "inputformat", "outputformat", "settingsfile", "windowstyle", "workingdirectory",
    ];

    private static readonly string[] PwshValuedAliases = ["ep", "if", "of", "wd"];

    // Review fix G1: pwsh's parameters that take no value (CommandLineParameterParser), by full name, and its '?' alias.
    // A key that is a prefix of none of these, of the valued ones and of file is no parameter: pwsh reads that word as
    // its positional script file (GetSwitchKey, ParseFile), so '/dev/stdin' or '/opt/x.ps1' is the script.
    private static readonly string[] PwshSwitchParameters =
    [
        "version", "help", "?", "login", "interactive", "noexit", "noprofile", "noprofileloadtime", "nologo",
        "noninteractive", "servermode", "namedpipeservermode", "sshservermode", "socketservermode", "mta", "sta",
        "removeworkingdirectorytrailingcharacter",
    ];

    /// <summary>
    /// Brief T49 (#401): Windows PowerShell 5.1 reads its first argument that is not one of its own parameters as
    /// -Command. Its parameters are walked (each valued one consumes the next word, A1's strict spellings only); the
    /// first other word decides: the word after a <c>-File</c> is the script (allowed, unless it is stdin), anything
    /// else is refused, as is <c>-NoExit</c> before the script and the end of the words with no script. No reason
    /// repeats a word: the walk also runs after substitution, so the word could be a secret's value.
    /// </summary>
    private static BlockedInvocation? CheckWindowsPowerShell(string program, List<string> args)
    {
        for (var i = 0; i < args.Count; i++)
        {
            var word = args[i];
            if (word.Length < 2 || word[0] is not ('-' or '/')
                || !WindowsPowerShellParameters.TryGetValue(word[1..], out var parameter))
            {
                return word.Length > 0 && word[0] is '-' or '/' or '\u2013' or '\u2014' or '\u2015'
                    ? new(program, $"'{program}': a parameter spelling tswap doesn't trust (it trusts one - or / before Windows PowerShell 5.1's full parameter names and its common short forms), and 5.1 would read it as -Command, which can transform and print secrets past redaction. {WayOut}")
                    : new(program, $"'{program}' without -File runs its first argument as code (Windows PowerShell 5.1 reads it as -Command), which can transform and print secrets past redaction. {WayOut}");
            }
            if (parameter.Name == "NoExit")
                return PowerShellNoScript(program);
            if (parameter.Name == "File")
                return PowerShellScript(program, args, i + 1);
            if (parameter.Valued)
                i++;
        }
        return PowerShellNoScript(program);
    }

    /// <summary>
    /// Brief T49 (A2, A7): PowerShell 7 reads a plain first argument as the script file (-File), so only the stdin
    /// shapes are refused: a script from stdin, <c>-NoExit</c> before the script, and no script at all. Its parameters
    /// are read with <see cref="PowerShellParameterKey"/> (any spelling pwsh accepts).
    /// </summary>
    private static BlockedInvocation? CheckPwsh(string program, List<string> args)
    {
        for (var i = 0; i < args.Count; i++)
        {
            var key = PowerShellParameterKey(args[i]);
            if (key is null)
                return PowerShellScript(program, args, i);
            if ("file".StartsWith(key, StringComparison.Ordinal))
                return PowerShellScript(program, args, i + 1);
            if (key.Length >= 3 && "noexit".StartsWith(key, StringComparison.Ordinal))
                return PowerShellNoScript(program);
            if (PwshValuedAliases.Contains(key) || PwshValuedParameters.Any(p => p.StartsWith(key, StringComparison.Ordinal)))
                i++;
            else if (!PwshSwitchParameters.Any(p => p.StartsWith(key, StringComparison.Ordinal)))
                return PowerShellScript(program, args, i); // G1: no parameter, so the positional script
        }
        return PowerShellNoScript(program);
    }

    // The script word at args[at]: missing is no script; an input path (or empty, fail closed) reads code from stdin or
    // the terminal.
    private static BlockedInvocation? PowerShellScript(string program, List<string> args, int at)
    {
        if (at >= args.Count)
            return PowerShellNoScript(program);
        var script = args[at];
        return IsInputPath(script) || script.Trim().Length == 0 ? PowerShellStdin(program) : null;
    }

    private static BlockedInvocation PowerShellStdin(string program) =>
        new(program, $"'{program} -File -' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}");

    private static BlockedInvocation PowerShellNoScript(string program) =>
        new(program, $"'{program}' with no script (or -NoExit) reads code from stdin, which can transform and print secrets past redaction. {WayOut}");

    // Brief T51 (#406): deno's root defaults to 'run' ('deno <script>'), and 'deno' with no script starts its REPL.
    private const string DenoNoScriptReason =
        "'deno' with no script starts its REPL, which reads code from stdin and can transform and print secrets past " +
        "redaction. Write 'deno run <script>'. " + WayOut;

    private const string DenoOptionsReason =
        "'deno' with options but no subcommand runs a script whose position this check can't find, or starts its REPL. " +
        "Write 'deno run <options> <script>'. " + WayOut;

    /// <summary>
    /// Brief T51 Task 3 (#406): <c>deno</c> by deno's own parser (denoland/deno v2.9.8, <c>libs/cli_parser</c>). An input
    /// path in any word, of any subcommand and in any position (an option's separate value included: <c>run</c>'s
    /// valued options take even a word starting with <c>-</c>, and their list grows), reads code from stdin or the
    /// terminal. Otherwise the global options are walked as <c>resolve_subcommand</c> walks them, and the word it stops
    /// at decides: none is the REPL, <c>eval</c>/<c>repl</c> inline code, an option a run option with no subcommand
    /// (fail closed), anything else a subcommand or a bare script.
    /// </summary>
    private static BlockedInvocation? CheckDeno(string program, List<string> args)
    {
        if (args.Any(IsInputPath))
            return new(program, $"'{program} run -' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}");

        // resolve_subcommand: a long option counts by its exact global name (--env-file, --help, --version,
        // --log-level, --quiet); a single-dash word by its second letter only (h, V, L, q). Bare --log-level, --env-file,
        // --help, -L and -h take the next word; the '=' forms take nothing. resolve_subcommand doesn't match the aliases
        // --env and -v, but those flags are require_equals(), so this walk matches resolve_subcommand; the resulting
        // over-refusals (deno -- app.ts, deno --env=x run app.ts, deno -v x) are accepted (A5, A11).
        var i = 0;
        while (i < args.Count)
        {
            var word = args[i];
            if (word is "--log-level" or "--env-file" or "--help" or "-L" or "-h")
                i += 2;
            else if (word is "--quiet" or "--version"
                     || word.StartsWith("--help=", StringComparison.Ordinal) || word.StartsWith("--env-file=", StringComparison.Ordinal)
                     || word.StartsWith("--log-level=", StringComparison.Ordinal)
                     || (word.Length > 1 && word[0] == '-' && word[1] is 'h' or 'V' or 'L' or 'q'))
                i++;
            else
                break;
        }

        if (i >= args.Count)
            return new(program, DenoNoScriptReason);
        var stop = args[i];
        if (stop is "eval" or "repl")
            return new(program, InlineReason(program, "eval"));
        return stop.StartsWith('-') ? new(program, DenoOptionsReason) : null;
    }

    // ssh host [command]: a remote command is remote shell code. Brief T69 Task 1: as OpenSSH reads its argv
    // (openssh-portable 7eb0ba1cbe23, ssh.c): getopt stops at '--' (:742-743) and ssh records it (:1115-1116), the next
    // word is the destination whatever it looks like (:1121-1155), and after a '--' every later word is the remote
    // command (:1156-1159). Every word after the destination is refused (stricter than ssh's second option pass). An
    // -o value naming a keyword that runs a command or loads configuration, and an -F value naming stdin, are refused
    // wherever the cluster walk meets 'o' or 'F' (both are ordinary valued letters of ssh's getopt, :743-744).
    private static BlockedInvocation? CheckSsh(List<string> args)
    {
        string? host = null;
        var terminated = false;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (host is null)
            {
                if (!terminated && arg == "--")
                {
                    terminated = true;
                    continue;
                }
                if (!terminated && arg.StartsWith('-') && arg.Length > 1)
                {
                    // Flags in a cluster, until a valued letter (whose value is attached or next).
                    for (var j = 1; j < arg.Length; j++)
                    {
                        var letter = arg[j];
                        if (!SshValued.Contains(letter))
                            continue;
                        string? value;
                        if (j == arg.Length - 1)
                            value = ++i < args.Count ? args[i] : null;
                        else
                            value = arg[(j + 1)..];
                        if (value is not null && letter == 'o' && SshCommandKeyword(value) is { } key)
                            return new("ssh", $"'ssh -o {Printable(key)}' runs a command, which can transform and print secrets past redaction. {WayOut}");
                        if (value is not null && letter == 'F' && IsInputPath(value))
                            return new("ssh", $"'ssh -F {Printable(value)}' reads its configuration from stdin or the terminal, which can name a command that runs. {WayOut}");
                        break;
                    }
                    continue;
                }
                host = arg;
                continue;
            }
            return new("ssh", $"'ssh {host} <command>' runs the command in a remote shell, which can transform and print secrets past redaction. Put the commands in a script on the remote host and run that, or pass the secret another way.");
        }
        return null;
    }

    // Brief T69 Task 1: ssh_config keywords that run a command (ProxyCommand, LocalCommand, KnownHostsCommand, the
    // remote shell's RemoteCommand), Match (its exec criterion) and Include (further configuration), lower-cased as
    // readconf.c compares them (openssh-portable 7eb0ba1cbe23). ssh itself refuses Match and Include on the command line
    // (readconf.c:1923-1927, :2122-2126): refusing them here is an over-refusal, kept.
    private static readonly HashSet<string> SshCommandKeywords = new(StringComparer.Ordinal)
        { "proxycommand", "localcommand", "knownhostscommand", "remotecommand", "match", "include" };

    private const string SshWhitespace = " \t\r\n";

    /// <summary>
    /// Brief T69 Task 1: the keyword of an ssh <c>-o</c> value when it is one of <see cref="SshCommandKeywords"/>, as typed
    /// (before lower-casing); null otherwise, for a line ssh ignores, and for a keyword holding a placeholder (<c>{</c>,
    /// judged after substitution). A port of process_config_line_depth's keyword lines (openssh-portable 7eb0ba1cbe23,
    /// readconf.c:1226-1245): trailing <c>" \t\r\n\f"</c> stripped (never the first character), the first token
    /// (<see cref="SshStrDelim"/>), the second when the first is empty, a NULL, empty, <c>\n</c> or <c>#</c> keyword
    /// ignored, then ASCII lower-cased.
    /// </summary>
    private static string? SshCommandKeyword(string value)
    {
        var end = value.Length;
        if (end == 0)
            return null;
        while (end - 1 > 0 && (SshWhitespace + "\f").Contains(value[end - 1]))
            end--;
        var line = value[..end];
        int? pos = 0;
        var keyword = SshStrDelim(line, ref pos);
        if (keyword is null)
            return null;
        if (keyword.Length == 0)
            keyword = SshStrDelim(line, ref pos);
        if (keyword is null || keyword.Length == 0 || keyword[0] is '\n' or '#' || keyword.Contains('{'))
            return null;
        var lower = string.Concat(keyword.Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c));
        return SshCommandKeywords.Contains(lower) ? keyword : null;
    }

    /// <summary>
    /// Brief T69 Task 1: one token of <paramref name="line"/> from <paramref name="pos"/>, as OpenSSH's strdelim_internal
    /// reads it with split_equals set (openssh-portable 7eb0ba1cbe23, misc.c:497-535). The first of <c>" \t\r\n"</c>,
    /// <c>"</c> or <c>=</c> ends it; none: the rest, and <paramref name="pos"/> becomes null (C's <c>*s = NULL</c>). A
    /// <c>"</c> is deleted and the token runs to the next <c>"</c> (none: null, "no token"), the text before the first
    /// quote joining it; then whitespace is skipped. Otherwise whitespace after the delimiter is skipped, and when the
    /// delimiter was not <c>=</c>, one <c>=</c> and the whitespace after it.
    /// </summary>
    private static string? SshStrDelim(string line, ref int? pos)
    {
        if (pos is not { } start)
            return null;
        var k = line.IndexOfAny([' ', '\t', '\r', '\n', '"', '='], start);
        if (k < 0)
        {
            pos = null;
            return line[start..];
        }
        int p;
        if (line[k] == '"')
        {
            var close = line.IndexOf('"', k + 1);
            if (close < 0)
            {
                pos = null;
                return null;
            }
            p = close + 1;
            while (p < line.Length && SshWhitespace.Contains(line[p]))
                p++;
            pos = p;
            return line[start..k] + line[(k + 1)..close];
        }
        var equals = line[k] == '=';
        p = k + 1;
        while (p < line.Length && SshWhitespace.Contains(line[p]))
            p++;
        if (p < line.Length && line[p] == '=' && !equals)
        {
            p++;
            while (p < line.Length && SshWhitespace.Contains(line[p]))
                p++;
        }
        pos = p;
        return line[start..k];
    }

    // Options before the script name decide; everything after the script belongs to the script.
    private static BlockedInvocation? CheckInterpreter(string program, List<string> args, InterpreterSyntax syntax)
    {
        // Brief T69 Task 4: programs read by their own rules.
        if (ReferenceEquals(syntax, JshellSyntax))
            return new(program, $"'{program}' reads code from stdin after its load files, which can transform and print secrets past redaction. {WayOut}");
        if (ReferenceEquals(syntax, IrbSyntax))
            return new(program, $"'{program}' is a console: it prints what each expression gives, which can transform and print secrets past redaction. Run the script with ruby.");
        if (ReferenceEquals(syntax, TclSyntax))
            return CheckTcl(program, args);
        if (ReferenceEquals(syntax, RSyntax))
            return CheckR(program, args);
        var php = ReferenceEquals(syntax, PhpSyntax);
        var tsx = ReferenceEquals(syntax, TsxSyntax);
        var node = tsx || ReferenceEquals(syntax, NodeSyntax);
        var groovy = ReferenceEquals(syntax, GroovySyntax);
        var bun = ReferenceEquals(syntax, BunSyntax);
        var rscript = ReferenceEquals(syntax, RscriptSyntax);
        var python = ReferenceEquals(syntax, PythonSyntax);
        var perl = ReferenceEquals(syntax, PerlSyntax);
        // php: -f/-F/--file/--process-file named the script (its value was there and passed the code-file check).
        var scriptOption = false;
        // Fix round 1: php -S ADDR (the built-in server) and node --run NAME (a package.json script) need no script word.
        var noScriptNeeded = false;
        var entryUrl = false;     // node --entry-url: the script word is a URL
        var bunRun = false;       // bun run: the scan goes on with bun's own rules
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg == "--")
            {
                // Brief T69 Task 4: php's '--' before the first operand with no script option reads the code from stdin
                // (php-8.4.0 php_cli.c:859-867, :880-891).
                if (php && !scriptOption)
                    return new(program, $"'{program} --' with no script option reads code from stdin, which can transform and print secrets past redaction. {WayOut}");
                continue;
            }
            if (IsInputPath(arg))
                return new(program, $"'{program} {arg}' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}");
            // #491: the script's name, or a word Rscript takes for it. Rscript itself splits its first word at spaces and tabs
            // when it starts with "--" (Rscript.c, njoined: "#!" lines), so an option holds no space either.
            if (rscript && (arg.AsSpan().IndexOfAny("\t\n\v\f\r") >= 0 || (arg.StartsWith("--", StringComparison.Ordinal) && arg.Contains(' '))))
                return RSplits(program, arg);
            // #491: picocli puts the words of a file named @FILE in its place before it reads any option, so also where a value is due.
            if (groovy && (arg.StartsWith('@') || (arg.StartsWith('-') && i + 1 < args.Count && args[i + 1].StartsWith('@'))))
                return new(program, $"'{program} {Printable(arg.StartsWith('@') ? arg : args[i + 1])}' reads options and code from a file the check can't read, which can transform and print secrets past redaction. {WayOut}");
            // #491: groovy's options of more than one letter after one dash. picocli finds these before it reads letters.
            if (groovy && arg is "-cp" or "-classpath")
            {
                i++;
                continue;
            }
            if (groovy && (arg is "-pa" or "-pr" || arg.StartsWith("-cp=", StringComparison.Ordinal) || arg.StartsWith("-classpath=", StringComparison.Ordinal)))
                continue;
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                var name = arg.Split('=', 2)[0];
                var attached = arg.Contains('=') ? arg[(name.Length + 1)..] : null;
                if (syntax.InlineLong.Contains(name, StringComparer.Ordinal))
                    return new(program, InlineReason(program, name));
                // Brief T69 Task 4: Rscript copies --file and --interactive to R ahead of its own --file= (Rscript.c:318-334),
                // and R's --interactive stops its option loop and runs its console on stdin (system.c:451-453).
                if (rscript && name is "--file" or "--interactive")
                    return new(program, $"'{program} {name}' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}");
                // #491: --default-packages= is Rscript's own (an environment variable for R).
                if (rscript && !arg.Contains('{') && !RFlags.Contains(arg) && !(name == "--default-packages" && attached is not null))
                {
                    if (!RValuedLong.Contains(name))
                        return ROptionRefusal(program, arg);
                    if (attached is null || !RValue.IsMatch(attached))
                        return RValueRefusal(program, name + "=");
                }
                var valuedLong = syntax.ValuedLong.Contains(name, StringComparer.Ordinal);
                // Brief T69 Tasks 3 and 4: the '=' value, or the next word when the option is valued (a name that isn't
                // valued never takes the next word).
                var value = attached ?? (valuedLong && i + 1 < args.Count ? args[i + 1] : null);
                if (value is not null && syntax.InputValuedLong.Contains(name, StringComparer.Ordinal)
                    && CodeFileRefusal(program, name, value) is { } codeFile)
                    return codeFile;
                if (php && name == "--define" && value is not null && PhpDefineRefusal(program, value) is { } define)
                    return define;
                if (groovy && name == "--define" && value is not null && GroovyDefineRefusal(program, value) is { } property)
                    return property;
                if (php && name is "--file" or "--process-file" && value is not null)
                    scriptOption = true;
                if (node && name == "--run" && value is not null && value.Trim().Length == 0)
                    return new(program, EmptyScriptReason(program));
                if ((php && name == "--server" || node && name == "--run") && value is not null)
                    noScriptNeeded = true;
                if (node && name == "--entry-url")
                    entryUrl = true;
                if (!arg.Contains('{') && !valuedLong && !IsKnownLong(syntax, arg, name))
                {
                    // zsh (StdinOptionNames, not ClosedLong): any other --name is the option name, '-' read as '_'.
                    if (syntax.StdinOptionNames && !syntax.ClosedLong)
                    {
                        if (IsStdinOptionName(name[2..]))
                            return StdinOptionRefusal(program, arg);
                    }
                    else if (syntax.ClosedLong)
                        return new(program, $"'{program} {Printable(arg)}': an option tswap doesn't know, or an abbreviation, which may take the next word or run code. Spell it as '{program} --help' lists it.");
                }
                if (valuedLong && attached is null)
                    i++;
                continue;
            }
            if (arg.StartsWith('-') || (syntax.Plus && arg.StartsWith('+')))
            {
                // A short option cluster: inline letters refuse; a valued letter takes the rest of
                // the cluster (or the next argument) as its value, so no later letter is read.
                // Brief T69 Task 3: a NextWordLetters letter takes the next word (one more for each such letter) and the
                // cluster goes on; an o value naming stdin is refused (StdinOptionNames).
                var taken = 0;
                for (var j = 1; j < arg.Length; j++)
                {
                    var letter = arg[j];
                    var last = j == arg.Length - 1;
                    var next = i + 1 + taken < args.Count ? args[i + 1 + taken] : null;
                    if (syntax.EndsOptions is not null && syntax.EndsOptions.Contains(letter))
                        // e.g. python -m module: the module is the script. Brief T69 Task 4: a standard-library module
                        // that runs code from its arguments or stdin is refused.
                        return python ? PythonModuleRefusal(program, "-m ", last ? next : arg[(j + 1)..]) : null;
                    // Brief T69 Task 3, fix round 1: a '+' cluster (only shells have Plus) too: bash's parse_shell_options
                    // and zsh's parseopts read c and s whatever the sign (bash +c 'code' runs the code).
                    if (syntax.Inline.Contains(letter))
                        return new(program, InlineReason(program, arg));
                    if (syntax.NextWordLetters.Contains(letter))
                    {
                        taken++;
                        if (letter == 'o' && next is not null && syntax.StdinOptionNames && !next.Contains('{') && IsStdinOptionName(next))
                            return StdinOptionRefusal(program, $"{arg} {next}");
                        continue;
                    }
                    if (syntax.ScriptOption.Contains(letter))
                    {
                        // The value is the script file: attached, or the next argument. Options
                        // after it can still carry inline code (expect -f s.exp -c '...').
                        var script = j < arg.Length - 1 ? arg[(j + 1)..] : (i + 1 < args.Count ? args[i + 1] : "");
                        if (IsInputPath(script) || script.Length == 0)
                            return new(program, $"'{program} {arg} {script}' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}");
                        // Brief T69 Task 4: the script option's value through the code-file allow-list too.
                        if (CodeFileRefusal(program, $"-{letter}", script) is { } scriptFile)
                            return scriptFile;
                        var later = args.Skip(i + (j < arg.Length - 1 ? 1 : 2))
                            .FirstOrDefault(a => a.StartsWith('-') && !a.StartsWith("--", StringComparison.Ordinal) && a.Skip(1).Any(syntax.Inline.Contains));
                        return later is not null ? new(program, InlineReason(program, later)) : null;
                    }
                    // Brief T69 Task 4: julia's -O and -g take the next word only when it is one of their values.
                    if (syntax.ConditionalValued.TryGetValue(letter, out var accepted))
                    {
                        if (last && next is not null && accepted.Contains(next, StringComparer.Ordinal))
                            taken++;
                        break;
                    }
                    if (syntax.AttachedOnly.Contains(letter))
                        break; // any rest of the cluster is its value; never the next argument
                    if (syntax.Valued.Contains(letter))
                    {
                        var value = last ? next : arg[(j + 1)..];
                        // Brief T69 Task 4: php's getopt skips one '=' after a short option that takes a value
                        // (php-8.4.0 main/getopt.c:168-171).
                        if (php && !last && value!.StartsWith('='))
                            value = value[1..];
                        if (letter == 'o' && value is not null && syntax.StdinOptionNames && !value.Contains('{') && IsStdinOptionName(value))
                            return StdinOptionRefusal(program, last ? $"{arg} {value}" : arg);
                        if (value is not null && ValuedLetterRefusal(program, syntax, letter, last ? $"{arg} {value}" : arg, value) is { } refused)
                            return refused;
                        if (php && letter is 'f' or 'F' && value is not null)
                            scriptOption = true;
                        if (php && letter == 'S' && value is not null)
                            noScriptNeeded = true;
                        if (last)
                            taken++;
                        break;
                    }
                    // Brief T69 Task 4: an InputValued letter that is neither valued nor attached-only (bun's -c) has a value
                    // only after '='.
                    if (syntax.InputValued.Contains(letter) && !last && arg[j + 1] == '=')
                    {
                        if (CodeFileRefusal(program, $"-{letter}", arg[(j + 2)..]) is { } config)
                            return config;
                        break;
                    }
                    // #491: a placeholder's letters are judged after substitution.
                    if (letter == '{')
                        break;
                    if (syntax.KnownShort is { } known && !known.Contains(letter))
                        return new(program, $"'{program} {Printable(arg)}': tswap doesn't know '-{Printable(letter.ToString())}', or doesn't allow it, since it may run or print code. {WayOut}");
                }
                i += taken;
                continue;
            }
            // Brief T69 Task 4: bun's first positional word is its subcommand.
            if (bun && !bunRun)
            {
                if (arg is "exec" or "repl")
                    return new(program, InlineReason(program, arg));
                if (arg == "x")
                    return CheckWrapper("bunx", [.. args.Skip(i + 1)]);
                if (arg == "run")
                {
                    bunRun = true;
                    continue;
                }
            }
            if (tsx && i == 0 && arg == "watch")
                continue;
            // #491: node, ruby and perl read stdin for an empty script name.
            if (arg.Trim().Length == 0)
                return new(program, EmptyScriptReason(program));
            // #491: groovy runs a URL (GroovyMain.java URI_PATTERN); a drive path is none.
            if (groovy && arg.Contains(':') && !GroovyDrivePath.IsMatch(arg))
                return new(program, $"'{program} {Printable(arg)}' names code the check can't read, which can transform and print secrets past redaction. {WayOut}");
            // Brief T69 Task 4: node --entry-url makes the script word a URL (cli.md:1339).
            if (node && entryUrl)
                return CodeFileRefusal(program, "--entry-url", arg);
            return null; // the script file
        }
        // Fix round 1: a script named by an option, php's server or node --run is not stdin.
        if (scriptOption || noScriptNeeded)
            return null;
        return new(program, $"'{program}' with no script file reads code from stdin, which can transform and print secrets past redaction. {WayOut}");
    }

    private static string EmptyScriptReason(string program) =>
        $"'{program}' with an empty script name may read code from stdin (node, ruby and perl do), which can transform and print secrets past redaction. {WayOut}";

    // Brief T69 Task 4: whether the long option word arg (name, cut at '=') is a known one: in KnownLong, starting with one
    // of KnownLongPrefixes, or, for node, --no-<name> of a flag.
    private static bool IsKnownLong(InterpreterSyntax syntax, string arg, string name) =>
        syntax.KnownLong.Contains(name, StringComparer.Ordinal)
        || syntax.KnownLongPrefixes.Any(prefix => arg.StartsWith(prefix, StringComparison.Ordinal))
        || ((ReferenceEquals(syntax, NodeSyntax) || ReferenceEquals(syntax, TsxSyntax)) && name.StartsWith("--no-", StringComparison.Ordinal)
            && syntax.KnownLong.Contains("--" + name["--no-".Length..], StringComparer.Ordinal));

    // Brief T69 Task 4: the checks on a valued letter's value: the code-file allow-list (InputValued), php's -d, perl's
    // -M/-m and python's -X presite=.
    private static BlockedInvocation? ValuedLetterRefusal(string program, InterpreterSyntax syntax, char letter, string shown, string value)
    {
        if (syntax.InputValued.Contains(letter) && CodeFileRefusal(program, $"-{letter}", value) is { } codeFile)
            return codeFile;
        if (ReferenceEquals(syntax, PhpSyntax) && letter == 'd')
            return PhpDefineRefusal(program, value);
        if (ReferenceEquals(syntax, PerlSyntax) && letter is 'M' or 'm')
            return PerlModuleRefusal(program, shown, value);
        if (ReferenceEquals(syntax, PythonSyntax) && letter == 'X')
            return PythonPresiteRefusal(program, value);
        if (ReferenceEquals(syntax, LuaJitSyntax) && letter == 'j')
            return LuaJitCommandRefusal(program, shown, value);
        if (ReferenceEquals(syntax, RakuSyntax) && letter == 'M')
            return RakuModuleRefusal(program, shown, value);
        if (ReferenceEquals(syntax, GroovySyntax) && letter == 'D')
            return GroovyDefineRefusal(program, value.StartsWith('=') ? value[1..] : value);
        return null;
    }

    // #491: -j on, off and flush are functions of LuaJIT's own; any other name loads the module jit.NAME, and the ones it
    // comes with print the program's strings (dump, bc).
    private static BlockedInvocation? LuaJitCommandRefusal(string program, string shown, string value) =>
        value is "on" or "off" or "flush" || value.StartsWith('{') ? null : new(program, InlineReason(program, Printable(shown)));

    private static readonly Regex RakuModuleValue = new(@"^[A-Za-z0-9_:-]*\z", RegexOptions.CultureInvariant);

    // #491: raku -M's value is compiled as a use statement: a name only, up to a placeholder.
    private static BlockedInvocation? RakuModuleRefusal(string program, string shown, string value) =>
        RakuModuleValue.IsMatch(value.IndexOf('{') is var brace and >= 0 ? value[..brace] : value) ? null : new(program, InlineReason(program, Printable(shown)));

    private static readonly Regex GroovyDrivePath = new(@"^[A-Za-z]:(\\|/(?!/))[^:]*\z", RegexOptions.CultureInvariant);

    // #491: groovy reads settings of its own from system properties (groovy.starter.configscripts names scripts to run).
    private static BlockedInvocation? GroovyDefineRefusal(string program, string value) =>
        value.StartsWith("groovy", StringComparison.OrdinalIgnoreCase)
            ? new(program, $"'{program} -D {Printable(value.Split('=', 2)[0])}' changes how groovy runs code, which tswap doesn't allow from the command line. {WayOut}")
            : null;

    private static readonly Regex CodeFilePath = new(@"^[A-Za-z0-9._/-]+\z", RegexOptions.CultureInvariant);
    private static readonly Regex CodeFileDrivePath = new(@"^[A-Za-z]:[\\/][A-Za-z0-9._\\/-]*\z", RegexOptions.CultureInvariant);
    private static readonly Regex CodeFilePathPrefix = new(@"^[A-Za-z0-9._/-]*\z", RegexOptions.CultureInvariant);
    private static readonly Regex CodeFileDrivePrefix = new(@"^[A-Za-z](:([\\/][A-Za-z0-9._\\/-]*)?)?\z", RegexOptions.CultureInvariant);

    /// <summary>
    /// Brief T69 Task 4: a value that names a file of code or settings (an InputValued letter's or InputValuedLong option's,
    /// a script option's, node --entry-url's script word), in two steps. The allow-list: a relative or absolute POSIX path
    /// of <c>A-Z a-z 0-9 . _ / -</c> only, or a Windows drive path, and never starting with <c>//</c> (a UNC path on
    /// Windows); anything else (a URL scheme, <c>file:</c> included, percent-encoding, quotes, white space, <c>@</c>, ...)
    /// names code the check can't read. Then the stdin check (<see cref="IsInputPath"/>). With a placeholder only the
    /// literal part before it is judged, and an empty literal part is judged after substitution.
    /// </summary>
    private static BlockedInvocation? CodeFileRefusal(string program, string option, string value)
    {
        var brace = value.IndexOf('{');
        if (brace == 0)
            return null;
        var literal = brace < 0 ? value : value[..brace];
        var allowed = !literal.StartsWith("//", StringComparison.Ordinal) && (brace < 0
            ? CodeFilePath.IsMatch(literal) || CodeFileDrivePath.IsMatch(literal)
            : CodeFilePathPrefix.IsMatch(literal) || CodeFileDrivePrefix.IsMatch(literal));
        if (!allowed)
            return new(program, $"'{program} {Printable(option)} {Printable(value)}' names code the check can't read, which can transform and print secrets past redaction. {WayOut}");
        return IsInputPath(literal)
            ? new(program, $"'{program} {Printable(option)} {Printable(value)}' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}")
            : null;
    }

    // Brief T69 Task 4 (php -d, round 13): the keys php may be given from the command line, each checked in php-8.4.0's
    // php.ini-development (a size, a number, a flag, a time zone or a charset: none runs code, names a file or a callback).
    private static readonly HashSet<string> PhpDefineKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "memory_limit", "max_execution_time", "error_reporting", "display_errors", "display_startup_errors", "log_errors",
        "date.timezone", "default_charset", "precision", "serialize_precision", "html_errors", "implicit_flush",
        "output_buffering",
    };

    private static readonly Regex PhpDefineValue = new(@"^[A-Za-z0-9._/+-]*\z", RegexOptions.CultureInvariant);

    /// <summary>
    /// Brief T69 Task 4: php's <c>-d</c>/<c>--define</c> value (key, or key=value: php sets a bare key to 1). The key, the
    /// text before the first <c>=</c>, trimmed and compared ignoring case, must be in <see cref="PhpDefineKeys"/>, and the
    /// value, untrimmed, must match <c>^[A-Za-z0-9._/+-]*$</c> (php_ini_builder_define copies it into INI text, where a
    /// line break starts a new directive). A key holding a placeholder is judged after substitution.
    /// </summary>
    private static BlockedInvocation? PhpDefineRefusal(string program, string value)
    {
        var eq = value.IndexOf('=');
        var key = eq < 0 ? value : value[..eq];
        if (key.Contains('{'))
            return null;
        if (PhpDefineKeys.Contains(key.Trim()) && (eq < 0 || PhpDefineValue.IsMatch(value[(eq + 1)..])))
            return null;
        return new(program, $"'{program} -d {Printable(key)}' sets a php setting tswap doesn't allow from the command line: put it in a php.ini of your own (php -c) or in a script. {WayOut}");
    }

    private static readonly Regex PerlModuleValue = new(@"^-?[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z0-9_]+)*(=.*)?\z", RegexOptions.CultureInvariant);
    private static readonly Regex PerlModulePrefix =
        new(@"^(-?([A-Za-z_][A-Za-z0-9_]*(::[A-Za-z0-9_]+)*(::?)?)?|-?[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z0-9_]+)*=.*)\z", RegexOptions.CultureInvariant);

    /// <summary>
    /// Brief T69 Task 4: perl's <c>-M</c>/<c>-m</c> value is a module name, then nothing or <c>=args</c> (perl quotes the
    /// args, perl.c:2228-2231); anything else is code (perlrun: "You can use quotes to add extra code after the module
    /// name"). With a placeholder only the literal part before it is judged, as a prefix of that form, and an empty
    /// literal part is judged after substitution. <c>-M'Module qw(args)'</c> is refused: an accepted over-refusal.
    /// </summary>
    private static BlockedInvocation? PerlModuleRefusal(string program, string shown, string value)
    {
        var brace = value.IndexOf('{');
        if (brace == 0)
            return null;
        var allowed = brace < 0 ? PerlModuleValue.IsMatch(value) : PerlModulePrefix.IsMatch(value[..brace]);
        return allowed ? null : new(program, InlineReason(program, Printable(shown)));
    }

    /// <summary>
    /// Brief T69 Task 4: python's <c>-m</c> module (<paramref name="module"/>, null when missing): refused when its top-level
    /// name (up to the first <c>.</c>) is in <see cref="PythonStdlibModules"/> and not in
    /// <see cref="PythonModuleAllowList"/>. Any other module is third-party, code from files as a script is. A module
    /// holding a placeholder is judged after substitution.
    /// </summary>
    private static BlockedInvocation? PythonModuleRefusal(string program, string option, string? module)
    {
        if (module is null || module.Contains('{'))
            return null;
        var top = module.Split('.')[0];
        return PythonStdlibModules.Contains(top) && !PythonModuleAllowList.Contains(top)
            ? new(program, $"'{program} {option}{Printable(module)}' runs a standard-library module that can run code from its arguments or stdin, which can transform and print secrets past redaction. {WayOut}")
            : null;
    }

    /// <summary>
    /// Brief T69 Task 4: python's <c>-X presite=&lt;value&gt;</c> (CPython f9704bed pylifecycle.c:1292-1350, run at :1471
    /// before the script): the module is imported, and with <c>module:func</c> the function is called, so a <c>:</c> is
    /// refused as inline code and the module goes through <see cref="PythonModuleRefusal"/>. The scan goes on after it.
    /// </summary>
    private static BlockedInvocation? PythonPresiteRefusal(string program, string value)
    {
        const string presite = "presite=";
        if (!value.StartsWith(presite, StringComparison.Ordinal))
            return null;
        var module = value[presite.Length..];
        if (module.Contains('{'))
            return null;
        if (module.Contains(':'))
            return new(program, InlineReason(program, $"-X {Printable(value)}"));
        return PythonModuleRefusal(program, "-X presite=", module);
    }

    /// <summary>
    /// Brief T69 Task 4: R's command line (wch/r-source 36ee6ce05446, src/unix/system.c). R takes its script only from
    /// <c>-f FILE</c> or <c>--file=FILE</c> (checked as a script: the code-file allow-list and stdin); a plain word is not a
    /// script, so with no script R reads stdin. <c>-e</c> is inline code, and <c>--interactive</c> anywhere before
    /// <c>--args</c> is refused (before the script it stops R's option loop and R reads stdin, :451-453). Nothing after
    /// <c>--args</c> is R's. Any other option must be in <see cref="RFlags"/> or <see cref="RValuedLong"/> (#491).
    /// </summary>
    private static BlockedInvocation? CheckR(string program, List<string> args)
    {
        var script = false;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg == "--args")
                break;
            if (IsInputPath(arg))
                return new(program, $"'{program} {arg}' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}");
            if (arg == "--interactive")
                return new(program, $"'{program} --interactive' reads code from stdin, which can transform and print secrets past redaction. {WayOut}");
            if (arg == "-e")
                return new(program, InlineReason(program, arg));
            var value = arg == "-f" ? (++i < args.Count ? args[i] : "")
                : arg.StartsWith("--file=", StringComparison.Ordinal) ? arg["--file=".Length..] : null;
            if (value is null)
            {
                // #491: the start script splits a word at white space, and any other option must be a known one. A word holding a
                // placeholder is judged after substitution.
                if (arg.Contains('{'))
                    continue;
                if (arg.Length == 0)
                    return new(program, EmptyScriptReason(program)); // the start script stops reading its options there
                if (arg.Any(char.IsWhiteSpace))
                    return RSplits(program, arg);
                if (arg == "CMD") // the start script hands over to Rcmd, which runs any program the next word names
                    return new(program, $"'{program} CMD' runs the program the next word names, which tswap doesn't check. Run that program directly. {WayOut}");
                if (!arg.StartsWith('-') || arg is "-q" or "-s" or "-h" || RFlags.Contains(arg))
                    continue;
                var name = arg.Split('=', 2)[0];
                if (arg != "-g" && !RValuedLong.Contains(name))
                    return ROptionRefusal(program, arg);
                var optionValue = name != arg ? arg[(name.Length + 1)..] : ++i < args.Count ? args[i] : "";
                if (!optionValue.Contains('{') && !RValue.IsMatch(optionValue))
                    return RValueRefusal(program, name);
                continue;
            }
            if (IsInputPath(value) || value.Trim().Length == 0)
                return new(program, $"'{program} {Printable(arg)} {Printable(value)}' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}");
            if (CodeFileRefusal(program, arg.StartsWith("--", StringComparison.Ordinal) ? "--file" : "-f", value) is { } refused)
                return refused;
            script = true;
        }
        return script ? null
            : new(program, $"'{program}' with no script file reads code from stdin, which can transform and print secrets past redaction. {WayOut}");
    }

    /// <summary>
    /// Brief T69 Task 4: tclsh and wish take their script from the first word only when it doesn't start with <c>-</c>, or
    /// from the third after exactly <c>-encoding NAME</c> when it doesn't start with <c>-</c> (tclMain.c:332-333,
    /// tkMain.c:256-257); any other first word starting with <c>-</c> (wish's Tk options included) means no script, and the
    /// interactive loop reads stdin. A first or third word holding a placeholder is judged after substitution.
    /// </summary>
    private static BlockedInvocation? CheckTcl(string program, List<string> args)
    {
        if (args.Count == 0)
            return new(program, $"'{program}' with no script file reads code from stdin, which can transform and print secrets past redaction. {WayOut}");
        var first = args[0];
        if (first.Contains('{'))
            return null;
        var script = first;
        if (first.StartsWith('-'))
        {
            if (first == "-encoding" && args.Count >= 3 && args[2].Contains('{'))
                return null;
            if (first != "-encoding" || args.Count < 3 || args[2].StartsWith('-'))
                return new(program, $"'{program} {Printable(first)}' runs no script and reads code from stdin, which can transform and print secrets past redaction. {WayOut}");
            script = args[2];
        }
        return IsInputPath(script)
            ? new(program, $"'{program} {script}' reads code from stdin or the terminal, which can transform and print secrets past redaction. {WayOut}")
            : null;
    }

    /// <summary>Brief T69 Task 4 (C1): whether the option word <paramref name="word"/> of the interpreter
    /// <paramref name="interpreter"/> takes the next word as its value: a valued long option without <c>=</c>, or a short
    /// cluster ending in a <c>Valued</c> or <c>NextWordLetters</c> letter. The broker's script probe never takes such a
    /// value for the script.</summary>
    internal static bool TakesSeparateValue(string interpreter, string word)
    {
        var name = ProgramName(interpreter);
        var syntax = PythonName.IsMatch(name) ? PythonSyntax : Interpreters.GetValueOrDefault(name);
        if (syntax is null)
            return false;
        if (word.StartsWith("--", StringComparison.Ordinal))
            return !word.Contains('=') && syntax.ValuedLong.Contains(word, StringComparer.Ordinal);
        if (word.Length < 2 || !(word[0] == '-' || (syntax.Plus && word[0] == '+')))
            return false;
        return syntax.Valued.Contains(word[^1]) || syntax.NextWordLetters.Contains(word[^1]);
    }

    // Brief T69 Task 3: an -o value or zsh --name naming the stdin option (zsh's shinstdin and its alias stdin, mksh's
    // and dash's stdin): ASCII lower case, '_' and '-' removed.
    private static bool IsStdinOptionName(string name)
    {
        var normal = string.Concat(name.Where(c => c is not ('_' or '-')).Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c));
        return normal is "stdin" or "shinstdin";
    }

    private static BlockedInvocation StdinOptionRefusal(string program, string words) =>
        new(program, $"'{program} {Printable(words)}' reads code from stdin, which can transform and print secrets past redaction. {WayOut}");

    private static string InlineReason(string program, string flag) =>
        $"'{program} {flag}' runs inline code, which can transform and print secrets past redaction. {WayOut}";

    private static bool IsCheckedProgram(string name) =>
        BlockedCommands.Contains(name) || PythonName.IsMatch(name) || Interpreters.ContainsKey(name)
        || CodeRunners.Contains(name) || AwkNames.Contains(name) || Wrappers.Contains(name) || ShellAsUser.Contains(name)
        || name.Equals("find", StringComparison.OrdinalIgnoreCase) || name.Equals("ssh", StringComparison.OrdinalIgnoreCase)
        || name.Equals("deno", StringComparison.OrdinalIgnoreCase) || name.Equals("cmd", StringComparison.OrdinalIgnoreCase)
        || name.Equals("pwsh", StringComparison.OrdinalIgnoreCase) || name.Equals("powershell", StringComparison.OrdinalIgnoreCase);

    // Basename without a Windows executable extension: /bin/sh → sh, cmd.exe → cmd.
    /// <summary>
    /// Brief T47 (A4), review fix F12: the last component of <paramref name="path"/> as Windows names the file it
    /// starts: a drive prefix (<c>C:</c>) dropped, either separator, a <c>:stream</c> suffix dropped (F15: only after
    /// a name ending in .exe, .cmd, .bat or .com, or a head Windows trimmed (F23)), and trailing dots
    /// and spaces dropped (<c>pwsh.exe.</c>, <c>pwsh.exe </c>, <c>pwsh.exe::$DATA</c> are <c>pwsh.exe</c>). Before all that,
    /// double quotes and leading white space (#559, review): Windows starts <c>"cmd.exe"</c> and <c>"cm"d.exe</c> too. Shared by
    /// <see cref="IsBatchTarget"/> and <see cref="ProgramName"/>, on every OS (fail closed).
    /// </summary>
    private static string WindowsFileName(string path)
    {
        path = path.Replace("\"", "", StringComparison.Ordinal).TrimStart();
        var name = path.Length >= 2 && path[1] == ':' && char.IsAsciiLetter(path[0]) ? path[2..] : path;
        name = name.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        // Review fix F15: a ':stream' suffix only on a name that is a program file before its first ':', so an image
        // tag (python:3.12, node:20) keeps its ':' and is not read as the interpreter. F17: that head is tested as
        // Windows names it, trailing dots and spaces dropped (x.cmd.:s, pwsh.exe ::$DATA).
        // F23: also when Windows had to trim the head, extension or not (cmd.:s, pwsh.:s); an untrimmed head without
        // a program extension keeps its ':' (python:3.12, node:20, cmd:x).
        if (name.IndexOf(':') is var colon and >= 0 && name[..colon] is var raw && raw.TrimEnd('.', ' ') is var head
            && (HasProgramExtension(head) || head != raw))
            name = head;
        return name.TrimEnd('.', ' ');
    }

    private static bool HasProgramExtension(string name) =>
        name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase)
        || name.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".com", StringComparison.OrdinalIgnoreCase);

    private static string ProgramName(string path)
    {
        var name = WindowsFileName(path);
        foreach (var ext in new[] { ".exe", ".cmd", ".bat", ".com" })
            if (name.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return name[..^ext.Length];
        return name;
    }

    /// <summary>
    /// Whether the command's words hold a pipe or an output redirection: any <c>></c>, and any <c>|</c> except one that
    /// is only part of an argument (#559, owner decision 2026-12-10: <c>^(data|stringData)$</c>), which no shell sees.
    /// <para><c>run</c> starts the program with these words, so a <c>|</c> pipes only where the program hands an argument
    /// to a shell. So it passes only in an argument that has no white space, control character or token, neither starts nor ends with a
    /// <c>|</c>, and has no <c>||</c> or <c>|&amp;</c>; never in the program's own word, and never where a word names a
    /// batch file or cmd (<see cref="IsBatchTarget"/>), whose arguments cmd.exe parses again.</para>
    /// </summary>
    public static bool HasPipeOrRedirect(IReadOnlyList<string> argv)
    {
        var batch = argv.Any(a => a.Contains('|')) && BatchTargets(argv).Any();
        return argv.Where((a, i) => a.Contains('>') || (a.Contains('|') && (batch || i == 0 || !IsPlainAlternation(a)))).Any();
    }

    /// <summary>
    /// #559 (review): the check of <see cref="HasPipeOrRedirect"/> that only the command after substitution can answer:
    /// whether a token's value named a batch file or cmd (<paramref name="argv"/>), whose arguments cmd.exe parses again,
    /// while a <c>|</c> stands in the command as it was written (<paramref name="template"/>). A <c>|</c> in a value is
    /// <see cref="BatchArgumentRefusal"/>'s.
    /// </summary>
    public static bool HasPipeToABatchFile(IReadOnlyList<string> template, IReadOnlyList<string> argv) =>
        template.Any(a => a.Contains('|')) && BatchTargets(argv).Any();

    /// <summary>See <see cref="HasPipeOrRedirect"/>: whether every <c>|</c> of <paramref name="argument"/> is only part of it.</summary>
    private static bool IsPlainAlternation(string argument) =>
        argument[0] != '|' && argument[^1] != '|'
        && !argument.Contains("||", StringComparison.Ordinal) && !argument.Contains("|&", StringComparison.Ordinal)
        && !argument.Contains("{{", StringComparison.Ordinal) && !argument.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));

    /// <summary>
    /// Substitute tokens in each argument with raw secret values.
    /// Values are not shell-quoted because the program is executed directly via
    /// execvp/Process — the OS passes each element as a literal string to the child
    /// process without any shell interpretation.
    ///
    /// <para><b>Shell-target warning:</b> inline shell code (<c>sh -c</c>) is refused by
    /// <see cref="GetBlockedInvocation"/> since #105, but a script given a secret as an
    /// argument can still pass it on to a shell, and the shell will interpret
    /// metacharacters in the substituted value (<c>$(…)</c>, backticks, <c>;</c>,
    /// newlines, redirects, etc.) as shell syntax. This differs from the previous
    /// behaviour where values were single-quote-escaped before being passed to
    /// <c>bash -c</c>. Callers that embed secrets inside shell scripts must ensure
    /// the secret values are intended to be executed as shell code, or must apply
    /// their own POSIX quoting before passing the argument to this method.</para>
    ///
    /// <para>Values containing NUL (<c>\0</c>) are rejected: native APIs treat NUL
    /// as a string terminator and would silently truncate the argument.</para>
    /// </summary>
    public static string[] SubstituteTokensInArgs(string[] args, Dictionary<string, string> secretValues)
    {
        // Reject null and NUL-containing values before substitution.
        // Null can occur if the secrets DB was tampered/corrupted (System.Text.Json can
        // populate null for non-nullable string properties). NUL bytes are silently truncated
        // by native APIs (execvp, CreateProcess), potentially altering the executed command.
        foreach (var (token, value) in secretValues)
            if (value is null || value.Contains('\0'))
                throw new Exception(
                    $"Secret '{token}' has a null or NUL-containing value, which cannot be " +
                    "passed as a process argument. Re-ingest the secret with a valid value.");

        // The one substitution pass run uses (name tokens only here).
        return SubstituteAllTokensInArgs(args, secretValues, new Dictionary<string, string>());
    }

    /// <summary>
    /// Sanitise a command by replacing all tokens (file tokens too) with ********.
    /// </summary>
    public static string SanitizeCommand(string command)
    {
        return FileTokenRegex.Replace(TokenRegex.Replace(command, "********"), "********");
    }
}
