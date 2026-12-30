using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using RedactingPty;
using TswapCore;
using TswapCore.Fingerprints;
using TswapCore.Totp;

namespace TswapCli.Commands;

public sealed partial class RunCommand : ICliCommand
{
    public string Name => "run";
    public string HelpUsage => Usage;
    public string Description => "Execute with {{token}} and {{@file}} substitution; --env sets a secret in the command's environment instead of its arguments";
    public bool RequiresSudo => false;

    /// <summary>
    /// The usage: the help's, and the bare-<c>run</c> error's, also when the <c>--env</c> options are followed
    /// by no command (brief T26 round 2: one usage, so the error matches the option just typed).
    /// </summary>
    private const string Usage = "run [--env NAME={{name}}]... [--] <cmd> [args...]";

    /// <summary>The broker's cap on a template's env entries, also <c>run</c>'s on <c>--env</c> pairs.</summary>
    private const int MaxEnvPairs = 64;

    /// <summary>
    /// Brief T26: the arguments the registry's <c>--help</c> and <c>-v</c> scans look at: the value after a
    /// separate <c>--env</c> is skipped (there the <c>--env</c> shape refusal wins), and <c>--</c> ends them.
    /// </summary>
    public static string[] LeadingOptions(string[] args)
    {
        List<string> leading = [];
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--")
                break;
            if (args[i] == "--env")
            {
                i++;
                continue;
            }
            leading.Add(args[i]);
        }
        return [.. leading];
    }

    /// <summary>One <c>--env NAME={{token}}</c> pair: the variable's name and its one token.</summary>
    private sealed record EnvPair(string Name, string Token);

    public int Execute(CommandContext ctx, string[] args)
    {
        var (envPairs, commandArgs) = ParseOptions(args);
        if (commandArgs is [])
            throw new UsageException($"{ctx.Prefix} {Usage}");

        // Join for scanning only — NOT used for execution. Executing via shell would require
        // re-quoting and would destroy the argument structure the caller's shell already
        // parsed correctly (issue #75).
        var commandJoined = string.Join(" ", commandArgs);

        // Issue #251: a malformed {{@file}} token is refused first, before the "no tokens" check, also
        // next to valid {{name}} tokens. Per argument: a token split across arguments is never closed.
        foreach (var arg in commandArgs)
            Validation.ValidateFileTokens(arg);

        // Find {{tokens}} (an unknown '{{name:suffix}}' is an error, never literal text) and {{@file}} tokens.
        Validation.ThrowIfUnknownTokenSuffix(commandJoined);
        // #311 (owner decision A): fields never reach a command; a dotted token is refused before unlock.
        Validation.ThrowIfFieldOrMalformedToken(commandJoined);
        var tokens = Validation.ExtractTokens(commandJoined);
        var fileTokens = commandArgs.SelectMany(Validation.ExtractFileTokens).Distinct(StringComparer.Ordinal).ToList();

        // Brief T26: the tokens of the --env values count as run's tokens; each is resolved once, with the others.
        var envTokens = envPairs.Select(p => p.Token).Distinct(StringComparer.Ordinal).ToList();
        var allTokens = tokens.Union(envTokens, StringComparer.Ordinal).ToList();

        // Brief T35 (#348.1): arguments PowerShell stripped a pair of braces from (shape only, nothing opened).
        var braced = BracedTokens(commandArgs);
        // Brief T43 (#348): tokens PowerShell passed on as a script block (-encodedCommand <Base64>), shape only too.
        var encoded = EncodedTokens(commandArgs);
        if (allTokens.Count == 0 && fileTokens.Count == 0)
            throw new TswapException(NoTokensText + string.Concat(braced.Select(arg => "\n" + BracesHint(arg))) +
                                     string.Concat(encoded.Select(t => "\n" + EncodedHint(t))));

        // Block obvious attempts to exfiltrate secrets via run: the blocklist, and shells or
        // interpreters given inline code (#105). Pre-substitution check catches them in the template.
        var windows = ctx.Os == OSPlatform.Windows;
        ThrowIfBlocked(Validation.GetBlockedInvocation(commandArgs), windows);
        // Issue #251: with a {{@file}} token, no word of the command may print, encode or copy files,
        // or be a shell or interpreter, and the file is never the program.
        if (fileTokens.Count > 0)
            ThrowIfBlocked(Validation.GetFileTokenRefusal(commandArgs), windows);
        // Brief T64 (#411): a bash that may be WSL's launcher (it parses its command line again with bash -c), after the
        // refusals above so they keep their precedence, and before unlock, so no key is asked for.
        var msysProbe = windows ? ctx.MsysProbe() : null;
        ThrowIfBlocked(Validation.BashLauncherRefusal(commandArgs, windows, msysProbe), windows);

        // Block shell output redirection in the command template (secrets could be written
        // to readable files). Note: this check runs before token substitution. Secret values
        // that contain '|' or '>' are safe when exec'd directly because no shell interprets
        // them; only the command template itself is scanned here. A '|' that is only part of an argument passes (#559).
        if (Validation.HasPipeOrRedirect(commandArgs))
            throw new TswapException(
                "Pipes and output redirection are not allowed in 'run' commands.\n" +
                "Secrets could be captured to files or piped to other programs.\n" +
                "(A '|' inside one argument, as in 'a|b', is allowed if the argument holds no space, token, '||' or '|&', " +
                "doesn't start or end with the '|', and the command names no batch file or cmd.)\n" +
                RetrieveSecretLine(windows));

        var filesEnv = fileTokens.Count > 0 ? ctx.FilledFilesEnvironment ?? FilledFilesEnvironment.FromSystem() : null;
        // Root never creates a secret file in a user's folder (Windows: an elevated tswap is allowed;
        // the per-user temp folder and the ACL keep the copy private).
        if (filesEnv is not null && !OperatingSystem.IsWindows() && filesEnv.EffectiveUid() == 0)
            throw new TswapException(
                $"'{ctx.Prefix} run' with a {{{{@file}}}} token doesn't run as root: run it as your own user, without sudo.");

        // Brief T35 (A17): after every refusal made before the vault opens, before any verbose line. Warn, not refuse:
        // the argument may be meant literally.
        foreach (var arg in braced)
            ctx.Console.Error.WriteLine(BracesWarning(arg));
        foreach (var t in encoded)
            ctx.Console.Error.WriteLine(EncodedWarning(t));

        if (ctx.Verbose)
        {
            ctx.Console.Out.WriteLine($"Found tokens: {string.Join(", ", allTokens)}");
            if (fileTokens.Count > 0)
                ctx.Console.Out.WriteLine($"Found files: {string.Join(", ", fileTokens.Select(Validation.Printable))}"); // #474: printable only
            // The names only, never the values.
            if (envPairs.Count > 0)
                ctx.Console.Out.WriteLine($"Environment: {string.Join(", ", envPairs.Select(p => p.Name))}");
        }

        // Unlock. Brief T16-S3: only the value versions run substitutes are decrypted (its tokens and
        // the markers of its files, each once); every record's metadata is read without decrypting a
        // value, which also warns, naming the file, about a record nobody named that can't be read.
        var config = ctx.Storage.LoadConfig();
        var key = ctx.Unlock(config);
        using var view = ctx.OpenVault(key);
        // Brief T61 (Stop 2 ruling): run's lookup load reports no rollback; an open of {{x}} does.
        var metadata = view.LoadAll(FormatTwoRecords.Skip, quietRollbacks: true);
        // Brief T58 (#374): what the child is given (codes for otpauth records), one clock reading for the command.
        var values = new CommandValues(view, ctx.Time.GetUtcNow(), ctx.Prefix, windows)
        {
            // Brief T60 (#312), Task 4: every secret a token, --env value or {{@file}} marker names.
            Using = n => ConflictWarnings.ForSecret(ctx, view.Record(n)),
        };
        // Every other fingerprinted value version of the vault is masked too (the matcher), and what
        // can't be is said before the child starts and again after it exits.
        RunCoverage.Warn(ctx.Console.Error, ctx.Prefix, metadata);

        // The format 2 line comes after the child's output, and also when run fails after it opened the
        // vault (as the other commands that decrypt values do), before the error.
        try
        {
            // Resolve every token first: a missing secret, a missing previous value or an unreadable record
            // (named by its hashed file) refuses before anything is written or started.
            // A token is a name, 'name:previous', 'name:totp' or 'name:discarded' (brief T58: an otpauth record gives its
            // code; brief T60: the value a merge set aside).
            Dictionary<string, string> resolved = [];
            foreach (var token in allTokens)
            {
                resolved[token] = values.ResolveToken(token);
                // Warn about a burned value (current or previous), as apply does.
                if (values.IsBurnedToken(token))
                    ctx.Console.Error.WriteLine($"Warning: '{token}' is a burned value — using it anyway; " +
                        $"{values.BurnedAdvice(token) ?? "rotate it after use"}.");
            }

            // Brief T26: the child's environment, kept apart from the argv tokens' values: an env value is
            // never in argv, so it never goes to the substitution, the word checks after it or NameCulprit.
            Dictionary<string, string> environment = new(StringComparer.Ordinal);
            foreach (var (name, token) in envPairs)
            {
                var value = resolved[token];
                if (value is null || value.Contains('\0'))
                    throw new TswapException(
                        $"Secret '{token}' has a null or NUL-containing value, which can't be set in a process's environment ('--env {name}'). " +
                        "Re-ingest the secret with a valid value.");
                environment[name] = value;
            }
            var secretValues = tokens.ToDictionary(token => token, token => resolved[token]);

            // Redact every form of every value: raw, and its base64/base64url (and \r\n) variants. An --env
            // value is masked exactly like a {{name}} in argv. Brief T30 (#314): every form of a short value
            // (under Validation.ShortValueLength) goes to the matcher, which masks it only where it stands as a
            // whole word or number; a long value's forms are masked anywhere, as RedactingPty replacements.
            Dictionary<string, string> redactions = new(StringComparer.Ordinal);
            Dictionary<string, string> shortForms = new(StringComparer.Ordinal);
            // Brief T60 (#312, MiMo r15 M5): the first token in resolved order labels a shared form, except that a value a merge
            // set aside never keeps a form another token also gives (the masking index's rule): {{x:discarded}} before {{y}}
            // with one shared value still masks as [REDACTED: y].
            HashSet<string> usedTokens = new(StringComparer.Ordinal);
            void Redact(string name, string raw, IEnumerable<string> written)
            {
                usedTokens.Add(name);
                var target = !string.IsNullOrEmpty(raw) && Validation.IsShortValue(raw) ? shortForms : redactions;
                foreach (var form in written.Prepend(raw))
                    foreach (var variant in Redaction.Variants(form))
                        Label(target, variant, $"[REDACTED: {name}]");
            }
            // Brief T58: a token that gave a code also masks its stored forms (the URI, the secret text, the seed's
            // spellings), each routed by its own length: all are long, so they are masked anywhere.
            foreach (var (token, value) in resolved)
            {
                Redact(token, value, []);
                foreach (var form in values.StoredForms(token))
                    Redact(token, form, []);
            }

            // Issue #251: every file is resolved and filled in memory before anything is written; a
            // missing or unreadable file, one without markers or a marker naming a missing secret refuses
            // here, before any folder exists or any child starts.
            List<(string Token, string Source, string Filled)> filled = [];
            if (filesEnv is not null)
            {
                Dictionary<string, string> bySource = new(FilledFiles.SourcePathComparer);
                foreach (var token in fileTokens)
                {
                    var source = FullSourcePath(token, filesEnv.CurrentDirectory);
                    if (!bySource.TryGetValue(source, out var content))
                    {
                        var file = ReadSource(token, source);
                        var (text, applied) = Apply.ApplySecretsReporting(file.Text, values, ctx.Console.Error, source);
                        foreach (var (name, raw, written) in applied)
                        {
                            Redact(name, raw, written);
                            foreach (var form in values.StoredForms(name))
                                Redact(name, form, []);
                        }
                        bySource[source] = content = file.Bom + text;
                    }
                    filled.Add((token, source, content));
                }
            }

            // The same word check on what the {{name}} tokens expand to (file tokens still as
            // typed), before anything is written: a secret whose value is 'base64' can't be the printer. The
            // refusal names the token, never the word, which came from its value. All tokens
            // substituted at once decide (a word can come from two: {{a}}{{b}}, or {{w}} {{p}} as wrapper and
            // program); one token at a time only picks the one to name, else every token is named.
            if (filesEnv is not null && secretValues.Count > 0
                && Validation.GetFileTokenRefusal(Validation.SubstituteAllTokensInArgs(commandArgs, secretValues, new Dictionary<string, string>())) is not null)
            {
                var named = NameCulprit(commandArgs, secretValues, new Dictionary<string, string>(),
                    argv => Validation.GetFileTokenRefusal(argv) is not null, "is", "together make");
                throw new TswapException(
                    $"With a {{{{@file}}}} token, {named} a program or word that prints, " +
                    "encodes or copies files, or a shell or interpreter, which would expose the filled copy. " +
                    "Pass that secret another way, or run the command without the {{@file}} token.");
            }

            FilledFiles? files = null;
            FingerprintKeys? fingerprintKeys = null;
            RunOutputMatcher? matcher = null;
            var childStarted = false;
            try
            {
                Dictionary<string, string> filePaths = new(StringComparer.Ordinal);
                if (filesEnv is not null)
                {
                    files = new FilledFiles(filesEnv); // signal handlers first, then the folder
                    files.SweepStale();
                    foreach (var (token, source, content) in filled)
                        filePaths[token] = files.Add(source, content);
                }

                // Substitute tokens — raw values, no shell quoting (we exec directly, no shell wrapper) —
                // and the filled copies' paths, in one pass: substituted text is never scanned again.
                var argv = Validation.SubstituteAllTokensInArgs(commandArgs, secretValues, filePaths);

                // Re-check after substitution: a token in the program or option position (e.g.
                // `run {{cmd}} arg` where {{cmd}} expands to `echo`, or `run sh {{opt}} ...` expanding
                // to `-c`) would bypass the pre-substitution check above.
                // The word refused here came from a secret's value, so the refusal names the token.
                // Brief T64: the bash launcher check too; the message stays the generic one (review F5).
                if ((Validation.GetBlockedInvocation(argv) ?? Validation.BashLauncherRefusal(argv, windows, msysProbe)) is { } blocked)
                {
                    if (secretValues.Count == 0)
                        ThrowIfBlocked(blocked, windows);
                    var named = NameCulprit(commandArgs, secretValues, filePaths,
                        a => Validation.GetBlockedInvocation(a) is not null || Validation.BashLauncherRefusal(a, windows, msysProbe) is not null,
                        "makes", "together make");
                    throw new TswapException(
                        $"After substitution, {named} this a command 'run' refuses, which could expose secret values: " +
                        "a program that prints its arguments or environment, or a shell or interpreter given inline code " +
                        "or code from stdin, which can print them past redaction. The refusal doesn't repeat the word, " +
                        "which came from a secret's value.\n" +
                        ViewSecretLine(windows));
                }

                // #559 (review): the check for pipes ran on the command as written, before a value could name a batch file.
                if (Validation.HasPipeToABatchFile(commandArgs, argv))
                {
                    // A filled copy keeps its file's ending, so {{@deploy.cmd}} names a batch file with no secret's value in it.
                    if (Validation.HasPipeToABatchFile(commandArgs, Validation.SubstituteAllTokensInArgs(commandArgs, new Dictionary<string, string>(), filePaths)))
                        throw new TswapException(
                            "The filled copy of a {{@file}} is a batch file in a command with a '|' in an argument: cmd.exe would read it as a pipe. " +
                            "Leave the '|' out, or put it in the batch file.");
                    throw new TswapException(
                        $"After substitution, {NameCulprit(commandArgs, secretValues, filePaths, a => Validation.HasPipeToABatchFile(commandArgs, a), "names", "together name")} " +
                        "a batch file or cmd in a command with a '|' in an argument: cmd.exe would read it as a pipe. " +
                        "The refusal doesn't repeat the name, which came from a secret's value.\n" +
                        ViewSecretLine(windows));
                }

                // Brief T47: batch files re-parse arguments. cmd.exe parses a batch file's command line by its own
                // rules, so on Windows no substituted value or filled copy's path holding a character it interprets
                // goes to a batch file (or cmd) named anywhere in the command (review fix F11); --env values never reach
                // the command line.
                // The given name is checked: neither start path resolves PATHEXT (Validation.BatchArgumentRefusal's
                // remarks); if one ever does, resolve the name the same way here first, or this fails open.
                if (windows && Validation.BatchArgumentRefusal(argv,
                        Validation.SubstitutedTokens(commandArgs, secretValues, filePaths)) is { } batchRefusal)
                    throw new TswapException(batchRefusal);

                // Brief T55 (#402): an MSYS2 program (Git Bash) parses its command line by MSYS2's rules, not the C
                // runtime's that RedactingPty quotes for: it starts by its resolved path (what was detected is what
                // starts) with the arguments quoted for MSYS2, or run refuses what that quoting can't pass exactly.
                // The child's environment is the --env pairs, then tswap's own (names ignoring case, as on Windows).
                var childArgv = argv;
                string? windowsArguments = null;
                if (msysProbe is { } probe
                    && MsysTarget.Resolve(argv[0], probe) is { } program && MsysTarget.IsMsys2(program, probe))
                {
                    string? ChildVariable(string name) =>
                        environment.Where(kv => kv.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(kv => kv.Value).FirstOrDefault()
                        ?? probe.GetVariable(name);
                    if (MsysTarget.Refusal(argv[1..], Validation.SubstitutedTokens(commandArgs, secretValues, filePaths), ChildVariable) is { } msysRefusal)
                        throw new TswapException(msysRefusal);
                    childArgv = [program];
                    windowsArguments = MsysTarget.QuoteArguments(argv[1..]);
                }

                // Show the sanitised command
                if (ctx.Verbose)
                {
                    var sanitised = string.Join(" ", commandArgs.Select(Validation.SanitizeCommand));
                    ctx.Console.Out.WriteLine($"\nExecuting: {sanitised}");
                    ctx.Console.Out.WriteLine();
                }

                // Execute command via PTY so child processes see a real terminal — enabling colour
                // output, progress bars, and interactive prompts (kubectl exec, helm install, etc.).
                // PTY output is still intercepted and redacted before reaching our terminal.
                // Longest value first so a shorter secret sharing a prefix never clobbers a longer one.
                // A text that is also a long value's form is masked anywhere, with that value's label (brief T30).
                foreach (var text in redactions.Keys.ToList())
                {
                    if (shortForms.Remove(text, out var shortLabel))
                        Label(redactions, text, shortLabel);
                }
                var replacements = redactions
                    .OrderByDescending(kv => kv.Key.Length)
                    .Select(kv => new StreamReplacement(kv.Key, kv.Value))
                    .ToList();

                // Always with the matcher (an empty index holds nothing and matches nothing), so run has one
                // resolution path; output held back for a possible multi-line secret is released when the
                // child waits for terminal input.
                fingerprintKeys = FingerprintKeys.Derive(key);
                // Brief T60 (#312): a value a merge set aside that run used and that has no fingerprint set is masked from
                // the set computed from its value (nothing is written).
                var keys = fingerprintKeys;
                var computed = usedTokens
                    .Select(token => (Name: token, Set: view.ComputedSet(token, keys)))
                    .Where(c => c.Set is not null)
                    .Select(c => (c.Name, false, c.Set!))
                    .ToList();
                // Brief T77 (#528): the same matcher, plus its decoded views (JSON and YAML escapes) matched by a copy of it
                // and by the long forms the runner gets.
                // Review r1 (GLM M2): RunOutputMatcher keeps its escape state per thread (D3) and needs that for correctness,
                // not only for time: it assumes one stream per thread. That holds on RedactingPty 1.4.0: UnixPty's one read
                // task (which also calls Release itself), WindowsPty's one read task, and FallbackPty draining each stream in
                // its own synchronous task. A runner that interleaved two streams on one thread would lose the true start
                // state; revisit this on any RedactingPty upgrade.
                matcher = RunOutputMatcher.For(FingerprintStreamMatcher.For(metadata, fingerprintKeys, shortForms, computed), replacements);
                // Brief T35 (#349): on a Windows console the child's window-title sequences are dropped too.
                var stdoutMode = ctx.StdoutConsoleMode();
                var options = new RedactionOptions
                {
                    Matchers = stdoutMode is null ? [matcher] : [matcher, new TerminalTitleMatcher()],
                    ReleaseWhenAwaitingInput = true,
                    // Brief T26: set for the child only, never in its argv; tswap's own environment is unchanged.
                    Environment = environment.Count > 0 ? environment : null,
                    WindowsArguments = windowsArguments,
                };
                var runner = ctx.PtyRunner();
                // The vault key is done: nothing from here on decrypts a value or reads a record (the coverage warning
                // and the format 2 line use what is already loaded). The view's opened records and names key go, then
                // the key itself, so that while the child runs only the substituted values, the fingerprints and the
                // fingerprint key are in memory. A refusal before this point leaves the key to CliRunner.
                view.Dispose();
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
                childStarted = true;
                // Brief T35 (#349): VT processing on tswap's console stdout while the child runs, so the classic
                // console interprets the pseudo console's sequences; the old mode is back before the warning below.
                using (stdoutMode is null ? null : WindowsVirtualTerminal.AroundChild(stdoutMode))
                {
                    return files is null
                        ? runner.Run(childArgv, replacements, options)
                        : files.RunChild(() => runner.Run(childArgv, replacements, options));
                }
            }
            finally
            {
                files?.Dispose();
                // After the child's output, also when its redaction failed: the coverage warning again
                // (then, in the outer finally, the format 2 line).
                if (childStarted)
                    RunCoverage.Warn(ctx.Console.Error, ctx.Prefix, metadata);
                matcher?.Dispose();
                fingerprintKeys?.Dispose();
            }
        }
        finally
        {
            FingerprintTexts.WarnFormatTwo(ctx.Console.Error, ctx.Prefix, view.FormatTwoDecoded, FormatTwoUse.Substitute);
        }
    }

    /// <summary>
    /// Brief T26: the leading <c>--env NAME={{token}}</c> pairs (also <c>--env=NAME={{token}}</c>, split at the
    /// first <c>=</c>), up to an optional <c>--</c>; the first other argument starts the command. Every refusal
    /// here comes before the vault is opened.
    /// </summary>
    private static (List<EnvPair> Pairs, string[] Command) ParseOptions(string[] args)
    {
        List<EnvPair> pairs = [];
        HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
        var i = 0;
        for (; i < args.Length; i++)
        {
            string pair;
            if (args[i] == "--")
            {
                i++;
                break;
            }
            if (args[i] == "--env")
            {
                if (++i == args.Length)
                    throw NoPair();
                pair = args[i];
            }
            else if (args[i].StartsWith("--env=", StringComparison.Ordinal))
                pair = args[i]["--env=".Length..];
            else
                break;

            var equals = pair.IndexOf('=');
            if (equals < 0)
                throw NoPair();
            var (name, value) = (pair[..equals], pair[(equals + 1)..]);
            ThrowIfRefusedName(name);
            var token = EnvToken(name, value);
            if (!names.Add(name))
                throw new TswapException($"'--env' sets {name} twice (names are compared ignoring case).");
            if (names.Count > MaxEnvPairs)
                throw new TswapException($"At most {MaxEnvPairs} '--env' variables.");
            pairs.Add(new EnvPair(name, token));
        }
        return (pairs, args[i..]);
    }

    private static TswapException NoPair() =>
        new("'--env' needs NAME={{name}} after it: the variable's name, '=' and one {{name}} token.");

    /// <summary>
    /// The broker's name rules (<see cref="ChildEnvironmentRules"/>), ignoring case, plus run's own: the macOS
    /// loader's <c>DYLD_*</c> and Windows' <c>PATHEXT</c>, <c>ComSpec</c> and <c>PSModulePath</c>.
    /// </summary>
    private static void ThrowIfRefusedName(string name)
    {
        var kind = ChildEnvironmentRules.Classify(name, StringComparison.OrdinalIgnoreCase);
        if (kind == ChildEnvironmentName.Allowed)
            kind = name.StartsWith("DYLD_", StringComparison.OrdinalIgnoreCase) ? ChildEnvironmentName.Loader
                : name.Equals("PATHEXT", StringComparison.OrdinalIgnoreCase) ? ChildEnvironmentName.Baseline
                : name.Equals("ComSpec", StringComparison.OrdinalIgnoreCase) || name.Equals("PSModulePath", StringComparison.OrdinalIgnoreCase)
                    ? ChildEnvironmentName.Code
                : ChildEnvironmentName.Allowed;
        switch (kind)
        {
            case ChildEnvironmentName.BadShape:
                throw new TswapException(
                    $"'--env': '{TswapCore.Broker.BrokerPolicy.Printable(name)}' is not a valid environment variable name " +
                    "(a letter or '_', then letters, digits and '_', at most 64 characters).");
            case ChildEnvironmentName.Baseline:
                throw new TswapException(
                    $"'--env' may not set {name}: it decides which program runs, or where and how it runs. Set it in your shell if you need it.");
            case ChildEnvironmentName.Loader:
                throw new TswapException(
                    $"'--env' may not set {name}: {(name.StartsWith("DYLD_", StringComparison.OrdinalIgnoreCase) ? "DYLD_" : "LD_")}* changes how every program loads.");
            case ChildEnvironmentName.Code:
                throw new TswapException(
                    $"'--env' may not set {name}: it can make a shell, interpreter, library or tool run extra code, or load, trust or " +
                    "write files it names. Set it in your shell if it isn't a secret.");
        }
    }

    /// <summary>
    /// An --env value: exactly one <c>{{name}}</c>, <c>{{name:previous}}</c>, <c>{{name:totp}}</c> or <c>{{name:discarded}}</c>,
    /// nothing else.
    /// </summary>
    private static string EnvToken(string name, string value)
    {
        const string exactly = "the value must be exactly one {{name}}, {{name:previous}}, {{name:totp}} or {{name:discarded}} token";
        if (value.Contains("{{@", StringComparison.Ordinal))
            throw new TswapException(
                $"'--env {name}': a {{{{@file}}}} token can't be an --env value (a file path isn't a secret): put it in the command.");
        Validation.ThrowIfUnknownTokenSuffix(value);
        // #311: a field token in an --env value gets the same refusal as one in the command (before unlock).
        Validation.ThrowIfFieldOrMalformedToken(value);
        if (Validation.TokenRegex.Match(value) is { Success: true } whole && whole.Length == value.Length)
            return whole.Groups[1].Value;
        if (!value.Contains("{{", StringComparison.Ordinal))
            throw new TswapException(
                $"'--env {name}': {exactly}, not a literal. A literal isn't a secret: set it in your shell, where the child inherits it.");
        throw new TswapException($"'--env {name}': {exactly}, with nothing around it.");
    }

    // A source file's text, or a refusal naming it (never a raw IO exception).
    private static string FullSourcePath(string token, string currentDirectory)
    {
        try
        {
            return Path.GetFullPath(token, currentDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            // #474: printable ASCII only (R24). The message too: on Windows a PathTooLongException names the path.
            throw new TswapException($"'{{{{@{Validation.Printable(token)}}}}}' is not a valid path: {Validation.Printable(ex.Message)}");
        }
    }

    // #474: the token, the path and the OS's message (which names the path) are shown printable ASCII only (R24).
    private static MarkerFile ReadSource(string token, string path)
    {
        var shown = Validation.Printable(token);
        MarkerFile content;
        try
        {
            content = MarkerFile.Read(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new TswapException($"File '{shown}' ({Validation.Printable(path)}) not found.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new TswapException($"Can't read '{shown}' ({Validation.Printable(path)}): {Validation.Printable(ex.Message)}");
        }
        if (!Apply.HasMarkers(content.Text))
            throw new TswapException(
                $"'{shown}' has no '# tswap:' markers, so there is nothing to fill: pass the file to the program as it is.");
        return content;
    }

    // Names the token whose value alone makes `refused` true ("the value of {{a}} <one>"), else every
    // token: a word can come from two ({{a}}{{b}}, or {{w}} {{p}} as wrapper and program).
    private static string NameCulprit(string[] commandArgs, Dictionary<string, string> secretValues,
        IReadOnlyDictionary<string, string> filePaths, Func<string[], bool> refused, string one, string together)
    {
        var culprit = secretValues.Keys.FirstOrDefault(token => refused(Validation.SubstituteAllTokensInArgs(
            commandArgs, new Dictionary<string, string> { [token] = secretValues[token] }, filePaths)));
        return culprit is not null
            ? $"the value of {{{{{culprit}}}}} {one}"
            : $"the values of {string.Join(", ", secretValues.Keys.Select(t => $"{{{{{t}}}}}"))} {together}";
    }

    /// <summary>The refusal of a command with no token at all.</summary>
    public const string NoTokensText = "No {{tokens}} or {{@file}} tokens found in command";

    /// <summary>
    /// Brief T60 (#312): labels <paramref name="text"/> in <paramref name="map"/>: the first label stays, except that a
    /// <c>[REDACTED: x:discarded]</c> label gives way to another token's, never the reverse.
    /// </summary>
    private static void Label(Dictionary<string, string> map, string text, string label)
    {
        if (!map.TryAdd(text, label) && IsDiscardedLabel(map[text]) && !IsDiscardedLabel(label))
            map[text] = label;
    }

    private static bool IsDiscardedLabel(string label) => label.EndsWith(SecretsDb.DiscardedSuffix + "]", StringComparison.Ordinal);

    // Brief T35 (#348.1): a whole argument that is a token with one pair of braces removed, as PowerShell does to an
    // unquoted {{name}} (a script block): {name}, {name:previous}, {name:totp}, {name:discarded} (brief T60) or {@path}.
    // Never part of a longer argument.
    [GeneratedRegex(@"^\{[a-zA-Z0-9_-]{1,64}(?::previous|:totp|:discarded)?\}\z")]
    private static partial Regex BracedNameRegex { get; }

    [GeneratedRegex(@"^\{@[^{}]+\}\z")]
    private static partial Regex BracedFileRegex { get; }

    /// <summary>
    /// Brief T35: the distinct arguments, in argument order, that look like a token with one pair of braces removed.
    /// By shape only: no vault is opened to check the name.
    /// </summary>
    internal static IReadOnlyList<string> BracedTokens(IReadOnlyList<string> commandArgs) =>
        commandArgs.Where(arg => BracedNameRegex.IsMatch(arg) || BracedFileRegex.IsMatch(arg))
            .Distinct(StringComparer.Ordinal).ToList();

    /// <summary>
    /// Brief T43 (#348): a token PowerShell passed on as a script block, <c>-encodedCommand &lt;Base64&gt;</c>: the
    /// decoded body (<c>{name}</c>, <c>{name:previous}</c>, <c>{name:totp}</c> or <c>{@path}</c>) and the argument
    /// before the pair when it ends with <c>=</c> (PowerShell splits <c>--password={{db-pw}}</c> there), else null.
    /// </summary>
    internal readonly record struct EncodedToken(string Braced, string? Prefix);

    /// <summary>The last four arguments PowerShell appends when it passes a script block to a native program.</summary>
    private static readonly string[] EncodedTail = ["-inputFormat", "xml", "-outputFormat", "text"];

    /// <summary>Strict UTF-16LE: invalid bytes (a lone surrogate) throw instead of becoming U+FFFD (A2).</summary>
    private static readonly UnicodeEncoding StrictUtf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Brief T43: the distinct encoded tokens, in argument order, when the command ends with PowerShell's
    /// <c>-inputFormat xml -outputFormat text</c>. By shape only: no vault is opened to check the name.
    /// </summary>
    internal static IReadOnlyList<EncodedToken> EncodedTokens(IReadOnlyList<string> commandArgs)
    {
        var tailStart = commandArgs.Count - EncodedTail.Length;
        if (tailStart < 0 || !commandArgs.Skip(tailStart).SequenceEqual(EncodedTail, StringComparer.OrdinalIgnoreCase))
            return [];

        return Enumerable.Range(0, Math.Max(tailStart - 1, 0))
            .Where(i => string.Equals(commandArgs[i], "-encodedCommand", StringComparison.OrdinalIgnoreCase))
            .Select(i => (Index: i, Braced: DecodeScriptBlock(commandArgs[i + 1])))
            .Where(p => p.Braced is not null)
            .Select(p => new EncodedToken(p.Braced!, EncodedPrefix(commandArgs, p.Index)))
            .Distinct().ToList();
    }

    /// <summary>
    /// The argument before the pair at <paramref name="index"/> is its prefix only when it ends with '=' and the
    /// argument two before the pair is not <c>-encodedCommand</c> (ignoring case); otherwise there is no prefix.
    /// (Base64 can end with '=' too: the argument before a pair may be another pair's Base64.)
    /// </summary>
    private static string? EncodedPrefix(IReadOnlyList<string> commandArgs, int index) =>
        index > 0 && commandArgs[index - 1].EndsWith('=') &&
        !(index >= 2 && string.Equals(commandArgs[index - 2], "-encodedCommand", StringComparison.OrdinalIgnoreCase))
            ? commandArgs[index - 1]
            : null;

    /// <summary>The script block's body when it is a braced token (T35's shapes, the whole text), else null.</summary>
    private static string? DecodeScriptBlock(string base64)
    {
        var bytes = new byte[base64.Length];
        if (!Convert.TryFromBase64String(base64, bytes, out var length) || length % 2 != 0)
            return null;
        string text;
        try
        {
            text = StrictUtf16.GetString(bytes, 0, length);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
        // A file token's path may hold a line end; a command line of several lines is no single token.
        return !text.Contains('\n') && (BracedNameRegex.IsMatch(text) || BracedFileRegex.IsMatch(text)) ? text : null;
    }

    /// <summary>Brief T43: the line added to <see cref="NoTokensText"/> for each encoded token.</summary>
    internal static string EncodedHint(EncodedToken t)
    {
        var (shown, quoted) = EncodedShown(t);
        return $"PowerShell passed an unquoted token {{{shown}}} on as a script block (-encodedCommand ...). Quote it: {quoted}.";
    }

    /// <summary>Brief T43: the stderr warning for an encoded token next to real tokens (run goes on).</summary>
    internal static string EncodedWarning(EncodedToken t)
    {
        var (shown, quoted) = EncodedShown(t);
        return $"Warning: PowerShell passed an unquoted token {{{shown}}} on as a script block (-encodedCommand ...); " +
               $"it is passed on as it is. Quote it: {quoted}.";
    }

    /// <summary>The printable body and the quoted form, prefix included (echoed text is printable ASCII only).</summary>
    private static (string Shown, string Quoted) EncodedShown(EncodedToken t)
    {
        var shown = Validation.Printable(t.Braced);
        return (shown, $"'{Validation.Printable(t.Prefix ?? "")}{{{shown}}}'");
    }

    /// <summary>Brief T35: the line added to <see cref="NoTokensText"/> for each braced argument.</summary>
    internal static string BracesHint(string argument)
    {
        // A2: a {@path} can carry control characters; echoed text is printable ASCII only.
        var shown = Validation.Printable(argument);
        return $"The argument {shown} looks like the token {{{shown}}} with one pair of braces removed, as PowerShell " +
               $"does to an unquoted token. Quote it: '{{{shown}}}'.";
    }

    /// <summary>Brief T35: the stderr warning for a braced argument next to real tokens (run goes on).</summary>
    internal static string BracesWarning(string argument)
    {
        var shown = Validation.Printable(argument);
        return $"Warning: the argument {shown} looks like the token {{{shown}}} with one pair of braces removed, as " +
               $"PowerShell does to an unquoted token; it is passed on as it is. Quote it: '{{{shown}}}'.";
    }

    /// <summary>Brief T35 (#348.3): how to view a secret instead; Windows has no sudo, but an elevated prompt.</summary>
    internal static string ViewSecretLine(bool windows) => windows
        ? "Use '... get <name>' from an elevated command prompt to view a secret."
        : "Use 'sudo ... get <name>' to view a secret.";

    /// <summary>Brief T35: the pipe refusal's line, as <see cref="ViewSecretLine"/>.</summary>
    internal static string RetrieveSecretLine(bool windows) => windows
        ? "Use '... get <name>' from an elevated command prompt to retrieve a secret value."
        : "Use 'sudo ... get <name>' to retrieve a secret value.";

    /// <summary>
    /// Brief T35: a refusal's reason for this OS. <see cref="Validation.GetBlockedInvocation"/> builds most reasons
    /// with the Unix way out, appended whole (also inside find -exec and wrapper prefixes); on Windows that sentence
    /// is swapped for the PowerShell one. Some reasons carry no way out (brief T69's unknown-option reasons, the ssh
    /// remote command's), and are left as they are. This relies on the sentence being appended whole, which
    /// RunWindowsWordingTests.EveryWayOutReason_EndsWithTheWholeSentence pins.
    /// </summary>
    internal static string Reason(Validation.BlockedInvocation blocked, bool windows) =>
        windows ? blocked.Reason.Replace(Validation.WayOutFor(false), Validation.WayOutFor(true), StringComparison.Ordinal) : blocked.Reason;

    private static void ThrowIfBlocked(Validation.BlockedInvocation? blocked, bool windows)
    {
        if (blocked is not null)
            throw new TswapException($"{Reason(blocked, windows)}\n{ViewSecretLine(windows)}");
    }
}
