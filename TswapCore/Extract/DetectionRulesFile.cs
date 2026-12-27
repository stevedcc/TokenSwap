using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecretLocator;
using TswapCore.Agent;
using TswapCore.Keyring;

namespace TswapCore.Extract;

/// <summary>An entry's type, permission bits and owner, from <c>lstat</c> or <c>fstat</c>.</summary>
public sealed record RulesStat(ExtractEntryType Type, UnixFileMode Mode, uint Uid)
{
    public override string ToString() => $"RulesStat({Type}, {Convert.ToString((int)Mode, 8)}, uid {Uid})";
}

/// <summary>A rules file opened with <c>O_NOFOLLOW</c>: its descriptor's facts, and a bounded read.</summary>
public interface IRulesFile : IDisposable
{
    RulesStat Stat { get; }

    /// <summary>At most <paramref name="max"/> bytes; null when the read fails.</summary>
    byte[]? Read(int max);
}

/// <summary>D9's seam: every file system call the operator rules file's load and write make.</summary>
public interface IRulesFileSystem
{
    /// <summary><c>realpath(3)</c>, or null with the errno.</summary>
    string? RealPath(string path, out int errno);

    /// <summary><c>lstat</c>: <see cref="ExtractEntryType.Missing"/> when absent; null when it can't be checked.</summary>
    RulesStat? LStat(string path);

    /// <summary>Opens with <c>O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC</c>, or null with the errno.</summary>
    IRulesFile? OpenNoFollow(string path, out int errno);

    /// <summary>Whether this file system knows how to open without following a link here (the platform's flags).</summary>
    bool CanOpenNoFollow => true;

    /// <summary><c>mkdir</c>: 0 or the errno.</summary>
    int MakeDirectory(string path, UnixFileMode mode);

    /// <summary><c>chmod</c>: 0 or the errno.</summary>
    int Chmod(string path, UnixFileMode mode);

    /// <summary>An exclusive lock (the file made 0600 when missing), or null with <paramref name="heldElsewhere"/>.</summary>
    IDisposable? TryLock(string path, out bool heldElsewhere);

    /// <summary>The names of the files in a folder.</summary>
    IReadOnlyList<string> ListNames(string folder);

    void Delete(string path);

    /// <summary>Creates the file exclusively with mode 0600 and writes it (not yet fsynced: <see cref="FsyncFile"/>).</summary>
    void CreateExclusive(string path, byte[] bytes);

    /// <summary>Fsyncs a file's content and mode (after its chmod, so a crash can't keep the rename and lose the mode).</summary>
    void FsyncFile(string path);

    /// <summary>Renames over the target.</summary>
    void Rename(string from, string to);

    /// <summary>Fsyncs a folder, best effort (never throws).</summary>
    void FsyncFolder(string folder);
}

/// <summary>
/// D9's seam: where the operator rules file is, the file system it is read through, the platform, the owners trusted
/// (root) and the folder the trust walk stops at.
/// </summary>
public sealed record RulesLocation(string Path, IRulesFileSystem FileSystem, ProcessHardening.Platform Platform,
    IReadOnlySet<uint> TrustedOwners, string TrustRoot)
{
    public override string ToString() => $"RulesLocation({Platform})";
}

/// <summary>D11's <c>operatorRules</c> values.</summary>
public enum OperatorRulesStatus { Applied, None, Ignored, Unverified, Unsupported }

/// <summary>
/// Brief B3c (#171), D6: what a write's decision gives: <see cref="NewContent"/> null means no change and
/// <see cref="Line"/> is then the note; otherwise <see cref="Line"/> is the stdout line. ToString prints no line.
/// </summary>
public sealed record ContentChange(RulesContent? NewContent, string Line)
{
    public override string ToString() => $"ContentChange(change {NewContent is not null})";
}

/// <summary>A rules file's content after validation.</summary>
public sealed record RulesContent(
    IReadOnlyList<string> KeyWords, IReadOnlyList<string> ValuePrefixes, IReadOnlyList<string> ExcludeKeys,
    IReadOnlyList<string> ExcludePaths, IReadOnlyList<AttachEntry> AttachSettings)
{
    public static RulesContent Empty { get; } = new([], [], [], [], []);

    /// <summary>Brief B3d (#171), D1: the operator's attach policy (the four policy keys); the default when they are absent.</summary>
    public TerminalPolicy Terminals { get; init; } = TerminalPolicy.Default;

    public override string ToString() =>
        $"RulesContent({KeyWords.Count}, {ValuePrefixes.Count}, {ExcludeKeys.Count}, {ExcludePaths.Count}, {AttachSettings.Count})";
}

/// <summary>
/// The operator rules file as loaded: its status and reason, its real path, and either its content (applied) or the
/// validation message that makes the run exit 1 (<see cref="Invalid"/>).
/// </summary>
public sealed record OperatorRules(OperatorRulesStatus Status, string? Reason, string? RealPath, RulesContent Content, string? Invalid)
{
    public string StatusText => Status switch
    {
        OperatorRulesStatus.Applied => "applied",
        OperatorRulesStatus.None => "none",
        OperatorRulesStatus.Ignored => "ignored",
        OperatorRulesStatus.Unverified => "unverified",
        _ => "unsupported",
    };

    public override string ToString() => $"OperatorRules({StatusText}, invalid {Invalid is not null})";
}

/// <summary>
/// Brief T72b (#171), D9: the operator rules file (<c>/etc/tswap/detection-rules.json</c>, root-owned, applied only where
/// D8's R5 proves the namespaces) and the repository file (<c>.tswap/detection.json</c>, <c>key_words</c> only): trust
/// checks, load, validation (fail closed), and the write of <c>extract rule add|remove</c>. No message holds a property
/// name or an entry from a file: a list is named by its own name or <c>property &lt;n&gt;</c>, an entry by its index.
/// </summary>
public static class DetectionRulesFile
{
    public const string DefaultPath = "/etc/tswap/detection-rules.json";
    public const int MaxBytes = 64 * 1024;

    public const string KeyWordsList = "key_words";
    public const string ValuePrefixesList = "value_prefixes";
    public const string ExcludeKeysList = "exclude_keys";
    public const string ExcludePathsList = "exclude_paths";
    public const string AttachSettingsList = "attach_settings";

    /// <summary>The five lists, in the table's order.</summary>
    public static readonly IReadOnlyList<string> Lists = [KeyWordsList, ValuePrefixesList, ExcludeKeysList, ExcludePathsList, AttachSettingsList];

    // Brief B3d (#171), D1: the operator's attach policy, operator file only, after attach_settings.
    public const string AttachPtraceCheckKey = "attach_ptrace_check";
    public const string AttachAllowTerminalsList = "attach_allow_terminals";
    public const string AttachTerminalVariablesList = "attach_terminal_variables";
    public const string AttachTerminalProgramsList = "attach_terminal_programs";

    /// <summary>Brief B3d (#171), D1: the four policy keys, in D1's order (written after <see cref="Lists"/>, each only when set).</summary>
    public static readonly IReadOnlyList<string> PolicyKeys =
        [AttachPtraceCheckKey, AttachAllowTerminalsList, AttachTerminalVariablesList, AttachTerminalProgramsList];

    /// <summary>The seam (tests set it in <c>StaticSeamCollection</c> and reset it in <c>finally</c>).</summary>
    internal static RulesLocation Location = Default();

    public static RulesLocation Default() =>
        new(DefaultPath, new RealRulesFileSystem(), ProcessHardening.Current, new HashSet<uint> { 0 }, "/");

#if DEBUG
    /// <summary>
    /// Brief B3c (#171), D3: the Debug switch's rules location (TSWAP_TEST_RULES_PATH): the real file system at
    /// <paramref name="path"/>, <paramref name="owner"/> trusted, the trust walk stopping two folders above the file.
    /// Debug builds only (DebugSwitch_ReleaseHasNone).
    /// </summary>
    public static void UseTestLocation(string path, uint owner) =>
        Location = new RulesLocation(path, new RealRulesFileSystem(), ProcessHardening.Current, new HashSet<uint> { owner },
            PosixDirectory(PosixDirectory(path) ?? "/") ?? "/");
#endif

    /// <summary>The current location (read by TswapCli, which can't see the internal field).</summary>
    public static RulesLocation Current => Location;

    // ------------------------------------------------------------------ the operator file

    /// <summary>D8's not-applied warning.</summary>
    public static string NotAppliedWarning(string reason) => string.Format(NotAppliedText, Safe(Location.Path), reason);

    /// <summary>D9's ignored warning.</summary>
    public static string IgnoredWarning(string realPath, string reason) => string.Format(IgnoredText, Safe(Location.Path), Safe(realPath), reason);

    /// <summary>A path in a message: exempt, rendered by <see cref="OutputRedaction.Path"/> (D7).</summary>
    private static string Safe(string path) => OutputRedaction.Path(path).Text;

    /// <summary>
    /// The folder of a POSIX path (the operator file exists only on Linux and macOS): System.IO.Path would rewrite `/` as
    /// `\` on a Windows host, where tests play Linux through the platform seam (PR #521 CI, Windows). Null at `/`.
    /// </summary>
    internal static string? PosixDirectory(string path)
    {
        var trimmed = path.Length > 1 ? path.TrimEnd('/') : path;
        var slash = trimmed.LastIndexOf('/');
        return slash < 0 || trimmed == "/" ? null : slash == 0 ? "/" : trimmed[..slash];
    }

    /// <summary>
    /// The reason when tswap doesn't know this OS or architecture's open flags (PR #521 review r3, GLM M-2): it can't
    /// open the rules file without following a link, so it doesn't open it.
    /// </summary>
    public const string UnknownFlagsPhrase = "can't be opened without following a link: tswap doesn't know this platform's open flags";

    /// <summary>D9's trust-check phrases, after the path they name.</summary>
    public static readonly IReadOnlyList<string> TrustPhrases =
    [
        "is a symbolic link", "is not owned by root", "is writable by its group or others", "can't be checked", "isn't a regular file",
        "can't be opened", "can't be read", "can't be resolved", UnknownFlagsPhrase,
    ];

    private const string NotAppliedText =
        "Warning: tswap's operator detection rules ({0}) were not applied: {1}. extract used its built-in rules only, so the operator's extra rules and exclusions don't apply.";

    private const string IgnoredText =
        "Warning: {0} ({1}) is ignored: {2}; extract applies the built-in rules only, so the operator's extra rules and exclusions don't apply, and excluded files are read.";

    /// <summary>D8's warning as a template (paths as holes).</summary>
    public static string NotAppliedWarningTemplate(string reason) => string.Format(NotAppliedText, "<x>", reason);

    /// <summary>D9's ignored warning as a template (paths as holes).</summary>
    public static string IgnoredWarningTemplate(string reason) => string.Format(IgnoredText, "<x>", "<x>", reason);

    /// <summary>
    /// The one load of the operator file (the scan and <c>rule list</c>): Windows reads nothing; on Linux, when
    /// <paramref name="checkNamespaces"/>, R5 must prove both namespaces or the file is never opened; then D9's trust
    /// checks, the read and the validation. Warnings (not applied, ignored, duplicates, built-in words) go to
    /// <paramref name="warn"/>.
    /// </summary>
    public static OperatorRules LoadOperator(Action<string> warn, bool checkNamespaces = true)
    {
        var location = Location;
        if (location.Platform is ProcessHardening.Platform.Windows)
            return new(OperatorRulesStatus.Unsupported, "not supported on Windows", null, RulesContent.Empty, null);
        if (location.Platform is ProcessHardening.Platform.Linux && checkNamespaces)
        {
            var proof = NamespaceProbe.Probe();
            if (!proof.Proved)
            {
                warn(NotAppliedWarning(proof.Reason!));
                return new(OperatorRulesStatus.Unverified, proof.Reason, null, RulesContent.Empty, null);
            }
        }
        var (bytes, realPath, reason, missing) = ReadTrusted(location);
        if (missing)
            return new(OperatorRulesStatus.None, null, null, RulesContent.Empty, null);
        if (reason is not null)
        {
            warn(IgnoredWarning(realPath ?? location.Path, reason));
            return new(OperatorRulesStatus.Ignored, reason, realPath, RulesContent.Empty, null);
        }
        var (content, error) = Validate(bytes!, location.Path, operatorFile: true, warn);
        CryptographicOperations.ZeroMemory(bytes);
        return error is not null
            ? new(OperatorRulesStatus.Applied, null, realPath, RulesContent.Empty, error)
            : new(OperatorRulesStatus.Applied, null, realPath, content!, null);
    }

    /// <summary>D9's trust checks in order, then the read: the bytes, or the first failure's reason, or missing.</summary>
    public static (byte[]? Bytes, string? RealPath, string? Reason, bool Missing) ReadTrusted(RulesLocation location)
    {
        var fs = location.FileSystem;
        var real = fs.RealPath(location.Path, out var errno);
        if (real is null)
        {
            const int Enoent = 2, Enotdir = 20;
            return errno is Enoent or Enotdir ? (null, null, null, true) : (null, null, $"{Safe(location.Path)} can't be resolved", false);
        }
        if (FolderReason(location, PosixDirectory(real)) is { } folderReason)
            return (null, real, folderReason, false);
        if (!fs.CanOpenNoFollow)
            return (null, real, $"{Safe(real)} {UnknownFlagsPhrase}", false);
        using var file = fs.OpenNoFollow(location.Path, out var openErrno);
        if (file is null)
            return (null, real, openErrno == Eloop ? $"{Safe(real)} isn't a regular file" : $"{Safe(real)} can't be opened", false);
        if (FileReason(location, real, file.Stat) is { } fileReason)
            return (null, real, fileReason, false);
        var bytes = file.Read(MaxBytes + 1);
        return bytes is null ? (null, real, $"{Safe(real)} can't be read", false) : (bytes, real, null, false);
    }

    private static int Eloop => OperatingSystem.IsMacOS() ? 62 : 40;

    /// <summary>Every folder from <paramref name="folder"/> up to the trust root: a folder, trusted owner, not group- or other-writable.</summary>
    internal static string? FolderReason(RulesLocation location, string? folder)
    {
        for (var f = folder; f is not null; f = PosixDirectory(f))
        {
            var stat = location.FileSystem.LStat(f);
            if (stat is null || stat.Type is ExtractEntryType.Missing)
                return $"{Safe(f)} can't be checked";
            if (stat.Type is ExtractEntryType.Symlink)
                return $"{Safe(f)} is a symbolic link";
            if (stat.Type is not ExtractEntryType.Directory)
                return $"{Safe(f)} can't be checked";
            if (!location.TrustedOwners.Contains(stat.Uid))
                return $"{Safe(f)} is not owned by root";
            if ((stat.Mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                return $"{Safe(f)} is writable by its group or others";
            if (string.Equals(f.TrimEnd('/'), location.TrustRoot.TrimEnd('/'), StringComparison.Ordinal) || f == "/")
                break;
        }
        return null;
    }

    private static string? FileReason(RulesLocation location, string real, RulesStat stat)
    {
        if (stat.Type is not ExtractEntryType.Regular)
            return $"{Safe(real)} isn't a regular file";
        if (!location.TrustedOwners.Contains(stat.Uid))
            return $"{Safe(real)} is not owned by root";
        if ((stat.Mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            return $"{Safe(real)} is writable by its group or others";
        return null;
    }

    // ------------------------------------------------------------------ the repository file

    /// <summary>The repository file of a work tree.</summary>
    public static string RepositoryPath(string workTreeRoot) => Path.Combine(workTreeRoot, ".tswap", "detection.json");

    /// <summary>
    /// A work tree's repository file: missing gives no words; a symbolic link or an unreadable file throws (exit 1);
    /// otherwise it is validated (a failure throws). Warnings go to <paramref name="warn"/>.
    /// </summary>
    public static IReadOnlyList<string> LoadRepository(string workTreeRoot, Action<string> warn)
    {
        var (content, error) = TryLoadRepository(workTreeRoot, warn);
        if (error is not null)
            throw new TswapException(error);
        return content?.KeyWords ?? [];
    }

    /// <summary>As <see cref="LoadRepository"/>, the failure as a message: (null, null) when missing.</summary>
    public static (RulesContent? Content, string? Error) TryLoadRepository(string workTreeRoot, Action<string> warn)
    {
        var path = RepositoryPath(workTreeRoot);
        FileInfo info;
        try
        {
            info = new FileInfo(path);
            if (!info.Exists && info.LinkTarget is null && !Directory.Exists(path))
                return (null, null);
            if (info.LinkTarget is not null || (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0))
                return (null, $"{Safe(path)} is a symlink; detection.json must be a regular file.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"{Safe(path)} can't be read.");
        }
        byte[] bytes;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            bytes = new byte[MaxBytes + 1];
            var count = 0;
            int n;
            while (count < bytes.Length && (n = stream.Read(bytes, count, bytes.Length - count)) > 0)
                count += n;
            Array.Resize(ref bytes, count);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"{Safe(path)} can't be read.");
        }
        return Validate(bytes, path, operatorFile: false, warn);
    }

    /// <summary>The nearest folder at or above <paramref name="folder"/> holding a <c>.git</c> folder or file.</summary>
    public static string? WorkTreeOf(string folder)
    {
        for (var f = folder; f is not null; f = Path.GetDirectoryName(f))
        {
            var git = Path.Combine(f, ".git");
            if (Directory.Exists(git) || File.Exists(git))
                return f;
        }
        return null;
    }

    // ------------------------------------------------------------------ validation

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly Regex Words = new(@"\A(?:[a-z]+|[0-9]+)(?: (?:[a-z]+|[0-9]+))?\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Prefix = new(@"\A[!-~]{3,32}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    // Brief B3d (#171), D1, parser-first: a POSIX portable name (XBD 8.1), alone or with = and a value of 21-7e without '.
    private static readonly Regex Variable = new(@"\A[A-Za-z_][A-Za-z0-9_]{0,127}(?:=[!-&(-~]{1,128})?\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    // Brief B3d (#171), D1: at most comm's 15 bytes, a fail-closed subset of what a comm can hold, no space at either end.
    private static readonly Regex ProgramPrefix = new(@"\A[A-Za-z0-9._+:-](?:[A-Za-z0-9 ._+:-]{0,13}[A-Za-z0-9._+:-])?\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public const string WordsRule = "must be one or two words, each all lower-case letters or all digits, separated by one space.";
    public const string PrefixRule = "must be 3 to 32 printable ASCII characters without spaces.";
    public const string PathRule = "must be a relative path with '/' between folders, optionally ending in '/**'.";

    // Brief B3d (#171), D1: the policy's rules.
    public const string PtraceCheckRule = "must be off, warn or refuse.";
    public const string TerminalNameRule =
        "must be one of tmux, screen, zellij, dtach, abduco, vscode, jetbrains, kitty, wezterm, konsole, neovim, vim, emacs.";
    public const string VariableRule =
        "must be an environment variable name (a letter or underscore, then letters, digits or underscores, at most 128 characters), alone or followed by = and a value of 1 to 128 printable ASCII characters without spaces or apostrophes.";
    public const string ProgramRule =
        "must be 1 to 15 characters of letters, digits, spaces and . _ + - :, not starting or ending with a space.";

    /// <summary>
    /// D9's validation, both files, fail closed: the content, or the first message (with <paramref name="path"/>). A
    /// repository file may hold <c>key_words</c> only. Duplicates and built-in words load with a warning.
    /// </summary>
    public static (RulesContent? Content, string? Error) Validate(ReadOnlySpan<byte> raw, string path, bool operatorFile, Action<string> warn)
    {
        var p = Safe(path);
        if (raw.Length > MaxBytes)
            return (null, $"{p}: larger than 64 KiB.");
        ReadOnlySpan<byte> bom = [0xEF, 0xBB, 0xBF];
        var bytes = raw.StartsWith(bom) ? raw[3..] : raw;
        try
        {
            StrictUtf8.GetCharCount(bytes);
        }
        catch (DecoderFallbackException)
        {
            return (null, $"{p}: not valid JSON.");
        }
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(bytes.ToArray(),
                new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false });
        }
        catch (JsonException ex)
        {
            // The parser's message can hold the input: only its line number is kept.
            return (null, ex.LineNumber is { } line ? $"{p}: not valid JSON (line {line + 1})." : $"{p}: not valid JSON.");
        }
        using (document)
        {
            if (document.RootElement.ValueKind is not JsonValueKind.Object)
                return (null, $"{p}: the top level must be a JSON object.");
            var lists = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            var attach = new List<AttachEntry>();
            PtraceCheck? ptrace = null;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var n = 0;
            foreach (var property in document.RootElement.EnumerateObject())
            {
                n++;
                var known = Lists.Contains(property.Name) || PolicyKeys.Contains(property.Name);
                var key = known ? property.Name : $"property {n}";
                if (!seen.Add(property.Name))
                    return (null, $"{p}: '{key}' appears twice.");
                if (!operatorFile && property.Name != KeyWordsList)
                    return (null, $"{p}: '{key}' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …).");
                if (!known)
                    return (null, $"{p}: '{key}' isn't one of key_words, value_prefixes, exclude_keys, exclude_paths, attach_settings, attach_ptrace_check, attach_allow_terminals, attach_terminal_variables, attach_terminal_programs.");
                if (key == AttachPtraceCheckKey)
                {
                    // Brief B3d (#171), D1: a JSON string equal to one of the three words, nothing else.
                    if (property.Value.ValueKind is not JsonValueKind.String || TerminalPolicy.Parse(property.Value.GetString()!) is not { } check)
                        return (null, $"{p}: '{key}' {PtraceCheckRule}");
                    ptrace = check;
                    continue;
                }
                if (property.Value.ValueKind is not JsonValueKind.Array)
                    return (null, $"{p}: '{key}' must be a list.");
                var i = 0;
                if (key == AttachSettingsList)
                {
                    foreach (var element in property.Value.EnumerateArray())
                    {
                        var (entry, reason) = AttachEntry.Parse(element);
                        if (entry is null)
                            return (null, $"{p}: 'attach_settings'[{i}] {reason}.");
                        for (var j = 0; j < attach.Count; j++)
                        {
                            if (attach[j].Location == entry.Location)
                                return (null, $"{p}: 'attach_settings'[{i}] repeats the location of [{j}].");
                            if (attach[j].Id == entry.Id)
                                return (null, $"{p}: 'attach_settings'[{i}] repeats the id of [{j}].");
                        }
                        attach.Add(entry);
                        i++;
                    }
                    continue;
                }
                var list = new List<string>();
                foreach (var element in property.Value.EnumerateArray())
                {
                    if (element.ValueKind is not JsonValueKind.String)
                        return (null, $"{p}: '{key}'[{i}] isn't a string.");
                    var text = element.GetString()!;
                    if (text.Length == 0)
                        return (null, $"{p}: '{key}'[{i}] is empty.");
                    if (EntryRule(key, text) is { } rule)
                        return (null, $"{p}: '{key}'[{i}] {rule}");
                    list.Add(text);
                    i++;
                }
                lists[key] = list;
            }
            foreach (var (key, list) in lists)
            {
                for (var i = 0; i < list.Count; i++)
                {
                    var entry = list[i];
                    var first = list.FindIndex(x => SameEntry(key, x, entry));
                    if (first < i)
                        warn($"Warning: {p}: '{key}'[{i}] repeats '{key}'[{first}]; it counts once.");
                    else if (BuiltIn(key, entry))
                        warn($"Warning: {p}: '{key}'[{i}] is built in already.");
                }
            }
            // Each entry once, the first spelling kept (brief B3d, D1: the policy lists compare as they match).
            IReadOnlyList<string> Get(string key)
            {
                if (!lists.TryGetValue(key, out var l))
                    return [];
                var kept = new List<string>();
                foreach (var x in l)
                    if (!kept.Exists(k => SameEntry(key, k, x)))
                        kept.Add(x);
                return kept;
            }
            var policy = new TerminalPolicy(ptrace ?? TerminalPolicy.Default.Ptrace, ptrace is not null, Get(AttachAllowTerminalsList),
                Get(AttachTerminalVariablesList), Get(AttachTerminalProgramsList));
            return (new RulesContent(Get(KeyWordsList), Get(ValuePrefixesList), Get(ExcludeKeysList), Get(ExcludePathsList), attach)
                { Terminals = policy }, null);
        }
    }

    /// <summary>The rule an entry of a list breaks (without D9's <c>&lt;path&gt;: '&lt;key&gt;'[i]</c> prefix), or null.</summary>
    public static string? EntryRule(string list, string text) => list switch
    {
        KeyWordsList or ExcludeKeysList => Words.IsMatch(text) ? null : WordsRule,
        ValuePrefixesList => Prefix.IsMatch(text) ? null : PrefixRule,
        ExcludePathsList => IsExcludePath(text) ? null : PathRule,
        AttachAllowTerminalsList => TerminalMarkers.Find(text) is null ? TerminalNameRule : null,
        AttachTerminalVariablesList => Variable.IsMatch(text) ? null : VariableRule,
        AttachTerminalProgramsList => ProgramPrefix.IsMatch(text) ? null : ProgramRule,
        _ => null,
    };

    /// <summary>
    /// Brief B3d (#171), D1: whether two entries of <paramref name="list"/> are the same rule, as they match: a program
    /// prefix ignoring ASCII case; a variable by its name (ordinal) and, for a value marker, its value ignoring ASCII case
    /// (a name alone and a value marker of that name differ); every other list ordinally.
    /// </summary>
    internal static bool SameEntry(string list, string a, string b)
    {
        switch (list)
        {
            case AttachTerminalProgramsList:
                return Ascii.EqualsIgnoreCase(a, b);
            case AttachTerminalVariablesList:
                var (nameA, valueA) = SplitVariable(a);
                var (nameB, valueB) = SplitVariable(b);
                return string.Equals(nameA, nameB, StringComparison.Ordinal)
                    && (valueA is null ? valueB is null : valueB is not null && Ascii.EqualsIgnoreCase(valueA, valueB));
            default:
                return string.Equals(a, b, StringComparison.Ordinal);
        }
    }

    /// <summary>A variable entry split at its first <c>=</c>: the name, and the value (null for a name alone).</summary>
    internal static (string Name, string? Value) SplitVariable(string entry)
    {
        var equals = entry.IndexOf('=', StringComparison.Ordinal);
        return equals < 0 ? (entry, null) : (entry[..equals], entry[(equals + 1)..]);
    }

    /// <summary>Whether an entry is a built-in rule already: a built-in key word, or (brief B3d, D1) a built-in terminal marker.</summary>
    private static bool BuiltIn(string list, string entry)
    {
        switch (list)
        {
            case KeyWordsList:
                return KeyWords.BuiltInWords.Contains(entry) || KeyWords.BuiltInPairs.Contains(entry);
            case AttachTerminalVariablesList:
                var (name, value) = SplitVariable(entry);
                return value is null
                    ? TerminalMarkers.Groups.Any(g => g.Variables.Contains(name, StringComparer.Ordinal))
                    : TerminalMarkers.Groups.Any(g => g.Values.Any(v => string.Equals(v.Name, name, StringComparison.Ordinal)
                        && Ascii.EqualsIgnoreCase(v.Value, value)));
            case AttachTerminalProgramsList:
                return TerminalMarkers.Groups.Any(g => g.Programs.Any(c => Ascii.EqualsIgnoreCase(c, entry)));
            default:
                return false;
        }
    }

    private static bool IsExcludePath(string text)
    {
        var body = text.EndsWith("/**", StringComparison.Ordinal) ? text[..^3] : text;
        if (body.Length == 0 || body.StartsWith('/') || text.Contains('\\'))
            return false;
        if (text.Any(c => c is < '!' or > '~'))
            return false;
        if (body.Any(c => c is '*' or '?' or '[' or ']'))
            return false;
        return body.Split('/').All(s => s is not ("" or "." or ".."));
    }

    // ------------------------------------------------------------------ the write

    public const string BusyText = "Another 'tswap extract rule' change is running; try again when it has finished.";

    /// <summary>A refusal of <c>rule add|remove</c>: nothing was written.</summary>
    public static string Refusal(string reason) => $"Can't change the rules: {reason}. Nothing was written.";

    /// <summary>
    /// <c>rule add|remove</c> under the lock: the folder made or checked, stale temporaries removed, the current file
    /// checked and validated, then the new file written beside it, fsynced, made 0644 and renamed over it. Returns the
    /// line to print. Brief B3c (#171), D6: the lock-and-write core is <see cref="ChangeCore"/>; this is its word-list
    /// edit, unchanged.
    /// </summary>
    public static string Change(string list, string text, bool add, Action<string> warn) =>
        ChangeCore(current =>
        {
            var lists = new Dictionary<string, List<string>>
            {
                [KeyWordsList] = [.. current.KeyWords],
                [ValuePrefixesList] = [.. current.ValuePrefixes],
                [ExcludeKeysList] = [.. current.ExcludeKeys],
                [ExcludePathsList] = [.. current.ExcludePaths],
                // Brief B3d (#171), D5: the policy's three lists, edited the same way.
                [AttachAllowTerminalsList] = [.. current.Terminals.AllowedTerminals],
                [AttachTerminalVariablesList] = [.. current.Terminals.Variables],
                [AttachTerminalProgramsList] = [.. current.Terminals.Programs],
            };
            var attach = current.AttachSettings.ToList();
            // D5: present as the entries match (a program, or a value marker's value, ignoring ASCII case); removed as in the file.
            var index = list == AttachSettingsList ? attach.FindIndex(e => e.Location == text) : lists[list].FindIndex(x => SameEntry(list, x, text));
            var present = index >= 0;
            if (add && present)
                return new ContentChange(null, $"'{Safe(text)}' is already in {list}; nothing changed.");
            if (!add && !present)
                return new ContentChange(null, $"'{Safe(text)}' isn't in {list}; nothing changed.");
            if (list == AttachSettingsList)
                attach.RemoveAt(index);
            else if (add)
                lists[list].Add(text);
            else
                lists[list].RemoveAt(index);
            // Brief B3d (#171), D1: the current content with the lists replaced, so the policy (Terminals) is carried.
            return new ContentChange(
                current with
                {
                    KeyWords = lists[KeyWordsList], ValuePrefixes = lists[ValuePrefixesList], ExcludeKeys = lists[ExcludeKeysList],
                    ExcludePaths = lists[ExcludePathsList], AttachSettings = attach,
                    Terminals = current.Terminals with
                    {
                        AllowedTerminals = lists[AttachAllowTerminalsList], Variables = lists[AttachTerminalVariablesList],
                        Programs = lists[AttachTerminalProgramsList],
                    },
                },
                add
                    ? $"Added '{Safe(text)}' to {list} in {Safe(Location.Path)}."
                    : $"Removed '{Safe(text)}' from {list} in {Safe(Location.Path)}.");
        }, validateOutput: false, warn);

    /// <summary>
    /// Brief B3d (#171), D5: <c>sudo tswap extract rule set ptrace-check &lt;off|warn|refuse&gt;</c>'s write: no change (the
    /// note) when the key is present with that value; otherwise the key set, every other key kept. Returns the line to print.
    /// </summary>
    public static string SetPtraceCheck(PtraceCheck value, Action<string> warn)
    {
        var word = TerminalPolicy.Word(value);
        return ChangeCore(current => current.Terminals is { PtraceSet: true } t && t.Ptrace == value
            ? new ContentChange(null, $"attach_ptrace_check is already {word}; nothing changed.")
            : new ContentChange(current with { Terminals = current.Terminals with { Ptrace = value, PtraceSet = true } },
                $"Set attach_ptrace_check to {word} in {Safe(Location.Path)}."), validateOutput: true, warn);
    }

    /// <summary>
    /// Brief B3c (#171), D6: <c>rule add|move attach-setting</c>'s write. <paramref name="decide"/> gets the whole current
    /// content under the lock and returns the new content and the stdout line, or no content and the note; a refusal is a
    /// <see cref="TswapException"/> it throws. The text about to be written must pass <see cref="Validate"/> before the
    /// rename (an internal error otherwise, nothing renamed).
    /// </summary>
    public static string ChangeAttach(Func<RulesContent, ContentChange> decide, Action<string> warn) =>
        ChangeCore(decide, validateOutput: true, warn);

    /// <summary>The lock-and-write core (what <see cref="Change"/> did before B3c), handing <paramref name="decide"/> the current content.</summary>
    private static string ChangeCore(Func<RulesContent, ContentChange> decide, bool validateOutput, Action<string> warn)
    {
        var location = Location;
        var fs = location.FileSystem;
        // The folder's parent is resolved and checked before anything is made (PR #521 review r3, GLM I-1): macOS's /etc is
        // a link to /private/etc, and the read side resolves the path the same way (ReadTrusted).
        if (!fs.CanOpenNoFollow)
            throw new TswapException(Refusal($"{Safe(location.Path)} {UnknownFlagsPhrase}"));
        var name = location.Path[(location.Path.LastIndexOf('/') + 1)..];
        var named = PosixDirectory(location.Path)!;
        var folderName = named[(named.LastIndexOf('/') + 1)..];
        var parent = PosixDirectory(named) ?? "/";
        var realParent = fs.RealPath(parent, out _)
            ?? throw new TswapException(Refusal($"{Safe(parent)} can't be resolved"));
        if (FolderReason(location, realParent) is { } parentReason)
            throw new TswapException(Refusal(parentReason));
        var folder = (realParent == "/" ? "" : realParent) + "/" + folderName;
        EnsureFolder(location, folder);
        var target = folder + "/" + name;

        var lockPath = target + ".lock";
        var lockStat = fs.LStat(lockPath);
        if (lockStat is null)
            throw new TswapException(Refusal($"{Safe(lockPath)} can't be checked"));
        if (lockStat.Type is not ExtractEntryType.Missing
            && (lockStat.Type is not ExtractEntryType.Regular || !location.TrustedOwners.Contains(lockStat.Uid)
                || lockStat.Mode != (UnixFileMode.UserRead | UnixFileMode.UserWrite)))
            throw new TswapException(Refusal($"{Safe(lockPath)} isn't root's 0600 regular file"));
        using var held = fs.TryLock(lockPath, out var busy);
        if (held is null)
            throw new TswapException(busy ? BusyText : Refusal($"{Safe(lockPath)} can't be locked"));

        var temporary = new Regex($@"\A\.{Regex.Escape(name)}\.[0-9a-f]{{8}}\.tmp\z", RegexOptions.CultureInvariant);
        foreach (var stale in fs.ListNames(folder).Where(n => temporary.IsMatch(n)))
            fs.Delete(folder + "/" + stale);

        var current = RulesContent.Empty;
        var (bytes, _, reason, missing) = ReadTrusted(location);
        if (!missing)
        {
            if (reason is not null)
                throw new TswapException(Refusal(reason));
            var (content, error) = Validate(bytes!, location.Path, operatorFile: true, warn);
            if (error is not null)
                throw new TswapException(Refusal(error.TrimEnd('.')));
            current = content!;
        }

        var change = decide(current);
        if (change.NewContent is not { } updated)
            return change.Line;

        // Brief B3d (#171), D1: the policy keys after the lists, each only when set (a list only when non-empty).
        var terminals = updated.Terminals;
        var document = new DetectionRulesDocument([.. updated.KeyWords], [.. updated.ValuePrefixes], [.. updated.ExcludeKeys],
            [.. updated.ExcludePaths], updated.AttachSettings.Select(e => new AttachEntryJson(e.Id, e.Location, e.ValueMac)).ToList(),
            terminals.PtraceSet ? TerminalPolicy.Word(terminals.Ptrace) : null,
            terminals.AllowedTerminals.Count > 0 ? [.. terminals.AllowedTerminals] : null,
            terminals.Variables.Count > 0 ? [.. terminals.Variables] : null,
            terminals.Programs.Count > 0 ? [.. terminals.Programs] : null);
        var json = JsonSerializer.SerializeToUtf8Bytes(document, DetectionRulesJsonContext.Default.DetectionRulesDocument);
        // B3c D6 (GLM r1 minor 8): ChangeAttach's own check; the first validation already printed any warning (GLM r4 M12).
        if (validateOutput && Validate(json, location.Path, operatorFile: true, _ => { }).Error is not null)
            throw new InvalidOperationException("The rules file about to be written doesn't validate.");
        var tmp = folder + "/" + ($".{name}.{Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant()}.tmp");
        var renamed = false;
        try
        {
            fs.CreateExclusive(tmp, json);
            if (fs.Chmod(tmp, (UnixFileMode)0x1A4) != 0)
                throw new TswapException(Refusal($"{Safe(tmp)} can't be made 0644"));
            // PR #521 review r2 (MiMo minor 5): content and mode reach the disk together, before the rename commits them.
            fs.FsyncFile(tmp);
            try
            {
                fs.Rename(tmp, target);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new TswapException(Refusal($"the new {Safe(name)} couldn't be renamed into place"));
            }
            renamed = true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new TswapException(Refusal($"{Safe(tmp)} can't be written"));
        }
        finally
        {
            if (!renamed)
            {
                try { fs.Delete(tmp); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* nothing more to do */ }
            }
        }
        fs.FsyncFolder(folder);
        return change.Line;
    }

    /// <summary>
    /// The rules folder: missing, made 0700, checked to be root's, then made 0755 (EEXIST: a concurrent run made it, and
    /// it is checked as an existing one); existing, it and every folder above must pass the trust checks, and a
    /// root-owned 0700 folder (a crash between the two steps) is made 0755.
    /// </summary>
    private static void EnsureFolder(RulesLocation location, string folder)
    {
        var fs = location.FileSystem;
        var stat = fs.LStat(folder);
        if (stat is null)
            throw new TswapException(Refusal($"{Safe(folder)} can't be checked"));
        var made = stat.Type is ExtractEntryType.Missing;
        if (made)
        {
            const int Eexist = 17;
            var errno = fs.MakeDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            if (errno != 0 && errno != Eexist)
                throw new TswapException(Refusal($"{Safe(folder)} can't be made"));
            stat = fs.LStat(folder);
        }
        if (FolderReason(location, folder) is { } reason)
            throw new TswapException(Refusal(reason));
        const UnixFileMode Mode0755 = (UnixFileMode)0x1ED;
        const UnixFileMode Mode0700 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        if ((made || stat?.Mode == Mode0700) && fs.Chmod(folder, Mode0755) != 0)
            throw new TswapException(Refusal($"{Safe(folder)} can't be made 0755"));
    }
}

/// <summary>
/// Brief B3c (#171): Linux open(2) flags (v6.17). x86-64 uses include/uapi/asm-generic/fcntl.h (O_NOFOLLOW 00400000); arm64
/// (arch/arm64/include/uapi/asm/fcntl.h) and 32-bit arm (arch/arm/include/uapi/asm/fcntl.h) both override four of them
/// (O_DIRECTORY 040000, O_NOFOLLOW 0100000, O_DIRECT 0200000, O_LARGEFILE 0400000). Any other architecture is refused
/// (fail closed) until its header is checked. RulesOpenFlagsTests pins these through RealRulesFileSystem's forwarding names.
/// </summary>
public static class LinuxFileFlags
{
    public const int X64NoFollow = 0x20000;
    public const int ArmNoFollow = 0x8000;
    public const int Arm64NoFollow = 0x8000;
    public const int NonBlock = 0x800;
    public const int NoCtty = 0x100;
    public const int Cloexec = 0x80000;

    /// <summary>
    /// O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC on Linux for <paramref name="architecture"/>; null for an
    /// architecture whose header hasn't been checked.
    /// </summary>
    public static int? OpenFlags(Architecture architecture)
    {
        int? noFollow = architecture switch
        {
            Architecture.X64 => X64NoFollow,
            Architecture.Arm64 => Arm64NoFollow,
            Architecture.Arm or Architecture.Armv6 => ArmNoFollow,
            _ => null,
        };
        return noFollow is { } n ? n | NonBlock | NoCtty | Cloexec : null;
    }
}

/// <summary>The real <see cref="IRulesFileSystem"/> over libc (Linux, macOS).</summary>
internal sealed partial class RealRulesFileSystem : IRulesFileSystem
{
    public string? RealPath(string path, out int errno)
    {
        var resolved = realpath(path, 0);
        if (resolved == 0)
        {
            errno = Marshal.GetLastPInvokeError();
            return null;
        }
        errno = 0;
        try
        {
            return Marshal.PtrToStringUTF8(resolved);
        }
        finally
        {
            free(resolved);
        }
    }

    public RulesStat? LStat(string path) => Broker.BrokerNative.LStat(path) is not { } s ? null : new RulesStat(s.Type switch
    {
        Broker.BrokerNative.EntryType.Missing => ExtractEntryType.Missing,
        Broker.BrokerNative.EntryType.Regular => ExtractEntryType.Regular,
        Broker.BrokerNative.EntryType.Directory => ExtractEntryType.Directory,
        Broker.BrokerNative.EntryType.Symlink => ExtractEntryType.Symlink,
        _ => ExtractEntryType.Other,
    }, s.Mode, s.Uid);

    // Linux open(2) flags (v6.17). x86-64 uses include/uapi/asm-generic/fcntl.h (O_NOFOLLOW 00400000); arm64
    // (arch/arm64/include/uapi/asm/fcntl.h) and 32-bit arm (arch/arm/include/uapi/asm/fcntl.h) both override four of them
    // (O_DIRECTORY 040000, O_NOFOLLOW 0100000, O_DIRECT 0200000, O_LARGEFILE 0400000). Any other architecture is refused
    // (fail closed: the file "can't be opened", so the operator's rules are ignored) until its header is checked.
    // RulesOpenFlagsTests pins these.
    // Brief B3c (#171): the values live in LinuxFileFlags (public: TswapCli opens a location with them); these names forward.
    internal const int LinuxX64NoFollow = LinuxFileFlags.X64NoFollow;
    internal const int LinuxArmNoFollow = LinuxFileFlags.ArmNoFollow;
    internal const int LinuxArm64NoFollow = LinuxFileFlags.Arm64NoFollow;
    internal const int LinuxNonBlock = LinuxFileFlags.NonBlock;
    internal const int LinuxNoCtty = LinuxFileFlags.NoCtty;
    internal const int LinuxCloexec = LinuxFileFlags.Cloexec;

    // macOS (xnu bsd/sys/fcntl.h): O_NOFOLLOW 0x00000100, O_NONBLOCK 0x00000004, O_NOCTTY 0x00020000, O_CLOEXEC 0x01000000.
    internal const int MacNoFollow = 0x100;
    internal const int MacNonBlock = 0x4;
    internal const int MacNoCtty = 0x20000;
    internal const int MacCloexec = 0x1000000;

    /// <summary>The refusal errno for an architecture whose flags aren't known (EOPNOTSUPP).</summary>
    internal const int UnknownArchitecture = 95;

    /// <summary>
    /// O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC on Linux for <paramref name="architecture"/>; null for an
    /// architecture whose header hasn't been checked.
    /// </summary>
    internal static int? LinuxOpenFlags(Architecture architecture) => LinuxFileFlags.OpenFlags(architecture);

    /// <summary>The same flags on macOS.</summary>
    internal const int MacOpenFlags = MacNoFollow | MacNonBlock | MacNoCtty | MacCloexec;

    /// <summary>The flags for an OS and architecture: macOS's, Linux's per architecture, and null for any other OS.</summary>
    internal static int? OpenFlagsFor(bool isLinux, bool isMacOs, Architecture architecture) =>
        isMacOs ? MacOpenFlags : isLinux ? LinuxOpenFlags(architecture) : null;

    /// <summary>Test seam: the flags this process uses (null: the real OS and architecture's).</summary>
    internal static Func<int?>? FlagsForTests;

    private static int? OpenFlags => FlagsForTests is { } seam
        ? seam()
        : OpenFlagsFor(OperatingSystem.IsLinux(), OperatingSystem.IsMacOS(), RuntimeInformation.ProcessArchitecture);

    public bool CanOpenNoFollow => OpenFlags is not null;

    public IRulesFile? OpenNoFollow(string path, out int errno)
    {
        if (OpenFlags is not { } flags)
        {
            errno = UnknownArchitecture;
            return null;
        }
        var fd = open(path, flags);
        if (fd < 0)
        {
            errno = Marshal.GetLastPInvokeError();
            return null;
        }
        var stat = FStat(fd);
        if (stat is null)
        {
            errno = Marshal.GetLastPInvokeError();
            close(fd);
            return null;
        }
        errno = 0;
        return new File(fd, stat);
    }

    private static unsafe RulesStat? FStat(int fd)
    {
        var buffer = stackalloc byte[256];
        new Span<byte>(buffer, 256).Clear();
        uint mode, uid;
        if (OperatingSystem.IsLinux())
        {
            const int AtEmptyPath = 0x1000;
            const uint StatxType = 0x1, StatxMode = 0x2, StatxUid = 0x8;
            if (statx(fd, "", AtEmptyPath, StatxType | StatxMode | StatxUid, buffer) != 0)
                return null;
            mode = *(ushort*)(buffer + 28);
            uid = *(uint*)(buffer + 20);
        }
        else
        {
            var result = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? fstat_arm64(fd, buffer) : fstat_inode64(fd, buffer);
            if (result != 0)
                return null;
            mode = *(ushort*)(buffer + 4);
            uid = *(uint*)(buffer + 16);
        }
        var type = (mode & 0xF000) switch
        {
            0x8000 => ExtractEntryType.Regular,
            0x4000 => ExtractEntryType.Directory,
            0xA000 => ExtractEntryType.Symlink,
            _ => ExtractEntryType.Other,
        };
        return new RulesStat(type, (UnixFileMode)(mode & 0xFFF), uid);
    }

    private sealed class File(int fd, RulesStat stat) : IRulesFile
    {
        public RulesStat Stat => stat;

        public unsafe byte[]? Read(int max)
        {
            var buffer = new byte[max];
            var count = 0;
            fixed (byte* p = buffer)
            {
                while (count < max)
                {
                    var n = read(fd, p + count, (nuint)(max - count));
                    if (n < 0)
                        return null;
                    if (n == 0)
                        break;
                    count += (int)n;
                }
            }
            Array.Resize(ref buffer, count);
            return buffer;
        }

        public void Dispose() => close(fd);
    }

    public int MakeDirectory(string path, UnixFileMode mode) => mkdir(path, (uint)mode) == 0 ? 0 : Marshal.GetLastPInvokeError();

    public int Chmod(string path, UnixFileMode mode) => chmod(path, (uint)mode) == 0 ? 0 : Marshal.GetLastPInvokeError();

    public IDisposable? TryLock(string path, out bool heldElsewhere) => UnixLockFile.TryTake(path, out heldElsewhere);

    public IReadOnlyList<string> ListNames(string folder) =>
        Directory.EnumerateFiles(folder).Select(f => Path.GetFileName(f)).ToList();

    public void Delete(string path) => System.IO.File.Delete(path);

    public void CreateExclusive(string path, byte[] bytes)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var stream = new FileStream(path, options);
        stream.Write(bytes);
        stream.Flush(flushToDisk: false);
    }

    public void FsyncFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        stream.Flush(flushToDisk: true);
    }

    public void Rename(string from, string to) => System.IO.File.Move(from, to, overwrite: true);

    public void FsyncFolder(string folder) => UnixDirectoryFsync.TryFsync(folder);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint realpath(string path, nint resolved);

    [LibraryImport("libc")]
    private static partial void free(nint pointer);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int open(string path, int flags);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int close(int fd);

    [LibraryImport("libc", SetLastError = true)]
    private static unsafe partial nint read(int fd, byte* buffer, nuint count);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int statx(int dirfd, string path, int flags, uint mask, byte* buffer);

    [LibraryImport("libc", EntryPoint = "fstat", SetLastError = true)]
    private static unsafe partial int fstat_arm64(int fd, byte* buffer);

    [LibraryImport("libc", EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static unsafe partial int fstat_inode64(int fd, byte* buffer);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int mkdir(string path, uint mode);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int chmod(string path, uint mode);
}
