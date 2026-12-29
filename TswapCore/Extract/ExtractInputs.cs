using System.Security.Cryptography;
using System.Text;
using SecretLocator;

namespace TswapCore.Extract;

// Brief T72b (#171), D2: the inputs of `tswap extract`. Every path is resolved before any file is read; each file is
// judged by the first row of D2's table that applies, and a file that is read is decoded strictly and handed to T72's
// readers. Its bytes are zeroed as soon as it is judged, also on every failure. Nothing here keeps an exception's
// message: a facts or read call that fails with IOException or UnauthorizedAccessException gives `unreadable` (or its
// row's reason); anything else propagates to the command's catch (D12).

/// <summary>The kind of file system entry at a path, without following a symbolic link.</summary>
public enum ExtractEntryType { Missing, Regular, Directory, Symlink, Other }

/// <summary>
/// D2: the file facts extract reads, a seam so tests can fake an owner, a link count or a stream whose length lies.
/// TswapCli implements it as <c>ExtractFileFacts</c>. On Windows <see cref="Owner"/> and <see cref="Mode"/> are never
/// asked (D2's Unix rows follow the real OS); brief B3a asks <see cref="LinkCount"/> on every OS.
/// </summary>
public interface IExtractFileFacts
{
    /// <summary>The hard-link count of the path itself (Windows: <c>nNumberOfLinks</c>, a reparse point not followed); null when it can't be read.</summary>
    long? LinkCount(string path);

    /// <summary>
    /// Brief B3a (#171): the file's identity (Unix: <c>st_dev</c> and <c>st_ino</c> from <c>lstat</c>; Windows: the volume
    /// serial number and the file index); null when unknown. Two inputs are one only when their IDs and real paths
    /// (ignoring case) are equal.
    /// </summary>
    (ulong Volume, ulong Index)? FileId(string path) => null;

    /// <summary>The owner uid of the path itself (not following a link); null when it can't be read.</summary>
    uint? Owner(string path);

    /// <summary>This process's effective uid (Unix).</summary>
    uint EffectiveUid { get; }

    /// <summary>The permission bits of the path itself; null when they can't be read.</summary>
    UnixFileMode? Mode(string path);

    /// <summary>Windows: whether the file has <see cref="FileAttributes.ReadOnly"/>.</summary>
    bool IsReadOnlyAttribute(string path);

    /// <summary>Whether the path itself is a symbolic link (on Windows, any reparse point).</summary>
    bool IsLink(string path);

    /// <summary>The entry's type from <c>lstat</c> (Windows: its attributes), before any open; null when it can't be examined.</summary>
    ExtractEntryType? EntryType(string path);

    /// <summary><c>realpath(3)</c> on Unix, <see cref="Path.GetFullPath(string)"/> on Windows; null when it can't be resolved.</summary>
    string? RealPath(string path);

    /// <summary>Opens the file for reading.</summary>
    Stream OpenRead(string path);
}

/// <summary>
/// One input of the report: a file or folder not read (<see cref="Reason"/> set) or a file read
/// (<see cref="Result"/> set, its <see cref="ReadResult.Failure"/> possibly set). <see cref="YamlText"/> is the decoded
/// text of a YAML file that was read, for D6's marker-text row. <see cref="ToString"/> prints no path or text.
/// </summary>
public sealed record InputEntry(string FullPath, string DisplayPath, string? RealPath, string? WorkTreeRoot, bool IsFolder,
    string? Reason, int? Line, int? Column, InputFormat? Format, ReadResult? Result, string? YamlText)
{
    /// <summary>Brief B3a (#171), D10.1: the length and SHA-256 of the bytes read, taken before they were zeroed.</summary>
    public ReadDigest? Digest { get; init; }

    /// <summary>
    /// Brief B4b (#171), D3: the strictly decoded text of a JSON file that was read (a leading U+FEFF kept, so its UTF-8
    /// bytes are the bytes read); null otherwise. A parser-side string, like <see cref="YamlText"/>.
    /// </summary>
    public string? JsonText { get; init; }

    /// <summary>Whether this entry's display path is inside its work tree or the current folder (exclude_paths can match it).</summary>
    public bool IsRelative { get; init; }

    public bool Read => Reason is null && Result is { Failure: null };

    /// <summary>By the path alone: an entry is a dictionary key, and the texts it holds (megabytes) would be hashed at every lookup.</summary>
    public override int GetHashCode() => string.GetHashCode(FullPath, StringComparison.Ordinal);

    public override string ToString() =>
        $"InputEntry({(IsFolder ? "folder" : "file")}, {Reason ?? (Result?.Failure is { } f ? f.ToString() : "read")})";
}

/// <summary>Brief B3a (#171), D10.1: a read's length and SHA-256 (no value). ToString prints the length only.</summary>
public sealed record ReadDigest(long Length, byte[] Sha256)
{
    public bool SameAs(ReadDigest other) =>
        Length == other.Length && CryptographicOperations.FixedTimeEquals(Sha256, other.Sha256);

    public override string ToString() => $"ReadDigest({Length} bytes)";
}

/// <summary>D2's reason codes for a file or folder not read.</summary>
public static class InputReasons
{
    public const string GitFolder = "git-folder";
    public const string Symlink = "symlink";
    public const string Excluded = "excluded";
    public const string Unreadable = "unreadable";
    public const string CrashTemporary = "crash-temporary";
    public const string HelmTemplate = "helm-template";
    public const string ConfigLike = "config-like";
    public const string UnsupportedType = "unsupported-type";
    public const string HardLink = "hard-link";
    public const string NotOwner = "not-owner";
    public const string ReadOnly = "read-only";
    public const string TooLarge = "too-large";
    public const string NotUtf8 = "not-utf8";
}

/// <summary>D2: what the inputs gave: the entries in report order and the count of other files met in a walk.</summary>
public sealed record ExtractInputsResult(IReadOnlyList<InputEntry> Entries, int OtherFilesNotRead);

/// <summary>D2: finds, judges and reads extract's inputs.</summary>
public sealed class ExtractInputs
{
    /// <summary>4 MiB: a file of exactly this size is read.</summary>
    public const long MaxFileBytes = 4 * 1024 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private readonly IExtractFileFacts _facts;
    private readonly Func<string, ReadResult> _yaml;
    private readonly Func<byte[], ReadResult> _json;
    private readonly Dictionary<(ulong, ulong, string), bool> _ids = [];

    /// <summary>Test seam: handed every byte buffer a file is read into, so a test can check it is zeroed after judging.</summary>
    internal static Action<byte[]>? BufferObserverForTests;

    /// <param name="yaml">The YAML reader (default <see cref="YamlScalarReader.Read"/>).</param>
    /// <param name="json">The JSON reader over the file's bytes (default <see cref="JsonScalarReader.Read"/>).</param>
    public ExtractInputs(IExtractFileFacts facts, Func<string, ReadResult>? yaml = null, Func<byte[], ReadResult>? json = null)
    {
        _facts = facts;
        _yaml = yaml ?? YamlScalarReader.Read;
        _json = json ?? (bytes => JsonScalarReader.Read(bytes));
    }

    /// <summary>
    /// D2, first bullet: every path resolved against <paramref name="currentDirectory"/> before any file is read; a path
    /// that doesn't exist throws the missing-path refusal.
    /// </summary>
    public IReadOnlyList<string> Resolve(IReadOnlyList<string> paths, string currentDirectory)
    {
        var resolved = new List<string>(paths.Count);
        foreach (var path in paths)
        {
            // An empty argument names nothing (Path.GetFullPath would make it the current folder): the missing-path refusal.
            var full = path.Length == 0 ? null : Path.GetFullPath(path, currentDirectory);
            if (full is null || Examine(full) is ExtractEntryType.Missing)
                throw new TswapException($"{OutputRedaction.Path(path.Length == 0 ? "''" : path).Text}: no such file or folder; nothing was read.");
            resolved.Add(full!);
        }
        return resolved;
    }

    /// <summary>
    /// D2: the entries of <paramref name="resolved"/> (from <see cref="Resolve"/>) in report order: inputs in argument
    /// order, a folder's entries in ordinal order of their relative path. <paramref name="judge"/> is called for each
    /// read file while its bytes are alive (the scan judges there); <paramref name="excludePaths"/> are D9's entries.
    /// </summary>
    public ExtractInputsResult Collect(IReadOnlyList<string> resolved, string currentDirectory, IReadOnlyList<string> excludePaths)
    {
        var cwdReal = SafeRealPath(currentDirectory) ?? Path.GetFullPath(currentDirectory);
        var entries = new List<InputEntry>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var other = 0;
        foreach (var full in resolved)
        {
            var candidates = new List<Candidate>();
            var type = Examine(full);
            if (InsideGitFolder(full))
            {
                candidates.Add(new Candidate(full, type is ExtractEntryType.Directory, Named: true, Fixed: InputReasons.GitFolder));
            }
            else if (type is ExtractEntryType.Directory)
            {
                var display = DisplayFor(full, cwdReal, out var relative, out _);
                if (relative && ExcludedFolder(display, excludePaths))
                    candidates.Add(new Candidate(full, true, Named: true, Fixed: InputReasons.Excluded));
                else
                    Walk(full, cwdReal, excludePaths, candidates, ref other);
            }
            else
            {
                candidates.Add(new Candidate(full, false, Named: true, Fixed: null));
            }
            var judged = new List<(string Sort, InputEntry Entry)>();
            foreach (var candidate in candidates)
            {
                var entry = Judge(candidate, cwdReal, excludePaths, ref other, seen);
                if (entry is not null)
                    judged.Add((entry.DisplayPath, entry));
            }
            // A walk's entries are sorted by their relative path (the display path), ordinally.
            if (type is ExtractEntryType.Directory && !InsideGitFolder(full))
                judged.Sort((a, b) => string.CompareOrdinal(a.Sort, b.Sort));
            entries.AddRange(judged.Select(j => j.Entry));
        }
        return new ExtractInputsResult(entries, other);
    }

    private sealed record Candidate(string FullPath, bool IsFolder, bool Named, string? Fixed);

    /// <summary>A walk: never follows a link, skips `.git` folders, lists hidden and system entries, recurses by hand.</summary>
    private void Walk(string folder, string cwdReal, IReadOnlyList<string> excludePaths, List<Candidate> into, ref int other)
    {
        string[] children;
        try
        {
            children = Directory.EnumerateFileSystemEntries(folder, "*", new EnumerationOptions
            {
                AttributesToSkip = 0, IgnoreInaccessible = false, RecurseSubdirectories = false, ReturnSpecialDirectories = false,
            }).ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            into.Add(new Candidate(folder, true, Named: false, Fixed: InputReasons.Unreadable));
            return;
        }
        foreach (var child in children)
        {
            var name = Path.GetFileName(child);
            var type = Examine(child);
            if (type is ExtractEntryType.Directory && !IsLinkSafe(child))
            {
                if (name.Equals(".git", StringComparison.OrdinalIgnoreCase))
                    continue;
                var display = DisplayFor(child, cwdReal, out var relative, out _);
                if (relative && ExcludedFolder(display, excludePaths))
                {
                    into.Add(new Candidate(child, true, Named: false, Fixed: InputReasons.Excluded));
                    continue;
                }
                Walk(child, cwdReal, excludePaths, into, ref other);
            }
            else
            {
                into.Add(new Candidate(child, type is ExtractEntryType.Directory, Named: false, Fixed: null));
            }
        }
    }

    /// <summary>D2's table for one candidate: the first row that applies. Null for a file counted only or judged before.</summary>
    private InputEntry? Judge(Candidate c, string cwdReal, IReadOnlyList<string> excludePaths, ref int other, HashSet<string> seen)
    {
        var display = DisplayFor(c.FullPath, cwdReal, out var relative, out var workTree);
        InputEntry NotRead(string reason, string? realPath = null, int? line = null, int? column = null) =>
            new(c.FullPath, c.IsFolder ? display + "/" : display, realPath, workTree, c.IsFolder, reason, line, column, null, null, null)
            { IsRelative = relative };

        if (c.Fixed is not null)
            return NotRead(c.Fixed);
        // A symbolic link, named or met (a folder link met in a walk lands here: Walk doesn't descend into it).
        if (IsLinkSafe(c.FullPath))
            return seen.Add("\0link:" + c.FullPath) ? NotRead(InputReasons.Symlink) : null;
        if (relative && ExcludedFile(display, excludePaths))
            return NotRead(InputReasons.Excluded);
        var type = Examine(c.FullPath);
        if (type is not ExtractEntryType.Regular)
            return NotRead(InputReasons.Unreadable);
        var name = Path.GetFileName(c.FullPath);
        if (IsCrashTemporary(name))
            return NotRead(InputReasons.CrashTemporary);
        if (IsHelmTemplate(c.FullPath))
            return NotRead(InputReasons.HelmTemplate);
        if (IsConfigLike(name))
            return NotRead(InputReasons.ConfigLike);
        var format = FormatOf(name);
        if (format is null)
        {
            if (c.Named)
                return NotRead(InputReasons.UnsupportedType);
            other++;
            return null;
        }
        var realPath = SafeRealPath(c.FullPath);
        if (realPath is null)
            return NotRead(InputReasons.Unreadable);
        if (!seen.Add(realPath))
            return null;
        // Brief B3a (GLM r4 M-6, r5 M-7): one file named in two spellings (a case-insensitive file system) is one input,
        // when its file ID and its real path ignoring case are both equal; the ID alone never merges two files.
        if (Safe(() => _facts.FileId(c.FullPath)) is { } id
            && !_ids.TryAdd((id.Volume, id.Index, realPath.ToUpperInvariant()), true))
            return null;
        // Brief B3a (GLM r2 M8): the link count on every OS, so no other link keeps the plaintext a rewrite replaced.
        var links = Safe(() => _facts.LinkCount(c.FullPath));
        if (links is null)
            return NotRead(InputReasons.Unreadable, realPath);
        if (links > 1)
            return NotRead(InputReasons.HardLink, realPath);
        if (!OperatingSystem.IsWindows())
        {
            var owner = Safe(() => _facts.Owner(c.FullPath));
            if (owner is null)
                return NotRead(InputReasons.Unreadable, realPath);
            if (owner != _facts.EffectiveUid)
                return NotRead(InputReasons.NotOwner, realPath);
            var mode = Safe(() => _facts.Mode(c.FullPath));
            if (mode is null)
                return NotRead(InputReasons.Unreadable, realPath);
            if ((mode & UnixFileMode.UserWrite) == 0)
                return NotRead(InputReasons.ReadOnly, realPath);
        }
        else
        {
            bool readOnly;
            try { readOnly = _facts.IsReadOnlyAttribute(c.FullPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return NotRead(InputReasons.Unreadable, realPath); }
            if (readOnly)
                return NotRead(InputReasons.ReadOnly, realPath);
        }
        return ReadFile(c, display, relative, workTree, realPath, format.Value);
    }

    /// <summary>The size cap before the parser, the strict decode, the reader, and the zeroing.</summary>
    private InputEntry ReadFile(Candidate c, string display, bool relative, string? workTree, string realPath, InputFormat format)
    {
        ReadDigest? digest = null;
        InputEntry Entry(string? reason, ReadResult? result = null, string? text = null, int? line = null, int? column = null) =>
            new(c.FullPath, display, realPath, workTree, false, reason, line, column, format, result, text) { IsRelative = relative, Digest = digest };

        byte[]? buffer = null;
        try
        {
            int count;
            try
            {
                using var stream = _facts.OpenRead(c.FullPath);
                var length = stream.Length;
                if (length > MaxFileBytes)
                    return Entry(InputReasons.TooLarge);
                buffer = new byte[(int)length + 1];
                BufferObserverForTests?.Invoke(buffer);
                count = 0;
                while (true)
                {
                    if (count == buffer.Length)
                    {
                        if (buffer.Length > MaxFileBytes)
                            break;
                        var grown = new byte[(int)Math.Min(MaxFileBytes + 1, (long)buffer.Length * 2)];
                        BufferObserverForTests?.Invoke(grown);
                        buffer.AsSpan(0, count).CopyTo(grown);
                        CryptographicOperations.ZeroMemory(buffer);
                        buffer = grown;
                    }
                    var n = stream.Read(buffer, count, buffer.Length - count);
                    if (n == 0)
                        break;
                    count += n;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Entry(InputReasons.Unreadable);
            }
            if (count > MaxFileBytes)
                return Entry(InputReasons.TooLarge);
            digest = new ReadDigest(count, SHA256.HashData(buffer.AsSpan(0, count)));
            string text;
            try
            {
                text = StrictUtf8.GetString(buffer, 0, count);
            }
            catch (DecoderFallbackException)
            {
                return Entry(InputReasons.NotUtf8);
            }
            if (format is InputFormat.Yaml)
            {
                var result = _yaml(text);
                return result.Failure is { } f ? Entry(f.Reason, line: f.Line, column: f.Column) : Entry(null, result, text);
            }
            var bytes = buffer.AsSpan(0, count).ToArray();
            try
            {
                var result = _json(bytes);
                // B4b D3: the text decoded above is kept for a completed read, with no second decode.
                return result.Failure is { } f ? Entry(f.Reason, line: f.Line, column: f.Column) : Entry(null, result) with { JsonText = text };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        finally
        {
            if (buffer is not null)
                CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>
    /// Brief B3a (#171), D10.1: the file read again through the same facts, at most <see cref="MaxFileBytes"/> + 1 bytes as
    /// the first read; its digest (the buffer zeroed after it). A larger file gives a length over the cap. Exceptions other
    /// than <see cref="OperationCanceledException"/> propagate (the caller makes them <c>write-failed</c>).
    /// </summary>
    public static ReadDigest Reread(IExtractFileFacts facts, string path)
    {
        var buffer = new byte[MaxFileBytes + 1];
        try
        {
            BufferObserverForTests?.Invoke(buffer);
            using var stream = facts.OpenRead(path);
            var count = 0;
            while (count < buffer.Length)
            {
                var n = stream.Read(buffer, count, buffer.Length - count);
                if (n == 0)
                    break;
                count += n;
            }
            return new ReadDigest(count, SHA256.HashData(buffer.AsSpan(0, count)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    // ------------------------------------------------------------------ rows

    /// <summary>A path named on the command line inside, or being, a `.git` folder (any segment, ignoring case).</summary>
    private static bool InsideGitFolder(string full)
    {
        var segments = full.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return segments.Any(s => s.Equals(".git", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// <c>&lt;name&gt;.&lt;12 of [0-9A-F]&gt;.tmp</c> whose name has a YAML or JSON extension (a WriteAtomic temporary, and from
    /// B3a a <c>ReplaceUserFile</c> temporary or backup, which may hold a file's original plaintext).
    /// </summary>
    internal static bool IsCrashTemporary(string name)
    {
        if (!name.EndsWith(".tmp", StringComparison.Ordinal) || name.Length < 18)
            return false;
        var hex = name.AsSpan(name.Length - 16, 12);
        if (name[name.Length - 17] != '.')
            return false;
        foreach (var ch in hex)
            if (ch is not (>= '0' and <= '9' or >= 'A' and <= 'F'))
                return false;
        return FormatOf(name[..^17]) is not null;
    }

    /// <summary>`*.tpl`, or a file below a folder named `templates` whose parent holds `Chart.yaml` (both ignoring case).</summary>
    private bool IsHelmTemplate(string full)
    {
        if (full.EndsWith(".tpl", StringComparison.OrdinalIgnoreCase))
            return true;
        for (var folder = Path.GetDirectoryName(full); folder is not null; folder = Path.GetDirectoryName(folder))
        {
            if (!Path.GetFileName(folder).Equals("templates", StringComparison.OrdinalIgnoreCase))
                continue;
            var parent = Path.GetDirectoryName(folder);
            if (parent is null)
                continue;
            try
            {
                if (Directory.EnumerateFiles(parent, "*", new EnumerationOptions { AttributesToSkip = 0, MatchCasing = MatchCasing.CaseSensitive })
                    .Any(f => Path.GetFileName(f).Equals("Chart.yaml", StringComparison.OrdinalIgnoreCase)))
                    return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // A parent that can't be listed holds no chart we can see.
            }
        }
        return false;
    }

    private static readonly string[] ConfigExtensions =
    [
        ".xml", ".config", ".toml", ".ini", ".cfg", ".conf", ".properties", ".tfvars", ".hcl", ".pem", ".key", ".p12", ".pfx",
        ".json5", ".jsonl", ".ndjson", ".json-seq",
    ];

    private static readonly string[] ConfigInfixes = [".yaml.", ".yml.", ".json.", ".jsonc."];

    internal static bool IsConfigLike(string name)
    {
        if (name.Equals(".env", StringComparison.OrdinalIgnoreCase) || name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase))
            return true;
        if (ConfigInfixes.Any(i => name.Contains(i, StringComparison.OrdinalIgnoreCase)))
            return true;
        var ext = Path.GetExtension(name);
        return ConfigExtensions.Any(e => e.Equals(ext, StringComparison.OrdinalIgnoreCase));
    }

    internal static InputFormat? FormatOf(string name) => Path.GetExtension(name).ToLowerInvariant() switch
    {
        ".yaml" or ".yml" => InputFormat.Yaml,
        ".json" or ".jsonc" => InputFormat.Json,
        _ => null,
    };

    /// <summary>D9: an `exclude_paths` entry names one file, or with a final `/**` everything below a folder.</summary>
    internal static bool ExcludedFile(string relative, IReadOnlyList<string> excludePaths) =>
        excludePaths.Any(e => e.EndsWith("/**", StringComparison.Ordinal)
            ? relative.StartsWith(e[..^2], StringComparison.Ordinal)
            : relative.Equals(e, StringComparison.Ordinal));

    /// <summary>A folder a `/**` entry matches (the folder itself, or one below it): listed once, not descended into.</summary>
    internal static bool ExcludedFolder(string relative, IReadOnlyList<string> excludePaths) =>
        excludePaths.Any(e => e.EndsWith("/**", StringComparison.Ordinal)
            && (relative + "/").StartsWith(e[..^2], StringComparison.Ordinal));

    // ------------------------------------------------------------------ paths

    /// <summary>
    /// D2's display path: the real path (of the folder, plus the entry's own name, so a link is named, not its target)
    /// relative to its work tree's root, or to the current folder's real path outside a work tree, with `/`; else the
    /// real path.
    /// </summary>
    private string DisplayFor(string full, string cwdReal, out bool relative, out string? workTree)
    {
        var parent = Path.GetDirectoryName(full);
        var parentReal = parent is null ? null : SafeRealPath(parent) ?? parent;
        var real = parentReal is null ? full : Path.Combine(parentReal, Path.GetFileName(full));
        workTree = parentReal is null ? null : WorkTreeOf(parentReal);
        var root = workTree ?? cwdReal;
        if (IsBelow(real, root))
        {
            relative = true;
            return Path.GetRelativePath(root, real).Replace(Path.DirectorySeparatorChar, '/');
        }
        relative = false;
        return real;
    }

    private static bool IsBelow(string path, string root)
    {
        var withSep = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        // Windows paths compare ignoring case (PR #521 review, GLM r1 M-6); Unix paths are ordinal.
        return path.StartsWith(withSep, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    /// <summary>The nearest folder at or above <paramref name="folder"/> holding a `.git` folder or file.</summary>
    internal string? WorkTreeOf(string folder)
    {
        for (var f = folder; f is not null; f = Path.GetDirectoryName(f))
            if (Examine(Path.Combine(f, ".git")) is ExtractEntryType.Directory or ExtractEntryType.Regular)
                return f;
        return null;
    }

    private ExtractEntryType? Examine(string path)
    {
        try { return _facts.EntryType(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private bool IsLinkSafe(string path)
    {
        try { return _facts.IsLink(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private string? SafeRealPath(string path)
    {
        try { return _facts.RealPath(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static (ulong Volume, ulong Index)? Safe(Func<(ulong Volume, ulong Index)?> call)
    {
        try { return call(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static T? Safe<T>(Func<T?> call) where T : struct
    {
        try { return call(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
}
