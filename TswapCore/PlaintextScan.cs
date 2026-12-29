using System.Text;
using System.Text.Json;
using SecretLocator;
using TswapCore.Broker;

namespace TswapCore;

/// <summary>Brief B6 (#171): <c>check --plaintext</c>'s walk and scan (D1-D8). Keeps no value and no exception message.</summary>
public static class PlaintextScan
{
    public const long MaxScanBytes = 16 * 1024 * 1024;
    public const long MaxParseBytes = 4 * 1024 * 1024;

    internal const string CouldNotRead = "couldn't be read; not scanned";
    internal const string CouldNotList = "a folder that couldn't be listed; not scanned";
    internal const string CouldNotExamine = "couldn't be examined; not scanned";
    internal const string Vanished = "disappeared during the scan; not scanned";
    internal const string NotRegular = "not a regular file; not read";
    internal const string LinkOutside = "a link to a path outside the folder; not followed";
    internal const string LinkUnresolved = "a link whose target couldn't be resolved or doesn't exist; not followed";
    internal const string LinkIntoGitObjects = "a link into a .git objects or lfs folder; not followed";
    internal const string TooLargeToScan = "larger than 16 MiB; not scanned";
    internal const string TooLargeToParse = "larger than 4 MiB; some spellings not checked";
    internal const string NotYaml = "not valid YAML as tswap reads it; some spellings not checked";
    internal const string NotJson = "not valid JSON as tswap reads it; some spellings not checked";

    /// <summary>A plaintext hit (<see cref="Token"/> set) or an unreadable entry (<see cref="Problem"/> set). Line 0: none.</summary>
    public sealed record Finding(string FilePath, int Line, string? Token, string? Problem);

    /// <summary>
    /// <see cref="FilesScanned"/>: files whose raw text was scanned (D5), D6's outcomes included; <see cref="SkippedLinks"/>:
    /// links inside the root (D4a); <see cref="SkippedGit"/>: `objects`/`lfs` folders inside a git directory (D4);
    /// <see cref="Markers"/>: Check.ScanContent of each file read, but those SkipsForMarkers names (D8).
    /// </summary>
    public sealed record Result(IReadOnlyList<Finding> Findings, int FilesScanned, int SkippedLinks, int SkippedGit,
        List<Check.MarkerRef> Markers);

    /// <summary>Test seams: the open in D5 (a test makes one file throw IOException, or counts opens) and the two limits.</summary>
    internal static Func<string, Stream>? OpenReadForTests;
    internal static long? MaxScanBytesForTests, MaxParseBytesForTests;

    /// <summary>Test seam: replaces a folder's listing (its entries' names; a test makes one throw DirectoryNotFoundException).</summary>
    internal static Func<string, IEnumerable<string>>? ListForTests;

    private static long ScanLimit => MaxScanBytesForTests ?? MaxScanBytes;
    private static long ParseLimit => MaxParseBytesForTests ?? MaxParseBytes;

    /// <summary>D4: every entry, hidden and system ones included (.NET's defaults skip dot-names on Unix, Hidden/System on Windows).</summary>
    private static readonly EnumerationOptions Listing = new()
    {
        AttributesToSkip = 0,
        IgnoreInaccessible = false,
        RecurseSubdirectories = false,
        ReturnSpecialDirectories = false,
    };

    /// <summary>D4a: link targets' <c>objects</c>/<c>lfs</c> segments keep the case they were written in on Windows and macOS.</summary>
    private static readonly StringComparison TargetNames =
        OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>An entry as D4's table classifies it, without following a link.</summary>
    private enum EntryKind { File, Folder, Link, NotRegular, Vanished, Unknown }

    /// <summary>The root checks of D4 (throws the D4 refusals as TswapException); call before unlocking.</summary>
    public static string ResolveRoot(string path)
    {
        var shown = Validation.TerminalSafeLine(path);
        var notFound = new TswapException($"Path not found: {shown}");
        var cantResolve = new TswapException($"Can't resolve the real path of {shown}; nothing was read.");
        string real;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                if (!File.Exists(path) && !Directory.Exists(path))
                    throw notFound;
                FileSystemInfo info = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
                real = info.LinkTarget is null
                    ? Path.GetFullPath(path)
                    : Path.GetFullPath((info.ResolveLinkTarget(returnFinalTarget: true) ?? throw cantResolve).FullName);
                // File.Exists is true for a dangling link itself (its own attributes); its target is what must be there.
                if (!File.Exists(real) && !Directory.Exists(real))
                    throw notFound;
            }
            else
            {
                var stat = BrokerNative.LStat(path) ?? throw cantResolve;
                if (stat.Type == BrokerNative.EntryType.Missing)
                    throw notFound;
                var resolved = BrokerNative.RealPath(path);
                if (resolved is null)
                    throw stat.Type == BrokerNative.EntryType.Symlink && LinkTargetMissing(path) ? notFound : cantResolve;
                real = resolved;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw cantResolve;
        }
        if (Classify(real, name: null) is not (EntryKind.File or EntryKind.Folder))
            throw new TswapException($"{shown} is not a regular file or folder; nothing was read.");
        return real;
    }

    /// <summary>Unix: whether a link's final target is missing (dangling), as <c>lstat</c> says.</summary>
    private static bool LinkTargetMissing(string link)
    {
        try
        {
            return new FileInfo(link).ResolveLinkTarget(returnFinalTarget: true) is { } target
                && BrokerNative.LStat(target.FullName) is { Type: BrokerNative.EntryType.Missing };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>D4-D8: one walk of <paramref name="path"/> (whose real path <see cref="ResolveRoot"/> returned), reading every file once.</summary>
    public static Result Scan(string path, string rootRealPath, SecretMatcher matcher)
    {
        var walk = new Walk(path, rootRealPath, matcher);
        if (Classify(rootRealPath, name: null) == EntryKind.Folder)
            walk.Tree();
        else
            walk.ReadFile(rootRealPath, path, Path.GetFileName(path));
        return walk.Result();
    }

    /// <summary>
    /// D4's table. <paramref name="name"/> is the listed name (null for the root and git's own names, which aren't checked
    /// for U+FFFD).
    /// </summary>
    private static EntryKind Classify(string fsPath, string? name)
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var attributes = File.GetAttributes(fsPath);
                var directory = attributes.HasFlag(FileAttributes.Directory);
                if (attributes.HasFlag(FileAttributes.ReparsePoint)
                    && (directory ? (FileSystemInfo)new DirectoryInfo(fsPath) : new FileInfo(fsPath)).LinkTarget is not null)
                    return EntryKind.Link;
                if (attributes.HasFlag(FileAttributes.Device))
                    return EntryKind.NotRegular;
                return directory ? EntryKind.Folder : EntryKind.File;
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
            {
                return EntryKind.Vanished;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return EntryKind.Unknown;
            }
        }
        // A Linux name that isn't valid UTF-8 is listed with U+FFFD in it, and lstat of that spelling would say Missing.
        if (name is not null && name.Contains('\uFFFD'))
            return EntryKind.Unknown;
        return BrokerNative.LStat(fsPath)?.Type switch
        {
            null => EntryKind.Unknown,
            BrokerNative.EntryType.Missing => EntryKind.Vanished,
            BrokerNative.EntryType.Regular => EntryKind.File,
            BrokerNative.EntryType.Directory => EntryKind.Folder,
            BrokerNative.EntryType.Symlink => EntryKind.Link,
            _ => EntryKind.NotRegular,
        };
    }

    /// <summary>D4: git's own test for a git directory, a regular file <c>HEAD</c> and a folder <c>refs</c>; anything unexaminable is not one.</summary>
    private static bool IsGitDirectory(string folder) =>
        Classify(Path.Combine(folder, "HEAD"), name: null) == EntryKind.File
        && Classify(Path.Combine(folder, "refs"), name: null) == EntryKind.Folder;

    private static bool IsGitStoreName(string name, StringComparison comparison) =>
        name.Equals("objects", comparison) || name.Equals("lfs", comparison);

    private enum Family { None, Yaml, Json }

    /// <summary>D2: YAML by the name's last part (CommentlessFiles.ByName's first rule), else JSON by CommentlessFiles.ByName.</summary>
    private static Family FamilyOf(string path)
    {
        var parts = Path.GetFileName(path).Split('.');
        if (parts.Length >= 2 && (parts[^1].Equals("yaml", StringComparison.OrdinalIgnoreCase) || parts[^1].Equals("yml", StringComparison.OrdinalIgnoreCase)))
            return Family.Yaml;
        return CommentlessFiles.ByName(path)?.Format == "JSON" ? Family.Json : Family.None;
    }

    /// <summary>D3: the start of every line; breaks are <c>\r\n</c>, <c>\n</c> and a lone <c>\r</c>.</summary>
    internal static List<int> LineStarts(string text)
    {
        List<int> starts = [0];
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                i++;
            if (text[i] is '\r' or '\n')
                starts.Add(i + 1);
        }
        return starts;
    }

    /// <summary>The 1-based line of a character offset (a binary search in the line starts).</summary>
    private static int LineOf(List<int> starts, int offset)
    {
        var at = starts.BinarySearch(offset);
        return at >= 0 ? at + 1 : ~at;
    }

    /// <summary>One walk's state: findings, counts and markers.</summary>
    private sealed class Walk(string path, string rootReal, SecretMatcher matcher)
    {
        private readonly List<Finding> _findings = [];
        private readonly List<Check.MarkerRef> _markers = [];
        private int _scanned, _skippedLinks, _skippedGit;

        /// <summary>One folder being walked: its paths and its listing, entries taken one at a time.</summary>
        private sealed class Frame(string fs, string shown, string relative, string[] names, bool gitDirectory)
        {
            public string Fs { get; } = fs;
            public string Shown { get; } = shown;
            public string Relative { get; } = relative;
            public string[] Names { get; } = names;
            public bool GitDirectory { get; } = gitDirectory;
            public int Next { get; set; }
        }

        public Result Result()
        {
            var ordered = _findings
                .OrderBy(f => f.FilePath, StringComparer.Ordinal).ThenBy(f => f.Line).ThenBy(f => f.Problem is null ? 1 : 0)
                .ThenBy(f => f.Problem ?? f.Token, StringComparer.Ordinal).ToList();
            return new Result(ordered, _scanned, _skippedLinks, _skippedGit, _markers);
        }

        private void Problem(string shown, string problem) => _findings.Add(new Finding(shown, 0, null, problem));

        /// <summary>D4: depth-first with an explicit stack; each entry classified, then read or walked, before the next.</summary>
        public void Tree()
        {
            Stack<Frame> stack = [];
            if (Open(rootReal, path, "") is { } root)
                stack.Push(root);
            while (stack.TryPeek(out var frame))
            {
                if (frame.Next == frame.Names.Length)
                {
                    stack.Pop();
                    continue;
                }
                var name = frame.Names[frame.Next++];
                var fs = Path.Combine(frame.Fs, name);
                var shown = Path.Combine(frame.Shown, name);
                var relative = frame.Relative.Length == 0 ? name : Path.Combine(frame.Relative, name);
                var kind = Classify(fs, name);
                // D4: git's object store and LFS content (a folder, or a link to an alternate store) are counted, not walked.
                if (frame.GitDirectory && kind is EntryKind.Folder or EntryKind.Link && IsGitStoreName(name, StringComparison.Ordinal))
                {
                    _skippedGit++;
                    continue;
                }
                switch (kind)
                {
                    case EntryKind.File:
                        ReadFile(fs, shown, relative);
                        break;
                    case EntryKind.Folder:
                        if (Open(fs, shown, relative) is { } next)
                            stack.Push(next);
                        break;
                    case EntryKind.Link:
                        Link(fs, shown);
                        break;
                    case EntryKind.NotRegular:
                        Problem(shown, NotRegular);
                        break;
                    case EntryKind.Vanished:
                        Problem(shown, Vanished);
                        break;
                    default:
                        Problem(shown, CouldNotExamine);
                        break;
                }
            }
        }

        /// <summary>D5: a folder's listing, materialised at once and sorted ordinally; null (reported) when it can't be listed.</summary>
        private Frame? Open(string fs, string shown, string relative)
        {
            string[] names;
            try
            {
                names = ListForTests is { } list
                    ? [.. list(fs)]
                    : [.. Directory.GetFileSystemEntries(fs, "*", Listing).Select(e => Path.GetFileName(e))];
            }
            catch (Exception e) when (e is DirectoryNotFoundException or FileNotFoundException)
            {
                Problem(shown, Vanished);
                return null;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Problem(shown, CouldNotList);
                return null;
            }
            Array.Sort(names, StringComparer.Ordinal);
            return new Frame(fs, shown, relative, names, IsGitDirectory(fs));
        }

        /// <summary>D4a: a link is never followed; it is counted (inside) or reported.</summary>
        private void Link(string fs, string shown)
        {
            string? real;
            try
            {
                FileSystemInfo info = OperatingSystem.IsWindows() && File.GetAttributes(fs).HasFlag(FileAttributes.Directory)
                    ? new DirectoryInfo(fs)
                    : new FileInfo(fs);
                var final = info.ResolveLinkTarget(returnFinalTarget: true);
                if (final is null || !(File.Exists(final.FullName) || Directory.Exists(final.FullName)))
                {
                    Problem(shown, LinkUnresolved);
                    return;
                }
                real = OperatingSystem.IsWindows() ? Path.GetFullPath(final.FullName) : BrokerNative.RealPath(fs);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                Problem(shown, LinkUnresolved);
                return;
            }
            if (real is null)
                Problem(shown, LinkUnresolved);
            else if (!Inside(real))
                Problem(shown, LinkOutside);
            else if (InsideGitStore(real))
                Problem(shown, LinkIntoGitObjects);
            else
                _skippedLinks++;
        }

        /// <summary>D4a: at or below the root's real path, ordinally on every OS.</summary>
        private bool Inside(string real) =>
            real == rootReal || real.StartsWith(
                rootReal.EndsWith(Path.DirectorySeparatorChar) ? rootReal : rootReal + Path.DirectorySeparatorChar, StringComparison.Ordinal);

        /// <summary>D4a: whether a target inside the root is at or below an <c>objects</c>/<c>lfs</c> of a git directory, below the root.</summary>
        private bool InsideGitStore(string real)
        {
            for (var current = real; current != rootReal;)
            {
                var parent = Path.GetDirectoryName(current);
                if (parent is null || parent.Length < rootReal.TrimEnd(Path.DirectorySeparatorChar).Length)
                    return false;
                if (IsGitStoreName(Path.GetFileName(current), TargetNames) && IsGitDirectory(parent))
                    return true;
                current = parent;
            }
            return false;
        }

        /// <summary>D5: a bounded read, decoded as File.ReadAllText decodes; the buffer zeroed on every path.</summary>
        public void ReadFile(string fs, string shown, string relative)
        {
            Stream stream;
            try
            {
                stream = OpenReadForTests?.Invoke(fs) ?? new FileStream(fs, FileMode.Open, FileAccess.Read, FileShare.Read);
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
            {
                Problem(shown, Vanished);
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Problem(shown, CouldNotRead);
                return;
            }
            var limit = ScanLimit;
            byte[] buffer = [];
            var n = 0;
            try
            {
                string text;
                using (stream)
                {
                    long length = 0;
                    try
                    {
                        if (stream.CanSeek)
                            length = stream.Length;
                    }
                    catch (Exception e) when (e is IOException or NotSupportedException)
                    {
                        length = 0;
                    }
                    buffer = new byte[(int)Math.Clamp(length + 1, 1, limit + 1)];
                    while (true)
                    {
                        if (n == buffer.Length)
                        {
                            if (buffer.Length > limit)
                                break;
                            var bigger = new byte[(int)Math.Min(limit + 1, 2L * buffer.Length)];
                            buffer.AsSpan(0, n).CopyTo(bigger);
                            Array.Clear(buffer, 0, n);
                            buffer = bigger;
                        }
                        var read = stream.Read(buffer, n, buffer.Length - n);
                        if (read == 0)
                            break;
                        n += read;
                    }
                }
                if (n > limit)
                {
                    Problem(shown, TooLargeToScan);
                    return;
                }
                using (var bytes = new MemoryStream(buffer, 0, n, writable: false))
                using (var reader = new StreamReader(bytes, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
                    text = reader.ReadToEnd();
                _scanned++;
                ScanText(shown, relative, text, n);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Problem(shown, CouldNotRead);
            }
            finally
            {
                Array.Clear(buffer, 0, n);
            }
        }

        /// <summary>D1-D3, D6, D8: the raw scan, the decoded scan of YAML and JSON, and the markers, all from one text.</summary>
        private void ScanText(string shown, string relative, string text, int bytesRead)
        {
            HashSet<(int Line, string? Token, string? Problem)> found = [];
            var starts = LineStarts(text);
            HashSet<string> rawTokens = new(StringComparer.Ordinal);
            foreach (var span in matcher.Matches(text))
            {
                found.Add((LineOf(starts, span.Start), span.Token, null));
                rawTokens.Add(span.Token);
            }

            void Decoded(string value, int line)
            {
                foreach (var span in matcher.Matches(value, decodeEscapes: false))
                {
                    if (!rawTokens.Contains(span.Token))
                        found.Add((line, span.Token, null));
                }
                if (value.AsSpan().IndexOfAny(" \t\r\n") < 0)
                    return;
                var stripped = value.Replace(" ", "").Replace("\t", "").Replace("\r", "").Replace("\n", "");
                foreach (var span in matcher.Matches(stripped, decodeEscapes: false))
                {
                    if (!rawTokens.Contains(span.Token))
                        found.Add((line, span.Token, null));
                }
            }

            var family = FamilyOf(shown);
            if (family != Family.None)
            {
                if (bytesRead > ParseLimit)
                    found.Add((0, null, TooLargeToParse));
                else if (!string.IsNullOrWhiteSpace(text))
                {
                    var decodes = family == Family.Yaml ? DecodeYaml(text, starts, Decoded) : DecodeJson(text, starts, Decoded);
                    if (!decodes)
                        found.Add((0, null, family == Family.Yaml ? NotYaml : NotJson));
                }
            }

            foreach (var (line, token, problem) in found)
                _findings.Add(new Finding(shown, line, token, problem));
            if (!Check.SkipsForMarkers(relative))
                _markers.AddRange(Check.ScanContent(shown, text));
        }

        /// <summary>D2: every YAML scalar, at its start's line; false when the reader refuses the text.</summary>
        private static bool DecodeYaml(string text, List<int> starts, Action<string, int> decoded)
        {
            var read = YamlScalarReader.Read(text);
            if (read.Failure is not null)
                return false;
            foreach (var scalar in read.Scalars)
            {
                if (scalar.Value is { } value)
                    decoded(value, LineOf(starts, scalar.Start));
            }
            return true;
        }

        /// <summary>
        /// D2, D6: every JSON scalar, at its start's line (byte offsets turned into characters incrementally); the whole text,
        /// or each non-empty line when the whole text doesn't read and has more than one (JSON Lines). False when it doesn't
        /// decode, or a string or property name can't be decoded.
        /// </summary>
        private static bool DecodeJson(string text, List<int> starts, Action<string, int> decoded)
        {
            List<(int CharStart, byte[] Bytes, ReadResult Read)> documents = [];
            List<byte[]> read = [];
            try
            {
                var whole = Encoding.UTF8.GetBytes(text);
                read.Add(whole);
                var wholeRead = JsonScalarReader.Read(whole);
                documents.Add((0, whole, wholeRead));
                if (wholeRead.Failure is not null)
                {
                    List<(int Start, int End)> lines = [];
                    for (var i = 0; i < starts.Count; i++)
                    {
                        var start = starts[i];
                        var end = i + 1 < starts.Count ? starts[i + 1] : text.Length;
                        while (end > start && text[end - 1] is '\r' or '\n')
                            end--;
                        if (end > start && text[start] == '\u001E')
                            start++;
                        if (!string.IsNullOrWhiteSpace(text[start..end]))
                            lines.Add((start, end));
                    }
                    if (lines.Count < 2)
                        return false;
                    foreach (var (start, end) in lines)
                    {
                        var bytes = Encoding.UTF8.GetBytes(text[start..end]);
                        read.Add(bytes);
                        var lineRead = JsonScalarReader.Read(bytes);
                        documents.Add((start, bytes, lineRead));
                        if (lineRead.Failure is not null)
                            return false;
                    }
                    documents.RemoveAt(0);
                }
                var undecodable = false;
                foreach (var (charStart, bytes, document) in documents)
                {
                    int bytePosition = 0, charPosition = 0;
                    foreach (var scalar in document.Scalars.OrderBy(s => s.Start))
                    {
                        charPosition += Encoding.UTF8.GetCharCount(bytes.AsSpan(bytePosition, scalar.Start - bytePosition));
                        bytePosition = scalar.Start;
                        if (scalar.Value is { } value)
                            decoded(value, LineOf(starts, charStart + charPosition));
                        else if (scalar.IsKey || scalar.JsonType == JsonTokenType.String)
                            undecodable = true;
                    }
                }
                return !undecodable;
            }
            finally
            {
                foreach (var bytes in read)
                    Array.Clear(bytes);
            }
        }
    }
}
