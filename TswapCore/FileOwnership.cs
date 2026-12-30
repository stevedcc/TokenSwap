using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace TswapCore;

/// <summary>
/// The Unix calls <see cref="DirectoryOwnerMatcher"/> needs, behind an interface so tests can
/// fake them (no real root needed). <see cref="UnixOwnership"/> is the real one.
/// </summary>
public interface IUnixOwnership
{
    /// <summary>True when the process runs as root (sudo).</summary>
    bool IsPrivileged { get; }

    /// <summary>The process's effective uid.</summary>
    uint EffectiveUid { get; }

    /// <summary>
    /// The owner and group of <paramref name="path"/> itself (<c>lstat</c>: a symlink's own owner,
    /// not its target's), or null when they can't be read.
    /// </summary>
    (uint Uid, uint Gid)? GetOwner(string path);

    /// <summary>
    /// Switches the effective uid and gid to <paramref name="uid"/>/<paramref name="gid"/> (with no
    /// supplementary groups) until the result is disposed; <paramref name="path"/> is for the
    /// message. Throws <see cref="OwnerSwitchException"/>, having changed nothing, when the switch fails.
    /// </summary>
    IDisposable ActAs(uint uid, uint gid, string path);
}

/// <summary>
/// A path's permission bits (brief T19: the privileged libfido2 checks), beside <see cref="IUnixOwnership"/> so tests
/// can fake both. the loader's own reader is the real one.
/// </summary>
public interface IUnixFileModes
{
    /// <summary>The mode of <paramref name="path"/> (<see cref="File.GetUnixFileMode(string)"/>), or null when it can't be read.</summary>
    UnixFileMode? GetMode(string path);
}

/// <summary>What <see cref="DirectoryOwnerMatcher.Tighten"/> did (brief T36, #347).</summary>
public enum TightenResult
{
    Unchanged,
    Tightened,
    OwnedByAnother,
    ModeKept,
}

/// <summary>
/// Brief T36: the real <see cref="IUnixFileModes"/> of <see cref="DirectoryOwnerMatcher.Tighten"/>: the mode, or null
/// when it can't be read.
/// </summary>
internal sealed class UnixFileModeReader : IUnixFileModes
{
    public UnixFileMode? GetMode(string path)
    {
        if (OperatingSystem.IsWindows())
            return null;
        try
        {
            return File.GetUnixFileMode(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

/// <summary>
/// Brief T36 (#347): the warnings both stores print for a path <see cref="DirectoryOwnerMatcher.Tighten"/> could not
/// narrow (<see cref="TightenResult.OwnedByAnother"/>, <see cref="TightenResult.ModeKept"/>, or the change threw).
/// </summary>
internal static class LooseModeTexts
{
    public static string OwnedByAnother(string path) =>
        $"Warning: could not narrow the permissions of {path} (it belongs to another user, so tswap leaves it as it is).";

    public static string ModeKept(string path, UnixFileMode mode) =>
        $"Warning: could not narrow the permissions of {path} (the file system kept mode {Convert.ToString((int)mode, 8).PadLeft(4, '0')}).";

    public static string Failed(string path, Exception ex) =>
        $"Warning: could not narrow the permissions of {path} ({ex.Message}).";

    /// <summary>The warning for <paramref name="result"/>, or null when there is none.</summary>
    public static string? For(TightenResult result, string path, IUnixFileModes modes) => result switch
    {
        TightenResult.OwnedByAnother => OwnedByAnother(path),
        TightenResult.ModeKept => ModeKept(path, modes.GetMode(path) ?? 0),
        _ => null,
    };
}

/// <summary>
/// T12 fix round 1: acting as a folder's owner failed: the switch itself, or its setup (reading this
/// process's groups in <see cref="IUnixOwnership.ActAs"/>; at the Secure Enclave's scope also reading
/// the folder's owner, round 2). Nothing was done as either identity. A hard stop:
/// <c>VaultUnlocker</c> passes it through unchanged, never adding its other-machine hint or trying
/// other slots after it, for any backend.
/// </summary>
public sealed class OwnerSwitchException(string message, int exitCode = 1) : TswapException(message, exitCode);

/// <summary>
/// Every file tswap reads or writes in a vault folder or as a command's output (config, secrets,
/// backups, receipts, request, approve and export files) goes through here. Files are created
/// mode 0600 (whatever the umask) under a random temp name with <c>O_EXCL</c>, then renamed over
/// the target (which replaces a symlink there instead of writing through it). New folders are 0700.
/// <para>
/// T5: run as root (sudo) on a folder owned by another user (the vault's user, via
/// <c>SUDO_USER</c> or <c>TSWAP_CONFIG_DIR</c>), tswap does that file work <b>as the folder's
/// owner</b> (effective uid and gid, no supplementary groups; the <c>sudoedit</c> approach), and
/// keeps root only for the hardware (except the Secure Enclave: brief T12 runs it as the same
/// owner, <c>TswapCli.OwnerScopedHardwareService</c>). So files come out owned by that user, and anything the user
/// planted in their own folder (a symlink to <c>/etc/shadow</c>, a folder swapped for a link
/// halfway through) gets no further than the user's own rights. Chowning as root instead (the
/// first fix) followed such links, on the read side too (reviews by MiMo and GLM).
/// </para>
/// <para>
/// The owner is read with <c>lstat</c>, of the nearest existing folder: a user can only create
/// entries they own, so a planted link makes tswap act as that user, never as root. A folder that
/// really is root's (or this uid's) is worked on unchanged. Windows and unprivileged runs: no switch.
/// </para>
/// <para>
/// The switch is process-wide (see <see cref="UnixOwnership"/>), so calls must not overlap:
/// tswap's CLI does all of this on one thread, one operation at a time.
/// </para>
/// </summary>
/// <param name="time">The clock of the orphan temp file sweep's one-hour cutoff (null: the system clock).</param>
/// <param name="modes">Brief T36: how <see cref="Tighten"/> reads a mode (null: <see cref="File.GetUnixFileMode(string)"/>).</param>
public sealed class DirectoryOwnerMatcher(IUnixOwnership? ownership = null, TimeProvider? time = null, IUnixFileModes? modes = null)
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode FolderOwnerOnly = OwnerOnly | UnixFileMode.UserExecute;

    private readonly IUnixOwnership _ownership = ownership ?? new UnixOwnership();
    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly IUnixFileModes _modes = modes ?? new UnixFileModeReader();

    /// <summary>The matcher every real <see cref="Storage"/> uses.</summary>
    public static DirectoryOwnerMatcher Default { get; } = new();

    /// <summary>
    /// The identity seam this matcher applies (brief T17 task 11: <c>tswap agent</c> reads the euid and the vault
    /// owner's uid through it, so tests that fake root fake it for the agent too).
    /// </summary>
    public IUnixOwnership Ownership => _ownership;

    /// <summary>Brief T36: the mode seam <see cref="Tighten"/> reads through (the stores name a kept mode with it).</summary>
    internal IUnixFileModes Modes => _modes;

    /// <summary>
    /// Replaces <paramref name="path"/> atomically: a new temp file in the same folder, then a
    /// rename over the name. An existing regular file keeps a mode the user chose for it, unless
    /// <paramref name="keepMode"/> is false: then it is 0600 whatever mode it had (task 4b fix round: the
    /// YubiKey slot hint recovers from a file chmodded away).
    /// <para>
    /// #524: over an existing file on Windows this is <c>File.Replace</c> with a backup name, by
    /// <see cref="ReplaceUserFile"/>'s rule: a failure that may have moved the file away deletes nothing, and the
    /// <see cref="IOException"/> says where each copy is. A failure that left the file in place throws as it always did. After
    /// a replace the backup is deleted; one that can't be stays, and <see cref="KeptBackupWarning"/> names it.
    /// </para>
    /// </summary>
    public void WriteAtomic(string path, ReadOnlySpan<byte> bytes, bool keepMode = true)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath);
        var calls = WriteAtomicCalls;
        var tmp = TemporaryName(fullPath, calls);
        var replace = false;
        try
        {
            using (var stream = CreateNew(tmp))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            var existing = new FileInfo(fullPath);
            replace = (calls.Windows ?? OperatingSystem.IsWindows()) && existing.Exists;
            if (!replace)
            {
                // Keep a mode the user chose for this file (e.g. a tightened one); never copied from
                // a symlink's target.
                if (keepMode && !OperatingSystem.IsWindows() && existing.Exists && existing.LinkTarget is null)
                    File.SetUnixFileMode(tmp, existing.UnixFileMode);
                File.Move(tmp, fullPath, overwrite: true);
            }
        }
        catch
        {
            try { File.Delete(tmp); } catch { /* best-effort cleanup */ }
            throw;
        }
        // Outside the try: its catch deletes the temporary file, which can be the only copy left under a known name.
        if (replace)
            ReplaceExisting(fullPath, tmp, calls);
    }

    /// <summary>The system calls of <see cref="WriteAtomic"/>'s Windows path (tests set this matcher's own).</summary>
    internal ReplaceCalls WriteAtomicCalls { get; init; } = ReplaceCalls.Real;

    /// <summary>Told of a backup <see cref="WriteAtomic"/> couldn't delete after a replace (it holds what the file held before).</summary>
    internal Action<string> KeptBackupWarning { get; init; } = Console.Error.WriteLine;

    /// <summary>
    /// <see cref="WriteAtomic"/> over an existing file on Windows. <c>File.Replace</c> keeps the destination's ACLs and
    /// attributes (no symlink-follow concern there: nothing runs as another account). The backup's name ends in
    /// <c>.bak</c>, not <c>.tmp</c>: <see cref="SweepOrphanTempFiles"/> must never delete the only copy of the file.
    /// </summary>
    private void ReplaceExisting(string path, string temporary, ReplaceCalls calls)
    {
        var backup = $"{path}.{calls.RandomHex()}.bak";
        var outcome = ReplaceByName(path, temporary, backup, calls, out var error);
        switch (outcome.Status)
        {
            case ReplaceStatus.Replaced:
                // A second try: a scanner can hold a file that has just been renamed. Also after a replace that finished although
                // it reported an error: the new version is in place, so the backup has done its work.
                if (outcome.BackupLeft && !calls.TryDelete(backup))
                    KeptBackupWarning($"Warning: {path} was written, but tswap couldn't delete {backup}, which holds what it held before. Delete it by hand.");
                return;
            case ReplaceStatus.Unchanged when outcome.TemporaryLeft:
                throw new IOException($"{error!.Message} {path} is unchanged; the version that wasn't saved is left in {temporary}.", error);
            case ReplaceStatus.Unchanged:
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(error!);
                return;
            case ReplaceStatus.OriginalAtBackup:
                throw new IOException(
                    $"Replacing {path} failed half-way ({error!.Message}), and there is no file at that name now. Nothing was deleted: " +
                    $"what it held before is in {backup}, and the new version is in {temporary}. Rename the one you want back to " +
                    $"{Path.GetFileName(path)}.", error);
            case ReplaceStatus.Unknown when calls.Probe(path) is ProbeResult.Absent && calls.Probe(backup) is ProbeResult.Absent:
                throw new IOException(
                    $"Replacing {path} failed ({error!.Message}): the file is gone, and there is no copy of what it held before. " +
                    $"Nothing was deleted by tswap: the new version is in {temporary}.", error);
            default:
                throw new IOException(
                    $"Replacing {path} failed ({error!.Message}), and tswap can't tell which copy is where. Nothing was deleted: " +
                    $"look for what it held before in {path} or {backup}, and for the new version in {temporary} or {path}.", error);
        }
    }

    /// <summary>
    /// Brief T6 decision 10 / issue #137 work item 1: <see cref="WriteAtomic"/> for files that may
    /// live in a synced or network folder (records, the keyring). The temp file is opened with
    /// <see cref="FileOptions.WriteThrough"/> and flushed to disk, then renamed with a plain
    /// <see cref="File.Move(string, string, bool)"/> (never <see cref="File.Replace(string, string, string?)"/>,
    /// which some SMB servers implement badly), then the folder entry is fsynced (Unix, best
    /// effort). A symlink at the path is replaced, never written through. New files are 0600; an
    /// existing regular file's mode is not carried over (the vault folder's files are 0600).
    /// </summary>
    public void WriteDurable(string path, ReadOnlySpan<byte> bytes)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath);
        var tmp = TemporaryName(fullPath, ReplaceCalls.Real);
        try
        {
            using (var stream = CreateNew(tmp, FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(tmp, fullPath, overwrite: true);
        }
        catch
        {
            try { File.Delete(tmp); } catch { /* best-effort cleanup */ }
            throw;
        }
        Keyring.UnixDirectoryFsync.TryFsync(Path.GetDirectoryName(fullPath)!);
        SweepOrphanTempFiles(Path.GetDirectoryName(fullPath)!);
    }

    private static readonly System.Text.RegularExpressions.Regex OrphanTempFile =
        new(@"\.[0-9A-F]{12}\.tmp\z", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1));

    /// <summary>
    /// Fix round 1 (C, GLM M-7): temp files of this writer (<c>&lt;name&gt;.&lt;12 hex&gt;.tmp</c>)
    /// left by a crash, untouched for over an hour, are removed on the next durable write of that
    /// folder (as its owner). Younger ones may belong to a write in flight. Best effort.
    /// </summary>
    private void SweepOrphanTempFiles(string folder)
    {
        try
        {
            using var _ = AsOwnerOf(Path.Combine(folder, "x"));
            var cutoff = _time.GetUtcNow().UtcDateTime.AddHours(-1);
            foreach (var file in Directory.EnumerateFiles(folder))
            {
                var info = new FileInfo(file);
                if (OrphanTempFile.IsMatch(info.Name) && info.LinkTarget is null && info.LastWriteTimeUtc < cutoff)
                    info.Delete();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException)
        {
            // Best effort: an orphan left in place is harmless (never read as a record).
        }
    }

    /// <summary>Deletes <paramref name="path"/> (as its folder's owner); a missing file is not an error.</summary>
    public void Delete(string path)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath);
        File.Delete(fullPath);
    }

    /// <summary>
    /// Renames <paramref name="source"/> to <paramref name="destination"/> in the same folder (as
    /// the folder's owner), never overwriting; works for files and folders.
    /// </summary>
    public void Move(string source, string destination)
    {
        var fullSource = Path.GetFullPath(source);
        var fullDestination = Path.GetFullPath(destination);
        using var _ = AsOwnerOf(fullDestination);
        if (Directory.Exists(fullSource) && new DirectoryInfo(fullSource).LinkTarget is null)
            Directory.Move(fullSource, fullDestination);
        else
            File.Move(fullSource, fullDestination, overwrite: false);
    }

    /// <summary>Deletes the folder <paramref name="path"/> and everything in it (as its parent's owner); never follows links.</summary>
    public void DeleteDirectory(string path)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath);
        if (new DirectoryInfo(fullPath).LinkTarget is not null)
            File.Delete(fullPath); // a link to a folder: remove the link only
        else if (Directory.Exists(fullPath))
            Directory.Delete(fullPath, recursive: true);
    }

    /// <summary>
    /// Deletes the folder <paramref name="path"/> only if it is empty (non-recursive; an
    /// <see cref="IOException"/> otherwise), as its parent's owner.
    /// </summary>
    public void DeleteEmptyDirectory(string path)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath);
        Directory.Delete(fullPath, recursive: false);
    }

    /// <summary>
    /// Runs <paramref name="action"/> as the owner of <paramref name="path"/>'s nearest existing
    /// folder (see the type's comment): for folder listings and mode changes in a vault folder.
    /// </summary>
    public T AsOwner<T>(string path, Func<T> action)
    {
        using var _ = AsOwnerOf(Path.GetFullPath(path));
        return action();
    }

    /// <summary>Creates <paramref name="path"/>, which must not exist (<see cref="IOException"/> if it does).</summary>
    public void WriteNew(string path, ReadOnlySpan<byte> bytes)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath);
        var created = false;
        try
        {
            using var stream = CreateNew(fullPath);
            created = true;
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
        catch when (created)
        {
            try { File.Delete(fullPath); } catch { /* best-effort cleanup */ }
            throw;
        }
    }

    /// <summary>
    /// Reads <paramref name="path"/> (as its folder's owner, see the type's comment). A file that
    /// owner can't read is a <see cref="TswapException"/>: for a regular file (typically left
    /// root-owned by an earlier <c>sudo tswap</c>) with the <c>chown</c> that fixes it, never for a
    /// symlink (chown would follow it to whatever it points at).
    /// </summary>
    public byte[] ReadAllBytes(string path)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath, out var owner);
        try
        {
            return File.ReadAllBytes(fullPath);
        }
        catch (UnauthorizedAccessException) when (owner is { } o)
        {
            if (new FileInfo(fullPath).LinkTarget is not null)
                throw new TswapException(
                    $"{fullPath} is a symlink its folder's owner (uid {o.Uid}) can't read through; " +
                    "tswap won't read it as root. Replace it with the real file.");
            // -h: if a link is swapped in after the check above, chown changes the link, not its target.
            throw new TswapException(
                $"{fullPath} can't be read by its folder's owner (uid {o.Uid}); an earlier 'sudo tswap' " +
                "probably left it (or a folder above it) owned by root. If the file is root's, fix it with: " +
                $"sudo chown -h {o.Uid}:{o.Gid} {ShellQuote(fullPath)}");
        }
    }

    /// <summary>True when <paramref name="path"/> is an existing file (as its folder's owner).</summary>
    public bool FileExists(string path)
    {
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath);
        return File.Exists(fullPath);
    }

    /// <summary>
    /// Creates <paramref name="path"/> and missing parents, each mode 0700 on Unix whatever the
    /// umask (brief T6: .NET applies the mode to the last folder only, so each level is made here).
    /// </summary>
    public void CreateDirectory(string path)
    {
        var fullPath = Path.GetFullPath(path);
        if (Directory.Exists(fullPath))
            return;
        using var _ = AsOwnerOf(fullPath);
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(fullPath);
            return;
        }
        var missing = new Stack<string>();
        for (var dir = fullPath; dir is not null && !Directory.Exists(dir); dir = Path.GetDirectoryName(dir))
            missing.Push(dir);
        foreach (var dir in missing)
        {
            Directory.CreateDirectory(dir, FolderOwnerOnly);
            File.SetUnixFileMode(dir, FolderOwnerOnly); // mkdir applies the umask
        }
    }

    /// <summary>
    /// Brief T6 decision 10 (#194): narrows <paramref name="path"/> to 0700 (a folder) or 0600 (a
    /// regular file) when its mode is wider, as the folder's owner. A symlink is never changed (nor
    /// followed). Windows: no change (profile ACLs).
    /// <para>Brief T36 (#347): only a path owned by the identity doing the work (the folder's owner switched to under
    /// sudo, otherwise the effective uid) is changed; another user's, or one whose owner can't be read, is
    /// <see cref="TightenResult.OwnedByAnother"/>. The owner is read only once the mode was found wider, so a tight
    /// vault costs no extra <c>lstat</c>. After the change the mode is read back: a file system that keeps its own
    /// mode (a CIFS mount with fixed modes, exFAT) is <see cref="TightenResult.ModeKept"/>, never claimed as narrowed.
    /// An <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/> of the change itself propagates.</para>
    /// </summary>
    public TightenResult Tighten(string path)
    {
        if (OperatingSystem.IsWindows())
            return TightenResult.Unchanged;
        var fullPath = Path.GetFullPath(path);
        using var _ = AsOwnerOf(fullPath, out var switchedTo);
        var info = new FileInfo(fullPath);
        if (info.LinkTarget is not null)
            return TightenResult.Unchanged;
        UnixFileMode limit;
        if (Directory.Exists(fullPath))
            limit = FolderOwnerOnly;
        else if (info.Exists)
            limit = OwnerOnly;
        else
            return TightenResult.Unchanged;
        if (_modes.GetMode(fullPath) is not { } mode || (mode & ~limit) == 0)
            return TightenResult.Unchanged;
        var workingUid = switchedTo?.Uid ?? _ownership.EffectiveUid;
        if (_ownership.GetOwner(fullPath) is not { } owner || owner.Uid != workingUid)
            return TightenResult.OwnedByAnother;
        File.SetUnixFileMode(fullPath, mode & limit);
        return _modes.GetMode(fullPath) is { } after && (after & ~limit) != 0 ? TightenResult.ModeKept : TightenResult.Tightened;
    }

    /// <summary>
    /// Acts as the owner of <paramref name="fullPath"/>'s nearest existing parent folder until
    /// disposed, when privileged and that owner is another uid (see the type's comment).
    /// Privileged and the owner unreadable: refuses, before anything is read or written.
    /// </summary>
    private IDisposable? AsOwnerOf(string fullPath) => AsOwnerOf(fullPath, out _);

    /// <param name="owner">The identity switched to, or null when there was no switch.</param>
    private IDisposable? AsOwnerOf(string fullPath, out (uint Uid, uint Gid)? owner)
    {
        owner = null;
        if (OperatingSystem.IsWindows() || !_ownership.IsPrivileged)
            return null;
        var directory = Path.GetDirectoryName(fullPath);
        while (directory is not null && !Directory.Exists(directory) && !File.Exists(directory))
            directory = Path.GetDirectoryName(directory);
        if (directory is null)
            return null;
        if (_ownership.GetOwner(directory) is not { } folderOwner)
            throw new TswapException(
                $"Running as root, but could not read the owner of {directory}; refusing to touch " +
                $"{Path.GetFileName(fullPath)} there as root.");
        if (folderOwner.Uid == _ownership.EffectiveUid)
            return null;
        var scope = _ownership.ActAs(folderOwner.Uid, folderOwner.Gid, fullPath);
        owner = folderOwner;
        return scope;
    }

    /// <summary>Single-quotes <paramref name="value"/> for a POSIX shell.</summary>
    private static string ShellQuote(string value) => "'" + value.Replace("'", "'\\''") + "'";

    /// <summary>Test seam (brief B3a): the system calls of <see cref="ReplaceUserFile"/> (null: the real ones).</summary>
    public static ReplaceCalls? ReplaceCallsForTests { get; set; }

    /// <summary>
    /// Brief B3a (#171), D10: replaces a user's file <paramref name="path"/> (a real path) with <paramref name="bytes"/>,
    /// keeping its mode and group (Unix) or its ACL and attributes (Windows, <c>File.Replace</c> with a backup name). The one
    /// rule: the temporary file is deleted only when the target is confirmed present and no backup of it exists, and the
    /// backup only after a successful replace; otherwise nothing is deleted and the outcome says where every copy is. Never
    /// throws for a failed replace (every step's exception becomes an outcome); <see cref="OperationCanceledException"/>
    /// is not caught. <paramref name="windows"/> picks the platform's path (tests drive both through
    /// <see cref="ReplaceCallsForTests"/>).
    /// </summary>
    public static ReplaceOutcome ReplaceUserFile(string path, byte[] bytes, bool? windows = null)
    {
        var calls = ReplaceCallsForTests ?? ReplaceCalls.Real;
        var temporary = TemporaryName(path, calls);
        return windows ?? calls.Windows ?? OperatingSystem.IsWindows()
            ? ReplaceWindows(path, bytes, temporary, TemporaryName(path, calls), calls)
            : ReplaceUnix(path, bytes, temporary, calls);
    }

    /// <summary>
    /// <c>&lt;name&gt;.&lt;12 upper-case hex&gt;.tmp</c> beside the target (a crash temporary the walk names).
    /// <see cref="WriteAtomic"/> passes <see cref="WriteAtomicCalls"/> and <see cref="WriteDurable"/>
    /// <see cref="ReplaceCalls.Real"/>: their names never come from <see cref="ReplaceCallsForTests"/>.
    /// </summary>
    private static string TemporaryName(string path, ReplaceCalls calls) => $"{path}.{calls.RandomHex()}.tmp";

    private static ReplaceOutcome ReplaceUnix(string path, byte[] bytes, string temporary, ReplaceCalls calls)
    {
        var cause = UnchangedCause.Failed;
        uint? gid = null;
        try
        {
            var original = calls.Stat(path) ?? throw new IOException("the target can't be examined");
            using (var stream = calls.CreateTemporary(temporary, windows: false))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
                var own = calls.Fstat(stream) ?? throw new IOException("the temporary file can't be examined");
                // MiMo r3 M-4: chown only when the group differs; then chmod (a chown clears set-id bits); then read it back.
                if (own.Gid != original.Gid && calls.Fchown(stream, original.Gid) != 0)
                {
                    (cause, gid) = (UnchangedCause.Group, original.Gid);
                    return Unchanged(path, temporary, calls, cause, gid);
                }
                if (calls.Fchmod(stream, original.Mode) != 0 || calls.Fstat(stream) is not { } after || after.Mode != original.Mode)
                {
                    cause = UnchangedCause.Mode;
                    return Unchanged(path, temporary, calls, cause, gid);
                }
            }
            if (calls.Rename(temporary, path) != 0)
                return Unchanged(path, temporary, calls, cause, gid);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Unchanged(path, temporary, calls, cause, gid);
        }
        // GLM r5 M-3: after a successful rename the file is replaced whatever the folder fsync does.
        try
        {
            calls.FsyncFolder(Path.GetDirectoryName(path)!);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The data was fsynced before the rename.
        }
        return new ReplaceOutcome(ReplaceStatus.Replaced, path, temporary, null);
    }

    /// <summary>A failure before the rename: the temporary file is deleted only once the target is confirmed present.</summary>
    private static ReplaceOutcome Unchanged(string path, string temporary, ReplaceCalls calls, UnchangedCause cause, uint? gid)
    {
        if (calls.Probe(path) is not ProbeResult.Present)
            return new ReplaceOutcome(ReplaceStatus.Unknown, path, temporary, null);
        var left = calls.Probe(temporary) is not ProbeResult.Absent && !calls.TryDelete(temporary);
        return new ReplaceOutcome(ReplaceStatus.Unchanged, path, temporary, null) { Cause = cause, Gid = gid, TemporaryLeft = left };
    }

    private static ReplaceOutcome ReplaceWindows(string path, byte[] bytes, string temporary, string backup, ReplaceCalls calls)
    {
        try
        {
            using (var stream = calls.CreateTemporary(temporary, windows: true))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return AfterFailedReplace(path, temporary, backup, calls);
        }
        return ReplaceByName(path, temporary, backup, calls, out _);
    }

    /// <summary>
    /// <c>File.Replace</c> of <paramref name="path"/> by the written <paramref name="temporary"/>, with a backup name, and
    /// where every copy is afterwards. <paramref name="error"/>: what the replace threw (null: nothing).
    /// </summary>
    private static ReplaceOutcome ReplaceByName(string path, string temporary, string backup, ReplaceCalls calls, out Exception? error)
    {
        error = null;
        try
        {
            calls.Replace(temporary, path, backup);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            error = ex;
            return AfterFailedReplace(path, temporary, backup, calls);
        }
        return new ReplaceOutcome(ReplaceStatus.Replaced, path, temporary, backup) { BackupLeft = !calls.TryDelete(backup) };
    }

    private static ReplaceOutcome AfterFailedReplace(string path, string temporary, string backup, ReplaceCalls calls)
    {
        // GLM r5 M-2: three-state probes; Win32 ReplaceFileW's 1175-1177 table decides which copy is where.
        var (target, temp, back) = (calls.Probe(path), calls.Probe(temporary), calls.Probe(backup));
        if (target is ProbeResult.Unknown || temp is ProbeResult.Unknown || back is ProbeResult.Unknown)
            return new ReplaceOutcome(ReplaceStatus.Unknown, path, temporary, backup);
        // GLM r5 M-11: the replace finished despite the error; the backup (the original's plaintext) is kept and reported.
        if (target is ProbeResult.Present && temp is ProbeResult.Absent && back is ProbeResult.Present)
            return new ReplaceOutcome(ReplaceStatus.Replaced, path, temporary, backup) { BackupLeft = true };
        if (target is ProbeResult.Present && back is ProbeResult.Absent)
        {
            var left = temp is ProbeResult.Present && !calls.TryDelete(temporary);
            return new ReplaceOutcome(ReplaceStatus.Unchanged, path, temporary, backup) { TemporaryLeft = left };
        }
        if (target is ProbeResult.Absent && back is ProbeResult.Present)
            return new ReplaceOutcome(ReplaceStatus.OriginalAtBackup, path, temporary, backup);
        return new ReplaceOutcome(ReplaceStatus.Unknown, path, temporary, backup);
    }

    private static FileStream CreateNew(string path, FileOptions fileOptions = FileOptions.None)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, Options = fileOptions };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = OwnerOnly;
        return new FileStream(path, options);
    }
}

/// <summary>
/// The real <see cref="IUnixOwnership"/>: <c>geteuid</c>; the owner from <c>statx</c> with
/// <c>AT_SYMLINK_NOFOLLOW</c> on Linux (its struct layout is the same on every architecture) or
/// <c>lstat</c> on macOS (64-bit-inode layout: <c>st_uid</c> at 16, <c>st_gid</c> at 20); and
/// <c>setgroups</c>/<c>setegid</c>/<c>seteuid</c> for <see cref="ActAs"/> (process-wide on both:
/// glibc applies them to every thread). Source-generated <see cref="LibraryImportAttribute"/>
/// marshalling, so NativeAOT-safe.
/// </summary>
public sealed partial class UnixOwnership : IUnixOwnership
{
    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const uint StatxUid = 0x00000008U;
    private const uint StatxGid = 0x00000010U;
    private const int StatxSize = 256;

    public bool IsPrivileged => Environment.IsPrivilegedProcess;

    public uint EffectiveUid => OperatingSystem.IsWindows() ? 0 : geteuid();

    public unsafe (uint Uid, uint Gid)? GetOwner(string path)
    {
        if (OperatingSystem.IsWindows())
            return null;
        var buffer = stackalloc byte[StatxSize];
        new Span<byte>(buffer, StatxSize).Clear();
        try
        {
            if (OperatingSystem.IsLinux())
            {
                // struct statx: stx_mask(4) stx_blksize(4) stx_attributes(8) stx_nlink(4) stx_uid(4) stx_gid(4)
                if (statx(AtFdCwd, path, AtSymlinkNoFollow, StatxUid | StatxGid, buffer) != 0)
                    return null;
                return (*(uint*)(buffer + 20), *(uint*)(buffer + 24));
            }
            if (OperatingSystem.IsMacOS())
            {
                var result = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
                    ? lstat_arm64(path, buffer)
                    : lstat_inode64(path, buffer);
                if (result != 0)
                    return null;
                return (*(uint*)(buffer + 16), *(uint*)(buffer + 20));
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // An old libc without statx: unknown (DirectoryOwnerMatcher then refuses as root).
        }
        return null;
    }

    public unsafe IDisposable ActAs(uint uid, uint gid, string path)
    {
        var count = getgroups(0, null);
        var groups = new uint[Math.Max(count, 0)];
        fixed (uint* list = groups)
            if (count < 0 || getgroups(groups.Length, list) != groups.Length)
                throw new OwnerSwitchException($"Could not read this process's groups (errno {Marshal.GetLastPInvokeError()}); nothing was done with {path}.");
        var identity = new Identity(geteuid(), getegid(), groups);
        if (SetGroups([]) != 0 || setegid(gid) != 0 || seteuid(uid) != 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            identity.Dispose();
            throw new OwnerSwitchException(
                $"Could not switch to uid {uid} (the owner of the folder) for {path} (errno {errno}); nothing was done with it.");
        }
        return identity;
    }

    /// <summary>Restores the saved identity: root's uid first (needed to set the rest).</summary>
    private sealed class Identity(uint uid, uint gid, uint[] groups) : IDisposable
    {
        public void Dispose()
        {
            if (seteuid(uid) != 0 || setegid(gid) != 0 || SetGroups(groups) != 0)
                Environment.FailFast($"tswap: could not switch back to uid {uid} (errno {Marshal.GetLastPInvokeError()}).");
        }
    }

    private static unsafe int SetGroups(uint[] groups)
    {
        fixed (uint* list = groups)
            return OperatingSystem.IsMacOS() ? setgroups_mac(groups.Length, list) : setgroups_linux((nuint)groups.Length, list);
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial uint geteuid();

    [LibraryImport("libc", SetLastError = true)]
    private static partial uint getegid();

    [LibraryImport("libc", SetLastError = true)]
    private static partial int seteuid(uint uid);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int setegid(uint gid);

    [LibraryImport("libc", SetLastError = true)]
    private static unsafe partial int getgroups(int size, uint* list);

    [LibraryImport("libc", EntryPoint = "setgroups", SetLastError = true)]
    private static unsafe partial int setgroups_linux(nuint size, uint* list);

    [LibraryImport("libc", EntryPoint = "setgroups", SetLastError = true)]
    private static unsafe partial int setgroups_mac(int size, uint* list);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int statx(int dirfd, string path, int flags, uint mask, byte* buffer);

    [LibraryImport("libc", EntryPoint = "lstat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_arm64(string path, byte* buffer);

    [LibraryImport("libc", EntryPoint = "lstat$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_inode64(string path, byte* buffer);
}

/// <summary>
/// Config backups: <c>config.json.bak-&lt;UTC timestamp&gt;</c>, or the next free <c>-1</c>,
/// <c>-2</c>, ... suffix when two backups fall in one millisecond. Never overwrites a backup.
/// </summary>
public static class FileBackup
{
    /// <summary>
    /// Copies <paramref name="file"/> to a new backup name, read and written by
    /// <paramref name="owner"/> (null: <see cref="DirectoryOwnerMatcher.Default"/>): mode 0600, as
    /// the folder's owner under sudo.
    /// </summary>
    public static string Copy(string file, DateTime utcNow, DirectoryOwnerMatcher? owner = null)
    {
        owner ??= DirectoryOwnerMatcher.Default;
        var bytes = owner.ReadAllBytes(file);
        return Next(file, utcNow, backup => owner.WriteNew(backup, bytes));
    }

    /// <summary>
    /// Brief T74 D5: as <see cref="Copy"/>, with the bytes passed through <paramref name="transform"/> before they are
    /// written (the config backups leave out a 0.3.3 plain pending key). An exception from <paramref name="transform"/>
    /// writes no backup.
    /// </summary>
    public static string CopyTransformed(string file, DateTime utcNow, DirectoryOwnerMatcher owner, Func<byte[], byte[]> transform)
    {
        var bytes = transform(owner.ReadAllBytes(file));
        return Next(file, utcNow, backup => owner.WriteNew(backup, bytes));
    }

    /// <summary>
    /// Moves <paramref name="file"/> aside under a backup name (keeps its owner and mode), renamed
    /// by <paramref name="owner"/> (null: <see cref="DirectoryOwnerMatcher.Default"/>): as the
    /// folder's owner under sudo.
    /// </summary>
    public static string Move(string file, DateTime utcNow, DirectoryOwnerMatcher? owner = null)
    {
        owner ??= DirectoryOwnerMatcher.Default;
        return Next(file, utcNow, backup => owner.Move(file, backup));
    }

    private static string Next(string file, DateTime utcNow, Action<string> create)
    {
        var stem = file + ".bak-" + utcNow.ToString("yyyyMMdd'T'HHmmssfff'Z'");
        for (var n = 0; ; n++)
        {
            var backup = n == 0 ? stem : $"{stem}-{n}";
            if (File.Exists(backup))
                continue;
            try
            {
                create(backup);
                return backup;
            }
            catch (IOException) when (File.Exists(backup))
            {
                // Created in between: take the next name.
            }
        }
    }
}

/// <summary>Brief B3a (#171), D10: how <see cref="DirectoryOwnerMatcher.ReplaceUserFile"/> ended.</summary>
public enum ReplaceStatus { Replaced, Unchanged, OriginalAtBackup, Unknown }

/// <summary>Brief B3a (#171), D10: why an <see cref="ReplaceStatus.Unchanged"/> file wasn't rewritten.</summary>
public enum UnchangedCause { Failed, Group, Mode }

/// <summary>A three-state probe of a path: present, absent, or unknown (anything else went wrong).</summary>
public enum ProbeResult { Present, Absent, Unknown }

/// <summary>
/// Brief B3a (#171), D10: a replace's outcome with every copy's path. <see cref="BackupLeft"/>: a <see cref="ReplaceStatus.Replaced"/>
/// file whose backup (the original's plaintext) couldn't be deleted. <see cref="TemporaryLeft"/>: a temporary copy that
/// could have been deleted but wasn't. <see cref="Gid"/>: the group that couldn't be set (<see cref="UnchangedCause.Group"/>).
/// </summary>
public sealed record ReplaceOutcome(ReplaceStatus Status, string Target, string Temporary, string? Backup)
{
    public UnchangedCause Cause { get; init; } = UnchangedCause.Failed;
    public uint? Gid { get; init; }
    public bool TemporaryLeft { get; init; }
    public bool BackupLeft { get; init; }

    public override string ToString() => $"ReplaceOutcome({Status}, {Cause}{(TemporaryLeft ? ", temporary left" : "")}{(BackupLeft ? ", backup left" : "")})";
}

/// <summary>
/// Brief B3a (#171), D10: the system calls of <see cref="DirectoryOwnerMatcher.ReplaceUserFile"/>, each virtual so a test can
/// force every outcome. Unix: <c>lstat</c>/<c>fstat</c> (the gid and the full mode, set-id bits included), <c>fchown</c>,
/// <c>fchmod</c>, <c>rename</c>, the folder's <c>fsync</c>. Windows: <c>File.Replace</c> with a backup name, and the
/// temporary file created with an owner-only, inheritance-protected DACL.
/// </summary>
public partial class ReplaceCalls
{
    public static ReplaceCalls Real { get; } = new();

    /// <summary>Test seam: the platform path to take (null: this OS's).</summary>
    public virtual bool? Windows => null;

    public virtual string RandomHex() => Convert.ToHexString(RandomNumberGenerator.GetBytes(6));

    /// <summary>The path's gid and mode bits (lstat, not following a link); null when it can't be examined.</summary>
    public virtual (uint Gid, UnixFileMode Mode)? Stat(string path) => UnixStat.Of(path);

    /// <summary>The open file's gid and mode bits; null when they can't be read.</summary>
    public virtual (uint Gid, UnixFileMode Mode)? Fstat(FileStream stream) => UnixStat.Of(stream);

    /// <summary><c>fchown(fd, -1, gid)</c>: 0, or the errno.</summary>
    public virtual int Fchown(FileStream stream, uint gid) => UnixStat.Fchown(stream, gid);

    /// <summary><c>fchmod(fd, mode)</c>: 0, or the errno.</summary>
    public virtual int Fchmod(FileStream stream, UnixFileMode mode) => UnixStat.Fchmod(stream, mode);

    /// <summary><c>rename(source, target)</c>: 0, or the errno.</summary>
    public virtual int Rename(string source, string target)
    {
        try
        {
            File.Move(source, target, overwrite: true);
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ex.HResult == 0 ? -1 : ex.HResult;
        }
    }

    public virtual void FsyncFolder(string folder) => Keyring.UnixDirectoryFsync.TryFsync(folder);

    /// <summary>The temporary file, created exclusive: 0600 on Unix, an owner-only protected DACL on Windows.</summary>
    public virtual FileStream CreateTemporary(string path, bool windows)
    {
        if (windows && OperatingSystem.IsWindows())
            return WindowsOwnerOnly(path);
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static FileStream WindowsOwnerOnly(string path)
    {
        var user = System.Security.Principal.WindowsIdentity.GetCurrent().User
            ?? throw new IOException("the current user's SID can't be read");
        var security = new System.Security.AccessControl.FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(user,
            System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        return new FileInfo(path).Create(FileMode.CreateNew, System.Security.AccessControl.FileSystemRights.FullControl, FileShare.None, 4096,
            FileOptions.None, security);
    }

    /// <summary><c>File.Replace(source, target, backup)</c> (flags 0: <c>ReplaceFileW</c>'s 1175-1177 apply).</summary>
    public virtual void Replace(string source, string target, string backup) => File.Replace(source, target, backup);

    /// <summary>A three-state probe: <c>File.GetAttributes</c> returning is present; not found is absent; anything else unknown.</summary>
    public ProbeResult Probe(string path)
    {
        try
        {
            Attributes(path);
            return ProbeResult.Present;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return ProbeResult.Absent;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ProbeResult.Unknown;
        }
    }

    /// <summary>
    /// The probe's call: <c>File.GetAttributes</c> on Windows (throws not-found for an absent path); <c>lstat</c> on Unix,
    /// which throws <see cref="FileNotFoundException"/> for ENOENT/ENOTDIR and <see cref="IOException"/> otherwise.
    /// </summary>
    protected virtual void Attributes(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            File.GetAttributes(path);
            return;
        }
        switch (UnixStat.Exists(path))
        {
            case ProbeResult.Absent:
                throw new FileNotFoundException("absent");
            case ProbeResult.Unknown:
                throw new IOException("unknown");
        }
    }

    /// <summary>Deletes <paramref name="path"/>; false when that failed.</summary>
    public virtual bool TryDelete(string path)
    {
        try
        {
            File.Delete(path);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }
}

/// <summary>
/// Brief B3a (#171), D10: <c>lstat</c>/<c>fstat</c> (gid and the full mode) and <c>fchown</c>/<c>fchmod</c>, with the
/// entry points and layouts <see cref="UnixOwnership"/> uses: <c>statx</c> on Linux (stx_gid at 24, stx_mode at 28), the
/// 64-bit-inode <c>struct stat</c> on macOS (st_mode at 4, st_gid at 20).
/// </summary>
internal static partial class UnixStat
{
    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const int AtEmptyPath = 0x1000;
    private const uint StatxMode = 0x2, StatxGid = 0x10;

    public static unsafe (uint Gid, UnixFileMode Mode)? Of(string path)
    {
        if (OperatingSystem.IsWindows())
            return null;
        var buffer = stackalloc byte[256];
        new Span<byte>(buffer, 256).Clear();
        if (OperatingSystem.IsLinux())
            return statx(AtFdCwd, path, AtSymlinkNoFollow, StatxMode | StatxGid, buffer) == 0
                ? (*(uint*)(buffer + 24), (UnixFileMode)(*(ushort*)(buffer + 28) & 0xFFF)) : null;
        var result = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? lstat_arm64(path, buffer) : lstat_inode64(path, buffer);
        return result == 0 ? (*(uint*)(buffer + 20), (UnixFileMode)(*(ushort*)(buffer + 4) & 0xFFF)) : null;
    }

    public static unsafe (uint Gid, UnixFileMode Mode)? Of(FileStream stream)
    {
        if (OperatingSystem.IsWindows())
            return null;
        var fd = (int)stream.SafeFileHandle.DangerousGetHandle();
        var buffer = stackalloc byte[256];
        new Span<byte>(buffer, 256).Clear();
        if (OperatingSystem.IsLinux())
            return statx(fd, "", AtEmptyPath, StatxMode | StatxGid, buffer) == 0
                ? (*(uint*)(buffer + 24), (UnixFileMode)(*(ushort*)(buffer + 28) & 0xFFF)) : null;
        var result = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? fstat_arm64(fd, buffer) : fstat_inode64(fd, buffer);
        return result == 0 ? (*(uint*)(buffer + 20), (UnixFileMode)(*(ushort*)(buffer + 4) & 0xFFF)) : null;
    }

    public static ProbeResult Exists(string path)
    {
        if (Of(path) is not null)
            return ProbeResult.Present;
        const int Enoent = 2, Enotdir = 20;
        return Marshal.GetLastPInvokeError() is Enoent or Enotdir ? ProbeResult.Absent : ProbeResult.Unknown;
    }

    public static int Fchown(FileStream stream, uint gid) =>
        fchown((int)stream.SafeFileHandle.DangerousGetHandle(), uint.MaxValue, gid) == 0 ? 0 : Marshal.GetLastPInvokeError();

    public static int Fchmod(FileStream stream, UnixFileMode mode) =>
        fchmod((int)stream.SafeFileHandle.DangerousGetHandle(), (uint)mode) == 0 ? 0 : Marshal.GetLastPInvokeError();

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int statx(int dirfd, string path, int flags, uint mask, byte* buffer);

    [LibraryImport("libc", EntryPoint = "lstat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_arm64(string path, byte* buffer);

    [LibraryImport("libc", EntryPoint = "lstat$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int lstat_inode64(string path, byte* buffer);

    [LibraryImport("libc", EntryPoint = "fstat", SetLastError = true)]
    private static unsafe partial int fstat_arm64(int fd, byte* buffer);

    [LibraryImport("libc", EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static unsafe partial int fstat_inode64(int fd, byte* buffer);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int fchown(int fd, uint owner, uint group);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int fchmod(int fd, uint mode);
}

/// <summary>Brief B3a (#171), D10.4: a group's name from the group database (<c>getgrgid_r</c>), or null.</summary>
public static partial class UnixGroups
{
    /// <summary>Test seam: the name lookup (null: <c>getgrgid_r</c>).</summary>
    public static Func<uint, string?>? NameForTests { get; set; }

    public static unsafe string? Name(uint gid)
    {
        if (NameForTests is { } seam)
            return seam(gid);
        if (OperatingSystem.IsWindows())
            return null;
        // struct group { char *gr_name; char *gr_passwd; gid_t gr_gid; char **gr_mem; }: 32 bytes; 64 leaves room.
        var entry = stackalloc byte[64];
        var buffer = new byte[16384];
        nint result;
        fixed (byte* b = buffer)
        {
            if (getgrgid_r(gid, entry, b, (nuint)buffer.Length, &result) != 0 || result == 0)
                return null;
            var name = *(nint*)entry;
            return name == 0 ? null : Marshal.PtrToStringUTF8(name);
        }
    }

    [LibraryImport("libc", SetLastError = true)]
    private static unsafe partial int getgrgid_r(uint gid, byte* group, byte* buffer, nuint size, nint* result);
}
