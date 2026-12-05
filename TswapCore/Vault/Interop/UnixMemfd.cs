using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace TswapCore.Vault.Interop;

/// <summary>
/// An anonymous in-memory file (<c>memfd_create</c>) that a child process inherits, for handing
/// <c>tpm2_create</c> the sealed object's auth value (brief T17 task 8), and, since brief T76 (#501), for the
/// encrypted TPM session's context file, which the tpm2-tools children reopen and rewrite.
///
/// <para><b>Why not a FIFO</b> (the brief's first plan; the controller's ruling replaced it). tpm2-tools 5.7
/// seeks every <c>file:</c> path except <c>file:-</c>; a FIFO fails with "Error getting current file offset …
/// Illegal seek" (checked on swtpm), for <c>-p</c> and for <c>-i</c> alike. stdin already carries the sealed
/// data. A memfd reopened through <c>/proc/self/fd/&lt;n&gt;</c> is seekable, has no name in any file system,
/// and never reaches a disk.</para>
///
/// <para><b>Inheritance.</b> It is created without <c>MFD_CLOEXEC</c>, so every child started while it is open
/// inherits it. tswap opens it only around the one <c>Process.Start</c> of <c>tpm2_create</c> (enrolment is a
/// single-threaded CLI step) and closes its own copy as soon as that child has started, and in a
/// <c>finally</c> on every failure path. Any other child started in that window would inherit it too.</para>
///
/// <para><b>The session memfd (brief T76).</b> The session context (<c>tswap-tpm-session</c>) holds the session key and
/// salt, and after a password unseal the stretched password. It is open for a whole seal or unseal operation, so its
/// inheritance window is that operation; every tpm2-tools child started in it inherits the descriptor. After the
/// session is flushed it is truncated (<see cref="Truncate"/>), then closed: a child that kept an inherited copy keeps
/// the memfd alive but no content. Truncation releases the pages; it does not overwrite them first, and like the auth
/// memfd they are ordinary swappable shared memory.</para>
/// </summary>
[SupportedOSPlatform("linux")]
internal sealed partial class UnixMemfd : IDisposable
{
    private int _fd;

    private UnixMemfd(int fd) => _fd = fd;

    /// <summary>The descriptor number; the child opens <see cref="ChildPath"/>.</summary>
    public int Fd => _fd >= 0 ? _fd : throw new ObjectDisposedException(nameof(UnixMemfd));

    /// <summary>The path a child that inherited the descriptor opens it by.</summary>
    public string ChildPath => $"/proc/self/fd/{Fd}";

    /// <summary>A new memfd named <paramref name="name"/> (shown only in <c>/proc/&lt;pid&gt;/fd</c>) holding <paramref name="content"/>.</summary>
    public static UnixMemfd Create(string name, ReadOnlySpan<byte> content)
    {
        var fd = memfd_create(name, 0); // no MFD_CLOEXEC: the child must inherit it
        if (fd < 0)
            throw new TswapException(
                $"TPM operation failed while preparing the password for the TPM: memfd_create failed (errno {Marshal.GetLastPInvokeError()}).");
        var memfd = new UnixMemfd(fd);
        try
        {
            var written = 0;
            while (written < content.Length)
            {
                nint n;
                unsafe
                {
                    fixed (byte* p = content[written..])
                        n = write(fd, p, (nuint)(content.Length - written));
                }
                if (n < 0)
                {
                    var errno = Marshal.GetLastPInvokeError();
                    if (errno == 4) // EINTR
                        continue;
                    throw new TswapException(
                        $"TPM operation failed while preparing the password for the TPM: write failed (errno {errno}).");
                }
                if (n == 0) // never for a memfd; without this check it would loop for ever
                    throw new TswapException("TPM operation failed while preparing the password for the TPM: write wrote nothing.");
                written += (int)n;
            }
            return memfd;
        }
        catch
        {
            memfd.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Brief T76: <c>ftruncate(fd, 0)</c>, which releases the content's pages for every holder of the memfd (a child that
    /// inherited it keeps the memfd alive, not its content). It does not overwrite the pages first. A no-op after
    /// <see cref="Dispose"/>; a failure throws without the content.
    /// </summary>
    public void Truncate()
    {
        var fd = _fd;
        if (fd < 0)
            return;
        while (ftruncate(fd, 0) != 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            if (errno != 4) // EINTR
                throw new TswapException($"TPM operation failed while clearing the TPM session file: ftruncate failed (errno {errno}).");
        }
    }

    /// <summary>Closes this process's descriptor (a child keeps its own inherited copy). Idempotent.</summary>
    public void Dispose()
    {
        var fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0)
            _ = close(fd);
    }

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int memfd_create(string name, uint flags);

    [LibraryImport("libc", SetLastError = true)]
    private static unsafe partial nint write(int fd, byte* buf, nuint count);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int ftruncate(int fd, long length);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int close(int fd);
}
