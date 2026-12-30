using System.Runtime.Versioning;
using TswapCore.Keyring;
using TswapCore.Vault.Interop;
using TswapCore.VaultPassword;

namespace TswapCore.Vault;

/// <summary>
/// Windows TPM 2.0 <see cref="IHardwareKeyService"/>. Needs a TPM 2.0 device exposed through
/// Windows' CNG "Microsoft Platform Crypto Provider", so it only builds/runs on Windows — see
/// <c>docs/design/hardware-backends.md</c> and <c>docs/design/multi-machine-keying.md</c> for the design this
/// implements. The <see cref="Unlock"/> validation logic (base64 decode, 32-byte length check)
/// lives in <see cref="TpmHardwareServiceBase"/>, shared with <see cref="LinuxTpmHardwareService"/>.
///
/// <para><b>Primitive:</b> RSA-OAEP wrap/unwrap against a named, non-exportable, TPM-backed
/// key, via <see cref="PlatformCryptoProviderInterop"/> — see its header comment for why this is
/// wrap/unwrap rather than the TPM2 sealed-object seal/unseal the Linux backend uses (a real,
/// verified platform difference: PCP keys cannot be exported in any blob format, so there is no
/// self-contained key blob to hand back on its own — instead a fresh, randomly-named key is
/// created on every <see cref="Wrap"/> call and its name bundled into the returned blob, so the
/// blob as a whole is still self-contained and every vault gets its own isolated TPM key).</para>
///
/// <para><b>Where the blob lives (issue #154).</b> In a keyring vault (what <c>tswap init</c>
/// makes since brief T2) the self-contained wrapped blob is this machine's machine slot's
/// <see cref="Keyring.Slot.HwBlob"/> and protects that slot's <c>KEK_slot</c>; it is versioned by
/// the keyring's AEAD-bound format version. In a single-slot vault made before keyring vaults it
/// is the legacy, unversioned <see cref="Config.TpmSealedKey"/> and protects the vault key itself.
/// <see cref="HardwareBlobLocator"/> picks the right one; <see cref="Enrol"/> produces it.</para>
///
/// <para><b>Status: developed and tested only against this machine's (virtual) TPM in a
/// Parallels VM, not yet verified against physical TPM hardware</b> — see
/// <c>docs/design/hardware-backends.md</c>'s Windows TPM section before trusting this as a primary vault
/// backend.</para>
///
/// <para>Registered at the composition root only on Windows — see <c>TswapCli/Program.cs</c>. On
/// other builds <see cref="VaultUnlocker"/> returns a clear "backend not supported" error for a
/// tpm vault.</para>
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsTpmHardwareService : TpmHardwareServiceBase, IHardwareEnrolmentService
{
    /// <summary>Whether this machine can use the chip (a cheap presence check; creates no key). Lets the CLI probe without naming the interop.</summary>
    public static bool IsAvailable() => PlatformCryptoProviderInterop.IsAvailable();

    /// <summary><see cref="IsAvailable"/>, with why not (guided init lists the reason).</summary>
    public static (bool Available, string? Reason) Probe() => PlatformCryptoProviderInterop.Probe();

    /// <summary>
    /// Enrolment seam (issue #151): generates a random <c>KEK_slot</c> and wraps it to a fresh
    /// TPM-backed key via <see cref="Wrap"/>. The returned blob is useless off this machine.
    /// </summary>
    public HardwareEnrolment Enrol(StretchedPassword? password)
    {
        var kekSlot = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        // Brief T17 task 9: a password slot's key carries the stretched password as its PCP_USAGEAUTH,
        // and its blob the TSTP header (ruling 3).
        return password is null
            ? new HardwareEnrolment(kekSlot, Wrap(kekSlot))
            : new HardwareEnrolment(kekSlot, TpmSlotBlob.Wrap(PlatformCryptoProviderInterop.Wrap(kekSlot, password), TpmSlotBlob.Password));
    }

    /// <summary>
    /// Enrolment side: wraps <paramref name="plaintextKey"/> (the vault key) to a fresh
    /// TPM-backed key. The returned blob is useless off this machine.
    /// </summary>
    public byte[] Wrap(byte[] plaintextKey) => PlatformCryptoProviderInterop.Wrap(plaintextKey);

    /// <summary>Unlock side: unwraps a payload produced by <see cref="Wrap"/> using this machine's named TPM-backed key.</summary>
    public byte[] Unwrap(byte[] wrapped) => PlatformCryptoProviderInterop.Unwrap(wrapped);

    /// <remarks>
    /// <paramref name="eccPrimary"/> is ignored (issue #261): a Windows package's key is found by the name inside the
    /// package, not by a primary, and Windows never writes the bit.
    /// </remarks>
    protected override byte[] RecoverKey(byte[] wrapped, bool eccPrimary, byte[]? primaryName, StretchedPassword? password) =>
        password is null ? Unwrap(wrapped) : PlatformCryptoProviderInterop.Unwrap(wrapped, password);
}
