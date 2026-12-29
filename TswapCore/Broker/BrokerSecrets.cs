using System.Security.Cryptography;
using System.Text;
using TswapCore.Vault;
using TswapCore.VaultPassword;

namespace TswapCore.Broker;

/// <summary>A failed vault unlock (counted by <see cref="BrokerUnlockGuard"/>).</summary>
public sealed class BrokerUnlockException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>A route's secret that is missing or can't be a header value (not an unlock failure; never counted).</summary>
public sealed class BrokerSecretException(string message) : Exception(message);

/// <summary>
/// One route's secret as bytes (UTF-8), zeroed on <see cref="Dispose"/>. The broker disposes it as
/// soon as the request is done with it.
/// </summary>
public sealed class BrokerSecret(byte[] value) : IDisposable
{
    private byte[]? _value = value;

    /// <summary>The value; throws after <see cref="Dispose"/>.</summary>
    public ReadOnlySpan<byte> Value => _value ?? throw new ObjectDisposedException(nameof(BrokerSecret));

    public void Dispose()
    {
        if (_value is { } v)
            CryptographicOperations.ZeroMemory(v);
        _value = null;
    }
}

/// <summary>Where <c>serve</c> gets a route's secret: a fresh vault unlock per call (decision 1).</summary>
public interface IBrokerSecretSource
{
    /// <summary>
    /// Unlocks the vault and returns <paramref name="secretName"/>'s value. Blocking (an unlock takes
    /// about 2 s on the router's TPM); the broker serialises calls. Throws
    /// <see cref="BrokerUnlockException"/> when the unlock fails, <see cref="BrokerSecretException"/>
    /// when the secret is missing or unusable.
    /// </summary>
    BrokerSecret Read(string secretName);

    /// <summary>
    /// Brief T9 decision 7: ONE unlock, then each of <paramref name="secretNames"/> read from its own
    /// record (never a whole-vault decrypt). The caller disposes every value. Same exceptions as
    /// <see cref="Read"/>; on a failure nothing read so far is returned (it is zeroed). A source
    /// that can't do this in one unlock must not pretend to: the default refuses.
    /// </summary>
    IReadOnlyDictionary<string, BrokerSecret> ReadMany(IReadOnlyCollection<string> secretNames) =>
        throw new NotSupportedException("this secret source can't read several secrets in one unlock");
}

/// <summary>
/// The real source (owner decision, fix round 1: as little unlocked for as short a time as
/// possible): every call loads the config, unlocks the vault with the hardware (no prompt; the
/// router's TPM unseals unattended), decrypts only the route's record
/// (<see cref="RecordVaultStore.ReadSecretValue"/>) and zeroes the vault key. It needs a
/// record-store vault; <c>serve</c> refuses a classic one.
/// <para>Brief T17: <paramref name="password"/> is a password broker's held password
/// (<see cref="BrokerPasswordState.Provider"/>), null for a password-free one; no unlock asks an agent.</para>
/// <para>Brief T29 (A2, fix round 1): each unlock waits for the YubiKey lock at most
/// <see cref="BrokerLimits.YubiKeyWaitBudget"/> of <paramref name="limits"/> (default <see cref="BrokerLimits"/>), so it
/// ends as a failed unlock before the broker abandons it, on every broker path (routes, templates).</para>
/// </summary>
public sealed class VaultBrokerSecretSource(RecordVaultStore store, VaultUnlocker unlocker, VaultPasswordProvider? password = null, BrokerLimits? limits = null) : IBrokerSecretSource
{
    private readonly TimeSpan _yubiKeyWait = (limits ?? new BrokerLimits()).YubiKeyWaitBudget;

    public BrokerSecret Read(string secretName)
    {
        var value = UnlockedVaultRead.RequireUsable(secretName,
            UnlockedVaultRead.WithUnlockedVault(store, unlocker, password, _yubiKeyWait, key => UnlockedVaultRead.ReadRecord(store, secretName, key)));
        if (value.AsSpan().IndexOfAny((byte)'\r', (byte)'\n', (byte)0) >= 0)
        {
            CryptographicOperations.ZeroMemory(value);
            throw new BrokerSecretException($"secret '{secretName}' contains CR, LF or NUL and can't be sent in a header");
        }
        return new BrokerSecret(value);
    }

    /// <summary>
    /// One unlock; each named record decrypted on its own (<see cref="RecordVaultStore.ReadSecretValue"/>); the vault key zeroed at once.
    /// <para>No CR/LF/NUL refusal here, on purpose (<see cref="Read"/> has one because a route's secret becomes a header
    /// value). These values are for templates (<c>BrokerTemplateCalls</c>), which never put one in a header: brief T9
    /// decision 3 sends a secret to the child only as an environment value or as a read-only file. A <c>files</c> secret
    /// is typically a multi-line key and may hold any byte, and an env value takes CR and LF as they are. The one
    /// unsafe case, a NUL in an env value, is refused where it is unsafe (the template call answers 502,
    /// <c>secret-unusable</c>, before anything runs). Refusing here would break multi-line <c>files</c> secrets.</para>
    /// </summary>
    public IReadOnlyDictionary<string, BrokerSecret> ReadMany(IReadOnlyCollection<string> secretNames) =>
        UnlockedVaultRead.WithUnlockedVault(store, unlocker, password, _yubiKeyWait, key =>
        {
            Dictionary<string, BrokerSecret> result = [with(StringComparer.Ordinal)];
            try
            {
                foreach (var name in secretNames)
                    result[name] = new BrokerSecret(UnlockedVaultRead.RequireUsable(name, UnlockedVaultRead.ReadRecord(store, name, key)));
                return result;
            }
            catch
            {
                // Runs before WithUnlockedVault's finally: what was read is zeroed first, then the vault key.
                foreach (var secret in result.Values)
                    secret.Dispose();
                throw;
            }
        });
}

/// <summary>
/// What the broker's three vault reads share (<see cref="VaultBrokerSecretSource.Read"/>,
/// <see cref="VaultBrokerSecretSource.ReadMany"/> and <c>VaultSshKeySource.ReadKey</c>): the unlock, the zeroing of the
/// vault key, one record's read and the checks every value gets. What differs stays with the caller: <c>Read</c> and
/// <c>ReadKey</c> run <see cref="RequireUsable"/> after the key is zeroed, <c>ReadMany</c> per value while it is still
/// needed, and only <c>Read</c> refuses CR, LF and NUL.
/// </summary>
internal static class UnlockedVaultRead
{
    /// <summary>
    /// Loads the config and unlocks the vault (no prompt, no agent; the YubiKey lock waited for at most
    /// <paramref name="yubiKeyWait"/>), runs <paramref name="read"/> with the vault key and zeroes the key when
    /// <paramref name="read"/> returns or throws, before anything else of the caller runs. A failed load or unlock is a
    /// <see cref="BrokerUnlockException"/> (<see cref="OutOfMemoryException"/> and <see cref="BrokerLockedException"/>
    /// pass as they are) and <paramref name="read"/> is never called. <paramref name="read"/> must not keep the key.
    /// </summary>
    internal static T WithUnlockedVault<T>(RecordVaultStore store, VaultUnlocker unlocker, VaultPasswordProvider? password, TimeSpan yubiKeyWait, Func<byte[], T> read)
    {
        byte[] key;
        try
        {
            var config = store.LoadConfig();
            using (TswapCore.Vault.YubiKeyLock.WithWaitBudget(yubiKeyWait))
                key = unlocker.Unlock(config, BrokerPasswordProof.NoChoice, BrokerPasswordProof.SourcesFor(password));
        }
        catch (Exception ex) when (ex is not (OutOfMemoryException or BrokerLockedException))
        {
            throw new BrokerUnlockException($"vault unlock failed: {ex.Message}", ex);
        }
        try
        {
            return read(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>One record's value (null: no such record); a record that can't be read is a <see cref="BrokerSecretException"/>.</summary>
    internal static byte[]? ReadRecord(RecordVaultStore store, string secretName, byte[] key)
    {
        try
        {
            return store.ReadSecretValue(secretName, key);
        }
        catch (TswapException ex)
        {
            throw new BrokerSecretException($"secret '{secretName}': {ex.Message}");
        }
    }

    /// <summary><paramref name="value"/>, or a <see cref="BrokerSecretException"/> when it is missing or a TOTP secret (then zeroed first).</summary>
    internal static byte[] RequireUsable(string secretName, byte[]? value)
    {
        if (value is null)
            throw new BrokerSecretException($"secret '{secretName}' is not in the vault");
        // Brief T58 (D8): the broker hands out neither a TOTP seed nor a code.
        if (TswapCore.Totp.OtpAuthUri.IsOtpAuth(value))
        {
            var exportLink = TswapCore.Totp.OtpAuthUri.IsExportLink(value);
            CryptographicOperations.ZeroMemory(value);
            throw new BrokerSecretException(TswapCore.Totp.OtpAuthUri.BrokerRefusal(secretName, exportLink));
        }
        return value;
    }
}
