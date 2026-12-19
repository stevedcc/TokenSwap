using TswapCore.VaultPassword;

namespace TswapCore.Vault;

/// <summary>
/// The YubiKey <see cref="IHardwareKeyService"/>: derives the vault master key from a
/// connected YubiKey plus the config's XOR share (the 1-of-2 redundancy scheme — either
/// enrolled key reconstructs the other from a non-secret public share). Wraps the
/// low-level <see cref="IYubiKeyService"/> driver and owns the challenge/XOR/PBKDF2
/// logic that used to live inline in <see cref="VaultUnlocker"/>.
///
/// When <paramref name="overrideKey"/> is set (test mode) unlock returns a copy of it
/// without touching hardware — test vaults are encrypted with the test key itself, not a
/// derived key. A copy, because callers zero the key an unlock returns.
/// </summary>
public sealed class YubiKeyHardwareService(IYubiKeyService yubiKeys, byte[]? overrideKey = null)
    : IHardwareKeyService
{
    /// <summary>The challenge used by configs created before vault-unique challenges.</summary>
    public const string LegacyChallenge = "tswap-unlock";

    public HardwareBackend Backend => HardwareBackend.YubiKey;
    public bool IsSimulated => yubiKeys.IsSimulated;

    /// <remarks>Brief T17: a legacy pair slot or classic vault never has the vault password, so
    /// <paramref name="password"/> must be null (one-key YubiKey slots use it through
    /// <c>YubiKeySlotKek.Recover</c>). A route that passes one anyway is a bug: refused, never ignored.</remarks>
    public byte[] Unlock(Config config, Func<IReadOnlyList<int>, int> chooseSerial, VaultPasswordProvider? password)
    {
        if (password is not null)
            throw new ArgumentException("A classic YubiKey vault has no vault password; this unlock can't use one.", nameof(password));
        return Unlock(config, YubiKeySelection.FromChooser(chooseSerial));
    }

    /// <summary>
    /// Unlocks a classic XOR vault (brief T7 item 4): either enrolled key works with the share, so
    /// of the plugged-in enrolled keys <paramref name="selection"/> decides; unattended, the first
    /// that answers wins (the vault has one touch posture for both keys, so the order is the
    /// plugged-in order).
    /// </summary>
    public byte[] Unlock(Config config, YubiKeySelection selection)
    {
        if (overrideKey is not null)
            return (byte[])overrideKey.Clone(); // Test mode: bypass YubiKey entirely — the test key is the master key (a copy: callers zero it)

        // The XOR-redundancy scheme requires exactly two enrolled keys; a corrupted or
        // hand-edited config would otherwise surface as an opaque index-out-of-range.
        if (config.YubiKeySerials is not { Count: 2 })
            throw new TswapException(
                $"Config is corrupted: expected exactly 2 YubiKey serials, found {config.YubiKeySerials?.Count ?? 0}. " +
                "Restore config.json from backup or re-run 'tswap init'.");

        var connected = yubiKeys.ListSerials();
        if (connected.Count == 0)
            throw new TswapException("No YubiKey detected. Please insert YubiKey.");

        // Task 4b: a key being re-enrolled is never used (the pair's other key alone opens it with the share).
        var enrolled = connected.Where(config.YubiKeySerials.Contains).Where(s => s != selection.ExcludeSerial).Distinct().ToList();
        // Final review (p1-M3): the excluded key is plugged in and enrolled, so "not authorised, expected: it" would be
        // wrong: say it is left out, and that the pair's other key is missing.
        // Round 2: the key being enrolled again is never listed as one to plug in.
        var excluded = selection.ExcludeSerial is int e && config.YubiKeySerials.Contains(e) ? e : (int?)null;
        var others = excluded is null ? config.YubiKeySerials.ToList() : config.YubiKeySerials.Where(s => s != excluded).Distinct().ToList();
        if (enrolled.Count == 0 && selection.Serial is null && excluded is int left && connected.Contains(left))
            throw new TswapException(LeftOutText(left, others));
        if (enrolled.Count == 0 && selection.Serial is null)
        {
            var expected = string.Join(", ", others) +
                (excluded is int x ? $" (YubiKey {x} is left out because it's being enrolled again)" : "");
            throw new TswapException(connected.Count == 1
                ? $"YubiKey {connected[0]} not authorised. Expected: {expected}" + (excluded is null ? "" : ".")
                : $"None of the plugged-in YubiKeys ({string.Join(", ", connected)}) is authorised. Expected: {expected}" +
                    (excluded is null ? "" : "."));
        }

        var order = selection.Order(enrolled, enrolled.Select(_ => config.RequiresTouch).ToList(), connected);
        List<string> failures = [];
        foreach (var serial in order)
        {
            byte[] k_current;
            try
            {
                // Challenge current YubiKey using the vault-unique challenge (falls back to the
                // legacy fixed challenge for configs created before this feature was added).
                k_current = yubiKeys.Challenge(serial, config.UnlockChallenge ?? LegacyChallenge);
            }
            catch (TswapException ex) when (order.Count > 1)
            {
                failures.Add($"{serial}: {ex.Message}");
                continue; // unattended: busy, or a touch that timed out; try the next key
            }
            try
            {
                return DeriveMasterKey(config, serial, k_current);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(k_current);
            }
        }
        throw new TswapException(
            $"None of the plugged-in YubiKeys ({string.Join(", ", order)}) answered: {string.Join("; ", failures)}");
    }

    /// <summary>
    /// The refusal when the only enrolled key plugged in is <paramref name="excluded"/>, left out because it's being
    /// enrolled again; <paramref name="others"/> are the vault's other enrolled keys (any count).
    /// </summary>
    internal static string LeftOutText(int excluded, IReadOnlyList<int> others) =>
        $"YubiKey {excluded} is left out of this unlock because it's being enrolled again, and " + others.Count switch
        {
            0 => "the vault has no other enrolled key.",
            1 => $"the pair's other key ({others[0]}) isn't plugged in.",
            _ => $"none of the other enrolled keys ({string.Join(", ", others)}) is plugged in.",
        };

    private static byte[] DeriveMasterKey(Config config, int serial, byte[] k_current)
    {
        // Reconstruct other key via XOR
        var xorShare = Convert.FromHexString(config.RedundancyXor ?? "");
        var k_other = Crypto.XorBytes(k_current, xorShare);
        try
        {
            // Determine order (use serials to ensure consistent ordering)
            byte[] k1, k2;
            if (serial == config.YubiKeySerials[0])
            {
                k1 = k_current;
                k2 = k_other;
            }
            else
            {
                k1 = k_other;
                k2 = k_current;
            }

            // Null means this config predates per-vault salts (or never opted in) and must keep
            // deriving via the legacy hardcoded Crypto.MasterKeySalt constant — see Config.MasterKeySalt.
            var salt = config.MasterKeySalt is not null ? Convert.FromBase64String(config.MasterKeySalt) : null;
            return Crypto.DeriveKey(k1, k2, salt);
        }
        finally
        {
            // The other key's response, rebuilt from the share; the caller zeroes k_current.
            ReleasedSecrets.Zero("legacy pair response", k_other);
        }
    }

    /// <summary>
    /// Resolves which connected YubiKey to use: errors when none are connected,
    /// returns the single key directly, or defers to the callback for multiple.
    /// Also used by commands that need a specific connected key (init, create's
    /// hardware-entropy path) rather than a vault unlock.
    /// </summary>
    public int SelectConnectedSerial(Func<IReadOnlyList<int>, int> chooseSerial, int? requiredSerial = null)
    {
        if (overrideKey is not null)
            return requiredSerial ?? TestKeyYubiKeyService.Serial1;

        var serials = yubiKeys.ListSerials();

        if (serials.Count == 0)
            throw new TswapException("No YubiKey detected. Please insert YubiKey.");

        if (requiredSerial.HasValue)
        {
            if (!serials.Contains(requiredSerial.Value))
                throw new TswapException($"YubiKey with serial {requiredSerial} not found.");
            return requiredSerial.Value;
        }

        if (serials.Count > 1)
        {
            var chosen = chooseSerial(serials);
            // Guard against a callback returning something that isn't connected —
            // later hardware calls would otherwise fail in confusing ways.
            if (!serials.Contains(chosen))
                throw new TswapException($"Selected YubiKey serial {chosen} is not among the connected keys ({string.Join(", ", serials)}).");
            return chosen;
        }

        return serials[0];
    }
}
