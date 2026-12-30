using System.Security.Cryptography;
using System.Text.Json;

namespace TswapCore.Vault;

/// <summary>
/// #502: the storage primary's name (<see cref="TpmPrimaryName"/>) for this machine's Linux TPM slots that hold none
/// themselves (made before 0.4.1), pinned at their first successful unlock, in <c>tpm-primary.json</c> beside
/// <c>config.json</c>. Not in the slot: slots never change once written, and a changed one is reported as tampering by
/// every machine that saw it before. Keyed by the SHA-256 of the slot's sealed package, so another vault's or a new slot's
/// entry is never taken for it.
/// <para>
/// A file that is missing holds no pins. One that can't be read or parsed isn't taken for that silently:
/// <see cref="Find"/> says so in <paramref name="warnings"/>, and the slot is pinned again.
/// Written through the config folder's owner-preserving path (under sudo as the folder's owner, mode 0600).
/// </para>
/// </summary>
public sealed class TpmPrimaryPins(string configDir, DirectoryOwnerMatcher owner, TextWriter? warnings)
{
    public const string FileName = "tpm-primary.json";

    // Once per process each: a broker unlocks many times.
    private bool _readWarned;
    private bool _writeWarned;

    public string FilePath { get; } = Path.Combine(configDir, FileName);

    /// <summary>The pinned name for the slot holding <paramref name="package"/>, or null.</summary>
    public byte[]? Find(byte[] package)
    {
        var id = IdOf(package);
        return Read(warn: true).FirstOrDefault(p => p.Package == id) is { } pin ? Convert.FromHexString(pin.Name) : null;
    }

    /// <summary>Pins <paramref name="name"/> for <paramref name="package"/>. A failed write is a note: the unlock it follows succeeded.</summary>
    public void Pin(byte[] package, byte[] name)
    {
        var id = IdOf(package);
        List<TpmPrimaryPin> pins = [.. Read(warn: false).Where(p => p.Package != id), new(id, Convert.ToHexStringLower(name))];
        try
        {
            owner.WriteAtomic(FilePath, JsonSerializer.SerializeToUtf8Bytes(new TpmPrimaryPinsFile(pins), TswapJsonContext.Default.TpmPrimaryPinsFile),
                keepMode: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException or NotSupportedException)
        {
            if (!_writeWarned)
                warnings?.WriteLine($"Note: the name of this TPM's key couldn't be saved in {FilePath} ({ex.Message}); the next unlock tries again.");
            _writeWarned = true;
        }
    }

    private static string IdOf(byte[] package) => Convert.ToHexStringLower(SHA256.HashData(package));

    private List<TpmPrimaryPin> Read(bool warn)
    {
        string problem;
        try
        {
            if (!owner.FileExists(FilePath))
                return [];
            var pins = JsonSerializer.Deserialize(owner.ReadAllBytes(FilePath), TswapJsonContext.Default.TpmPrimaryPinsFile)?.Pins;
            if (pins is not null && pins.All(IsWellFormed))
                return pins;
            problem = "it isn't a list of key names";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TswapException or JsonException or NotSupportedException)
        {
            problem = ex.Message;
        }
        if (warn && !_readWarned)
        {
            _readWarned = true;
            warnings?.WriteLine($"Warning: {FilePath} can't be read ({problem}), so this unlock can't check that the TPM is the one it was; the TPM's key is recorded again.");
        }
        return [];
    }

    private static bool IsWellFormed(TpmPrimaryPin? pin) =>
        pin is { Package.Length: 2 * SHA256.HashSizeInBytes, Name.Length: 2 * TpmPrimaryName.Size } && pin.Name.All(char.IsAsciiHexDigit);
}

/// <summary>The <c>tpm-primary.json</c> file (<see cref="TpmPrimaryPins"/>).</summary>
public sealed record TpmPrimaryPinsFile(List<TpmPrimaryPin> Pins);

/// <summary>One pin: the SHA-256 of the slot's sealed package and the primary's name, both hex.</summary>
public sealed record TpmPrimaryPin(string Package, string Name);
