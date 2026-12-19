using TswapCore;
using TswapCore.Keyring;

namespace TswapTests;

/// <summary>Reads a config folder's <c>config.json</c> and its keyring, for the tests that run commands on a bare folder.</summary>
internal static class VaultConfigTestSupport
{
    /// <summary>The config of <paramref name="dir"/> as the store composes it (a record vault's keyring is in its vault folder).</summary>
    public static Config LoadConfig(string dir) => VaultStores.Open(dir).LoadConfig();

    /// <summary>The keyring <paramref name="config"/> carries (base64 in <c>config.json</c>).</summary>
    public static Keyring DecodeKeyring(Config config) => KeyringCodec.Decode(Convert.FromBase64String(config.Keyring!));
}
