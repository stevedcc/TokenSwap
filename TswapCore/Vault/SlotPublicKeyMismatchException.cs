namespace TswapCore.Vault;

/// <summary>
/// A machine slot unwrapped, but the public key the keyring stores for it is not the one that belongs to the slot's
/// private key. Nothing authenticates that field, and a later vault-key rotation wraps the new key to it, so a keyring
/// in this state was altered. A hard stop: <see cref="VaultUnlocker"/> passes it through unchanged and tries no other
/// slot after it.
/// </summary>
public sealed class SlotPublicKeyMismatchException(string message) : TswapException(message);
