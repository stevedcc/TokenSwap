using System.Security.Cryptography;

namespace TswapCore;

/// <summary>
/// Zeroes a secret buffer that is no longer needed, at the places a test pins: the unlock path's slot payload, slot
/// private key and <c>KEK_slot</c>, the payload <see cref="Keyring.MachineSlotWrap"/> encodes, and what <c>init</c>
/// and a new slot's wrap are done with.
/// </summary>
public static class ReleasedSecrets
{
    private static readonly AsyncLocal<Action<string, byte[]>?> Observer = new();

    /// <summary>
    /// Test seam: until the result is disposed, every <see cref="Zero"/> made in the caller's async flow first calls
    /// <paramref name="observer"/> with what the buffer is and the buffer itself, still filled, so a test can keep the
    /// reference and see it zeroed afterwards. Flow-local, so parallel tests don't see each other.
    /// </summary>
    internal static IDisposable Observe(Action<string, byte[]> observer)
    {
        var previous = Observer.Value;
        Observer.Value = observer;
        return new Scope(previous);
    }

    /// <summary>Zeroes <paramref name="secret"/>; <paramref name="what"/> names it for <see cref="Observe"/>.</summary>
    public static void Zero(string what, byte[] secret)
    {
        Observer.Value?.Invoke(what, secret);
        CryptographicOperations.ZeroMemory(secret);
    }

    private sealed class Scope(Action<string, byte[]>? previous) : IDisposable
    {
        public void Dispose() => Observer.Value = previous;
    }
}

/// <summary>
/// Zeroes <see cref="Secret"/> when disposed: a <c>using</c> declaration covers every way out of a method, where the
/// secret is made part-way through and a <c>try</c>/<c>finally</c> would have to wrap the rest of it.
/// </summary>
/// <param name="what">What the buffer is, for <see cref="ReleasedSecrets.Observe"/>.</param>
public sealed class ZeroedAtEnd(string what) : IDisposable
{
    /// <summary>The buffer to zero; null until there is one.</summary>
    public byte[]? Secret { get; set; }

    public void Dispose()
    {
        if (Secret is { } secret)
            ReleasedSecrets.Zero(what, secret);
    }
}
