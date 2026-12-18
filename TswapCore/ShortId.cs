namespace TswapCore;

/// <summary>
/// The short form of a slot id or a machine's origin id, as messages, listings and enrolment folder names show it: the
/// first 8 characters of its lowercase hex. Public because the CLI writes the same form.
/// </summary>
public static class ShortId
{
    /// <summary>
    /// The first 8 lowercase hex characters of <paramref name="id"/>. Not lenient: an id of fewer than 4 bytes throws
    /// <see cref="ArgumentOutOfRangeException"/> and a null one <see cref="ArgumentNullException"/>, as the inline
    /// expression this replaced did. (<c>slots</c> has its own lenient form for a listing that must never fail.)
    /// </summary>
    public static string Of(byte[] id) => Convert.ToHexStringLower(id)[..8];
}
