using System.Buffers.Binary;
using System.Globalization;

namespace TswapCore.Keyring;

/// <summary>
/// Brief T74 D1 (#499): the one validity rule for slot request and approve files and for this machine's pending
/// request. A file is valid from 10 minutes before it says it was made (<see cref="ClockSkew"/>: a maker whose clock
/// runs a little ahead) until it expires, <c>CreatedAt + ValidForSeconds</c>; tswap writes
/// <see cref="DefaultValidForSeconds"/> (7 days) and reads 1 second to <see cref="MaxValidForSeconds"/> (30 days), so a
/// later setting needs no format change. Expiry is a refusal by tswap, not a revocation: a copy still holds what it
/// holds, for whoever has the key it is wrapped to.
/// </summary>
public static class EnrolmentValidity
{
    /// <summary>What <c>slot request</c> and <c>slot approve</c> write: 7 days.</summary>
    public const long DefaultValidForSeconds = 604_800;

    /// <summary>The longest validity a reader accepts: 30 days.</summary>
    public const long MaxValidForSeconds = 2_592_000;

    /// <summary>
    /// The latest <c>CreatedAt</c> a reader accepts: the last second <see cref="DateTimeOffset.FromUnixTimeSeconds"/>
    /// takes (253 402 300 799) less <see cref="MaxValidForSeconds"/>, so <c>CreatedAt + ValidForSeconds</c> is always an
    /// instant.
    /// </summary>
    public const long MaxCreatedAt = 253_399_708_799;

    /// <summary>How far ahead of this machine's clock a file may say it was made.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(10);

    private static ReadOnlySpan<byte> AadLabel => "tswap/approve-validity/v1"u8;

    /// <summary>
    /// <see cref="EnrolmentValidityState.FromTheFuture"/> when <c>Created − ClockSkew &gt; now</c>, else
    /// <see cref="EnrolmentValidityState.Expired"/> when <c>now ≥ Expires</c>, else valid. Compared at full precision;
    /// nothing is added to <paramref name="now"/>, so any clock reading is safe.
    /// </summary>
    public static EnrolmentValidityState Check(EnrolmentTimes times, DateTimeOffset now)
    {
        if (times.Created - ClockSkew > now)
            return EnrolmentValidityState.FromTheFuture;
        return now >= times.Expires ? EnrolmentValidityState.Expired : EnrolmentValidityState.Valid;
    }

    /// <summary>An instant as the messages show it: <c>yyyy-MM-dd HH:mm:ss UTC</c>, in every culture.</summary>
    public static string Format(DateTimeOffset t) =>
        t.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC";

    /// <summary>Whether a clock reading can be written as a file's <c>CreatedAt</c> (1 to <see cref="MaxCreatedAt"/>).</summary>
    public static bool ClockInRange(DateTimeOffset now) => now.ToUnixTimeSeconds() is >= 1 and <= MaxCreatedAt;

    /// <summary>
    /// D3: what a version 3 approve file appends to its K_v wrap's AAD, <c>"tswap/approve-validity/v1" || int64 BE
    /// CreatedAt || int64 BE ValidForSeconds</c> (41 bytes), so an edited time fails the unwrap.
    /// </summary>
    public static byte[] AadSuffix(EnrolmentTimes times)
    {
        var suffix = new byte[AadLabel.Length + 16];
        AadLabel.CopyTo(suffix);
        BinaryPrimitives.WriteInt64BigEndian(suffix.AsSpan(AadLabel.Length), times.CreatedAt);
        BinaryPrimitives.WriteInt64BigEndian(suffix.AsSpan(AadLabel.Length + 8), times.ValidForSeconds);
        return suffix;
    }
}

/// <summary>The outcome of <see cref="EnrolmentValidity.Check"/>.</summary>
public enum EnrolmentValidityState
{
    Valid,
    Expired,
    FromTheFuture,
}

/// <summary>
/// A file's or a pending request's validity window: <see cref="CreatedAt"/> (Unix seconds, UTC) and
/// <see cref="ValidForSeconds"/>. Read values become one only through <see cref="TryCreate"/>, the one place that checks
/// presence and ranges.
/// </summary>
public readonly record struct EnrolmentTimes(long CreatedAt, long ValidForSeconds)
{
    public DateTimeOffset Created => DateTimeOffset.FromUnixTimeSeconds(CreatedAt);

    public DateTimeOffset Expires => DateTimeOffset.FromUnixTimeSeconds(CreatedAt + ValidForSeconds);

    /// <summary>
    /// The window of a freshly made file or pending request: <paramref name="now"/>, whole seconds, and
    /// <see cref="EnrolmentValidity.DefaultValidForSeconds"/>. The caller has checked
    /// <see cref="EnrolmentValidity.ClockInRange"/>.
    /// </summary>
    public static EnrolmentTimes ForNow(DateTimeOffset now) =>
        TryCreate(now.ToUnixTimeSeconds(), EnrolmentValidity.DefaultValidForSeconds, out var times, out var problem)
            ? times
            : throw new InvalidOperationException(problem);

    /// <summary>
    /// Checks <paramref name="createdAt"/> and <paramref name="validForSeconds"/>: both present, <c>CreatedAt</c> from 1 to
    /// <see cref="EnrolmentValidity.MaxCreatedAt"/>, <c>ValidForSeconds</c> from 1 to
    /// <see cref="EnrolmentValidity.MaxValidForSeconds"/>. <paramref name="problem"/> is the sentence a refusal ends with.
    /// </summary>
    public static bool TryCreate(long? createdAt, long? validForSeconds, out EnrolmentTimes times, out string? problem)
    {
        times = default;
        problem = createdAt switch
        {
            null => "CreatedAt is missing.",
            < 1 or > EnrolmentValidity.MaxCreatedAt =>
                $"CreatedAt must be a Unix time in seconds from 1 to {EnrolmentValidity.MaxCreatedAt}, got {createdAt}.",
            _ => validForSeconds switch
            {
                null => "ValidForSeconds is missing.",
                < 1 or > EnrolmentValidity.MaxValidForSeconds =>
                    $"ValidForSeconds must be from 1 to {EnrolmentValidity.MaxValidForSeconds}, got {validForSeconds}.",
                _ => null,
            },
        };
        if (problem is not null)
            return false;
        times = new EnrolmentTimes(createdAt!.Value, validForSeconds!.Value);
        return true;
    }
}
