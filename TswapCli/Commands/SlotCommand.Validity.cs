using System.Globalization;
using TswapCore;
using TswapCore.Keyring;

namespace TswapCli.Commands;

/// <summary>
/// Brief T74 (#499): request and approve files expire. <c>slot request</c> and <c>slot approve</c> write the window of
/// their own clock reading (<see cref="EnrolmentTimes.ForNow"/>); <c>slot approve</c>, <c>slot accept</c> and
/// <c>slot enrol</c> check it with <see cref="EnrolmentValidity.Check"/>. The texts here are D7's.
/// </summary>
public sealed partial class SlotCommand
{
    private static string F(DateTimeOffset t) => EnrolmentValidity.Format(t);

    internal static string RequestExpiredText(EnrolmentTimes t, string prefix) =>
        $"This slot request was made at {F(t.Created)} and expired at {F(t.Expires)}. Nothing was changed. On the requesting " +
        $"machine, run '{prefix} slot request' again (or '{prefix} slot enrol ... --fresh'), and approve the new request.";

    internal static string RequestFromTheFutureText(EnrolmentTimes t, DateTimeOffset now, string prefix) =>
        $"This slot request says it was made at {F(t.Created)}, more than 10 minutes ahead of this machine's clock ({F(now)}). " +
        $"Nothing was changed. Check both machines' clocks, then run '{prefix} slot request' again on the requesting machine " +
        "(any approve file for this request is then useless: delete it).";

    internal static string PendingExpiredText(EnrolmentTimes t, string prefix) =>
        $"This machine's pending slot request was made at {F(t.Created)} and expired at {F(t.Expires)}. Nothing was changed. " +
        $"Any approve file made for it can't be used again: delete it. Run '{prefix} slot request <file>' again (or '{prefix} " +
        "slot enrol ... --fresh') and have the new request approved.";

    internal static string PendingFromTheFutureText(EnrolmentTimes t, DateTimeOffset now, string prefix) =>
        $"This machine's pending slot request says it was made at {F(t.Created)}, more than 10 minutes ahead of this machine's " +
        $"clock ({F(now)}). Nothing was changed. Check this machine's clock, or run '{prefix} slot request <file>' again (which " +
        "makes any approve file for this request useless: delete it then).";

    internal static string ApproveExpiredText(EnrolmentTimes t, string prefix) =>
        $"This approve file was made at {F(t.Created)} and expired at {F(t.Expires)}. Nothing was changed. It can't be used " +
        $"again: delete it. Have this machine's request approved again (sudo {prefix} slot approve <request-file> " +
        "<approve-file> on a machine that opens the vault), then accept the new approve file.";

    internal static string ApproveFromTheFutureText(EnrolmentTimes t, DateTimeOffset now) =>
        $"This approve file says it was made at {F(t.Created)}, more than 10 minutes ahead of this machine's clock ({F(now)}). " +
        "Nothing was changed. Check both machines' clocks, then have this machine's request approved again.";

    internal static string ClockOutOfRangeText(DateTimeOffset now) =>
        $"This machine's clock reads {now.ToString("O", CultureInfo.InvariantCulture)}, outside the dates an enrolment file can " +
        "carry (1970-01-01 00:00:01 to 9999-12-01 23:59:59 UTC). Nothing was changed. Set the clock, then run the command again.";

    internal static string RequestValidUntilLine(EnrolmentTimes t) =>
        $"It expires at {F(t.Expires)}: have it approved and accepted before then.";

    internal static string ApproveValidUntilLine(EnrolmentTimes t) =>
        $"It expires at {F(t.Expires)}. 'slot accept' deletes the copy it reads; once it has been carried over, delete this one.";

    /// <summary>D6 step 5: the pending request's sealed key or validity is missing or out of range.</summary>
    internal const string PendingCorruptedText =
        "Config is corrupted: this machine's pending slot request has no usable sealed key or validity. Run 'tswap slot " +
        "request' again on this machine.";

    /// <summary>
    /// D1: this run's one clock reading for the times it writes, refused with <see cref="ClockOutOfRangeText"/> when a
    /// file couldn't carry it.
    /// </summary>
    private static DateTimeOffset EnrolmentNow(CommandContext ctx)
    {
        var now = ctx.Time.GetUtcNow();
        if (!EnrolmentValidity.ClockInRange(now))
            throw new TswapException(ClockOutOfRangeText(now));
        return now;
    }

    /// <summary>
    /// D6 step 5: the pending request's sealed key (base64 of exactly <see cref="PendingSlotKeySeal.SealedSize"/> bytes),
    /// public key (base64 of exactly 32 bytes) and window (present and in range), each decoded here, so a bad value gets
    /// <see cref="PendingCorruptedText"/>. The caller has checked that the sealed key is there (D6 step 3).
    /// </summary>
    private static (byte[] SealedKey, byte[] PublicKey, EnrolmentTimes Times) PendingSeal(Config config)
    {
        var sealedKey = TryDecode(config.PendingSlotSealedKey);
        var publicKey = TryDecode(config.PendingSlotPublicKey);
        if (sealedKey is not { Length: PendingSlotKeySeal.SealedSize } || publicKey is not { Length: SlotKeyPair.KeySize }
            || !EnrolmentTimes.TryCreate(config.PendingRequestCreatedAt, config.PendingRequestValidForSeconds, out var times, out _))
            throw new TswapException(PendingCorruptedText);
        return (sealedKey, publicKey, times);
    }

    private static byte[]? TryDecode(string? base64)
    {
        if (base64 is null)
            return null;
        try
        {
            return Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>D6 step 6 and D10: the pending request is within its window on this machine's clock.</summary>
    private static void RequirePendingValid(EnrolmentTimes times, DateTimeOffset now, string prefix)
    {
        switch (EnrolmentValidity.Check(times, now))
        {
            case EnrolmentValidityState.Expired:
                throw new TswapException(PendingExpiredText(times, prefix));
            case EnrolmentValidityState.FromTheFuture:
                throw new TswapException(PendingFromTheFutureText(times, now, prefix));
        }
    }

    /// <summary>D6 steps 11, 12: the password typed at accept doesn't open the pending key.</summary>
    internal const string AcceptPendingPasswordText =
        "That password doesn't open this machine's pending slot request. Nothing was changed.\n" +
        "If you mistyped it, run 'slot accept' again.\n" +
        "If you typed this vault's password: " + AcceptRequestPasswordDiffersText;

    /// <summary>D6 step 12: the sealed key doesn't open with this machine's device (not a password question).</summary>
    internal static string PendingKeyUnsealFailedText(string prefix, string hardware) =>
        $"This machine's pending slot key doesn't open with its {hardware}: config.json or the device changed since 'slot request'. " +
        "Nothing was changed. Any approve file made for this request can't be used again: delete it. " +
        $"Run '{prefix} slot request <file>' again and have the new request approved.";

    /// <summary>D6 step 3, D10: a pending request made (or last saved) by tswap 0.3.3 or older, whose plain key is gone.</summary>
    internal static string LegacyPendingText(string prefix) =>
        "This machine's pending slot request has no protected key: it was made, or its config.json last saved, by tswap 0.3.3 " +
        "or older, which kept the key unprotected. That key has been removed, so this request can't be finished. " +
        $"Run '{prefix} slot request <file>' again (or '{prefix} slot enrol ... --fresh') and have the new request approved. " +
        "Delete every copy of the old request's approve file, and any copy of this config folder made before tswap 0.3.4.";

    /// <summary>
    /// D4, D6: zeroes a secret a request or accept is done with, then hands it to the test seam
    /// (<see cref="AcceptFileSeams.AfterSecretReleased"/>), as <see cref="RecoverySlotWrap"/>'s observer does.
    /// </summary>
    private static void ReleaseSecret(CommandContext ctx, string what, byte[]? secret)
    {
        if (secret is null)
            return;
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(secret);
        ctx.AcceptSeams?.AfterSecretReleased?.Invoke(what, secret);
    }
}
