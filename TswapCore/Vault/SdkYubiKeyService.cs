using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace TswapCore.Vault;

/// <summary>
/// Production <see cref="IYubiKeyService"/> (YubiKey SDK stage 1): talks to the keys through Yubico's .NET SDK, over
/// the device seam <see cref="IOtpKeys"/> (<see cref="YubicoOtpKeys"/> for real keys). Every failure is a
/// <see cref="TswapException"/> that names the key and what is missing: a key hidden from the keyboard interface gets
/// the per-OS explanation (<see cref="YubiKeyAccessTexts"/>), an empty slot 2 points to <c>tswap yubikey setup</c>,
/// a busy key says so. An optional <paramref name="verboseOut"/> writer receives the progress line the earlier
/// command-line-based service printed ("YubiKey (serial: N)... ✓").
/// </summary>
public sealed class SdkYubiKeyService : IYubiKeyService
{
    private readonly IOtpKeys _keys;
    private readonly OSPlatform _os;
    private readonly TextWriter? _verboseOut;
    private readonly TextWriter? _notices;
    private readonly Action<TimeSpan> _pause;

    /// <summary>Brief T66 (#302): how many times <see cref="ProgramSlot2"/> tries (the first try and two retries).</summary>
    internal const int ProgramAttempts = 3;

    /// <summary>
    /// Brief T66 (#302): the pause before each retry of <see cref="ProgramSlot2"/>: Yubico's own conservative
    /// interface-switch wait (3.01 s, the SDK's value for keys without fast reclaim).
    /// </summary>
    internal static readonly TimeSpan ProgramRetryPause = TimeSpan.FromSeconds(3);

    /// <summary>Brief T66 (#302): the line written before retry <paramref name="nextAttempt"/> (the first try is 1).</summary>
    internal static string ProgramRetryNotice(int serial, int nextAttempt) =>
        $"YubiKey {serial}'s programming sequence number did not advance after the configure command (the SDK reports the " +
        $"configuration as not taken); trying again in {ProgramRetryPause.TotalSeconds.ToString("0", CultureInfo.InvariantCulture)} " +
        $"seconds (attempt {nextAttempt} of {ProgramAttempts}); touch the key again if it flashes...";

    /// <summary>Real keys, through Yubico's SDK; <paramref name="notices"/> receives the retry lines (brief T66).</summary>
    public SdkYubiKeyService(TextWriter? verboseOut = null, TextWriter? notices = null)
        : this(new YubicoOtpKeys(), YubiKeyAccessTexts.CurrentOs(), verboseOut, notices)
    {
    }

    /// <summary>Tests: any device seam, any OS's texts.</summary>
    /// <param name="pause">The wait between program tries (null: <see cref="Thread.Sleep(TimeSpan)"/>); a test seam.</param>
    internal SdkYubiKeyService(IOtpKeys keys, OSPlatform os, TextWriter? verboseOut = null, TextWriter? notices = null,
        Action<TimeSpan>? pause = null)
    {
        _keys = keys;
        _os = os;
        _verboseOut = verboseOut;
        _notices = notices;
        _pause = pause ?? Thread.Sleep;
    }

    /// <summary>Brief T66: where the retry lines go (for the wiring test).</summary>
    internal TextWriter? Notices => _notices;

    public bool IsSimulated => false;

    /// <summary>
    /// The serials of the keys reachable over the keyboard interface, in the SDK's order (a key without a readable
    /// serial is left out). When none is: the per-OS explanation if a key is seen on another transport only, or
    /// "serial can't be read" if the only reachable keys have none; otherwise empty (callers say "no YubiKey").
    /// </summary>
    public IReadOnlyList<int> ListSerials()
    {
        var keys = Find();
        var serials = keys.Where(k => k.KeyboardReachable && k.Serial is not null).Select(k => k.Serial!.Value).ToList();
        if (serials.Count > 0)
            return serials;

        var hidden = keys.Where(k => !k.KeyboardReachable).ToList();
        if (hidden.Count > 0)
            throw Unreachable(null, ExplainUnreachable(hidden, reachableCount: keys.Count(k => k.KeyboardReachable)));
        if (keys.Count > 0)
            throw new YubiKeyDeviceException(OtpFailure.Other, null, "A YubiKey is plugged in, but its serial number can't be read, so tswap can't tell which key it is.");
        return [];
    }

    public string? DescribeUnreachable()
    {
        var keys = Find();
        var hidden = keys.Where(k => !k.KeyboardReachable).ToList();
        return hidden.Count == 0 ? null : ExplainUnreachable(hidden, reachableCount: keys.Count - hidden.Count).Text;
    }

    /// <summary>
    /// The probe saw a busy keyboard interface: names each hidden key with a readable serial ("YubiKey N or YubiKey M
    /// is busy ..."), or "A YubiKey" when none has one.
    /// </summary>
    private static string ProbeBusyText(IReadOnlyList<OtpKeyInfo> hidden)
    {
        var names = hidden.Where(k => k.Serial is not null).Select(k => $"YubiKey {k.Serial}").Distinct().ToList();
        var who = names.Count switch
        {
            0 => "A YubiKey",
            1 => names[0],
            _ => string.Join(", ", names[..^1]) + " or " + names[^1],
        };
        return $"{who} is busy (another tswap or app is waiting for a touch); try again when it's done.";
    }

    /// <summary>
    /// Why keys seen only on other transports can't be used. Yubico's SDK skips a keyboard interface it can't talk to
    /// while it lists the keys, which a key busy with another program's command looks like too, so the raw keyboard
    /// interfaces are probed (read only, <see cref="IOtpKeys.ProbeKeyboardInterfaces"/>): one showing a command in
    /// progress → busy; one that can't be opened, or none listed beyond those of the reachable keys → the per-OS
    /// explanation; anything else (an extra idle or unreadable interface, or the probe failing) → the uncertainty
    /// first, then the per-OS explanation.
    /// </summary>
    private (OtpFailure Kind, string Text) ExplainUnreachable(IReadOnlyList<OtpKeyInfo> hidden, int reachableCount)
    {
        var perOs = string.Join(Environment.NewLine, hidden.Select(k => YubiKeyAccessTexts.ExplainHidden(k.Serial, _os)));
        IReadOnlyList<KeyboardInterfaceState> interfaces;
        try
        {
            interfaces = _keys.ProbeKeyboardInterfaces();
        }
        catch (OtpKeysException)
        {
            return (OtpFailure.NotReachable, Uncertain(hidden, perOs));
        }

        if (interfaces.Contains(KeyboardInterfaceState.Busy))
            return (OtpFailure.Busy, ProbeBusyText(hidden));
        if (interfaces.Contains(KeyboardInterfaceState.Unreadable))
            return (OtpFailure.NotReachable, Uncertain(hidden, perOs));
        if (interfaces.Contains(KeyboardInterfaceState.Unopenable))
            return (OtpFailure.NotReachable, perOs);
        return (OtpFailure.NotReachable,
            interfaces.Count(i => i == KeyboardInterfaceState.Idle) > reachableCount ? Uncertain(hidden, perOs) : perOs);
    }

    private static YubiKeyDeviceException Unreachable(int? serial, (OtpFailure Kind, string Text) why) =>
        new(why.Kind, serial, why.Text);

    private static string Uncertain(IReadOnlyList<OtpKeyInfo> hidden, string perOs)
    {
        var names = string.Join(", ", hidden.Select(k => k.Serial is { } s ? $"YubiKey {s}'s" : "a YubiKey's"));
        return $"tswap can't reach {names} OTP interface. If another tswap or app is using it, try again when it's done; otherwise: {perOs}";
    }

    public IReadOnlyList<YubiKeyInfo> FindKeys() =>
        Find().Select(k => new YubiKeyInfo(k.Serial, k.KeyboardReachable, k.Transports)).ToList();

    public byte[] Challenge(int serial, string challenge) => ChallengeReportingTouch(serial, challenge).Response;

    /// <summary>
    /// The challenge string as the earlier service sent it (UTF-8, truncated or zero-padded to 64 bytes) to slot 2, and whether the
    /// key asked for a touch (from the SDK's touch notification). The key is looked up first, so a missing or hidden
    /// key is named as such before any challenge is sent.
    /// </summary>
    public YubiKeyResponse ChallengeReportingTouch(int serial, string challenge)
    {
        _verboseOut?.Write($"YubiKey (serial: {serial})... ");
        var frame = new byte[64];
        var input = Encoding.UTF8.GetBytes(challenge);
        try
        {
            RequireReachable(serial);
            input.AsSpan(0, Math.Min(input.Length, 64)).CopyTo(frame);
            var result = Call(serial, () => _keys.Challenge(serial, frame, static () => { }));
            _verboseOut?.WriteLine("✓");
            return new YubiKeyResponse(result.Response, result.TouchRequested);
        }
        catch (Exception ex)
        {
            _verboseOut?.WriteLine($"\nFailed: {ex.Message}");
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(frame);
            CryptographicOperations.ZeroMemory(input);
        }
    }

    /// <summary>The SDK exposes no touch flag for a configured slot (spike finding); touch is learned from a challenge.</summary>
    public bool? DetectTouchRequirement(int serial) => null;

    public Slot2State GetSlot2State(int serial)
    {
        RequireReachable(serial);
        return Call(serial, () => _keys.Slot2(serial));
    }

    /// <summary>
    /// Brief T66 (#302): programs slot 2, trying up to <see cref="ProgramAttempts"/> times while the key reports
    /// <see cref="OtpFailure.NothingWritten"/>, with <see cref="ProgramRetryNotice"/> on the notices writer and a
    /// <see cref="ProgramRetryPause"/> before each retry; any other outcome stops at once. Safe to repeat because
    /// NothingWritten means the SDK's <c>OtpErrorTransform</c> found the key's programming sequence number unchanged after
    /// the configure command, and each try draws, programs and verifies a fresh secret. Two limits read a write that was
    /// taken as unchanged: a sequence number wrapping to 0 while a slot is configured, and another program writing the
    /// OTP application between the SDK's status read and the command. A retry repairs either (a fresh, verified secret);
    /// only a false "unchanged" on the last attempt goes unrepaired, which is why the final message says what the key
    /// reported, not that slot 2 is as it was. Runs inside the caller's one YubiKey lock hold.
    /// </summary>
    public void ProgramSlot2(int serial, bool requireTouch)
    {
        RequireReachable(serial);
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                _keys.ProgramSlot2(serial, requireTouch);
                return;
            }
            catch (OtpKeysException e) when (e.Kind is OtpFailure.NothingWritten && attempt < ProgramAttempts)
            {
                _notices?.WriteLine(ProgramRetryNotice(serial, attempt + 1));
                _pause(ProgramRetryPause);
            }
            catch (OtpKeysException e) when (e.Kind is OtpFailure.NothingWritten or OtpFailure.ProgramFailed or OtpFailure.VerifyWrong or OtpFailure.VerifyNoAnswer)
            {
                throw new YubiKeyProgramException(e.Kind, serial, e.Detail);
            }
            catch (OtpKeysException e)
            {
                throw Describe(e, serial);
            }
        }
    }

    private IReadOnlyList<OtpKeyInfo> Find()
    {
        try
        {
            return _keys.Find();
        }
        catch (OtpKeysException e)
        {
            throw Describe(e, e.Serial);
        }
    }

    /// <summary>
    /// Names what's missing before a key is used: not plugged in (with the per-OS explanation when a hidden key's
    /// serial can't be read, since it may be this one), or plugged in but hidden from the keyboard interface.
    /// </summary>
    private void RequireReachable(int serial)
    {
        var keys = Find();
        var key = keys.FirstOrDefault(k => k.Serial == serial);
        var reachableCount = keys.Count(k => k.KeyboardReachable);
        if (key is null)
        {
            var message = $"YubiKey {serial} is not plugged in.";
            if (keys.Any(k => k.KeyboardReachable && k.Serial is null))
                message += " A YubiKey whose serial can't be read is plugged in.";
            var unknownHidden = keys.Where(k => !k.KeyboardReachable && k.Serial is null).ToList();
            if (unknownHidden.Count > 0)
                message += Environment.NewLine + ExplainUnreachable(unknownHidden, reachableCount).Text;
            throw new YubiKeyDeviceException(OtpFailure.NotPluggedIn, serial, message);
        }
        if (!key.KeyboardReachable)
            throw Unreachable(serial, ExplainUnreachable([key], reachableCount));
    }

    private T Call<T>(int serial, Func<T> call)
    {
        try
        {
            return call();
        }
        catch (OtpKeysException e)
        {
            throw Describe(e, serial);
        }
    }

    /// <summary>The seam's failure as a <see cref="YubiKeyDeviceException"/>: its kind, and the text named for it.</summary>
    private YubiKeyDeviceException Describe(OtpKeysException e, int? serial) => e.Kind switch
    {
        OtpFailure.Busy => new(OtpFailure.Busy, serial, $"{YubiKeyAccessTexts.Name(serial)} is busy (another tswap or app is using it); try again."),
        OtpFailure.Slot2Empty => new(OtpFailure.Slot2Empty, serial, $"Slot 2 of {YubiKeyAccessTexts.Name(serial)} isn't set up for challenge-response; run `tswap yubikey setup`."),
        OtpFailure.NoAnswer => new(OtpFailure.NoAnswer, serial, $"{YubiKeyAccessTexts.Name(serial)} didn't answer: slot 2 may not be set up for HMAC challenge-response (run `tswap yubikey setup`), or another tswap or app is using it (then try again when it's done)."),
        // Also reached in the race where the look-up saw the key reachable and the seam's own listing didn't (it
        // turned busy in between): the probe decides, as in the look-up. Reachable count unknown here: 0.
        OtpFailure.NotReachable => Unreachable(serial, ExplainUnreachable([new OtpKeyInfo(serial, false, "")], reachableCount: 0)),
        // Brief T29 (#301): the SDK's own text ("Exception of type ... was thrown.") says nothing to a person.
        OtpFailure.Interrupted => new(OtpFailure.Interrupted, serial, $"{YubiKeyAccessTexts.Name(serial)}'s answer was cut short: another tswap or app used the key at the same time. Try again."),
        var kind => new(kind, serial, $"{YubiKeyAccessTexts.Name(serial)}: {e.Detail}"),
    };
}
