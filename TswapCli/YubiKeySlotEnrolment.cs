using System.Security.Cryptography;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.VaultPassword;

namespace TswapCli;

/// <summary>
/// Enrols one plugged-in YubiKey as a one-key keyring slot (brief T4 decisions 1 and 2): picks
/// the key, records its touch policy, draws a fresh challenge and salt
/// (<see cref="YubiKeySlotBlob.Create"/>) and derives the slot's <c>KEK_slot</c> from the key's
/// response (<see cref="YubiKeySlotKek"/>). Shared by <c>init</c> (<c>--yubikey</c> and the guided flow), <c>slot add
/// --yubikey</c> and <c>slot request</c>, so all three build the same slot.
/// </summary>
internal static class YubiKeySlotEnrolment
{
    /// <summary>
    /// Enrols a key for the slot <paramref name="slotId"/>. Keys whose serials are in
    /// <paramref name="alreadyEnrolled"/> are never picked; when every plugged-in key is one of
    /// them, this fails with an actionable error. With several eligible keys plugged in, the
    /// usual serial prompt decides. The key is challenged <b>twice</b> with the slot's challenge and
    /// the responses compared in constant time (security review of T4): a key that answers the
    /// same challenge differently would make a slot that never opens, so it is refused before
    /// anything is written. The caller zeroes the returned <c>KEK_slot</c> after use.
    ///
    /// <para>Brief T17: with <paramref name="password"/> the slot is a password slot: a version 2 blob, and
    /// <c>KEK_slot</c> from <see cref="YubiKeySlotKek.DeriveV2"/>. The caller keeps ownership of it.</para>
    /// </summary>
    public static (YubiKeySlotBlob Blob, byte[] KekSlot) Enrol(
        CommandContext ctx, byte[] slotId, IReadOnlyCollection<int>? alreadyEnrolled = null, StretchedPassword? password = null)
    {
        return EnrolSerial(ctx, slotId, ChooseEligibleSerial(ctx, alreadyEnrolled), password);
    }

    /// <summary>
    /// The serial <see cref="Enrol"/> would enrol: the plugged-in keys not in
    /// <paramref name="alreadyEnrolled"/>, with the usual serial prompt when several remain.
    /// </summary>
    public static int ChooseEligibleSerial(CommandContext ctx, IReadOnlyCollection<int>? alreadyEnrolled)
    {
        var pluggedIn = ctx.YubiKeys.ListSerials();
        if (pluggedIn.Count == 0)
            throw new TswapException("No YubiKey detected. Please insert YubiKey.");

        var eligible = pluggedIn.Where(s => alreadyEnrolled?.Contains(s) != true).ToList();
        if (eligible.Count == 0)
            throw new TswapException(
                $"Every plugged-in YubiKey ({string.Join(", ", pluggedIn)}) already has a slot in this vault. " +
                "Plug in a YubiKey that has no slot yet; each key needs only one slot." + UnreachableNote(ctx));

        return ctx.ChooseSerialAmong(eligible);
    }

    /// <summary>
    /// The entropy-source question of <c>init --yubikey</c> and of a YubiKey <c>slot request</c>, asked right after the
    /// key is enrolled: only the answer "2" chooses the YubiKey. With <paramref name="read"/> false the question is
    /// printed and no line is read (init in test mode), which gives the default. <c>migrate</c> words its own.
    /// </summary>
    public static RngMode AskRngMode(IConsole c, bool read)
    {
        c.Out.WriteLine("\nPassword generation entropy source:");
        c.Out.WriteLine("  [1] System RNG  — one YubiKey touch per create (default)");
        c.Out.WriteLine("  [2] YubiKey     — two YubiKey touches per create; hardware-primary, immune to OS RNG compromise");
        c.Out.Write("Choose [1/2, default 1]: ");
        var rngChoice = read ? c.ReadLine()?.Trim() : null;
        return rngChoice == "2" ? RngMode.YubiKey : RngMode.System;
    }

    /// <summary>A plugged-in key that can't be reached (busy, hidden) may be the one the user means: its reason, after a space ("" when none).</summary>
    public static string UnreachableNote(CommandContext ctx) =>
        ctx.YubiKeys.DescribeUnreachable() is { } why ? " " + why : "";

    /// <summary>
    /// Builds a new one-key YubiKey slot for the keyring in memory (shared by <c>slot add
    /// --yubikey</c> and the guided init): draws the slot id, enrols <paramref name="serial"/>, wraps
    /// <paramref name="vaultKey"/> (K_v, the secret being wrapped) for it and zeroes <c>KEK_slot</c>.
    /// <c>keyring.K</c> is the keyring's threshold k, a format field passed to the wrap, not a key.
    /// </summary>
    public static (Slot Slot, YubiKeySlotBlob Blob) EnrolAsSlot(
        CommandContext ctx, int serial, byte[] vaultKey, Keyring keyring, StretchedPassword? password)
    {
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var (blob, kekSlot) = EnrolSerial(ctx, slotId, serial, password);
        try
        {
            var slotKeyPair = SlotKeyPair.Generate();
            try
            {
                var slot = MachineSlotWrap.Wrap(
                    vaultKey, slotKeyPair.PrivateKey, slotKeyPair.PublicKey, slotId, kekSlot,
                    keyring.FormatVersion, keyring.VaultId, keyring.K) with { HwBlob = blob.Encode() };
                return (slot, blob);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(slotKeyPair.PrivateKey); // it lives only inside the wrap now
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kekSlot);
        }
    }

    /// <summary>
    /// Enrols the plugged-in key <paramref name="serial"/> for the slot <paramref name="slotId"/>
    /// (brief T6: <c>migrate --to-records</c> gives each key of a plain XOR vault its own slot),
    /// with the same double challenge as <see cref="Enrol"/>.
    /// </summary>
    public static (YubiKeySlotBlob Blob, byte[] KekSlot) EnrolSerial(CommandContext ctx, byte[] slotId, int serial, StretchedPassword? password = null)
    {
        var c = ctx.Console;
        c.Out.WriteLine($"\nEnrolling YubiKey {serial} (touch it each time it flashes; it is asked twice)...");
        // Brief T7 item 5: the posture is whether the first challenge asked for a touch (a slot's touch
        // setting can't be read back); a service that can't tell falls back to its own detection.
        var probe = YubiKeySlotBlob.Create(serial, requiresTouch: null);
        var answer = ctx.YubiKeys.ChallengeReportingTouch(serial, probe.ChallengeString);
        var first = answer.Response;
        // The first response is zeroed on every path from here, also when the second challenge fails.
        try
        {
            var blob = probe.WithRequiresTouch(answer.AskedForTouch ?? ctx.YubiKeys.DetectTouchRequirement(serial));
            if (password is not null)
                blob = blob.WithPassword();
            var second = ctx.YubiKeys.Challenge(serial, blob.ChallengeString);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(first, second))
                    throw new TswapException(
                        $"YubiKey {serial} answered the same challenge differently; it can't be used as a slot. " +
                        "Check that its slot 2 is configured for HMAC-SHA1 challenge-response, or use another key.");
                return (blob, password is null
                    ? YubiKeySlotKek.Derive(first, blob.Salt, slotId)
                    : YubiKeySlotKek.DeriveV2(first, password, blob.Salt, slotId));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(second);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(first);
        }
    }

    /// <summary>
    /// The touch posture of a key just enrolled, explained once on stderr (brief T7 item 5): this is
    /// where it is chosen. The caller acknowledges it in config (<see cref="SecurityWarnings.Acknowledge"/>).
    /// FIDO2 plan, task 6: then, on every OS, the multi-OS hint (<see cref="Fido2SlotEnrolment.MultiOsHint"/>).
    /// </summary>
    public static void PrintTouchPolicy(IConsole c, YubiKeySlotBlob blob)
    {
        SecurityWarnings.ExplainTouch(c, $"YubiKey {blob.Serial}", blob.RequiresTouch);
        c.Error.WriteLine(Fido2SlotEnrolment.MultiOsHint);
    }
}
