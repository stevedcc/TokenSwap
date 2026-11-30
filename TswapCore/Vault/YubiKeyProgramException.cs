namespace TswapCore.Vault;

/// <summary>
/// <see cref="IYubiKeyService.ProgramSlot2"/> failed: <see cref="Kind"/> is <see cref="OtpFailure.NothingWritten"/> (the
/// key's programming sequence number did not advance after the configure command), <see cref="OtpFailure.ProgramFailed"/>
/// (the write failed and may have happened), <see cref="OtpFailure.VerifyWrong"/> or
/// <see cref="OtpFailure.VerifyNoAnswer"/> (programmed, the check failed), and <c>tswap yubikey setup</c> words its
/// message from it.
/// </summary>
public sealed class YubiKeyProgramException(OtpFailure kind, int serial, string? detail = null)
    : TswapException(DefaultMessage(kind, serial, detail))
{
    public OtpFailure Kind { get; } = kind;
    public int Serial { get; } = serial;

    /// <summary>The device's own message, when there is one (never key material).</summary>
    public string? Detail { get; } = detail;

    private static string DefaultMessage(OtpFailure kind, int serial, string? detail)
    {
        var what = kind switch
        {
            OtpFailure.NothingWritten => $"YubiKey {serial}'s programming sequence number did not advance after the configure command (the SDK reports the configuration as not taken)",
            OtpFailure.ProgramFailed => $"Programming slot 2 of YubiKey {serial} failed; the slot may be empty or half-written",
            OtpFailure.VerifyWrong => $"Slot 2 of YubiKey {serial} was programmed, but it doesn't answer as programmed",
            OtpFailure.VerifyNoAnswer => $"Slot 2 of YubiKey {serial} was programmed, but it didn't answer the check",
            _ => $"Programming slot 2 of YubiKey {serial} failed",
        };
        return string.IsNullOrEmpty(detail) ? $"{what}." : $"{what} ({detail}).";
    }
}
