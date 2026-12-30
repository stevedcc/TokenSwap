using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Characterisation of the pending config <c>slot request</c> writes, for both enrolment paths (a YubiKey; this
/// machine's TPM or Secure Enclave): every field of <c>config.json</c>, in file order, with its value. A random value
/// (slot id, keys, blobs) is shown as its decoded length; a value copied from the machine's earlier config is compared
/// with that config.
/// </summary>
public class SlotRequestPendingConfigTests : IDisposable
{
    private readonly SettableClock _clock = new(new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero));

    private const int Serial = 11111111;
    private const string Password = "correct horse battery staple";

    /// <summary>Base64 fields whose bytes are random or sealed: shown as a length.</summary>
    private static readonly string[] Opaque =
        ["PendingSlotId", "PendingSlotPublicKey", "PendingSlotHwBlob", "PendingSlotSealedKey", "PendingVaultPassword"];

    private readonly List<FleetMachine> _machines = [];

    public void Dispose()
    {
        foreach (var m in _machines) m.Dispose();
    }

    private FleetMachine Machine(byte[]? tpm = null, byte[]? secureEnclave = null)
    {
        var m = new FleetMachine("joiner", SimulatedYubiKeyService.WithKeys(Serial)) { Time = _clock, Tpm = tpm, SecureEnclave = secureEnclave };
        _machines.Add(m);
        return m;
    }

    private static byte[] Chip() => RandomNumberGenerator.GetBytes(32);

    /// <summary>One line per field of the config file, in file order.</summary>
    private static string Shape(string configText)
    {
        var config = JsonNode.Parse(configText)!.AsObject();
        var slotId = config["PendingSlotId"]?.GetValue<string>();
        var text = new StringBuilder();
        foreach (var (name, value) in config)
        {
            var shown = value switch
            {
                null => "null",
                _ when Opaque.Contains(name) => $"<{Convert.FromBase64String(value.GetValue<string>()).Length} bytes>",
                _ => value.ToJsonString(),
            };
            if (slotId is not null)
                shown = shown.Replace(JsonValue.Create(slotId).ToJsonString(), "<slot id>");
            text.Append(name).Append(": ").Append(shown).Append('\n');
        }
        return text.ToString();
    }

    private static string Json(string value) => JsonValue.Create(value).ToJsonString();

    /// <summary>
    /// The expected file: the fields every pending request has, and between them the ones that depend on the path
    /// (<paramref name="backend"/>, the vault password) or on the machine's earlier config (<paramref name="kept"/>).
    /// </summary>
    private static string Expected(string requiresTouch, string rngMode, string? backend, int hwBlobBytes, string acknowledged,
        bool password = false, Config? kept = null) =>
        "YubiKeySerials: []\n" +
        "RedundancyXor: \"\"\n" +
        "Created: \"2026-12-04T10:00:00Z\"\n" +
        $"RequiresTouch: {requiresTouch}\n" +
        $"RngMode: \"{rngMode}\"\n" +
        "UnlockChallenge: null\n" +
        (backend is null ? "" : $"Backend: \"{backend}\"\n") +
        "PendingSlotId: <16 bytes>\n" +
        "PendingSlotPublicKey: <32 bytes>\n" +
        $"PendingSlotHwBlob: <{hwBlobBytes} bytes>\n" +
        (kept is null ? "" : $"Store: \"records\"\nVaultDir: {Json(kept.VaultDir!)}\nOriginId: {Json(kept.OriginId!)}\n") +
        $"AcknowledgedTouch: {acknowledged}\n" +
        (kept is null ? "" : $"VaultId: {Json(kept.VaultId!)}\n") +
        (password ? "PendingVaultPassword: <130 bytes>\n" : "") +
        "PendingSlotSealedKey: <60 bytes>\n" +
        "PendingRequestCreatedAt: 1796378400\n" +
        "PendingRequestValidForSeconds: 604800\n";

    private const string TouchAcknowledged = "{<slot id>:\"touch\"}";
    private const string NothingAcknowledged = "{}";

    private static string Request(FleetMachine m, string stdin, params string[] flags)
    {
        m.Ok(stdin, ["slot", "request", .. flags, m.PathOf("request.json")]);
        return Shape(m.ConfigText);
    }

    [Theory]
    [InlineData("", "system")]
    [InlineData("1\n", "system")]
    [InlineData("2\n", "yubikey")]
    public void YubiKeyRequest_WritesThesePendingFields(string entropyAnswer, string rngMode)
    {
        var shape = Request(Machine(), entropyAnswer);

        Assert.Equal(Expected("true", rngMode, backend: null, hwBlobBytes: 74, TouchAcknowledged), shape);
    }

    [Fact]
    public void TpmRequest_WritesThesePendingFields()
    {
        Assert.Equal(Expected("false", "system", "tpm", hwBlobBytes: 101, NothingAcknowledged), Request(Machine(tpm: Chip()), "", "--tpm"));
    }

    [Theory]
    [InlineData("--with-touch", "true")]
    [InlineData("--no-touch", "false")]
    public void SecureEnclaveRequest_WritesThesePendingFields(string touchFlag, string requiresTouch)
    {
        var shape = Request(Machine(secureEnclave: Chip()), "yes\n", "--secure-enclave", touchFlag);

        Assert.Equal(Expected(requiresTouch, "system", "secure-enclave", hwBlobBytes: 61, NothingAcknowledged), shape);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RequestWithTheVaultPassword_KeepsThePasswordFileBytes(bool tpm)
    {
        var approver = Machine(tpm: Chip());
        approver.Ok(Password + "\n" + Password + "\n", "init", "--tpm", "--password", "--no-recovery");
        var joiner = Machine(tpm: tpm ? Chip() : null);
        string[] flags = tpm ? ["--tpm", "--password", "--vault-dir", approver.VaultDir!] : ["--password", "--vault-dir", approver.VaultDir!];

        var shape = Request(joiner, Password + "\n", flags);

        Assert.Equal(
            tpm ? Expected("false", "system", "tpm", hwBlobBytes: 102, NothingAcknowledged, password: true)
                : Expected("true", "system", backend: null, hwBlobBytes: 75, TouchAcknowledged, password: true),
            shape);
        Assert.Equal(File.ReadAllBytes(PasswordVaultTestSupport.VaultPasswordPath(approver)), Convert.FromBase64String(joiner.Config.PendingVaultPassword!));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RequestOverAnExistingRecordVaultConfig_KeepsTheStoreFields_AndBacksTheOldConfigUp(bool tpm)
    {
        var m = Machine(tpm: Chip());
        m.Ok("", "init", "--tpm", "--no-recovery");
        var before = m.ConfigText;
        var old = m.Config;
        if (!tpm)
            m.Tpm = null;

        var shape = Request(m, "yes\n", tpm ? ["--tpm"] : []);

        Assert.Equal(
            tpm ? Expected("false", "system", "tpm", hwBlobBytes: 101, NothingAcknowledged, kept: old)
                : Expected("true", "system", backend: null, hwBlobBytes: 74, TouchAcknowledged, kept: old),
            shape);
        Assert.Equal(before, File.ReadAllText(Assert.Single(m.Backups)));
        Assert.Equal(old.LastHlc, m.Config.LastHlc);
    }
}
