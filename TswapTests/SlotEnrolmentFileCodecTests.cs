using System.Security.Cryptography;
using System.Text.Json.Nodes;
using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests;

/// <summary>
/// Tests for the request/approve wire format (issue #121): JSON encoding (see
/// <see cref="SlotRequestFile"/>'s doc comment for why JSON rather than fixed-binary), with
/// explicit version checks on both this format's own version and the embedded
/// <see cref="KeyringFormat.KeyringFormatVersion"/> — this module's established bar after two
/// prior version-check gaps (#146, #148).
/// </summary>
public class SlotEnrolmentFileCodecTests
{
    [Fact]
    public void RequestFile_RoundTrips()
    {
        var slotId = RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize);
        var publicKey = SlotKeyPair.Generate().PublicKey;
        var file = new SlotRequestFile(SlotRequestFile.CurrentFormatVersion, Convert.ToBase64String(slotId), Convert.ToBase64String(publicKey),
            CreatedAt: 1_796_378_400, ValidForSeconds: 604_800);

        var json = SlotEnrolmentFileCodec.SerializeRequest(file);
        var decoded = SlotEnrolmentFileCodec.DeserializeRequest(json);

        Assert.Equal(file, decoded);
    }

    [Fact]
    public void RequestFile_ContainsDocumentedFieldNames()
    {
        // Not a byte-pinned golden test (this format is deliberately JSON, not fixed-binary —
        // see SlotRequestFile's doc comment) but the field names are still a documented contract
        // a reviewer or future reader should be able to see stay stable.
        var file = new SlotRequestFile(1, "c2xvdA==", "cHVia2V5");
        var json = SlotEnrolmentFileCodec.SerializeRequest(file);

        Assert.Contains("\"FormatVersion\"", json);
        Assert.Contains("\"SlotId\"", json);
        Assert.Contains("\"PublicKey\"", json);
    }

    [Fact]
    public void RequestFile_UnsupportedFormatVersion_ThrowsCleanTswapException()
    {
        var json = """{"FormatVersion":999,"SlotId":"AAAA","PublicKey":"AAAA"}""";

        var ex = Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DeserializeRequest(json));
        Assert.Contains("Unsupported slot request file format version", ex.Message);
    }

    [Fact]
    public void RequestFile_InvalidJson_ThrowsCleanTswapException()
    {
        Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DeserializeRequest("not json at all"));
    }

    [Fact]
    public void RequestFile_NullJson_ThrowsCleanTswapException()
    {
        Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DeserializeRequest("null"));
    }

    private static SlotApproveFile MakeApproveFile() => new(
        SlotApproveFile.CurrentFormatVersion,
        KeyringFormat.KeyringFormatVersion,
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(KeyringFormat.VaultIdSize)),
        1,
        new List<SlotDto>
        {
            new(Convert.ToBase64String(RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize)),
                Convert.ToBase64String(SlotKeyPair.Generate().PublicKey),
                Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
                SlotKind.Machine),
        },
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize)),
        Convert.ToBase64String(SlotKeyPair.Generate().PublicKey),
        Convert.ToBase64String(SlotKeyPair.Generate().PublicKey),
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)),
        CreatedAt: 1_796_378_400,
        ValidForSeconds: 604_800);

    [Fact]
    public void ApproveFile_RoundTrips()
    {
        // Compared field-by-field (rather than via record Equals) because ExistingSlots is a
        // List<SlotDto>, and List<T> has no structural Equals of its own — the record-generated
        // Equals would compare list references, not contents, and always report "different" for
        // a freshly-deserialised list even when every element matches.
        var file = MakeApproveFile();

        var json = SlotEnrolmentFileCodec.SerializeApprove(file);
        var decoded = SlotEnrolmentFileCodec.DeserializeApprove(json);

        Assert.Equal(file.FormatVersion, decoded.FormatVersion);
        Assert.Equal(file.KeyringFormatVersion, decoded.KeyringFormatVersion);
        Assert.Equal(file.VaultId, decoded.VaultId);
        Assert.Equal(file.K, decoded.K);
        Assert.Equal(file.ExistingSlots, decoded.ExistingSlots);
        Assert.Equal(file.NewSlotId, decoded.NewSlotId);
        Assert.Equal(file.NewSlotPublicKey, decoded.NewSlotPublicKey);
        Assert.Equal(file.NewSlotEphemeralPublicKey, decoded.NewSlotEphemeralPublicKey);
        Assert.Equal(file.NewSlotWrapped, decoded.NewSlotWrapped);
    }

    [Fact]
    public void ApproveFile_UnsupportedFormatVersion_ThrowsCleanTswapException()
    {
        var file = MakeApproveFile() with { FormatVersion = 999 };
        var json = SlotEnrolmentFileCodec.SerializeApprove(file);

        var ex = Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DeserializeApprove(json));
        Assert.Contains("Unsupported slot approve file format version", ex.Message);
    }

    [Fact]
    public void ApproveFile_UnsupportedKeyringFormatVersion_ThrowsCleanTswapException()
    {
        // The version-check-gap class this module has hit before (#146, #148): the embedded
        // keyring format version must be checked explicitly, not just this file's own version.
        var file = MakeApproveFile() with { KeyringFormatVersion = 255 };
        var json = SlotEnrolmentFileCodec.SerializeApprove(file);

        var ex = Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DeserializeApprove(json));
        Assert.Contains("Unsupported keyring format version", ex.Message);
    }

    [Fact]
    public void ApproveFile_InvalidJson_ThrowsCleanTswapException()
    {
        Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DeserializeApprove("{ not json"));
    }

    [Fact]
    public void DecodeFixed_WrongLength_ThrowsCleanTswapException()
    {
        var tooShort = Convert.ToBase64String(new byte[4]);

        var ex = Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DecodeFixed(tooShort, 16, "test field"));
        Assert.Contains("test field", ex.Message);
        Assert.Contains("16 bytes", ex.Message);
    }

    [Fact]
    public void DecodeFixed_InvalidBase64_ThrowsCleanTswapException()
    {
        var ex = Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DecodeFixed("not-base64!!!", 16, "test field"));
        Assert.Contains("test field", ex.Message);
        Assert.Contains("base64", ex.Message);
    }

    [Fact]
    public void DecodeVariable_InvalidBase64_ThrowsCleanTswapException()
    {
        Assert.Throws<TswapException>(() => SlotEnrolmentFileCodec.DecodeVariable("not-base64!!!", "test field"));
    }

    // ------------------------------------------------------------------ Brief T74 task 1, table V: format version 3

    public enum FileKind { Request, Approve }

    private const long T0 = 1_796_378_400; // 2026-12-04T10:00:00Z
    private const long Week = 604_800;

    private static string Word(FileKind kind) => kind == FileKind.Request ? "request" : "approve";

    private static SlotRequestFile ValidRequest() => new(SlotRequestFile.CurrentFormatVersion,
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(KeyringFormat.SlotIdSize)),
        Convert.ToBase64String(SlotKeyPair.Generate().PublicKey), CreatedAt: T0, ValidForSeconds: Week);

    private static string ValidJson(FileKind kind) => kind == FileKind.Request
        ? SlotEnrolmentFileCodec.SerializeRequest(ValidRequest())
        : SlotEnrolmentFileCodec.SerializeApprove(MakeApproveFile() with { CreatedAt = T0, ValidForSeconds = Week });

    private static EnrolmentTimes Parse(FileKind kind, string json) => kind == FileKind.Request
        ? SlotEnrolmentFileCodec.DeserializeRequest(json).Times
        : SlotEnrolmentFileCodec.DeserializeApprove(json).Times;

    private static string Edit(string json, Action<JsonObject> edit)
    {
        var node = JsonNode.Parse(json)!.AsObject();
        edit(node);
        return node.ToJsonString();
    }

    private static string Set(string json, string name, JsonNode? value) => Edit(json, o => o[name] = value);

    /// <summary>A file whose first member is <paramref name="name"/> with <paramref name="rawValue"/> as written, the member removed elsewhere.</summary>
    private static string WithRawMember(string json, string name, string rawValue)
    {
        var without = Edit(json, o => o.Remove(name));
        var brace = without.IndexOf('{');
        return without[..(brace + 1)] + "\"" + name + "\":" + rawValue + "," + without[(brace + 1)..];
    }

    /// <summary>One row of V: the edit of a valid version 3 file, and its outcome (the refusal's text, or null and a check).</summary>
    private sealed record VRow(Func<string, string> Change, Func<FileKind, string>? Refusal, Action<EnrolmentTimes>? Accepted = null);

    private static string Malformed(FileKind kind, string problem) => $"Malformed slot {Word(kind)} file: {problem}";
    private static string NotJson(FileKind kind) => $"Slot {Word(kind)} file is not valid JSON: ";
    private static string Legacy(FileKind kind) =>
        kind == FileKind.Request ? SlotEnrolmentFileCodec.LegacyRequestFileText : SlotEnrolmentFileCodec.LegacyApproveFileText;

    private static readonly Dictionary<string, VRow> VRows = new()
    {
        ["V2 version 2"] = new(j => Edit(j, o => { o["FormatVersion"] = 2; o.Remove("CreatedAt"); o.Remove("ValidForSeconds"); }), Legacy),
        ["V3 version 2 with both members"] = new(j => Set(j, "FormatVersion", 2), Legacy),
        ["V4 version 4"] = new(j => Set(j, "FormatVersion", 4),
            k => $"Unsupported slot {Word(k)} file format version 4 (this build supports 3)"),
        ["V5 CreatedAt absent"] = new(j => Edit(j, o => o.Remove("CreatedAt")), k => Malformed(k, "CreatedAt is missing.")),
        ["V5 CreatedAt null"] = new(j => Set(j, "CreatedAt", null), k => Malformed(k, "CreatedAt is missing.")),
        ["V5 only createdAt"] = new(j => Edit(j, o => { o.Remove("CreatedAt"); o["createdAt"] = T0; }), k => Malformed(k, "CreatedAt is missing.")),
        ["V6 ValidForSeconds absent"] = new(j => Edit(j, o => o.Remove("ValidForSeconds")), k => Malformed(k, "ValidForSeconds is missing.")),
        ["V6 ValidForSeconds null"] = new(j => Set(j, "ValidForSeconds", null), k => Malformed(k, "ValidForSeconds is missing.")),
        ["V7 CreatedAt 0"] = new(j => Set(j, "CreatedAt", 0), k => Malformed(k, "CreatedAt must be a Unix time in seconds from 1 to 253399708799, got 0.")),
        ["V7 CreatedAt -1"] = new(j => Set(j, "CreatedAt", -1), k => Malformed(k, "CreatedAt must be a Unix time in seconds from 1 to 253399708799, got -1.")),
        ["V7 CreatedAt 253399708800"] = new(j => Set(j, "CreatedAt", 253_399_708_800),
            k => Malformed(k, "CreatedAt must be a Unix time in seconds from 1 to 253399708799, got 253399708800.")),
        ["V7 CreatedAt 253402300799"] = new(j => Set(j, "CreatedAt", 253_402_300_799),
            k => Malformed(k, "CreatedAt must be a Unix time in seconds from 1 to 253399708799, got 253402300799.")),
        ["V8 ValidForSeconds 0"] = new(j => Set(j, "ValidForSeconds", 0), k => Malformed(k, "ValidForSeconds must be from 1 to 2592000, got 0.")),
        ["V8 ValidForSeconds -1"] = new(j => Set(j, "ValidForSeconds", -1), k => Malformed(k, "ValidForSeconds must be from 1 to 2592000, got -1.")),
        ["V8 ValidForSeconds 2592001"] = new(j => Set(j, "ValidForSeconds", 2_592_001), k => Malformed(k, "ValidForSeconds must be from 1 to 2592000, got 2592001.")),
        ["V9 CreatedAt 1"] = new(j => Set(j, "CreatedAt", 1), null, t => Assert.Equal(new EnrolmentTimes(1, Week), t)),
        ["V9 CreatedAt 253399708799"] = new(j => Set(j, "CreatedAt", 253_399_708_799), null,
            t => Assert.Equal(new EnrolmentTimes(253_399_708_799, Week), t)),
        ["V9 ValidForSeconds 1"] = new(j => Set(j, "ValidForSeconds", 1), null, t => Assert.Equal(new EnrolmentTimes(T0, 1), t)),
        ["V9 ValidForSeconds 2592000"] = new(j => Set(j, "ValidForSeconds", 2_592_000), null, t => Assert.Equal(new EnrolmentTimes(T0, 2_592_000), t)),
        ["V9 both at the top"] = new(j => Edit(j, o => { o["CreatedAt"] = 253_399_708_799; o["ValidForSeconds"] = 2_592_000; }), null,
            t => Assert.Equal(new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero), t.Expires)),
        ["V10 a string"] = new(j => WithRawMember(j, "CreatedAt", "\"1796378400\""), NotJson),
        ["V10 a fraction"] = new(j => WithRawMember(j, "CreatedAt", "1796378400.0"), NotJson),
        ["V10 an exponent"] = new(j => WithRawMember(j, "CreatedAt", "1.7e9"), NotJson),
        ["V10 beyond long"] = new(j => WithRawMember(j, "CreatedAt", "9223372036854775808"), NotJson),
        ["V11 CreatedAt twice, same value"] = new(j => { var b = j.IndexOf('{'); return j[..(b + 1)] + $"\"CreatedAt\":{T0}," + j[(b + 1)..]; }, NotJson),
        ["V11 CreatedAt twice, different values"] = new(j => { var b = j.IndexOf('{'); return j[..(b + 1)] + $"\"CreatedAt\":{T0 + 1}," + j[(b + 1)..]; }, NotJson),
        ["V12 trailing text"] = new(j => j + "x", NotJson),
        ["V12 a comment"] = new(j => { var b = j.IndexOf('{'); return j[..(b + 1)] + "// a comment\n" + j[(b + 1)..]; }, NotJson),
    };

    public static TheoryData<string> VRowNames => [.. VRows.Keys];

    private static void RunVRow(FileKind kind, string row)
    {
        var (change, refusal, accepted) = VRows[row];
        var json = change(ValidJson(kind));
        if (refusal is null)
        {
            accepted!(Parse(kind, json));
            return;
        }
        var ex = Assert.Throws<TswapException>(() => Parse(kind, json));
        Assert.StartsWith(refusal(kind), ex.Message);
    }

    [Theory]
    [MemberData(nameof(VRowNames))]
    public void V_RequestFile(string row) => RunVRow(FileKind.Request, row);

    [Theory]
    [MemberData(nameof(VRowNames))]
    public void V_ApproveFile(string row) => RunVRow(FileKind.Approve, row);

    [Fact]
    public void V1_RequestFile_RoundTripsWithItsTimes()
    {
        var file = ValidRequest();

        var json = SlotEnrolmentFileCodec.SerializeRequest(file);
        var decoded = SlotEnrolmentFileCodec.DeserializeRequest(json);

        Assert.Equal(file, decoded);
        Assert.Contains("\"CreatedAt\": 1796378400", json);
        Assert.Contains("\"ValidForSeconds\": 604800", json);
        Assert.Equal(new EnrolmentTimes(T0, Week), decoded.Times);
    }

    [Fact]
    public void V1_ApproveFile_RoundTripsWithItsTimes()
    {
        var file = MakeApproveFile() with { CreatedAt = T0, ValidForSeconds = Week };

        var json = SlotEnrolmentFileCodec.SerializeApprove(file);
        var decoded = SlotEnrolmentFileCodec.DeserializeApprove(json);

        Assert.Equal(json, SlotEnrolmentFileCodec.SerializeApprove(decoded));
        Assert.Equal(file.ExistingSlots, decoded.ExistingSlots);
        Assert.Equal(file with { ExistingSlots = decoded.ExistingSlots }, decoded);
        Assert.Contains("\"CreatedAt\": 1796378400", json);
        Assert.Contains("\"ValidForSeconds\": 604800", json);
        Assert.Equal(new EnrolmentTimes(T0, Week), decoded.Times);
    }

    [Fact]
    public void V13_Times_OfARecordWithoutTimes_Throws()
    {
        Assert.Throws<InvalidOperationException>(() => (ValidRequest() with { CreatedAt = null }).Times);
        Assert.Throws<InvalidOperationException>(() => (MakeApproveFile() with { ValidForSeconds = null }).Times);
    }
}
