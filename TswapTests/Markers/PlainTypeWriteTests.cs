using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Keyring;
using TswapCore.Markers;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests.Markers;

/// <summary>
/// Brief T73 Task 6 (#171): plain-type on every write path (D9's table). Values are read back through the test vault and
/// compared, never printed; every refusal and warning is checked against its exact text.
/// </summary>
public sealed class PlainTypeWriteTests : IDisposable
{
    private DateTimeOffset _now = DateTimeOffset.FromUnixTimeMilliseconds(1_800_000_000_000);
    private readonly FleetMachine _m;
    private readonly byte[] _key;

    public PlainTypeWriteTests()
    {
        _m = new FleetMachine("plain-type-write", SimulatedYubiKeyService.WithKeys(SerialA)) { Clock = () => _now };
        _key = VaultKey(_m, InitRecordVault(_m));
    }

    public void Dispose() => _m.Dispose();

    private (int Exit, string Out, string Err) Run(string stdin, params string[] args)
    {
        _now = _now.AddSeconds(1);
        var r = _m.Run(stdin, args);
        return (r.Exit, r.Out.ReplaceLineEndings("\n"), r.Err.ReplaceLineEndings("\n"));
    }

    private void Ok(string stdin, params string[] args)
    {
        var (exit, _, err) = Run(stdin, args);
        Assert.True(exit == 0, $"'{string.Join(' ', args)}' failed: {err}");
    }

    private string Value(string name) => _m.Get(name);

    private static void Is(bool ok, string label) => Assert.True(ok, label);

    internal static string Warning(string name, string pt) =>
        $"Warning: '{name}' has plain-type {pt}; the new value can't be written unquoted as that type, so '{name}:plain' markers won't fill until the value or the field is changed.";

    private void Plant(string name, string field, string value)
    {
        var path = RecordFile(_m, _key, name);
        var record = SecretRecordCodec.Decode(File.ReadAllBytes(path), _key);
        var who = new FieldWho("a1a1a1a1", "merge", Elevated: false, Terminal: false, By: null);
        var changed = new Stamp(new Hlc(record.Version.Hlc.PhysicalMs + 1, 0), record.Version.Origin);
        var set = new FieldSet(record.Version, [new FieldEntry(field, value, false, changed, who, [])]);
        File.WriteAllBytes(path, SecretRecordCodec.Encode(record with { Extensions = FieldsCodec.With(record.Extensions, set) }, _key));
    }

    // ---- create ----

    [Fact]
    public void Create_IntInt_Length6()
    {
        var (exit, stdout, _) = Run("", "create", "pin", "6", "--field", "plain-type=int/int");
        Assert.Equal(0, exit);
        Assert.Contains("✓ Secret 'pin' created (6 chars)", stdout);
        var v = Value("pin");
        Is(Regex.IsMatch(v, @"\A[1-9][0-9]{5}\z"), "six digits, no leading zero");
        Is(YamlTypes.FitsPlain(v, "int/int"), "fits int/int");
    }

    [Fact]
    public void Create_StrStr_Default32()
    {
        var (exit, stdout, _) = Run("", "create", "k", "--field", "plain-type=str/str");
        Assert.Equal(0, exit);
        Assert.Contains("✓ Secret 'k' created (32 chars)", stdout);
        Is(Regex.IsMatch(Value("k"), @"\A[A-Za-z][A-Za-z0-9]{31}\z"), "32 letter-led alphanumerics");
    }

    [Fact]
    public void Create_IntInt_Default15()
    {
        var (exit, stdout, _) = Run("", "create", "pin", "--field", "plain-type=int/int");
        Assert.Equal(0, exit);
        Assert.Contains("✓ Secret 'pin' created (15 chars)", stdout);
        Is(Regex.IsMatch(Value("pin"), @"\A[1-9][0-9]{14}\z"), "fifteen digits");
    }

    [Theory]
    [InlineData("pin", "16", "int/int", "Invalid length 16 for plain-type int/int: such a value is 1 to 15 characters long.")]
    [InlineData("k", "7", "str/str", "Invalid length 7 for plain-type str/str: such a value is 8 to 4096 characters long.")]
    public void Create_LengthOutOfRange(string name, string length, string pt, string expected)
    {
        var (exit, _, err) = Run("", "create", name, length, "--field", "plain-type=" + pt);
        Assert.Equal(1, exit);
        Assert.Contains(expected, err);
        Assert.Equal(1, Run("", "get", name).Exit);
    }

    [Fact]
    public void Create_OtherType()
    {
        var (exit, _, err) = Run("", "create", "k", "--field", "plain-type=str/timestamp");
        Assert.Equal(1, exit);
        Assert.Contains("'k': tswap can generate only plain-type int/int or str/str.", err);
    }

    [Fact]
    public void Create_NoField_TodaysSet()
    {
        Ok("", "create", "k");
        Is(Regex.IsMatch(Value("k"), @"\A[a-zA-Z0-9!@#\$%^&*()\-_=+]{32}\z"), "32 characters of today's set");
    }

    // ---- rotate ----

    private void Stored(string name, string value, string? pt)
    {
        if (pt is null) Ok(value, "ingest", name);
        else Ok(value, "ingest", name, "--field", "plain-type=" + pt);
        Ok("", "burn", name, "test");
    }

    [Fact]
    public void Rotate_StoredIntInt_LengthFromTheCurrentValue()
    {
        Stored("pin", "123456", "int/int");
        var (exit, stdout, _) = Run("", "rotate", "pin");
        Assert.Equal(0, exit);
        Assert.Contains("✓ Secret 'pin' rotated (new random value of plain-type int/int)", stdout);
        Is(Regex.IsMatch(Value("pin"), @"\A[1-9][0-9]{5}\z"), "six digits, no leading zero");
    }

    [Fact]
    public void Rotate_GivenLength_NoNumberInTheDetail()
    {
        Stored("pin", "123456", "int/int");
        var (exit, stdout, _) = Run("", "rotate", "pin", "4");
        Assert.Equal(0, exit);
        Assert.Contains("✓ Secret 'pin' rotated (new random value of plain-type int/int)", stdout);
        Is(Regex.IsMatch(Value("pin"), @"\A[1-9][0-9]{3}\z"), "four digits");
    }

    [Fact]
    public void Rotate_TheCallsFieldWins()
    {
        Stored("pin", "123456789", "int/int");
        var (exit, stdout, _) = Run("", "rotate", "pin", "--field", "plain-type=str/str");
        Assert.Equal(0, exit);
        Assert.Contains("(new random value of plain-type str/str)", stdout);
        Is(Regex.IsMatch(Value("pin"), @"\A[A-Za-z][A-Za-z0-9]{8}\z"), "nine letter-led alphanumerics");
    }

    [Fact]
    public void Rotate_FieldUnset_TodaysSet()
    {
        Stored("pin", "123456", "int/int");
        var (exit, stdout, _) = Run("", "rotate", "pin", "--fields", "{\"plain-type\": null}");
        Assert.Equal(0, exit);
        Assert.Contains("(new 32-char random value)", stdout);
        Is(Regex.IsMatch(Value("pin"), @"\A[a-zA-Z0-9!@#\$%^&*()\-_=+]{32}\z"), "32 characters of today's set");
    }

    [Fact]
    public void Rotate_UnreadablePlainType()
    {
        Stored("pin", "123456", null);
        Plant("pin", "plain-type", "hex");
        var (exit, _, err) = Run("", "rotate", "pin");
        Assert.Equal(1, exit);
        Assert.Contains("'pin' has the field plain-type 'hex', which tswap can't read; fix it with 'tswap field set pin plain-type=…' or remove it with 'tswap field unset pin plain-type'.", err);
    }

    [Fact]
    public void Rotate_OtherType()
    {
        Stored("pin", "1e5", "float/str");
        var (exit, _, err) = Run("", "rotate", "pin");
        Assert.Equal(1, exit);
        Assert.Contains("'pin' is a float/str value written unquoted; tswap can't generate one. Store a new value with 'tswap ingest --rotate pin'.", err);
    }

    [Fact]
    public void Rotate_CurrentLengthOutOfRange()
    {
        Stored("pin", "1234567890123456", "int/int");
        var (exit, _, err) = Run("", "rotate", "pin");
        Assert.Equal(1, exit);
        Assert.Contains("Give a length: the current value of 'pin' can't set it for plain-type int/int (1 to 15 characters).", err);
        Assert.DoesNotContain("16", err);
    }

    [Fact]
    public void Rotate_TotpSeed_StillRefused()
    {
        Stored("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", "str/str");
        var (exit, _, err) = Run("", "rotate", "otp");
        Assert.Equal(1, exit);
        Assert.Contains("'otp' holds a TOTP seed, which comes from the issuer", err);
    }

    [Fact]
    public void Rotate_PlainType_DecryptsOnce()
    {
        Stored("pin", "123456", "int/int");
        var decrypted = 0;
        _m.StoreOpened = store => store.ValueDecrypted = (_, _) => decrypted++;
        var (exit, _, _) = Run("", "rotate", "pin");
        _m.StoreOpened = null;
        Assert.Equal(0, exit);
        Assert.Equal(1, decrypted);
    }

    // ---- warnings ----

    [Fact]
    public void IngestRotate_Warns_WhenTheValueDoesNotFit()
    {
        Ok("1234", "ingest", "pin", "--field", "plain-type=int/int");
        var (exit, _, err) = Run("12a4", "ingest", "--rotate", "pin");
        Assert.Equal(0, exit);
        Assert.Contains(Warning("pin", "int/int") + "\n", err);
        Is(Value("pin") == "12a4", "stored anyway");

        (exit, _, err) = Run("1234", "ingest", "--rotate", "pin");
        Assert.Equal(0, exit);
        Assert.DoesNotContain("plain-type", err);
    }

    [Fact]
    public void Add_Warns_WithTheCallsField()
    {
        var (exit, _, err) = Run("0123\n0123\n", "add", "pin", "--field", "plain-type=int/int");
        Assert.Equal(0, exit);
        Assert.Contains(Warning("pin", "int/int") + "\n", err);
    }

    [Fact]
    public void IngestRotate_NumberShaped_Warns()
    {
        Ok("abcdefgh", "ingest", "k", "--field", "plain-type=str/str");
        var (exit, _, err) = Run("1_0e5", "ingest", "--rotate", "k");
        Assert.Equal(0, exit);
        Assert.Contains(Warning("k", "str/str") + "\n", err);
    }

    [Fact]
    public void Import_WarnsOncePerName()
    {
        using var source = new FleetMachine("plain-type-source", SimulatedYubiKeyService.WithKeys(SerialA));
        InitRecordVault(source);
        source.Ok("yes", "ingest", "pin", "--field", "plain-type=int/int");
        source.Ok("fine", "ingest", "other");
        var export = source.PathOf("backup.json");
        source.Ok("pass\npass\n", "export", export);

        var (exit, _, err) = Run("pass\n", "import", export);
        Assert.Equal(0, exit);
        Assert.Equal(1, Regex.Matches(err, Regex.Escape(Warning("pin", "int/int"))).Count);
        Assert.DoesNotContain("'other' has plain-type", err);
    }

    [Fact]
    public void Restore_Warns_AndDecryptsOnce()
    {
        Ok("0123", "ingest", "pin");
        Ok("1234", "ingest", "--rotate", "pin");
        Ok("", "field", "set", "pin", "plain-type=int/int");
        var decrypted = 0;
        _m.StoreOpened = store => store.ValueDecrypted = (_, _) => decrypted++;
        var (exit, _, err) = Run("", "restore", "pin");
        _m.StoreOpened = null;
        Assert.Equal(0, exit);
        Assert.Contains(Warning("pin", "int/int") + "\n", err);
        Assert.Equal(1, decrypted);
    }

    [Fact]
    public void Restore_WithoutPlainType_DecryptsOnce()
    {
        Ok("0123", "ingest", "pin");
        Ok("1234", "ingest", "--rotate", "pin");
        var decrypted = 0;
        _m.StoreOpened = store => store.ValueDecrypted = (_, _) => decrypted++;
        var (exit, _, err) = Run("", "restore", "pin");
        _m.StoreOpened = null;
        Assert.Equal(0, exit);
        Assert.DoesNotContain("plain-type", err);
        Assert.Equal(1, decrypted);
    }

    [Fact]
    public void IngestNew_GrammarOnly_NoWarning()
    {
        var (exit, _, err) = Run("12a4", "ingest", "pin", "--field", "plain-type=int/int");
        Assert.Equal(0, exit);
        Assert.DoesNotContain("plain-type", err);
        Is(Value("pin") == "12a4", "stored");
    }

    [Fact]
    public void VaultMerge_NoCheck()
    {
        Ok("seed", "ingest", "anchor");
        using var laptop = new FleetMachine("plain-type-laptop", SimulatedYubiKeyService.WithKeys(SerialA));
        _m.CopyVaultTo(laptop);
        laptop.Ok("yes", "ingest", "pin", "--field", "plain-type=int/int");

        var (exit, _, err) = Run("", "vault", "merge", laptop.VaultDir!);
        Assert.True(exit == 0, err);
        Assert.DoesNotContain("plain-type", err);
        Is(Value("pin") == "yes", "merged");
    }
}

/// <summary>Brief T73 Task 6: the generators (the CSPRNG path through the command above, the YubiKey path here).</summary>
public class PlainTypeGeneratorTests
{
    // Recorded from b1f9065 before the change (CreateCommand.DeriveYubiKeyChars unchanged since then), 2026-12-06.
    private const string Vector300 = @"+-f1F87K%h)NoEA4t3E-L#mhV$$fXD1f#I+qxX5lJ(y_d1Sr&SixnV0@yPr8L4@cx&+ZkNNC&f7Qp_LhzGf$fD8_J*xd2nnCnCLI=qg&H)a+G6Smzc+H=QVfSD7+QoX-isCG0zq40v6L52FUd%S_yKUqHH+)XO&)vhG&DvOF+(Pk8)7w4-#Lo=VR$!XCKv7RR2tUxz_&yCp)t80$P$u)pRx*OZsCuwPuBGuL-%N+cS6Sf9OHOn19jDL)9yCZqByqSg1NfHM$J(^6-*bk_0fnA08L91Xwk#Cxo0xRzp#8W-vr";

    private static byte[] Ikm(int i) => SHA256.HashData(Encoding.UTF8.GetBytes("tswap-t73-ikm-" + i));

    [Fact]
    public void DefaultPath_ByteIdentical() =>
        Assert.Equal(Vector300, new string(CreateCommand.DeriveYubiKeyChars(SHA256.HashData("tswap-t73-fixed-ikm"u8), 300)));

    [Theory]
    [InlineData("int/int", 15)]
    [InlineData("str/str", 64)]
    public void Typed_FirstFromTheFirstSet_RestFromTheRest(string pt, int length)
    {
        var sets = CreateCommand.SetsFor(pt);
        for (var i = 0; i < 200; i++)
        {
            var chars = CreateCommand.DeriveYubiKeyChars(Ikm(i), length, sets);
            Assert.True(sets.First.Contains(chars[0]), $"ikm {i}: first");
            Assert.True(chars.Skip(1).All(sets.Rest.Contains), $"ikm {i}: rest");
        }
    }

    [Theory]
    [InlineData("int/int")]
    [InlineData("str/str")]
    public void Typed_FirstPositionCoversTheFirstSet(string pt)
    {
        var sets = CreateCommand.SetsFor(pt);
        var seen = new HashSet<char>();
        for (var i = 0; i < 10_000; i++)
            seen.Add(CreateCommand.DeriveYubiKeyChars(Ikm(i), 2, sets)[0]);
        Assert.Equal(sets.First.Length, seen.Count);
    }

    [Theory]
    [InlineData("123456789")]
    [InlineData("0123456789")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")]
    public void Sampler_UniformByConstruction(string set)
    {
        var n = set.Length;
        var counts = new Dictionary<char, int>();
        var accepted = 0;
        for (var b = 0; b < 256; b++)
            if (CreateCommand.TrySample((byte)b, set, out var c))
            {
                accepted++;
                counts[c] = counts.GetValueOrDefault(c) + 1;
            }
        Assert.Equal(256 / n * n, accepted);
        Assert.Equal(n, counts.Count);
        Assert.All(counts.Values, k => Assert.Equal(256 / n, k));
    }

    [Fact]
    public void Sets_AreTheBriefs()
    {
        Assert.Equal(("123456789", "0123456789"), (CreateCommand.SetsFor("int/int").First, CreateCommand.SetsFor("int/int").Rest));
        Assert.Equal(52, CreateCommand.SetsFor("str/str").First.Length);
        Assert.Equal(62, CreateCommand.SetsFor("str/str").Rest.Length);
    }
}
