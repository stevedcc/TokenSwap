using System.Security.Cryptography;
using System.Text.Json;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// #459, #458, #482: a name, a burn reason or a path holding a line feed or an escape sequence can't forge a line of
/// output or of a file. A name no command accepts can still be stored: import didn't check names until 0.4.1.
/// </summary>
public sealed class UnusableNameTests : IDisposable
{
    internal const string BadName = "db\nforged  2026-01-01 00:00\u001b[31m";
    private const string Shown = "db?forged  2026-01-01 00:00?[31m";
    internal const string Value = "Vq7-unusable-name-value-93";

    private readonly FleetMachine _m = new("unusable-names", SimulatedYubiKeyService.WithKeys(SerialA));
    private readonly byte[] _vaultKey;

    public UnusableNameTests() => _vaultKey = VaultKey(_m, InitRecordVault(_m));

    public void Dispose() => _m.Dispose();

    /// <summary>Stores the value under <paramref name="name"/> as an older import did, without a check.</summary>
    private void Plant(string name, DateTime? burnedAt = null) => Plant(_m, _vaultKey, name, burnedAt);

    internal static void Plant(FleetMachine m, byte[] vaultKey, string name, DateTime? burnedAt = null)
    {
        using var writer = new VaultWriter(new RecordVaultStore(m.Dir, warnings: TextWriter.Null), vaultKey, TextWriter.Null);
        writer.SetValue(name, Value, TestTime.Fixed, importedBurnAt: burnedAt, importedBurnReason: burnedAt is null ? null : "seen");
        writer.Commit();
    }

    internal static void AssertOneLine(string text)
    {
        Assert.DoesNotContain("\u001b", text, StringComparison.Ordinal); // the default comparison ignores control characters (#480)
        Assert.DoesNotContain(text.Split('\n'), l => l.StartsWith("forged", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("db\n")]
    [InlineData("\ndb")]
    [InlineData("a b")]
    [InlineData("")]
    public void ValidateName_RefusesIt(string name)
    {
        Assert.ThrowsAny<Exception>(() => Validation.ValidateName(name));
        Assert.False(Validation.IsName(name));
        Assert.False(Validation.HasNameCharacters(name));
    }

    [Theory]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public void IsName_AgreesWithValidateName_OnLength(int length, bool accepted)
    {
        var name = new string('a', length);
        Assert.Equal(accepted, Validation.IsName(name));
        Assert.Equal(accepted, Record.Exception(() => Validation.ValidateName(name)) is null);
    }

    [Theory]
    [InlineData("names")]
    [InlineData("list")]
    [InlineData("burned")]
    public void AStoredName_IsListedOnOneLine(string command)
    {
        Plant(BadName, command == "burned" ? TestTime.Fixed : null);

        var stdout = _m.Ok("", command);

        Assert.Contains(Shown, stdout);
        AssertOneLine(stdout);
    }

    [Fact]
    public void NamesJson_KeepsTheStoredName_SoItCanBeDeleted()
    {
        Plant(BadName);

        using var json = JsonDocument.Parse(_m.Ok("", "names", "--json"));

        Assert.Contains(json.RootElement.EnumerateArray(), e => e.EnumerateObject().Any(p => p.Value.ValueKind == JsonValueKind.String && p.Value.GetString() == BadName));
    }

    [Fact]
    public void Delete_AcceptsAStoredName_AndRefusesOneTheVaultDoesNotHold()
    {
        Plant(BadName);

        var stdout = _m.Ok("", "delete", BadName);
        Assert.Contains($"Secret '{Shown}' deleted", stdout);
        AssertOneLine(stdout);
        Assert.Contains("No secrets stored.", _m.Ok("", "names"));

        var (exit, _, stderr) = _m.Run("", "delete", BadName);
        Assert.Equal(1, exit);
        Assert.Contains($"Invalid secret name '{Shown}'", stderr);
    }

    [Fact]
    public void Import_SkipsNamesNoCommandAccepts_AndImportsTheRest()
    {
        var tooLong = new string('a', 65);
        var db = new SecretsDb(new Dictionary<string, Secret>
        {
            [BadName] = new(Value, TestTime.Fixed, TestTime.Fixed),
            [tooLong] = new(Value, TestTime.Fixed, TestTime.Fixed),
            ["good"] = new("good-value-0042", TestTime.Fixed, TestTime.Fixed),
        });
        var salt = RandomNumberGenerator.GetBytes(32);
        var kdf = ExportCrypto.DefaultArgon2idParams;
        var ciphertext = Crypto.Encrypt(JsonSerializer.SerializeToUtf8Bytes(db, TswapJsonContext.Default.SecretsDb),
            ExportCrypto.DeriveArgon2id("pass", salt, kdf));
        var path = _m.PathOf("crafted.json");
        File.WriteAllText(path, JsonSerializer.Serialize(
            new ExportFile(ExportFile.V3, TestTime.Fixed, Convert.ToBase64String(salt), Convert.ToBase64String(ciphertext), kdf),
            TswapJsonContext.Default.ExportFile));

        var stdout = _m.Ok("pass\n", "import", path);

        Assert.Contains($"Skipped '{Shown}' (not a secret name", stdout);
        Assert.Contains("Skipped 2 secret(s) whose name isn't a secret name", stdout);
        Assert.Contains("Imported 1 secret(s)", stdout);
        AssertOneLine(stdout);
        Assert.Equal("good-value-0042", _m.Get("good"));
        Assert.Single(_m.RecordFiles);
    }

    [Fact]
    public void Redact_LabelsItOnOneLine()
    {
        Plant(BadName);
        var file = _m.PathOf("a.yaml");
        File.WriteAllText(file, $"key: {Value}\n");

        Assert.Equal($"key: [REDACTED: {Shown}]\n", _m.Ok("", "redact", file));
    }

    [Fact]
    public void ToComment_RefusesAMarkerNothingCouldFill()
    {
        Plant(BadName);
        var file = _m.PathOf("a.yaml");
        File.WriteAllText(file, $"key: {Value}\n");

        var (exit, stdout, stderr) = _m.Run("", "tocomment", file);

        Assert.Equal(1, exit);
        Assert.Contains($"holds the value of '{Shown}', whose name no marker can hold", stderr);
        AssertOneLine(stdout + stderr);
        Assert.Equal($"key: {Value}\n", File.ReadAllText(file));
    }

    /// <summary>Nothing is replaced here, so the refusal above doesn't apply: the warning names the secret.</summary>
    [Fact]
    public void ToComment_WarnsOnOneLine_WhenItLeavesTheValueInPlace()
    {
        Plant(BadName);
        var file = _m.PathOf("a.yaml");
        File.WriteAllText(file, $"key: {Value} trailing\n");

        var (exit, stdout, stderr) = _m.Run("", "tocomment", file);

        Assert.Equal(0, exit);
        Assert.Contains($"the value of '{Shown}' (or an encoded form of it) was left in place", stderr);
        AssertOneLine(stdout + stderr);
    }

    [Fact]
    public void Delete_OfADamagedRecord_IsRefusedOnOneLine()
    {
        Plant(BadName);
        File.WriteAllBytes(RecordFile(_m, _vaultKey, BadName), [1, 2, 3, 4, 5, 6, 7, 8]);

        var (exit, _, stderr) = _m.Run("", "delete", BadName);

        Assert.Equal(1, exit);
        Assert.Contains($"The record holding '{Shown}'", stderr);
        AssertOneLine(stderr);
    }

    /// <summary>#482: the text of a file error is the system's, with the path as given.</summary>
    [UnixNonRootFact]
    public void AFileThatCannotBeRead_IsNamedOnOneLine()
    {
        var file = _m.PathOf("no\nforged\u001b[31m");
        File.WriteAllText(file, "x");
#pragma warning disable CA1416 // skipped on Windows
        File.SetUnixFileMode(file, UnixFileMode.None);
#pragma warning restore CA1416

        foreach (var command in new[] { "redact", "apply", "tocomment", "import" })
        {
            var (exit, _, stderr) = _m.Run("pass\n", command, file);
            Assert.Equal(1, exit);
            Assert.Contains("no?forged?[31m", stderr);
            AssertOneLine(stderr);
        }
    }

    /// <summary>#458 item 1: burn takes any text as its reason, without sudo.</summary>
    [Fact]
    public void ABurnReason_IsPrintedOnOneLine_ByBurnAndRestore()
    {
        const string reason = "seen\nforged line\u001b[31m";
        _m.Ok("v1-value", "ingest", "s");
        _m.Ok("", "burn", "s", reason);

        var again = _m.Run("", "burn", "s");
        Assert.Equal(1, again.Exit);
        Assert.Contains("seen forged line [31m", again.Err);
        AssertOneLine(again.Err);

        _m.Ok("v2-value", "ingest", "--rotate", "s");
        var restored = _m.Ok("", "restore", "s");
        Assert.Contains("That value was burned (seen forged line [31m)", restored);
        AssertOneLine(restored);
    }

    /// <summary>#482: Unix allows a line feed in a file name; the generic error printer keeps line feeds.</summary>
    [Theory]
    [InlineData("apply", "PATH")]
    [InlineData("redact", "PATH")]
    [InlineData("tocomment", "PATH")]
    [InlineData("import", "PATH")]
    [InlineData("slot", "approve", "PATH", "out.json")]
    [InlineData("slot", "accept", "PATH")]
    [InlineData("slot", "merge", "PATH")]
    [InlineData("vault", "merge", "PATH")]
    [InlineData("check", "PATH")]
    public void APathInAnError_IsPrintedOnOneLine(params string[] args)
    {
        var (exit, stdout, stderr) = _m.Run("", [.. args.Select(a => a == "PATH" ? "no\nforged\u001b[31mé" : a)]);

        Assert.NotEqual(0, exit);
        Assert.Contains("no?forged?[31mé", stderr);
        AssertOneLine(stdout + stderr);
    }

    /// <summary>The broker doesn't run on Windows, where the command is refused before it reads its file.</summary>
    [UnixFact]
    public void ABrokerTemplatePathInAnError_IsPrintedOnOneLine() => APathInAnError_IsPrintedOnOneLine("broker", "template", "add", "PATH");

    /// <summary>A JSON error names the key it failed at, decoded; a regex error quotes the pattern. Templates need Linux.</summary>
    [LinuxTheory]
    [InlineData("""{"name":"x","argv":["/bin/true"],"args":{"no\nforged\u001b[31m":42}}""")]
    [InlineData("""{"name":"x","argv":["/bin/true","{a}"],"args":{"a":{"pattern":"no\nforged\u001b[31m("}}}""")]
    public void ABrokerTemplatesTextInAnError_IsPrintedOnOneLine(string json)
    {
        var file = _m.PathOf("template.json");
        File.WriteAllText(file, json);

        var (exit, _, stderr) = _m.Run("", "broker", "template", "add", file);

        Assert.Equal(1, exit);
        Assert.Contains("no?forged?[31m", stderr);
        AssertOneLine(stderr);
    }

    [Fact]
    public void ARecoveryKeyFilesPathInAnError_IsPrintedOnOneLine()
    {
        using var m = new FleetMachine("unusable-names-init", SimulatedYubiKeyService.WithKeys(SerialA));

        var (exit, stdout, stderr) = m.Run("", "init", "--yubikey", "--no-password", "--recovery-key-out", m.PathOf(Path.Combine("no\nforged\u001b[31m", "key.txt")));

        Assert.Equal(1, exit);
        Assert.Contains("no?forged?[31m", stderr);
        AssertOneLine(stdout + stderr);
    }

    [Fact]
    public void AFieldFileInAnError_IsPrintedOnOneLine()
    {
        _m.Ok("some-value-1", "ingest", "s");

        var (exit, _, stderr) = _m.Run("", "field", "set", "s", "@no\nforged\u001b[31m");

        Assert.Equal(1, exit);
        Assert.Contains("no?forged?[31m", stderr);
        AssertOneLine(stderr);
    }

    [Fact]
    public void AnUnreadableRecordsName_IsPrintedOnOneLine() =>
        Assert.Contains(Shown, new UnreadableRecordException(BadName, "file", "damaged").Message);
}

/// <summary>#459 for <c>extract</c>, apart: a proved user namespace is a static seam.</summary>
[Collection(StaticSeamCollection.Name)]
public sealed class UnusableNameExtractTests
{
    [Fact]
    public void Extract_StoresTheValueUnderANewName()
    {
        using var seams = new Extract.RulesSeams(Extract.RulesSeams.Fake(new Extract.FakeRulesFileSystem()));
        using var m = new FleetMachine("unusable-names-extract", SimulatedYubiKeyService.WithKeys(SerialA));
        UnusableNameTests.Plant(m, VaultKey(m, InitRecordVault(m)), UnusableNameTests.BadName);
        var file = m.PathOf("a.yaml");
        File.WriteAllText(file, $"token: {UnusableNameTests.Value}\n");

        // extract refuses real elevation too, which a Windows CI runner has: as ScanFixture.RunOn does.
        var console = new FakeConsole("");
        string[] args = ["extract", file];
        var exit = TswapCli.CliRunner.Run(m.Context(console, args) with { ElevationLookup = () => false }, args);
        Assert.True(exit == 0, console.ErrorText);

        Assert.Equal("token: \"\"  # tswap: a-token:plain\n", File.ReadAllText(file));
        Assert.Equal(UnusableNameTests.Value, m.Get("a-token"));
        UnusableNameTests.AssertOneLine(console.OutText);
    }
}
