using TswapCli;
using TswapCore;
using TswapCore.Vault;
using TswapTests.Markers;
using Xunit;

namespace TswapTests;

/// <summary>Brief T73 Task 4 (#171): run's {{@file}} with worded markers (the YAML engine and the JSON path).</summary>
public sealed partial class RunFileTokenTests
{
    private void IngestWith(string name, string value, params string[] extra)
    {
        var console = new FakeConsole(value);
        var env = new CliEnvironment { Prefix = "tswap", ConfigDir = _configDir, Verbose = false, CommandArgs = ["ingest", name, .. extra] };
        var storage = VaultStores.Open(_configDir, warnings: console.Error);
        var yubiKeys = new TestKeyYubiKeyService(_testKey);
        var ctx = new CommandContext(console, env, storage, yubiKeys, new VaultUnlocker(yubiKeys, overrideKey: _testKey), _testKey, SudoBypass: true);
        Assert.True(CliRunner.Run(ctx, env.CommandArgs) == 0, console.ErrorText);
    }

    [Fact]
    public void RunFileToken_Plain_FilledWithCrlf_AndRedacted()
    {
        const string pin = "739146285017364";
        IngestWith("pin", pin, "--field", "plain-type=int/int");
        WriteFile("values.yaml", "pin: \"\"  # tswap: pin:plain\r\nx: y\r\n");
        string? copy = null;
        _pty.During = argv => copy = File.ReadAllText(CopyPath(argv));
        _pty.Child = _ => "pin is " + pin + "\n";

        var (exit, _, _) = Run("run", "mytool", "-f", "{{@values.yaml}}");

        Assert.Equal(0, exit);
        Assert.True(copy == "pin: " + pin + "  # tswap: pin:plain\r\nx: y\r\n", "the copy is filled plain, CRLF kept");
        Assert.DoesNotContain(pin, _pty.Output.ToString());
    }

    [Fact]
    public void RunFileToken_Single_QuoteForm_Redacted()
    {
        const string value = "it's-a-secret-value";
        IngestWith("k", value);
        WriteFile("values.yaml", "k: \"\"  # tswap: k:single\n");
        _pty.Child = _ => "k is it''s-a-secret-value\n";

        var (exit, _, _) = Run("run", "mytool", "-f", "{{@values.yaml}}");

        Assert.Equal(0, exit);
        Assert.DoesNotContain("it''s-a-secret-value", _pty.Output.ToString());
    }

    [Theory]
    [InlineData("values.yaml", "pin: \"\"  # tswap: pin:plain\n", "has no plain-type field")]
    [InlineData("v.json", "{\"k\": \"# tswap: db-pw:json\"}", "this version of tswap doesn't fill JSON markers yet")]
    [InlineData("v.json", "{\"k\": \"# tswap: :plain\"}", "has no '# tswap:' markers, so there is nothing to fill")]
    public void RunFileToken_WordRefusals_WriteNothing(string file, string content, string expected)
    {
        IngestWith("pin", "1234");
        WriteFile(file, content);
        WriteFile("good.yaml", ValuesYaml);

        var (exit, _, err) = Run("run", "helm", "template", "-f", "{{@good.yaml}}", "-f", "{{@" + file + "}}");

        Assert.NotEqual(0, exit);
        Assert.Contains(expected, err);
        Assert.Equal(0, _pty.Starts);
        Assert.Empty(RunFolders());
    }
}

/// <summary>Brief T73 Task 4: apply with worded markers and JSON files, as ApplySudoTests runs it.</summary>
public sealed class ApplyMarkerWordTests : IDisposable
{
    private readonly FleetMachine _m = new("apply-words", SimulatedYubiKeyService.WithKeys(RecordVaultTestSupport.SerialA));

    public ApplyMarkerWordTests() => RecordVaultTestSupport.InitRecordVault(_m);

    public void Dispose() => _m.Dispose();

    [Fact]
    public void Apply_WordlessJsonMarker_IsRefused()
    {
        _m.Ok("hunter2", "ingest", "pin");
        var file = _m.PathOf("v.json");
        File.WriteAllText(file, "{\"k\": \"# tswap: pin\"}");

        var result = _m.Run("", "apply", file);

        Assert.Equal(1, result.Exit);
        Assert.Contains(MarkerFillTests.J4("pin", 1), result.Err);
        Assert.Equal("", result.Out);
    }

    [Fact]
    public void Apply_Plain()
    {
        _m.Ok("1234", "ingest", "pin", "--field", "plain-type=int/int");
        var file = _m.PathOf("v.yaml");
        File.WriteAllText(file, "pin: \"\"  # tswap: pin:plain\n");

        var result = _m.Run("", "apply", file);

        Assert.Equal(0, result.Exit);
        Assert.True(result.Out == "pin: 1234  # tswap: pin:plain\n", "the plain fill");
    }

    /// <summary>D4.5's order: a marker refused for its plain-type decrypts nothing (GLM r5 M7).</summary>
    [Fact]
    public void Apply_NoPlainType_DecryptsNothing()
    {
        _m.Ok("1234", "ingest", "pin");
        var file = _m.PathOf("v.yaml");
        File.WriteAllText(file, "pin: \"\"  # tswap: pin:plain\n");
        var decrypted = 0;
        var stores = 0;
        _m.StoreOpened = store =>
        {
            stores++;
            store.ValueDecrypted = (_, _) => decrypted++;
        };

        var result = _m.Run("", "apply", file);

        _m.StoreOpened = null;
        Assert.Equal(1, result.Exit);
        Assert.Contains(MarkerFillTests.NoPlainType(1, "pin:plain", "pin"), result.Err);
        Assert.True(stores > 0, "the store was watched");
        Assert.Equal(0, decrypted);
    }
}
