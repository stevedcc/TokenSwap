using System.Text;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T75 (#496), Task 3: <c>tswap tocomment</c> refuses an XML file by name before the vault is unlocked, and a file
/// whose content is JSON or XML under a supported name after, in both modes, and never writes it; JSON-shaped YAML, TOML
/// and a Jinja template are processed as before (stderr pinned before the change). #500: JSON names are supported
/// (ToCommentJsonTests).
/// </summary>
public sealed class ToCommentCommentlessRefusalTests : IDisposable
{
    private const string A = "Aaaaaaaaaaaaaaaaaaaa1";
    private const string B = "Bbbbbbbbbbbbbbbbbbbb2";

    private const string OneJson = $"{{\n  \"pw\": \"{A}\"\n}}\n";
    private const string Xml = $"<configuration>\n  <add key=\"pw\"\n       value=\"{A}\"\n  />\n</configuration>\n";
    private const string PassIt = "Keep the secret out of it and pass the value with `tswap run … {{name}}` (as an argument or an environment variable).";
    private const string Rename = "If it is JSON, give it a name ending in .json, and if it is YAML, one ending in .yaml or .yml, then run tocomment again.";

    private readonly FleetMachine _m;

    public ToCommentCommentlessRefusalTests()
    {
        _m = new FleetMachine("tocomment-commentless", SimulatedYubiKeyService.WithKeys(SerialA));
        InitRecordVault(_m);
        _m.Ok(A, "ingest", "pw");
        _m.Ok(B, "ingest", "token");
        _m.Keys.Challenges.Clear();
    }

    public void Dispose() => _m.Dispose();

    // WriteLine ends a line with Environment.NewLine ("\r\n" on Windows); the expected texts below use "\n".
    private static (int Exit, string Out, string Err) Lf((int Exit, string Out, string Err) result) =>
        (result.Exit, result.Out.ReplaceLineEndings("\n"), result.Err.ReplaceLineEndings("\n"));

    private static string ByNameText(string path, string reason) =>
        $"❌ Error: tocomment doesn't support '{path}': it looks like XML ({reason}), which has no '#' comments, so a '# tswap:' marker " +
        $"would break the file. File unchanged. {PassIt} Supported, by the file's name: {TswapCore.ToCommentFormats.Supported}.";

    private static string ByContentText(string format, string path, string reason) =>
        $"❌ Error: '{path}' looks like {format} ({reason}), which has no '#' comments, so a '# tswap:' marker would break the file. " +
        $"File unchanged. {(format == "JSON" ? Rename : PassIt)}";

    private (string Path, byte[] Before, int Exit, string Out, string Err) Run(string name, string content, bool dryRun)
    {
        var path = _m.PathOf(name);
        File.WriteAllText(path, content);
        var before = File.ReadAllBytes(path);
        var (exit, stdout, stderr) = Lf(_m.Run("", dryRun ? ["tocomment", path, "--dry-run"] : ["tocomment", path]));
        foreach (var output in new[] { stdout, stderr })
        {
            Assert.DoesNotContain(A, output);
            Assert.DoesNotContain(B, output);
        }
        return (path, before, exit, stdout, stderr);
    }

    [Theory]
    [InlineData("app.config", Xml, "its name has '.config'", false)]
    [InlineData("app.config", Xml, "its name has '.config'", true)]
    public void ByName_Refused_BeforeTheUnlock_FileUnchanged(string name, string content, string reason, bool dryRun)
    {
        var (path, before, exit, _, stderr) = Run(name, content, dryRun);

        Assert.Equal(1, exit);
        Assert.Equal(ByNameText(path, reason), stderr.Trim());
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Empty(_m.Keys.Challenges);
    }

    [Theory]
    [InlineData("cfg.conf", OneJson, "JSON", "its content starts with '{'", true, false)]
    [InlineData("cfg.conf", OneJson, "JSON", "its content starts with '{'", true, true)]
    [InlineData("list.txt", $"[\n  {{\n    \"pw\": \"{A}\"\n  }}\n]\n", "JSON", "its content starts with '['", false, false)]
    [InlineData("list.txt", $"[\n  {{\n    \"pw\": \"{A}\"\n  }}\n]\n", "JSON", "its content starts with '['", false, true)]
    [InlineData("web.conf", Xml, "XML", "its content starts with '<'", true, false)]
    [InlineData("web.conf", Xml, "XML", "its content starts with '<'", true, true)]
    [InlineData("values.yaml", Xml, "XML", "its content starts with '<'", true, false)]
    [InlineData("values.yaml", Xml, "XML", "its content starts with '<'", true, true)]
    public void ByContent_Refused_AfterTheUnlock_FileUnchanged(
        string name, string content, string format, string reason, bool checkUnlock, bool dryRun)
    {
        var (path, before, exit, _, stderr) = Run(name, content, dryRun);

        Assert.Equal(1, exit);
        Assert.EndsWith("\n" + ByContentText(format, path, reason), stderr.TrimEnd());
        Assert.DoesNotMatch(@"line \d+:", stderr);
        Assert.DoesNotContain("✓", stderr);
        Assert.Equal(before, File.ReadAllBytes(path));
        if (checkUnlock)
            Assert.NotEmpty(_m.Keys.Challenges);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AMissingFile_IsFileNotFound_WhateverItsName(bool dryRun)
    {
        var path = _m.PathOf("missing.py");

        var (exit, stdout, stderr) = Lf(_m.Run("", dryRun ? ["tocomment", path, "--dry-run"] : ["tocomment", path]));

        Assert.Equal(1, exit);
        Assert.Contains("File not found:", stderr);
        Assert.DoesNotContain("doesn't support", stderr);
        Assert.False(File.Exists(path));
        Assert.Empty(_m.Keys.Challenges);
        Assert.Equal("", stdout);
    }

    private const string TwoYaml = $"{{\n  \"pw\": \"{A}\",\n  \"token\": \"{B}\"\n}}\n";
    private const string TwoYamlDiff =
        "  line 3:\n" +
        "  -   \"token\": \"[REDACTED: token]\"\n" +
        "  +   \"token\": \"\"  # tswap: token\n" +
        "Warning: line 2: the value of 'pw' (or an encoded form of it) was left in place: it is not a whole value that apply " +
        "fills back ('key: value', or 'KEY=value' without control characters). If it is the secret there, move it out by hand.\n";
    private const string TomlDiff = "  line 2:\n  - password = \"[REDACTED: pw]\"\n  + password = \"\"  # tswap: pw\n";
    private const string JinjaDiff = "  line 2:\n  - pw: [REDACTED: pw]\n  + pw: \"\"  # tswap: pw\n";

    [Theory]
    [InlineData("two.yaml", TwoYaml, TwoYamlDiff, "{\n  \"pw\": \"" + A + "\",\n  \"token\": \"\"  # tswap: token\n}\n", false)]
    [InlineData("two.yaml", TwoYaml, TwoYamlDiff, null, true)]
    [InlineData("app.toml", $"[db]\npassword = \"{A}\"\n", TomlDiff, "[db]\npassword = \"\"  # tswap: pw\n", false)]
    [InlineData("app.toml", $"[db]\npassword = \"{A}\"\n", TomlDiff, null, true)]
    [InlineData("t.yaml.j2", $"{{{{ ansible_managed }}}}\npw: {A}\n", JinjaDiff, "{{ ansible_managed }}\npw: \"\"  # tswap: pw\n", false)]
    [InlineData("t.yaml.j2", $"{{{{ ansible_managed }}}}\npw: {A}\n", JinjaDiff, null, true)]
    public void NotJsonOrXml_ProcessedAsBefore(string name, string content, string diff, string? after, bool dryRun)
    {
        var (path, before, exit, stdout, stderr) = Run(name, content, dryRun);

        Assert.Equal(0, exit);
        Assert.Equal("", stdout);
        // Pinned before Task 3's change (the path replaced by a placeholder).
        var expected = diff + (dryRun ? "\n(dry run) 1 line(s) would be modified.\n" : "\n✓ 1 line(s) updated in <path>\n");
        Assert.Equal(expected, stderr.Replace(path, "<path>"));
        if (after is null)
            Assert.Equal(before, File.ReadAllBytes(path));
        else
            Assert.Equal(Encoding.UTF8.GetBytes(after), File.ReadAllBytes(path));
    }
}
