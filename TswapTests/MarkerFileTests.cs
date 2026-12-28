using System.Text;
using TswapCli;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>#527: <c>apply</c>, <c>run</c> (<see cref="RunFileTokenTests"/>) and <c>tocomment</c> keep a file's UTF-8 byte order mark.</summary>
public sealed class MarkerFileTests : IDisposable
{
    private const string Value = "Aaaaaaaaaaaaaaaaaaaa1";

    private readonly FleetMachine _m = new("marker-file", SimulatedYubiKeyService.WithKeys(SerialA));

    public MarkerFileTests()
    {
        InitRecordVault(_m);
        _m.Ok(Value, "ingest", "a");
    }

    public void Dispose() => _m.Dispose();

    private string Write(string content, Encoding encoding)
    {
        var path = _m.PathOf("values.yaml");
        File.WriteAllText(path, content, encoding);
        return path;
    }

    // The marker is on the first line: the byte order mark must not hide it or end up inside the key.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Apply_KeepsTheFilesBom(bool bom)
    {
        var path = Write("key: \"\"  # tswap: a\nnext: x\n", new UTF8Encoding(bom));

        Assert.Equal((bom ? "\uFEFF" : "") + $"key: \"{Value}\"  # tswap: a\nnext: x\n", _m.Ok("", "apply", path));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ToComment_KeepsTheFilesBom(bool bom)
    {
        var path = Write($"key: {Value}\nnext: x\n", new UTF8Encoding(bom));

        _m.Ok("", "tocomment", path);

        Assert.Equal([.. bom ? Encoding.UTF8.GetPreamble() : [], .. "key: \"\"  # tswap: a\nnext: x\n"u8], File.ReadAllBytes(path));
    }

    [Fact]
    public void ToComment_WritesAUtf16FileAsUtf8WithoutABom()
    {
        var path = Write($"key: {Value}\n", Encoding.Unicode);

        _m.Ok("", "tocomment", path);

        Assert.Equal("key: \"\"  # tswap: a\n"u8.ToArray(), File.ReadAllBytes(path));
    }

    /// <summary>Decoded as before: a UTF-16 file by its byte order mark, which is not a UTF-8 one to keep.</summary>
    [Fact]
    public void Read_DecodesAsReadAllText()
    {
        foreach (var (encoding, bom) in new (Encoding, string)[]
                 { (new UTF8Encoding(true), "\uFEFF"), (new UTF8Encoding(false), ""), (Encoding.Unicode, ""), (Encoding.UTF32, "") })
        {
            var path = Write("é: 1\n", encoding);

            var read = MarkerFile.Read(path);

            Assert.Equal(File.ReadAllText(path), read.Text);
            Assert.Equal("é: 1\n", read.Text);
            Assert.Equal(bom, read.Bom);
        }
    }
}
