using TswapCli;
using TswapCore;
using TswapCore.Vault;
using Xunit;

namespace TswapTests;

/// <summary>
/// #474: the generic error printers (<see cref="CliRunner"/> and <see cref="CliHost"/>'s composition catches) print an
/// exception's message, which can name a caller-supplied path. No raw control or format character (Cc, Cf, astral
/// tag characters included), U+180E, LS or PS reaches stderr; TAB, LF, a CRLF line ending and the rest of Unicode stay
/// readable.
/// </summary>
public sealed class GenericErrorOutputTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tswap-generic-error-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly FleetMachine _m = new("generic-error");

    public GenericErrorOutputTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        _m.Dispose();
        Directory.Delete(_root, recursive: true);
    }

    [UnixNonRootFact("an ESC in a file name; a mode-0 file binds only a non-root user")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void AnIoExceptionNamingAHostilePath_IsPrintedWithoutRawControlCharacters_UnicodeKept()
    {
        _m.Tpm = new byte[32];
        _m.Ok("", "init", "--tpm", "--no-password", "--no-recovery");
        // apply reads the file outside any catch, so the OS's "Access to the path '...' is denied." reaches CliRunner's
        // generic printer, naming the path.
        var path = Path.Combine(_root, "j\u00FCrgen\u001b[2J\u202Eevil.yaml");
        File.WriteAllText(path, "password: \"\"  # tswap: x\n");
        File.SetUnixFileMode(path, UnixFileMode.None);

        var (exit, _, err) = _m.Run("", "apply", path);

        Assert.NotEqual(0, exit);
        Assert.Contains("\u274C Error: Access to the path '", err, StringComparison.Ordinal);
        Assert.Contains("j\u00FCrgen?[2J?evil.yaml' is denied.", err, StringComparison.Ordinal); // the path, escaped, the u-umlaut kept
        Assert.DoesNotContain("\u001b", err, StringComparison.Ordinal);
        Assert.DoesNotContain("\u202E", err, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("a\u001bb", "a?b")]
    [InlineData("a\u0000b\u0007c\u007fd", "a?b?c?d")]
    [InlineData("a\u0085b\u009Bc", "a?b?c")] // C1
    [InlineData("a\u200Bb\u200Ec\u200Fd", "a?b?c?d")]
    [InlineData("a\u202Ab\u202Ec", "a?b?c")]
    [InlineData("a\u2066b\u2069c", "a?b?c")]
    [InlineData("\uFEFFa", "?a")]
    [InlineData("a\rb", "a?b")] // a bare CR overwrites the line
    [InlineData("line one\r\nline two", "line one\r\nline two")] // a Windows line ending (Environment.NewLine) stays
    [InlineData("line one\nline\ttwo", "line one\nline\ttwo")]
    [InlineData("j\u00FCrgen caf\u00E9 \u65E5\u672C \U0001F600", "j\u00FCrgen caf\u00E9 \u65E5\u672C \U0001F600")]
    [InlineData("a\u2028b\u00A0c\u2060d", "a?b\u00A0c?d")] // LS and WORD JOINER escaped, NBSP kept
    [InlineData("a\u061Cb", "a?b")] // ARABIC LETTER MARK (Bidi_Control)
    [InlineData("a\u180Eb", "a?b")] // MONGOLIAN VOWEL SEPARATOR
    [InlineData("a\u2029b", "a?b")] // PARAGRAPH SEPARATOR
    [InlineData("a\U000E0001\U000E0041b", "a??b")] // tag characters (astral Cf): one ? each
    [InlineData("a\u0600b\uFFF9c", "a?b?c")] // other Cf characters
    public void TerminalSafe_EscapesControlAndBidiCharactersOnly(string text, string expected) =>
        Assert.Equal(expected, Validation.TerminalSafe(text));

    // Review r2 Mi-2: CliRunner's and CliHost's catches print through one helper.
    [Fact]
    public void PrintError_PrintsTheMessageTerminalSafe()
    {
        var console = new FakeConsole("");

        CliRunner.PrintError(console, "n\u00F6\u001b[2J\u202Ex");

        Assert.Equal("\n\u274C Error: n\u00F6?[2J?x" + Environment.NewLine, console.ErrorText);
    }

    /// <summary>A malformed TSWAP_TEST_KEY fails in CliHost's composition, before CliRunner: its two catches print.</summary>
    [Theory]
    [InlineData("00", "TSWAP_TEST_KEY must be exactly 32 bytes (64 hex chars)")] // a TswapException
    [InlineData("zz", null)] // FormatException from the hex parse: the generic catch
    public void CliHost_ACompositionFailure_IsPrintedThroughPrintError(string testKey, string? message)
    {
        Dictionary<string, string?> env = new() { ["TSWAP_TEST_KEY"] = testKey };
        var console = new FakeConsole("");

        var exit = CliHost.Run(["names"], console, name => env.GetValueOrDefault(name), isPrivileged: false, processPath: "/usr/local/bin/tswap");

        Assert.Equal(1, exit);
        Assert.StartsWith("\n\u274C Error: ", console.ErrorText, StringComparison.Ordinal);
        if (message is not null)
            Assert.Contains(message, console.ErrorText, StringComparison.Ordinal);
    }

    /// <summary>
    /// Review r2 Mi-2: no "Error:" line is printed except through <see cref="CliRunner.PrintError"/>, so a catch that
    /// prints its message itself (raw) fails here. The behaviour tests above can't tell: their messages are plain ASCII.
    /// </summary>
    [Fact]
    public void TheErrorLine_IsPrintedOnlyByPrintError()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "TokenSwap.slnx")))
            root = Path.GetDirectoryName(root)!;
        const string Line = "\u274C Error: {";

        var printers = new[] { "TswapCli", "TswapCore" }
            .SelectMany(d => Directory.EnumerateFiles(Path.Combine(root, d), "*.cs", SearchOption.AllDirectories))
            .Where(f => !f.Replace('\\', '/').Split('/').Any(part => part is "bin" or "obj"))
            .SelectMany(f => File.ReadLines(f).Select((text, i) => (File: Path.GetFileName(f), Line: i + 1, Text: text)))
            .Where(l => l.Text.Contains(Line, StringComparison.Ordinal))
            .Select(l => $"{l.File}:{l.Line}")
            .ToList();

        Assert.Single(printers);
        Assert.StartsWith("CliRunner.cs:", printers[0], StringComparison.Ordinal);
        var cliHost = File.ReadAllText(Path.Combine(root, "TswapCli", "CliHost.cs"));
        Assert.Equal(2, cliHost.Split("CliRunner.PrintError(console, ex.Message);").Length - 1);
    }

    [Fact]
    public void CliRunner_ATswapExceptionMessage_IsPrintedTerminalSafe()
    {
        var console = new FakeConsole("");
        var env = new CliEnvironment { Prefix = "tswap", ConfigDir = _root, Verbose = false, CommandArgs = [] };
        var yubiKeys = new TestKeyYubiKeyService(new byte[32]);
        var ctx = new CommandContext(console, env, VaultStores.Open(_root), yubiKeys, new VaultUnlocker(yubiKeys, overrideKey: new byte[32]),
            new byte[32], SudoBypass: true);

        // An unknown command's name is echoed by the dispatcher's refusal.
        var exit = CliRunner.Run(ctx, ["n\u00F6\u001b[2J\u202Ecmd"]);

        Assert.NotEqual(0, exit);
        Assert.Contains("n\u00F6?[2j?cmd", console.ErrorText, StringComparison.Ordinal); // the dispatcher lower-cases the name
        Assert.DoesNotContain("\u001b", console.ErrorText, StringComparison.Ordinal);
        Assert.DoesNotContain("\u202E", console.ErrorText, StringComparison.Ordinal);
    }
}
