using System.Globalization;
using System.Text;
using TswapCli;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T71 (#493): the vault-password prompt says it is tswap's and names the vault folder, escaped to one line
/// (<see cref="Validation.TerminalSafeLine"/>), so after a sudo prompt it doesn't read as one more system prompt.
/// </summary>
public class VaultPasswordPromptTests
{
    // ── Validation.TerminalSafeLine ────────────────────────────────────────────

    [Theory]
    [InlineData("/home/bj\u00f6rn/.config/tswap/vault", "/home/bj\u00f6rn/.config/tswap/vault")]
    [InlineData("/a\nVault password: ", "/a?Vault password: ")]
    [InlineData("/a\r\nb", "/a??b")]
    [InlineData("/a\rb", "/a?b")]
    [InlineData("/a\tb", "/a?b")]
    [InlineData("/a\u001b[2Kb", "/a?[2Kb")]
    [InlineData("/a\u202Eb", "/a?b")]
    [InlineData("/a\u2028b", "/a?b")]
    [InlineData("/a\u2029b", "/a?b")]
    [InlineData("/a\u180Eb", "/a?b")]
    [InlineData("/a\u0085b", "/a?b")]
    [InlineData("/a\U000E0041b", "/a?b")]
    public void TerminalSafeLine_KeepsTextOnOneLine(string text, string expected) =>
        Assert.Equal(expected, Validation.TerminalSafeLine(text));

    // ── The prompt ─────────────────────────────────────────────────────────────

    [Fact]
    public void Prompt_NamesTswapAndTheFolder()
    {
        Assert.Equal("tswap vault password (vault in /v): ", TerminalPasswordProvider.Prompt("/v"));
        Assert.Equal("tswap vault password: ", TerminalPasswordProvider.Prompt(null));
    }

    [Theory]
    [InlineData("/a\nVault password: ")]
    [InlineData("/a\r\nb")]
    [InlineData("/a\rb")]
    [InlineData("/a\tb")]
    [InlineData("/a\u001b[2Kb")]
    [InlineData("/a\u202Eb")]
    [InlineData("/a\u2028b")]
    [InlineData("/a\u2029b")]
    [InlineData("/a\u180Eb")]
    [InlineData("/a\u0085b")]
    [InlineData("/a\U000E0041b")]
    public void Prompt_EscapesTheFolder(string folder)
    {
        var prompt = TerminalPasswordProvider.Prompt(folder);

        Assert.DoesNotContain('\r', prompt);
        Assert.DoesNotContain('\n', prompt);
        Assert.False(prompt.Contains('\u001b', StringComparison.Ordinal), "the prompt holds an ESC");
        foreach (var rune in prompt.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            Assert.False(category is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator
                             or UnicodeCategory.ParagraphSeparator || rune.Value == 0x180E,
                $"the prompt holds U+{rune.Value:X4}");
        }
        Assert.Equal("tswap vault password (vault in " + Validation.TerminalSafeLine(folder) + "): ", prompt);
    }

    [Fact]
    public void TheOldPromptText_IsGone()
    {
        var cli = Path.Combine(RepoRoot(), "TswapCli");
        var files = Directory.EnumerateFiles(cli, "*.cs", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(cli, f).Replace('\\', '/'))
            .Where(f => !f.Split('/').Any(part => part is "bin" or "obj"))
            .ToList();
        Assert.Contains("TerminalPasswordProvider.cs", files); // the scan sees the sources at all
        Assert.Contains("Commands/InitCommand.cs", files);

        // The old prompt as a whole string literal, both quotes included: the summary lines ("Vault password: dropped
        // ...", "Vault password:  this slot ...") go on after the space, so they don't match.
        var offenders = files.Where(f => File.ReadAllText(Path.Combine(cli, f)).Contains("\"Vault password: \"", StringComparison.Ordinal)).ToList();

        Assert.True(offenders.Count == 0, "the old prompt text is still in: " + string.Join(", ", offenders));
    }

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "TokenSwap.slnx")))
                return dir.FullName;
        throw new InvalidOperationException("TokenSwap.slnx not found above " + AppContext.BaseDirectory);
    }
}
