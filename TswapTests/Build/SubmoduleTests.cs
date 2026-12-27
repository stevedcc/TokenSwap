using System.Diagnostics;
using System.Text.RegularExpressions;
using TswapTests.Docs;
using Xunit;

namespace TswapTests.Build;

/// <summary>
/// The SecretLocator library is a git submodule (<c>external/SecretLocator</c>), and tswap compiles whatever is checked out
/// there. So these hold that it is the commit tswap pins, unchanged, from the owner's repository. That the commit is on the
/// library's <c>main</c> is ci.yml's check (it needs the network).
/// </summary>
public partial class SubmoduleTests
{
    private const string Submodule = "external/SecretLocator";
    private static readonly string Root = MarkdownLinks.RepoRoot();

    [GeneratedRegex(@"github\.com/stevedcc/SecretLocator/(?:blob|tree)/(?<commit>[^/)\s]+)/")]
    private static partial Regex LibraryLink();

    private static string Git(params string[] args)
    {
        var psi = new ProcessStartInfo("git") { WorkingDirectory = Root, RedirectStandardOutput = true };
        foreach (var arg in args) psi.ArgumentList.Add(arg);
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, $"git {string.Join(' ', args)}: exit code {p.ExitCode}");
        return output.Trim();
    }

    /// <summary>The commit in the index: after moving the submodule, <c>git add</c> it.</summary>
    private static string Pinned() => Git("ls-files", "--stage", "--", Submodule).Split(' ')[1];

    [Fact]
    public void TheCheckedOutLibrary_IsThePinnedCommit()
    {
        var (pinned, actual) = (Pinned(), Git("-C", Submodule, "rev-parse", "HEAD"));
        Assert.True(pinned == actual, $"{Submodule} is at {actual}, but tswap pins {pinned}. Run: git submodule update --init "
            + $"(or, if you are moving it on purpose: git add {Submodule})");
    }

    [Fact]
    public void TheCheckedOutLibrary_HasNoChangesOfItsOwn()
    {
        var changes = Git("-C", Submodule, "status", "--porcelain");
        Assert.True(changes.Length == 0, $"{Submodule} has changes that no commit has; change the library in its own repository:\n{changes}");
    }

    [Fact]
    public void TheLibrary_ComesFromTheOwnersRepository() =>
        Assert.Equal("[submodule \"external/SecretLocator\"]\n\tpath = external/SecretLocator\n\turl = https://github.com/stevedcc/SecretLocator.git",
            MarkdownLinks.ReadText(Path.Combine(Root, ".gitmodules")).TrimEnd());

    /// <summary>A link to a file of the library names the pinned commit, so the docs describe the library tswap ships.</summary>
    [Fact]
    public void LinksIntoTheLibrary_NameThePinnedCommit()
    {
        var links = (from f in MarkdownLinks.AllMarkdown()
                     where File.Exists(Path.Combine(Root, f))
                     from Match m in LibraryLink().Matches(MarkdownLinks.ReadText(Path.Combine(Root, f)))
                     select (File: f, Commit: m.Groups["commit"].Value)).ToList();
        Assert.NotEmpty(links);
        var pinned = Pinned();
        Assert.Empty(links.Where(l => l.Commit != pinned).Select(l => $"{l.File}: {l.Commit}, not {pinned}"));
    }
}
