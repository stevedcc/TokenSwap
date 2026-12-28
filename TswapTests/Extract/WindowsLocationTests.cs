using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>#593: <c>--convert</c>'s full locations on Windows, through the platform seam, so every platform checks them.</summary>
public sealed class WindowsLocationTests
{
    private static ConvertTarget Target(string value) => Assert.Single(ConvertRequest.Parse([value], windows: true).Targets);

    private static string Refusal(string value, bool windows = true) =>
        Assert.Throws<TswapException>(() => ConvertRequest.Parse([value], windows)).Message;

    /// <summary>Both separators, and a mix, are one location with <c>/</c>; the key part's escapes stay as typed.</summary>
    [Theory]
    [InlineData(@"C:\charts\values.yaml#db.password@1", "C:/charts/values.yaml#db.password@1")]
    [InlineData("C:/charts/values.yaml#db.password@1", "C:/charts/values.yaml#db.password@1")]
    [InlineData(@"  c:\my charts,x/values.yaml#a\.b[0]@2~3 ", @"c:/my charts,x/values.yaml#a\.b[0]@2~3")]
    [InlineData(@"\\server\share\values.yaml#a@1", "//server/share/values.yaml#a@1")]
    [InlineData("//server/share/dir/values.yaml#a@1", "//server/share/dir/values.yaml#a@1")]
    public void AWindowsPath_IsALocation(string typed, string location) => Assert.Equal(location, Target(typed).Location);

    [Fact]
    public void TheSameFileWithEitherSeparator_CountsOnce() =>
        Assert.Single(ConvertRequest.Parse([@"C:\a\b.yaml#k@1", "C:/a/b.yaml#k@1"], windows: true).Targets);

    [Theory]
    [InlineData(@"C:\a\..\b.yaml#k@1", AttachEntry.BadFile)]
    [InlineData(@"C:\a\\b.yaml#k@1", AttachEntry.BadFile)]
    [InlineData(@"C:\a\#k@1", AttachEntry.BadFile)]
    [InlineData(@"C:\#k@1", AttachEntry.BadFile)]
    [InlineData(@"\a\b.yaml#k@1", AttachEntry.BadFile)]
    [InlineData("/a/b.yaml#k@1", AttachEntry.BadFile)]
    [InlineData(@"\\server\b.yaml#k@1", AttachEntry.BadFile)]
    [InlineData(@"C:\a\b.yaml", AttachEntry.NoHash)]
    [InlineData(@"C:\a\b.yaml#a\b@1", AttachEntry.BadKeyPart)]
    public void AMalformedWindowsPath_IsRefused(string typed, string reason) =>
        Assert.Equal(ConvertRequest.MalformedLocation(1, reason), Refusal(typed));

    [Fact]
    public void AWindowsPath_AmongOtherValues_IsRefused() =>
        Assert.Equal(ConvertRequest.LocationNotAlone(1), Refusal(@"s-3f9a,C:\a\b.yaml#k@1"));

    /// <summary>A path relative to a drive's current folder is no full path; off Windows no drive path is.</summary>
    [Theory]
    [InlineData("C:b.yaml#k@1", true)]
    [InlineData(@"C:\a\b.yaml#k@1", false)]
    [InlineData("C:/a/b.yaml#k@1", false)]
    [InlineData(@"\\server\share\b.yaml#k@1", false)]
    public void NoFullPath_IsNoLocation(string typed, bool windows) => Assert.Equal(ConvertRequest.NotAnId(1), Refusal(typed, windows));

    /// <summary>Off Windows a backslash is a character of the file's name, never a separator.</summary>
    [Fact]
    public void OffWindows_ABackslashInAPath_Stays()
    {
        Assert.Equal(@"/a\b.yaml#k@1", Assert.Single(ConvertRequest.Parse([@"/a\b.yaml#k@1"], windows: false).Targets).Location);
        Assert.Equal(-1, ConvertRequest.FileNamed([@"/a\b.yaml"], "/a/b.yaml", windows: false));
        Assert.Equal(-1, ConvertRequest.FileNamed(["/A.yaml"], "/a.yaml", windows: false));
    }

    /// <summary>A real path is matched whatever its separators and case; of files that differ only in case, only by its own.</summary>
    [Fact]
    public void AFile_IsMatchedAsWindowsDoes()
    {
        Assert.Equal(1, ConvertRequest.FileNamed([null, @"C:\Charts\Values.yaml"], "c:/charts/values.yaml", windows: true));
        Assert.Equal(-1, ConvertRequest.FileNamed([@"C:\charts\other.yaml"], "C:/charts/values.yaml", windows: true));
        string[] twins = [@"C:\x\A.yaml", @"C:\x\a.yaml"];
        Assert.Equal(1, ConvertRequest.FileNamed(twins, "C:/x/a.yaml", windows: true));
        Assert.Equal(-1, ConvertRequest.FileNamed(twins, "c:/x/a.yaml", windows: true));
    }

    /// <summary>A location is printed with <c>/</c> and reads back; an operator rule's location stays a POSIX path.</summary>
    [Fact]
    public void ALocation_IsPrintedWithSlashes_AndAnEntryStaysPosix()
    {
        var path = SecretLocator.YamlScalarReader.Read("db:\n  pass.word: x\n").Scalars.Single(s => !s.IsKey).Path;
        var printed = AttachEntry.Print(@"C:\charts\values.yaml", path, 1, 1, windows: true);
        Assert.Equal(@"C:/charts/values.yaml#db.pass\.word@1", printed);
        Assert.Equal(printed, Target(printed!).Location);
        Assert.Null(AttachEntry.Print(@"C:\charts\values.yaml", path, 1, 1));
        Assert.Equal(AttachEntry.BadFile, AttachEntry.LocationReason(printed!));
    }
}
