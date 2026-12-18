using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// The temporary file <see cref="DirectoryOwnerMatcher.WriteAtomic"/> and
/// <see cref="DirectoryOwnerMatcher.WriteDurable"/> write before the rename:
/// <c>&lt;target&gt;.&lt;12 upper-case hex&gt;.tmp</c> beside the target, the name the orphan sweep and the
/// record folder's scan recognise. The name is seen in the error of a write into a missing folder.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public sealed class WriteTemporaryNameTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("tswap-tmpname-").FullName;

    public void Dispose()
    {
        DirectoryOwnerMatcher.ReplaceCallsForTests = null;
        Directory.Delete(_dir, true);
    }

    private string TemporaryOf(bool durable)
    {
        var target = Path.Combine(_dir, "missing", "file");
        var matcher = new DirectoryOwnerMatcher();
        var ex = Assert.Throws<DirectoryNotFoundException>(() =>
        {
            if (durable)
                matcher.WriteDurable(target, [1]);
            else
                matcher.WriteAtomic(target, [1]);
        });
        var quoted = ex.Message.IndexOf('\'');
        Assert.True(quoted >= 0, ex.Message);
        return ex.Message[(quoted + 1)..ex.Message.LastIndexOf('\'')];
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Name_IsTheTargetThenTwelveUpperCaseHexThenTmp(bool durable)
    {
        var temporary = TemporaryOf(durable);

        Assert.Equal(Path.Combine(_dir, "missing"), Path.GetDirectoryName(temporary));
        Assert.Matches(@"^file\.[0-9A-F]{12}\.tmp$", Path.GetFileName(temporary));
        Assert.NotEqual(temporary, TemporaryOf(durable));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Name_IsNotDrawnFromReplaceUserFilesSeam(bool durable)
    {
        // ReplaceUserFile's test seam hands out 000000000001, 000000000002, ...: these two writers never ask it.
        var calls = new FakeReplaceCalls();
        DirectoryOwnerMatcher.ReplaceCallsForTests = calls;

        var temporary = TemporaryOf(durable);

        Assert.DoesNotMatch(@"\.0{11}[0-9]\.tmp$", temporary);
        Assert.Equal("000000000001", calls.RandomHex());
    }
}
