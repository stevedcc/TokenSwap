using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using Xunit;

namespace TswapTests.CheckPlaintext;

/// <summary>Brief B6 (D8a): <see cref="HeldOutput"/> keeps lines and conflict callbacks as items, in order.</summary>
public sealed class HeldOutputTests
{
    [Fact]
    public void LinesAndRecords_AreItems_InOrder_OneItemPerLine()
    {
        var held = new HeldOutput();
        var stamp = new Stamp(new Hlc(1, 0), new byte[16]);
        var record = new RecordMetadata(new byte[16], stamp, RecordType.Value, stamp, "n", 1, [], null, null, null, []);

        held.WriteLine("a");
        held.WriteLine("b" + Environment.NewLine + "c");
        held.Hold(record);

        Assert.Equal(4, held.Count);
        Assert.Equal([("a", null), ("b", null), ("c", null), (null, record)], held.Items.Select(i => (i.Text, i.Record)));
    }

    [Fact]
    public void CrlfAndLf_EndALine_AndAnUnfinishedLineIsAnItem()
    {
        var held = new HeldOutput();

        held.Write("a\r\nb\nc");

        Assert.Equal(3, held.Count);
        Assert.Equal(["a", "b", "c"], held.Items.Select(i => i.Text));
    }
}
