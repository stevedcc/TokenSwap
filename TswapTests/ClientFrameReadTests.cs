using System.Net.Sockets;
using TswapCore.Agent;
using TswapCore.Broker;
using Xunit;

namespace TswapTests;

/// <summary>
/// How <see cref="AgentClient"/> and <see cref="BrokerControlClient"/> read an answer's frame when the
/// server breaks the framing itself (brief T17 rulings 8 and 14): a connection closed with nothing sent
/// is "not running"; a short length prefix, a length over the cap and a short body are "malformed".
/// The servers here are bare sockets that read one request, send the given bytes and close.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class ClientFrameReadTests : IAsyncLifetime
{
    private readonly AgentHarness _h = new();
    private readonly ControlHarness _c = new();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        await _h.DisposeAsync();
        await _c.DisposeAsync();
        AgentClient.ResetSeamsForTests();
        BrokerControlClient.ResetSeamsForTests();
    }

    /// <summary>What the server sends before it closes, by case name.</summary>
    private static byte[] Sent(string what) => what switch
    {
        "nothing" => [],
        "one byte of the prefix" => [8],
        "three bytes of the prefix" => [8, 0, 0],
        "a length over the cap" => [0x01, 0x10, 0, 0],                 // 4097
        "a negative length" => [0xFF, 0xFF, 0xFF, 0xFF],
        "the prefix alone" => [8, 0, 0, 0],
        "a body one byte short" => [.. AgentProtocol.EncodeResponse(AgentStatus.Ok, new byte[32])[..^1]],
        "an empty body" => [0, 0, 0, 0],
        _ => throw new ArgumentOutOfRangeException(nameof(what), what, null),
    };

    private static Socket Listen(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(path));
        socket.Listen(4);
        return socket;
    }

    /// <summary>
    /// Accepts one connection, reads the whole request (closing with unread bytes would reset the
    /// connection instead of ending it), sends <paramref name="bytes"/> and closes.
    /// </summary>
    private static async Task ServeOnceAsync(Socket listener, byte[] bytes)
    {
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var accepted = await listener.AcceptAsync(guard.Token);
        using var stream = new NetworkStream(accepted, ownsSocket: false);
        await AgentProtocol.ReadFrameAsync(stream, guard.Token);
        await stream.WriteAsync(bytes, guard.Token);
    }

    [UnixTheory]
    [InlineData("nothing", false)]
    [InlineData("one byte of the prefix", true)]
    [InlineData("three bytes of the prefix", true)]
    [InlineData("a length over the cap", true)]
    [InlineData("a negative length", true)]
    [InlineData("the prefix alone", true)]
    [InlineData("a body one byte short", true)]
    [InlineData("an empty body", true)]
    public async Task AgentClient_ServerSendsThenCloses(string what, bool malformed)
    {
        using var listener = Listen(_h.SocketPath);
        var serving = ServeOnceAsync(listener, Sent(what));

        var unlock = await Task.Run(() => AgentClient.Unlock(_h.SocketPath, _h.VaultId, AgentHarness.MyUid));

        Assert.IsType(malformed ? typeof(AgentAnswer.Malformed) : typeof(AgentAnswer.NotRunning), unlock);
        await serving;
    }

    [UnixTheory]
    [InlineData("nothing", false)]
    [InlineData("one byte of the prefix", true)]
    [InlineData("three bytes of the prefix", true)]
    [InlineData("a length over the cap", true)]
    [InlineData("a negative length", true)]
    [InlineData("the prefix alone", true)]
    [InlineData("a body one byte short", true)]
    [InlineData("an empty body", true)]
    public async Task BrokerControlClient_ServerSendsThenCloses(string what, bool malformed)
    {
        var path = Path.Combine(_c.RunDir, "fake.sock");
        using var listener = Listen(path);
        var serving = ServeOnceAsync(listener, Sent(what));

        var status = await Task.Run(() => BrokerControlClient.Status(path, _c.VaultId, ControlHarness.MyUid));

        Assert.IsType(malformed ? typeof(BrokerControlAnswer.Malformed) : typeof(BrokerControlAnswer.NotRunning), status);
        await serving;
    }
}
