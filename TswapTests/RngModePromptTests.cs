using System.Security.Cryptography;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Characterisation of the entropy-source question of <c>slot request</c> (YubiKey) and <c>init --yubikey</c>: its
/// text, where it stands in the output (after the enrolment line, before the closing banner), which answers choose
/// the YubiKey, and how much of stdin it reads. In test mode <c>init</c> prints the question and reads nothing.
/// </summary>
public class RngModePromptTests : IDisposable
{
    private readonly SettableClock _clock = new(new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero));

    private const int Serial = 11111111;

    /// <summary>The question with its neighbours: the line before it and the first line of the banner after it.</summary>
    private const string QuestionInPlace =
        "Enrolling YubiKey 11111111 (touch it each time it flashes; it is asked twice)...\n" +
        "\n" +
        "Password generation entropy source:\n" +
        "  [1] System RNG  — one YubiKey touch per create (default)\n" +
        "  [2] YubiKey     — two YubiKey touches per create; hardware-primary, immune to OS RNG compromise\n" +
        "Choose [1/2, default 1]: \n" +
        "╔════════════════════════════════════════╗\n";

    private readonly List<FleetMachine> _machines = [];

    public void Dispose()
    {
        foreach (var m in _machines) m.Dispose();
    }

    private FleetMachine Machine(bool testMode = false)
    {
        var m = new FleetMachine("m", SimulatedYubiKeyService.WithKeys(Serial))
        {
            Time = _clock,
            Tpm = testMode ? RandomNumberGenerator.GetBytes(32) : null, // FleetMachine: a chip key is the context's test key
        };
        _machines.Add(m);
        return m;
    }

    private static string[] Command(FleetMachine m, bool init) =>
        init ? ["init", "--yubikey", "--no-recovery"] : ["slot", "request", m.PathOf("request.json")];

    private static void AssertAskedOnceInPlace(string stdout)
    {
        stdout = stdout.ReplaceLineEndings("\n");
        Assert.Contains(QuestionInPlace, stdout);
        Assert.Equal(stdout.IndexOf("Password generation entropy source:", StringComparison.Ordinal),
            stdout.LastIndexOf("Password generation entropy source:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false, "", RngMode.System)]
    [InlineData(false, "\n", RngMode.System)]
    [InlineData(false, "1\n", RngMode.System)]
    [InlineData(false, "2\n", RngMode.YubiKey)]
    [InlineData(false, "  2 \n", RngMode.YubiKey)]
    [InlineData(false, "3\n", RngMode.System)]
    [InlineData(false, "yubikey\n", RngMode.System)]
    [InlineData(true, "", RngMode.System)]
    [InlineData(true, "\n", RngMode.System)]
    [InlineData(true, "1\n", RngMode.System)]
    [InlineData(true, "2\n", RngMode.YubiKey)]
    [InlineData(true, "  2 \n", RngMode.YubiKey)]
    [InlineData(true, "3\n", RngMode.System)]
    [InlineData(true, "yubikey\n", RngMode.System)]
    public void TheAnswerChoosesTheMode_AndOneLineIsRead(bool init, string answer, RngMode expected)
    {
        var m = Machine();

        var stdout = m.Ok(answer + "left\n", Command(m, init));

        AssertAskedOnceInPlace(stdout);
        Assert.Equal(expected, m.Config.RngMode);
        // With no answer line of its own, the question reads "left".
        Assert.Equal(answer == "" ? "" : "left\n", m.LastConsole!.In.ReadToEnd());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndOfInput_IsTheDefault(bool init)
    {
        var m = Machine();

        var stdout = m.Ok("", Command(m, init));

        AssertAskedOnceInPlace(stdout);
        Assert.Equal(RngMode.System, m.Config.RngMode);
    }

    [Fact]
    public void Init_InTestMode_PrintsTheQuestionAndReadsNothing()
    {
        var m = Machine(testMode: true);

        var stdout = m.Ok("2\nleft\n", Command(m, init: true));

        AssertAskedOnceInPlace(stdout);
        Assert.Equal(RngMode.System, m.Config.RngMode);
        Assert.Equal("2\nleft\n", m.LastConsole!.In.ReadToEnd());
    }
}
