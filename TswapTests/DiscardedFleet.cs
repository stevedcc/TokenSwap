using System.Text.Json;
using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.RecordVaultTestSupport;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 5: machines that share one record vault folder (each with an origin of its own), the issue's
/// conflict (two machines rotate one secret before they sync: a sync tool's <c>&lt;hash&gt;.sync-conflict-…</c> copy),
/// and <c>run</c> in process through <see cref="RecordingPty"/>, with the value sections decrypted recorded
/// (<see cref="RecordVaultStore.ValueDecrypted"/>). Every value is an inert marker.
/// </summary>
internal sealed class DiscardedFleet : IDisposable
{
    public const string Copy = ".sync-conflict-20261114-162020-ABCDEF";
    public const string X = "sync-conflict-test";
    public static readonly DateTimeOffset T0 = DateTimeOffset.Parse("2026-11-14T16:20:00Z", System.Globalization.CultureInfo.InvariantCulture);

    private readonly SimulatedYubiKeyService _keys = SimulatedYubiKeyService.WithKeys(SerialA);
    private readonly Dictionary<FleetMachine, DateTimeOffset> _now = [];
    private readonly List<FleetMachine> _machines = [];
    private readonly string _temp = Directory.CreateTempSubdirectory("tswap-discarded-").FullName;

    /// <param name="formatTwo">A folder with no format 3 file (a 0.1 machine shares it): its writes are format 2.</param>
    public DiscardedFleet(bool formatTwo = false)
    {
        A = Add("discarded-a", first: true);
        Key = VaultKey(A, formatTwo ? InitFormatTwoVault(A) : InitRecordVault(A));
        B = Add("discarded-b");
    }

    public FleetMachine A { get; }
    public FleetMachine B { get; }
    public byte[] Key { get; }
    public RecordingPty Pty { get; } = new();

    /// <summary>The value versions the last <see cref="Run"/> or <see cref="Cli"/> decrypted (file, version).</summary>
    public List<(string File, Stamp Version)> Values { get; } = [];

    /// <summary>The records whose format 2 or metadata block the last <see cref="Run"/> or <see cref="Cli"/> decrypted.</summary>
    public List<string> RecordsDecrypted { get; } = [];

    /// <summary>When set, the commands' clock (<see cref="CommandContext.Time"/>) reads this instead of the machine's now.</summary>
    public DateTimeOffset? CommandTime { get; set; }

    public void Dispose()
    {
        foreach (var machine in _machines)
            machine.Dispose();
        Directory.Delete(_temp, recursive: true);
    }

    /// <summary>One more machine on the same folder (C), with an origin of its own.</summary>
    public FleetMachine Add(string name, bool first = false)
    {
        var machine = new FleetMachine(name, _keys);
        _now[machine] = T0;
        machine.Time = new FuncTimeProvider(() => CommandTime ?? _now[machine]);
        if (!first)
            File.WriteAllText(machine.ConfigPath, JsonSerializer.Serialize(
                A.Config with { OriginId = RecordVaultStore.NewOriginId(), LastHlc = null }, TswapJsonContext.Default.Config));
        _machines.Add(machine);
        return machine;
    }

    public void SetNow(FleetMachine machine, DateTimeOffset now) => _now[machine] = now;

    public void SetAll(DateTimeOffset now)
    {
        foreach (var machine in _machines)
            _now[machine] = now;
    }

    public static string Short(FleetMachine machine) => Convert.ToHexStringLower(Convert.FromBase64String(machine.Config.OriginId!))[..8];

    public string Path(string name) => RecordFile(A, Key, name);

    public string FileOf(string name) => System.IO.Path.GetFileName(Path(name));

    public SecretRecord Record(string name) => ReadRecord(A, Key, name);

    public ValueLineage LineageOf(string name) => ValueLineageCodec.Read(Record(name).Extensions).Lineage ?? ValueLineage.None;

    /// <summary>
    /// The issue's case: <paramref name="name"/> holds <paramref name="v0"/> (burned, so rotating needs no sudo); A rotates
    /// it to <paramref name="a"/> at 16:20:16 and B to <paramref name="b"/> at 16:20:20, concurrently: B's write is the main
    /// file, A's a sync-conflict copy. Every clock then reads 16:21.
    /// </summary>
    public void Conflict(string name = X, string a = "from-a", string b = "from-b", string v0 = "v0-marker")
    {
        SetNow(A, T0);
        A.Ok(v0, "ingest", name);
        A.Ok("", "burn", name, "test");
        var before = File.ReadAllBytes(Path(name));
        SetNow(A, T0.AddSeconds(16));
        A.Ok(a, "ingest", "--rotate", name);
        var aBytes = File.ReadAllBytes(Path(name));
        File.WriteAllBytes(Path(name), before);
        SetNow(B, T0.AddSeconds(20));
        B.Ok(b, "ingest", "--rotate", name);
        File.WriteAllBytes(Path(name) + Copy, aBytes);
        SetAll(T0.AddMinutes(1));
    }

    /// <summary>B writes the folded record (a field set: no value changes), so the entry is in the main file.</summary>
    public void FoldOnB(string name = X)
    {
        B.Ok("", "field", "set", name, "note=folded");
        Assert.False(File.Exists(Path(name) + Copy));
    }

    /// <summary><c>tswap run</c> on <paramref name="machine"/> in process, its child played by <see cref="Pty"/>.</summary>
    public (int Exit, string Out, string Err) Run(FleetMachine machine, params string[] args) => Run(machine, null, args);

    /// <summary>Brief T61: <see cref="Run(FleetMachine, string[])"/> with <paramref name="arm"/> run on the command's store too.</summary>
    public (int Exit, string Out, string Err) Run(FleetMachine machine, Action<RecordVaultStore>? arm, params string[] args)
    {
        Values.Clear();
        RecordsDecrypted.Clear();
        machine.StoreOpened = store =>
        {
            store.ValueDecrypted = (file, version) => Values.Add((file, version));
            store.RecordDecrypted = RecordsDecrypted.Add;
            arm?.Invoke(store);
        };
        var console = new FakeConsole("");
        string[] command = ["run", .. args];
        var env = FilledFilesEnvironment.FromSystem() with
        {
            XdgRuntimeDir = null,
            TempRoot = _temp,
            CurrentDirectory = machine.Dir,
            RegisterSignals = _ => new Nothing(),
        };
        var ctx = machine.Context(console, command) with { PtyRunner = () => Pty, FilledFilesEnvironment = env };
        var exit = CliRunner.Run(ctx, command);
        machine.StoreOpened = null;
        return (exit, console.OutText, console.ErrorText);
    }

    /// <summary>Any command on <paramref name="machine"/>, recording the values and records it decrypted.</summary>
    public (int Exit, string Out, string Err) Cli(FleetMachine machine, string stdin, params string[] args)
    {
        Values.Clear();
        RecordsDecrypted.Clear();
        machine.StoreOpened = store =>
        {
            store.ValueDecrypted = (file, version) => Values.Add((file, version));
            store.RecordDecrypted = RecordsDecrypted.Add;
        };
        try
        {
            return machine.Run(stdin, args);
        }
        finally
        {
            machine.StoreOpened = null;
        }
    }

    /// <summary>Every file of the shared vault folder, with its bytes (for "nothing written").</summary>
    public IReadOnlyDictionary<string, byte[]> Snapshot() =>
        Directory.GetFiles(A.VaultDir!, "*", SearchOption.AllDirectories)
            .ToDictionary(f => f, File.ReadAllBytes, StringComparer.Ordinal);

    public static void AssertUnchanged(IReadOnlyDictionary<string, byte[]> before, IReadOnlyDictionary<string, byte[]> after)
    {
        Assert.Equal(before.Keys.Order(StringComparer.Ordinal), after.Keys.Order(StringComparer.Ordinal));
        foreach (var (file, bytes) in before)
            Assert.True(bytes.AsSpan().SequenceEqual(after[file]), $"{file} changed");
    }

    private sealed class Nothing : IDisposable
    {
        public void Dispose() { }
    }
}
