using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using TswapCore;
using TswapCore.Broker;

namespace TswapTests;

/// <summary>
/// A <see cref="TimeProvider"/> that only moves when a test calls <see cref="Advance"/> (brief T8
/// decision 7: every broker wait uses the injected clock, so no test sleeps).
/// </summary>
public sealed class BrokerManualClock : TimeProvider
{
    private readonly Lock _gate = new();
    private readonly List<ManualTimer> _timers = [];
    private DateTimeOffset _now = new(2026, 10, 30, 12, 0, 0, TimeSpan.Zero);
    private TimeSpan _asleep;

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate)
            return _now;
    }

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp()
    {
        lock (_gate)
            return (_now - _asleep).UtcTicks;
    }

    /// <summary>
    /// Every timer's callback, disposed or not, in creation order: a test can fire one late, as a real timer's
    /// callback that was already queued when it was disposed still runs.
    /// </summary>
    public List<Action> CreatedCallbacks { get; } = [];

    private static readonly TimeSpan UnlockTimeout = new BrokerLimits().UnlockTimeout;
    private int _unlockTimersArmed;

    /// <summary>
    /// How many timers were created with the unlock timeout as due time (#288): the broker arms one per unlock
    /// that is still running when it reaches <c>WaitAsync</c>, after the read has started. Counted once the timer's
    /// due time is set, so an <see cref="Advance"/> after the count rose always reaches it.
    /// </summary>
    public int UnlockTimersArmed
    {
        get
        {
            lock (_gate)
                return _unlockTimersArmed;
        }
    }

    /// <summary>Raised (outside the lock) each time <see cref="UnlockTimersArmed"/> rises.</summary>
    public event Action? UnlockTimerArmed;

    /// <summary>
    /// When set, creating a timer with the unlock timeout as due time waits for this first, outside the lock (so the
    /// test's own <see cref="Advance"/> can run meanwhile): a test-controlled hang between the read starting and
    /// the timeout being armed.
    /// </summary>
    public TaskCompletionSource? HoldUnlockTimerCreation { get; set; }

    /// <summary>Raised when a creation enters <see cref="HoldUnlockTimerCreation"/>.</summary>
    public event Action? UnlockTimerCreationHeld;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var unlockTimeout = dueTime == UnlockTimeout;
        if (unlockTimeout && HoldUnlockTimerCreation is { } hold)
        {
            UnlockTimerCreationHeld?.Invoke();
            hold.Task.GetAwaiter().GetResult();
        }
        var timer = new ManualTimer(this, callback, state);
        lock (_gate)
        {
            _timers.Add(timer);
            CreatedCallbacks.Add(() => callback(state));
        }
        timer.Change(dueTime, period);
        if (unlockTimeout)
        {
            lock (_gate)
                _unlockTimersArmed++;
            UnlockTimerArmed?.Invoke();
        }
        return timer;
    }

    /// <summary>Moves the clock on and fires every timer that came due (outside the lock).</summary>
    public void Advance(TimeSpan by)
    {
        List<ManualTimer> due;
        lock (_gate)
        {
            _now += by;
            due = _timers.Where(t => t.Due is { } d && d <= _now).ToList();
            foreach (var t in due)
                t.Due = t.Period is { } p ? _now + p : null;
        }
        foreach (var t in due)
            t.Fire();
    }

    /// <summary>
    /// A system suspend: the wall clock moves on, but no timer comes any nearer to firing and the timestamp
    /// stands still (timers and timestamps run on a clock that stops while the machine sleeps).
    /// </summary>
    public void Suspend(TimeSpan by)
    {
        lock (_gate)
        {
            _now += by;
            _asleep += by;
            foreach (var t in _timers)
                t.Due += by;
        }
    }

    /// <summary>
    /// The wall clock is set back (by hand, or by a time sync): no timer moves and the timestamp runs on, since both
    /// are on a clock nobody can set.
    /// </summary>
    public void SetBack(TimeSpan by)
    {
        lock (_gate)
        {
            _now -= by;
            _asleep -= by;
            foreach (var t in _timers)
                t.Due -= by;
        }
    }

    private sealed class ManualTimer(BrokerManualClock clock, TimerCallback callback, object? state) : ITimer
    {
        public DateTimeOffset? Due { get; set; }
        public TimeSpan? Period { get; set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (clock._gate)
            {
                Due = dueTime == Timeout.InfiniteTimeSpan ? null : clock._now + dueTime;
                Period = period == Timeout.InfiniteTimeSpan || period == TimeSpan.Zero ? null : period;
            }
            return true;
        }

        public void Fire() => callback(state);

        public void Dispose()
        {
            lock (clock._gate)
            {
                Due = null;
                clock._timers.Remove(this);
            }
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>
/// A log writer tests can wait on: completes waiters when a line containing their text is written. The broker writes
/// it from its own threads while a test reads, waits on or clears it, so every write and read holds one lock (#383);
/// <see cref="TextWriter"/>'s other overloads (spans, formats, async) all end in the ones overridden here.
/// </summary>
public sealed class ObservedLog : TextWriter
{
    // A plain lock, not an awaitable one: TextWriter.WriteLine is synchronous, product code calls it while holding its
    // own lock (BrokerLog) or inside YubiKeyLock's synchronous wait, and the critical section is an in-memory append
    // with no I/O or await.
    private readonly Lock _gate = new();
    private readonly StringBuilder _text = new();
    private readonly List<(string Text, TaskCompletionSource Done)> _waiters = [];

    /// <summary>What <see cref="StringWriter"/> reports.</summary>
    public override Encoding Encoding { get; } = new UnicodeEncoding(false, false);

    public override void Write(char value)
    {
        lock (_gate)
            _text.Append(value);
    }

    public override void Write(string? value)
    {
        lock (_gate)
            _text.Append(value);
    }

    public override void Write(char[] buffer, int index, int count)
    {
        lock (_gate)
            _text.Append(buffer, index, count);
    }

    public override void WriteLine(string? value)
    {
        lock (_gate)
        {
            _text.Append(value).Append(CoreNewLine);
            foreach (var w in _waiters.Where(w => value?.Contains(w.Text, StringComparison.Ordinal) == true).ToList())
            {
                w.Done.TrySetResult();
                _waiters.Remove(w);
            }
        }
    }

    /// <summary>A snapshot of everything written so far.</summary>
    public override string ToString()
    {
        lock (_gate)
            return _text.ToString();
    }

    /// <summary>Empties the text; waiters already registered stay registered.</summary>
    public void Clear()
    {
        lock (_gate)
            _text.Clear();
    }

    public Task WaitForAsync(string text)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_gate)
        {
            if (_text.ToString().Contains(text, StringComparison.Ordinal))
                return Task.CompletedTask;
            _waiters.Add((text, done));
        }
        return done.Task.WaitAsync(TimeSpan.FromSeconds(30));
    }
}

/// <summary>A secret source for broker tests: counts unlocks, and can fail or block on demand.</summary>
public sealed class FakeBrokerSecrets(Func<string, string>? values = null) : IBrokerSecretSource
{
    private int _unlocks;
    private readonly Func<string, string> _values = values ?? (_ => "s3cr3t-Value_+/=");

    public int Unlocks => Volatile.Read(ref _unlocks);

    /// <summary>When set, every unlock throws this (any exception type).</summary>
    public Exception? Throw { get; set; }

    /// <summary>When set, every unlock fails.</summary>
    public bool Fail { get; set; }

    /// <summary>When set, an unlock waits for this before returning.</summary>
    public TaskCompletionSource? Gate { get; set; }

    /// <summary>Completed each time an unlock starts (a fresh one is made per call).</summary>
    public event Action<int>? UnlockStarted;

    public BrokerSecret Read(string secretName)
    {
        var n = Interlocked.Increment(ref _unlocks);
        UnlockStarted?.Invoke(n);
        Gate?.Task.GetAwaiter().GetResult();
        if (Throw is not null)
            throw Throw;
        if (Fail)
            throw new BrokerUnlockException("simulated unlock failure");
        return new BrokerSecret(Encoding.UTF8.GetBytes(_values(secretName)));
    }

    /// <summary>The names each <see cref="ReadMany"/> call asked for (one unlock each).</summary>
    public List<IReadOnlyCollection<string>> ManyReads { get; } = [];

    public IReadOnlyDictionary<string, BrokerSecret> ReadMany(IReadOnlyCollection<string> secretNames)
    {
        var n = Interlocked.Increment(ref _unlocks);
        lock (ManyReads)
            ManyReads.Add([.. secretNames]);
        UnlockStarted?.Invoke(n);
        Gate?.Task.GetAwaiter().GetResult();
        if (Throw is not null)
            throw Throw;
        if (Fail)
            throw new BrokerUnlockException("simulated unlock failure");
        return secretNames.ToDictionary(name => name, name => new BrokerSecret(Encoding.UTF8.GetBytes(_values(name))), StringComparer.Ordinal);
    }
}

/// <summary>A forwarder for server tests: answers 200 "ok &lt;outbound&gt;" (or what <see cref="Respond"/> says), can block.</summary>
public sealed class FakeBrokerForwarder : IBrokerForwarder
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);
    public List<Uri> Outbound { get; } = [];
    public TaskCompletionSource? Gate { get; set; }
    public event Action<int>? Entered;

    public async Task<BrokerForwardOutcome> ForwardAsync(HttpContext http, BrokerForwardRequest request, CancellationToken cancellationToken)
    {
        lock (Outbound)
            Outbound.Add(request.Outbound);
        var n = Interlocked.Increment(ref _calls);
        Entered?.Invoke(n);
        if (Gate is not null)
            await Gate.Task.WaitAsync(cancellationToken);
        var body = Encoding.ASCII.GetBytes("ok " + request.Outbound.AbsoluteUri);
        http.Response.StatusCode = 200;
        http.Response.ContentLength = body.Length;
        await http.Response.Body.WriteAsync(body, cancellationToken);
        return new BrokerForwardOutcome(200, 0, body.Length);
    }
}

/// <summary>
/// A broker on real Unix sockets in a temp folder (mode 0700, this uid's), with a fake secret source
/// and (unless given) a fake forwarder.
/// </summary>
public sealed class BrokerHarness : IAsyncDisposable
{
    /// <summary>
    /// The temp folder, resolved (macOS: /var is a link to /private/var), since the broker works on
    /// socket_dir's real path.
    /// </summary>
    public string Root { get; }
    public string SocketDir => Path.Combine(Root, "s");
    public ObservedLog LogText { get; } = new();

    /// <summary>Waits for a log line containing <paramref name="text"/> (a hang fails after 30 s).</summary>
    public Task WaitForLogAsync(string text) => LogText.WaitForAsync(text);
    public BrokerManualClock Clock { get; } = new();
    public FakeBrokerSecrets Secrets { get; set; } = new();
    public FakeBrokerForwarder FakeForwarder { get; } = new();
    public BrokerServer? Server { get; private set; }
    public BrokerPolicyHolder? Holder { get; private set; }

    public static uint MyUid => new UnixOwnership().EffectiveUid;

    /// <summary>
    /// The uid that root-owned files and processes show as here (Linux), for tests that check for root ownership. It
    /// returns 0 when this namespace maps some uid to uid 0 inside it, and the kernel's overflow uid
    /// (<c>/proc/sys/kernel/overflowuid</c>, normally 65534) otherwise. That matches root ownership in the two places
    /// these tests run: on a host (0), and in a user namespace without uid 0, such as the agent sandbox's unprivileged
    /// bubblewrap (root-owned entries show as the overflow uid). In a namespace that maps uid 0 to a non-root user
    /// (rootless podman, <c>uid_map</c> line <c>0 &lt;the user's uid&gt; 1</c>) it returns 0, yet root-owned entries
    /// still show as the overflow uid there, because real root isn't mapped: tests that use it are not meant for that
    /// environment. Read from <c>/proc/self/uid_map</c>, not from a path's owner: inside bubblewrap <c>/</c> is a tmpfs
    /// owned by the sandbox user (PR #562 review, GLM).
    /// </summary>
    public static uint VisibleRootUid
    {
        get
        {
            foreach (var line in File.ReadAllLines("/proc/self/uid_map"))
            {
                var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (f.Length == 3 && ulong.TryParse(f[0], out var inside) && ulong.TryParse(f[2], out var count)
                    && inside == 0 && count > 0)
                    return 0;
            }
            return uint.Parse(File.ReadAllText("/proc/sys/kernel/overflowuid").Trim(), System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    public BrokerHarness()
    {
        var root = Path.Combine(Path.GetTempPath(), "tswap-bk-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(root);
        Root = OperatingSystem.IsWindows() ? root : BrokerNative.RealPath(root) ?? root;
        Directory.CreateDirectory(SocketDir);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(SocketDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    /// <summary>A config with sockets <c>lane1</c> (this uid) and <c>other</c> (this uid) and the given routes.</summary>
    public string Config(string routesJson = DefaultRoutes, string? lane1Uids = null, string lane1Routes = "\"echo\"", string otherRoutes = "\"second\"") => $$"""
        {
          "version": 1,
          "socket_dir": {{System.Text.Json.JsonSerializer.Serialize(SocketDir)}},
          "sockets": [
            { "name": "lane1", "uid_only": true, "uids": [{{lane1Uids ?? $"\"{MyUid}\""}}], "routes": [{{lane1Routes}}] },
            { "name": "other", "uid_only": true, "uids": ["{{MyUid}}"], "routes": [{{otherRoutes}}] }
          ],
          "routes": [ {{routesJson}} ]
        }
        """;

    public const string DefaultRoutes = """
        { "name": "echo", "upstream": "https://upstream.example/base", "auth": { "type": "bearer", "secret": "{{tok}}" }, "path": "" },
        { "name": "second", "upstream": "https://second.example", "auth": { "type": "bearer", "secret": "{{tok2}}" }, "path": "" }
        """;

    /// <param name="allowOwnUid">
    /// The harness connects as its own uid, which the broker refuses (brief T9); true (the default)
    /// turns that refusal off, as the binary's Debug-only test seam does.
    /// </param>
    /// <param name="password">Brief T17 task 12: a password broker's lock state (null: password-free, as before).</param>
    public async Task<BrokerServer> StartAsync(string? configJson = null, IBrokerForwarder? forwarder = null,
        IUnixOwnership? ownership = null, BrokerLimits? limits = null, bool allowOwnUid = true, BrokerPasswordState? password = null)
    {
        Holder = new BrokerPolicyHolder(BrokerPolicy.Parse(configJson ?? Config()));
        Server = await BrokerServer.StartAsync(Options(forwarder, ownership, limits) with { AllowOwnUidForTests = allowOwnUid, Password = password });
        return Server;
    }

    public BrokerServerOptions Options(IBrokerForwarder? forwarder = null, IUnixOwnership? ownership = null, BrokerLimits? limits = null) => new()
    {
        AllowOwnUidForTests = true,
        Policy = Holder!,
        Secrets = Secrets,
        Forwarder = forwarder ?? FakeForwarder,
        Log = new BrokerLog(LogText, null, Clock),
        Time = Clock,
        Ownership = ownership ?? new UnixOwnership(),
        Limits = limits ?? new BrokerLimits(),
    };

    public string SocketPath(string name) => BrokerServer.SocketPath(SocketDir, name);

    /// <summary>Sends raw bytes on a socket and reads until the broker closes the connection.</summary>
    public Task<byte[]> SendRawAsync(string socketName, string request) => SendRawAsync(socketName, request, null, null);

    /// <summary>
    /// As <see cref="SendRawAsync(string, string)"/>, and calls <paramref name="onMarker"/> once the bytes received so far
    /// contain <paramref name="marker"/>: a server stub can wait for it to know the client really read that far (an abort
    /// right after a write can otherwise overtake the write; #234 and the macOS/Ubuntu flakes of 2026-11-03).
    /// </summary>
    public async Task<byte[]> SendRawAsync(string socketName, string request, string? marker, Action? onMarker)
    {
        using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await client.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath(socketName)));
        try
        {
            await client.SendAsync(Encoding.Latin1.GetBytes(request));
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.Shutdown or SocketError.ConnectionReset or SocketError.NotConnected)
        {
            // EPIPE/ECONNRESET, or ENOTCONN (seen on macOS): the broker refused the connection at accept and closed it before the request was
            // written. Nothing was answered: zero bytes, the same outcome as a close after the write.
            return [];
        }
        var received = new MemoryStream();
        var buffer = new byte[8192];
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(30)); // a hang fails the test, it never passes it
        while (true)
        {
            int n;
            try
            {
                n = await client.ReceiveAsync(buffer, SocketFlags.None, guard.Token);
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.NotConnected)
            {
                // ENOTCONN: after a successful connect it can only be the same close (seen on sends only so far).
                break;
            }
            if (n == 0)
                break;
            received.Write(buffer, 0, n);
            if (marker is not null && onMarker is not null && Encoding.Latin1.GetString(received.ToArray()).Contains(marker, StringComparison.Ordinal))
            {
                onMarker();
                onMarker = null;
            }
        }
        return received.ToArray();
    }

    /// <summary>A GET with Connection: close; the whole response as text.</summary>
    public async Task<string> GetAsync(string socketName, string target, string extraHeaders = "", string method = "GET") =>
        Encoding.Latin1.GetString(await SendRawAsync(socketName, $"{method} {target} HTTP/1.1\r\nHost: broker\r\n{extraHeaders}Connection: close\r\n\r\n"));

    /// <summary>
    /// Another process (flock(1)) holding an exclusive lock on <paramref name="path"/> until disposed;
    /// returns once it holds it. Null when flock(1) isn't installed.
    /// </summary>
    internal static async Task<IDisposable?> HoldLockInAnotherProcessAsync(string path)
    {
        if (!File.Exists("/usr/bin/flock"))
            return null;
        var psi = new System.Diagnostics.ProcessStartInfo("/usr/bin/flock", ["-x", path, "-c", "echo held; cat"])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        var holder = System.Diagnostics.Process.Start(psi)!;
        var line = await holder.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
        Xunit.Assert.Equal("held", line);
        return new OtherProcessLock(holder);
    }

    private sealed class OtherProcessLock(System.Diagnostics.Process process) : IDisposable
    {
        public void Dispose()
        {
            process.StandardInput.Close(); // cat ends, flock releases the lock
            process.WaitForExit();
            process.Dispose();
        }
    }

    /// <summary>The body of an HTTP/1.1 response (de-chunked when chunked).</summary>
    public static string BodyOf(string response)
    {
        var split = response.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (split < 0)
            return "";
        var head = response[..split];
        var body = response[(split + 4)..];
        if (!head.Contains("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase))
            return body;
        var sb = new StringBuilder();
        var pos = 0;
        while (true)
        {
            var eol = body.IndexOf("\r\n", pos, StringComparison.Ordinal);
            var size = Convert.ToInt32(body[pos..eol].Split(';')[0], 16);
            if (size == 0)
                return sb.ToString();
            sb.Append(body, eol + 2, size);
            pos = eol + 2 + size + 2;
        }
    }

    public static int StatusOf(string response) =>
        response.StartsWith("HTTP/1.1 ", StringComparison.Ordinal) ? int.Parse(response.AsSpan(9, 3)) : -1;

    public async ValueTask DisposeAsync()
    {
        if (Server is not null)
            await Server.DisposeAsync();
        if (Directory.Exists(Root))
            Directory.Delete(Root, true);
    }
}

/// <summary>JSON spelling for the broker tests that write a <c>broker.json</c> by hand.</summary>
internal static class BrokerJson
{
    /// <summary><paramref name="s"/> as a JSON string, quotes included.</summary>
    public static string J(string s) => JsonSerializer.Serialize(s);
}
