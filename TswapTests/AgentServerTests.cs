using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using TswapCore;
using TswapCore.Agent;
using TswapCore.Broker;
using TswapCore.Vault;
using TswapCore.VaultPassword;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T17 task 10: the agent server and client on real Unix sockets in temp folders (rulings 6, 7,
/// 8, 11, 20 and 21), with the peer checks' seams standing in for other uids, user namespaces,
/// SELinux labels and dead pidfds.
/// </summary>
[Collection(StaticSeamCollection.Name)]
public class AgentServerTests : IAsyncLifetime
{
    private readonly AgentHarness _h = new();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await _h.DisposeAsync();

    private AgentAnswer ClientUnlock(byte[]? vaultId = null, uint? expectedUid = null) =>
        AgentClient.Unlock(_h.SocketPath, vaultId ?? _h.VaultId, expectedUid ?? AgentHarness.MyUid,
            AgentClient.DefaultConnectTimeout, AgentClient.DefaultResponseTimeout);

    // ------------------------------------------------------------------ peer checks (rulings 7 and 20)

    [UnixFact]
    public async Task Server_RefusesOtherUid()
    {
        var server = await _h.StartAsync();
        PeerIdentity.ReadCredentials = socket => (AgentHarness.MyUid + 1, Environment.ProcessId);

        Assert.Null(await _h.RawAsync(AgentOp.Unlock));
        Assert.Null(await _h.RawAsync(AgentOp.Status));

        Assert.Equal(0, _h.UnlockCalls);
        Assert.Equal(2, server.RefusedPeers);
        Assert.Contains($"refused a peer: uid {AgentHarness.MyUid + 1}", _h.LogText);
    }

    [UnixFact]
    public async Task Status_ReportsTheRefusedPeersCount_OverTheWire()
    {
        // Review T17 p5 GLM minor 4: a non-zero count reaches 'agent status' (12-byte status payload).
        var server = await _h.StartAsync();
        var real = PeerIdentity.ReadCredentials;
        PeerIdentity.ReadCredentials = socket => (AgentHarness.MyUid + 1, Environment.ProcessId);
        try
        {
            Assert.Null(await _h.RawAsync(AgentOp.Status));
            Assert.Null(await _h.RawAsync(AgentOp.Status));
            Assert.Equal(2, server.RefusedPeers);
        }
        finally
        {
            PeerIdentity.ReadCredentials = real; // review T17 re-review N8: restored even when an assertion fails
        }

        var running = Assert.IsType<AgentAnswer.Running>(await Task.Run(() =>
            AgentClient.Status(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)));

        Assert.Equal(2u, running.RefusedPeers);
    }

    [UnixFact]
    public async Task Server_AcceptsUidZero()
    {
        await _h.StartAsync();
        PeerIdentity.ReadCredentials = socket => (0u, Environment.ProcessId);

        var answer = await _h.RawAsync(AgentOp.Unlock);

        Assert.Equal(AgentStatus.Ok, answer?.Status);
        Assert.Equal(_h.Key, answer?.Payload);
    }

    [LinuxFact]
    public async Task Server_RefusesPeerInAnotherUserNamespace()
    {
        var server = await _h.StartAsync();
        PeerIdentity.ReadUserNamespace = _ => "user:[4026533193]"; // podman unshare's, not ours

        Assert.Null(await _h.RawAsync(AgentOp.Unlock));

        Assert.Equal(0, _h.UnlockCalls);
        Assert.Equal(1, server.RefusedPeers);
        Assert.Contains("peer in another user namespace", _h.LogText);
    }

    [LinuxFact]
    public async Task Server_SameUserNamespace_ReadThroughTheRealProc_IsAccepted()
    {
        var calls = 0;
        PeerIdentity.ReadUserNamespace = peer => { calls++; return PeerIdentity.DefaultReadUserNamespace(peer); };
        await _h.StartAsync();

        Assert.Equal(AgentStatus.Ok, (await _h.RawAsync(AgentOp.Unlock))?.Status);
        Assert.Equal(1, calls);
        Assert.Equal(new FileInfo("/proc/self/ns/user").LinkTarget, PeerIdentity.ReadOwnUserNamespace());
        Assert.StartsWith("user:[", PeerIdentity.ReadOwnUserNamespace());
    }

    [UnixFact]
    public async Task Client_NoNamespaceCheckOnAgentServer()
    {
        // A fake server that answers with the key: no PeerIdentity runs on its side.
        Directory.CreateDirectory(_h.Folder);
        using var listener = Listen(_h.SocketPath);
        var serving = ServeOnceAsync(listener, AgentProtocol.EncodeResponse(AgentStatus.Ok, _h.Key));
        PeerIdentity.OpenPeer = _ => throw new InvalidOperationException("the agent client must not open the server's /proc");
        PeerIdentity.ReadUserNamespace = _ => throw new InvalidOperationException("no namespace check on the agent server");
        PeerIdentity.ReadPeerLabel = _ => throw new InvalidOperationException("no label check on the agent server");

        var answer = await Task.Run(() => ClientUnlock());

        Assert.Equal(_h.Key, Assert.IsType<AgentAnswer.Unlocked>(answer).VaultKey);
        await serving;
    }

    [LinuxTheory]
    [InlineData("container_t")]
    [InlineData("spc_t")]
    [InlineData("container_runtime_t")]
    public async Task Server_RefusesContainerLabel(string type)
    {
        var server = await _h.StartAsync();
        PeerIdentity.ReadPeerLabel = _ => $"system_u:system_r:{type}:s0:c12,c34";

        Assert.Null(await _h.RawAsync(AgentOp.Unlock));

        Assert.Equal(0, _h.UnlockCalls);
        Assert.Equal(1, server.RefusedPeers);
        Assert.Contains($"peer label {type}", _h.LogText);
    }

    [LinuxFact]
    public async Task Server_NoSelinux_SkipsLabelCheck()
    {
        await _h.StartAsync();
        PeerIdentity.ReadPeerLabel = _ => null; // ENOPROTOOPT, or an empty label

        Assert.Equal(AgentStatus.Ok, (await _h.RawAsync(AgentOp.Unlock))?.Status);

        // And the real reader on this machine: a label (SELinux) or nothing, never an error.
        PeerIdentity.ResetSeamsForTests();
        using var listener = Listen(Path.Combine(_h.Root.FullName, "label.sock"));
        using var client = await AgentHarness.ConnectAsync(Path.Combine(_h.Root.FullName, "label.sock"));
        using var accepted = await listener.AcceptAsync();
        var label = PeerIdentity.ReadPeerLabel(accepted);
        Assert.True(label is null || label.Split(':').Length >= 3, label);
    }

    [Theory]
    // CI run 41619549912: on Ubuntu SO_PEERSEC answers with AppArmor's label, not an SELinux context.
    [InlineData("unconfined")]
    [InlineData("unconfined\0")]
    [InlineData("docker-default (enforce)")]
    [InlineData("containers-default-0.50.1 (enforce)\0")]
    [InlineData(":ns:container_t (enforce)")]
    [InlineData("")]
    [InlineData("\0")]
    public void PeerLabel_NotAnSelinuxContext_IsNoLabel(string raw) =>
        Assert.Null(PeerIdentity.SelinuxLabel(Encoding.UTF8.GetBytes(raw)));

    [Theory]
    [InlineData("unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023")]
    [InlineData("system_u:system_r:container_t:s0:c12,c34")]
    [InlineData("user_u:user_r:user_t")]
    public void PeerLabel_SelinuxContext_IsKept(string context)
    {
        Assert.Equal(context, PeerIdentity.SelinuxLabel(Encoding.UTF8.GetBytes(context + "\0")));
        Assert.Equal(context, PeerIdentity.SelinuxLabel(Encoding.UTF8.GetBytes(context)));
    }

    [UnixFact]
    public async Task Client_RefusesAServerOfAnotherUid()
    {
        await _h.StartAsync();

        var ex = await Assert.ThrowsAsync<TswapException>(() => Task.Run(() => ClientUnlock(expectedUid: AgentHarness.MyUid + 1)));

        Assert.Contains(_h.SocketPath, ex.Message);
        Assert.Contains($"uid {AgentHarness.MyUid}", ex.Message);
        Assert.Equal(0, _h.UnlockCalls); // refused before the request was sent
    }

    [UnixFact]
    public async Task AgentSockVariable_CannotBypassServerUidCheck()
    {
        await _h.StartAsync();
        // The vault's owner is another uid; TSWAP_AGENT_SOCK points at a socket this uid serves.
        var owner = AgentHarness.MyUid + 1;
        var path = AgentSocketPath.For(owner, _h.VaultId, name => name == AgentSocketPath.Variable ? _h.SocketPath : null);
        Assert.Equal(_h.SocketPath, path);

        var ex = await Assert.ThrowsAsync<TswapException>(() => Task.Run(() =>
            AgentClient.Unlock(path, _h.VaultId, owner, AgentClient.DefaultConnectTimeout, AgentClient.DefaultResponseTimeout)));

        Assert.Contains("not the vault owner", ex.Message);
        Assert.Equal(0, _h.UnlockCalls);
    }

    [LinuxFact]
    public async Task UidZeroPeer_UnreadableNamespace_Accepted_LabelStillChecked()
    {
        var server = await _h.StartAsync();
        PeerIdentity.ReadCredentials = _ => (0u, Environment.ProcessId);
        PeerIdentity.OpenPeer = _ => null;              // hidepid=2: /proc/<pid> unreadable
        PeerIdentity.ReadUserNamespace = _ => null;

        Assert.Equal(AgentStatus.Ok, (await _h.RawAsync(AgentOp.Unlock))?.Status);

        PeerIdentity.ReadPeerLabel = _ => "system_u:system_r:container_t:s0:c1,c2";
        Assert.Null(await _h.RawAsync(AgentOp.Unlock));
        Assert.Equal(1, _h.UnlockCalls);
        Assert.Equal(1, server.RefusedPeers);
        Assert.Contains("peer label container_t", _h.LogText);
    }

    [LinuxFact]
    public async Task NonRootPeer_UnreadableNamespace_Refused()
    {
        await _h.StartAsync();
        PeerIdentity.ReadUserNamespace = _ => null;

        Assert.Null(await _h.RawAsync(AgentOp.Unlock));

        PeerIdentity.ResetSeamsForTests();
        PeerIdentity.OpenPeer = _ => null; // the peer exited before /proc/<pid> was opened
        Assert.Null(await _h.RawAsync(AgentOp.Status));
        Assert.Equal(0, _h.UnlockCalls);
    }

    [LinuxFact]
    public async Task PidfdDeadAfterDirOpen_Refused()
    {
        var server = await _h.StartAsync();
        var opened = false;
        PeerIdentity.OpenPeer = socket =>
        {
            var peer = PeerIdentity.DefaultOpenPeer(socket);
            opened = peer is not null;
            Assert.True(peer?.HasPidfd, "this kernel (>= 6.3) gives SO_PEERPIDFD");
            return peer;
        };
        PeerIdentity.PidfdAlive = _ => false;

        Assert.Null(await _h.RawAsync(AgentOp.Unlock));

        Assert.True(opened);
        Assert.Equal(0, _h.UnlockCalls);
        Assert.Equal(1, server.RefusedPeers);
        Assert.Contains("exited", _h.LogText);
    }

    [LinuxFact]
    public async Task PidfdAlive_IsTrueForALiveProcess_ThroughTheRealSyscall()
    {
        List<bool> alive = [];
        PeerIdentity.PidfdAlive = peer => { var a = PeerIdentity.DefaultPidfdAlive(peer); alive.Add(a); return a; };
        await _h.StartAsync();

        Assert.Equal(AgentStatus.Ok, (await _h.RawAsync(AgentOp.Status))?.Status);
        Assert.Equal([true], alive);
    }

    [LinuxFact]
    public async Task StatusUidDiffersFromCred_Refused()
    {
        await _h.StartAsync();
        PeerIdentity.ReadStatusUid = _ => AgentHarness.MyUid + 1;

        Assert.Null(await _h.RawAsync(AgentOp.Unlock));

        Assert.Equal(0, _h.UnlockCalls);
        Assert.Contains("status uid", _h.LogText);

        // The real reader agrees with the credential.
        PeerIdentity.ResetSeamsForTests();
        uint? read = null;
        PeerIdentity.ReadStatusUid = peer => read = PeerIdentity.DefaultReadStatusUid(peer);
        Assert.Equal(AgentStatus.Ok, (await _h.RawAsync(AgentOp.Status))?.Status);
        Assert.Equal(AgentHarness.MyUid, read);
    }

    [LinuxFact]
    public async Task NoPeerPidfd_FallsBackToDirAndStatusUid()
    {
        await _h.StartAsync();
        int namespaces = 0, statuses = 0;
        PeerIdentity.OpenPeer = socket => PeerIdentity.DefaultOpenPeer(socket, usePidfd: false); // ENOPROTOOPT: kernel < 6.3
        PeerIdentity.PidfdAlive = _ => throw new InvalidOperationException("no pidfd to check");
        PeerIdentity.ReadUserNamespace = peer => { namespaces++; return PeerIdentity.DefaultReadUserNamespace(peer); };
        PeerIdentity.ReadStatusUid = peer => { statuses++; return PeerIdentity.DefaultReadStatusUid(peer); };

        Assert.Equal(AgentStatus.Ok, (await _h.RawAsync(AgentOp.Unlock))?.Status);
        Assert.Equal((1, 1), (namespaces, statuses));

        // Without a pidfd the status uid is still checked.
        PeerIdentity.ReadStatusUid = _ => AgentHarness.MyUid + 1;
        Assert.Null(await _h.RawAsync(AgentOp.Unlock));
    }

    [LinuxFact]
    public async Task NoProc_AgentAllowsOnlyRoot_ControlSocketNoOne()
    {
        PeerIdentity.ProcMounted = () => false;
        var server = await _h.StartAsync();

        // Agent socket: a non-root peer is refused; the agent says so once.
        Assert.Null(await _h.RawAsync(AgentOp.Status));
        Assert.Null(await _h.RawAsync(AgentOp.Status));
        Assert.Equal(2, server.RefusedPeers);
        Assert.Single(_h.Log, line => line == "/proc is not mounted: peers can't be checked, so only root may use the agent.");
        Assert.Equal(PeerIdentity.NoProcAgentMessage, "/proc is not mounted: peers can't be checked, so only root may use the agent.");
        // Root still may.
        PeerIdentity.ReadCredentials = _ => (0u, Environment.ProcessId);
        Assert.Equal(AgentStatus.Ok, (await _h.RawAsync(AgentOp.Status))?.Status);

        // The broker's control socket (task 12 reuses this policy): nobody, root included.
        var controlPath = Path.Combine(_h.Root.FullName, "control.sock");
        using var listener = Listen(controlPath);
        foreach (var uid in new[] { AgentHarness.MyUid, 0u })
        {
            PeerIdentity.ReadCredentials = _ => (uid, Environment.ProcessId);
            using var client = await AgentHarness.ConnectAsync(controlPath);
            using var accepted = await listener.AcceptAsync();
            var verdict = PeerIdentity.Check(accepted, PeerPolicy.BrokerControl(AgentHarness.MyUid));
            Assert.False(verdict.Allowed);
            if (uid != 0)
                Assert.Equal("/proc is not mounted: peers can't be checked, so the broker can't be unlocked, locked or queried.", verdict.Reason);
        }
        Assert.Equal("/proc is not mounted: peers can't be checked, so the broker can't be unlocked, locked or queried.",
            PeerIdentity.NoProcControlMessage);
    }

    [LinuxFact]
    public async Task BrokerControlPolicy_RefusesUidZero_ChecksNamespaceAndLabel()
    {
        var controlPath = Path.Combine(_h.Root.FullName, "control.sock");
        using var listener = Listen(controlPath);

        async Task<PeerVerdict> CheckAsync()
        {
            using var client = await AgentHarness.ConnectAsync(controlPath);
            using var accepted = await listener.AcceptAsync();
            return PeerIdentity.Check(accepted, PeerPolicy.BrokerControl(AgentHarness.MyUid));
        }

        Assert.True((await CheckAsync()).Allowed);
        PeerIdentity.ReadCredentials = _ => (0u, Environment.ProcessId);
        Assert.False((await CheckAsync()).Allowed);
        PeerIdentity.ResetSeamsForTests();
        PeerIdentity.ReadUserNamespace = _ => "user:[1]";
        Assert.Equal("peer in another user namespace", (await CheckAsync()).Reason);
        PeerIdentity.ResetSeamsForTests();
        PeerIdentity.ReadPeerLabel = _ => "u:r:spc_t:s0";
        Assert.Equal("peer label spc_t", (await CheckAsync()).Reason);
    }

    // ------------------------------------------------------------------ unlocks (ruling 8)

    [UnixFact]
    public async Task Unlock_OtherVault_NeverCallsUnlockVault()
    {
        await _h.StartAsync();
        var other = RandomNumberGenerator.GetBytes(16);

        Assert.IsType<AgentAnswer.OtherVault>(await Task.Run(() => ClientUnlock(vaultId: other)));
        Assert.IsType<AgentAnswer.OtherVault>(await Task.Run(() =>
            AgentClient.Status(_h.SocketPath, other, AgentHarness.MyUid)));

        Assert.Equal(0, _h.UnlockCalls);
    }

    [UnixFact]
    public async Task PrefixCollision_SaysAnotherVaultsAgent()
    {
        await _h.StartAsync();
        // Another vault whose id shares the first 8 bytes: the same socket name, so it reaches this agent.
        var other = _h.VaultId.ToArray();
        other[15] ^= 0xFF;
        Assert.Equal(AgentSocketPath.SocketName(_h.VaultId), AgentSocketPath.SocketName(other));

        var answer = await Task.Run(() => ClientUnlock(vaultId: other));

        Assert.IsType<AgentAnswer.OtherVault>(answer);
        Assert.Equal($"Another vault's agent holds {_h.SocketPath}; set TSWAP_AGENT_SOCK to a different path for this vault.",
            AgentSocketPath.OtherVaultMessage(_h.SocketPath));
        Assert.Equal(0, _h.UnlockCalls);
    }

    [UnixFact]
    public async Task Unlock_Ok_ReturnsKey_ServerZeroesItsCopy()
    {
        List<byte[]> observed = [];
        AgentServer.AfterSendObserver = frame => { lock (observed) observed.Add(frame.ToArray()); };
        await _h.StartAsync();

        var answer = await Task.Run(() => ClientUnlock());

        Assert.Equal(_h.Key, Assert.IsType<AgentAnswer.Unlocked>(answer).VaultKey);
        // The server zeroes its frame, calls the observer and then zeroes K_v only after the write
        // returns, so the client can hold its answer first (seen on macOS CI): wait for both facts.
        Assert.True(SpinWait.SpinUntil(() =>
        {
            lock (observed)
                if (observed.Count == 0)
                    return false;
            lock (_h.HandedOut)
                return _h.HandedOut.Count == 1 && _h.HandedOut[0].All(b => b == 0);
        }, TimeSpan.FromSeconds(5)), "the server never zeroed its copies");
        // The server's frame (length, header, K_v) is all zeros after the send...
        var frame = Assert.Single(observed);
        Assert.Equal(4 + 8 + 32, frame.Length);
        Assert.All(frame, b => Assert.Equal(0, b));
        // ...and so is the K_v array UnlockVault returned.
        Assert.All(Assert.Single(_h.HandedOut), b => Assert.Equal(0, b));
    }

    [Fact]
    public void Unlocked_ToString_HoldsNoKey()
    {
        var key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var text = new AgentAnswer.Unlocked(key).ToString();
        Assert.DoesNotContain(Convert.ToHexString(key)[..8], text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(key)[..8], text);
        Assert.DoesNotContain("1, 2, 3", text);
    }

    [UnixFact]
    public async Task HardwareFailed_PayloadHoldsNoSecret()
    {
        var stretched = RandomNumberGenerator.GetBytes(32);
        var key = RandomNumberGenerator.GetBytes(32);
        var raw = Encoding.Latin1.GetString(stretched);
        _h.Unlock = () => throw new VaultPasswordRefusedException(
            $"Wrong vault password. stretched={Convert.ToHexString(stretched)} lower={Convert.ToHexStringLower(stretched)} " +
            $"b64={Convert.ToBase64String(stretched)} key={Convert.ToBase64String(key)} hexkey={Convert.ToHexStringLower(key)} " +
            $"raw={raw} {new string('x', 600)}", VaultPasswordRefusal.WrongPassword);
        await _h.StartAsync();

        var response = await _h.RawAsync(AgentOp.Unlock);

        Assert.Equal(AgentStatus.HardwareFailed, response?.Status);
        var payload = response!.Value.Payload;
        Assert.True(payload.Length <= 512, $"{payload.Length} bytes");
        var text = Encoding.UTF8.GetString(payload);
        Assert.StartsWith("Wrong vault password.", text);
        foreach (var secret in new[] { stretched, key })
        {
            Assert.DoesNotContain(Convert.ToHexString(secret), text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(secret), text);
            Assert.DoesNotContain(Convert.ToBase64String(secret).TrimEnd('='), text);
            Assert.False(payload.AsSpan().IndexOf(secret) >= 0, "the raw bytes are in the payload");
            Assert.DoesNotContain(Encoding.Latin1.GetString(secret), Encoding.Latin1.GetString(payload));
        }

        // Through the client: a HardwareFailed answer with that text.
        var answer = await Task.Run(() => ClientUnlock());
        Assert.Equal(text, Assert.IsType<AgentAnswer.HardwareFailed>(answer).Message);
    }

    [UnixFact]
    public async Task HardwareFailed_KeepsAnOrdinaryBackendText()
    {
        const string message = "TPM operation failed while unsealing the key: tpm2_unseal exited 1 (see /tmp/x.log).";
        _h.Unlock = () => throw new TswapException(message);
        await _h.StartAsync();

        Assert.Equal(message, Assert.IsType<AgentAnswer.HardwareFailed>(await Task.Run(() => ClientUnlock())).Message);

        // A non-tswap exception says only that the unlock failed, never its message.
        _h.Unlock = () => throw new InvalidOperationException("internal detail");
        var other = Assert.IsType<AgentAnswer.HardwareFailed>(await Task.Run(() => ClientUnlock())).Message;
        Assert.DoesNotContain("internal detail", other);
    }

    [UnixFact]
    public async Task Expiry_ZeroesAndStops_AtTheDeadline_EvenWhileBusy()
    {
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromMinutes(5);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new ManualResetEventSlim();
        _h.Unlock = () => { entered.SetResult(); release.Wait(); return _h.Key.ToArray(); };
        var held = StretchedPassword.FromBytes(RandomNumberGenerator.GetBytes(32));
        List<byte[]> freed = [];
        StretchedPassword.BeforeFreeObserver = memory => { lock (freed) freed.Add(memory.ToArray()); };
        try
        {
            var server = await _h.StartAsync(_h.Options(expiresAt: deadline) with { Held = held });

            // Status reports the expiry.
            var running = Assert.IsType<AgentAnswer.Running>(await Task.Run(() =>
                AgentClient.Status(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)));
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(deadline.ToUnixTimeSeconds()), running.ExpiresAt);

            var inFlight = _h.RawAsync(AgentOp.Unlock);
            await entered.Task;
            _h.Clock.Advance(TimeSpan.FromMinutes(4));
            Assert.False(server.Stopped.IsCompleted);
            _h.Clock.Advance(TimeSpan.FromMinutes(1));

            Assert.Equal(AgentStatus.Expired, (await inFlight)?.Status);
            await server.Stopped;
            var zeroed = Assert.Single(freed);
            Assert.All(zeroed, b => Assert.Equal(0, b));
            Assert.Throws<ObjectDisposedException>(() => held.CopyTo(new byte[32]));
            Assert.Equal(BrokerNative.EntryType.Missing, BrokerNative.LStat(_h.SocketPath)!.Value.Type);
            Assert.IsType<AgentAnswer.NotRunning>(await Task.Run(() => ClientUnlock()));
        }
        finally
        {
            release.Set();
            StretchedPassword.BeforeFreeObserver = null;
        }
    }

    [UnixFact]
    public async Task Stop_WhileAnUnlockIsAboutToCloneTheHeldPassword_TheCloneIsRefused()
    {
        // Review T17 p2 MiMo I1: the stop zeroes Held while an unlock may still clone it. The clone after
        // the zeroing must be refused (ObjectDisposedException, StretchedPassword's lock serialises
        // Clone/CopyTo against Dispose), never a read of freed memory, and the client gets Expired.
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromMinutes(5);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cloneOutcome = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new ManualResetEventSlim();
        var held = StretchedPassword.FromBytes(RandomNumberGenerator.GetBytes(32));
        _h.Unlock = () =>
        {
            entered.SetResult();
            release.Wait();
            try
            {
                using var clone = held.Clone();
                cloneOutcome.SetResult(null);
            }
            catch (ObjectDisposedException ex)
            {
                cloneOutcome.SetResult(ex);
                throw;
            }
            return _h.Key.ToArray();
        };
        try
        {
            var server = await _h.StartAsync(_h.Options(expiresAt: deadline) with { Held = held });
            var inFlight = _h.RawAsync(AgentOp.Unlock);
            await entered.Task;

            _h.Clock.Advance(TimeSpan.FromMinutes(5));

            Assert.Equal(AgentStatus.Expired, (await inFlight)?.Status);
            await server.Stopped;
            release.Set();
            Assert.IsType<ObjectDisposedException>(await cloneOutcome.Task.WaitAsync(TimeSpan.FromSeconds(30)));
        }
        finally
        {
            release.Set();
        }
    }

    [UnixFact]
    public async Task Expiry_AfterASuspend_AnUnlockPastTheDeadlineIsRefusedAndZeroes_ThoughNoTimerFired()
    {
        // The timer's clock stops while the machine sleeps; the deadline is wall-clock time.
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromMinutes(5);
        var held = StretchedPassword.FromBytes(RandomNumberGenerator.GetBytes(32));
        List<byte[]> freed = [];
        StretchedPassword.BeforeFreeObserver = memory => { lock (freed) freed.Add(memory.ToArray()); };
        try
        {
            var server = await _h.StartAsync(_h.Options(expiresAt: deadline) with { Held = held });

            _h.Clock.Suspend(TimeSpan.FromMinutes(6));
            Assert.False(server.Stopped.IsCompleted);

            Assert.Equal(AgentStatus.Expired, (await _h.RawAsync(AgentOp.Unlock))?.Status);
            await server.Stopped.WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal(0, _h.UnlockCalls);
            var zeroed = Assert.Single(freed);
            Assert.All(zeroed, b => Assert.Equal(0, b));
            Assert.Throws<ObjectDisposedException>(() => held.CopyTo(new byte[32]));
            Assert.IsType<AgentAnswer.NotRunning>(await Task.Run(() => ClientUnlock()));
        }
        finally
        {
            StretchedPassword.BeforeFreeObserver = null;
        }
    }

    [UnixFact]
    public async Task Expiry_AfterASuspend_AnUnlockThatFailsPastTheDeadline_AnswersExpiredAndStops()
    {
        // The machine sleeps past the deadline while the unlock is at the hardware, and the hardware then fails.
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromMinutes(5);
        _h.Unlock = () =>
        {
            _h.Clock.Suspend(TimeSpan.FromMinutes(6));
            throw new TswapException("The key was pulled.");
        };
        var server = await _h.StartAsync(_h.Options(expiresAt: deadline));

        Assert.Equal(AgentStatus.Expired, (await _h.RawAsync(AgentOp.Unlock))?.Status);
        await server.Stopped.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // Review of the crypto hardening, item 4: status is a request too, so it never shows an expiry in the past.
    [UnixFact]
    public async Task Expiry_AfterASuspend_StatusPastTheDeadline_AnswersExpiredAndStops()
    {
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromMinutes(5);
        var server = await _h.StartAsync(_h.Options(expiresAt: deadline));

        _h.Clock.Suspend(TimeSpan.FromMinutes(6));
        Assert.False(server.Stopped.IsCompleted);

        Assert.Equal(AgentStatus.Expired, (await _h.RawAsync(AgentOp.Status))?.Status);
        await server.Stopped.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(0, _h.UnlockCalls);
    }

    // Review of the crypto hardening, item 5: the timeout is also bounded by time that passed, so a wall clock set back
    // can't extend it.
    [UnixFact]
    public async Task Expiry_TheClockSetBack_DoesNotExtendTheTimeout()
    {
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromMinutes(5);
        var held = StretchedPassword.FromBytes(RandomNumberGenerator.GetBytes(32));
        var server = await _h.StartAsync(_h.Options(expiresAt: deadline) with { Held = held });

        _h.Clock.Advance(TimeSpan.FromMinutes(1));
        _h.Clock.SetBack(TimeSpan.FromHours(2)); // the wall clock now says the deadline is over two hours away
        _h.Clock.Advance(TimeSpan.FromMinutes(3) + TimeSpan.FromSeconds(59));
        Assert.False(server.Stopped.IsCompleted);
        held.CopyTo(new byte[32]);

        _h.Clock.Advance(TimeSpan.FromSeconds(1)); // five minutes have passed since the start

        await server.Stopped.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Throws<ObjectDisposedException>(() => held.CopyTo(new byte[32]));
    }

    // Review of the crypto hardening, item 3 (GLM R5b): the agent's own unlock found the keyring altered. That is its
    // own answer, not a hardware failure, so the client can stop instead of asking for the password.
    [UnixFact]
    public async Task Unlock_TheKeyringWasAltered_AnswersKeyringAltered_WithTheText()
    {
        var text = VaultUnlocker.SlotPublicKeyMismatchText("10111213");
        _h.Unlock = () => throw new SlotPublicKeyMismatchException(text);
        var server = await _h.StartAsync(_h.Options());

        var raw = await _h.RawAsync(AgentOp.Unlock);
        Assert.Equal(AgentStatus.KeyringAltered, raw?.Status);
        var answer = Assert.IsType<AgentAnswer.KeyringAltered>(await Task.Run(() => ClientUnlock()));
        Assert.Equal(text, answer.Message);
        Assert.False(server.Stopped.IsCompleted);
    }

    [UnixFact]
    public async Task Expiry_AfterASuspend_TheNextTickStopsTheAgent_WithNoRequest()
    {
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromHours(8);
        var held = StretchedPassword.FromBytes(RandomNumberGenerator.GetBytes(32));
        var server = await _h.StartAsync(_h.Options(expiresAt: deadline) with { Held = held });

        _h.Clock.Advance(TimeSpan.FromHours(1));
        _h.Clock.Suspend(TimeSpan.FromHours(9));
        Assert.False(server.Stopped.IsCompleted);

        _h.Clock.Advance(TimeSpan.FromSeconds(30));

        await server.Stopped.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Throws<ObjectDisposedException>(() => held.CopyTo(new byte[32]));
        Assert.Equal(0, _h.UnlockCalls);
    }

    [UnixFact]
    public async Task Expiry_ASuspendThatEndsBeforeTheDeadline_ChangesNothing()
    {
        var deadline = _h.Clock.GetUtcNow() + TimeSpan.FromMinutes(5);
        var held = StretchedPassword.FromBytes(RandomNumberGenerator.GetBytes(32));
        var server = await _h.StartAsync(_h.Options(expiresAt: deadline) with { Held = held });

        _h.Clock.Suspend(TimeSpan.FromMinutes(4));
        _h.Clock.Advance(TimeSpan.FromSeconds(59));

        var answer = Assert.IsType<AgentAnswer.Unlocked>(await Task.Run(() => ClientUnlock()));
        CryptographicOperations.ZeroMemory(answer.VaultKey);
        Assert.False(server.Stopped.IsCompleted);
        held.CopyTo(new byte[32]);

        _h.Clock.Advance(TimeSpan.FromSeconds(1));
        await server.Stopped.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [UnixFact]
    public async Task ExpiryInThePast_StopsAtOnce()
    {
        var server = await _h.StartAsync(_h.Options(expiresAt: _h.Clock.GetUtcNow() - TimeSpan.FromSeconds(1)));
        await server.Stopped;
        Assert.Equal(0, _h.UnlockCalls);
    }

    [UnixFact]
    public async Task OneUnlockAtATime()
    {
        int running = 0, maxRunning = 0;
        var entered = new[] { new SemaphoreSlim(0), };
        var release = new SemaphoreSlim(0);
        _h.Unlock = () =>
        {
            var now = Interlocked.Increment(ref running);
            InterlockedMax(ref maxRunning, now);
            entered[0].Release();
            release.Wait();
            Interlocked.Decrement(ref running);
            return _h.Key.ToArray();
        };
        var queued = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await _h.StartAsync();

        var first = _h.RawAsync(AgentOp.Unlock);
        await entered[0].WaitAsync();
        AgentServer.UnlockQueuedObserver = () => queued.TrySetResult();
        var second = _h.RawAsync(AgentOp.Unlock);
        await queued.Task;                       // the second request is at the gate...
        Assert.Equal(1, _h.UnlockCalls);         // ...and has not reached UnlockVault
        release.Release();
        Assert.Equal(AgentStatus.Ok, (await first)?.Status);
        await entered[0].WaitAsync();
        release.Release();
        Assert.Equal(AgentStatus.Ok, (await second)?.Status);

        Assert.Equal(2, _h.UnlockCalls);
        Assert.Equal(1, maxRunning);
    }

    private static void InterlockedMax(ref int target, int value)
    {
        int current;
        while (value > (current = Volatile.Read(ref target)) &&
               Interlocked.CompareExchange(ref target, value, current) != current)
        {
        }
    }

    [UnixFact]
    public async Task StopAndStatus_BypassTheUnlockGate()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new ManualResetEventSlim();
        _h.Unlock = () => { entered.TrySetResult(); release.Wait(); return _h.Key.ToArray(); };
        var queued = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var server = await _h.StartAsync();
            var blocked = _h.RawAsync(AgentOp.Unlock);
            await entered.Task;
            AgentServer.UnlockQueuedObserver = () => queued.TrySetResult();
            var waiting = _h.RawAsync(AgentOp.Unlock);
            await queued.Task;

            Assert.IsType<AgentAnswer.Running>(await Task.Run(() => AgentClient.Status(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)));
            Assert.IsType<AgentAnswer.Stopped>(await Task.Run(() => AgentClient.Stop(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)));

            // Both the unlock in UnlockVault and the one waiting at the gate answer Expired.
            Assert.Equal(AgentStatus.Expired, (await blocked)?.Status);
            Assert.Equal(AgentStatus.Expired, (await waiting)?.Status);
            await server.Stopped;
            Assert.Equal(1, _h.UnlockCalls);
        }
        finally
        {
            release.Set();
        }
    }

    /// <summary>
    /// A stop that has begun but not finished: while it disposes the held password, the unlock in UnlockVault returns
    /// its key and gives the gate to the one waiting. Neither may answer with a key, and the second may not start.
    /// </summary>
    [UnixFact]
    public async Task OnceStoppingHasBegun_NoUnlockStarts_AndNoKeyIsSent()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        _h.Unlock = () => { entered.TrySetResult(); release.Wait(); return _h.Key.ToArray(); };
        var queued = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<AgentResponse?>? running = null, waiting = null;
        var answeredDuringTheStop = false;
        var held = new OnDispose(() =>
        {
            release.Set();
            answeredDuringTheStop = Task.WaitAll([running!, waiting!], TimeSpan.FromSeconds(30));
        });
        try
        {
            var server = await _h.StartAsync(_h.Options() with { Held = held });
            running = _h.RawAsync(AgentOp.Unlock);
            await entered.Task;
            AgentServer.UnlockQueuedObserver = () => queued.TrySetResult();
            waiting = _h.RawAsync(AgentOp.Unlock);
            await queued.Task;

            await Task.Run(server.StopAsync);

            Assert.True(answeredDuringTheStop);
            Assert.Equal(AgentStatus.Expired, (await running)?.Status);
            Assert.Equal(AgentStatus.Expired, (await waiting)?.Status);
            Assert.Equal(1, _h.UnlockCalls);
        }
        finally
        {
            release.Set();
        }
    }

    private sealed class OnDispose(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    [UnixFact]
    public async Task SeventeenthConnection_ClosedAtAccept()
    {
        await _h.StartAsync();
        List<Socket> idle = [];
        try
        {
            for (var i = 0; i < 16; i++)
                idle.Add(await AgentHarness.ConnectAsync(_h.SocketPath)); // send nothing: each holds a connection

            // The 17th is closed unanswered. On macOS connect() itself may be refused when the listen
            // backlog (16) is still full of the 16 the server hasn't accepted yet (seen on CI): no answer too.
            AgentResponse? seventeenth;
            try
            {
                seventeenth = await _h.RawAsync(AgentOp.Status);
            }
            catch (SocketException ex) when (OperatingSystem.IsMacOS() && ex.SocketErrorCode == SocketError.ConnectionRefused)
            {
                seventeenth = null;
            }
            Assert.Null(seventeenth);
            Assert.Equal(0, _h.UnlockCalls);

            // ...while each of the 16 is still served.
            Assert.Equal(AgentStatus.Ok, (await AgentHarness.SendOnAsync(idle[0],
                AgentProtocol.EncodeRequest((byte)AgentOp.Status, _h.VaultId)))?.Status);
        }
        finally
        {
            foreach (var socket in idle)
                socket.Dispose();
        }
    }

    [UnixFact]
    public async Task SlowClient_ClosedAfterFiveSeconds_WithoutAnAnswer()
    {
        await _h.StartAsync();
        // Before the connect: the server calls the observer as soon as it serves the accepted connection, which can be
        // before ConnectAsync returns here; set afterwards, a server that got there first found none, and the wait
        // below never ended (the clock is fake, so no timeout ends it).
        var reading = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        AgentServer.ReadStartedObserver = () => reading.TrySetResult();
        using var slow = await AgentHarness.ConnectAsync(_h.SocketPath);
        await slow.SendAsync(AgentProtocol.EncodeRequest((byte)AgentOp.Unlock, _h.VaultId)[..10]); // half a request

        var answer = AgentHarness.SendOnAsync(slow, []);
        await reading.Task; // the server's 5 s deadline is set
        _h.Clock.Advance(TimeSpan.FromSeconds(4));
        Assert.False(answer.IsCompleted);
        _h.Clock.Advance(TimeSpan.FromSeconds(1));

        Assert.Null(await answer);
        Assert.Equal(0, _h.UnlockCalls);
    }

    [UnixFact]
    public async Task MalformedRequest_AnswersMalformed_UnknownOpToo()
    {
        await _h.StartAsync();
        var badMagic = AgentProtocol.EncodeRequest((byte)AgentOp.Unlock, _h.VaultId);
        badMagic[7] = (byte)'X';

        Assert.Equal(AgentStatus.Malformed, (await AgentHarness.RawAsync(_h.SocketPath, badMagic))?.Status);
        Assert.Equal(AgentStatus.Malformed, (await AgentHarness.RawAsync(_h.SocketPath,
            AgentProtocol.EncodeRequest(99, _h.VaultId)))?.Status);
        // An agent request carries no payload.
        Assert.Equal(AgentStatus.Malformed, (await AgentHarness.RawAsync(_h.SocketPath,
            AgentProtocol.EncodeRequest((byte)AgentOp.Unlock, _h.VaultId, new byte[32])))?.Status);
        Assert.Equal(0, _h.UnlockCalls);
    }

    [UnixFact]
    public async Task Client_ConnectDeadline_TwoSeconds()
    {
        Directory.CreateDirectory(_h.Folder);
        using var listener = Listen(_h.SocketPath); // exists, but the connect never completes (seam)
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        AgentClient.Time = _h.Clock;
        AgentClient.Connect = async (socket, endpoint, token) =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, token);
        };

        var answer = Task.Run(() => ClientUnlock());
        await started.Task;
        _h.Clock.Advance(TimeSpan.FromMilliseconds(1999));
        Assert.False(answer.IsCompleted);
        _h.Clock.Advance(TimeSpan.FromMilliseconds(1));

        Assert.IsType<AgentAnswer.NotRunning>(await answer);
        Assert.Equal(TimeSpan.FromSeconds(2), AgentClient.DefaultConnectTimeout);
        Assert.Equal(TimeSpan.FromSeconds(120), AgentClient.DefaultResponseTimeout);
    }

    [UnixFact]
    public async Task Client_ResponseDeadline_IsNotRunning()
    {
        Directory.CreateDirectory(_h.Folder);
        using var listener = Listen(_h.SocketPath); // the kernel accepts into the backlog; nobody answers
        AgentClient.Time = _h.Clock;
        var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        AgentClient.RequestSentObserver = () => sent.TrySetResult();

        var answer = Task.Run(() => ClientUnlock());
        await sent.Task;
        _h.Clock.Advance(TimeSpan.FromSeconds(119));
        Assert.False(answer.IsCompleted);
        _h.Clock.Advance(TimeSpan.FromSeconds(1));

        Assert.IsType<AgentAnswer.NotRunning>(await answer);
    }

    [UnixTheory]
    [InlineData("status")]
    [InlineData("stop")]
    public async Task Client_StatusAndStop_SilentServer_NotRunningAfterTwoSeconds(string op)
    {
        // Review T17 p5 GLM I1, implementation ruling 3: a squatter that accepts and never answers can't hang
        // 'agent status' or 'agent stop' (2 s), unlike an unlock (120 s).
        Directory.CreateDirectory(_h.Folder);
        using var listener = Listen(_h.SocketPath); // the kernel accepts into the backlog; nobody answers
        AgentClient.Time = _h.Clock;
        var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        AgentClient.RequestSentObserver = () => sent.TrySetResult();

        var answer = Task.Run(() => op == "status"
            ? AgentClient.Status(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)
            : AgentClient.Stop(_h.SocketPath, _h.VaultId, AgentHarness.MyUid));
        await sent.Task;
        _h.Clock.Advance(AgentClient.ControlResponseTimeout - TimeSpan.FromMilliseconds(1));
        Assert.False(answer.IsCompleted);
        _h.Clock.Advance(TimeSpan.FromMilliseconds(1));

        Assert.IsType<AgentAnswer.NotRunning>(await answer.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Equal(TimeSpan.FromSeconds(2), AgentClient.ControlResponseTimeout);
    }

    [UnixFact]
    public void Client_MissingFolder_IsNotRunning_CreatesNothing()
    {
        Assert.False(Directory.Exists(_h.Folder));

        Assert.IsType<AgentAnswer.NotRunning>(ClientUnlock());
        Assert.IsType<AgentAnswer.NotRunning>(AgentClient.Status(_h.SocketPath, _h.VaultId, AgentHarness.MyUid));
        Assert.IsType<AgentAnswer.NotRunning>(AgentClient.Stop(_h.SocketPath, _h.VaultId, AgentHarness.MyUid));

        Assert.False(Directory.Exists(_h.Folder));
        Assert.Empty(_h.Root.EnumerateFileSystemInfos());
    }

    [UnixFact]
    public async Task Client_MalformedAnswer_IsMalformed()
    {
        Directory.CreateDirectory(_h.Folder);
        using var listener = Listen(_h.SocketPath);
        // An Ok answer to an unlock whose key isn't 32 bytes.
        var serving = ServeOnceAsync(listener, AgentProtocol.EncodeResponse(AgentStatus.Ok, new byte[31]));

        Assert.IsType<AgentAnswer.Malformed>(await Task.Run(() => ClientUnlock()));
        await serving;
    }

    // ------------------------------------------------------------------ starts (rulings 6 and 21)

    [UnixFact]
    public async Task Start_CreatesTheFolder0700_AndTheSocket()
    {
        Assert.False(Directory.Exists(_h.Folder));

        var server = await _h.StartAsync();

        Assert.Equal(_h.SocketPath, server.SocketPath);
        var folder = BrokerNative.LStat(_h.Folder)!.Value;
        Assert.Equal((UnixFileMode)0b111_000_000, folder.Mode);
        Assert.Equal(AgentHarness.MyUid, folder.Uid);
        Assert.Equal(BrokerNative.EntryType.Socket, BrokerNative.LStat(_h.SocketPath)!.Value.Type);
        Assert.Equal(BrokerNative.EntryType.Regular,
            BrokerNative.LStat(Path.Combine(_h.Folder, $"agent-{AgentSocketPath.Prefix(_h.VaultId)}.lock"))!.Value.Type);
        var running = Assert.IsType<AgentAnswer.Running>(await Task.Run(() => AgentClient.Status(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)));
        Assert.Null(running.ExpiresAt);
        Assert.Equal(0u, running.RefusedPeers);
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task StaleSocket_StartReplacesIt_ClientFallsBack()
    {
        Directory.CreateDirectory(_h.Folder);
        File.SetUnixFileMode(_h.Folder, (UnixFileMode)0b111_000_000);
        // An agent killed without cleaning up: the socket file stays, nothing listens. (.NET unlinks a
        // bound socket's path on Dispose, so bind elsewhere and move the file into place.)
        var elsewhere = Path.Combine(_h.Root.FullName, "dead.sock");
        using (Listen(elsewhere))
            File.Move(elsewhere, _h.SocketPath);
        Assert.Equal(BrokerNative.EntryType.Socket, BrokerNative.LStat(_h.SocketPath)!.Value.Type);

        // The CLI falls back at once (connection refused), well within its connect deadline.
        AgentClient.Time = _h.Clock; // never advanced: a hang would not end
        Assert.IsType<AgentAnswer.NotRunning>(await Task.Run(() => ClientUnlock()));

        await _h.StartAsync();
        Assert.Equal(_h.Key, Assert.IsType<AgentAnswer.Unlocked>(await Task.Run(() => ClientUnlock())).VaultKey);
    }

    [UnixNonRootFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task StaleSocket_ProbeFailsOtherwise_RefusedNamingThePath_LeftInPlace()
    {
        // Review T17 p2 MiMo minor 8: a probe failure other than "refused" (here EACCES on a socket of mode
        // 000) is a refusal naming the path, not a raw SocketException, and the file is left alone.
        Directory.CreateDirectory(_h.Folder);
        File.SetUnixFileMode(_h.Folder, (UnixFileMode)0b111_000_000);
        var elsewhere = Path.Combine(_h.Root.FullName, "dead.sock");
        using (Listen(elsewhere))
            File.Move(elsewhere, _h.SocketPath);
        File.SetUnixFileMode(_h.SocketPath, 0);

        var ex = await Assert.ThrowsAsync<TswapException>(() => AgentServer.StartAsync(_h.Options()));

        Assert.Contains(_h.SocketPath, ex.Message);
        Assert.Equal(BrokerNative.EntryType.Socket, BrokerNative.LStat(_h.SocketPath)!.Value.Type);
    }

    [UnixFact]
    public async Task Start_AnotherVaultsAgentAtThePath_SaysSo()
    {
        // Review T17 p2 GLM M-3: a 16-hex prefix collision (or TSWAP_AGENT_SOCK pointing at another vault's
        // agent) is not "an agent for this vault is already running".
        await _h.StartAsync(_h.Options() with { VaultId = RandomNumberGenerator.GetBytes(16) });

        var ex = await Assert.ThrowsAsync<TswapException>(() => AgentServer.StartAsync(_h.Options()));

        Assert.Equal(AgentSocketPath.OtherVaultMessage(_h.SocketPath), ex.Message);
    }

    [UnixFact]
    public async Task TwoConcurrentStarts_ExactlyOneReady_OtherAlreadyRunning()
    {
        var starts = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => Task.Run(async () =>
        {
            try
            {
                return (Server: await AgentServer.StartAsync(_h.Options()), Error: (string?)null);
            }
            catch (TswapException ex)
            {
                return (Server: (AgentServer?)null, Error: ex.Message);
            }
        })));

        var ready = Assert.Single(starts, s => s.Server is not null);
        var refused = Assert.Single(starts, s => s.Server is null);
        Assert.Equal($"An agent for this vault is already running ({_h.SocketPath}).", refused.Error);
        Assert.IsType<AgentAnswer.Running>(await Task.Run(() => AgentClient.Status(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)));
        await ready.Server!.DisposeAsync();
    }

    [UnixFact]
    public async Task LiveAgent_SecondStart_AlreadyRunning_LiveSocketUntouched()
    {
        await _h.StartAsync();
        var before = BrokerNative.Identify(_h.SocketPath, follow: false);

        var ex = await Assert.ThrowsAsync<TswapException>(() => AgentServer.StartAsync(_h.Options()));

        Assert.Equal($"An agent for this vault is already running ({_h.SocketPath}).", ex.Message);
        Assert.Equal(1, ex.ExitCode);
        if (OperatingSystem.IsLinux())
            Assert.Equal(before, BrokerNative.Identify(_h.SocketPath, follow: false));
        Assert.IsType<AgentAnswer.Unlocked>(await Task.Run(() => ClientUnlock()));
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task LockHeld_SaysAlreadyRunning()
    {
        Directory.CreateDirectory(_h.Folder);
        File.SetUnixFileMode(_h.Folder, (UnixFileMode)0b111_000_000);
        using var held = UnixLockFile.TryTake(Path.Combine(_h.Folder, $"agent-{AgentSocketPath.Prefix(_h.VaultId)}.lock"), out _);
        Assert.NotNull(held);

        var ex = await Assert.ThrowsAsync<TswapException>(() => AgentServer.StartAsync(_h.Options()));

        Assert.Equal($"An agent for this vault is already running ({_h.SocketPath}).", ex.Message);
        Assert.Equal(BrokerNative.EntryType.Missing, BrokerNative.LStat(_h.SocketPath)!.Value.Type);
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task Probe_AcceptsButNeverAnswers_RefusesWithoutReplacing()
    {
        Directory.CreateDirectory(_h.Folder);
        File.SetUnixFileMode(_h.Folder, (UnixFileMode)0b111_000_000);
        using var squatter = Listen(_h.SocketPath); // accepts (into the backlog) and never answers
        var before = BrokerNative.Identify(_h.SocketPath, follow: false);

        var ex = await Assert.ThrowsAsync<TswapException>(() =>
            AgentServer.StartAsync(_h.Options() with { Time = TimeProvider.System, ProbeTimeout = TimeSpan.FromMilliseconds(200) }));

        Assert.Equal($"{_h.SocketPath} is in use by a process that doesn't answer; stop it, or remove the socket by hand.", ex.Message);
        if (OperatingSystem.IsLinux())
            Assert.Equal(before, BrokerNative.Identify(_h.SocketPath, follow: false));
        Assert.Equal(TimeSpan.FromSeconds(2), _h.Options().ProbeTimeout);
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task Probe_SomethingAnswers_AlreadyRunning()
    {
        Directory.CreateDirectory(_h.Folder);
        File.SetUnixFileMode(_h.Folder, (UnixFileMode)0b111_000_000);
        using var listener = Listen(_h.SocketPath); // an agent without the lock (e.g. another lock path) that answers
        var serving = ServeOnceAsync(listener, AgentProtocol.EncodeResponse(AgentStatus.Ok, AgentProtocol.EncodeStatusPayload(null, 0)));

        var ex = await Assert.ThrowsAsync<TswapException>(() => AgentServer.StartAsync(_h.Options()));

        Assert.Equal($"An agent for this vault is already running ({_h.SocketPath}).", ex.Message);
        await serving;
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task NonSocketFileAtPath_Refused()
    {
        Directory.CreateDirectory(_h.Folder);
        File.SetUnixFileMode(_h.Folder, (UnixFileMode)0b111_000_000);
        await File.WriteAllTextAsync(_h.SocketPath, "not a socket");

        var ex = await Assert.ThrowsAsync<TswapException>(() => AgentServer.StartAsync(_h.Options()));

        Assert.Equal($"{_h.SocketPath} exists and is not a stale socket of this user; remove it by hand.", ex.Message);
        Assert.Equal("not a socket", await File.ReadAllTextAsync(_h.SocketPath));
    }

    [UnixFact]
    public async Task Serve_RefusesRoot_LeavesNothing()
    {
        var ex = await Assert.ThrowsAsync<TswapException>(() =>
            AgentServer.StartAsync(_h.Options(ownership: new AgentOwnership(privileged: true)) with { VaultUserName = "alice" }));

        Assert.Equal("Don't run the agent as root: run 'tswap agent start' as the vault user (alice), without sudo.", ex.Message);
        Assert.Empty(_h.Root.EnumerateFileSystemInfos("*", SearchOption.AllDirectories)); // no folder, socket, lock or temp file
    }

    [UnixFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task Serve_FolderChecksApply_ToAnExistingFolder()
    {
        Directory.CreateDirectory(_h.Folder);
        File.SetUnixFileMode(_h.Folder, (UnixFileMode)0b111_101_101);

        var ex = await Assert.ThrowsAsync<TswapException>(() => AgentServer.StartAsync(_h.Options()));

        Assert.Contains("0755", ex.Message);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_h.Folder));
    }

    [UnixFact]
    public async Task Stop_RemovesTheSocket_ReleasesTheLock_SoANewStartWorks()
    {
        var server = await _h.StartAsync();
        Assert.IsType<AgentAnswer.Stopped>(await Task.Run(() => AgentClient.Stop(_h.SocketPath, _h.VaultId, AgentHarness.MyUid)));
        await server.Stopped;
        Assert.Equal(BrokerNative.EntryType.Missing, BrokerNative.LStat(_h.SocketPath)!.Value.Type);

        await _h.StartAsync();
        Assert.IsType<AgentAnswer.Unlocked>(await Task.Run(() => ClientUnlock()));
    }

    // ------------------------------------------------------------------ hardening (ruling 12)

    [Fact]
    public void Hardening_LinuxDumpableFailure_Refuses_OtherFailuresWarn()
    {
        List<string> warnings = [];
        var failingDumpable = new ProcessHardening.Steps(
            MakeNonDumpable: () => false, DenyAttach: () => true, ZeroCoreLimit: () => true, DenyProcessAccess: () => true);
        var ex = Assert.Throws<TswapException>(() =>
            ProcessHardening.HardenHolder(warnings.Add, failingDumpable, ProcessHardening.Platform.Linux));
        Assert.Contains("PR_SET_DUMPABLE", ex.Message);

        var failingMac = new ProcessHardening.Steps(
            MakeNonDumpable: () => true, DenyAttach: () => false, ZeroCoreLimit: () => false, DenyProcessAccess: () => true);
        ProcessHardening.HardenHolder(warnings.Add, failingMac, ProcessHardening.Platform.MacOs);
        Assert.Equal(2, warnings.Count);
        Assert.Contains(warnings, w => w.Contains("PT_DENY_ATTACH"));
        Assert.Contains(warnings, w => w.Contains("RLIMIT_CORE"));

        warnings.Clear();
        var failingWindows = new ProcessHardening.Steps(
            MakeNonDumpable: () => true, DenyAttach: () => true, ZeroCoreLimit: () => true, DenyProcessAccess: () => false);
        ProcessHardening.HardenHolder(warnings.Add, failingWindows, ProcessHardening.Platform.Windows);
        Assert.Contains("DACL", Assert.Single(warnings));

        // Each platform runs only its own steps.
        List<string> calls = [];
        var counting = new ProcessHardening.Steps(
            MakeNonDumpable: () => { calls.Add("dumpable"); return true; },
            DenyAttach: () => { calls.Add("deny-attach"); return true; },
            ZeroCoreLimit: () => { calls.Add("core"); return true; },
            DenyProcessAccess: () => { calls.Add("dacl"); return true; });
        ProcessHardening.HardenHolder(warnings.Add, counting, ProcessHardening.Platform.Linux);
        ProcessHardening.HardenHolder(warnings.Add, counting, ProcessHardening.Platform.MacOs);
        ProcessHardening.HardenHolder(warnings.Add, counting, ProcessHardening.Platform.Windows);
        Assert.Equal(["dumpable", "deny-attach", "core", "dacl"], calls);
    }

    [Fact]
    public void Hardening_WindowsDacl_PrependsTheDenyAce()
    {
        const string sid = "S-1-5-21-1-2-3-1001";
        Assert.Equal($"D:P(D;;0x7a;;;{sid})(A;;0x1fffff;;;SY)",
            ProcessHardening.WithDenyAce("D:P(A;;0x1fffff;;;SY)", sid));
        Assert.Equal($"O:BAD:(D;;0x7a;;;{sid})(A;;GA;;;BA)",
            ProcessHardening.WithDenyAce("O:BAD:(A;;GA;;;BA)", sid));
        Assert.Equal($"D:(D;;0x7a;;;{sid})", ProcessHardening.WithDenyAce("D:", sid));
    }

    // ------------------------------------------------------------------ Windows

    [WindowsFact]
    public async Task Windows_Client_RefusesServerOfAnotherSid()
    {
        await _h.StartAsync();
        Assert.IsType<AgentAnswer.Unlocked>(await Task.Run(() => ClientUnlock()));

        WindowsPipeIdentity.ReadServerSid = _ => "S-1-5-21-9-9-9-4242";
        var ex = await Assert.ThrowsAsync<TswapException>(() => Task.Run(() => ClientUnlock()));
        Assert.Contains("S-1-5-21-9-9-9-4242", ex.Message);
        Assert.Equal(1, _h.UnlockCalls);
        WindowsPipeIdentity.ReadServerSid = WindowsPipeIdentity.DefaultReadServerSid;
    }

    // ------------------------------------------------------------------ helpers

    private static Socket Listen(string path)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(path));
        socket.Listen(16);
        return socket;
    }

    /// <summary>Accepts one connection, reads one request and answers <paramref name="response"/>.</summary>
    private static async Task ServeOnceAsync(Socket listener, byte[] response)
    {
        using var accepted = await listener.AcceptAsync();
        using var stream = new NetworkStream(accepted, ownsSocket: false);
        await AgentProtocol.ReadFrameAsync(stream, CancellationToken.None);
        await stream.WriteAsync(response);
    }
}
