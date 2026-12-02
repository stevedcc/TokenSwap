using System.Globalization;
using System.Runtime.InteropServices;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.DiscardedFleet;
using static TswapTests.RollbackTexts;

namespace TswapTests;

/// <summary>
/// Brief T61 (#197), Task 4: <c>sudo tswap vault accept-rollback NAME… | --file &lt;64 hex&gt;… | --all</c>, and Task 2's rows
/// that need it (an accept made at the same moment as another operation's save).
/// </summary>
public sealed class AcceptRollbackTests : IDisposable
{
    private const string Name = "ar-x";
    private const string Other = "ar-y";
    private readonly DiscardedFleet _f = new();

    public void Dispose() => _f.Dispose();

    private FleetMachine A => _f.A;
    private FleetMachine B => _f.B;

    private static string T(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private const string Usage = "Usage: sudo tswap vault accept-rollback <name>… [--file <64 hex>]… | sudo tswap vault accept-rollback --all";

    private void Write(FleetMachine m, string name, string value, DateTimeOffset at, bool rotate = false)
    {
        _f.SetNow(m, at);
        m.Ok(value, rotate ? ["ingest", "--rotate", name] : ["ingest", name]);
    }

    private byte[] Bytes(string name) => File.ReadAllBytes(_f.Path(name));

    private void RolledBack(string name = Name)
    {
        Write(A, name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(name);
        Write(A, name, "marker-v2", T0.AddMinutes(2), rotate: true);
        File.WriteAllBytes(_f.Path(name), saved);
        _f.SetAll(T0.AddMinutes(3));
    }

    private string SeenRecordsPath =>
        Path.Combine(A.Dir, $"seen-records-{Convert.ToHexStringLower(Convert.FromBase64String(A.Config.VaultId!))[..16]}.json");

    private static Stamp At(DateTimeOffset at, byte origin = 0xD4) => new(new Hlc(at.ToUnixTimeMilliseconds(), 0), Enumerable.Repeat(origin, 16).ToArray());

    /// <summary>An entry dropped by a 0.3.2-shaped merge (R4 "is gone").</summary>
    private void EntryDropped(string name)
    {
        _f.Conflict(name);
        _f.FoldOnB(name);
        A.Ok("", "names");
        var stale = _f.Record(name) with { Extensions = ValueLineageCodec.With(_f.Record(name).Extensions, null) };
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(name), Older032.Burn(stale, At(T0.AddMinutes(5)), "o")]) with { Write = At(T0.AddMinutes(6)) });
        _f.SetAll(T0.AddMinutes(7));
    }

    [Fact]
    public void All_R1R2AndR4_EachLine_SilentAfter()
    {
        RolledBack(Name);
        Write(A, Other, "marker-o", T0.AddMinutes(3));
        var otherFile = _f.FileOf(Other);
        File.Delete(_f.Path(Other));
        EntryDropped("ar-z");

        var (exit, output, err) = A.Run("", "vault", "accept-rollback", "--all");

        Assert.True(exit == 0, err);
        Assert.Contains($"✓ Accepted the current version of '{Name}' (this machine last saw a newer version, from machine {Short(A)} at {T(T0.AddMinutes(2))}).", output);
        Assert.Contains($"✓ Accepted that record {otherFile} is gone (this machine saw it on {T(T0.AddMinutes(3))}).", output);
        Assert.Contains("✓ Accepted that 'ar-z' no longer holds 1 value(s) a merge had set aside.", output);
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    [Fact]
    public void NameOfAnR2Record_AndFileOfAnother_BothAccepted()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        Write(A, Other, "marker-o", T0.AddMinutes(1));
        var file = _f.FileOf(Name);
        var otherFile = _f.FileOf(Other);
        File.Delete(_f.Path(Name));
        File.Delete(_f.Path(Other));
        var (exit, output, _) = A.Run("", "vault", "accept-rollback", Name, "--file", otherFile);
        Assert.Equal(0, exit);
        Assert.Contains($"✓ Accepted that '{Name}' is gone (record {file}; this machine saw it on {T(T0.AddMinutes(1))}).", output);
        Assert.Contains($"✓ Accepted that record {otherFile} is gone", output);
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
        Assert.Equal(0, A.Run("marker-new", "ingest", Name).Exit);
    }

    [Fact]
    public void NothingFlagged_NothingToAccept_SeenRecordsUnchanged()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        var bytes = File.ReadAllBytes(SeenRecordsPath);
        var (exit, output, _) = A.Run("", "vault", "accept-rollback", Name);
        Assert.Equal(0, exit);
        Assert.Contains($"Nothing to accept for '{Name}': it isn't older than this machine saw.", output);
        Assert.Equal(bytes, File.ReadAllBytes(SeenRecordsPath));
    }

    [Fact]
    public void WithoutSudo_Requires_SeenRecordsUnchanged()
    {
        if (Environment.IsPrivilegedProcess)
            return; // only meaningful when this process is unprivileged (Windows CI runs elevated; see SlotCommandTests)
        RolledBack();
        A.Ok("", "names");
        var bytes = File.ReadAllBytes(SeenRecordsPath);
        A.Sudo = false;
        var (exit, _, err) = A.Run("", "vault", "accept-rollback", Name);
        Assert.Equal(1, exit);
        Assert.Contains("requires", err);
        Assert.Equal(bytes, File.ReadAllBytes(SeenRecordsPath));
    }

    [Theory]
    [InlineData("3F2A")]
    [InlineData("upper")]
    [InlineData("63")]
    public void FileNotAFileName_TheText_NoUsage(string kind)
    {
        var value = kind switch { "upper" => new string('A', 64), "63" => new string('a', 63), _ => "3F2A" };
        A.Sudo = false;
        var (exit, _, err) = A.Run("", "vault", "accept-rollback", "--file", value);
        Assert.Equal(1, exit);
        Assert.Contains("--file takes a record's file name: 64 lower-case hex digits, as the warning prints it.", err);
        Assert.DoesNotContain("Usage:", err);
        Assert.DoesNotContain("requires", err);
    }

    [Fact]
    public void BadName_ValidateNamesError_BeforeSudo()
    {
        A.Sudo = false;
        var (exit, _, err) = A.Run("", "vault", "accept-rollback", "bad name");
        Assert.Equal(1, exit);
        Assert.Contains("Invalid secret name 'bad name'. Names must contain only letters, digits, underscores, and hyphens", err);
        Assert.DoesNotContain("requires", err);
    }

    [Theory]
    [InlineData("--all", "x")]
    [InlineData]
    [InlineData("--all", "--all")]
    [InlineData("--file")]
    [InlineData("--force", "x")]
    [InlineData("--foo")]
    public void UsageErrors_TheUsageLine(params string[] extra)
    {
        var (exit, _, err) = A.Run("", ["vault", "accept-rollback", .. extra]);
        Assert.Equal(1, exit);
        Assert.Contains(Usage, err);
    }

    [Fact]
    public void ASecretNamedDashFoo_IsAName()
    {
        RolledBack("-foo");
        var (exit, output, err) = A.Run("", "vault", "accept-rollback", "-foo");
        Assert.True(exit == 0, err);
        Assert.Contains("✓ Accepted the current version of '-foo'", output);
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
        Assert.Equal(0, A.Run("", "delete", "-foo").Exit);
        var bad = A.Run("", "vault", "accept-rollback", "-x!");
        Assert.Equal(1, bad.Exit);
        Assert.Contains("Invalid secret name '-x!'.", bad.Err);
        Assert.DoesNotContain("Usage:", bad.Err);
    }

    [Fact]
    public void VaultWithNoSubcommand_OrUnknown_TheCatchAllHoldsBothNewLines()
    {
        foreach (var args in new[] { new[] { "vault" }, ["vault", "frobnicate"] })
        {
            var err = A.Run("", args).Err;
            Assert.Contains("tswap vault move <new-folder> [--yes] | sudo tswap vault accept-rollback <name>… [--file <64 hex>]… | " +
                "sudo tswap vault accept-rollback --all | sudo tswap vault restore-slots [--yes]", err);
        }
    }

    [Fact]
    public void R1WithR4_BothLines_SilentAfter()
    {
        EntryDropped(Name);
        A.Ok("", "names"); // the floor's Write is the 0.3.2-shaped merge's
        Older032.Plant(A, _f.Key, _f.Record(Name) with { Write = At(T0.AddMinutes(5).AddSeconds(30)) });
        A.Ok("", "names");
        var (_, output, _) = A.Run("", "vault", "accept-rollback", Name);
        var r1 = output.IndexOf("✓ Accepted the current version", StringComparison.Ordinal);
        var r4 = output.IndexOf("no longer holds", StringComparison.Ordinal);
        Assert.True(r1 >= 0 && r4 > r1, output);
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    [Fact]
    public void NameAndItsOwnFile_OneLine()
    {
        RolledBack();
        var (_, output, _) = A.Run("", "vault", "accept-rollback", Name, "--file", _f.FileOf(Name));
        Assert.Equal(1, output.Split("✓ Accepted").Length - 1);
    }

    [Fact]
    public void ADeleteRolledBack_ItWasDeletedLine_ThenDeleteWorks()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        _f.SetNow(A, T0.AddMinutes(2));
        A.Ok("", "delete", Name);
        File.WriteAllBytes(_f.Path(Name), saved);
        var (_, output, _) = A.Run("", "vault", "accept-rollback", Name);
        Assert.Contains($"✓ Accepted the current version of '{Name}' (it was deleted when this machine last saw it).", output);
        Assert.Equal(0, A.Run("", "delete", Name).Exit);
    }

    [Fact]
    public void ARetiredValueBack_TheR17Line_ThenClearRetiresItAgain_Silent()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        var withEntry = _f.Record(Name);
        A.Ok("", "conflicts", "--clear", Name);
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(Name), withEntry with { Write = At(T0.AddMinutes(5)) }]) with { Write = At(T0.AddMinutes(6)) });
        _f.SetAll(T0.AddMinutes(7));
        var (_, output, _) = A.Run("", "vault", "accept-rollback", Name);
        Assert.Contains($"✓ Accepted that '{Name}' holds 1 value(s) again that were dropped on purpose; drop them with " +
            $"{Cli($"conflicts --clear {Name}")} if that is still wanted.", output);
        var after = A.Run("", "names").Err;
        Assert.DoesNotContain($"⚠ {Name}:", after);
        Assert.DoesNotContain("can't be read", after); // the accepted floor is a valid file (no stamp in both lists)
        Assert.Equal(0, A.Run("", "conflicts", "--clear", Name).Exit);
        Assert.DoesNotContain($"⚠ {Name}:", A.Run("", "names").Err);
    }

    [Fact]
    public void OnWindows_TheQuotedCommandIsElevated()
    {
        _f.Conflict(Name);
        _f.FoldOnB(Name);
        var withEntry = _f.Record(Name);
        A.Ok("", "conflicts", "--clear", Name);
        Older032.Plant(A, _f.Key, Older032.MergeAll([_f.Record(Name), withEntry with { Write = At(T0.AddMinutes(5)) }]) with { Write = At(T0.AddMinutes(6)) });
        A.Os = OSPlatform.Windows;
        var output = A.Run("", "vault", "accept-rollback", Name).Out;
        Assert.Contains($"'tswap conflicts --clear {Name}' (from an elevated command prompt)", output);
    }

    [Fact]
    public void Accept_ThenTheRotateWorks_AndTheFloorEqualsTheCurrentState()
    {
        RolledBack();
        A.Ok("", "vault", "accept-rollback", Name);
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
        Assert.Equal(0, A.Run("marker-v3", "ingest", "--rotate", Name).Exit);
    }

    [Fact]
    public void FileDeleted_AcceptAll_ClearsTheR2_ThenCreateWorks()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        File.Delete(_f.Path(Name));
        A.Ok("", "vault", "accept-rollback", "--all");
        Assert.Equal(0, A.Run("marker-new", "ingest", Name).Exit);
    }

    [Fact]
    public void Delete_OfAnR2Name_ThenAccept_ThenNotFound()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        File.Delete(_f.Path(Name));
        A.Ok("", "vault", "accept-rollback", Name);
        var (exit, _, err) = A.Run("", "delete", Name);
        Assert.Equal(1, exit);
        Assert.Contains($"Secret '{Name}' not found", err);
    }

    [Fact]
    public void DeleteOfAFlaggedRecord_Refused_ThenAccept_ThenDeleted()
    {
        RolledBack();
        Assert.Equal(1, A.Run("", "delete", Name).Exit);
        A.Ok("", "vault", "accept-rollback", Name);
        Assert.Equal(0, A.Run("", "delete", Name).Exit);
        Assert.Equal(RecordType.Tombstone, _f.Record(Name).Type);
    }

    [Fact]
    public void AnUnreadableRecord_NothingToAccept_ItsRecordCantBeRead_SeenRecordsUnchanged()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        A.Ok("", "names");
        File.WriteAllBytes(_f.Path(Name), [3, 1, 2, 3]);
        var bytes = File.ReadAllBytes(SeenRecordsPath);
        var (exit, output, _) = A.Run("", "vault", "accept-rollback", Name);
        Assert.Equal(0, exit);
        Assert.Contains($"Nothing to accept for '{Name}': its record can't be read (see the warning above).", output);
        Assert.Equal(bytes, File.ReadAllBytes(SeenRecordsPath));
    }

    // ── Task 2's rows that need the accept (P1/P2 through the seams) ────────────────

    [Fact]
    public void P1LoadsAFlaggedRecord_AcceptInTheSeam_P1Saves_StillAccepted()
    {
        RolledBack();
        A.StoreOpened = store => store.BeforeSeenSave = () => { A.StoreOpened = null; A.Ok("", "vault", "accept-rollback", Name); };
        A.Run("", "names");
        A.StoreOpened = null;
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    [Fact]
    public void P1LoadsAnR2Record_AcceptInTheSeam_TheR2EntryStaysRemoved()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        File.Delete(_f.Path(Name));
        A.StoreOpened = store => store.BeforeSeenSave = () => { A.StoreOpened = null; A.Ok("", "vault", "accept-rollback", Name); };
        A.Run("", "names");
        A.StoreOpened = null;
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    [Fact]
    public void ThroughTheBrokersSource_AcceptInTheSeam_StillAccepted()
    {
        RolledBack();
        var store = new RecordVaultStore(A.Dir, time: new FuncTimeProvider(() => T0.AddMinutes(3)), warnings: new StringWriter());
        store.LoadConfig();
        store.BeforeSeenSave = () => A.Ok("", "vault", "accept-rollback", Name);
        _ = store.ReadSecretValue(Name, _f.Key);
        store.BeforeSeenSave = null;
        Assert.DoesNotContain("⚠", A.Run("", "names").Err);
    }

    [Fact]
    public void P1AuthenticatesThePreRollbackState_AcceptInTheSeam_FlaggedAgain()
    {
        Write(A, Name, "marker-v1", T0.AddMinutes(1));
        var saved = Bytes(Name);
        Write(A, Name, "marker-v2", T0.AddMinutes(2), rotate: true);
        _f.SetAll(T0.AddMinutes(3));
        A.StoreOpened = store => store.BeforeSeenSave = () =>
        {
            A.StoreOpened = null;
            File.WriteAllBytes(_f.Path(Name), saved);
            A.Ok("", "vault", "accept-rollback", Name);
        };
        A.Run("", "names"); // P1 read v2 and raises it at its save, after the accept
        A.StoreOpened = null;
        Assert.Contains("is older than", A.Run("", "names").Err);
    }

    [Fact]
    public void AcceptOfAnR4Record_R4Silent()
    {
        EntryDropped(Name);
        A.Ok("", "vault", "accept-rollback", Name);
        Assert.DoesNotContain($"⚠ {Name}:", A.Run("", "names").Err);
    }
}
