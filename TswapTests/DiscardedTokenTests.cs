using System.Text;
using TswapCli;
using TswapCore;
using TswapCore.Keyring;
using TswapCore.Totp;
using Xunit;
using static TswapTests.DiscardedFleet;
using static TswapTests.Totp.OtpNetContractTests;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 5: <c>{{name:discarded}}</c> and <c># tswap: name:discarded</c>: the value a merge set aside,
/// through <see cref="CommandValues"/> (a code for an otpauth value), with its refusals, its burned advice, masking, and
/// <c>check</c>. Machines share one folder (<see cref="DiscardedFleet"/>); values are inert markers.
/// </summary>
public sealed class DiscardedTokenTests : IDisposable
{
    private readonly DiscardedFleet _f = new();

    public void Dispose() => _f.Dispose();

    private FleetMachine A => _f.A;
    private FleetMachine B => _f.B;

    private static string Unix(bool windows, string command) =>
        windows ? $"'tswap {command}' (from an elevated command prompt)" : $"'sudo tswap {command}'";

    private static readonly bool Windows = OperatingSystem.IsWindows();

    /// <summary>Burned <paramref name="name"/>; A, B and C rotate it concurrently: C's write is the main file, A's and B's copies.</summary>
    private FleetMachine ThreeWay(string name = "x")
    {
        var c = _f.Add("discarded-c");
        _f.SetNow(A, T0);
        A.Ok("v0-marker", "ingest", name);
        A.Ok("", "burn", name, "test");
        var before = File.ReadAllBytes(_f.Path(name));
        byte[] Rotate(FleetMachine m, string value, int second)
        {
            File.WriteAllBytes(_f.Path(name), before);
            _f.SetNow(m, T0.AddSeconds(second));
            m.Ok(value, "ingest", "--rotate", name);
            return File.ReadAllBytes(_f.Path(name));
        }
        var aBytes = Rotate(A, "from-a", 16);
        var bBytes = Rotate(B, "from-b", 18);
        Rotate(c, "from-c", 20);
        File.WriteAllBytes(_f.Path(name) + Copy, aBytes);
        File.WriteAllBytes(_f.Path(name) + ".sync-conflict-20261114-162021-BBBBBB", bBytes);
        _f.SetAll(T0.AddMinutes(1));
        c.Ok("", "field", "set", name, "note=folded");
        return c;
    }

    /// <summary>B deletes <paramref name="name"/> while A's rotation was in flight: the fold keeps A's value on the tombstone.</summary>
    private void DeletedWhileRotated(string name = X)
    {
        _f.Conflict(name);
        var aBytes = File.ReadAllBytes(_f.Path(name) + Copy);
        File.Delete(_f.Path(name) + Copy);
        _f.SetNow(B, T0.AddSeconds(30));
        B.Ok("", "delete", name);
        File.WriteAllBytes(_f.Path(name) + Copy, aBytes);
        _f.SetAll(T0.AddMinutes(1));
    }

    /// <summary>A rotates to <c>from-a</c> while B deletes <paramref name="name"/> and creates it again: an earlier-life entry.</summary>
    private void EarlierLife(string name = X)
    {
        _f.SetNow(A, T0);
        A.Ok("v0-marker", "ingest", name);
        A.Ok("", "burn", name, "test");
        var before = File.ReadAllBytes(_f.Path(name));
        _f.SetNow(A, T0.AddSeconds(16));
        A.Ok("from-a", "ingest", "--rotate", name);
        var aBytes = File.ReadAllBytes(_f.Path(name));
        File.WriteAllBytes(_f.Path(name), before);
        _f.SetNow(B, T0.AddSeconds(20));
        B.Ok("", "delete", name);
        _f.SetNow(B, T0.AddSeconds(30));
        B.Ok("new-life-marker", "ingest", name);
        File.WriteAllBytes(_f.Path(name) + Copy, aBytes);
        _f.SetAll(T0.AddMinutes(1));
    }

    // ── the issue's case ────────────────────────────────────────────────────────────

    [Fact]
    public void Run_TheDiscardedToken_GivesTheValueAMergeSetAside_DecryptingOnlyItsSection()
    {
        _f.Conflict();
        _f.FoldOnB();
        var entry = _f.LineageOf(X).Discarded.Single();

        var (exit, _, err) = _f.Run(A, "test", $"{{{{{X}:discarded}}}}", "=", "from-a");

        Assert.True(exit == 0, err);
        Assert.Equal(["test", "from-a", "=", "from-a"], _f.Pty.Argv!);
        var decrypted = Assert.Single(_f.Values);
        Assert.Equal(entry.Version, decrypted.Version);
    }

    [Fact]
    public void Run_ThePreviousToken_GivesTheOriginalValue()
    {
        _f.Conflict();
        _f.FoldOnB();

        var (exit, _, err) = _f.Run(A, "test", $"{{{{{X}:previous}}}}");

        Assert.True(exit == 0, err);
        Assert.Equal(["test", "v0-marker"], _f.Pty.Argv!);
    }

    [Fact]
    public void Run_TheChildPrintingTheDiscardedValue_IsMaskedWithTheDiscardedLabel()
    {
        _f.Conflict();
        _f.FoldOnB();
        _f.Pty.Child = argv => $"got {argv[1]}\n";

        var (exit, _, err) = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");

        Assert.True(exit == 0, err);
        Assert.Equal($"got [REDACTED: {X}:discarded]\n", _f.Pty.Output.ToString());
    }

    [Fact]
    public void Run_AShortValueSharedByAnEntryAndAnotherSecret_NamedDiscardedFirst_IsMaskedAsTheOtherSecret()
    {
        // MiMo r15 M5: run's own map follows the masking rule; {{db:discarded}} before {{dbuser}} still masks as dbuser.
        _f.Conflict("db", a: "sh0rt", b: "other-b");
        _f.FoldOnB("db");
        A.Ok("sh0rt", "ingest", "dbuser");
        _f.Pty.Child = _ => "user sh0rt here\n";

        var (exit, _, err) = _f.Run(A, "test", "{{db:discarded}}", "{{dbuser}}");

        Assert.True(exit == 0, err);
        Assert.Equal("user [REDACTED: dbuser] here\n", _f.Pty.Output.ToString());
    }

    [Fact]
    public void Run_ALongValueSharedByAnEntryAndAnotherSecret_NamedDiscardedFirst_IsMaskedAsTheOtherSecret()
    {
        _f.Conflict("db", a: "shared-long-marker", b: "other-b");
        _f.FoldOnB("db");
        A.Ok("shared-long-marker", "ingest", "dbuser");
        _f.Pty.Child = _ => "user shared-long-marker here\n";

        var (exit, _, err) = _f.Run(A, "test", "{{db:discarded}}", "{{dbuser}}");

        Assert.True(exit == 0, err);
        Assert.Equal("user [REDACTED: dbuser] here\n", _f.Pty.Output.ToString());
    }

    // ── refusals ────────────────────────────────────────────────────────────────────

    [Fact]
    public void ThreeMachines_TwoEntries_TheTokenRefuses_AndRestoreNeedsAStamp_EachStampPicksOne()
    {
        var c = ThreeWay();
        var entries = _f.LineageOf("x").Discarded;
        Assert.Equal(2, entries.Count);

        var run = _f.Run(c, "test", "{{x:discarded}}");
        var restore = c.Run("", "restore", "x", "--discarded");

        Assert.Equal(1, run.Exit);
        Assert.Contains(
            "'{{x:discarded}}': secret 'x' has 2 values a merge set aside, so the token can't tell which. The user can put one back " +
            $"with {ConflictDisplay.Elevated("restore x --discarded --stamp <stamp>", OperatingSystem.IsWindows())} (stamps: 'tswap conflicts x').",
            run.Err);
        Assert.Equal(0, _f.Pty.Starts);
        Assert.Equal(1, restore.Exit);
        Assert.Contains("'x' has 2 values a merge set aside; name one with --stamp (see 'tswap conflicts x').", restore.Err);
        // entries[0] is A's write (16:20:16), entries[1] B's (16:20:18).
        Assert.Equal(0, c.Run("", "restore", "x", "--discarded", "--stamp", entries[0].Version.ToString()).Exit);
        Assert.Equal("from-a", c.Get("x"));
        Assert.Equal(0, c.Run("", "restore", "x", "--discarded", "--stamp", entries[1].Version.ToString()).Exit);
        Assert.Equal("from-b", c.Get("x"));
    }

    [Fact]
    public void ADiscardedToken_OnARecordWithNoEntry_SaysSo()
    {
        A.Ok("plain-marker", "ingest", "x");

        var (exit, _, err) = _f.Run(A, "test", "{{x:discarded}}");

        Assert.Equal(1, exit);
        Assert.Contains("'{{x:discarded}}': secret 'x' has no value a merge set aside.", err);
    }

    [Fact]
    public void ADiscardedToken_OnNoRecord_IsNotFound()
    {
        var (exit, _, err) = _f.Run(A, "test", "{{nothing:discarded}}");

        Assert.Equal(1, exit);
        Assert.Contains("Secret 'nothing' not found", err);
    }

    [Fact]
    public void ADiscardedToken_OnATombstoneWithAnEntry_GivesTheTombstoneText_AndRestoreBringsItBack()
    {
        DeletedWhileRotated();

        var run = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");
        var restore = A.Run("", "restore", X, "--discarded");

        Assert.Equal(1, run.Exit);
        Assert.Contains($"'{{{{{X}:discarded}}}}': '{X}' was deleted; it has 1 kept value(s): see 'tswap conflicts {X}'.", run.Err);
        Assert.Equal(0, _f.Pty.Starts);
        Assert.True(restore.Exit == 0, restore.Err);
        Assert.Equal("from-a", A.Get(X));
    }

    [Fact]
    public void AnEarlierLifeEntry_TheTokenRefuses_RestoreWorks()
    {
        EarlierLife();

        var run = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");

        Assert.Equal(1, run.Exit);
        Assert.Contains(
            $"'{{{{{X}:discarded}}}}': the value of '{X}' kept from what may be before it was deleted or created again elsewhere " +
            $"can only be put back by the user: {ConflictDisplay.Elevated($"restore {X} --discarded", OperatingSystem.IsWindows())}.", run.Err);
        Assert.Equal(0, _f.Pty.Starts);
        Assert.Empty(_f.Values);
        var restore = A.Run("", "restore", X, "--discarded");
        Assert.True(restore.Exit == 0, restore.Err);
        Assert.Equal("from-a", A.Get(X));
    }

    [Fact]
    public void TwoMachinesCreateTheNameConcurrently_TheLoserBelowTheWinnersSince_IsRefusedAsEarlierLife()
    {
        _f.SetNow(A, T0.AddSeconds(10));
        A.Ok("from-a", "ingest", X);
        var aBytes = File.ReadAllBytes(_f.Path(X));
        File.Delete(_f.Path(X));
        _f.SetNow(B, T0.AddSeconds(20));
        B.Ok("from-b", "ingest", X);
        File.WriteAllBytes(_f.Path(X) + Copy, aBytes);
        _f.SetAll(T0.AddMinutes(1));

        var run = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");
        var conflicts = A.Run("", "conflicts", X);

        Assert.Equal(1, run.Exit);
        Assert.Contains("may be before it was deleted or created again elsewhere", run.Err);
        Assert.Contains($"(may be from before '{X}' was deleted or created again elsewhere)", conflicts.Out);
        Assert.Equal(0, A.Run("", "restore", X, "--discarded").Exit);
        Assert.Equal("from-a", A.Get(X));
    }

    [Fact]
    public void OneEarlierLifeAndOneCurrentLifeEntry_GiveTheTwoValuesText()
    {
        EarlierLife();
        // A second, current-life entry: C rotates the new life concurrently with B.
        var c = _f.Add("discarded-c");
        B.Ok("", "field", "set", X, "note=folded"); // B folds A's copy: the earlier-life entry is in the main file
        var before = File.ReadAllBytes(_f.Path(X));
        _f.SetNow(c, T0.AddMinutes(2));
        c.Ok("from-c", "ingest", "--rotate", X);
        var cBytes = File.ReadAllBytes(_f.Path(X));
        File.WriteAllBytes(_f.Path(X), before);
        _f.SetNow(B, T0.AddMinutes(3));
        B.Ok("from-b2", "ingest", "--rotate", X);
        File.WriteAllBytes(_f.Path(X) + Copy, cBytes);

        var run = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");

        Assert.Equal(1, run.Exit);
        Assert.Contains($"secret '{X}' has 2 values a merge set aside, so the token can't tell which.", run.Err);
    }

    [Fact]
    public void AnEntryWhoseSectionCantBeDecrypted_GivesTheUnreadableText_NothingWritten_ClearStillWorks()
    {
        _f.Conflict();
        _f.FoldOnB();
        var record = _f.Record(X);
        var lineage = ValueLineageCodec.Read(record.Extensions).Lineage!;
        var entry = lineage.Discarded.Single();
        var broken = (byte[])entry.Section.Clone();
        broken[^1] ^= 0xFF;
        Older032.Plant(A, _f.Key, record with
        {
            Extensions = ValueLineageCodec.With(record.Extensions, lineage with { Discarded = [entry with { Section = broken }] }),
        });
        var before = _f.Snapshot();

        var run = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");
        var restore = A.Run("", "restore", X, "--discarded");

        Assert.Equal(1, run.Exit);
        Assert.Contains($"The record holding '{X}' ({_f.FileOf(X)}) can't be read", run.Err);
        Assert.Equal(1, restore.Exit);
        Assert.Contains($"The record holding '{X}' ({_f.FileOf(X)}) can't be read", restore.Err);
        AssertUnchanged(before, _f.Snapshot());
        var clear = A.Run("", "conflicts", "--clear", X);
        Assert.True(clear.Exit == 0, clear.Err);
        Assert.Empty(_f.LineageOf(X).Discarded);
    }

    [Fact]
    public void SecretsDb_RefusesADiscardedToken_WithNoWhere_AlsoForAnUnknownName()
    {
        var db = new SecretsDb(new Dictionary<string, Secret>
        {
            ["x"] = new Secret("plain-marker", TestTime.Fixed, TestTime.Fixed, null, null),
        });

        var known = Assert.Throws<TswapException>(() => db.ResolveToken("x:discarded", " (line 3)"));
        var unknown = Assert.Throws<TswapException>(() => db.ResolveToken("nothing:discarded"));

        Assert.Equal("'{{x:discarded}}': values a merge set aside are read through 'tswap run' on a record vault only.", known.Message);
        Assert.Equal("'{{nothing:discarded}}': values a merge set aside are read through 'tswap run' on a record vault only.", unknown.Message);
        Assert.False(db.IsBurnedToken("x:discarded"));
        Assert.False(((ISecretLookup)db).HasDiscardedValue("x"));
    }

    // ── TOTP ────────────────────────────────────────────────────────────────────────

    [Fact]
    public void ADiscardedOtpauthValue_GivesItsCode_NeverTheUriOrSeed()
    {
        _f.Conflict("t", a: Sha1Uri, b: "plain-b");
        _f.FoldOnB("t");
        _f.CommandTime = At(1111111111.5);
        _f.Pty.Child = argv => $"code {argv[1]}\n";

        var (exit, stdout, err) = _f.Run(A, "test", "{{t:discarded}}");

        Assert.True(exit == 0, err);
        Assert.Equal(["test", "050471"], _f.Pty.Argv!);
        foreach (var text in new[] { stdout, err, _f.Pty.Output.ToString(), string.Join(' ', _f.Pty.Argv!) })
        {
            Assert.DoesNotContain("otpauth://", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("GEZDGNBV", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void ADiscardedTotpToken_IsTwoSuffixes_AnUnknownSuffix()
    {
        _f.Conflict("t", a: Sha1Uri, b: "plain-b");
        _f.FoldOnB("t");

        var (exit, _, err) = _f.Run(A, "test", "{{t:discarded:totp}}");

        Assert.Equal(1, exit);
        Assert.Contains(
            "Unknown token '{{t:discarded:totp}}': the suffixes are ':previous' (the value the last rotation replaced), ':totp' " +
            "(the current code of a TOTP seed) and ':discarded' (a value a merge set aside).", err);
        Assert.Equal(0, _f.Pty.Starts);
    }

    [Fact]
    public void TheChildPrintingTheDiscardedSeed_InEveryStoredSpelling_IsMasked_AHexKeyIsNot()
    {
        var uri = "otpauth://totp/Example:alice?secret=" + Sha256Seed + "%3D%3D%3D%3D";
        _f.Conflict("t", a: uri, b: "plain-b");
        _f.FoldOnB("t");
        _f.CommandTime = At(1111111111.5);
        var hex = Convert.ToHexString(Encoding.ASCII.GetBytes("12345678901234567890123456789012"));
        _f.Pty.Child = _ =>
            "201283\n" + uri + "\n" + Sha256Seed + "%3D%3D%3D%3D\n" + Sha256Seed + "====\n" + Sha256Seed.ToLowerInvariant() + "====\n"
            + hex + "\n";

        var (exit, _, err) = _f.Run(A, "tool", "{{t:discarded}}");

        Assert.True(exit == 0, err);
        Assert.Equal(["tool", "201283"], _f.Pty.Argv!);
        Assert.Equal(string.Concat(Enumerable.Repeat("[REDACTED: t:discarded]\n", 5)) + hex + "\n", _f.Pty.Output.ToString());
    }

    [Fact]
    public void ADiscardedBareBase32Value_IsGivenAsStored()
    {
        _f.Conflict("t", a: Sha1Seed, b: "plain-b");
        _f.FoldOnB("t");

        var (exit, _, err) = _f.Run(A, "tool", "{{t:discarded}}");

        Assert.True(exit == 0, err);
        Assert.Equal(["tool", Sha1Seed], _f.Pty.Argv!);
    }

    [Fact]
    public void AnUnusableDiscardedOtpauthValue_IsRefused_NamingRestoreDiscarded()
    {
        _f.Conflict("t", a: "otpauth://totp/Example:alice?issuer=Example", b: "plain-b");
        _f.FoldOnB("t");

        var (exit, _, err) = _f.Run(A, "tool", "{{t:discarded}}");

        Assert.Equal(1, exit);
        Assert.Contains("'{{t:discarded}}': the value of secret 't' that a merge set aside isn't a usable otpauth URI (", err);
        Assert.Contains(
            $") and can give no code, so nothing was substituted. The user can put it back with {Unix(Windows, "restore t --discarded")} " +
            "and correct it there.", err);
        Assert.DoesNotContain(" get ", err);
        Assert.DoesNotContain(" add ", err);
        Assert.Equal(0, _f.Pty.Starts);
    }

    [Fact]
    public void DiscardedRefusalText_AndBurnedAdvice_GiveTheUnixAndTheWindowsForm_R16()
    {
        Assert.Equal(
            "'{{t:discarded}}': the value of secret 't' that a merge set aside isn't a usable otpauth URI (r) and can give no code, " +
            "so nothing was substituted. The user can put it back with 'sudo tswap restore t --discarded' and correct it there.",
            CommandValues.DiscardedRefusalText("'{{t:discarded}}'", "t", "r", "tswap", windows: false));
        Assert.Equal(
            "'{{t:discarded}}': the value of secret 't' that a merge set aside isn't a usable otpauth URI (r) and can give no code, " +
            "so nothing was substituted. The user can put it back with 'tswap restore t --discarded' (from an elevated command prompt) " +
            "and correct it there.",
            CommandValues.DiscardedRefusalText("'{{t:discarded}}'", "t", "r", "tswap", windows: true));
        var lookup = new SecretsDb(new Dictionary<string, Secret>());
        Assert.Equal("it is a value a merge set aside: once nothing uses it, the user drops it with 'sudo tswap conflicts --clear t'",
            new CommandValues(lookup, At(0), "tswap", windows: false).BurnedAdvice("t:discarded"));
        Assert.Equal(
            "it is a value a merge set aside: once nothing uses it, the user drops it with 'tswap conflicts --clear t' (from an elevated command prompt)",
            new CommandValues(lookup, At(0), "tswap", windows: true).BurnedAdvice("t:discarded"));
        Assert.Null(new CommandValues(lookup, At(0), "tswap", windows: false).BurnedAdvice("t"));
        Assert.Equal("'sudo tswap conflicts --clear t'", ConflictDisplay.Elevated("conflicts --clear t", windows: false));
        Assert.Equal("'tswap conflicts --clear t' (from an elevated command prompt)", ConflictDisplay.Elevated("conflicts --clear t", windows: true));
        Assert.Equal("'sudo tswap conflicts --clear t'", ElevatedCommand.Quoted("tswap", "conflicts --clear t", windows: false));
        Assert.Equal("'tswap conflicts --clear t' (from an elevated command prompt)", ElevatedCommand.Quoted("tswap", "conflicts --clear t", windows: true));
    }

    /// <summary>A burns its value before the sync, so the entry is burned.</summary>
    private void BurnedConflict(string name, string a, string reason = "seen")
    {
        _f.SetNow(A, T0);
        A.Ok("v0-marker", "ingest", name);
        A.Ok("", "burn", name, "test");
        var before = File.ReadAllBytes(_f.Path(name));
        _f.SetNow(A, T0.AddSeconds(16));
        A.Ok(a, "ingest", "--rotate", name);
        _f.SetNow(A, T0.AddSeconds(17));
        A.Ok("", "burn", name, reason);
        var aBytes = File.ReadAllBytes(_f.Path(name));
        File.WriteAllBytes(_f.Path(name), before);
        _f.SetNow(B, T0.AddSeconds(20));
        B.Ok("from-b", "ingest", "--rotate", name);
        File.WriteAllBytes(_f.Path(name) + Copy, aBytes);
        _f.SetAll(T0.AddMinutes(1));
    }

    [Fact]
    public void ABurnedDiscardedOtpauthValue_RunAndApply_EndWithTheClearAdvice()
    {
        BurnedConflict("t", Sha1Uri);
        _f.FoldOnB("t");
        Assert.NotNull(_f.LineageOf("t").Discarded.Single().Burn);
        _f.CommandTime = At(1111111111.5);
        var file = A.PathOf("f.yaml");
        File.WriteAllText(file, "code: \"\"  # tswap: t:discarded\n");

        var run = _f.Run(A, "tool", "{{t:discarded}}");
        var apply = A.Run("", "apply", file);

        var advice = $"it is a value a merge set aside: once nothing uses it, the user drops it with {Unix(Windows, "conflicts --clear t")}";
        Assert.True(run.Exit == 0, run.Err);
        Assert.Contains($"Warning: 't:discarded' is a burned value — using it anyway; {advice}.", run.Err);
        Assert.DoesNotContain("ingest --rotate", run.Err);
        Assert.DoesNotContain("rotate it after use", run.Err);
        Assert.True(apply.Exit == 0, apply.Err);
        Assert.Contains($"Warning: Secret 't:discarded' is burned (line 1) — applying anyway; {advice}", apply.Err);
        Assert.DoesNotContain("ingest --rotate", apply.Err);
        Assert.Contains("code: \"050471\"", apply.Out);
    }

    /// <summary>
    /// Whole-feature review r1 (GLM Minor): a burn marks a version; an entry holding the same value as the burned current
    /// version (silent, "same value as the current value") is burned too, for the token's warning and in the listing.
    /// </summary>
    [Fact]
    public void AnEntryHoldingTheSameValueAsABurnedCurrentVersion_WarnsAsBurned_AndIsListedBurned()
    {
        _f.Conflict("x", a: "same-marker", b: "same-marker");
        _f.FoldOnB("x");
        var entry = _f.LineageOf("x").Discarded.Single();
        Assert.Null(entry.Burn);
        A.Ok("", "burn", "x", "seen");

        var run = _f.Run(A, "tool", "{{x:discarded}}");
        var listing = A.Run("", "conflicts", "x");
        var json = A.Run("", "conflicts", "x", "--json");

        Assert.True(run.Exit == 0, run.Err);
        Assert.Contains("Warning: 'x:discarded' is a burned value", run.Err);
        Assert.Contains($"stamp {entry.Version} [BURNED ", listing.Out);
        Assert.Contains(": seen] (same value as the current value)", listing.Out);
        using var doc = System.Text.Json.JsonDocument.Parse(json.Out);
        var discarded = doc.RootElement.GetProperty("conflicts")[0].GetProperty("discarded")[0];
        Assert.True(discarded.GetProperty("burned").GetBoolean());
        Assert.Equal("seen", discarded.GetProperty("burn").GetProperty("reason").GetString());
    }

    [Fact]
    public void ABurnedDiscardedPlainValue_EndsWithTheClearAdvice()
    {
        BurnedConflict("x", "from-a");
        _f.FoldOnB("x");

        var run = _f.Run(A, "tool", "{{x:discarded}}");

        Assert.True(run.Exit == 0, run.Err);
        Assert.Contains(
            $"Warning: 'x:discarded' is a burned value — using it anyway; it is a value a merge set aside: once nothing uses it, the user " +
            $"drops it with {Unix(Windows, "conflicts --clear x")}.", run.Err);
    }

    // ── newer-format lineage ────────────────────────────────────────────────────────

    [Fact]
    public void ANewerFormatCopy_BesideAnEntry_TheTokenRefusesWithTheNewerText_AndCheckIsMissing()
    {
        _f.Conflict();
        _f.FoldOnB();
        // A copy with the smaller write stamp carrying a newer build's 0x0103 (format byte 2).
        var record = _f.Record(X);
        var newer = record with
        {
            Write = new Stamp(record.Write.Hlc with { PhysicalMs = record.Write.Hlc.PhysicalMs - 1 }, record.Write.Origin),
            Extensions = [.. record.Extensions.Where(e => e.Type != ValueLineageCodec.Type), new RecordExtension(ValueLineageCodec.Type, [2, 1, 2, 3])],
        };
        Older032.Plant(A, _f.Key, newer, Copy);
        var file = A.PathOf("f.yaml");
        File.WriteAllText(file, "k: \"\"  # tswap: x:discarded\n".Replace("x:", X + ":"));

        var run = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");
        var check = A.Run("", "check", file, "--json");

        Assert.Equal(1, run.Exit);
        Assert.Contains(
            $"'{{{{{X}:discarded}}}}': the record of '{X}' carries value lineage written by a newer tswap, so this one can't read the " +
            "values a merge set aside for it. Upgrade tswap.", run.Err);
        Assert.Equal(1, Count(run.Err, "carries value lineage written by a newer tswap; this one keeps it"));
        Assert.Equal(0, _f.Pty.Starts);
        // Code review t5r1 (GLM I-1): the marker's own status, not the report's count key.
        Assert.Equal(1, check.Exit);
        using var doc = System.Text.Json.JsonDocument.Parse(check.Out);
        Assert.Equal("missing", doc.RootElement.GetProperty("results")[0].GetProperty("status").GetString());
        Assert.Equal(0, doc.RootElement.GetProperty("ok").GetInt32());
    }

    private static int Count(string text, string part) => text.Split(part).Length - 1;

    // ── check and apply ─────────────────────────────────────────────────────────────

    private (int Exit, string Out, string Err) Check(string name)
    {
        var file = A.PathOf("check.yaml");
        File.WriteAllText(file, $"k: \"\"  # tswap: {name}:discarded\n");
        return _f.Cli(A, "", "check", file);
    }

    [Fact]
    public void Check_ADiscardedMarker_MissingWithoutAnEntry_OkWithOne_BurnedWithABurnedOne_OkWithTwo_MissingOnATombstone()
    {
        A.Ok("plain-marker", "ingest", "none");
        _f.Conflict("one");
        BurnedConflict("burned", "from-a");
        DeletedWhileRotated("gone");
        _f.FoldOnB("one");
        _f.FoldOnB("burned");
        A.Ok("", "vault", "reindex"); // folds the tombstone's copy

        Assert.Contains("✗ none:discarded (line 1) — NOT FOUND", Check("none").Out);
        Assert.Empty(_f.Values);
        Assert.Contains("✓ one:discarded (line 1)", Check("one").Out);
        Assert.Empty(_f.Values);
        Assert.Contains("⚠ burned:discarded (line 1) — BURNED", Check("burned").Out);
        Assert.Empty(_f.Values);
        Assert.Contains("✗ gone:discarded (line 1) — NOT FOUND", Check("gone").Out);
        Assert.Empty(_f.Values);
    }

    [Fact]
    public void Check_ADiscardedMarker_WithTwoEntries_IsOk()
    {
        ThreeWay();
        Assert.Equal(2, _f.LineageOf("x").Discarded.Count);

        var result = Check("x");

        Assert.Contains("✓ x:discarded (line 1)", result.Out);
        Assert.Empty(_f.Values);
    }

    [Fact]
    public void SudoApply_ADiscardedMarker_OnATombstoneWithAnEntry_IsNotFound_NothingDecrypted()
    {
        DeletedWhileRotated();
        A.Ok("", "vault", "reindex");
        var file = A.PathOf("f.yaml");
        File.WriteAllText(file, $"k: \"\"  # tswap: {X}:discarded\n");
        var before = File.ReadAllText(file);

        var (exit, _, err) = _f.Cli(A, "", "apply", file);

        Assert.Equal(1, exit);
        Assert.Contains($"Secret '{X}' not found (line 1)", err);
        Assert.Equal(before, File.ReadAllText(file));
        Assert.Empty(_f.Values);
    }

    // ── a set-less entry ────────────────────────────────────────────────────────────

    [Fact]
    public void Run_OfASetLessEntry_MasksIt_AndTheSetIsStoredAtTheNextValueWrite()
    {
        _f.Conflict(a: "entry value 1");
        _f.FoldOnB();
        var record = _f.Record(X);
        var lineage = ValueLineageCodec.Read(record.Extensions).Lineage!;
        Older032.Plant(A, _f.Key, record with
        {
            Extensions = ValueLineageCodec.With(record.Extensions,
                lineage with { Discarded = [lineage.Discarded.Single() with { Fingerprints = null }] }),
        });
        // The value with its whitespace stripped is a fingerprint variant only the computed set masks.
        _f.Pty.Child = _ => "got entryvalue1\n";

        var (exit, _, err) = _f.Run(A, "test", $"{{{{{X}:discarded}}}}");

        Assert.True(exit == 0, err);
        Assert.Equal($"got [REDACTED: {X}:discarded]\n", _f.Pty.Output.ToString());
        Assert.Null(_f.LineageOf(X).Discarded.Single().Fingerprints);
        _f.SetNow(A, T0.AddMinutes(5));
        A.Ok("from-a-2", "ingest", "--rotate", X);
        Assert.NotNull(_f.LineageOf(X).Discarded.Single().Fingerprints);
    }
}
