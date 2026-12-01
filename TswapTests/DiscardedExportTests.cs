using TswapCli;
using TswapCli.Commands;
using TswapCore;
using TswapCore.Keyring;
using Xunit;
using static TswapTests.DiscardedFleet;

namespace TswapTests;

/// <summary>
/// Brief T60 (#312), Task 5: <c>export</c> names the secrets holding values a merge set aside (counted from metadata,
/// tombstones and format 2 neighbours included, no value decrypted), and the other commands keep what they decrypt.
/// </summary>
public sealed class DiscardedExportTests : IDisposable
{
    private readonly DiscardedFleet _f = new();

    public void Dispose() => _f.Dispose();

    private FleetMachine A => _f.A;
    private FleetMachine B => _f.B;

    private static string Warning(params string[] names) => names.Length == 1
        ? $"Warning: 1 secret has a value a merge set aside ({names[0]}); this export doesn't include it, nor the record's lineage of " +
          "dropped values, so after an import a value dropped earlier can come back from a stale copy. Restore or clear it first if it matters."
        : $"Warning: {names.Length} secrets have values a merge set aside ({string.Join(", ", names)}); this export doesn't include them, " +
          "nor the record's lineage of dropped values, so after an import a value dropped earlier can come back from a stale copy. " +
          "Restore or clear them first if they matter.";

    private (int Exit, string Out, string Err) Export(string file) => _f.Cli(A, "pass\npass\n", "export", file);

    private void Folded(string name)
    {
        _f.Conflict(name);
        _f.FoldOnB(name);
    }

    [Fact]
    public void Export_WithAnOpenEntry_NamesTheSecret_DecryptingNoEntry_AndTheImportHasNoEntry()
    {
        Folded("x");
        var entry = _f.LineageOf("x").Discarded.Single();
        var file = A.PathOf("backup.json");

        var (exit, _, err) = Export(file);

        Assert.True(exit == 0, err);
        Assert.Contains(Warning("x"), err);
        Assert.DoesNotContain(_f.Values, v => v.Version.Equals(entry.Version));
        using var fresh = new FleetMachine("import-target", SimulatedYubiKeyService.WithKeys(RecordVaultTestSupport.SerialA));
        RecordVaultTestSupport.InitRecordVault(fresh);
        fresh.Ok("pass\n", "import", file);
        Assert.Equal("from-b", fresh.Get("x"));
        Assert.DoesNotContain("x", fresh.Run("", "conflicts").Out);
    }

    [Fact]
    public void Export_WithATombstoneAndALiveSecretHoldingEntries_NamesBoth_TheDeletedOneSo()
    {
        Folded("a");
        _f.Conflict("x");
        var aBytes = File.ReadAllBytes(_f.Path("x") + Copy);
        File.Delete(_f.Path("x") + Copy);
        _f.SetNow(B, T0.AddMinutes(2));
        B.Ok("", "delete", "x");
        File.WriteAllBytes(_f.Path("x") + Copy, aBytes);
        B.Ok("", "vault", "reindex");

        var (exit, _, err) = Export(A.PathOf("backup.json"));

        Assert.True(exit == 0, err);
        Assert.Contains(Warning("a", "x (deleted)"), err);
        Assert.DoesNotContain(_f.Values, v => _f.LineageOf("a").Discarded.Any(e => e.Version.Equals(v.Version)));
    }

    [Fact]
    public void Export_OfFormatTwoNeighbours_NamesEach_DecryptingNoValue_NamesStillCountsThemNotFingerprinted()
    {
        Folded("y");
        Folded("z");
        // y: the main file holds an entry; a format 2 conflicted copy beside it.
        var y = _f.Record("y");
        File.WriteAllBytes(_f.Path("y") + Copy, SecretRecordCodec.Encode(y with { Extensions = [], Sealed = null }, _f.Key, 2));
        // z: the main file is format 2; a format 3 copy holds an entry.
        var z = _f.Record("z");
        File.WriteAllBytes(_f.Path("z") + Copy, File.ReadAllBytes(_f.Path("z")));
        File.WriteAllBytes(_f.Path("z"), SecretRecordCodec.Encode(z with { Extensions = [], Sealed = null }, _f.Key, 2));

        var (exit, _, err) = Export(A.PathOf("backup.json"));

        Assert.True(exit == 0, err);
        Assert.Contains(Warning("y", "z"), err);
        var entries = _f.LineageOf("y").Discarded.Concat(ValueLineageCodec.Read(z.Extensions).Lineage!.Discarded).ToList();
        Assert.DoesNotContain(_f.Values, v => entries.Any(e => e.Version.Equals(v.Version)));
        Assert.Equal(2, new RecordVaultStore(A.Dir).LoadMetadata(_f.Key, TextWriter.Null).NotFingerprinted);
    }

    [Fact]
    public void Run_Redact_Check_UnderSkip_ReadNoNewMetadataOfAFormatTwoNeighbour()
    {
        Folded("y");
        var y = _f.Record("y");
        File.WriteAllBytes(_f.Path("y") + Copy, SecretRecordCodec.Encode(y with { Extensions = [], Sealed = null }, _f.Key, 2));
        A.Ok("plain-marker", "ingest", "other");
        var file = A.PathOf("f.yaml");
        File.WriteAllText(file, "k: \"\"  # tswap: other\n");
        A.Sudo = false;

        _f.Run(A, "tool", "{{other}}");
        // Code review t5r1 (MiMo Minor 6): a positive control, the loads did read metadata.
        Assert.Contains(_f.FileOf("other"), _f.RecordsDecrypted);
        Assert.DoesNotContain(_f.FileOf("y"), _f.RecordsDecrypted);
        foreach (var args in new[] { new[] { "redact", file }, ["check", file] })
        {
            _f.Cli(A, "", args);
            Assert.Contains(_f.FileOf("other"), _f.RecordsDecrypted);
            Assert.DoesNotContain(_f.FileOf("y"), _f.RecordsDecrypted);
        }
    }

    [Fact]
    public void Export_WithAConflictedCopyAndAYearAheadStamp_PrintsEachNoteAndTheYearAheadWarningOnce()
    {
        A.Ok("plain-marker", "ingest", "n");
        var record = _f.Record("n");
        // A copy that loses nothing (an older write of the same version): its note prints.
        var older = new Stamp(new Hlc(record.Write.Hlc.PhysicalMs - 1, 0), record.Write.Origin);
        Older032.Plant(A, _f.Key, record with { Write = older }, Copy);
        var ahead = new Stamp(new Hlc(T0.AddYears(2).ToUnixTimeMilliseconds(), 0), record.Write.Origin);
        A.Ok("other-marker", "ingest", "far");
        var far = _f.Record("far");
        Older032.Plant(A, _f.Key, far with { Write = ahead });

        var (exit, _, err) = Export(A.PathOf("backup.json"));

        Assert.True(exit == 0, err);
        Assert.Equal(1, err.Split("Note: record ").Length - 1);
        Assert.Equal(1, err.Split("more than a year ahead").Length - 1);
    }

    [Fact]
    public void ConflictWarningLines_NoneOneOrTheOther_OrBoth()
    {
        const string unreadable = "Warning: record abc couldn't be read without its values, so this export can't tell whether it holds a value a merge set aside.";

        Assert.Empty(ExportCommand.ConflictWarningLines([], []));
        Assert.Equal([Warning("a", "x (deleted)")], ExportCommand.ConflictWarningLines(["a", "x (deleted)"], []));
        Assert.Equal([unreadable], ExportCommand.ConflictWarningLines([], ["abc"]));
        Assert.Equal([Warning("a"), unreadable], ExportCommand.ConflictWarningLines(["a"], ["abc"]));
    }

    [Fact]
    public void Delete_OfARecordWithAnEntry_PrintsTheDroppedLine_AndNoPerSecretWarning()
    {
        Folded("x");

        var (exit, stdout, stderr) = A.Run("", "delete", "x");

        Assert.True(exit == 0, stderr);
        Assert.Contains("It also dropped 1 value set aside by a merge; it can no longer be restored.", stdout);
        Assert.DoesNotContain("⚠", stderr);
    }

    [Fact]
    public void Delete_PastSixtyFourRetirements_PrintsTheCapForm()
    {
        Folded("x");
        var entry = _f.LineageOf("x").Discarded.Single();
        var origin = Convert.FromBase64String(B.Config.OriginId!);
        var retired = Enumerable.Range(1, 64).Select(i => new Stamp(new Hlc(entry.Version.Hlc.PhysicalMs - 1000 - i, 0), origin)).Order().ToList();
        var record = _f.Record("x");
        var lineage = ValueLineageCodec.Read(record.Extensions).Lineage!;
        Older032.Plant(A, _f.Key, record with { Extensions = ValueLineageCodec.With(record.Extensions, lineage with { Retired = retired }) });

        var (exit, stdout, stderr) = A.Run("", "delete", "x");

        Assert.True(exit == 0, stderr);
        Assert.Contains(
            "It also dropped 1 value set aside by a merge. This record keeps only its last 64 drops, so a stale copy still holding an " +
            "older one can bring it back, shown as open; the others can no longer be restored.", stdout);
    }

    [Fact]
    public void Get_GivesTheCurrentValue_Unchanged()
    {
        Folded("x");

        Assert.Equal("from-b", A.Get("x"));
    }

    [Fact]
    public void Rotate_OnARecordWithEntries_DecryptsOnlyTheCurrentValue()
    {
        Folded("x");
        A.Ok("", "burn", "x", "seen");
        var current = _f.Record("x").Version;

        var (exit, _, err) = _f.Cli(A, "", "rotate", "x");

        Assert.True(exit == 0, err);
        Assert.Equal(current, Assert.Single(_f.Values).Version);
    }

    [Fact]
    public void VaultMergeAndAFullLoad_OfARecordWithEntries_DecryptNoEntry()
    {
        Folded("x");
        var entry = _f.LineageOf("x").Discarded.Single();
        using var other = new FleetMachine("discarded-other", SimulatedYubiKeyService.WithKeys(RecordVaultTestSupport.SerialA))
        {
            Clock = () => T0.AddMinutes(5),
        };
        A.CopyVaultTo(other);
        // Code review t5r1 (GLM Minor 5): the other copy differs (a rotation there), so the merge folds the record.
        other.Ok("other-folder-marker", "ingest", "--rotate", "x");

        var merge = _f.Cli(A, "", "vault", "merge", other.VaultDir!);
        Assert.True(merge.Exit == 0, merge.Err);
        Assert.Equal("other-folder-marker", A.Get("x"));
        Assert.DoesNotContain(_f.Values, v => v.Version.Equals(entry.Version));
        var list = _f.Cli(A, "", "list");
        Assert.True(list.Exit == 0, list.Err);
        Assert.Contains(_f.FileOf("x"), _f.RecordsDecrypted);
        Assert.DoesNotContain(_f.Values, v => v.Version.Equals(entry.Version));
    }
}
