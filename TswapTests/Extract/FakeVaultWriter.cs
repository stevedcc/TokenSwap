using TswapCli;
using TswapCore;
using TswapCore.Fields;
using TswapCore.Keyring;

namespace TswapTests.Extract;

/// <summary>
/// Brief B3a (#171), D9: an <see cref="IExtractVaultWriter"/> around the real one, each call able to throw (or to run
/// something first), so a test forces staging, commit and dispose failures. Counts the calls it saw.
/// </summary>
internal sealed class FakeVaultWriter(IExtractVaultWriter inner) : IExtractVaultWriter
{
    public Func<Exception>? OnSetValue { get; init; }
    public Func<Exception>? OnCommit { get; init; }
    public Action? AfterCommit { get; init; }
    public Func<Exception>? OnDispose { get; init; }
    public Action<IExtractVaultWriter>? BeforeCommit { get; init; }
    public int SetValues { get; private set; }

    public SecretInfo? Find(string name) => inner.Find(name);

    public RecordMetadata? Record(string name) => inner.Record(name);

    public FieldSet? Fields(string name) => inner.Fields(name);

    public void SetValue(string name, string value, DateTime created, IReadOnlyList<FieldEdit> fields, FieldWho who)
    {
        SetValues++;
        if (OnSetValue?.Invoke() is { } ex)
            throw ex;
        inner.SetValue(name, value, created, fields, who);
    }

    public void SetFields(string name, IReadOnlyList<FieldEdit> edits, FieldWho who) => inner.SetFields(name, edits, who);

    public void Commit()
    {
        BeforeCommit?.Invoke(inner);
        if (OnCommit?.Invoke() is { } ex)
            throw ex;
        inner.Commit();
        AfterCommit?.Invoke();
    }

    public void Dispose()
    {
        inner.Dispose();
        if (OnDispose?.Invoke() is { } ex)
            throw ex;
    }

    /// <summary>Wraps the run's writer with <paramref name="make"/> for the length of the returned scope.</summary>
    public static IDisposable Arm(Func<IExtractVaultWriter, IExtractVaultWriter> make)
    {
        ExtractWrite.WriterForTests = make;
        return new Scope(() => ExtractWrite.WriterForTests = null);
    }

    private sealed class Scope(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }
}
