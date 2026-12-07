using System.Text;
using TswapCore.Keyring;

namespace TswapCli;

/// <summary>
/// Brief B6 (D8a): the vault's lines during <c>check --plaintext</c>, held until the matcher exists, so a line naming a
/// secret whose name is a stored value is never printed unredacted. Each written line is one item (text written with
/// embedded line breaks becomes one item per line); <see cref="Hold"/> keeps a conflict callback as an item in the same
/// order. Nothing here is printed: the command flushes or withholds the items.
/// </summary>
internal sealed class HeldOutput : TextWriter
{
    /// <summary>One held item: a line of text, or a record a merge set a value aside in.</summary>
    internal sealed record Item(string? Text, RecordMetadata? Record);

    private readonly List<Item> _items = [];
    private readonly StringBuilder _line = new();

    public override Encoding Encoding => Encoding.UTF8;

    /// <summary>Text items and conflict callbacks together, a line still being written included.</summary>
    public int Count => _items.Count + (_line.Length > 0 ? 1 : 0);

    /// <summary>The items in order, a line still being written last.</summary>
    public IReadOnlyList<Item> Items => _line.Length > 0 ? [.. _items, new Item(_line.ToString(), null)] : _items;

    public override void Write(char value)
    {
        if (value != '\n')
        {
            _line.Append(value);
            return;
        }
        // CRLF (Environment.NewLine on Windows) ends a line as LF does.
        if (_line.Length > 0 && _line[^1] == '\r')
            _line.Length--;
        _items.Add(new Item(_line.ToString(), null));
        _line.Clear();
    }

    public override void Write(string? value)
    {
        foreach (var c in value ?? "")
            Write(c);
    }

    /// <summary>A conflict callback (<see cref="RecordVaultStore.ConflictCreated"/>), kept in order with the lines.</summary>
    public void Hold(RecordMetadata record)
    {
        if (_line.Length > 0)
        {
            _items.Add(new Item(_line.ToString(), null));
            _line.Clear();
        }
        _items.Add(new Item(null, record));
    }
}
