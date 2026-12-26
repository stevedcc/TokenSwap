using System.Text;
using System.Text.Json;
using SecretLocator.Yaml;

namespace SecretLocator;

/// <summary>
/// Brief T72 (#171), D4 and D5: every scalar of a JSON or JSONC file (property names included) with its exact byte
/// span, line, column and key path, and its comments. Each Utf8JsonReader call has its own catch; the readers never
/// throw for anything in the input and keep no exception or message (a JsonException's message can hold the rest of the
/// input).
/// </summary>
public static class JsonScalarReader
{
    /// <summary>Test seam: when set, it is invoked inside the walk, once per token (a fault there is internal-error).</summary>
    internal static Action? WalkFaultForTests;

    private static readonly JsonReaderOptions Options = new()
    {
        CommentHandling = JsonCommentHandling.Allow,
        AllowTrailingCommas = true,
        MaxDepth = 128,
    };

    public static ReadResult Read(ReadOnlySpan<byte> bytes)
    {
        try
        {
            var bom = bytes.StartsWith("\uFEFF"u8) ? 3 : 0;
            return Walk(bytes[bom..], bom);
        }
        catch (Exception)
        {
            return ReadResult.Failed(FailureReasons.InternalError);
        }
    }

    /// <summary>
    /// Line and UTF-16 column of byte offsets, advanced incrementally over the bytes between tokens only, so the whole
    /// read is linear. Lines are counted on LF; columns count UTF-16 code units with a replacing decoder, so counting
    /// can't throw.
    /// </summary>
    private ref struct Position(ReadOnlySpan<byte> bytes)
    {
        private readonly ReadOnlySpan<byte> bytes = bytes;
        private int counted;
        public int Line = 1;
        public int LineStart;
        public long Units;

        public void AdvanceTo(int to)
        {
            to = Math.Min(to, bytes.Length);
            while (counted < to)
            {
                var lf = bytes[counted..to].IndexOf((byte)'\n');
                if (lf < 0)
                {
                    Units += Encoding.UTF8.GetCharCount(bytes[counted..to]);
                    counted = to;
                    return;
                }
                counted += lf + 1;
                Line++;
                LineStart = counted;
                Units = 0;
            }
        }

        /// <summary>Advances to the start of <paramref name="line"/>; false when the input has fewer lines.</summary>
        public bool AdvanceToLine(int line)
        {
            while (Line < line)
            {
                var lf = bytes[counted..].IndexOf((byte)'\n');
                if (lf < 0) return false;
                AdvanceTo(counted + lf + 1);
            }
            return Line == line;
        }

        public int Column => checked((int)Units + 1);
    }

    private sealed class Builder
    {
        public int Start, End, Line, Column;
        public required KeyPath Path;
        public bool IsKey, DuplicateKey;
        public string? Value, PairName;
        public JsonTokenType Type;

        public ScannedScalar Build() => new(Start, End, Line, Column, 1, Path, IsKey, Value, false, null, null, null,
            ScalarPosition.Json, DuplicateKey, PairName, Type);
    }

    private sealed class Frame
    {
        public bool IsObject;
        public required KeyPath Path;
        public int NextIndex;
        public KeySegment PendingKey;
        public string? PendingKeyText;
        public List<(string? Key, Builder? Value)>? Entries;
    }

    private static ReadResult Walk(ReadOnlySpan<byte> bytes, int offset)
    {
        var position = new Position(bytes);
        Utf8JsonReader reader;
        try
        {
            reader = new Utf8JsonReader(bytes, Options);
        }
        catch (Exception)
        {
            return ReadResult.Failed(FailureReasons.ParseError);
        }

        var scalars = new List<Builder>();
        var comments = new List<ScannedComment>();
        var frames = new Stack<Frame>();
        var bound = 8L * bytes.Length + 64;
        var tokens = 0L;
        while (true)
        {
            bool read;
            try
            {
                read = reader.Read();
            }
            catch (JsonException ex)
            {
                return JsonFailure(ex, ref position);
            }
            catch (Exception)
            {
                return ReadResult.Failed(FailureReasons.ParseError);
            }
            if (!read) break;
            if (++tokens > bound) return ReadResult.Failed(FailureReasons.ParseError);

            var type = reader.TokenType;
            var start = checked((int)reader.TokenStartIndex);
            var consumed = checked((int)reader.BytesConsumed);
            try
            {
                WalkFaultForTests?.Invoke();
                position.AdvanceTo(start);
                var (line, column) = (position.Line, position.Column);
                switch (type)
                {
                    case JsonTokenType.Comment:
                    {
                        string text;
                        int length;
                        try
                        {
                            text = reader.GetComment();
                        }
                        catch (Exception)
                        {
                            return ReadResult.Failed(FailureReasons.ParseError);
                        }
                        try
                        {
                            length = reader.ValueSpan.Length;
                        }
                        catch (Exception)
                        {
                            return ReadResult.Failed(FailureReasons.ParseError);
                        }
                        var isLine = start + 1 < bytes.Length && bytes[start + 1] == (byte)'/';
                        var end = isLine ? start + 2 + length : consumed;
                        comments.Add(new ScannedComment(checked(start + offset), checked(end + offset), line, column, text));
                        break;
                    }
                    case JsonTokenType.StartObject or JsonTokenType.StartArray:
                    {
                        if (frames.Count + 1 > YamlSource.MaxDepth)
                            return ReadResult.Failed(FailureReasons.TooDeep, line, column);
                        var path = PlaceValue(frames, null);
                        frames.Push(new Frame { IsObject = type == JsonTokenType.StartObject, Path = path,
                            Entries = type == JsonTokenType.StartObject ? [] : null });
                        break;
                    }
                    case JsonTokenType.EndObject or JsonTokenType.EndArray:
                    {
                        var closed = frames.Pop();
                        if (closed.Entries is not null) FinishObject(closed.Entries);
                        break;
                    }
                    case JsonTokenType.PropertyName:
                    {
                        var name = TryGetString(ref reader);
                        var frame = frames.Peek();
                        scalars.Add(new Builder
                        {
                            Start = checked(start + offset), End = checked(consumed + offset), Line = line, Column = column,
                            Path = frame.Path, IsKey = true, Value = name, Type = type,
                        });
                        frame.PendingKey = name is null ? new KeySegment(null, null, Undecodable: true) : new KeySegment(name, null);
                        frame.PendingKeyText = name;
                        break;
                    }
                    default:
                    {
                        string? value;
                        if (type == JsonTokenType.String) value = TryGetString(ref reader);
                        else
                        {
                            try
                            {
                                value = Encoding.ASCII.GetString(reader.ValueSpan);
                            }
                            catch (Exception)
                            {
                                return ReadResult.Failed(FailureReasons.ParseError);
                            }
                        }
                        var builder = new Builder
                        {
                            Start = checked(start + offset), End = checked(consumed + offset), Line = line, Column = column,
                            Path = KeyPath.Root, Value = value, Type = type,
                        };
                        builder.Path = PlaceValue(frames, builder);
                        scalars.Add(builder);
                        break;
                    }
                }
            }
            catch (Exception)
            {
                return ReadResult.Failed(FailureReasons.InternalError);
            }
        }

        return new ReadResult(scalars.OrderBy(b => b.Start).Select(b => b.Build()).ToList(), comments.OrderBy(c => c.Start).ToList(), null);
    }

    /// <summary>GetString in its own catch: any exception (a lone surrogate escape, invalid UTF-8) is an undecodable string.</summary>
    private static string? TryGetString(ref Utf8JsonReader reader)
    {
        try
        {
            return reader.GetString();
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The path of a value arriving now, recording it in its object's entries.</summary>
    private static KeyPath PlaceValue(Stack<Frame> frames, Builder? value)
    {
        if (frames.Count == 0) return KeyPath.Root;
        var top = frames.Peek();
        if (!top.IsObject) return top.Path.Append(new KeySegment(null, top.NextIndex++));
        top.Entries!.Add((top.PendingKeyText, value));
        return top.Path.Append(top.PendingKey);
    }

    private static ReadResult JsonFailure(JsonException ex, ref Position position)
    {
        if (ex.LineNumber is not { } line || ex.BytePositionInLine is not { } inLine) return ReadResult.Failed(FailureReasons.ParseError);
        var target = checked((int)line + 1);
        if (!position.AdvanceToLine(target)) return ReadResult.Failed(FailureReasons.ParseError);
        position.AdvanceTo(checked(position.LineStart + (int)inLine));
        return ReadResult.Failed(FailureReasons.ParseError, target, position.Column);
    }

    /// <summary>Duplicate names (ordinal, decodable only) flag their value scalars; a `value` member gets its first `name`/`key` sibling's value.</summary>
    private static void FinishObject(List<(string? Key, Builder? Value)> entries)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var (key, _) in entries)
            if (key is not null) counts[key] = counts.GetValueOrDefault(key) + 1;

        string? pairName = null;
        var hasPair = false;
        foreach (var (key, value) in entries)
        {
            if (key is null || value is null) continue;
            if (key.Equals("name", StringComparison.OrdinalIgnoreCase) || key.Equals("key", StringComparison.OrdinalIgnoreCase))
            {
                pairName = string.IsNullOrEmpty(value.Value) ? null : value.Value;
                hasPair = true;
                break;
            }
        }

        foreach (var (key, value) in entries)
        {
            if (key is null || value is null) continue;
            if (counts[key] > 1) value.DuplicateKey = true;
            if (hasPair && key.Equals("value", StringComparison.OrdinalIgnoreCase)) value.PairName = pairName;
        }
    }
}
