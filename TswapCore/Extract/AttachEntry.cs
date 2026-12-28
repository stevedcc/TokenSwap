using System.Text;
using System.Text.Json;
using SecretLocator;

namespace TswapCore.Extract;

/// <summary>
/// Brief T72b (#171), D9: one <c>attach_settings</c> entry, the one parser and printer of the design's grammar. An entry
/// holds exactly <c>id</c> (16 hex), <c>location</c> (<c>&lt;file&gt;#&lt;key part&gt;</c>) and <c>value_mac</c> (64 hex);
/// <see cref="ToString"/> prints the id only, never the MAC or the location.
/// </summary>
public sealed record AttachEntry(string Id, string Location, string ValueMac)
{
    public const string NotAnObject = "isn't an object";
    public const string WrongMembers = "must hold exactly id, location and value_mac";
    public const string MalformedId = "has a malformed id";
    public const string MalformedMac = "has a malformed value_mac";
    public const string BadLocationText = "has a location over 512 characters or outside printable ASCII";
    public const string NoHash = "has a location without '#'";
    public const string BadFile = "has a location whose file isn't an absolute path without empty, '.' or '..' segments";
    public const string BadKeyPart = "has a malformed key path, document or ordinal";

    /// <summary>The location's file (before the first <c>#</c>).</summary>
    public string File => Location[..Location.IndexOf('#')];

    /// <summary>The location's key part (after the first <c>#</c>).</summary>
    public string KeyPart => Location[(Location.IndexOf('#') + 1)..];

    public override string ToString() => $"AttachEntry({Id})";

    /// <summary>Parses one JSON element: the entry, or one reason (the first that applies, in D9's order).</summary>
    public static (AttachEntry? Entry, string? Reason) Parse(JsonElement element)
    {
        if (element.ValueKind is not JsonValueKind.Object)
            return (null, NotAnObject);
        string? id = null, location = null, mac = null;
        var count = 0;
        foreach (var property in element.EnumerateObject())
        {
            count++;
            if (property.Value.ValueKind is not JsonValueKind.String)
                return (null, WrongMembers);
            switch (property.Name)
            {
                case "id" when id is null: id = property.Value.GetString(); break;
                case "location" when location is null: location = property.Value.GetString(); break;
                case "value_mac" when mac is null: mac = property.Value.GetString(); break;
                default: return (null, WrongMembers);
            }
        }
        if (count != 3 || id is null || location is null || mac is null)
            return (null, WrongMembers);
        if (!IsHex(id, 16))
            return (null, MalformedId);
        if (!IsHex(mac, 64))
            return (null, MalformedMac);
        var reason = LocationReason(location);
        return reason is null ? (new AttachEntry(id, location, mac), null) : (null, reason);
    }

    private static bool IsHex(string text, int length) => text.Length == length && text.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    /// <summary>
    /// The reason a location breaks D9's grammar, or null when it is well formed. An entry's file is a POSIX path (the
    /// operator rules file isn't supported on Windows); <paramref name="windows"/> (#593, for <c>--convert</c>) takes a
    /// Windows path instead, in <see cref="WindowsFile"/>'s form.
    /// </summary>
    public static string? LocationReason(string location, bool windows = false)
    {
        if (location.Length > 512 || location.Any(c => c is < ' ' or > '~'))
            return BadLocationText;
        var hash = location.IndexOf('#');
        if (hash < 0)
            return NoHash;
        var file = location[..hash];
        var root = windows ? WindowsRoot(file) : file.StartsWith('/') ? 1 : 0;
        if (root == 0 || file[root..].Split('/').Any(s => s is "" or "." or ".."))
            return BadFile;
        return ParseKeyPart(location[(hash + 1)..]) is null ? BadKeyPart : null;
    }

    /// <summary>#593: a Windows path as a location holds and prints it: with <c>/</c>, so <c>\</c> only ever escapes in the key part.</summary>
    public static string WindowsFile(string path) => path.Replace('\\', '/');

    /// <summary>The length of <c>C:/</c>, or of the <c>//</c> before a share's server, share and path; 0 for neither.</summary>
    private static int WindowsRoot(string file) =>
        file is [var drive, ':', '/', ..] && char.IsAsciiLetter(drive) ? 3
        : file.StartsWith("//", StringComparison.Ordinal) && file.Count(c => c == '/') >= 4 ? 2 : 0;

    /// <summary>One element of a key part: a key's unescaped text, or an index.</summary>
    public readonly record struct Element(string? Key, int? Index)
    {
        public override string ToString() => Key is not null ? "Element(key)" : $"Element(index {Index})";
    }

    /// <summary>A parsed key part: its elements, document and ordinal (1 when absent).</summary>
    public sealed record KeyPartValue(IReadOnlyList<Element> Elements, int Document, int Ordinal)
    {
        public override string ToString() => $"KeyPart({Elements.Count} elements, @{Document}, ~{Ordinal})";

        public bool SameAs(KeyPartValue other) =>
            Document == other.Document && Ordinal == other.Ordinal && Elements.SequenceEqual(other.Elements);
    }

    private const string Specials = "\\.#[]~@";

    /// <summary>
    /// <c>&lt;element&gt; *( "." &lt;key&gt; | &lt;index&gt; ) "@" &lt;document&gt; [ "~" &lt;ordinal&gt; ]</c>; null when malformed.
    /// </summary>
    public static KeyPartValue? ParseKeyPart(string part)
    {
        var elements = new List<Element>();
        var i = 0;
        bool first = true;
        while (true)
        {
            if (i < part.Length && part[i] == '[')
            {
                var close = part.IndexOf(']', i);
                if (close < 0 || ParseIndex(part[(i + 1)..close]) is not { } index)
                    return null;
                elements.Add(new Element(null, index));
                i = close + 1;
            }
            else
            {
                if (!first)
                {
                    if (i >= part.Length || part[i] != '.')
                        return null;
                    i++;
                }
                var key = new StringBuilder();
                while (i < part.Length && part[i] is not ('.' or '[' or '@'))
                {
                    var c = part[i];
                    if (c is < '!' or > '~' || c is '#' or ']' or '~')
                        return null;
                    if (c == '\\')
                    {
                        if (i + 1 >= part.Length || !Specials.Contains(part[i + 1]))
                            return null;
                        key.Append(part[i + 1]);
                        i += 2;
                        continue;
                    }
                    key.Append(c);
                    i++;
                }
                if (key.Length == 0)
                    return null;
                elements.Add(new Element(key.ToString(), null));
            }
            first = false;
            if (i < part.Length && part[i] == '@')
                break;
            if (i >= part.Length)
                return null;
            if (part[i] is not ('.' or '['))
                return null;
        }
        i++;
        var tilde = part.IndexOf('~', i);
        var documentText = tilde < 0 ? part[i..] : part[i..tilde];
        if (!IsNumber(documentText, 9) || documentText[0] == '0')
            return null;
        var ordinal = 1;
        if (tilde >= 0)
        {
            var ordinalText = part[(tilde + 1)..];
            if (!IsNumber(ordinalText, 9) || ordinalText[0] == '0' || ordinalText is "1")
                return null;
            ordinal = int.Parse(ordinalText, System.Globalization.CultureInfo.InvariantCulture);
        }
        return new KeyPartValue(elements, int.Parse(documentText, System.Globalization.CultureInfo.InvariantCulture), ordinal);
    }

    private static int? ParseIndex(string text)
    {
        if (text == "0")
            return 0;
        if (!IsNumber(text, 9) || text[0] == '0')
            return null;
        return int.Parse(text, System.Globalization.CultureInfo.InvariantCulture);
    }

    private static bool IsNumber(string text, int maxDigits) =>
        text.Length is > 0 && text.Length <= maxDigits && text.All(char.IsAsciiDigit);

    /// <summary>
    /// The printed form of a location key (a file's real path and a scalar's key path, document and duplicate), or null
    /// when the file holds <c>#</c> or a character outside <c>[ -~]</c>, or the key path holds a redacted,
    /// undecodable, complex, alias or empty segment, or a key with white space or outside <c>[!-~]</c>, or the printed
    /// form doesn't read back to the same file and key part. <paramref name="windows"/>: a Windows path, printed with <c>/</c>.
    /// </summary>
    public static string? Print(string realPath, KeyPath path, int document, int duplicate, Func<KeySegment, bool>? redacted = null, bool windows = false)
    {
        if (windows)
            realPath = WindowsFile(realPath);
        if (realPath.Any(c => c is '#' or < ' ' or > '~'))
            return null;
        var segments = path.Segments();
        if (segments.Count == 0)
            return null;
        var text = new StringBuilder();
        var elements = new List<Element>();
        for (var k = 0; k < segments.Count; k++)
        {
            var segment = segments[k];
            if (redacted?.Invoke(segment) == true)
                return null;
            if (segment.Index is { } index)
            {
                text.Append('[').Append(index.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(']');
                elements.Add(new Element(null, index));
                continue;
            }
            if (segment.Text is not { Length: > 0 } key || key.Any(c => c is < '!' or > '~'))
                return null;
            if (k > 0)
                text.Append('.');
            foreach (var c in key)
            {
                if (Specials.Contains(c))
                    text.Append('\\');
                text.Append(c);
            }
            elements.Add(new Element(key, null));
        }
        text.Append('@').Append(document.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (duplicate >= 2)
            text.Append('~').Append(duplicate.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var location = realPath + "#" + text;
        if (LocationReason(location, windows) is not null)
            return null;
        var back = ParseKeyPart(text.ToString());
        var expected = new KeyPartValue(elements, document, Math.Max(duplicate, 1));
        return back is not null && back.SameAs(expected) && location[..location.IndexOf('#')] == realPath ? location : null;
    }
}
