using System.Text.Json;
using SecretLocator;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief T72b (#171), Task 5: <see cref="AttachEntry"/>, the one parser and printer of the location grammar.</summary>
public class AttachEntryTests
{
    private const string File = "/srv/app/values.yaml";

    /// <summary>A key path built from a parsed key part.</summary>
    private static KeyPath PathOf(AttachEntry.KeyPartValue part)
    {
        var path = KeyPath.Root;
        foreach (var e in part.Elements)
            path = path.Append(e.Key is { } key ? new KeySegment(key, null) : new KeySegment(null, e.Index));
        return path;
    }

    [Theory]
    [InlineData("auth.token_url@1")]
    [InlineData("auth\\.token_url@1")]
    [InlineData("[0].password@1")]
    [InlineData("a\\@b\\~c\\\\@1~2")]
    [InlineData("x[10].y@12~10")]
    public void RoundTrip(string keyPart)
    {
        var part = AttachEntry.ParseKeyPart(keyPart);
        Assert.NotNull(part);
        Assert.Equal(File + "#" + keyPart, AttachEntry.Print(File, PathOf(part), part.Document, part.Ordinal));
    }

    [Fact]
    public void ADocumentKey_IsNotADocument()
    {
        var doc2 = AttachEntry.ParseKeyPart("doc2.token_url@1")!;
        var two = AttachEntry.ParseKeyPart("token_url@2")!;
        Assert.False(doc2.SameAs(two));
        Assert.NotEqual(AttachEntry.Print(File, PathOf(doc2), 1, 1), AttachEntry.Print(File, PathOf(two), 2, 1));
    }

    private static readonly string[] KeyPieces =
        ["a", "token_url", "#", "@", "~", ".", " ", "é", "12", "true", "null", "doc3", "\\", "[", "]", "x@", "y~", "z\\", "", "\t", "-"];

    private static readonly string[] FilePieces = ["/srv", "/a b", "/x#y", "/é", "/app", "/values.yaml", "/.hidden", "/c"];

    [Fact]
    public void Property_2000Locations()
    {
        var random = new Random(171);
        var printed = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var n = 0; n < 2000; n++)
        {
            var file = string.Concat(Enumerable.Range(0, random.Next(1, 4)).Select(_ => FilePieces[random.Next(FilePieces.Length)]));
            var path = KeyPath.Root;
            var printable = !file.Any(c => c is '#' or < ' ' or > '~');
            var count = random.Next(1, 5);
            var identity = new List<string>();
            for (var i = 0; i < count; i++)
            {
                if (random.Next(5) == 0)
                {
                    var index = random.Next(0, 12);
                    path = path.Append(new KeySegment(null, index));
                    identity.Add($"[{index}]");
                    continue;
                }
                var key = string.Concat(Enumerable.Range(0, random.Next(1, 3)).Select(_ => KeyPieces[random.Next(KeyPieces.Length)]));
                path = path.Append(new KeySegment(key, null));
                identity.Add("k:" + key);
                if (key.Length == 0 || key.Any(c => c is < '!' or > '~'))
                    printable = false;
            }
            var document = random.Next(1, 13);
            var duplicate = random.Next(1, 4);
            var location = AttachEntry.Print(file, path, document, duplicate);
            var label = $"case {n}";
            Assert.True((location is not null) == printable, $"{label}: printable {printable}, printed {location is not null}");
            if (location is null)
                continue;
            var entry = AttachEntry.LocationReason(location);
            Assert.True(entry is null, $"{label}: the printed location doesn't parse ({entry})");
            var hash = location.IndexOf('#');
            Assert.True(location[..hash] == file, $"{label}: the file doesn't read back");
            var back = AttachEntry.ParseKeyPart(location[(hash + 1)..])!;
            Assert.True(back.SameAs(new AttachEntry.KeyPartValue(
                path.Segments().Select(s => new AttachEntry.Element(s.Text, s.Index)).ToList(), document, duplicate)), $"{label}: the key part doesn't read back");
            var identityKey = file + "\0" + string.Join("\0", identity) + "\0" + document + "\0" + duplicate;
            if (printed.TryGetValue(location, out var other))
                Assert.True(other == identityKey, $"{label}: two distinct locations print alike");
            printed[location] = identityKey;
        }
        Assert.True(printed.Count > 200, $"only {printed.Count} printable locations");
    }

    [Fact]
    public void Print_IsNull_ForUnprintableSegments()
    {
        foreach (var segment in new[] { new KeySegment(null, null, Complex: true), new KeySegment(null, null, Alias: true),
                     new KeySegment(null, null, Undecodable: true), new KeySegment("", null), new KeySegment("a b", null) })
            Assert.Null(AttachEntry.Print(File, KeyPath.Root.Append(segment), 1, 1));
        Assert.Null(AttachEntry.Print(File, KeyPath.Root.Append(new KeySegment("a", null)), 1, 1, _ => true));
    }

    [Theory]
    [InlineData("/a#k", AttachEntry.BadKeyPart)]
    [InlineData("/a#k@0", AttachEntry.BadKeyPart)]
    [InlineData("/a#k@01", AttachEntry.BadKeyPart)]
    [InlineData("/a#k@1~1", AttachEntry.BadKeyPart)]
    [InlineData("/a#k@1~02", AttachEntry.BadKeyPart)]
    [InlineData("/a#[00]@1", AttachEntry.BadKeyPart)]
    [InlineData("/a#k@1234567890", AttachEntry.BadKeyPart)]
    [InlineData("a#k@1", AttachEntry.BadFile)]
    [InlineData("/a/./b#k@1", AttachEntry.BadFile)]
    [InlineData("/a/../b#k@1", AttachEntry.BadFile)]
    [InlineData("/a//b#k@1", AttachEntry.BadFile)]
    [InlineData("/a/#k@1", AttachEntry.BadFile)]
    [InlineData("/a b#k c@1", AttachEntry.BadKeyPart)]
    [InlineData("/a#.k@1", AttachEntry.BadKeyPart)]
    [InlineData("/ab", AttachEntry.NoHash)]
    public void LocationRefusals(string location, string reason) => Assert.Equal(reason, AttachEntry.LocationReason(location));

    [Fact]
    public void HashInTheFile_IsTheKeyPartsProblem()
    {
        // The first '#' splits: a '#' in the file leaves the rest as a key part that can't parse.
        Assert.Equal(AttachEntry.BadKeyPart, AttachEntry.LocationReason("/a#b#k@1"));
    }

    [Fact]
    public void Location513_IsRefused() =>
        Assert.Equal(AttachEntry.BadLocationText, AttachEntry.LocationReason("/" + new string('a', 508) + "#k@1"));

    private const string Id = "0123456789abcdef";
    private static readonly string Mac = new('a', 64);

    private static string? Reason(string json) => AttachEntry.Parse(JsonDocument.Parse(json).RootElement).Reason;

    [Fact]
    public void EntryRefusals()
    {
        Assert.Equal(AttachEntry.NotAnObject, Reason("\"x\""));
        Assert.Equal(AttachEntry.WrongMembers, Reason($"{{\"location\": \"/a#k@1\", \"value_mac\": \"{Mac}\"}}"));
        Assert.Equal(AttachEntry.WrongMembers, Reason($"{{\"id\": \"{Id}\", \"location\": \"/a#k@1\", \"value_mac\": \"{Mac}\", \"x\": \"y\"}}"));
        Assert.Equal(AttachEntry.MalformedId, Reason($"{{\"id\": \"0123\", \"location\": \"/a#k@1\", \"value_mac\": \"{Mac}\"}}"));
        Assert.Equal(AttachEntry.WrongMembers, Reason($"{{\"id\": \"{Id}\", \"location\": \"/a#k@1\"}}"));
        Assert.Equal(AttachEntry.MalformedMac, Reason($"{{\"id\": \"{Id}\", \"location\": \"/a#k@1\", \"value_mac\": \"AB\"}}"));
        Assert.Null(Reason($"{{\"id\": \"{Id}\", \"location\": \"/a#k@1\", \"value_mac\": \"{Mac}\"}}"));
    }
}
