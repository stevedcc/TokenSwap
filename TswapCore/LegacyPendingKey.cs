using System.Text;
using System.Text.Json;

namespace TswapCore;

/// <summary>
/// Brief T74 D5: a config file that isn't JSON but mentions <c>PendingSlotPrivateKey</c>: it can't be checked, and may
/// hold a key, so tswap refuses to copy or write past it (fail closed).
/// </summary>
public sealed class LegacyKeyUncheckableException(string path) : TswapException(LegacyPendingKey.UnparseableConfigWithKeyText(path));

/// <summary>
/// Brief T74 D5 (#498): tswap 0.3.3 and older kept a pending slot request's X25519 private key in <c>config.json</c> in
/// the clear (<c>PendingSlotPrivateKey</c>). 0.3.4 never reads or writes that member (<c>JsonIgnore(Always)</c>), and
/// removes it from the bytes of a file wherever it meets one: the live config, the files beside it (the sweep) and every
/// backup it makes.
/// </summary>
public static class LegacyPendingKey
{
    public const string MemberName = "PendingSlotPrivateKey";

    public static string UnparseableConfigWithKeyText(string path) =>
        $"{path} isn't valid JSON but mentions {MemberName}, so it may hold an unprotected slot private key. Nothing was changed. " +
        "Move it somewhere private or delete it, then run the command again.";

    /// <summary>
    /// <paramref name="json"/> without any top-level member whose decoded name is <see cref="MemberName"/> (every
    /// duplicate too; all other members kept as they are, in order), as UTF-8 without a byte-order mark; null when it has
    /// none. Decoded as <c>LoadConfig</c> decodes a config (UTF-8, or UTF-16 or UTF-32 with a byte-order mark). A file
    /// that doesn't parse, or whose root isn't an object, throws <see cref="LegacyKeyUncheckableException"/> when its
    /// bytes contain the name in ASCII, UTF-16 or UTF-32 (either byte order), and is null otherwise. Best effort there: an
    /// escaped spelling of the name in a file that doesn't parse is not seen, and a member nested below the root is not
    /// looked for (no tswap ever wrote one there); a live config that doesn't parse stops every command at
    /// <c>LoadConfig</c> anyway.
    /// </summary>
    public static byte[]? Strip(byte[] json, string path)
    {
        JsonDocument document;
        try
        {
            using var reader = new StreamReader(new MemoryStream(json), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            document = JsonDocument.Parse(reader.ReadToEnd());
        }
        catch (JsonException)
        {
            return Uncheckable(json, path);
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return Uncheckable(json, path);
            if (!root.EnumerateObject().Any(p => p.Name == MemberName))
                return null;
            var output = new MemoryStream();
            using (var writer = new Utf8JsonWriter(output, new JsonWriterOptions { Indented = true }))
            {
                writer.WriteStartObject();
                foreach (var property in root.EnumerateObject())
                    if (property.Name != MemberName)
                        property.WriteTo(writer);
                writer.WriteEndObject();
            }
            return output.ToArray();
        }
    }

    private static byte[]? Uncheckable(byte[] bytes, string path) =>
        Mentions(bytes) ? throw new LegacyKeyUncheckableException(path) : null;

    private static readonly Encoding[] Probes =
    [
        Encoding.ASCII, new UnicodeEncoding(false, false), new UnicodeEncoding(true, false),
        new UTF32Encoding(false, false), new UTF32Encoding(true, false),
    ];

    private static bool Mentions(byte[] bytes) =>
        Probes.Any(encoding => bytes.AsSpan().IndexOf(encoding.GetBytes(MemberName)) >= 0);
}
