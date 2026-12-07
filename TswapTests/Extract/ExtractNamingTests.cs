using TswapCore;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Brief T72b (#171), Task 6: D7's names (<see cref="ExtractNaming"/>) and the key-path text (<see cref="KeyPathText"/>).</summary>
[Collection(StaticSeamCollection.Name)]
public class ExtractNamingTests
{
    private static KeyPath P(params object[] segments)
    {
        var path = KeyPath.Root;
        foreach (var s in segments)
            path = path.Append(s is int i ? new KeySegment(null, i) : new KeySegment((string)s, null));
        return path;
    }

    private static string Name(string? prefix, string realPath, KeyPath path, int document = 1, OutputRedaction? redaction = null, int collision = 1)
    {
        var r = redaction ?? OutputRedaction.Empty;
        var text = string.Concat(ExtractNaming.Name(ExtractNaming.Part(ExtractNaming.PrefixSource(prefix, realPath)), document,
            r.NameParts(path), collision).Parts.Select(p => p.Text));
        Validation.ValidateName(text);
        return text;
    }

    [Fact]
    public void Names()
    {
        Assert.Equal("app-values-prod-postgresql-auth-password", Name(null, "/r/charts/app/values-prod.yaml", P("postgresql", "auth", "password")));
        Assert.Equal("app-values_prod-pw", Name(null, "/r/App/Values_prod.yml", P("pw")));
        Assert.Equal("db-pw", Name(null, "/r/db.yaml", P("pw")));
        Assert.Equal("api-appsettings-development-connectionstrings-default",
            Name(null, "/r/api/appsettings.Development.json", P("ConnectionStrings", "Default")));
        Assert.Equal("prod-env-pw", Name("Prod Env!", "/r/db.yaml", P("pw")));
        Assert.Equal("db-doc2-pw", Name(null, "/r/db.yaml", P("pw"), document: 2));
        Assert.Equal("db-items-3-token", Name(null, "/r/db.yaml", P("items", 3, "token")));
        Assert.Equal("db-x", Name(null, "/r/db.yaml", P("é")));
        Assert.Equal("db-key", Name(null, "/r/db.yaml", P("hunter2"), redaction: new OutputRedaction(["hunter2"], [])));
    }

    [Fact]
    public void Over64_IsShortened_WithTheHash()
    {
        var key = new string('a', 100);
        var whole = "db-" + key;
        var name = Name(null, "/r/db.yaml", P(key));
        Assert.Equal(64, name.Length);
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(whole)))[..8].ToLowerInvariant();
        Assert.Equal(whole[..55] + "-" + hash, name);
    }

    [Fact]
    public void A64CharacterBase_PlusACollision_IsShortenedAgain()
    {
        var key = new string('b', 61);
        Assert.Equal(64, Name(null, "/r/db.yaml", P(key)).Length);
        var second = Name(null, "/r/db.yaml", P(key), collision: 2);
        Assert.Equal(64, second.Length);
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("db-" + key + "-2")))[..8].ToLowerInvariant();
        Assert.EndsWith("-" + hash, second);
    }

    [Fact]
    public void KeyPathText_EscapesAndReplacements()
    {
        var r = OutputRedaction.Empty;
        string T(KeyPath p, bool key = false) => r.KeyPath(p, key).Text;
        Assert.Equal(@"a\\b\.c\#d\[e\]f\~g\@h", T(P(@"a\b.c#d[e]f~g@h")));
        Assert.Equal("x[2].y", T(P("x", 2, "y")));
        Assert.Equal("[key]", T(KeyPath.Root.Append(new KeySegment(null, null, Undecodable: true))));
        Assert.Equal("[complex]", T(KeyPath.Root.Append(new KeySegment(null, null, Complex: true))));
        Assert.Equal("[alias]", T(KeyPath.Root.Append(new KeySegment(null, null, Alias: true))));
        Assert.Equal(@"\[key\]", T(P("[key]")));
        Assert.Equal("(root)", T(KeyPath.Root));
        Assert.Equal("a.[key]", T(P("a"), key: true));
        Assert.Equal(@"a\.b", KeyPathText.Canonical(P("a.b")));
    }
}
