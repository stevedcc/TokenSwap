using System.Text;
using SecretLocator;
using TswapCore.Extract;
using Xunit;

namespace TswapTests.Extract;

/// <summary>Made-up secrets of real shapes, and the small readings of a judgement the extract tests share.</summary>
internal static class Samples
{
    internal const string Rest36 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ";
    internal static readonly string Ghp = "ghp_" + Rest36;
    internal const string Jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";

    /// <summary>"converted", "suspicious", "silent" or "left:&lt;reason&gt;".</summary>
    internal static string Describe(Judgement j) => j.Action switch
    {
        ItemAction.None => "silent",
        ItemAction.Suspicious => "suspicious",
        ItemAction.LeftInPlace => "left:" + j.Reason,
        _ => "converted",
    };

    /// <summary>The first judgement, under tswap's rules, of the value scalar at <paramref name="path"/>, or of the only one.</summary>
    internal static Judgement JudgeYaml(string yaml, string? path = null)
    {
        var values = SecretScan.Judge(yaml, InputFormat.Yaml, ExtractRules.BuiltIn).Scalars
            .Where(s => !s.Scalar.IsKey && (path is null || PathText(s.Scalar.Path) == path)).ToList();
        Assert.True(values.Count == 1, $"expected one value scalar at the path, found {values.Count}");
        return values[0].Judgement;
    }

    internal static string PathText(KeyPath path)
    {
        var b = new StringBuilder();
        foreach (var s in path.Segments())
        {
            if (s.Text is { } t) b.Append(b.Length == 0 ? "" : ".").Append(t);
            else if (s.Index is { } i) b.Append('[').Append(i).Append(']');
            else if (s.Complex) b.Append(b.Length == 0 ? "" : ".").Append("{complex}");
            else if (s.Alias) b.Append(b.Length == 0 ? "" : ".").Append("{alias}");
            else if (s.Undecodable) b.Append(b.Length == 0 ? "" : ".").Append("{undecodable}");
        }
        return b.ToString();
    }
}
