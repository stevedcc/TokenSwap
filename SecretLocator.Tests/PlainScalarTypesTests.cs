using Xunit;

namespace SecretLocator.Tests;

/// <summary>The plain-scalar resolvers against the patterns extract had before they were shared, over the specs' examples and the corpus.</summary>
public class PlainScalarTypesTests
{
    /// <summary>T72b's resolvers as they were (the oracle): the regexes copied from PlainScalarTypes at T72b.</summary>
    private static class Before
    {
        private const System.Text.RegularExpressions.RegexOptions O = System.Text.RegularExpressions.RegexOptions.CultureInvariant;
        private static System.Text.RegularExpressions.Regex R(string p) => new(p, O);
        private static readonly System.Text.RegularExpressions.Regex Null12 = R(@"\A(?:null|Null|NULL|~)?\z");
        private static readonly System.Text.RegularExpressions.Regex Bool12 = R(@"\A(?:true|True|TRUE|false|False|FALSE)\z");
        private static readonly System.Text.RegularExpressions.Regex Int12 = R(@"\A(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)\z");
        private static readonly System.Text.RegularExpressions.Regex Float12 =
            R(@"\A(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?|[-+]?(?:\.inf|\.Inf|\.INF)|\.nan|\.NaN|\.NAN)\z");
        private static readonly System.Text.RegularExpressions.Regex Null11 = R(@"\A(?:~|null|Null|NULL)?\z");
        private static readonly System.Text.RegularExpressions.Regex Bool11 =
            R(@"\A(?:y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)\z");
        private static readonly System.Text.RegularExpressions.Regex LeadingZero = R(@"\A[-+]?0[0-9]+\z");

        public static bool IsNullOrBool(string p) => Null12.IsMatch(p) || Bool12.IsMatch(p) || Null11.IsMatch(p) || Bool11.IsMatch(p);
        public static bool IsTyped(string p) => IsNullOrBool(p) || Int12.IsMatch(p) || Float12.IsMatch(p);
        public static bool IsLeadingZeroInteger(string p) => LeadingZero.IsMatch(p);
    }

    private static IEnumerable<string> SpecValues()
    {
        foreach (var text in new[] { Yaml.YamlSpecExamples.Int, Yaml.YamlSpecExamples.Float, Yaml.YamlSpecExamples.Timestamp })
            foreach (var line in text.Split('\n'))
                if (line.IndexOf(": ", StringComparison.Ordinal) is var at and >= 0)
                    yield return line[(at + 2)..].Trim();
    }

    [Fact]
    public void Resolvers_Agree()
    {
        string[] extra =
        [
            "", "~", "null", "Null", "NULL", "true", "True", "y", "Yes", "on", "OFF", "0", "-0", "+12", "0o17", "0x1F", "0b101", "1_000",
            "1,000", "685.230_15e+03", "2001-12-14", "2001-12-14 21:59:43.10 -5", "2001-12-14t21:59:43.10-05:00", "1e5", "1E+5", ".5", "5.",
            "\"&echo INJECTED>marker.txt&\"", "a\" & echo INJECTED>marker.txt & \"", "%PATH%", "^&echo INJECTED>marker.txt", "a\"&echo INJECTED>marker.txt", "x&echo.>marker.txt",
            "-.inf", ".NaN", ".nan", "0123", "+0123", "-01", "190:20:30", "<<", "=", "1.2.3", "v1", "abc", "0.", "00",
        ];
        var values = SpecValues().Concat(extra).Concat(EvilValues.Cases.Select(c => c.Value)).Distinct().ToList();
        foreach (var v in values)
        {
            Assert.True(Before.IsNullOrBool(v) == PlainScalarTypes.IsNullOrBool(v), "IsNullOrBool differs on a corpus value");
            Assert.True(Before.IsTyped(v) == PlainScalarTypes.IsTyped(v), "IsTyped differs on a corpus value");
            Assert.True(Before.IsLeadingZeroInteger(v) == PlainScalarTypes.IsLeadingZeroInteger(v), "IsLeadingZeroInteger differs on a corpus value");
        }
    }
}
