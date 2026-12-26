using Xunit;

namespace SecretLocator.Tests;

/// <summary>
/// Every value scalar's decision, whatever the run's facts, is made by the first override row whose condition matches its
/// facts, and its judgement is that row's output. The walk here is the test's own: it evaluates each row's production
/// condition over the recorded facts, in table order, and never calls the production lookup. The cell row is checked the
/// same way: the chosen cell row of the judgement's row when a <see cref="RuleHits.Chosen"/> hit is present, else the first
/// cell row in hit order to reach the maximum over the hits.
/// </summary>
public sealed class DecisionRowTests
{
    /// <summary>Why <paramref name="d"/> disagrees with an independent walk of the tables, or null when it agrees.</summary>
    internal static string? Disagreement(ScalarDecision d)
    {
        DecisionTable.OverrideRow? first = null;
        foreach (var row in DecisionTable.Overrides)
        {
            if (row.Condition(d.Facts, d.Run))
            {
                first = row;
                break;
            }
        }
        if (first is null)
            return $"no override row matches the facts {d.Facts}; {d.Run}";
        if (first.Id != d.Override.Id)
            return $"recorded {d.Override.Id}, the first matching row is {first.Id} (facts {d.Facts}; {d.Run})";
        var expected = first.Decide(d.Step4);
        if (!Equals(expected, d.Judgement))
            return $"{first.Id}'s output is {expected}, the recorded judgement is {d.Judgement} (facts {d.Facts}; {d.Run})";
        if (d.Facts.HasFlag(ScalarFacts.HitsNone))
            return d.Cell is null && d.Step4 is null ? null : $"no hits, yet a cell row {d.Cell?.Id} or cell judgement {d.Step4}";
        if (d.Step4 is not { } step4)
            return "hits, yet no cell judgement";
        DecisionTable.CellRow? best = null;
        if (step4.Hits.HasFlag(RuleHits.Chosen))
            best = DecisionTable.Cells.Single(c => c.Row == step4.Row && c.Hit is RuleHits.Chosen);
        else
            foreach (var cell in DecisionTable.Cells.Where(c => c.Row == step4.Row).OrderBy(c => (int)c.Hit))
                if (step4.Hits.HasFlag(cell.Hit) && (best is null || cell.Cell > best.Cell))
                    best = cell;
        if (best is null || best.Id != d.Cell?.Id)
            return $"recorded cell row {d.Cell?.Id ?? "(none)"}, the expected one is {best?.Id ?? "(none)"} ({step4})";
        return best.Cell == step4.Cell ? null : $"cell row {best.Id} gives {best.Cell}, the cell judgement has {step4.Cell}";
    }

    private static readonly string[] Keys =
        ["password", "password_ttl", "password_name", "password_enabled", "secretName", "token_url", "secret_size", "totp", "hook", "data", "replicas", "api_key_type", "adminPasswordKey", "accessKeyIdKey", "maxTokens"];

    private static readonly string[] Values =
    [
        "Zq9chosenvalue", "ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ", "https://hooks.slack.com/services/T0000/B0000/Zq9aaaaaaaaaaaa", "32", "\"32\"", "30s",
        "true", "\"true\"", "none", "bearer", "changeme", "web-tls", "\"{{ .Values.pw }}\"", "~", "kubernetes.io/tls", "https://auth.example.com/token",
        "hV7kQ2mZx9Lp4Rt8Wc3Nb6Yd1Fg5Hj0s", "[Zq9chosenvalue]", "|\n    Zq9chosenvalue\n    line two",
    ];

    [Fact]
    public void EveryDecision_IsTheFirstMatchingRow_AndItsOutput()
    {
        var operators = DetectionRules.BuiltIn with { ExcludeKeys = new HashSet<string> { "password" } };
        var runs = Enumerable.Range(0, 1 << Enum.GetValues<RunFacts>().Count(f => f is not RunFacts.None)).Select(i => (RunFacts)i).ToList();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var failures = new List<string>();
        foreach (var key in Keys)
            foreach (var value in Values)
                foreach (var kind in new[] { "ConfigMap", "Secret" })
                {
                    var yaml = $"kind: {kind}\ndata:\n  {key}: {value}\n";
                    var read = YamlScalarReader.Read(yaml);
                    Assert.Null(read.Failure);
                    var context = new ScalarContext(InputFormat.Yaml, Detection.SecretDocuments(read).Contains(read.Scalars[0].Document), yaml);
                    foreach (var s in read.Scalars.Where(s => !s.IsKey))
                        foreach (var rules in new[] { DetectionRules.BuiltIn, operators })
                            foreach (var f in new[] { false, true })
                                foreach (var run in runs)
                                {
                                    var d = Detection.Decide(s, context, rules, f, run);
                                    seen.Add(d.Override.Id);
                                    if (Disagreement(d) is { } problem)
                                        failures.Add($"{key}: {value} in a {kind}, f {f}, {run}: {problem}");
                                }
                }
        Assert.True(failures.Count == 0, $"{failures.Count} decisions disagree:\n" + string.Join("\n", failures.Take(50)));
        // The corpus reaches every row but the one that can't be reached.
        Assert.Equal(DecisionTable.Overrides.Select(r => r.Id).Where(id => id != "override.fall-through").Order(StringComparer.Ordinal), seen.Order(StringComparer.Ordinal));
    }
}
