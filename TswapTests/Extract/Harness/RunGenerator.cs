using System.Text;

namespace TswapTests.Extract.Harness;

/// <summary>
/// Brief B6a (#580), item 1: the one seeded generator of whole runs. <see cref="Random"/> makes a run from a seed (files,
/// documents, keys, values, repeats, comments, vault, rules, choice); <see cref="Systematic"/> enumerates every key class
/// × value kind × style once as single-scalar runs (the case style and parent rotate). Same seed, same run, every platform.
/// </summary>
internal sealed class RunGenerator
{
    private readonly Random _r;
    private int _id;
    private int _n;
    private readonly List<(string Text, string Kind)> _values = [];
    private readonly int _seed;

    /// <summary>The runs every check of the harness goes over, for this machine: <see cref="Systematic"/>'s, then the budget's random ones.</summary>
    public static IEnumerable<GenRun> Corpus() => Corpus(!OperatingSystem.IsWindows());

    /// <summary>The corpus as the generator makes it on Unix (with --convert by full location) or off it (without).</summary>
    public static IEnumerable<GenRun> Corpus(bool unix) =>
        Systematic().Concat(Enumerable.Range(0, GenBudget.RandomRuns).Select(k => Random(GenBudget.Seed(k), unix)));

    private RunGenerator(int seed)
    {
        _seed = seed;
        _r = new Random(seed);
    }

    private int Id() => ++_id;

    private bool P(double p) => _r.NextDouble() < p;

    private T Pick<T>(IReadOnlyList<T> list) => list[_r.Next(list.Count)];

    // ------------------------------------------------------------------ systematic

    /// <summary>Every key class × value kind × style once (YAML's four styles and JSON), single-scalar runs.</summary>
    public static IEnumerable<GenRun> Systematic()
    {
        var index = 0;
        foreach (var (cls, keys) in GenCatalog.KeyClasses)
            foreach (var kind in GenCatalog.ValueKinds)
                foreach (var style in new GenStyle?[] { GenStyle.Plain, GenStyle.Single, GenStyle.Double, GenStyle.Literal, null })
                {
                    var i = index++;
                    var g = new RunGenerator(1_000_000 + i);
                    yield return g.Single(cls, keys[i % keys.Length], GenCatalog.CaseStyles[i % 4], kind, style, i);
                }
    }

    private GenRun Single(string cls, string[] words, string caseStyle, string kind, GenStyle? style, int i)
    {
        var json = style is null;
        var parent = cls is "label" ? (i % 2 == 0 ? "labels" : "annotations") : GenCatalog.Parents[i / 4 % GenCatalog.Parents.Length];
        var value = Scalar(kind, json, style);
        var entry = new GenEntry { KeyId = Id(), Key = GenCatalog.Key(words, caseStyle), Value = value };
        var root = new GenMap();
        if (parent is null)
            root.Entries.Add(entry);
        else
            root.Entries.Add(new GenEntry { KeyId = Id(), Key = parent, Value = new GenMap { Entries = [entry] } });
        if (!Sentinel.Carries(value.Text) || value.Text.Length < 8)
            root.Entries.Add(Companion());
        var run = new GenRun
        {
            Seed = _seed, Label = $"systematic {cls}/{kind}/{(json ? "json" : style.ToString())}",
            Files = [new GenFile { Name = json ? "a.json" : "a.yaml", Format = json ? GenFormat.Json : GenFormat.Yaml, Docs = [new GenDoc { Root = root }] }],
        };
        if (words.Contains(GenCatalog.OperatorWord) || words.Contains(GenCatalog.OperatorExclude) || kind is "operator-prefix")
            run.Operator = new GenRules
            {
                KeyWords = [GenCatalog.OperatorWord], ExcludeKeys = [GenCatalog.OperatorExclude], ValuePrefixes = [GenCatalog.OperatorPrefix],
            };
        if (words.Contains(GenCatalog.RepositoryWord))
            run.RepositoryWords = [GenCatalog.RepositoryWord];
        return run;
    }

    private GenEntry Companion() => new()
    {
        KeyId = Id(), Key = "zqsentinel_password",
        Value = new GenScalar { Id = Id(), Text = $"{Sentinel.Mark}{GenCatalog.Tag(GenCatalog.CompanionTag)}-companion", Style = GenStyle.Plain, Kind = "companion" },
    };

    // ------------------------------------------------------------------ random

    public static GenRun Random(int seed, bool locations) => new RunGenerator(seed).Make(locations);

    private GenRun Make(bool locations)
    {
        var run = new GenRun { Seed = _seed, Label = $"random {_seed}" };
        if (P(0.3))
        {
            var rules = new GenRules();
            if (P(0.6)) rules.KeyWords.Add(GenCatalog.OperatorWord);
            if (P(0.5)) rules.ExcludeKeys.Add(P(0.7) ? GenCatalog.OperatorExclude : "note");
            if (P(0.3)) rules.ExcludePaths.Add(GenCatalog.ExcludedFolder);
            if (P(0.4)) rules.ValuePrefixes.Add(GenCatalog.OperatorPrefix);
            if (!rules.IsEmpty)
                run.Operator = rules;
        }
        if (P(0.2))
            run.RepositoryWords = [GenCatalog.RepositoryWord];
        var files = 1 + _r.Next(3);
        for (var f = 0; f < files; f++)
        {
            var roll = _r.NextDouble();
            var format = roll < 0.6 ? GenFormat.Yaml : roll < 0.85 ? GenFormat.Json : GenFormat.Jsonc;
            var ext = format switch { GenFormat.Yaml => P(0.5) ? ".yaml" : ".yml", GenFormat.Json => ".json", _ => ".jsonc" };
            var folder = run.Operator?.ExcludePaths.Count > 0 && P(0.3) ? GenCatalog.ExcludedFolder + "/" : "";
            var file = new GenFile { Name = $"{folder}f{f}{ext}", Format = format };
            var docs = format is GenFormat.Yaml ? 1 + (P(0.4) ? _r.Next(3) : 0) : 1;
            for (var d = 0; d < docs; d++)
                file.Docs.Add(Doc(format is not GenFormat.Yaml, run));
            run.Files.Add(file);
        }
        run.Files[0].Docs[0].Root.Entries.Add(Companion());
        // The vault: some of the run's values (and sometimes a short one), as current, previous, burned or set-aside values.
        var candidates = _values.Where(v => HarnessMachine.Plantable(v.Text) && !v.Text.Contains('\n') && GenCatalog.Repeatable(v.Kind))
            .Select(v => v.Text).Distinct().ToList();
        var count = P(0.5) ? _r.Next(4) : 0;
        for (var k = 0; k < count && candidates.Count > 0; k++)
        {
            var value = Pick(candidates);
            candidates.Remove(value);
            var kind = (GenVaultKind)_r.Next(4);
            run.Vault.Add(new GenVaultEntry($"planted-{k}", value, kind, $"{Sentinel.Mark}{GenCatalog.Tag(GenCatalog.OtherTag + k)}-other"));
        }
        var c = _r.NextDouble();
        run.Convert = c < 0.6 ? new GenConvert()
            : c < 0.7 ? new GenConvert { Kind = GenConvertKind.All }
            : c < 0.85 || !locations ? new GenConvert { Kind = GenConvertKind.Ids, Picks = [.. Enumerable.Range(0, 1 + _r.Next(2)).Select(_ => _r.Next(8))] }
            : new GenConvert
            {
                Kind = GenConvertKind.Locations,
                Scalars = [.. run.Scalars().Where(s => s.File.Format is GenFormat.Yaml || s.File.Format is GenFormat.Json).Select(s => s.Scalar.Id)
                    .OrderBy(_ => _r.Next()).Take(1 + _r.Next(2))],
            };
        return run;
    }

    private GenDoc Doc(bool json, GenRun run)
    {
        var roll = _r.NextDouble();
        if (!json && roll < 0.15)
            return SecretDoc();
        if (!json && roll < 0.3)
            return ComposeDoc();
        if (!json && roll < 0.38)
            return new GenDoc { Root = new GenMap { Entries = [Plain("kind", "ConfigMap"), Nested("data", Entries(json, 1 + _r.Next(3)))] }, Kind = "configmap" };
        var root = new GenMap { Entries = Entries(json, 1 + _r.Next(6)) };
        if (!json && P(0.15))
            root.Entries.Add(Embedded());
        if (P(0.12))
            root.Entries.AddRange(Revival(json));
        return new GenDoc { Root = root };
    }

    private GenEntry Plain(string key, string value) =>
        new() { KeyId = Id(), Key = key, Value = new GenScalar { Id = Id(), Text = value, Style = GenStyle.Plain, Kind = "structure" } };

    private GenEntry Nested(string key, List<GenEntry> entries) => new() { KeyId = Id(), Key = key, Value = new GenMap { Entries = entries } };

    private List<GenEntry> Entries(bool json, int count)
    {
        var entries = new List<GenEntry>();
        for (var k = 0; k < count; k++)
        {
            var e = Entry(json);
            if (P(0.2))
                e.Comment = CommentText();
            if (!json && P(0.08) && e.Value is GenScalar)
                e.Trailing = CommentText();
            if (e.Comment is not null) e.CommentId = Id();
            if (e.Trailing is not null) e.TrailingId = Id();
            entries.Add(e);
        }
        return entries;
    }

    private GenEntry Entry(bool json)
    {
        var (_, keys) = Pick(GenCatalog.KeyClasses);
        var key = GenCatalog.Key(Pick(keys), Pick(GenCatalog.CaseStyles));
        var roll = _r.NextDouble();
        GenNode value;
        if (roll < 0.72)
            value = RepeatOrScalar(json);
        else if (roll < 0.84)
        {
            // Under a parent: the key becomes the child, the parent one of the catalog's.
            var parent = Pick(GenCatalog.Parents.Where(p => p is not null).ToList())!;
            var child = new GenEntry { KeyId = Id(), Key = key, Value = RepeatOrScalar(json) };
            return new GenEntry { KeyId = Id(), Key = parent, Value = new GenMap { Entries = [child], Flow = !json && P(0.25) } };
        }
        else if (roll < 0.94)
            value = new GenSeq { Items = [.. Enumerable.Range(0, 1 + _r.Next(3)).Select(_ => (GenNode)RepeatOrScalar(json))], Flow = !json && P(0.4) };
        else
            value = new GenMap { Entries = [new GenEntry { KeyId = Id(), Key = GenCatalog.Key(Pick(Pick(GenCatalog.KeyClasses).Keys), "snake"), Value = RepeatOrScalar(json) }], Flow = !json && P(0.5) };
        // Sometimes a key that is a value (a repeat in a key).
        if (P(0.04) && _values.Where(v => KeySafe(v.Text)).ToList() is { Count: > 0 } keyable)
            key = Pick(keyable).Text;
        return new GenEntry { KeyId = Id(), Key = key, Value = value };
    }

    private static bool KeySafe(string text) => text.Length is > 0 and < 80 && text.All(c => c > ' ' && c < '\u007F' && c is not ('"' or '\\'));

    private GenScalar RepeatOrScalar(bool json)
    {
        var repeatable = _values.Where(v => GenCatalog.Repeatable(v.Kind)).ToList();
        if (repeatable.Count > 0 && P(0.22))
        {
            var (text, kind) = Pick(repeatable);
            // A whole repeat (same or another style), or the value inside longer text.
            if (P(0.65))
                return new GenScalar { Id = Id(), Text = text, Style = Style(json, kind, null), Kind = "repeat:" + kind };
            var longer = $"was {text} before";
            return new GenScalar { Id = Id(), Text = longer, Style = json ? GenStyle.JsonString : GenStyle.Double, Kind = "inside:" + kind };
        }
        return Scalar(Pick(GenCatalog.ValueKinds), json, null);
    }

    private GenScalar Scalar(string kind, bool json, GenStyle? style)
    {
        var (text, natural, tag) = GenCatalog.Value(kind, ++_n, _r);
        _values.Add((text, kind));
        if (json && kind is "control-char" or "feff" && P(0.3))
            return new GenScalar { Id = Id(), Text = Sentinel.Mark + GenCatalog.Tag(++_n) + "\\ud800raw", Style = GenStyle.JsonRaw, Kind = "undecodable" };
        var s = new GenScalar { Id = Id(), Text = text, Style = Style(json, kind, style ?? natural), Kind = kind, Tag = tag };
        if (!json && P(0.03) && s.Style is GenStyle.Plain)
            s.Tag = "!!str";
        return s;
    }

    private GenStyle Style(bool json, string kind, GenStyle? preferred)
    {
        if (json)
            return kind switch
            {
                "null" or "bool" => GenStyle.JsonLiteral,
                "number" or "setting-number" or "all-digits" when P(0.7) => GenStyle.JsonNumber,
                _ => GenStyle.JsonString,
            };
        if (preferred is { } p && P(0.8))
            return p;
        var roll = _r.NextDouble();
        return roll < 0.5 ? GenStyle.Plain : roll < 0.7 ? GenStyle.Single : roll < 0.95 ? GenStyle.Double : GenStyle.Literal;
    }

    private string CommentText()
    {
        var repeatable = _values.Where(v => GenCatalog.Repeatable(v.Kind) && !v.Text.Contains('\n')).ToList();
        var roll = _r.NextDouble();
        if (repeatable.Count > 0 && roll < 0.4)
            return "old " + Pick(repeatable).Text;
        if (roll < 0.55)
            return "token ghp_" + Sentinel.Mark + GenCatalog.Tag(++_n) + GenCatalog.Random(_r, 25);
        if (roll < 0.65)
            return "see https://ntfy.sh/zq9" + GenCatalog.Tag(++_n);
        if (roll < 0.7)
            return "-----BEGIN PRIVATE KEY-----";
        return "note " + GenCatalog.Letters(_n++);
    }

    /// <summary>A Kubernetes Secret document: <c>kind: Secret</c>, its <c>data</c> (base64) and <c>stringData</c>.</summary>
    private GenDoc SecretDoc()
    {
        var root = new GenMap();
        root.Entries.Add(Plain("apiVersion", "v1"));
        root.Entries.Add(Plain("kind", "Secret"));
        root.Entries.Add(Nested("metadata", [Plain("name", "app-zqnine")]));
        if (P(0.5))
            root.Entries.Add(Plain("type", "Opaque"));
        var data = new List<GenEntry>();
        var stringData = new List<GenEntry>();
        for (var k = 0; k < 1 + _r.Next(2); k++)
        {
            var kind = Pick(["human-password", "entropy", "short", "plain-text", "all-digits"]);
            var (text, _, _) = GenCatalog.Value(kind, ++_n, _r);
            _values.Add((text, kind));
            data.Add(new GenEntry
            {
                KeyId = Id(), Key = Pick(["password", "username", "token", "host", "key-" + k]),
                Value = new GenScalar { Id = Id(), Text = Convert.ToBase64String(Encoding.UTF8.GetBytes(text)), Style = GenStyle.Plain, Kind = "k8s-data" },
            });
            stringData.Add(new GenEntry { KeyId = Id(), Key = Pick(["password", "username", "api-token", "note"]), Value = RepeatOrScalar(false) });
        }
        if (P(0.8))
            root.Entries.Add(Nested("data", data));
        if (P(0.6))
            root.Entries.Add(Nested("stringData", stringData));
        return new GenDoc { Root = root, Kind = "secret" };
    }

    /// <summary>A Compose file: <c>services.app.environment</c> as a list (<c>NAME=value</c>) or a map, and sometimes <c>build.args</c>.</summary>
    private GenDoc ComposeDoc()
    {
        var env = new List<(string Name, GenScalar Value)>();
        for (var k = 0; k < 1 + _r.Next(3); k++)
        {
            var name = Pick(["DB_PASSWORD", "API_TOKEN", "MODE", "REDIS_PASSWORD", "LOG_LEVEL", "SECRET_KEY", "PORT"]);
            env.Add((name, RepeatOrScalar(false)));
        }
        // The env-name check: an entry whose name holds a value this run stores elsewhere.
        if (P(0.35))
        {
            var stored = "ZQ9" + GenCatalog.Tag(++_n).ToUpperInvariant() + "X";
            _values.Add((stored, "env-name"));
            env.Add(($"{stored}_TOKEN", Scalar("human-password", false, GenStyle.Plain)));
            env.Add(("DB_PASSWORD", new GenScalar { Id = Id(), Text = stored, Style = GenStyle.Plain, Kind = "env-name" }));
        }
        GenNode environment;
        if (P(0.65))
        {
            var flow = P(0.25);
            environment = new GenSeq
            {
                Flow = flow,
                Items = [.. env.Select(e => (GenNode)new GenScalar
                {
                    Id = e.Value.Id, Text = $"{e.Name}={e.Value.Text}", Kind = "env:" + e.Value.Kind,
                    Style = e.Value.Text.Contains('\n') ? GenStyle.Double : Pick([GenStyle.Plain, GenStyle.Double, GenStyle.Single]),
                })],
            };
        }
        else
        {
            environment = new GenMap { Entries = [.. env.Select(e => new GenEntry { KeyId = Id(), Key = e.Name, Value = e.Value })] };
        }
        var app = new List<GenEntry> { Plain("image", "zqnine/app:1"), new() { KeyId = Id(), Key = "environment", Value = environment } };
        if (P(0.2))
            app.Add(Nested("build", [new() { KeyId = Id(), Key = "args", Value = new GenSeq { Items = [new GenScalar { Id = Id(), Text = "API_TOKEN=" + Scalar("entropy", false, null).Text, Style = GenStyle.Plain, Kind = "env:entropy" }] } }]));
        return new GenDoc { Root = new GenMap { Entries = [Nested("services", [Nested("app", app)])] }, Kind = "compose" };
    }

    /// <summary>A literal block holding configuration with a secret-named key (EmbeddedConfig).</summary>
    private GenEntry Embedded()
    {
        var (secret, _, _) = GenCatalog.Value("human-password", ++_n, _r);
        _values.Add((secret, "human-password"));
        var text = Pick(new[]
        {
            $"db_password={secret}\nhost=db.example.com",
            $"spring:\n  datasource:\n    password: {secret}",
            $"[client]\npassword = {secret}\nuser = app",
        });
        return new GenEntry
        {
            KeyId = Id(), Key = Pick(["config", "settings", "application.yml", "my.cnf"]),
            Value = new GenScalar { Id = Id(), Text = text, Style = GenStyle.Literal, Kind = "embedded" },
        };
    }

    /// <summary>Revival: a value this run stores, inside a setting's value and in a key path above a setting.</summary>
    private List<GenEntry> Revival(bool json)
    {
        var stored = "zq9" + GenCatalog.Tag(++_n) + "revive";
        _values.Add((stored, "revival"));
        var entries = new List<GenEntry>
        {
            new() { KeyId = Id(), Key = "password", Value = new GenScalar { Id = Id(), Text = stored, Style = json ? GenStyle.JsonString : GenStyle.Plain, Kind = "revival" } },
        };
        if (P(0.5))
            entries.Add(new GenEntry
            {
                KeyId = Id(), Key = "token_url",
                Value = new GenScalar { Id = Id(), Text = $"https://{stored}.example.com/oauth", Style = json ? GenStyle.JsonString : GenStyle.Plain, Kind = "revived" },
            });
        else
            entries.Add(Nested(stored, [new() { KeyId = Id(), Key = "token_port", Value = new GenScalar { Id = Id(), Text = "5432", Style = json ? GenStyle.JsonNumber : GenStyle.Plain, Kind = "revived" } }]));
        return entries;
    }
}
