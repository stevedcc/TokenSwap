using System.Text.Json;
using System.Xml.Linq;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// Brief T75 (#496), Task 1: <see cref="CommentlessFiles"/> recognises JSON and XML files, which have no '#' comments, by
/// name and by the start of their content, so <c>tocomment</c> can refuse them.
/// </summary>
public sealed class CommentlessFilesTests
{
    private static readonly JsonDocumentOptions ParseOptions =
        new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    [Theory]
    [InlineData("config.json", "JSON", "its name has '.json'")]
    [InlineData("settings.JSONC", "JSON", "its name has '.JSONC'")]
    [InlineData("x.json5", "JSON", "its name has '.json5'")]
    [InlineData("events.jsonl", "JSON", "its name has '.jsonl'")]
    [InlineData("events.ndjson", "JSON", "its name has '.ndjson'")]
    [InlineData("appsettings.Development.json", "JSON", "its name has '.json'")]
    [InlineData("config.json.j2", "JSON", "its name has '.json'")]
    [InlineData("settings.json.bak", "JSON", "its name has '.json'")]
    [InlineData(".json", "JSON", "its name has '.json'")]
    [InlineData("x.json.xml", "JSON", "its name has '.json'")]
    [InlineData("settings.xml", "XML", "its name has '.xml'")]
    [InlineData("pom.xml.bak", "XML", "its name has '.xml'")]
    [InlineData("app.config", "XML", "its name has '.config'")]
    [InlineData("Web.Release.CONFIG", "XML", "its name has '.CONFIG'")]
    [InlineData("App.xaml", "XML", "its name has '.xaml'")]
    [InlineData("x.dtd", "XML", "its name has '.dtd'")]
    [InlineData("My.csproj", "XML", "its name has '.csproj'")]
    [InlineData("My.fsproj", "XML", "its name has '.fsproj'")]
    [InlineData("My.vbproj", "XML", "its name has '.vbproj'")]
    [InlineData("My.vcxproj", "XML", "its name has '.vcxproj'")]
    [InlineData("Directory.Build.props", "XML", "its name has '.props'")]
    [InlineData("x.targets", "XML", "its name has '.targets'")]
    [InlineData("pkg.nuspec", "XML", "its name has '.nuspec'")]
    [InlineData("Strings.resx", "XML", "its name has '.resx'")]
    [InlineData("Info.plist", "XML", "its name has '.plist'")]
    [InlineData("logo.svg", "XML", "its name has '.svg'")]
    [InlineData("schema.xsd", "XML", "its name has '.xsd'")]
    [InlineData("t.xsl", "XML", "its name has '.xsl'")]
    [InlineData("t.xslt", "XML", "its name has '.xslt'")]
    [InlineData("webpack.config.js", null, null)]
    [InlineData("web.config.bak", null, null)]
    [InlineData("a.config.json", "JSON", "its name has '.json'")]
    [InlineData("x.json-seq", "JSON", "its name has '.json-seq'")]
    [InlineData("config", null, null)]
    [InlineData("config.json.yaml", null, null)]
    [InlineData("config.json.YML", null, null)]
    [InlineData("settings.xml.yaml", null, null)]
    [InlineData("values.yaml", null, null)]
    [InlineData("jsonfile", null, null)]
    [InlineData("myjson.txt", null, null)]
    [InlineData("config.jsonx", null, null)]
    public void ByName(string path, string? format, string? reason) =>
        Assert.Equal(Expected(format, reason), CommentlessFiles.ByName(path));

    [Fact]
    public void ByName_FoldersNeverCount() =>
        Assert.Null(CommentlessFiles.ByName(Path.Combine("conf.json", "app.toml")));

    [Fact]
    public void ByName_TheFolderDoesNotHideTheFileName() =>
        Assert.Equal(new CommentlessFile("JSON", "its name has '.json'"),
            CommentlessFiles.ByName(Path.Combine("values.yaml", "config.json")));

    // "{", "[", "<" and "RS" stand for the four content refusals; null: processed.
    [Theory]
    [InlineData("cfg", "{\n  \"pw\": \"x\"\n}\n", "{")]
    [InlineData("cfg", "\uFEFF{\"a\":1}", "{")]
    [InlineData("cfg", " \t\r\n{", "{")]
    [InlineData("cfg", "// c\n{\n  \"a\": 1,\n}\n", "{")]
    [InlineData("cfg", "// c\u2028{\n  \"pw\": \"x\"\n}\n", "{")]
    [InlineData("cfg", "// c\u2029{\"a\":1}", "{")]
    [InlineData("cfg", "\u2028{\n  \"pw\": \"x\"\n}\n", "{")]
    [InlineData("cfg", "\u000B{\"a\":1}", "{")]
    [InlineData("cfg", "\f{\"a\":1}", "{")]
    [InlineData("cfg", "\u00A0{\"a\":1}", "{")]
    [InlineData("cfg", "\u3000{\"a\":1}", "{")]
    [InlineData("cfg", "/* c */ {", "{")]
    [InlineData("cfg", "{\n  pw: 'x'\n}\n", "{")]
    [InlineData("cfg", "{pw: x}\n", "{")]
    [InlineData("cfg", "{/* c */ \"pw\": \"x\"}\n", "{")]
    [InlineData("cfg", "{/* a Go template comment */}\npw: x\n", "{")]
    [InlineData("cfg", "\u001E1\n\u001E{\n  \"pw\": \"x\"\n}\n", "RS")]
    [InlineData("cfg", "1\n{\n  \"pw\": \"x\"\n}\n", null)]
    [InlineData("cfg", "\"production\"\n// pw: x\n", null)]
    [InlineData("cfg", "[Infinity]\n// pw: x\n", null)]
    [InlineData("cfg", "[\n  {\"a\": 1}\n]\n", "[")]
    [InlineData("cfg", "[\n  {\n    pw: 'x'\n  }\n]\n", "[")]
    [InlineData("cfg", "[1, 2]\n", "[")]
    [InlineData("cfg", "\uFEFF[1, 2]\n", "[")]
    [InlineData("cfg", " \uFEFF[1, 2]\n", "[")]
    [InlineData("cfg", "// c\u2028[1, 2]\n", "[")]
    [InlineData("cfg", "// c\u2029[1, 2]\n", "[")]
    [InlineData("cfg", "[1,\n  {\n    pw: 'x'\n  }\n]\n", "[")]
    [InlineData("cfg", "[[1]\n, {\n    pw: 'x'\n  }]\n", "[")]
    [InlineData("cfg", "[[1]\n// note\u2028\n, {\n    pw: 'x'\n  }]\n", "[")]
    [InlineData("cfg", "[1]]\n", "[")]
    [InlineData("cfg", "[[x]\n", "[")]
    [InlineData("cfg", "[\"a] ;\", {\n  pw: 'x'\n}]\n", "[")]
    [InlineData("cfg", "[\"'\"'] ;', {\n  pw: 'x'\n}]\n", "[")]
    [InlineData("cfg", "[\"a\\\"] ;\", {\n  pw: 'x'\n}]\n", "[")]
    [InlineData("cfg", "[1, /* ] ;\n*/ {\n  pw: 'x'\n}]\n", "[")]
    [InlineData("cfg", "[1, // ]\n{\n  pw: 'x'\n}]\n", "[")]
    [InlineData("cfg", "[\"a\"]\n", "[")]
    [InlineData("cfg", "[ ]", "[")]
    [InlineData("cfg", "[db]\npassword = \"x\"\n", null)]
    [InlineData("cfg", "[[servers]]\nname = \"a\"\n", null)]
    [InlineData("cfg", "[\"quoted key\"]\na = 1\n", null)]
    [InlineData("cfg", "[db] # note\npw = \"x\"\n", null)]
    [InlineData("cfg", "[db] ; note\npw = x\n", null)]
    [InlineData("cfg", "[url \"https://x/\"]\npw = x\n", null)]
    [InlineData("cfg", "[\"it's\"]\npw = x\n", null)]
    [InlineData("cfg", "[a/b]\npw = x\n", null)]
    [InlineData("cfg", "[/Script/Engine.GameUserSettings]\nAdminPassword=x\n", null)]
    [InlineData("cfg", "[Sessions\\root@h]\npw=x\n", null)]
    [InlineData("cfg", "[db] // note\npw = x\n", "[")]
    [InlineData("cfg", "[*.{js,ts}]\nindent_style = space\n", "[")]
    [InlineData("cfg", "[[ -f x ]] && echo hi\n", "[")]
    [InlineData("cfg", "[\n['a']\n,\n{\n    pw: 'x'\n}\n]\n", "[")]
    [InlineData("cfg", "  [db]\npw: x\n", null)]
    [InlineData("cfg", "[Bob's]\npw = x\n", "[")]
    [InlineData("cfg", "[a.\"[b]\"]\npw = \"x\"\n", "[")]
    [InlineData("cfg", "[db]\r\npw=x\r\n", null)]
    [InlineData("cfg", "[db]\rpw=x\r", null)]
    [InlineData("cfg", "{{ ansible_managed }}\npw: x\n", null)]
    [InlineData("cfg", "{% if x %}\npw: x\n{% endif %}\n", null)]
    [InlineData("cfg", "{# c #}\npw: x\n", null)]
    [InlineData("cfg", "[% INCLUDE header %]\npw: x\n", null)]
    [InlineData("cfg", "[% IF x %]text\npw: x\n", null)]
    [InlineData("cfg", "<?xml version=\"1.0\"?>\n<a/>\n", "<")]
    [InlineData("cfg", "<?XML version=\"1.0\"?>\n<a/>\n", "<")]
    [InlineData("cfg", "<configuration>\n  <add key=\"pw\" value=\"x\"/>\n</configuration>\n", "<")]
    [InlineData("cfg", "<!-- c -->\n<a/>\n", "<")]
    [InlineData("cfg", "<!DOCTYPE html>\n<html></html>\n", "<")]
    [InlineData("cfg", "<!doctype html>\n", "<")]
    [InlineData("cfg", "<!ELEMENT a (#PCDATA)>\n", "<")]
    [InlineData("cfg", "<!ENTITY pw \"x\">\n", "<")]
    [InlineData("cfg", "<![CDATA[x]]>\n", "<")]
    [InlineData("cfg", "<?mso-application progid=\"Excel.Sheet\"?>\n<a/>\n", "<")]
    [InlineData("cfg", "\uFEFF<a/>", "<")]
    [InlineData("cfg", "  \n<_x/>", "<")]
    [InlineData("cfg", "<:x/>", "<")]
    [InlineData("cfg", "<\u00E9/>", "<")]
    [InlineData("cfg", "<% if x %>\npw: x\n", null)]
    [InlineData("cfg", "<?php echo 1; ?>\n", null)]
    [InlineData("cfg", "<?PHP echo 1; ?>\n", null)]
    [InlineData("cfg", "<?php\n$pw = 1;\n", null)]
    [InlineData("cfg", "<?phpx?>\n<a/>\n", "<")]
    [InlineData("cfg", "<?php-stylesheet?>\n<a/>\n", "<")]
    [InlineData("cfg", "<?php?>\n<a/>\n", "<")]
    [InlineData("cfg", "<?php", null)]
    [InlineData("cfg", "<\u2160/>\n", "<")]
    [InlineData("cfg", "<\U00010400/>\n", "<")]
    [InlineData("cfg", "<<: *base\npw: x\n", null)]
    [InlineData("cfg", "<?= $x ?>\n", null)]
    [InlineData("cfg", "< a>", null)]
    [InlineData("cfg", "<<EOF\n", null)]
    [InlineData("cfg", "<", null)]
    [InlineData("cfg", "pw: x\n", null)]
    [InlineData("cfg", "# {\npw: x\n", null)]
    [InlineData("cfg", "key: {\"a\": 1}\n", null)]
    [InlineData("cfg", "key: <a/>\n", null)]
    [InlineData("cfg", "\"just a string\"", null)]
    [InlineData("cfg", "", null)]
    [InlineData("cfg", "/* unterminated {", null)]
    [InlineData("values.yaml", "{\n  \"pw\": \"x\"\n}\n", null)]
    [InlineData("values.YML", "[\n  1\n]\n", null)]
    [InlineData("values.yaml", "<a/>\n", "<")]
    [InlineData("values.YML", "<configuration>\n  <add key=\"pw\"\n       value=\"x\"\n  />\n</configuration>\n", "<")]
    [InlineData("values.yaml", "<<: *base\npw: x\n", null)]
    [InlineData("values.yaml", "<b>x</b>\n", "<")]
    [InlineData("values.yaml.example", "{\n  \"pw\": \"x\"\n}\n", "{")]
    public void ByContent(string name, string content, string? expected) =>
        Assert.Equal(Refusal(expected), CommentlessFiles.ByContent(name, content));

    /// <summary>Strict JSON nested 78 deep after a <c>[[1]</c> first line (round 3 processed it).</summary>
    [Fact]
    public void ByContent_DeepArrayAfterAHeaderShapedFirstLine_IsRefused()
    {
        var content = "[[1]\n," + new string('[', 76) + "{\n    \"pw\": \"x\"\n  }" + new string(']', 76) + "]\n";

        Assert.Equal(Refusal("["), CommentlessFiles.ByContent("cfg", content));
    }

    [Fact]
    public void ByContent_FiveThousandNestedArrays_AreRefused() =>
        Assert.Equal(Refusal("["), CommentlessFiles.ByContent("cfg", new string('[', 5000) + new string(']', 5000)));

    [Fact]
    public void ByContent_GeneratedJsonTexts_AreRefused()
    {
        string[] roots = ["object", "array-of-object", "array-of-numbers", "empty-object", "empty-array", "nested-first-line"];
        string[] layouts = ["pretty", "compact"];
        string[] prefixes = ["none", "bom", "spaces", "line-comment", "block-comment"];
        string[] eols = ["\n", "\r\n", "\r"];
        string[] suffixes = ["none", "eol", "comment"];
        var counts = new Dictionary<string, int>();
        void Count(string key) => counts[key] = counts.GetValueOrDefault(key) + 1;
        var total = 0;

        foreach (var root in roots)
        foreach (var layout in layouts)
        foreach (var prefix in prefixes)
        foreach (var eol in eols)
        foreach (var suffix in suffixes)
        {
            var body = Root(root, layout == "pretty", eol);
            var before = prefix switch
            {
                "none" => "",
                "bom" => "\uFEFF",
                "spaces" => "  \t",
                "line-comment" => "// c" + eol,
                _ => "/* c */ ",
            };
            var after = suffix switch { "none" => "", "eol" => eol, _ => " // c" };
            var text = before + body + after;

            // The generator must produce JSON: the parse refuses a leading U+FEFF (see the rule), so it parses without it.
            using (JsonDocument.Parse(text.StartsWith('\uFEFF') ? text[1..] : text, ParseOptions)) { }
            var result = CommentlessFiles.ByContent("cfg", text);
            Assert.True(result is { Format: "JSON" }, $"not refused as JSON: {root}, {layout}, {prefix}, {Escape(eol)}, {suffix}");

            Count("root:" + root); Count("layout:" + layout); Count("prefix:" + prefix); Count("eol:" + Escape(eol)); Count("suffix:" + suffix);
            total++;
        }

        Assert.Equal(540, total);
        foreach (var root in roots) Assert.Equal(90, counts["root:" + root]);
        foreach (var layout in layouts) Assert.Equal(270, counts["layout:" + layout]);
        foreach (var prefix in prefixes) Assert.Equal(108, counts["prefix:" + prefix]);
        foreach (var eol in eols) Assert.Equal(180, counts["eol:" + Escape(eol)]);
        foreach (var suffix in suffixes) Assert.Equal(180, counts["suffix:" + suffix]);
    }

    private static string Root(string root, bool pretty, string eol) => (root, pretty) switch
    {
        ("object", true) => "{" + eol + "  \"pw\": \"x\"" + eol + "}",
        ("object", false) => "{\"pw\": \"x\"}",
        ("array-of-object", true) => "[" + eol + "  {\"pw\": \"x\"}" + eol + "]",
        ("array-of-object", false) => "[{\"pw\": \"x\"}]",
        ("array-of-numbers", true) => "[" + eol + "  1," + eol + "  2" + eol + "]",
        ("array-of-numbers", false) => "[1, 2]",
        ("empty-object", true) => "{" + eol + "}",
        ("empty-object", false) => "{}",
        ("empty-array", true) => "[" + eol + "]",
        ("empty-array", false) => "[]",
        ("nested-first-line", true) => "[[1]" + eol + ", {" + eol + "\"pw\": \"x\"" + eol + "}]",
        ("nested-first-line", false) => "[[1], {\"pw\": \"x\"}]",
        _ => throw new ArgumentOutOfRangeException(nameof(root), root, null),
    };

    [Fact]
    public void ByContent_EveryXmlDocument_IsRefused()
    {
        string[] roots = ["declaration", "element", "comment", "doctype", "underscore"];
        string[] prefixes = ["none", "bom"];
        string[] eols = ["\n", "\r\n", "\r"];
        string[] suffixes = ["none", "eol"];
        var counts = new Dictionary<string, int>();
        void Count(string key) => counts[key] = counts.GetValueOrDefault(key) + 1;
        var total = 0;

        foreach (var root in roots)
        foreach (var prefix in prefixes)
        foreach (var eol in eols)
        foreach (var suffix in suffixes)
        {
            var body = root switch
            {
                "declaration" => "<?xml version=\"1.0\"?>" + eol + "<a x=\"1\"/>",
                "element" => "<a x=\"1\"/>",
                "comment" => "<!-- c -->" + eol + "<a/>",
                "doctype" => "<!DOCTYPE a>" + eol + "<a/>",
                _ => "<_b>t</_b>",
            };
            var withoutPrefix = body + (suffix == "eol" ? eol : "");
            var text = (prefix == "bom" ? "\uFEFF" : "") + withoutPrefix;

            // The generator must produce XML (a BOM is bytes a file reader drops; XDocument.Parse on a string refuses the character).
            XDocument.Parse(withoutPrefix);
            var where = $"{root}, {prefix}, {Escape(eol)}, {suffix}";
            Assert.True(CommentlessFiles.ByContent("cfg", text) is { Format: "XML" }, $"not refused as XML: {where}");
            Assert.True(CommentlessFiles.ByContent("values.yaml", text) is { Format: "XML" }, $"not refused as XML under a YAML name: {where}");

            Count("root:" + root); Count("prefix:" + prefix); Count("eol:" + Escape(eol)); Count("suffix:" + suffix);
            total++;
        }

        Assert.Equal(60, total);
        foreach (var root in roots) Assert.Equal(12, counts["root:" + root]);
        foreach (var prefix in prefixes) Assert.Equal(30, counts["prefix:" + prefix]);
        foreach (var eol in eols) Assert.Equal(20, counts["eol:" + Escape(eol)]);
        foreach (var suffix in suffixes) Assert.Equal(30, counts["suffix:" + suffix]);
    }

    private static string Escape(string eol) => eol.Replace("\r", "CR").Replace("\n", "LF");

    private static CommentlessFile? Expected(string? format, string? reason) =>
        format is null ? null : new CommentlessFile(format, reason!);

    private static CommentlessFile? Refusal(string? code) => code switch
    {
        null => null,
        "{" => new CommentlessFile("JSON", "its content starts with '{'"),
        "[" => new CommentlessFile("JSON", "its content starts with '['"),
        "<" => new CommentlessFile("XML", "its content starts with '<'"),
        "RS" => new CommentlessFile("JSON", "its content starts with a record separator (U+001E)"),
        _ => throw new ArgumentOutOfRangeException(nameof(code), code, null),
    };
}
