using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>#500: which files <c>tocomment</c> writes markers in, by name, and the INI comment check.</summary>
public class ToCommentFormatsTests
{
    [Theory]
    [InlineData("values.yaml", ToCommentFormat.Comment)]
    [InlineData("docker-compose.YML", ToCommentFormat.Comment)]
    [InlineData("values.yaml.tmpl", ToCommentFormat.Comment)]
    [InlineData("values.yaml.example.bak", ToCommentFormat.Comment)]
    [InlineData("config.json.yaml", ToCommentFormat.Comment)]
    [InlineData("app.toml", ToCommentFormat.Comment)]
    [InlineData(".env", ToCommentFormat.Comment)]
    [InlineData(".env.local", ToCommentFormat.Comment)]
    [InlineData(".env.production", ToCommentFormat.Comment)]
    [InlineData("prod.env", ToCommentFormat.Comment)]
    [InlineData("deploy.sh", ToCommentFormat.Comment)]
    [InlineData("deploy.bash", ToCommentFormat.Comment)]
    [InlineData("deploy.zsh", ToCommentFormat.Comment)]
    [InlineData("deploy.ksh", ToCommentFormat.Comment)]
    [InlineData("root.hcl", ToCommentFormat.Comment)]
    [InlineData(".bashrc", ToCommentFormat.Comment)]
    [InlineData(".envrc", ToCommentFormat.Comment)]
    [InlineData("main.tf", ToCommentFormat.Comment)]
    [InlineData("prod.auto.tfvars", ToCommentFormat.Comment)]
    [InlineData("app.conf", ToCommentFormat.CommentByReader)]
    [InlineData("app.conf.j2", ToCommentFormat.CommentByReader)]
    [InlineData("php.ini", ToCommentFormat.CommentByReader)]
    [InlineData("notes.txt", ToCommentFormat.CommentByReader)]
    [InlineData("config.json", ToCommentFormat.Json)]
    [InlineData("config.json.j2", ToCommentFormat.Json)]
    [InlineData("a.json5", ToCommentFormat.Json)]
    [InlineData("a.jsonl", ToCommentFormat.Json)]
    [InlineData("a.ndjson", ToCommentFormat.Json)]
    [InlineData("a.json-seq", ToCommentFormat.Json)]
    [InlineData("main.tf.json", ToCommentFormat.Json)]
    [InlineData("tsconfig.JSONC", ToCommentFormat.Json)]
    [InlineData("Dockerfile", ToCommentFormat.Dockerfile)]
    [InlineData("Dockerfile.prod", ToCommentFormat.Dockerfile)]
    [InlineData("api.dockerfile", ToCommentFormat.Dockerfile)]
    [InlineData("Containerfile", ToCommentFormat.Dockerfile)]
    [InlineData("application.properties", ToCommentFormat.Properties)]
    [InlineData("pom.xml", ToCommentFormat.Unsupported)]
    [InlineData("app.config", ToCommentFormat.Unsupported)]
    [InlineData("app.py", ToCommentFormat.Unsupported)]
    [InlineData("config", ToCommentFormat.Unsupported)]
    [InlineData("yaml", ToCommentFormat.Unsupported)]
    [InlineData("t.j2", ToCommentFormat.Unsupported)]
    [InlineData(".local", ToCommentFormat.Unsupported)]
    [InlineData(".gitconfig", ToCommentFormat.Unsupported)]
    public void ByName(string name, ToCommentFormat expected)
    {
        Assert.Equal(expected, ToCommentFormats.ByName(name));
        // The folders never count.
        Assert.Equal(expected, ToCommentFormats.ByName(Path.Combine("a.yaml", "Dockerfile", name)));
    }

    [Theory]
    [InlineData("; a\nk=v\n", true)]
    [InlineData("[s]\r\n  ; a\r\nk=v\r\n", true)]
    [InlineData("; a\n# b\n", false)]
    [InlineData("# b\n", false)]
    [InlineData("k=v ; a\n", false)]
    [InlineData("", false)]
    public void OnlySemicolonComments(string content, bool expected) =>
        Assert.Equal(expected, ToCommentFormats.HasOnlySemicolonComments(content));
}
