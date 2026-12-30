namespace TswapCore;

/// <summary>#500: what <see cref="ToCommentFormats.ByName"/> says about a file.</summary>
public enum ToCommentFormat
{
    /// <summary>Not a format known to take a <c>#</c> comment after a value: refused.</summary>
    Unsupported,

    /// <summary>YAML, TOML, <c>.env</c>, shell and Terraform: a <c># tswap:</c> comment after the value.</summary>
    Comment,

    /// <summary>
    /// <c>.conf</c>, <c>.ini</c> and <c>.txt</c>: the same comment, but whether <c>#</c> after a value starts one is up to
    /// the program that reads the file (git's config parser: yes; Python's configparser: no), so the user is told.
    /// </summary>
    CommentByReader,

    /// <summary>The JSON family: a marker that is a whole string value (<c>"# tswap: NAME:json"</c>).</summary>
    Json,

    /// <summary>
    /// A Dockerfile: <c>#</c> starts a comment only at the start of a line; after a value it is an argument
    /// (<c>ENV X="v"  # tswap: x</c> is a syntax error).
    /// </summary>
    Dockerfile,

    /// <summary>Java's <c>.properties</c>: <c>#</c> after a value, and the quotes around it, are part of the value.</summary>
    Properties,
}

/// <summary>
/// #500: the formats <c>tocomment</c> writes markers in, an allow-list by the file's name (never its folders). A filled
/// file keeps its marker comments, so a format is on it only when its readers take a <c>#</c> comment after a value.
/// </summary>
public static class ToCommentFormats
{
    /// <summary>The list as the refusals print it.</summary>
    public const string Supported =
        "YAML (.yaml, .yml), TOML (.toml), .env files, shell (.sh, .bash, .zsh, .ksh, .envrc, .profile, .bashrc and the like), Terraform (.tf, .tfvars, .hcl), .conf, .ini, .txt " +
        "and JSON (.json, .jsonc, .json5, .jsonl, .ndjson, .json-seq)";

    private static readonly HashSet<string> CommentParts =
        new(StringComparer.OrdinalIgnoreCase) { "yaml", "yml", "toml", "env", "sh", "bash", "zsh", "ksh", "tf", "tfvars", "hcl" };

    private static readonly HashSet<string> CommentByReaderParts = new(StringComparer.OrdinalIgnoreCase) { "conf", "ini", "txt" };

    // Shell files known by their whole name.
    private static readonly HashSet<string> CommentNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".envrc", ".profile", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".kshrc",
    };

    // A last part that says what the copy is for, not what is in it: values.yaml.tmpl is YAML.
    private static readonly HashSet<string> CopyParts = new(StringComparer.OrdinalIgnoreCase)
    {
        "tmpl", "tpl", "gotmpl", "template", "j2", "jinja", "jinja2", "example", "sample", "dist", "default", "in", "bak", "backup", "old", "orig", "local",
    };

    /// <summary>
    /// The format by the file's name: the JSON family as <c>apply</c> decides it (<see cref="CommentlessFiles.ByName"/>),
    /// a Dockerfile, a <c>.env.*</c> file, then the last part after a '.', copy endings such as <c>.tmpl</c> and
    /// <c>.example</c> left out. A name <see cref="CommentlessFiles.ByName"/> calls XML is <see cref="ToCommentFormat.Unsupported"/>.
    /// </summary>
    public static ToCommentFormat ByName(string path)
    {
        if (CommentlessFiles.ByName(path) is { } commentless)
            return commentless.Format == "JSON" ? ToCommentFormat.Json : ToCommentFormat.Unsupported;

        var parts = Path.GetFileName(path).Split('.').AsSpan();
        while (parts.Length > 1 && CopyParts.Contains(parts[^1]))
            parts = parts[..^1];

        if (IsDockerfile(parts[0]) || (parts.Length > 1 && IsDockerfile(parts[^1])))
            return ToCommentFormat.Dockerfile;
        if (parts.Length == 1)
            return ToCommentFormat.Unsupported;
        if (CommentParts.Contains(parts[^1]) || (parts[0].Length == 0 && parts[1].Equals("env", StringComparison.OrdinalIgnoreCase))
            || CommentNames.Contains(string.Join('.', parts.ToArray())))
            return ToCommentFormat.Comment;
        if (CommentByReaderParts.Contains(parts[^1]))
            return ToCommentFormat.CommentByReader;
        return parts[^1].Equals("properties", StringComparison.OrdinalIgnoreCase) ? ToCommentFormat.Properties : ToCommentFormat.Unsupported;
    }

    /// <summary>
    /// Whether the text's comment lines all start with <c>;</c> (at least one does, and no line starts with <c>#</c>): an INI
    /// dialect whose reader may know no <c>#</c> comments.
    /// </summary>
    public static bool HasOnlySemicolonComments(string content)
    {
        var semicolon = false;
        foreach (var line in content.AsSpan().EnumerateLines())
        {
            var text = line.TrimStart();
            if (text.StartsWith("#"))
                return false;
            semicolon |= text.StartsWith(";");
        }
        return semicolon;
    }

    private static bool IsDockerfile(string part) =>
        part.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase) || part.Equals("Containerfile", StringComparison.OrdinalIgnoreCase);
}
