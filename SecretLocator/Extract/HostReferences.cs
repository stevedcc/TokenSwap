namespace TswapCore.Extract;

/// <summary>
/// How the host's own references look (stage B of docs/design/2026-12-secretlocator-plan.md, cut B2): text the host wrote in
/// place of a secret, or beside one. The detection asks in three places and knows no host's syntax itself; the references of
/// other tools (<c>${NAME}</c>, templates, <c>vault:</c>, <c>ref+</c>) are built in (<see cref="Exclusions"/>). Supplied with
/// the rules (<see cref="DetectionRules.References"/>).
/// </summary>
public abstract class HostReferences
{
    /// <summary>A host without references of its own.</summary>
    public static HostReferences None { get; } = new NoReferences();

    /// <summary>The whole decoded value of a JSON string is one of the host's references (a value exclusion). YAML's are asked for by line.</summary>
    public abstract bool IsWholeJsonString(string value);

    /// <summary>
    /// A line of a YAML text holds what may be one of the host's references, anywhere on it: a value there is left in place
    /// (<see cref="ItemReasons.MarkerText"/>).
    /// </summary>
    public abstract bool IsOnLine(ReadOnlySpan<char> line);

    /// <summary>
    /// The reference a comment's text (without its <c>#</c>) starts with, or null: its name is judged by the value shapes
    /// alone, and the comment's judgement starts after it. One whose spans don't fit the comment is no reference: the whole
    /// comment is judged.
    /// </summary>
    public abstract HostReferencePrefix? AtCommentStart(string comment);

    private sealed class NoReferences : HostReferences
    {
        public override bool IsWholeJsonString(string value) => false;
        public override bool IsOnLine(ReadOnlySpan<char> line) => false;
        public override HostReferencePrefix? AtCommentStart(string comment) => null;
    }
}

/// <summary>A reference at a comment's start: its name's span and the whole reference's length, in the comment's text.</summary>
public readonly record struct HostReferencePrefix(int NameStart, int NameLength, int Length)
{
    /// <summary>The reference lies in the comment, and its name in the reference.</summary>
    internal bool FitsIn(string comment) =>
        NameStart >= 0 && NameLength >= 0 && Length <= comment.Length && NameStart <= Length && NameLength <= Length - NameStart;
}
