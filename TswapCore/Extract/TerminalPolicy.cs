namespace TswapCore.Extract;

/// <summary>Brief B3d (#171), D1/D2: the operator's <c>attach_ptrace_check</c> setting.</summary>
public enum PtraceCheck { Off, Warn, Refuse }

/// <summary>Brief B3d (#171): the operator's policy for rule add|move attach-setting's environment checks.</summary>
public sealed record TerminalPolicy(PtraceCheck Ptrace, bool PtraceSet, IReadOnlyList<string> AllowedTerminals,
    IReadOnlyList<string> Variables, IReadOnlyList<string> Programs)
{
    public static TerminalPolicy Default { get; } = new(PtraceCheck.Warn, false, [], [], []);

    /// <summary>The file's word for a setting: <c>off</c>, <c>warn</c> or <c>refuse</c>.</summary>
    public static string Word(PtraceCheck check) => check switch
    {
        PtraceCheck.Off => "off",
        PtraceCheck.Warn => "warn",
        _ => "refuse",
    };

    /// <summary>The setting a word names (ordinal, lower-case only); null for anything else.</summary>
    public static PtraceCheck? Parse(string word) => word switch
    {
        "off" => PtraceCheck.Off,
        "warn" => PtraceCheck.Warn,
        "refuse" => PtraceCheck.Refuse,
        _ => null,
    };

    public override string ToString() =>
        $"TerminalPolicy({Word(Ptrace)}, set {PtraceSet}, {AllowedTerminals.Count}, {Variables.Count}, {Programs.Count})";
}
