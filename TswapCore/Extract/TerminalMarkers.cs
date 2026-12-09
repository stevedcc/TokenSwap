namespace TswapCore.Extract;

/// <summary>Brief B3d (#171), D3: a built-in value marker, a variable whose value matches ignoring ASCII case.</summary>
public sealed record ValueMarker(string Name, string Value);

/// <summary>
/// Brief B3d (#171), D3: one of the thirteen terminals <c>rule add|move attach-setting</c> refuses by default: its name (the
/// <c>attach_allow_terminals</c> entry), how its texts show it, and its markers.
/// </summary>
public sealed record TerminalGroup(string Name, string Shown, IReadOnlyList<string> Variables, IReadOnlyList<ValueMarker> Values,
    IReadOnlyList<string> Programs)
{
    public override string ToString() => $"TerminalGroup({Name})";
}

/// <summary>
/// Brief B3d (#171), D3: B3c's chain-check markers (brief B3c D3), unchanged, grouped under thirteen names. Name-only
/// variables match a process's <c>environ</c> entry by name (bytes, case-sensitive, any value or none); value markers
/// match the name and the whole value ignoring ASCII case; programs are <c>comm</c> prefixes ignoring ASCII case.
/// </summary>
public static class TerminalMarkers
{
    // Each marker from the project's own source or documentation (brief B3c D3). The comm prefixes as B3c built them: tmux
    // renames itself "tmux: server" or "tmux: client" (prctl(PR_SET_NAME)); screen's comm stays "screen"; Emacs runs as
    // emacs-<version>, emacs-<variant> or emacs-<version>-<variant>; Debian's Vim as vim.basic or vim.gtk3. nvim doesn't
    // start with vim, so the neovim and vim groups don't overlap.
    public static IReadOnlyList<TerminalGroup> Groups { get; } =
    [
        new("tmux", "tmux", ["TMUX"], [], ["tmux"]),
        new("screen", "GNU Screen", ["STY"], [], ["screen"]),
        new("zellij", "Zellij", ["ZELLIJ", "ZELLIJ_SESSION_NAME", "ZELLIJ_SESSION_ID", "ZELLIJ_SOCKET_DIR"], [], ["zellij"]),
        new("dtach", "dtach", [], [], ["dtach"]),
        new("abduco", "abduco", ["ABDUCO_SESSION", "ABDUCO_SOCKET"], [], ["abduco"]),
        new("vscode", "VS Code's terminal", [], [new("TERM_PROGRAM", "vscode")], []),
        new("jetbrains", "a JetBrains IDE's terminal", [], [new("TERMINAL_EMULATOR", "JetBrains-JediTerm")], []),
        new("kitty", "kitty", ["KITTY_WINDOW_ID", "KITTY_PID", "KITTY_LISTEN_ON", "KITTY_PUBLIC_KEY"], [], ["kitty"]),
        new("wezterm", "WezTerm", ["WEZTERM_PANE", "WEZTERM_UNIX_SOCKET"], [], ["wezterm"]),
        new("konsole", "Konsole", ["KONSOLE_DBUS_SERVICE", "KONSOLE_DBUS_SESSION", "KONSOLE_DBUS_WINDOW", "KONSOLE_VERSION"], [], ["konsole"]),
        new("neovim", "Neovim's terminal", ["NVIM", "NVIM_LISTEN_ADDRESS"], [], ["nvim"]),
        new("vim", "Vim's terminal", ["VIM_TERMINAL"], [], ["vim", "gvim"]),
        new("emacs", "an Emacs terminal or shell", ["INSIDE_EMACS"], [], ["emacs"]),
    ];

    /// <summary>The thirteen names, in D3's order.</summary>
    public static IReadOnlyList<string> Names { get; } = [.. Groups.Select(g => g.Name)];

    /// <summary>The group of a name (ordinal); null when it isn't one of the thirteen.</summary>
    public static TerminalGroup? Find(string name) => Groups.FirstOrDefault(g => string.Equals(g.Name, name, StringComparison.Ordinal));
}
