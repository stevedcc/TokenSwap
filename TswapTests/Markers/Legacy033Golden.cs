namespace TswapTests.Markers;

/// <summary>
/// Brief T73 Task 2 (#171): each generated input's outcome, recorded once (2026-12-06) from tag v0.3.3
/// (29ff9b3b79614724779c43118b0703bd4449381a) built in Debug, in test mode, from an exported tree (the brief's ruling 3:
/// the released binary runs `apply` only under sudo on a real vault). The commands, bash, Linux x64:
///
///   S=/tmp/t73-v033; test ! -e "$S" || exit 1
///   mkdir -p "$S/src" "$S/cfg" "$S/in"
///   git archive v0.3.3 | tar -x -C "$S/src"
///   dotnet build -c Debug "$S/src/TswapCli/TswapCli.csproj"
///   B=$(find "$S/src/TswapCli/bin/Debug" -type f -name tswap -print -quit); test -x "$B" || exit 1
///   export TSWAP_TEST_KEY=0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
///   export TSWAP_TEST_SUDO_BYPASS=1 TSWAP_CONFIG_DIR="$S/cfg"
///   P='correct horse battery staple'
///   printf '%s\n%s\n' "$P" "$P" | "$B" init --tpm --password --no-recovery
///   printf '%s\n' "$P" | TSWAP_TEST_TERMINAL=1 "$B" create db-pw
///   # each input written to "$S/in/<n>.yaml" (n its row index below, no final line break), then:
///   for f in "$S"/in/*.yaml; do
///     printf '%s\n' "$P" | TSWAP_TEST_TERMINAL=1 "$B" apply "$f" >/dev/null 2>"$f.err"
///     rc=$?; echo "${f##*/} exit=$rc"
///   done
///   rm -r /tmp/t73-v033
///
/// An outcome is read from the exit code and the .err file only: exit 1 with "Unknown marker" or the dotted text is
/// Refused; exit 0 with "appears already populated" is SkipsPopulated; exit 0 with no warning is Filled.
/// Never edit a row by hand: re-record it. Rows 102 to 129 (brief B5c, the 'env' word) were recorded on 2026-12-13 with
/// the same commands, the earlier rows kept as they were.
/// </summary>
internal static class Legacy033Golden
{
    public static readonly IReadOnlyList<(string Input, Legacy033Outcome Outcome)> Rows =
    [
        ("k: \"\"  # tswap: db-pw:json", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:json", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:json", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:json\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:json\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:plain", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:plain", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:plain", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:plain\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:plain\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:json:plain", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:json:plain", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:json:plain\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:json:plain\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:single", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:single", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:single", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:single\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:single\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:previous:json", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:previous:json", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:previous:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:previous:json", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:json\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:json\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:previous:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:previous:plain", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:previous:plain", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:previous:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:previous:plain", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:plain\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:plain\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:previous:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:previous:json:plain", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:previous:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:previous:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:previous:json:plain", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:json:plain\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:json:plain\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:previous:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:previous:single", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:previous:single", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:previous:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:previous:single", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:single\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:single\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:previous:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:totp:json", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:totp:json", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:totp:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:totp:json", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:totp:json\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:totp:json\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:totp:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:totp:single", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:totp:single", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:totp:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:totp:single", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:totp:single\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:totp:single\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:totp:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:discarded:json", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:discarded:json", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:discarded:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:discarded:json", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:json\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:json\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:discarded:json", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:discarded:plain", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:discarded:plain", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:discarded:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:discarded:plain", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:plain\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:plain\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:discarded:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:discarded:json:plain", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:discarded:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:discarded:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:discarded:json:plain", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:json:plain\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:json:plain\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:discarded:json:plain", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:discarded:single", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:discarded:single", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:discarded:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:discarded:single", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:single\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:single\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:discarded:single", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw", Legacy033Outcome.Filled),
        ("k: \"\"  # tswap: db-pw:bogus", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw\"", Legacy033Outcome.SkipsPopulated),
        // Brief B5c Task 1 (2026-12-13): the env word's rows, recorded with the same commands as rows 102 to 129.
        ("k: \"\"  # tswap: db-pw:env", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:env", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:env", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:env", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:env\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:env\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:env", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:previous:env", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:previous:env", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:previous:env", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:previous:env", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:env\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:previous:env\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:previous:env", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:totp:env", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:totp:env", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:totp:env", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:totp:env", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:totp:env\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:totp:env\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:totp:env", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap: db-pw:discarded:env", Legacy033Outcome.Refused),
        ("k: ''  # tswap: db-pw:discarded:env", Legacy033Outcome.Refused),
        ("k: \"\"  #tswap:db-pw:discarded:env", Legacy033Outcome.Refused),
        ("k: \"\"  # tswap : db-pw:discarded:env", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:env\"", Legacy033Outcome.Refused),
        ("\"k\": \"# tswap: db-pw:discarded:env\",", Legacy033Outcome.Refused),
        ("k: \"x\"  # tswap: db-pw:discarded:env", Legacy033Outcome.Refused),
    ];
}
