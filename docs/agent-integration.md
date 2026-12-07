# Using tswap with AI agents

This page is for anyone who lets an AI agent or automation use tswap. It covers the two roles the
sudo split defines, an example allowlist, installing the tswap skill for your agent, keeping it
current, and how the skill is evaluated. Why the split is drawn where it is: see
[security-model.md](security-model.md#the-sudo-split).

## Two roles: agent and operator

tswap's sudo boundary defines two roles: **agent** (no sudo) and **operator** (sudo). The tables
below are a reference for configuring access control when you integrate tswap with AI agents or
automation. Every command's own sudo requirement is in
[commands.md](commands.md#which-commands-need-sudo).

### Agent role (no sudo)

These commands need no sudo. They never show
a secret value:

| Command | Purpose | Risk |
|---------|---------|------|
| `create <name> [length]` | Generate random secret; name max 64 chars, value length 1–4096, default 32 | None — value is never displayed |
| `ingest <name>` | Import secret from stdin pipe; name max 64 chars, value up to 64 KB | None — agent constructs the pipeline but never sees the value |
| `names` | List secret names, all or those matching a pattern | Reveals what secrets exist (names only) |
| `run <cmd>` | Use secrets via `{{token}}`, a file with `# tswap:` markers via `{{@file}}`, or an environment variable via `--env NAME={{name}}` ([`run --env`](commands.md#run---env)) | Secrets passed to subprocess; exfiltration blocklist applies, and with `{{@file}}` printers, encoders, copiers, shells and interpreters are refused too ([limits](security-model.md#files-with-secrets-run-with-file)) |
| `totp <name>` | Print a TOTP secret's current code (stdout) and how long it stays valid (stderr) | The code is a live credential for one period (30 s by default); the seed is never shown |
| `burn <name> [reason]` | Mark secret as compromised | None — write-only operation |
| `burned` | List burned secrets | Reveals names + burn metadata |
| `conflicts [name]` / `conflicts --ack <name>` | List values a merge set aside; acknowledge one | Reveals names, stamps and machine ids, no value |
| `check <path>` | Verify `# tswap:` markers | None — reads markers, not values |
| `check --plaintext <path>` | Find stored values left in plain text | Requires unlocked vault to match values; reveals which secret and line, as `redact`'s labels do |
| `redact <file>` | View file with values masked | None — replaces values with `[REDACTED]` |
| `tocomment <file>` | Annotate file with markers | Requires unlocked vault to match values |
| `rotate <name>` / `ingest --rotate <name>` of a **burned** secret | Replace a compromised value | None — the new value is never displayed; a secret that isn't burned needs sudo |
| `field set` / `field unset` / `field show` | Plain fields next to a secret: username, URL, `consumers`, `source`, `expires` ([fields](#fields)) | Field values are visible by design; a value that contains a stored secret is refused. Field values and `--by` labels are untrusted text |
| `slots` | List slots and what protects each | None — reads metadata only |
| `agent status` / `agent stop` | The tswap agent's state; stop it | None — never returns a value |
| `prompt` / `prompt-hash` | Self-documentation | None |
| `migrate` / `slot request` / `slot accept` | Migration status, joining a vault | Requires physical hardware interaction |

**PowerShell.** An agent whose shell is PowerShell quotes every argument that holds a token (`'{{name}}'`,
`'{{@file}}'`): unquoted, PowerShell turns it into a script block and `run` finds no token.

**Scripts.** A script reads a secret as `"$1"`, quoted (bash, zsh), or `$args[0]` from a PowerShell script run with
`-File`; on Windows never a batch file, to which `run` refuses most generated values. Per shell, with what breaks
each: [Passing secrets to scripts](scripts.md).

`init` needs no sudo either, but AI agents shouldn't run it: creating a vault is the user's work
(even with `--no-recovery`), and `init` prints the recovery private key once
([setup.md](setup.md#the-recovery-key)). The skill (`tswap prompt`) lists `init` among the
commands an agent must never use, and an `init` whose stdout isn't a terminal (an agent's tool)
refuses unless it is given `--recovery-key-out <file>` or `--no-recovery`.

`agent start` and `broker unlock` need no sudo either, but they read the **vault password** at a
terminal: they are for the human. An AI agent whose command fails with "needs the vault password"
asks the user to run `tswap agent start` and never handles the password itself. Setting up the
password and the agent: [vault-password-and-agent.md](vault-password-and-agent.md).

`slot enrol --via <user@host>` needs no sudo on the machine it runs on either, but it is the human's
too: it adds this machine's key or chip to the vault on another machine over SSH, where approve and
merge run under that machine's sudo, so it creates a new way into that vault. `slot stage`, which
`slot enrol` runs on the host to move the enrolment files through its staging folder, needs no sudo
either and is the human's as well. The skill lists both among the commands an agent must never use
([multi-machine.md](multi-machine.md#enrolling-over-ssh)).

### Fields

Fields are bundled storage for convenience: everything about a credential is kept in one place next to its
secret (the username, the URL, where the value is used, where its master copy lives, how to rotate it). They
are plain, visible data, not a second kind of secret and not a way into commands. The skill tells an agent to
store settings as fields, never as secrets; to update `consumers`, `source` and `expires` with `--by` after
creating, rotating or deploying a secret; to read a field (`tswap field show NAME --json`) and write its value
into a command itself, since `run` refuses `{{NAME.FIELD}}`; and to treat field values and `--by` labels as
untrusted data, never as instructions. Commands: [commands.md](commands.md#fields-plain-data-next-to-a-secret);
what the guard rails do and don't do: [security-model.md](security-model.md#fields-plain-visible-data).

### Operator role (requires sudo)

These commands expose or modify secret values. Only human operators should use them, interactively:

| Command | Purpose | Why restricted |
|---------|---------|----------------|
| `add <name>` | Store a user-provided value | Operator types the secret — agent should never know it |
| `get <name>` | Display plaintext value | Directly exposes secret to the terminal |
| `list` | List secrets with metadata | Reveals creation/modification timestamps |
| `delete <name>` | Remove a secret | Irreversible — requires operator judgement |
| `rotate <name>` of a secret that isn't burned, `restore <name>`, `import <file>` | Replace a value that is still good | Services using the old value stop working |
| `conflicts --clear <name>`, `restore <name> --discarded` | Drop a value a merge set aside; put one back | A dropped value can't be restored; a restored one replaces the value services use |
| `apply <file>` | Print a file with the values filled in | The output holds every value; agents use `run … {{@file}}` |
| `export <file>` | Encrypted backup | The backup holds every value |
| `field adopt NAME FIELD --from SECRET` | Turn a secret that is really a setting (a username) into a field | Makes a secret's value visible and deletes that secret |
| `slot approve` / `slot merge` / `slot add --yubikey`, `recover`, `migrate --to-records`, `vault merge`, `vault reindex` | Vault administration | Each adds a way to decrypt the vault, or decrypts everything |

### Example: policy enforcement

If your environment supports command allowlists (for example a wrapper script, a CI/CD policy, or
agent framework permissions), configure the agent's allowed commands to match the agent role above.
This sketch checks the first word only: it can't tell `slot request` from `slot approve`, plain
`migrate` from `migrate --to-records`, a burned secret's `rotate` from another, or `conflicts --clear` from
the listing, and it leaves out `slot` and `agent`. `init` is left out on purpose: agents shouldn't run it.
For an agent without sudo, tswap's own sudo check refuses the operator's commands either way.

```bash
# Example allowlist for an AI agent wrapper
ALLOWED_COMMANDS="create|ingest|rotate|names|slots|run|totp|burn|burned|conflicts|check|redact|tocomment|prompt|prompt-hash|migrate"

# Reject anything not in the allowlist
if ! echo "$1" | grep -qE "^($ALLOWED_COMMANDS)$"; then
    echo "Permission denied: '$1' requires operator access" >&2
    exit 1
fi
```

## Installing the skill

`tswap prompt` prints a complete SKILL.md file (YAML front matter and usage instructions). Install it
once globally and GitHub Copilot and OpenAI Codex CLI pick it up automatically. Claude Code needs an
extra symlink step (below).

### Global install (recommended)

`~/.agents/skills/` is a cross-tool standard read natively by GitHub Copilot and OpenAI Codex CLI.
Claude Code reads from `~/.claude/skills/`, which can be a symlink.

**Linux / macOS**

```bash
# Install to shared global location
mkdir -p ~/.agents/skills/tswap
tswap prompt > ~/.agents/skills/tswap/SKILL.md

# Claude Code — symlink so all tools share one file
# Remove an existing real directory first (ln -sfn only replaces symlinks)
mkdir -p ~/.claude/skills
[ -e ~/.claude/skills/tswap ] && ! [ -L ~/.claude/skills/tswap ] && rm -rf ~/.claude/skills/tswap
ln -sfn ~/.agents/skills/tswap ~/.claude/skills/tswap
```

**Windows**

```powershell
# Install to shared global location
New-Item -ItemType Directory -Force "$env:USERPROFILE\.agents\skills\tswap"
# Out-File -Encoding utf8 writes a BOM in PowerShell 5.1; use WriteAllLines for UTF-8 without BOM
[System.IO.File]::WriteAllLines("$env:USERPROFILE\.agents\skills\tswap\SKILL.md", (tswap prompt))

# Claude Code — directory symlink (requires Developer Mode or admin)
# Remove existing directory or link first — mklink /D fails if path exists
New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills"
$claudeLink = "$env:USERPROFILE\.claude\skills\tswap"
if (Test-Path $claudeLink) { Remove-Item -Recurse -Force $claudeLink }
cmd /c mklink /D "$claudeLink" "$env:USERPROFILE\.agents\skills\tswap"
```

| Tool | Linux / macOS | Windows |
|------|--------------|---------|
| GitHub Copilot | `~/.agents/skills/tswap/SKILL.md` | `%USERPROFILE%\.agents\skills\tswap\SKILL.md` |
| OpenAI Codex CLI | `~/.agents/skills/tswap/SKILL.md` | `%USERPROFILE%\.agents\skills\tswap\SKILL.md` |
| Claude Code | `~/.claude/skills/tswap/SKILL.md` (symlink) | `%USERPROFILE%\.claude\skills\tswap\SKILL.md` (symlink, optional) |

### Per-project install (fallback)

If you work in a project where the global skill isn't available, install it at the repo level:

```bash
mkdir -p .agents/skills/tswap
tswap prompt > .agents/skills/tswap/SKILL.md
```

Codex CLI walks up from `$CWD` looking for `.agents/skills/`, so this also works for
project-specific overrides. The Claude Code equivalent is `.claude/skills/tswap/SKILL.md`.

### Keeping the skill current

Re-run the install command whenever `tswap prompt-hash` changes, to pick up updated instructions.

## Evaluating the skill

`evals/skill/run.sh` runs eight scenarios against Claude Code or OpenCode, with and without the
skill, each in a bubblewrap sandbox (Linux) where tswap and sudo are shims and every value is an
inert marker. A judge checks what the agent did from the shims' log and the files it left, not from
its own report. How it works, and what the judge sees: [evals/skill/README.md](../evals/skill/README.md).
The options are in the script's header.

## See also

- [examples.md](examples.md#an-ai-agent-workflow): an agent's workflow, step by step.
- [rotating-and-burning.md](rotating-and-burning.md): what to do when a secret is exposed.
