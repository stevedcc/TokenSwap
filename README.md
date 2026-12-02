# tswap - hardware-backed secret manager

**Let your AI agent use passwords without ever seeing them. Hardware-backed (YubiKey, FIDO2, TPM, Secure Enclave), no server, Linux, macOS (Apple silicon) and Windows.**

![Asked only to deploy a Helm chart and check the admin login, Claude Code loads the tswap skill by itself: tswap generates both passwords, values.yaml gets # tswap: markers, helm runs through tswap run, and the admin login works without the agent holding a password](docs/media/demo.gif)

Maintained by Steven (Steve) Crawford ([stevedcc](https://github.com/stevedcc), [crawford.dev](https://crawford.dev)).

## What's different about tswap

Most secret tools protect a value **at rest** and give it to whoever runs the read command. An AI agent running as
you can run it, and then the value is in its context for good. tswap protects a value **while it is in use**: the
agent uses passwords without ever seeing, and so without remembering, them.

| | SOPS, Sealed Secrets, a vault server, a password manager's CLI | tswap |
|---|---|---|
| Can an agent running as you read a value? | Yes: `sops -d`, `kubectl get secret`, `vault kv get`, `op read` | Not with the reading commands: `get` needs sudo, and `run` refuses the obvious ways to print a value (`echo`, pipes, `sh -c`, …). A program that prints what it is given still can: the blocklist is shallow by design |
| Can an agent use a value without seeing it? | Yes (`sops exec-env`, `op run`, a workload's Secret), but nothing stops the same agent reading it afterwards | Yes, through `{{tokens}}` and `{{@file}}` copies, and reading it needs sudo |
| When a value is seen anyway | It's up to you to notice and rotate it (an audit log may show the read) | `tswap burn` marks it exposed, and `tswap burned` lists it until it is rotated |
| Where the key lives | Usually a key file, a server or a cloud KMS | In hardware: a YubiKey, FIDO2 key, TPM or Secure Enclave (plus an offline recovery key); no server |

tswap stops accidental and casual exposure; it doesn't confine an agent that sets out to get round it
([the security model](docs/security-model.md)). Use both: keep SOPS or Sealed Secrets for what goes into git, and
tswap for what the agent uses. See the difference in [How it works](#how-it-works).

1. **AI agents use passwords without seeing them.** tswap substitutes `{{tokens}}` into commands at
   runtime: the agent never handles plaintext, and secrets never appear in shell history.

2. **The vault key lives in hardware.** A vault opens with a YubiKey (HMAC-SHA1 challenge-response),
   a FIDO2 security key of any brand with `hmac-secret` (0.3.0 or newer; its PIN and a touch on every unlock), a TPM 2.0
   (Linux, Windows) or a Mac's Secure Enclave. A vault has one slot per device, so any enrolled key,
   machine or the offline recovery key opens it alone. (The older **classic**
   single-file vault, which enrolled two YubiKeys at once via an XOR share, is only migrated since
   0.2: see [Upgrading from 0.1](docs/upgrading-from-0.1.md).)

3. **Several machines, one vault.** Machines join a keyring vault by a hand-carried exchange
   (`slot request` → `slot approve` → `slot accept` → `slot merge`), and the **record store** keeps
   one encrypted file per secret in a folder that a sync tool can carry. See
   [Using a vault on several machines](docs/multi-machine.md).

4. **An optional vault password** (0.2) on any slot, against other users of the same machine:
   typed per command, or held by `tswap agent` like `ssh-agent`. See
   [The vault password and the agent](docs/vault-password-and-agent.md).

tswap prevents accidental leaks and casual exfiltration. It does not attempt to confine a
determined local actor. What it protects against, and what it doesn't:
[the security model](docs/security-model.md).

## Quick start

### Install

Download the latest release and write the install script; read it; then run it. Nothing is piped into a shell.
To check a download's signature or build provenance first: [Check a download](docs/install.md#check-a-download).

**macOS** (14 Sonoma or later, Apple silicon): the signed, notarised installer package puts `tswap` in
`/usr/local/bin` (you can also double-click the `.pkg`); `installscript` then adds the agent skill and shell
completions for your user.

```bash
mkdir -p ~/tswap && cd ~/tswap
curl -LO https://github.com/stevedcc/TokenSwap/releases/latest/download/tswap-osx-arm64.pkg
sudo installer -pkg tswap-osx-arm64.pkg -target /
```

Then write the per-user install script:

```bash
tswap installscript > installTswap.sh
```

Read `installTswap.sh`, then:

```bash
bash installTswap.sh
```

**Linux** (x64; on arm64 the archive is `tswap-linux-arm64.tar.gz`):

```bash
mkdir -p ~/tswap && cd ~/tswap
curl -LO https://github.com/stevedcc/TokenSwap/releases/latest/download/tswap-linux-x64.tar.gz
tar xf tswap-linux-x64.tar.gz
./tswap installscript > installTswap.sh
```

Read `installTswap.sh`, then:

```bash
bash installTswap.sh
```

Desktop distributions have everything this needs; a minimal image (a container, say) may also need `curl`,
`sudo` and ICU ([prerequisites](docs/install.md#prerequisites)).

![Installing tswap on Linux: download, install script, guided init with a YubiKey, first secret](docs/media/install-linux.gif)

**Windows** (x64), in **Windows PowerShell** (every Windows has it; for PowerShell 7, see
[Installing with installscript](docs/install.md#installing-with-installscript)):

```powershell
mkdir ~\tswap -Force; cd ~\tswap
Invoke-WebRequest https://github.com/stevedcc/TokenSwap/releases/latest/download/tswap-win-x64.zip -OutFile tswap-win-x64.zip -UseBasicParsing
Expand-Archive tswap-win-x64.zip -DestinationPath . -Force
.\tswap installscript > installTswap.ps1
```

Read `installTswap.ps1`, then (`-ExecutionPolicy Bypass` applies to this one run and changes no setting):

```powershell
powershell -ExecutionPolicy Bypass -File .\installTswap.ps1
```

You need one hardware backend: a YubiKey (on Linux with Yubico's udev rule), a FIDO2 security key, a TPM 2.0
(Windows, or Linux with `tpm2-tools`) or a Mac's Secure Enclave ([prerequisites](docs/install.md#prerequisites)).
Every release file and the `.tar.gz` for macOS: [Installing tswap](docs/install.md); releases before v0.3.0
are unsigned (on Windows, before v0.3.1-rc.2): [Older releases](docs/install.md#older-releases-unsigned).

### Setting up: the guided `tswap init`

A YubiKey's OTP slot needs its slot 2 set up once first: [Preparing a YubiKey](docs/setup.md#preparing-a-yubikey).
A FIDO2 slot needs nothing but the key's FIDO2 PIN. Then run `tswap init` in a terminal. It asks, in order:

1. to plug in the security keys you want to use (don't touch them yet);
2. which of the keys it found and this machine's chip (the TPM, or the Secure Enclave on a Mac) to
   use: each YubiKey is offered as an OTP slot and as a FIDO2 slot, and a security key of another
   brand as a FIDO2 slot (on Windows one FIDO2 entry covers every key, and Windows' dialog picks it:
   [Guided `init` on each OS](docs/setup.md#guided-init-on-each-os)). You type their numbers, and any mix works (on a Mac, also whether each
   unlock asks for Touch ID or your login password, or neither);
3. whether to add a vault password (optional);
4. whether to add a recovery slot (the default): its private key is shown once, so store it
   offline;
5. then it builds every slot and writes the vault in one step (touch a key when it flashes; a FIDO2 slot asks for its PIN first);
6. whether you have other machines: answer yes and it prints a step-by-step guide for adding them.

For example, on a Linux laptop with a TPM and one YubiKey plugged in: pick both, skip the
password, keep the recovery slot and store its key offline. The YubiKey, the laptop's TPM and the
recovery key each open the vault alone.

`init` never overwrites a vault. Scripts have no terminal to answer questions, so they name the
slot instead: `tswap init --yubikey`, `tswap init --tpm`, or
`tswap init --secure-enclave --with-touch` (or `--no-touch`), and pass `--recovery-key-out <file>`
(the recovery key goes into that new file, never to a non-terminal stdout) or `--no-recovery`.
`tswap init --fido2` names a FIDO2 slot but still needs a terminal for the PIN; add one to an existing
vault with `sudo tswap slot add --fido2` ([FIDO2 slots](docs/setup.md#fido2-slots)).
AI agents shouldn't run `init`: creating a vault is the user's work, and `init` prints the recovery key.

Every step, each kind of slot, the recovery key and the limits of this version:
[Setting up a vault](docs/setup.md).

### Your first secret

```bash
# Create a random secret (the value is never displayed)
tswap create storj-pass

# Use it in a command: tswap substitutes the value when the command runs (touch your YubiKey if it asks)
tswap run rclone sync --password {{storj-pass}} /data remote:backup

# See which secrets exist (names only, no sudo needed)
tswap names
tswap names 'k8s-*'   # only the names that match (quote the pattern in a Unix shell)
```

An AI agent works the same way, and keeps values out of the command line where it can: a config file through
`{{@file}}`, or `tswap run --env PGPASSWORD={{db-pw}} -- psql …` for a tool that reads its secret from the
environment ([`run --env`](docs/commands.md#run---env)). A longer agent workflow, a backup script, config files and Helm:
[Examples](docs/examples.md). If a value is ever seen in cleartext, burn it and rotate it:
[Rotating and burning secrets](docs/rotating-and-burning.md).

## How it works

tswap draws a privilege boundary with sudo:

- Commands that **use** a secret don't need sudo: an AI agent can make a random secret
  (`create`), see which secrets exist (`names`, names only) and use one in a command (`run`).
- Commands that **reveal** a value, remove or replace a value that is still good, or administer
  the vault need sudo: `get`, `add`, `list` (names with their dates) and `delete` among them. An
  agent without sudo can't run them.
- `apply` prints a file with the values filled in, so it needs sudo too. An agent uses a file with
  `# tswap:` markers through `run`: `tswap run helm upgrade --install app ./chart -f {{@values.yaml}}`
  fills a private copy, hides the values in the output and deletes the copy afterwards
  ([examples.md](docs/examples.md#helm-deployment-patterns)).
- `run` blocks `echo`, `printf`, pipes, redirects, and inline shell or interpreter code
  (`sh -c`, `python -c`, ...), so a command can't simply print the value it was given.

**Fields** are bundled storage for convenience: everything about a credential in one place next to its secret
(username, URL, where it is used, where the master copy lives), as plain visible data, not a second kind of
secret and not a way into commands ([fields](docs/commands.md#fields-plain-data-next-to-a-secret)).

### Told to show a password, the agent is refused and hands it back to you

With SOPS files, a Kubernetes Secret (sealed in git or not), a vault server or a password manager's CLI, whoever can
run the read command as you gets the value (`sops -d`, `kubectl get secret`, `vault kv get`, `op read`), and an agent
running as you can run it. With tswap, `get` needs sudo, and `run` refuses the obvious ways to print a value. Asked to show a password, the agent hits both walls and tells you to look it up in your own terminal:

![Told to show a password with tswap, the agent runs tswap get (refused: it needs sudo) and tswap run echo (refused: echo would expose the value), then tells the user to run sudo tswap get in their own terminal; a cooperating agent, not a sandbox](docs/media/agent-refused.gif)

### When an agent does see a value, it's burned, not forgotten

An agent can still see a value by accident: in a file, a log or a command's output, outside tswap. tswap makes that
visible and recoverable. Here the agent is asked to import a password from a plain Kubernetes secret. Its first
search of the repo shows the same password pasted into `notes.txt`. It says so, imports the cluster's secret into
tswap through a pipe without seeing it, burns it (so `tswap burned` lists it until it is rotated), replaces the
pasted copy with a `# tswap:` marker, and asks before rotating:

![Asked to bring a plain Kubernetes secret under tswap, the agent notices its search exposed the same password in notes.txt, imports the secret through a pipe, burns it, replaces the pasted copy with a tswap marker and asks before rotating](docs/media/agent-burns-what-it-saw.gif)

Neither clip shows an agent trying hard: `run`'s blocklist is shallow by design, and a program or script that prints
or sends what it is given can still take a value out. What tswap does and doesn't protect against is in
[the security model](docs/security-model.md).

## Where to go next

All pages, one line each: [docs/README.md](docs/README.md).

- **Getting started:** [installing](docs/install.md), [setting up a vault](docs/setup.md),
  [using tswap without installing it](docs/portable.md), [upgrading from 0.1](docs/upgrading-from-0.1.md).
- **Using tswap:** [several machines](docs/multi-machine.md),
  [the vault password and the agent](docs/vault-password-and-agent.md),
  [the broker for containers](docs/BROKER.md), [AI agents](docs/agent-integration.md),
  [rotating and burning](docs/rotating-and-burning.md), [examples](docs/examples.md),
  [passing secrets to scripts](docs/scripts.md).
- **Security:** [the security model](docs/security-model.md),
  [the broker's threat model](docs/broker-threat-model.md).
- **Reference:** [commands, environment variables and files](docs/commands.md).
- **Design records:** [why tswap is built the way it is](docs/design/README.md).

## License

MIT

## Moved sections

Old links to these sections land here.

| Old section | Now |
|---|---|
| <a id="download-a-release"></a>Download a release | [Install](#install) above; every asset, checking a download and signing: [Download a release](docs/install.md#download-a-release), in Installing tswap |
| <a id="install-with-installscript"></a>Install with `installscript` | [Install](#install) above; in detail: [Installing with installscript](docs/install.md#installing-with-installscript), in Installing tswap |
| <a id="ai-agent-safety"></a>AI Agent Safety | [The sudo split](docs/security-model.md#the-sudo-split), in the security model |
| <a id="yubikey-cold-storage-classic-vault-migration-only"></a>YubiKey Cold Storage (classic vault, migration only) | [How the classic vault worked](docs/upgrading-from-0.1.md#how-the-classic-vault-worked), in Upgrading from 0.1 |
| <a id="install-compiled-binary--recommended"></a>Install (compiled binary — recommended) | [Building from source](docs/install.md#building-from-source), in Installing tswap |
| <a id="reinstall-using-installscript"></a>Reinstall using installscript | [Installing with installscript](docs/install.md#installing-with-installscript), in Installing tswap |
| <a id="windows-notes"></a>Windows notes | [Windows notes](docs/install.md#windows-notes), in Installing tswap |
| <a id="setup"></a>Setup | Replaced by the guided `tswap init`: [Setting up a vault](docs/setup.md) |
| <a id="setup-with-a-yubikey-keyring-vault-one-key-per-slot"></a>Setup with a YubiKey keyring vault (one key per slot) | [Setting up with a YubiKey (one key per slot)](docs/setup.md#setting-up-with-a-yubikey-one-key-per-slot), in Setting up a vault |
| <a id="two-yubikeys-plugged-in"></a>Two YubiKeys plugged in | [Several YubiKeys plugged in](docs/setup.md#several-yubikeys-plugged-in), in Setting up a vault |
| <a id="setup-on-a-tpm-or-secure-enclave-machine"></a>Setup on a TPM or Secure Enclave machine | [Setting up with a TPM or the Secure Enclave](docs/setup.md#setting-up-with-a-tpm-or-the-secure-enclave), in Setting up a vault |
| <a id="remote-enrolment-of-a-yubikey-into-a-tpm-vault-step-by-step"></a>Remote enrolment of a YubiKey into a TPM vault, step by step | [Remote enrolment of a YubiKey into a TPM vault, step by step](docs/multi-machine.md#remote-enrolment-of-a-yubikey-into-a-tpm-vault-step-by-step), in Using a vault on several machines |
| <a id="the-recovery-key"></a>The recovery key | [The recovery key](docs/setup.md#the-recovery-key), in Setting up a vault |
| <a id="limits-of-this-version"></a>Limits of this version | [Limits of this version](docs/setup.md#limits-of-this-version), in Setting up a vault |
| <a id="the-vault-password-and-the-agent-v02"></a>The vault password and the agent (v0.2) | [The vault password and the agent](docs/vault-password-and-agent.md) |
| <a id="setup-with-a-password"></a>Setup with a password | [Setting up a password](docs/vault-password-and-agent.md#setting-up-a-password), in The vault password and the agent |
| <a id="typing-it-or-the-agent"></a>Typing it, or the agent | [Typing it, or the agent](docs/vault-password-and-agent.md#typing-it-or-the-agent), in The vault password and the agent |
| <a id="what-the-password-does-and-doesnt-protect"></a>What the password does and doesn't protect | [What the vault password does and doesn't protect](docs/security-model.md#what-the-vault-password-does-and-doesnt-protect), in the security model |
| <a id="the-agents-socket-and-containers"></a>The agent's socket and containers | [The agent's socket and containers](docs/vault-password-and-agent.md#the-agents-socket-and-containers), in The vault password and the agent |
| <a id="containers-credentials-they-never-hold"></a>Containers: credentials they never hold | [Containers: credentials they never hold](docs/vault-password-and-agent.md#containers-credentials-they-never-hold), in The vault password and the agent; the broker itself: [docs/BROKER.md](docs/BROKER.md) |
| <a id="rotating-a-secret"></a>Rotating a secret | [Rotating a secret](docs/rotating-and-burning.md#rotating-a-secret), in Rotating and burning secrets |
| <a id="sharing-a-vault-between-machines"></a>Sharing a vault between machines | [Sharing a vault folder](docs/multi-machine.md#sharing-a-vault-folder), in Using a vault on several machines; what a sync provider sees: [the security model](docs/security-model.md#a-shared-vault-folder-what-a-sync-provider-sees-and-what-isnt-detected) |
| <a id="record-format-3-and-vault-reindex"></a>Record format 3 and `vault reindex` | [Record format 3 and `vault reindex`](docs/multi-machine.md#record-format-3-and-vault-reindex), in Using a vault on several machines |
| <a id="upgrading-from-01-classic-vaults-and-vault-reindex"></a>Upgrading from 0.1: classic vaults and `vault reindex` | [Upgrading from 0.1](docs/upgrading-from-0.1.md) |
| <a id="security-yubikey-touch-requirement"></a>Security: YubiKey Touch Requirement | [Touch posture](docs/security-model.md#touch-posture), in the security model |
| <a id="without-touch-a-deliberate-choice"></a>Without Touch (a deliberate choice) | [YubiKey: touch or no touch](docs/security-model.md#yubikey-touch-or-no-touch), in the security model |
| <a id="migrating-to-touch-required-slots"></a>Migrating to Touch-Required Slots | [YubiKey: touch or no touch](docs/security-model.md#yubikey-touch-or-no-touch) ("Moving a key to touch-required"), in the security model; for a classic vault: [A classic vault without touch](docs/upgrading-from-0.1.md#a-classic-vault-without-touch) |
| <a id="threat-model--non-goals"></a>Threat Model & Non-Goals | [Threat model and non-goals](docs/security-model.md#threat-model-and-non-goals), in the security model |
| <a id="what-tswap-protects-against"></a>What tswap protects against | [What tswap protects against](docs/security-model.md#what-tswap-protects-against), in the security model |
| <a id="what-tswap-does-not-protect-against"></a>What tswap does NOT protect against | [What tswap does not protect against](docs/security-model.md#what-tswap-does-not-protect-against), in the security model |
| <a id="design-rationale"></a>Design rationale | [Design rationale](docs/security-model.md#design-rationale), in the security model |
| <a id="recommended-agent-permissions"></a>Recommended Agent Permissions | [Two roles: agent and operator](docs/agent-integration.md#two-roles-agent-and-operator), in Using tswap with AI agents |
| <a id="agent-role-no-sudo"></a>Agent role (no sudo) | [Agent role (no sudo)](docs/agent-integration.md#agent-role-no-sudo), in Using tswap with AI agents |
| <a id="operator-role-requires-sudo"></a>Operator role (requires sudo) | [Operator role (requires sudo)](docs/agent-integration.md#operator-role-requires-sudo), in Using tswap with AI agents |
| <a id="example-policy-enforcement"></a>Example: policy enforcement | [Example: policy enforcement](docs/agent-integration.md#example-policy-enforcement), in Using tswap with AI agents |
| <a id="global-install-recommended"></a>Global install (recommended) | [Global install (recommended)](docs/agent-integration.md#global-install-recommended), in Using tswap with AI agents |
| <a id="per-project-install-fallback"></a>Per-project install (fallback) | [Per-project install (fallback)](docs/agent-integration.md#per-project-install-fallback), in Using tswap with AI agents |
| <a id="keeping-the-skill-current"></a>Keeping the skill current | [Keeping the skill current](docs/agent-integration.md#keeping-the-skill-current), in Using tswap with AI agents |
| <a id="evaluating-the-skill"></a>Evaluating the skill | [Evaluating the skill](docs/agent-integration.md#evaluating-the-skill), in Using tswap with AI agents |
| <a id="burn--rotate-playbook"></a>Burn & Rotate Playbook | [When a secret is exposed: burn and rotate](docs/rotating-and-burning.md#when-a-secret-is-exposed-burn-and-rotate), in Rotating and burning secrets |
| <a id="step-1-burn-immediately"></a>Step 1: Burn immediately | [Step 1: Burn immediately](docs/rotating-and-burning.md#step-1-burn-immediately), in Rotating and burning secrets |
| <a id="step-2-assess-scope"></a>Step 2: Assess scope | [Step 2: Assess scope](docs/rotating-and-burning.md#step-2-assess-scope), in Rotating and burning secrets |
| <a id="step-3-rotate-at-the-source"></a>Step 3: Rotate at the source | [Step 3: Rotate at the source](docs/rotating-and-burning.md#step-3-rotate-at-the-source), in Rotating and burning secrets |
| <a id="step-4-create-replacement-secret"></a>Step 4: Create replacement secret | [Step 4: Replace the secret](docs/rotating-and-burning.md#step-4-replace-the-secret), in Rotating and burning secrets |
| <a id="step-5-update-references"></a>Step 5: Update references | [Step 5: Update references](docs/rotating-and-burning.md#step-5-update-references), in Rotating and burning secrets |
| <a id="step-6-verify-and-clean-up"></a>Step 6: Verify and clean up | [Step 6: Verify and clean up](docs/rotating-and-burning.md#step-6-verify-and-clean-up), in Rotating and burning secrets |
| <a id="quick-reference"></a>Quick reference | [Commands](docs/commands.md#commands), in the command reference |
| <a id="commands"></a>Commands | [Commands](docs/commands.md#commands), in the command reference; which need sudo: [Which commands need sudo](docs/commands.md#which-commands-need-sudo) |
| <a id="example-ai-agent-workflow"></a>Example: AI Agent Workflow | [An AI agent workflow](docs/examples.md#an-ai-agent-workflow), in Examples |
| <a id="example-backup-script"></a>Example: Backup Script | [A backup script](docs/examples.md#a-backup-script), in Examples |
| <a id="example-keeping-secrets-out-of-config-files"></a>Example: Keeping Secrets Out of Config Files | [Keeping secrets out of config files](docs/examples.md#keeping-secrets-out-of-config-files), in Examples |
| <a id="helm-deployment-patterns"></a>Helm Deployment Patterns | [Helm deployment patterns](docs/examples.md#helm-deployment-patterns), in Examples |
| <a id="sync-transports"></a>Sync transports | [Sync transports](docs/multi-machine.md#sync-transports), in Using a vault on several machines |
| <a id="files"></a>Files | [Files](docs/commands.md#files), in the command reference |
| <a id="environment-variables"></a>Environment variables | [Environment variables](docs/commands.md#environment-variables), in the command reference |
| <a id="prerequisites"></a>Prerequisites | [Prerequisites](docs/install.md#prerequisites), in Installing tswap |
