# Using a vault on several machines

This page is for anyone who wants one vault on more than one machine, or more than one kind of
hardware. It covers joining another machine with hand-carried files, enrolling a YubiKey into a
TPM vault from another desk, sharing a vault folder through a sync tool, a network share or a plain
copy, the merge rules, which sync transports are safe, and record format 3 with `vault reindex`.

Set up the first machine before you start: [setup.md](setup.md). What a sync provider can see, and
what tswap doesn't detect yet in a shared folder, is in
[security-model.md](security-model.md#a-shared-vault-folder-what-a-sync-provider-sees-and-what-isnt-detected).
If the vault has a vault password, joining needs its `vault-password` file: see
[Joining with a password](vault-password-and-agent.md#joining-with-a-password).

## Two ways to share a vault

- **Each machine keeps its own copy**, and you carry small files between them: a new machine
  joins with four `slot` commands, and `vault merge` folds one copy's secrets into another.
- **The machines share one vault folder**, which a sync tool, a network share or a plain copy
  carries. A new slot or a new secret reaches every machine with the next sync.

Either way, each machine keeps its own `config.json` (its own slot, its origin id, its clock),
and it is never shared.

## Joining another machine

Another machine joins the vault in four steps. "There" is the new machine; "here" is a machine
that already opens the vault.

| Step | Where | Command | What it does |
|---|---|---|---|
| 1 | there | `tswap slot request request.json` | Enrols one plugged-in YubiKey; `--tpm` or `--secure-enclave --with-touch\|--no-touch` enrols that machine's own TPM or Secure Enclave instead. It prints the new slot's fingerprint |
| 2 | here | `sudo tswap slot approve request.json approve.json` | Unlocks the vault and writes the approve file. Compare the fingerprint it prints with step 1's |
| 3 | there | `tswap slot accept approve.json` | Finishes the slot and writes a receipt, `approve.json.receipt.json` (or the path given with `--receipt <file>`, which can't be in the config or vault folder) |
| 4 | here | `sudo tswap slot merge approve.json.receipt.json` | Adds the new slot to this machine's keyring, so this copy opens with the new device too |

- **Move the files yourself** (scp, USB, a paste). Don't drop them in a sync folder: a request
  swapped on the way would get the vault key wrapped to someone else's key. Why carrying them is
  enough: [the design record](design/multi-machine-keying.md#hand-carried-enrolment-v0).
- **Over SSH**, `tswap slot enrol --via <user@host>` on the new machine runs all four steps, with
  the host's sudo and vault prompts on its own terminal ([Enrolling over SSH](#enrolling-over-ssh)). Steps 2 and 4 also take `-` for stdin and stdout
  ([below](#remote-enrolment-of-a-yubikey-into-a-tpm-vault-step-by-step)).
- `tswap slots` lists the slots. `slot accept` prints how many this copy's keyring has now, and warns
  when no recovery slot is among them: usual for a vault made without one, otherwise the approve file
  lost it on the way.
- On Windows, run the `sudo` steps from an administrator prompt, without `sudo`.
- **A machine without a vault:** `slot accept` creates a record vault at `~/.config/tswap/vault`
  (as `init` does). It holds the keyring and no secrets yet. Bring the secrets in with
  `sudo tswap vault merge <copy of the other vault folder>` (see
  [Copying the folder](#copying-the-folder-scp-rsync-or-a-usb-stick)), or join a shared folder
  instead with `tswap slot accept approve.json --vault-dir <shared folder>`.
- **Each machine keeps its own `config.json`.** A copy of a TPM machine's config does not open with
  another machine's TPM: merge receipts instead.
- **A YubiKey for this machine** needs no exchange: plug it in and run `sudo tswap slot add --yubikey`
  ([setup.md](setup.md#setting-up-with-a-yubikey-one-key-per-slot)).
- **This machine's own TPM or Secure Enclave**, on a machine that already opens the vault, needs no
  exchange either: `sudo tswap slot add --tpm` (or `--secure-enclave --with-touch|--no-touch`).

### The files expire, and accept deletes them

- **A request and an approve file are valid for 7 days** from when they were made, each by its
  maker's clock. `slot request` and `slot approve` print when theirs expires. `slot approve` refuses
  an expired request, and `slot accept` refuses an expired pending request or approve file; start
  again with `slot request`. The machines' clocks may differ by up to 10 minutes; a file that says it
  was made further ahead than that is refused too (check the clocks).
- **`slot accept` deletes the approve file it reads** once this machine has joined, and every
  `approve.json` kept in `<config folder>/enrol/` (`slot request` deletes those too, once its new
  request is saved). Delete any other copies of the approve file yourself: it holds the vault key,
  wrapped to this machine's slot. If `slot accept` was interrupted after it joined, the approve file
  given to it is left: delete it.
- **A YubiKey request with `--password`** asks for the vault password at `slot request` too, as TPM
  and Secure Enclave requests do, and `slot accept` asks again. The pending request's private key is
  kept sealed with the protection the finished slot will have (the YubiKey's answer and the password,
  or the TPM's or Secure Enclave's own key), never in plain text.

### From tswap 0.3.3

- Requests and approve files made by 0.3.3 or older are refused (they have no expiry). A request
  pending on a machine that was upgraded before its `slot accept` can't be finished: run
  `slot request` again, with both machines on 0.3.4, and have it approved again.
- tswap 0.3.3 kept a pending request's private key unprotected in `config.json`. On **every** machine
  that ran `slot request` or `slot accept` under 0.3.3, run `tswap slots` once after upgrading: it
  removes that key from `config.json` and from every file in the same folder whose name begins with
  `config` (backups, interrupted saves, copies made by hand or by a sync tool; not sub-folders). It
  cleans the config folder in use only, so run it once for each `TSWAP_CONFIG_DIR` folder you use.
  `slot request`, `approve`, `accept`, `merge`, `add` and `enrol`, and `init`, do the same first.
- Then delete old approve files wherever they were carried, and the copies tswap doesn't look at:
  other folders, names that don't begin with `config`, and hard links to `config.json`. A
  `config.json` that is a symbolic link is only checked: if its target holds the key, tswap says so
  and you remove the line there (a link that 0.3.3 replaced on a save leaves the key in the old
  target).
- If `slot merge` refuses because it couldn't remove the key from `config.json` or read it, the
  reason in brackets says why. A root-owned `config.json` in your own folder (left by an earlier
  `sudo tswap slot merge`, for example) stays unreadable under sudo too, since tswap reads the folder
  as its owner: run the `chown` the reason names, then the command again. Sudo helps only when the
  config folder itself is root's.

### What `slot merge` adds

- It adds a slot silently only because this machine approved it in step 2.
- Any other new slot is shown by fingerprint and must be confirmed on a terminal, or passed with
  `--yes`.
- To bring in the slots of another copy of a record vault, use `vault merge <its vault folder>`
  ([below](#copying-the-folder-scp-rsync-or-a-usb-stick)): a record vault keeps its keyring in the
  vault folder, and `slot merge` refuses its `config.json` ("... is a record vault's config.json,
  which holds no slots: they are in its vault folder (...). Copy that folder here and run
  'sudo tswap vault merge <the copied folder>'.").
- It never removes or replaces a slot, and it refuses another vault's files.
- It backs up `config.json` first. Merging the same file twice changes nothing.

### What the guided `init` prints

At the end, the guided `tswap init` asks `Will other machines use this vault?`. Answer yes and it
prints the steps for your vault, as commands for "there" and "here":

- **A machine with a TPM** or **a Mac with a Secure Enclave:** the four steps above, with
  `slot request --tpm request.json` (or `--secure-enclave --with-touch`) and
  `slot accept approve.json --receipt receipt.json`, then `sudo tswap slot merge receipt.json`.
- **A YubiKey for another machine:** `tswap slot request request.json` there, then the same
  approve, accept and merge steps. Or plug the YubiKey into this machine and run
  `sudo tswap slot add --yubikey`.
- **A vault in a folder of its own** (made with `init --folder`): sync the folder to the other
  machine, run `tswap init --vault-dir <its copy of the folder>` there, and optionally give that
  machine's chip a slot there with `sudo tswap slot add --tpm` (on a Mac
  `sudo tswap slot add --secure-enclave --with-touch`), with a YubiKey that has a slot plugged in or
  `--recovery-key-stdin`. With no way in there, approve it from here instead: `slot request`,
  `slot approve` and `slot accept`. Either way the slot goes straight into the shared keyring, so
  there is no merge step.
- On Windows, run the `sudo` steps from an administrator prompt, without `sudo`.

## Enrolling over SSH

With SSH from the new machine to a machine that opens the vault, one command on the new machine runs
the four steps above: request and accept here, approve and merge on the other machine over SSH.

```bash
tswap slot enrol --via <user@host> [--tpm | --secure-enclave --with-touch|--no-touch] [--password|--no-password] \
    [--vault-dir <folder>] [--remote-tswap <path>] [--no-remote-sudo] [--fresh] [--batch]
```

For example, a desk YubiKey joining the TPM vault on the router, with the YubiKey plugged into the
desk machine (use a separate config folder if this machine has a vault of its own):

```bash
TSWAP_CONFIG_DIR=~/.config/tswap-router tswap slot enrol --via core@router
```

Repeat with the wallet YubiKey plugged in (answer yes when it asks to overwrite the config): each key
becomes its own slot on the router.

There are two modes:

- **Interactive, the default.** It needs a terminal on this machine. The host's approve and merge run
  on a terminal of their own (`ssh -t`), so the host's sudo asks for your password there, as when you
  log in there, and the host's vault can ask for its vault password or a touch. No sudoers rule is
  needed. The files travel separately, through a staging folder on the host
  ([below](#the-hosts-staging-folder)).
- **`--batch`, for scripts** (no terminal here): the files travel on the SSH session's stdin and
  stdout, and nothing on the host may ask anything: its sudo must need no password
  ([Batch mode for scripts](#batch-mode-for-scripts)).

Without a terminal and without `--batch`, `slot enrol` refuses before doing anything. A host such as
Fedora CoreOS, whose `core` user has passwordless sudo and logs in with a key only, shows no prompts in
either mode.

What each step does in the interactive mode:

1. **Pre-flight.** It checks the flags (every refusal `slot request` would make) and this machine's
   state, then runs `tswap --version` on the host, without sudo. If that fails, nothing has changed.
   `--password`'s checks of the vault folder (`--vault-dir`, its keyring and `vault-password` file)
   come before the pre-flight too; when request asks the password question instead, they come after it.
2. **Request, here**, exactly as `tswap slot request` (its questions, touches and fingerprint), without
   its instructions for carrying the files. `--tpm`, `--secure-enclave --with-touch|--no-touch` and
   `--password|--no-password` go to this step; `--vault-dir` too, only with `--password`.
3. **Approve, on the host.** `tswap slot stage <id> put request` copies the request into the host's
   staging folder. Then, on the host's terminal, `sudo tswap slot approve --staged <id> --expect <hash>`
   unlocks the vault (sudo and the vault may ask there) and prints its fingerprint of the new slot:
   compare it with step 2's (approve doesn't wait for you; the check that counts is the approve
   file's fingerprint below). Before it, a line here says `On <user@host>: <the command> ...`, and after
   it `Back on this machine.`, so you can tell whose prompt you are answering. The host's lines in this
   step have no prefix: they are the host's terminal. It ends with `Approve file fingerprint: ...`.
   `tswap slot stage <id> get approve` brings the approve file back, and this machine prints
   `Approve file received: ...`: the two fingerprints must match. Press Enter to go on (only Enter:
   anything typed at that point is not shown, and tswap asks again), or Ctrl-C if they differ (nothing
   is saved here: tswap writes the approve file only after your Enter).
4. **Accept, here**, exactly as `tswap slot accept`, without its instructions for carrying the files,
   with `--vault-dir <folder>` when given (a password-less shared folder is joined by accept alone). It
   checks the approve file against this machine's pending request, and asks for the vault password when
   the slot has one.
5. **Merge, on the host.** `slot stage <id> put receipt`, then, on the host's terminal,
   `sudo tswap slot merge --staged <id> --expect <hash>`. It never passes `--yes`: the host adds the
   slot it approved in step 3 without asking, and asks on its terminal about any other. Then
   `slot stage <id> clean` removes the staging folder.
6. It prints this machine's slot fingerprint again and `✓ Enrolled: ...`.

The calls without a terminal (pre-flight, `slot stage` put, get and clean) show the host's messages,
and ssh's own on stderr (a host-key notice, `Permission denied`), here prefixed `[<user@host>] `; the
prefix labels them and is not a security boundary. A line longer than 4096 characters is cut, and a
call that writes more than 1 MiB of messages is stopped.

### Prompts to expect

- **SSH logins:** one on Linux and macOS, which share one SSH connection for the whole enrolment
  (OpenSSH's `ControlMaster`, with its socket in `$XDG_RUNTIME_DIR/tswap-ssh`, or
  `<temp folder>/tswap-ssh-<uid>`; if that folder isn't your own 0700 folder, or its path is too long
  for a socket, tswap notes it and doesn't share). From a Windows machine, whose OpenSSH client can't
  share a connection, each of the seven calls logs in again (pre-flight, put, approve, get, put, merge,
  clean), so use a key with an agent there.
- **sudo on the host: twice**, once for approve and once for merge. sudo remembers a password per
  terminal, and each of the two steps is a terminal of its own.
- **The host's vault: twice**, since approve and merge each unlock it: its vault password, and a touch
  on the host's own YubiKey or Secure Enclave if its slot needs one, which someone must do **at the
  host**.
- **This machine's own prompts:** request's (a touch, the vault password question) and accept's.
- **The Enter** after you have compared the approve file's fingerprints: Enter alone. A PIN or a stray
  key's code typed there is not shown and not used; tswap asks again.

### Terminal output from the host

- **systemd's sudo** (Fedora 44, Fedora CoreOS) writes OSC 3008 sequences
  (`ESC ] 3008;start=...;comm=sudo;... ESC \`) into the approve and merge steps' terminal. A terminal
  ignores them; a captured log of the session (`script`, a tmux pipe) shows them as text. Nothing to do.
- **A Windows host's** OpenSSH Server runs the approve and merge steps in a pseudo console, which sets
  the window title (OSC 0) to `C:\WINDOWS\system32\conhost.exe`; on some terminals (macOS Terminal)
  the title stays after the session. Set it back with your terminal's title setting, or
  `printf '\033]0;\007'`. This is OpenSSH-for-Windows behaviour, not tswap's.

### The host's staging folder

The files go through `<config folder>/enrol-staged/<id>/` of the SSH user on the host (`<id>` is the
same 8 hex characters as this machine's enrolment folder; 0700 on Unix, inside that user's config folder
on Windows), moved by `tswap slot stage <id> put|get|clean`. `slot stage` runs as the SSH user, never
under sudo (it refuses sudo on Unix), so its files are the user's. Under sudo, tswap finds the same
folder through `SUDO_USER`; if the SSH user sets `TSWAP_CONFIG_DIR` or `XDG_CONFIG_HOME`, sudo doesn't
see it, and approve says it found no staged file (see
[which vault a command under sudo uses](security-model.md#which-vault-a-command-under-sudo-uses) for
`sudo --preserve-env`).

Why staging is safe enough:

- **What this machine sends is bound.** `--expect` is the SHA-256 of the request (and later the
  receipt) as this machine sent it. Approve and merge read the staged file once and refuse it unless
  its hash is that one, so a file swapped in the staging folder is refused.
- **The approve file coming back is checked by you.** It rests in the staging folder between approve
  and `get`, where another process of the same user on the host could replace it: that is what the two
  fingerprints are for. This is the same exposure as the hand-carried flow, where `approve.json` sits in
  your folder too, and a human check, not a boundary (see
  [security-model.md](security-model.md#enrolling-over-ssh-what-slot-enrol---via-trusts)).

The staging folder is removed at the end. After a failure, the message names
`tswap slot stage <id> clean` for the host (after a failed merge the staged approve file is among
what is left there: harmless, since the host holds the vault key anyway, but clean it), and an enrolment abandoned with `--fresh` may leave one
behind: remove it with `tswap slot stage <old id> clean` there. `slot stage <id> get approve` run by
hand at a terminal puts the approve file, a way into the vault for whoever made the request, in the
scrollback.

`--remote-tswap <path>` names tswap on the host: the calls without sudo find `tswap` on the SSH
session's `PATH`, the sudo calls on sudo's `secure_path` (Fedora and RHEL leave out `/usr/local/bin`);
a full path serves both. The host account's shell must print nothing on stdout at login: the
batch-form calls, `get` among them, carry files on stdout, and start-up files that echo would corrupt
the approve file (tswap then refuses it).

### Privilege on the host

Approve and merge need sudo on the host. In the interactive mode sudo asks for your password on the
host's terminal; tswap never sees it. `--no-remote-sudo` drops `sudo`: for a login as root, or a
Windows host.

**Windows hosts:** OpenSSH Server is an optional Windows feature, needed only on the host. Its
administrator logins get an elevated session, so use `--no-remote-sudo` (and `--remote-tswap` with
the path of `tswap.exe` if it is not on that account's `PATH`). The SSH account must be an
administrator; if its session turns out not to be elevated, approve refuses with "requires an
administrator prompt" and the hand-carried flow below remains (the window title it may leave behind:
[Terminal output from the host](#terminal-output-from-the-host)).

### Batch mode for scripts

`--batch` is the flow for a script with no terminal. The pre-flight is `sudo -n tswap --version`,
approve is `sudo -n tswap slot approve - -` (the request file on its stdin, the approve file back on
its stdout) and merge is `sudo -n tswap slot merge -` (the receipt on its stdin, its output shown
here). The host's lines, and ssh's own messages on stderr, appear here prefixed `[<user@host>] `; the
prefix labels them for you and is not a security boundary. No terminal reaches the host, so sudo runs
as `sudo -n` and must not wait for a password, and the host's vault must open without a vault
password or a touch. Pick one:

- **A sudoers rule for exactly the three commands**, for the SSH user, with the full path where tswap
  is installed:

  ```
  <user> ALL=(root) NOPASSWD: /usr/local/bin/tswap --version, /usr/local/bin/tswap slot approve - -, /usr/local/bin/tswap slot merge -
  ```

  and give the same path to `--remote-tswap /usr/local/bin/tswap`: sudo's `secure_path` on Fedora and
  RHEL leaves out `/usr/local/bin`, and the rule matches the path and the arguments exactly. **What it
  gives away:** any process running as that user on the host can approve a request, which hands out a
  way into the vault, the same class of risk as `export`. Use it only for a host account that runs
  nothing else untrusted. (A dedicated SSH key restricted with `command=` in `authorized_keys` is
  another option you may prefer.)
- **A user with passwordless sudo already**, such as Fedora CoreOS's `core`.
- **`--no-remote-sudo`**, which drops `sudo -n`: for a login as root, or a Windows host.

### What can't go over SSH

- **A host whose only way in is the recovery key**, in either mode: the recovery key is read from stdin
  only, never at a terminal. Use the hand-carried steps there.
- **In batch mode**, a host that needs a password for sudo or the vault password to open its vault, or a
  presence check no one can answer over `ssh -T` (a `--with-touch` Secure Enclave slot, a vault whose
  only way in is a FIDO2 key): use the interactive mode, or the hand-carried steps.

### The enrolment folder and a retry

The files of each step are kept in `<config folder>/enrol/<first 8 hex of the slot id>/` on this
machine (`request.json`, `approve.json`, `receipt.json`; on Unix the folder is 0700, readable by you
only, and on Windows it is inside your config folder, with that folder's access rules): next to this
machine's pending request, never in the working directory, so the approve file can't land in a
synced folder by accident. A kept `approve.json` is deleted by `slot accept` (once it has joined) and
by `slot request`. The folder is deleted on success. If it can't be (a file in it is open
elsewhere), the enrolment has still succeeded: tswap says the folder is kept and names it; delete it by
hand.

On a failure, `slot enrol` stops at the failed step, changes nothing more and says what is left, with
the kept files' paths (and, in the interactive mode, the host's `slot stage <id> clean`):

- **Approve failed:** fix the cause and run the same `tswap slot enrol` again: it continues from the
  kept request (`Continuing the pending enrolment of ...`), against the `--via` host given then. A flag
  that names something else than the pending request (another backend, touch or password choice) is
  refused; `--fresh` starts a new enrolment instead (it asks before overwriting the pending config, and
  deletes the other enrolment folders only once the new request is written).
- **The approve file couldn't be saved here:** the host has approved, but nothing was added there: run
  the same `tswap slot enrol` again, which has the kept request approved again.
- **Merge failed:** this machine already has its copy. Finish it with the kept receipt:
  `sudo tswap slot merge receipt.json` on the host (in batch mode the message names
  `sudo tswap slot merge - < receipt.json`). Running `slot enrol` again would start a new enrolment.
- **A pending request `slot enrol` has no files for** (a `slot request` by hand) is refused; finish
  it by hand, or start over with `--fresh`.

Delete the `<config folder>/enrol/` folders of enrolments you abandon. Two `slot enrol` runs at once
on one machine are not supported.

The hand-carried flow ([below](#remote-enrolment-of-a-yubikey-into-a-tpm-vault-step-by-step)) stays
as the fallback.

## Remote enrolment of a YubiKey into a TPM vault, step by step

The vault lives on a machine with a TPM (say a router VM), and the YubiKey stays at your desk: no
USB passthrough. Nothing secret crosses between the machines: you carry three small files that hold
public keys and wrapped (encrypted) key material, nothing readable
([the design record](design/multi-machine-keying.md#hand-carried-enrolment-v0)).

```bash
# 1. Desk machine, YubiKey plugged in (use a separate config folder if this machine has a vault):
TSWAP_CONFIG_DIR=~/.config/tswap-router tswap slot request request.json
#    It prints the new slot's fingerprint. Copy request.json to the router.

# 2. Router: unlock with its TPM and approve (compare the fingerprint it prints):
sudo tswap slot approve request.json approve.json
#    Copy approve.json back to the desk machine.

# 3. Desk machine, same YubiKey plugged in:
TSWAP_CONFIG_DIR=~/.config/tswap-router tswap slot accept approve.json
#    It writes approve.json.receipt.json (or the path given with --receipt <file>).
#    Copy the receipt to the router.

# 4. Router: add the finished slot to the router's own keyring:
sudo tswap slot merge approve.json.receipt.json
```

After step 4 the router's vault opens with its TPM **or** that YubiKey, and a copy of the router's
files on another machine opens with the YubiKey too.

Repeat for each key (the one at the desk, the one in the wallet): each becomes its own slot.

With SSH from the desk machine to the router, `tswap slot enrol --via core@router` does all four
steps in one command: see [Enrolling over SSH](#enrolling-over-ssh).

**Stdin and stdout instead of files.** `slot approve` takes `-` for either file (`-` as the request
reads it from stdin, `-` as the approve file writes it to stdout, every other line going to stderr),
and `slot merge -` reads the receipt from stdin:

```bash
# 2, on the router, the request piped in and the approve file piped out:
sudo /usr/local/bin/tswap slot approve - - < request.json > approve.json
#    or one of the two: slot approve - approve.json, or slot approve request.json -
# 4, on the router, the receipt piped in:
sudo /usr/local/bin/tswap slot merge - < approve.json.receipt.json
```

The three-command sudoers rule of [batch mode](#batch-mode-for-scripts) allows only these `-`
forms, with the exact path it names. Don't run `slot approve <request> -` at a terminal: the approve
file, a way into the vault for whoever made the request, would land in the scrollback.

No enrolled machine available to approve? See
[Appendix: adding a key with the recovery key](#appendix-adding-a-key-with-the-recovery-key).

## Sharing a vault folder

A record vault ([the kinds of vault](commands.md#files)) keeps one encrypted file per secret in a
**vault folder**. A sync tool, a network
share or a plain copy can carry that folder, and two copies of it can be merged. `init --folder`
makes a new vault in a folder; `init --vault-dir` joins a folder that already holds one.
(`migrate --to-records --vault-dir` names the folder a converted vault goes into, absent or empty.)

```bash
# A new vault straight into a synced folder (an absent or empty one):
tswap init --folder ~/OneDrive/tswap-vault

# Another machine joins the same folder:
tswap init --vault-dir ~/OneDrive/tswap-vault        # opens with a YubiKey slot or the recovery key
# ...then, for that machine's own TPM / Secure Enclave slot, there (a YubiKey with a slot plugged in,
# or --recovery-key-stdin):
sudo tswap slot add --tpm                            # or --secure-enclave --with-touch|--no-touch
# ...or, with no way in there:
tswap slot request --tpm request.json                # then 'sudo tswap slot approve' on an enrolled machine
tswap slot accept approve.json                       # the new slot goes straight into the shared keyring
# (a machine that hasn't run 'init --vault-dir' can instead finish with
#  'tswap slot accept approve.json --vault-dir ~/OneDrive/tswap-vault')
```

On a machine that has run `init --vault-dir`, `slot request` asks
`This machine already has a config. Overwrite and start a new slot request?`: answer `yes` (the
config keeps its shared folder).

A classic vault from 0.1 is converted first, and can be converted straight into a synced folder:
see [upgrading-from-0.1.md](upgrading-from-0.1.md#what-the-conversion-does).

### What is in the vault folder

- `keyring`: the wrapped vault key, one slot per device.
- `records/<hash>`: one file per secret. The file name is a keyed hash of the secret's name, so
  names never appear in the vault folder in the clear.
- Every record is padded to 256-byte size buckets.
- Deletes and burns are records too, so a deleted secret can't come back from an old copy.
- `vault-password`, only when the vault has a vault password. If a sync tool leaves two different
  copies of it, see [Files](commands.md#files).

**Only the vault folder is shared.** Each machine's `config.json` stays in its config folder and
must never be synced. The default vault folder sits inside the config folder, so if you sync the
config folder you sync `config.json` too: give `--vault-dir` a folder of its own and sync that.

A vault made with plain `init` or `migrate --to-records` is in that default folder. Move it out of
the config folder first, then share the new folder:

```bash
tswap vault move ~/Sync/tswap-vault    # no sudo; copies the folder, checks the copy, points this machine at it
```

The old folder is kept, renamed `<old folder>.moved-<UTC timestamp>`, until you delete it (once
`tswap names` and a `tswap run` work). Stop other tswap commands on this machine while it runs, and
restart `tswap broker serve` afterwards if it runs here: it keeps serving, but its template sandbox
protects the folders it saw at startup. A known limit on Windows: a junction or symlink in a folder
above the new folder is not resolved when tswap checks that the new folder isn't inside the vault
folder or the config folder, so don't give it a path that goes through one.

### Three ways to share

#### A sync folder

OneDrive, Dropbox, Google Drive, Syncthing, Nextcloud: point `--vault-dir` at a folder the tool
syncs.

- Two machines editing different secrets never conflict.
- When both edit the **same** secret before a sync, the tool keeps a "conflicted copy". tswap
  reads it, and the later change wins. It uses a hybrid logical clock, so a machine with a wrong
  clock can't make an older change win. The copy is removed the next time that secret is written.
- A copy tswap can't decrypt is reported and left alone.
- Mark the folder "available offline": see [Cloud placeholder files](#sync-transports).

#### A network share

SMB, NFS: works one machine at a time.

- Writes are flushed and renamed into place, but client caching means an interrupted write can
  still cost the record it was writing.
- A record that can't be read is reported, kept, and never overwritten or treated as deleted until
  you restore it.
- A command re-reads each record just before writing it; if another machine changed it in the
  meantime, the write is refused and nothing is written. tswap uses no lock files (why:
  [Sync transports](#sync-transports)).
- Running Samba or NFS in a container changes nothing about this. A sync tool in a container
  (Syncthing, Nextcloud) gives each machine its own local copy and is the better choice.

Why: [Sync transports](#sync-transports).

#### Copying the folder: scp, rsync or a USB stick

Copy the other machine's vault folder anywhere and fold it in:

```bash
sudo tswap vault merge /mnt/usb/tswap-vault
```

- The other copy must be the same vault; it is only read.
- Keyrings are combined slot by slot. A new slot from the other copy is shown by fingerprint and
  must be confirmed, or passed with `--yes`, as with `slot merge`.
- Records are combined by the same rules as conflicted copies (below).
- Merging the same copy twice changes nothing. Run it on the other machine too to bring that copy
  up to date.
- `vault merge` takes `--recovery-key-stdin` too ([commands.md](commands.md#vault)).

### The merge rules

- **The last change wins**, for values and deletes alike. A deleted secret only comes back if
  someone really wrote a value after the delete.
- **A burn marks the value it was issued against.** While that value is current the secret is
  burned. A newer value (a rotation) supersedes it, and the burn becomes history.
- Two burns of the same value keep the earliest.
- **A concurrent value is kept, not dropped** (since 0.3.3). When two machines change one secret before their copies
  meet, the later write still wins, and the other value is set aside in the record, with a warning, until a person
  uses, restores, acknowledges or drops it with `tswap conflicts`
  ([values a merge set aside](commands.md#values-a-merge-set-aside)).
- **Fields merge per field**, not per secret ([what fields are](commands.md#fields-plain-data-next-to-a-secret)).
  For each field the newest change wins, a removal over an older value and a value over an older removal (a later
  edit brings a removed field back; an older copy can't). Two machines changing different fields of one secret
  both keep their change. A concurrent change that loses is not lost silently: it goes into the winner's history
  (`tswap field show NAME --history`, the current state and the 5 states before it, per field). Merging the same copies again, or in another
  order, gives the same result.
- **A delete wins over a concurrent field change**: a deleted secret has no fields, and a field write never
  brings a deleted secret back (it doesn't touch the value version that decides that).
- **Lineage.** Each life of a name (created, or created again after a delete) has a lineage stamp, and field
  changes stamped before it belong to an earlier life and are dropped in a merge, so a stale copy can't bring
  the old secret's fields to the new one. A change a stale machine made after the re-creation (it kept editing
  its old copy) does land on the new secret.
- **Caps after a merge.** A merge never trims fields, so a merged secret may hold more than 64 fields or 64 KiB
  of them (two copies, each within the caps, with different fields). It stays readable; a write that would leave
  it over a cap is refused, one that shrinks it (`field unset`, shorter values) is accepted. An unset brings it
  back under the 64-field cap but frees few bytes (the removed field's marker keeps its history), so over 64 KiB
  only shorter values help.
- **Two copies with the same change stamp but different content** (only damage or a bug makes them): one is
  chosen the same way on every machine, and `field show` warns naming the field. The secret stays readable.
- **Mixed versions.** A tswap 0.3.x machine keeps the fields' bytes but merges them by its own rule: the whole
  list of the newest write. In a folder shared with 0.3.x machines, field state is decided per record, not per
  field: a 0.3.x merge can drop a newer field change or bring back a removed field, and copies may not converge
  until every machine runs this version. An earlier life's fields can come back in two ways: a 0.3.x merge that
  takes a stale copy's list, and a 0.3.x machine re-creating a name over this version's tombstone (its new record
  has no lineage stamp, so a later merge with an old copy keeps the old life's fields). A delete and re-creation
  done wholly on a 0.3.x machine carries them straight over, since a 0.3.x tombstone keeps them. Nothing breaks
  and no value is affected; unset such fields again.
- **Mixed versions: values a merge set aside** (0.3.3). A 0.3.x merge can still drop a concurrent value, and the
  burn of a version it drops, with no warning anywhere, as it always did. A merge here can miss a value on a record
  whose list of knowingly replaced versions an older build wrote (it then falls back to the old rule, which misses a
  concurrent value stamped before the winner's previous value). A value rotated away on 0.3.x can be reported once
  after all: a tombstone 0.3.x wrote after several rotations there, merged with a copy that is stale but newer than
  its own previous value, reports that stale value, and a 0.3.x re-creation of a deleted name can bring an earlier
  life's value up as an entry once. Both are false warnings on the safe side: the value is kept, and
  `sudo tswap conflicts --clear` drops it. A tombstone without an exact list (one 0.3.x wrote, or this release in a
  folder that writes format 2) reports any copy that still holds the deleted value, a `vault merge` of a backup from
  before the delete included: after the upgrade, the first such merge reports every secret deleted since the backup
  was taken.
  Rollback detection (0.3.3) adds: a machine warns that a value a merge set aside is gone on every machine that had
  the value **in a file**; a value no machine had written yet (set aside only in a merge's memory) is lost without a
  later warning when an older tswap merges the copies, and a 0.3.x format 2 write drops the value lineage, its values
  and the dropped list together. A value set aside is kept once a machine running this release writes the record, so
  in a folder with older machines run `tswap conflicts` after every machine is upgraded. An older tswap's merge or
  format 2 write can bring back a value a person dropped, which this release then reports as a value that came back.
  `:discarded` markers and tokens need this release: an older `check` reads `# tswap: x:discarded` as the plain name
  `x`, and an older `apply` or `run` refuses it.
  **Format 3 takes the whole folder.** A folder writes format 2 only while it holds no format 3 file at all: the
  first record this release must write in format 3 (a kept conflict, a drop, a new life, a field) makes the folder
  write format 3 for every record from then on, and a 0.1 machine can't read any record written after that, so
  **every machine must be upgraded**. Two folders that each converted the same format 2 value can keep different
  ciphertexts of one set-aside value after `vault merge` each way; one more merge each way settles on the same one.
  Folders made by `init` (format 3 from the start) don't have this.
  **A false conflict with a format 2 file.** A format 2 file (written by tswap 0.3.2 or older, or in a folder that
  holds no format 3 file) holding, as its value, a version this folder keeps as a value a merge set aside can't be
  compared with it, since a merge never decrypts a set-aside value (also when a third copy holds that version as its
  value too). It has two forms, and in both nothing is damaged, and the texts say so:
  - **Through `vault merge`** (a backup, or a hand sync by scp, rsync or a USB stick): that record is skipped with a
    warning that says so; it keeps this folder's state, nothing is lost, the other records are merged, and every
    later merge skips it again until the format 2 side no longer holds that version (two rotations there) or, after
    every machine using either folder is upgraded, **both** folders run `sudo tswap vault reindex` with this release
    (one side's reindex isn't enough when the other side's set-aside value has no fingerprints; after it a folder
    writes only format 3).
  - **As a sync-conflict copy in a shared folder** it makes the record unreadable: every command that needs that
    secret stops, and `export` and `vault reindex` refuse, until every machine sharing the folder is upgraded and that
    copy is moved out of the records folder. Keep the moved file until you know it holds nothing you need: to read a
    value only that file holds, swap it back in for the record's other file for a while and change nothing until you
    swap back (tswap reads a record whose only file is a conflicted copy).

  The general "can't be read" refusal printed after the warning still lists damage among its possible causes; the
  warning before it names the real one. Mixed versions keep this until legacy support is worth more.
  **Clearing:** `sudo tswap conflicts --clear` drops the value on every machine, and a machine still holding that
  value as its current value (it hasn't merged yet) loses it too, with no warning there; if it rotates first, it
  keeps the value as its previous value until its next rotation after that. Check `tswap conflicts --json` on each
  machine before clearing.
  **The caps' arithmetic.** A record remembers 64 knowingly replaced and 64 dropped versions over its whole life, so a
  secret rotated daily passes 64 rotations after about two months; after that a copy more than 64 rotations stale may
  be kept or dropped depending on the order its copies merge in.

**Upgrading a shared folder to 0.3.3:**
1. Upgrade every machine that shares the folder (required: once the folder holds a format 3 file, 0.1 machines can't
   read records written after it).
2. Then run `tswap conflicts` and deal with what it lists. A merge of a sync-conflict copy is in memory only until a
   write of that secret puts it in the record (any rotation, `sudo tswap vault reindex`, or `tswap conflicts --ack x`
   when it has an open value to acknowledge): until then the set-aside value is in the main file or in a conflicted
   copy, whichever lost, so keep the main file and every conflicted copy until the next write, and don't let a sync tool
   clean up the copies before it.

## When a file goes back

Every machine remembers the newest state of each record it read (its write stamp, its value version, whether it was
deleted or burned, the values a merge had set aside and the ones a person dropped) and every keyring slot it read, in
two files in its own config folder: `seen-records-<16 hex>.json` and `seen-keyring-<16 hex>` (0600, owner only). Read
commands may write these two files, and `VaultId` in `config.json` once; they never write the vault folder.

What is detected, on each machine that saw the newer state:

- a record file replaced by an older copy: an older value, a value back after a delete, a burn gone, or a change to its
  fields or write stamp missing;
- a record file that is gone;
- a value a merge had set aside that is gone from its record, whose burn is gone, or that a person dropped and an older
  tswap's merge or a rolled-back file brought back;
- a keyring slot this machine saw that the vault folder's keyring lost, or one that changed.

A sync in progress can look like this for a moment (a conflicted copy removed before the newer main file arrives): the
warning says to wait for the sync to finish and run again. If no newer file arrives, the record stays flagged until it
is repaired.

On a flagged record only `burn` and `vault merge` write: `burn`, because a compromised value is always marked; `vault
merge`, because it is the repair. Every other change, `delete` included, is refused, since writing over the older copy
could undo a change made elsewhere (a delete, a burn). The repairs are `sudo tswap vault merge <a newer copy>` (a
merge that writes a newer state clears the flag; a merge of an older copy leaves it), `sudo tswap vault accept-rollback
NAME` (keep the record as it now is) and `sudo tswap vault restore-slots` (put back lost keyring slots). Each machine
accepts for itself: an accept changes only that machine's own record of what it saw.

Two commands saving at once can leave this machine's record lower than it could be (less detection), never higher
than a state that existed; such a lost update can also undo an `accept-rollback` made at the same moment, which then
shows the warning again: run the accept again. The upgrade notice ("this machine starts tracking record versions for
this vault now") can show again after an older tswap rewrites `config.json`, since it drops `VaultId`.

Limits (not detected):

- a stale machine's newer re-creation of a deleted name, and a value a person dropped that a put-back file brought back
  and a stale machine then wrote over (no "older" warning; a machine that saw the drop warns that the value is back);
- a file put back with an older value and then rotated on by a machine whose stamps are above what this machine saw:
  the flag ends, and the newer value rolled away is gone with no entry and no warning;
- a deleted newer conflicted copy of a record whose copies couldn't be merged (an unreadable record records nothing);
- a `burn` on a record whose burn was rolled away clears the "older" warning, so the original burn's time and reason
  (the incident record) are gone without a report;
- a value a merge set aside whose drop was pushed out of the record's list of dropped values by 64 later drops, before
  this machine saw it, warns as gone.

## Sync transports

tswap never syncs anything itself: it only writes files that a separate sync tool can copy to
other machines. Only a record vault's **vault folder** (`--vault-dir`) may be synced; each machine's
`config.json` stays local.

**The rule: keep the vault folder on local disk, and let a sync tool replicate it** (Dropbox,
OneDrive, Google Drive, Syncthing, Nextcloud, Seafile, ...). Pointing tswap directly at a network
mount (an SMB share, an NFS export, an rclone mount or a WebDAV mount) works one machine at a time
only.

**It is the protocol that matters, not where the server runs.**

- A container on your own NAS running Syncthing, Nextcloud or Seafile is fine: each machine still
  keeps and writes its own local copy, and the sync tool reconciles the copies afterwards.
- A container on that same NAS running Samba or an NFS server gives you what a raw NAS export
  gives you: every read and write goes over the wire, with no local copy in between.
- The same goes for a cloud drive's WebDAV endpoint or an rclone mount instead of its sync client.
  If the vault folder is a mount, not a plain local folder with a sync daemon watching it, treat it
  as a network mount.

**Why network mounts:** with client-side caching over SMB or NFS, a write can complete from the
writing process's point of view, and even rename successfully on the server, while the data never
reached the server. That gives a truncated or zero-length record with a single writer and no
concurrency: a weaker durability guarantee than local disk.

- tswap writes each record file to a temporary file in the same folder, with write-through and a
  flush to disk, then renames it (`TswapCore/Keyring/DurableFileWriter.cs`).
- **That mitigation is unit-tested only for its happy path** (write bytes, read them back,
  byte-exact). Durability under a killed process, or a real SMB or NFS server's flush behaviour,
  has not been tested and isn't claimed.

**A NAS.** If you want a NAS as the sync destination rather than a cloud provider, run a real sync
daemon against it (see above) and treat it as one machine at a time: no offline access on the
other machines, and an interrupted write costs at most one record, not the whole vault. Before
writing a record, tswap re-reads it and refuses the write if another machine changed it in the
meantime (the stale-write guard); that doesn't make two simultaneous writers safe. **NAS setups
have not been tested by this project.** These caveats are what the protocol-level reasoning
predicts, not a verified result: treat a NAS as unsupported until someone tests it.

**No lock files.** tswap doesn't write or honour any lock file. Advisory locking over NFS is
unreliable enough that a lock file would give a false sense of safety. The stale-write guard
catches a conflicting write after the fact instead of preventing it.

**Cloud placeholder files.** Google Drive for Desktop and OneDrive Files On-Demand stream files by
default, leaving a placeholder on disk until something reads the real file. Reads usually fetch it
transparently, but not when the machine is offline: an offline read of a record not fetched yet
fails or returns the wrong thing. **Mark the tswap vault folder "always available offline"** in
your sync client's settings. Google Drive is the worst of the major sync tools for this; OneDrive,
Dropbox, Syncthing and Nextcloud either don't stream on demand by default or make the setting easy
to find.

**A Windows machine in a Syncthing folder.** Windows has no Unix permissions, so Syncthing on Windows reports every file
it sends as `0644`, and Syncthing on Linux and macOS applies that mode: a keyring or record written on the Windows
machine arrives readable by every user of the other machines
([#347](https://github.com/stevedcc/TokenSwap/issues/347)). On every Linux or macOS copy of the folder, set both:
1. **Syncthing's umask to `0077`**, so the files it writes are owner-only:
   - a systemd user service: a drop-in `~/.config/systemd/user/syncthing.service.d/50-umask.conf` containing
     `[Service]` and `UMask=0077`, then `systemctl --user daemon-reload` and `systemctl --user restart syncthing`;
   - a Podman Quadlet: `PodmanArgs=--umask=0077`.
2. **The folder's Ignore Permissions** (Edit, Advanced; `ignorePerms: true` in the config), so Syncthing stops
   applying the mode the Windows machine reports.

Either one alone is not enough: with only the umask, a record still arrived `0644`; with both, it arrived `0600`
(tested 2026-11-16 on two Linux machines). tswap also narrows loose files itself: when a command opens a record vault,
any vault-folder file or folder of yours that others can read is set back to `0600` (`0700` for a folder), with one
notice ([Files](commands.md#files)). That repairs it at your next command; until then the file stays readable, so set
both options too.

## Record format 3 and `vault reindex`

Since 0.2 a record has an encrypted **metadata section** (the name, burns, the version list and
keyed fingerprints of every retained value) and one encrypted **value section** per retained value.
The fingerprints cover each form tswap matches (plain, whitespace-stripped, base64 and base64url):
for each, its length, a keyed rolling hash and a truncated keyed HMAC.
Commands that only need names, burns or fingerprints then never decrypt a value.

```bash
sudo tswap vault reindex     # rewrites every record in format 3 with fingerprints; prints counts only
```

- **When:** once, after every machine sharing the folder runs 0.2. Until then a vault keeps writing
  format 2, so machines still on 0.1 can read it. The step is in
  [upgrading-from-0.1.md](upgrading-from-0.1.md#what-to-do).
- `vault reindex` decrypts every value once, inside tswap, rewrites each record that isn't current
  yet (with a new write stamp, so it merges like any other write), and then writes a
  `record-format` marker into the vault folder. From then on every machine sharing the folder
  writes format 3.
- It refuses, writing nothing, when a record can't be read. Running it again rewrites nothing; an
  interrupted run is finished by running it again.
- `vault merge` copies the marker from a reindexed copy. A new vault (`init`, `migrate
  --to-records`) starts in format 3.
- **"Not fully fingerprinted":** a record written in format 2 after the reindex (by a machine still
  on 0.1), a replayed older copy, a format 2 tombstone (its type can't be known without decrypting
  it) or a lingering format 2 sync-conflict copy
  leaves the vault reported this way until a write of that record, a `vault merge` or another
  `vault reindex`. In a folder that writes format 3, `vault merge` rewrites every record it can read
  that isn't format 3 yet, so merging a reindexed copy leaves the folder fully fingerprinted.
  Since 0.3, `redact` and `tocomment` refuse on such a vault, and the other reading commands warn
  when they read a format 2 record
  ([commands.md](commands.md#fingerprints-format-2-records-and-vault-reindex)).
- **What a sync provider sees in format 3:** the number of sections per record (retained values
  + 1) and a size bucket per section, where format 2 showed one bucket per record. Since a value
  section stays identical across writes, it can tell a metadata-only write (a burn, a merge) from a
  value change. The fingerprints themselves exist only inside the encrypted metadata sections and
  in tswap's memory ([security-model.md](security-model.md#what-tswap-does-not-protect-against)). Since 0.3.3 the first value write of each record adds a list of the versions it knowingly
  replaced to the encrypted metadata (about 88 bytes, plus 28 per replaced version, up to 64), which can move the
  metadata section up one 256-byte bucket with no conflict at all; after that, a metadata-only write that grew by a
  bucket or more can mean a conflict was kept (a value a merge set aside is sealed inside the metadata).

The format itself, its keys and the merge of sections are in the design record:
[Record format 3](design/multi-machine-keying.md#record-format-3-metadata-and-value-sections-brief-t16-s1-v020).

## Limits

Files are carried by hand, there is no revocation and no rotation of the vault key yet: see
[setup.md, Limits of this version](setup.md#limits-of-this-version). The design behind the keyring,
receipts and merge is in [multi-machine-keying.md](design/multi-machine-keying.md).

## Appendix: adding a key with the recovery key

This is the fallback for when no enrolled machine is available: no working TPM, Secure Enclave or
YubiKey slot can open the vault. Otherwise an enrolled machine approves the new key through the
exchange in [Remote enrolment](#remote-enrolment-of-a-yubikey-into-a-tpm-vault-step-by-step), and
the recovery key stays offline.

The recovery key does it on the desk machine alone, with a copy of the router's vault folder:

1. Copy the router's vault folder to the desk machine, and point a separate config folder at the
   copy:

   ```bash
   TSWAP_CONFIG_DIR=~/.config/tswap-router tswap init --vault-dir <copy of the router's vault folder>
   ```

2. Add the YubiKey there, unlocking with the recovery key:

   ```bash
   sudo tswap get recovery-key | sudo TSWAP_CONFIG_DIR=~/.config/tswap-router tswap slot add --yubikey --recovery-key-stdin
   ```

   The two sides of the pipe use different vaults: here the router's recovery key is kept as the
   secret `recovery-key` in the desk machine's own vault (the default config folder), and
   `slot add` works on the router's copy. Pipe it from wherever you keep it
   ([setup.md](setup.md#the-recovery-key)).

3. Carry the copy back and merge it into the router, on a terminal:

   ```bash
   sudo tswap vault merge <the copy>
   ```

   The router never approved the new slot, so it shows the slot's fingerprint and asks
   `Add it to this vault? Compare the fingerprint first. (yes/no)`. Compare it with the
   `New slot fingerprint` that step 2 printed. Answering no merges nothing. Without a terminal,
   pass `--yes` instead (`sudo tswap vault merge <the copy> --yes`), after comparing the
   fingerprints yourself.

Afterwards the copy and `~/.config/tswap-router` on the desk machine are a second copy of the vault,
which opens with that YubiKey. tswap leaves them as they are: delete both if you don't need that
copy.

**A reprogrammed key, with nothing else to open the vault.** The same `slot add` enrols a key again
after `tswap yubikey setup --replace` gave it a new secret (its old slots no longer open the vault),
when no other enrolled key, TPM or Secure Enclave slot, or running agent opens the vault. Run it on
the machine that holds the vault, with only that key plugged in (with several keys, `slot add` would
read its choice of key from stdin, where the recovery key is), and pipe the recovery key from
wherever you keep it:

```bash
read -rs RECOVERY_KEY          # paste the recovery key; it isn't shown or kept in history
printf '%s\n' "$RECOVERY_KEY" | sudo tswap slot add --yubikey --recovery-key-stdin
unset RECOVERY_KEY
```

When one of the key's slots or the new slot needs the vault password, stdin carries the recovery
key on its first line and the vault password on the next:

```bash
read -rs RECOVERY_KEY; read -rs VAULT_PASSWORD   # paste each, then Enter; neither is shown
printf '%s\n%s\n' "$RECOVERY_KEY" "$VAULT_PASSWORD" | sudo tswap slot add --yubikey --recovery-key-stdin
unset RECOVERY_KEY VAULT_PASSWORD
```

If `slot add` still can't enrol the key, `sudo tswap recover --yubikey`, with the recovery key on
stdin, enrols it as a new slot.

How tswap reads the recovery key: [setup.md](setup.md#the-recovery-key).
