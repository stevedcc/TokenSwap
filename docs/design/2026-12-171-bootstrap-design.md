# #171 bootstrap design: `tswap extract`

Design for [#171](https://github.com/stevedcc/TokenSwap/issues/171). The owner approved it on 2026-12-04, and it was
revised after review rounds 1 to 12 (2026-12-04 and 05). **This body is authoritative**; the amendment history at the end is
a record only.

It builds on the spike record ([2026-12-171-bootstrap-spike.md](2026-12-171-bootstrap-spike.md)) and overrides it
where they differ. The briefs refine it: T72 (the parse layer) and T72b (detection and the report) fix exact lists,
messages and reason texts this design leaves open. This design names the rules; a brief may only tighten them.

How decisions are marked:

- **#171 decision N:** the owner's nine answers on #171 (2026-12-04 14:00 UTC).
- **approval N:** the owner's three answers when approving the design (14:31).
- **brief decision N:** the owner's answers on briefs T72 and T73 (14:56).
- **T72b DN:** a numbered decision in brief T72b (`docs/briefs/t72b-extract-detect-report.md`), which refines this design.
- **ruling RN:** the controller's rulings (R1-R3 on review round 1, R4 after round 2, R5 on round 3, revised in round
  4, 5 and 6). R1-R4 tighten toward fail-closed. R5's option (b) is the owner's own decision: a relaxation from refusing to
  running on the built-in rules.
- **(my call):** my own decisions; each is fail-closed or a detail the owner left open.
- **open:** a question still waiting for the owner.

## Intent

A user who adopts tswap on an existing repository has plaintext secrets in its config files. Today the only ways in
are slow (`sudo tswap add`, one at a time) or unsafe (the agent reads the file). Making the safe path harder than the
unsafe one is a real vulnerability (#171, "Why this is the highest-leverage gap").

`tswap extract` reads the files, finds the secrets, stores them in the vault and rewrites each one in place as a
`# tswap:` marker. All of this happens inside tswap's process. The agent that runs it learns names, counts and
locations, never a value.

**Goals**

- One command takes a file or a folder of YAML and JSON config to markers plus a populated vault, without sudo.
- The file is unchanged except at the replaced values and the inserted markers. Filling the markers back gives
  exactly the original scalars: the same value, style, tag and, for an unquoted scalar, type.
- Every detected secret whose exact value is known ends up in the vault. A value that can't be rewritten is stored
  anyway, left in place and reported as a plaintext secret left in place, with exit code 3.
- No silent clean bill. Suspicious values, files not read, config-like files extract doesn't parse, and operator rules
  that were ignored or couldn't be verified are all reported. Only a real run (not `--dry-run`) that exits 0 lets the agent read the files it
  was given (see "The agent rule").

**Non-goals (v1):**

- XML (#171 decision 6);
- Helm templates and other Go templates;
- `.env`, `.properties` and other config formats;
- sequence entries, anchored or tagged values and flow collections (#171 decision 2: refused and reported in v1;
  converted in 0.4 by B5b);
- an interactive operator mode that shows values under sudo, beyond `rule add|move attach-setting`, which print the
  one value at its location on the operator's terminal, after the operator has typed it and the entry is written
  (GLM r13 M1, GLM r15 M-6);
- rotating the extracted secrets;
- rewriting git history.

**Anti-goals.** Extract must never:

- print or log a value, or anything derived from one (its length, a hash, a prefix, its characters, or which rule
  matched it), except the disclosures listed under "Threat model";
- write a backup or any other copy of the original;
- overwrite an existing secret's value;
- round-trip the file through a YAML or JSON writer;
- fall back to another quoting style or type when a fill can't be exact;
- read a value prefix or an exclusion from a file the agent can write.

## The command

```
tswap extract <file|folder>... [--dry-run] [--json] [--prefix <prefix>]
tswap extract rule list
sudo tswap extract rule add|remove key-word|value-prefix|exclude-key|exclude-path|attach-setting <text>   (the root-owned rules file)
sudo tswap extract rule move attach-setting <old location> <new location>
```

The name is #171's working name. It sits beside tswap's other verbs (`ingest`, `create`, `redact`); `import` and
`adopt` are taken.

**Privilege (my call).** `extract` needs no sudo: like `ingest`, it only adds to the vault. It refuses to run
privileged (`Environment.IsPrivilegedProcess`: root, sudo, or an elevated Windows process), with
`extract runs as the vault user, without sudo or elevation (an operator mode isn't built yet).` That rules out
containers and CI jobs that run as root. This is intended: such a run would write files as root and use root's vault.
`extract rule add|remove|move` are the exception (see "Rule files").

**The initial user and mount namespaces (ruling R5; owner decisions 2026-12-04 and 2026-12-05).** File ownership
as `stat` reports it, and `geteuid`, are relative to the caller's user namespace. An agent that can create a user
namespace gets a mount namespace it owns. From there it can mount a tmpfs over `/etc/tswap` and present a
"root-owned" rules file, or hide the real one (GLM r3 C1).

So extract trusts the operator rules file only when **the kernel** proves that the process is in the system's
initial user namespace **and** in its initial mount namespace. That needs Linux 6.17 or later. This is the owner's
option (b), with the 6.17 floor decided on 2026-12-05 (see "Why the mount namespace").

- **Proved** (both checks below pass): the operator rules file is opened, trust-checked and applied as described
  under "Rule files".
- **Not proved** (every other outcome, every kernel before 6.17 included): `tswap extract` still runs, but it
  **never opens or reads** the operator rules file.
  - It uses the built-in rules plus the repository's `key_words` only.
  - It prints a warning saying why, and exits at least 2.
  - `--json` gets `operatorRules: "unverified"` and `operatorRulesReason`.
  - The warning: `Warning: tswap's operator detection rules (/etc/tswap/detection-rules.json) were not applied:
    <reason>. extract used its built-in rules only, so the operator's extra rules and exclusions don't apply.`
  - The human report repeats the line as its last line. `--json` carries `operatorRulesReason` and prints nothing
    else on stdout (GLM r5 minor 4, MiMo r6 M5).
  - The reasons, decided from the outcome alone (no kernel version is read; GLM r5 minor 3):
    - `this kernel can't prove it (Linux 6.17 or later is needed)`: `ENOTTY` from the user-namespace ioctl, or
      `ENOSYS` from `pidfd_open`;
    - `extract isn't running in the system's own user namespace (a container, a sandbox or 'unshare')`: a user
      namespace inode other than the initial one;
    - `this kernel can't prove the mount namespace, or extract runs in a container (Linux 6.17 or later is
      needed)`: the user namespace is proved but the mount inode isn't `0xEFFFFFF8`, or the mount query fails with
      `ENOTTY` (MiMo r8 M6). Before 6.17 the two causes
      look the same, so one text names both;
    - `the check couldn't be completed here (a sandbox may block it, or the kernel lacks user namespaces)`: every
      other failure: `EPERM` from a seccomp filter, `EACCES`, `EINVAL`, `ESRCH`, `EOPNOTSUPP` (a kernel without
      `CONFIG_USER_NS`; MiMo r6 M3), a failed `fstat` or `fstatfs`, a wrong type, an error from the mount query
      other than `ENOTTY`. `ENOTTY` from the mount query gives the kernel reason (MiMo r7 minor 8).
      That is the catch-all, never an internal error.
- **`extract rule add|remove|move|list` refuse** (exit 1, nothing read or written) where the **user** namespace isn't
  proved. They need only that check, so they work on Linux 6.11 or later, except `rule add|move attach-setting`,
  which need both proofs (see "`rule add`"; GLM r14 M7).
  - Where the mount proof fails, they still run with exit 0, with a warning (GLM r6 M10, GLM r7 M3, MiMo r7 minor
    8): `Warning: tswap can't prove this is the system's own mount namespace (Linux 6.17 or later, outside any
    container). The rules file seen here may not be the host's, and extract applies it only where it can prove
    both.` The exception is `rule add|move attach-setting`, which refuse there (exit 1) with the mount reason (MiMo
    r15 M-1, GLM r15 M-1, GLM r16 M-11).
  - On macOS and Windows there is no R5 refusal (see "Platforms").
- **Order:** `extract` does its privilege check first, then R5, so a privileged run is refused without first
  printing an R5 warning about rules it would never use (MiMo r5 minor h). The `rule` commands do R5 first, so a
  namespace refusal always shows its own message.

**Why not refuse** (the owner's rationale; this is a relaxation, not a tightening).
- Refusing would leave an agent in a sandbox or on an older distribution with no safe path, and push it to read the
  file itself. Leaving secrets in place burns them.
- Not reading the rules file closes both attacks on it:
  - **the oracle:** forged value prefixes can't apply;
  - **hiding:** the operator's real rules are, at worst, reported as not applied, never silently replaced.
- Detection never falls below the built-in rules.

**Why no path can be the evidence** (MiMo r4 C1, controller).

- Round 3 read `/proc/self/uid_map` by path. In a mount namespace the agent owns, it can mount a tmpfs over `/proc`
  or bind a file over the map, and write `0 0 4294967295`.
- Checking that the opened file is on procfs (`fstatfs`, `PROC_SUPER_MAGIC`) doesn't help either.
  - Binding another process's genuine `uid_map` over it happens to fail. `uid_m_show` (`kernel/user_namespace.c`)
    prints the second field in the reader's namespace, so a nested reader sees `0 4294967295 4294967295`, not the
    identity (GLM r4).
  - But procfs holds files whose content the agent writes itself. `/proc/<pid>/cmdline` of one of its own processes
    is genuine procfs and carries whatever argv the agent chose, `0 0 4294967295` and a line feed included. Bound
    over `/proc/self/uid_map`, it passes both the magic check and the content check.
- `/proc/self/ns/user` can be masked the same way. The agent binds the namespace file of one of its own
  initial-namespace processes (`/proc/<pid>/ns/user`, which it may open because it can ptrace its own processes) over
  `/proc/self/ns/user`, or over a fake `/proc`. Its inode is then the initial one, and `NS_GET_PARENT` on it fails
  just as it does for the initial namespace.
- So whatever a path names is decided by the caller's mount namespace. The answer has to come from a system call
  about the calling process itself.

**The user-namespace check:**

1. `pidfd_open(getpid(), 0)` through the raw `syscall` (number 434 on x86-64 and arm64, the two Linux targets; Linux
   5.3 or later). It names the calling process by its PID in its own PID namespace, never by a path.
2. `ioctl(pidfd, PIDFD_GET_USER_NAMESPACE)` (`_IO(0xFF, 9)`, `include/uapi/linux/pidfd.h`, Linux 6.11 or later). In
   `fs/pidfs.c` `pidfd_ioctl` it returns a new namespace file descriptor for `task_cred_xxx(task, user_ns)`. That is
   the user namespace of the calling process's credentials, taken from the kernel's task structure, not from any
   mount. The `ptrace_may_access` check passes for the process itself (`same_thread_group`).
3. On that descriptor:
   - `fstatfs` must report `NSFS_MAGIC` (`0x6e736673`);
   - `NS_GET_NSTYPE` (`_IO(0xb7, 3)`) must return `CLONE_NEWUSER`;
   - `fstat` must give `st_ino == 0xEFFFFFFD`, compared unsigned.

   The `fstatfs` and `fstat` structures use the 64-bit Linux layouts (tswap ships only 64-bit Linux; a mismatch
   fails closed).

**Why the inode is decisive:**

- `init_user_ns` has carried that inode for a long time: `PROC_USER_INIT_INO = 0xEFFFFFFDU` in
  `include/linux/proc_ns.h`, present at v6.11. Since Linux 6.17 it is user-space ABI: `USER_NS_INIT_INO` in
  `include/uapi/linux/nsfs.h`.
- Every other namespace gets its inode from `proc_alloc_inum`, which hands out only numbers from
  `PROC_DYNAMIC_FIRST = 0xF0000000` up (`fs/proc/generic.c` at v6.11 and v6.18; `kernel/nscommon.c` at v6.18). So no
  other namespace can carry `0xEFFFFFFD`.

**The mount-namespace check:**

- `ioctl(pidfd, PIDFD_GET_MNT_NAMESPACE)` (`_IO(0xFF, 3)`, present since 6.11).
- On the descriptor: `NSFS_MAGIC`, `NS_GET_NSTYPE` returning `CLONE_NEWNS`, and the inode `MNT_NS_INIT_INO =
  0xEFFFFFF8` (`include/uapi/linux/nsfs.h` from v6.17). `init_mount_tree()` in `fs/namespace.c` sets
  `ns->ns.inum = PROC_MNT_INIT_INO` from v6.17; v6.11's sets none (GLM r6 M1).
- **The inode alone decides, never the kernel version.**
  - Before 6.17 the initial mount namespace has a dynamic inode (`0xF0000000` or above), like every other, so it never
    equals `0xEFFFFFF8`. Every pre-6.17 kernel is therefore "not proved".
  - From 6.17 on, only the initial mount namespace carries that inode.
  - Any error is "not proved" too.
  - No `uname()` and no `personality()` is read. That removes round 6's version branch and its personality question
    (GLM r6 C2, MiMo r6 I1).

**Why the mount namespace** (MiMo r4 I1, MiMo r5 C1; round 6's C1 from both reviewers; owner decision 2026-12-05).
- An unprivileged process in the initial user namespace can't create or enter a mount namespace itself: that needs
  `CAP_SYS_ADMIN` there.
- But root's code builds such namespaces **for** unprivileged users, with content the user chose:
  - setuid container launchers (Apptainer/Singularity's setuid workflow, firejail's setuid installs);
  - root or CI building an image from a Dockerfile the agent can edit, then running the agent inside it as a
    non-root user.
- There the agent sits in the initial user namespace and a root-made mount namespace. Its `/etc/tswap` is either a
  root-owned file the agent chose, which passes every trust check, or no file at all, which silently hides the
  operator's rules.
- Round 6's 6.11 floor reasoned that "only root can create one". That conflated the creator with the beneficiary.
- So operator rules apply only where the mount namespace is proved, which is Linux 6.17 or later, outside any
  container. A file that is missing in the proved initial mount namespace really is missing (`operatorRules:
  "none"`).

The descriptors are closed at once. The rules file is read after both checks, in the same process, which never calls
`unshare` or `setns`. A process can only change its namespaces by its own call, and joining the initial ones needs
`CAP_SYS_ADMIN` in them (`setns(2)`, `user_namespaces(7)`), so nothing can move it in between.

**The `rule` commands' refusals:**

- `This command runs only in the system's own user namespace, not inside a container's or 'unshare''s: there,
  file ownership can be faked. Nothing was read or written.`
- On an old kernel: `This command needs Linux 6.11 or later to check that it runs in the system's own user
  namespace. Nothing was read or written.`

**Platforms** (MiMo r6 I4).
- **macOS** has no user namespaces, and an unprivileged user can't mount over `/etc` (a FUSE mount needs a mount
  point the user owns). extract applies the operator rules file on the file trust checks alone
  (`operatorRules: "applied"`), and `sudo tswap extract rule add|remove|list` work there, except `rule add|move
  attach-setting`, which refuse on macOS (MiMo r14 C-1).
- **Windows:** no operator rules file is read or written; that is `operatorRules: "unsupported"`, and it alone means
  that value. `rule list` prints `(not supported on Windows)` and `add|remove|move` refuse (see "Rule files").

**The trust anchor** is the host's real root, and what root sets up **for itself**. Also outside the model, as the
README's security model already says of a determined local actor, is anything that instruments tswap's own system
calls:

- a tracer attached from the start;
- a seccomp user-notification filter that can fake an `ioctl`'s result;
- `LD_PRELOAD`.

The same user can always do that to its own child. A seccomp filter that only returns an errno is not a bypass: it
makes the run unverified. NativeAOT ignores `DOTNET_STARTUP_HOOKS`.

**Process hardening** (GLM r5 I2, MiMo r6 I3, GLM r6 I5).
- **Core dumps:** every tswap command, extract included, sets the soft core limit to 0 first
  (`ProcessHardening.HardenCli()`, called at the top of `TswapCli/Program.cs`, line 26 on main; GLM r15).
- **Non-dumpable** is not set at start: the agent reads a client's `ns/user` through `/proc/<pid>`
  (`TswapCore/Agent/PeerIdentity.cs:88-97`), which a non-dumpable same-user process refuses, and
  `ProcessHardening.cs:68-75` records that decision.
- **The order** (MiMo r8 M5, GLM r8 M10). A real run, B3 on, unlocks the vault **first**, before it reads any
  input. That is its only agent or broker connection: `PeerIdentity`'s check is shared by both, `PeerIdentity.cs:84-85`,
  and the agent hands over the key (`AgentClient.cs:18`). Right after the unlock it hardens the process for the rest
  of the run, so no value is parsed before that:
  - Linux: `prctl(PR_SET_DUMPABLE, 0)`;
  - macOS: `PT_DENY_ATTACH` (`ProcessHardening`'s existing step);
  - Windows: the existing deny-access step.

  Each is best effort, with one warning line if it fails. A T72b dry run reads no vault, so it has no unlock to wait
  for; it hardens at start (my call).
- **The ptrace condition.** Before that point, a same-user process can attach to tswap where Yama's `ptrace_scope`
  is 0, or where it is 1 and that process is tswap's ancestor. It could then read values being parsed, or fake the
  check.

**So the rules guarantee is conditional** (MiMo r5 I1, MiMo r6 I3, GLM r6 I5). It holds when:
- the harness, not the agent, launches tswap;
- tswap is not instrumented;
- the agent can't ptrace it: Yama's `ptrace_scope` is at least 1 and the agent isn't tswap's ancestor, or the agent
  runs as another user. The upstream default is 1 (`security/yama/yama_lsm.c`), but some distributions ship 0, Fedora
  among them. Check with `cat /proc/sys/kernel/yama/ptrace_scope` (GLM r7 M11). The owner has set it to 1. MiMo r8 M9:
  the Linux Mint claim couldn't be verified and is dropped;
- **`rule add|move attach-setting` run in a terminal no agent drives** (owner decision, 2026-12-05, after review
  round 14; widened after round 15, GLM r15 I-1). No agent process types into that terminal, pastes into it, or
  reads it, screen or keyboard: not through `TIOCSTI`, a multiplexer (`tmux send-keys`, `capture-pane`), a terminal
  emulator's scripting or remote control (`kitty @`, `wezterm cli`, iTerm2's Python API, an editor's integrated
  terminal), an `expect` or `script` it started, the clipboard, synthetic keyboard input or keyboard remapping, or
  taking the terminal's foreground (GLM r16 M-12). Restricting what an agent may do is outside tswap's scope, which is keeping values out of the agent's
  sight; that is a sandbox's or an MCP layer's job. So the residuals under this condition are documented here, not
  graded as findings:
  - **What tswap checks anyway** (see "`rule add`"): Linux only, since macOS can't turn `TIOCSTI` off;
    `dev.tty.legacy_tiocsti` at `0`; no detected multiplexer or agent-driven editor terminal; bracketed paste,
    refusing a pasted answer; the foreground checked before the prompt and after the read, and a stop during it
    refused; the value asked for before it is shown, so a forged display has nothing to forge. The before-check also
    refuses an agent that uses a cached sudo timestamp to start `rule add` itself, in the background of the
    operator's session, unless it also takes the foreground (GLM r16 note).
  - **What it can't detect:**
    - a multiplexer under another name, or one on a remote machine (an operator in a local tmux who uses `ssh` to
      reach this one);
    - an editor terminal whose markers neither the process ancestry nor the session leader carries: Emacs `term`,
      Vim's `:terminal`, a fork that sets its own `TERM_PROGRAM`, or any editor reached through `ssh` (MiMo r16 I-2);
    - a terminal emulator's remote control; `expect` or `script` wrapped around the session by the agent;
    - the agent switching bracketed paste off by writing to the terminal, or a terminal without bracketed paste;
    - the clipboard;
    - **synthetic keyboard input through the display server** (GLM r15 I-1): X11 `XTest` (`xdotool type`, from any X
      client, XWayland included), `/dev/uinput` where the seated user may open it, a compositor's virtual-keyboard or
      remote-desktop protocol, accessibility APIs. These arrive as ordinary keystrokes. So does a remapped keyboard:
      any X client can change the keymap (`xmodmap`, `XChangeKeyboardMapping`), so the operator's own keys can spell a
      planted value (GLM r16 note);
    - **foreground theft** (GLM r15 I-1): a process in the terminal's session that ignores `SIGTTOU` and calls
      `tcsetpgrp` for its own group reads the operator's keystrokes. The checks catch it when `rule add` is stopped or
      finds another foreground group; a process that takes the foreground and returns it entirely between the checks,
      without stopping `rule add`'s read, is not caught;
    - **an operator who takes the expected value from the file or the repository** (MiMo r15 M-5): both are the
      agent's to write, so the typed answer then matches a planted value. The prompt says so.

    Under any of those, an agent that planted a setting-shaped value can have it typed as the answer.
  - **What remains bounded even then:** the value must still pass every never-suggest cause at `rule add` and at fill
    time, so the plantable class is the setting shapes: low-entropy values, and rule C's stated residual (a word-only
    capability URL on an unlisted host).

The process's root directory is not proved. A setuid helper that `chroot()`s a user into a tree the user can write
would also present a root-owned file the agent chose. Setting that up needs root, which is outside the model (GLM r7
M1).

The operator documentation says so.

**Stated consequences:**

- extract runs with the built-in rules only and exits at least 2:
  - in any container, rootless or rootful, and under setuid launchers;
  - in user-namespace sandboxes (bubblewrap-style agent sandboxes included);
  - in system units with private mounts or `pam_namespace` sessions;
  - on any kernel before 6.17 (Debian 12 and 13, RHEL 9 and 10, Ubuntu 24.04 before its 6.17 HWE kernel).

  An operator who relies on extra rules runs it on the host, on Linux 6.17 or later, from a session without private
  mounts (for a harness's systemd unit: no `PrivateTmp=` or similar; GLM r6 M9).
- `extract rule …` works on Linux 6.11 or later, where the user namespace is proved, with a warning where the mount
  namespace isn't; `rule add|move attach-setting` need both proofs, so Linux 6.17 or later (GLM r15 M-1).

**Inputs.**

- Files are read by extension, ignoring case: `.yaml` and `.yml` as YAML, `.json` and `.jsonc` as JSON (#171
  decision 1). A folder is walked recursively for those extensions. Inputs are deduplicated by real path, so a
  file named twice, or a folder and a file inside it, is planned once (GLM r3 M22). The walk skips nothing but `.git/`
  by default; `exclude_paths` is the operator's way to skip `node_modules/` and the like (my call: a default skip would
  narrow detection silently).
- **Not read** (listed with a reason, exit 2; T72b D2 has the reason texts):
  - `.git/`;
  - symbolic links;
  - a file with more than one hard link;
  - a file not owned by the running user (Unix), or read-only by mode or attribute;
  - over 4 MiB (my call);
  - not valid UTF-8 (strict decoding);
  - the **original** fails to parse (`parse-error`, its line and column only), or is nested too deeply;
  - matched by the operator rules file's `exclude_paths` (brief decision 2);
  - a Helm template: a file under a `templates/` folder whose parent folder holds `Chart.yaml`, and every `*.tpl`;
  - an XML file, and any other **config-like** file found in a walk or named on the command line (my call; GLM r2
    I4): `.xml`, `.config`, `.toml`, `.ini`, `.cfg`, `.conf`, `.properties`, `.env` and `.env.*`, `.tfvars`, `.hcl`,
    `.pem`, `.key`, `.p12`, `.pfx`;
  - any other file **named on the command line** that isn't YAML or JSON (`unsupported-type`; GLM r4 I1);
  - a temporary file `WriteAtomic` left by a crash next to an input (`<name>.<12 hex>.tmp`). It is listed as such,
    with advice to delete it. extract never deletes files in the user's tree (MiMo r4 N11).
- Other extensions found in a walk (source, scripts, text) are not read and not listed one by one. The summary counts
  them ("N other files not read"), so exit 0 is never read as "the folder is clean".

**Agent-mode output.** stdout, one block per file; T72b D7 fixes the exact lines. Paths go through
`Validation.TerminalSafeLine`, which also replaces tab, CR and LF (MiMo r15 M-7), and key paths are redacted (see "Key
scalars"):

```
charts/app/values-prod.yaml:
  ✓ line 4  postgresql.auth.password -> app-values-prod-postgresql-auth-password (new)
  ✓ line 9  redis.auth.password -> redis-password (already in the vault)
  ⚠ line 12 tls.key -> app-values-prod-tls-key: plaintext secret left in place (stored). A literal or folded block
    tswap can't write back yet. Edit that value to a marker by hand (key: ""  # tswap: app-values-prod-tls-key)
    or move it out, before anything else reads this file.
  ✓ line 20 alerts.webhook_url -> app-values-prod-alerts-webhook-url (new; a capability URL)
  ? line 24 cache.salt: may be a secret; not stored. If it is one, store it with 'tswap ingest' and replace it
    by hand.
charts/app/templates/secret.yaml: not read (a Helm template)
config/app.toml: not read (extract reads YAML and JSON only; check it by hand)

Summary: 3 converted (2 new, 1 already in the vault), 1 plaintext secret left in place, 1 suspicious value
not stored, 2 files not read.
Warning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat
them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.
```

- A summary never calls the files clean while anything was left in place, reported or not read, as T60 does for
  `tocomment`.
- **The report never says which rule matched** (ruling R1): a K word, a built-in shape and an operator prefix all
  read the same.
  - **The one exception is `capability-url`** (MiMo r10 I1, GLM r10 I7). It is printed only for a value that rule C
    alone detected, so the operator sees why a key without a K word was stored: `✓ line L  alerts.url -> NAME (new;
    a capability URL)`.
  - It names a built-in public list and the key path already shown, never operator data. The agent can't steer
    which list exists, so it is no oracle.
  - A value also matched by K, V or F prints no cause.
- The git warning appears when a `.git` folder or file is found above a file that was rewritten or holds a stored
  value (new or reused). tswap doesn't run git (my call), and the warning doesn't change the exit code.
- **A dry run ends** with `Nothing was changed: these files still hold every value listed.` (GLM r3 I1).

**`--dry-run`** prints the same report with "would" ("would convert", "would be left in place"), writes nothing and
returns the exit code a real run would. From B3 on it opens the vault's metadata, as `tocomment --dry-run` does, to
show reuse and collisions. T72b's dry run has no vault and shows every name as new; its exit code is a lower bound
until B3 adds the trial fill and the `elsewhere` scan. Every run, dry or not, uses the same rules: the built-in ones,
the operator rules file where R5 proves the namespaces (never on Windows), and the repository file.

**`--json`** prints one object and nothing else on stdout, with camelCase names like every tswap `--json`
(`CliJsonContext`). T72b D7 has the full shape:

- `dryRun`, `gitWorkTree`, and `operatorRules` (`applied` | `none` | `ignored` | `unverified` | `unsupported`) with
  `operatorRulesReason` when ignored, unverified or unsupported (`not supported on Windows`; MiMo r11 M13);
- `files`: `path`, `status` (`converted` | `unchanged` | `not-read`), and `reason`, `line` and `column` when known
  (`unchanged` files carry the reason `changed` or `write-failed` when a planned write didn't happen);
- `items`: `path`, `line`, `column`, `keyPath` (redacted), `document`, `duplicate`, `action` (`converted` | `left-in-place` | `suspicious` |
  `attached` | `would-attach`; the last two carry `field` and the target secret's `name`, one item per target), `cause`
  (only `capability-url`, only on a converted item detected by rule C alone),
  `name` when stored, or for `elsewhere` the existing secret's name (and, brief B5f, `repeats`: its value's number of
  repeats in the file), `reused` (`new` | `run` | `vault` | `previous`),
  and `reason` on left-in-place items (a code from the refusal table; suspicious items have one text and no reason).
  For a hit in a comment, `keyPath` is `(comment)` and `line` is the comment's line;
- `notes` (MiMo r10 I6, GLM r10 M3): an array of `{ code, path, line, keyPath, document, duplicate, name?, field?,
  label?, reason? }` (GLM r13 M4),
  where `code` is one of these:
  - `attach-refused`, with a `reason` (see "When it acts" for the order): `not-in-file`, `not-a-setting-key`,
    `never-suggest`, `no-shape`, `no-target` or `value-changed`;
  - `consumers-skipped`: a `consumers` line skipped over the field cap or by the field check (GLM r11 minor 5);
  - `field-kept`, with a `label`;
  - `field-name-collision`;
  - `field-skipped-name`, `field-skipped-value`, `field-skipped-label`, `field-skipped-secret` or
    `field-skipped-cap`.

  Notes are fixed text, never a `FieldRules` message;
- `possiblySettings`: see "Settings beside a secret";
- `summary`: the counts.

No field names a detection rule, except `cause: "capability-url"` (see above).

**`--prefix`** replaces the file part of derived names. It is lowercased and sanitised like a key segment, and
refused when that leaves it empty.

**Exit codes.** Code 3 is approval 2; the other meanings are my call. A `TswapException` exits with its own code, 1
by default (`TswapException.cs:9`, mapped at `CliRunner.cs:27`), and `check` uses 0, 1 and 2
(`CheckCommand.cs:88-93`).

| Code | Meaning | Precedence |
|---|---|---|
| 1 | error, and **no file written** (so 1 applies only while no file has been written): usage; privilege; an `extract rule` command where the **user** namespace isn't proved (R5; a mount-only failure is exit 0 with a warning, except for `rule add|move attach-setting`, where it is exit 1); a rule file that fails validation; the vault; a vault write that fails (records already written stay, and a rerun reuses them); a verification failure of the rewrite, an internal error (see "The rewrite") | first |
| 3 | at least one plaintext secret left in place, stored or not; a file that changed during the run or whose write failed; **any failure after the first file was written** (caught, reported, never exit 1) | over 2 |
| 2 | finished, but **plaintext may remain**: suspicious values, files not read, config-like files not parsed, an ignored or unverified operator rules file (R5) | over 0 |
| 0 | every detected value converted and nothing reported except the settings feature's lines and notes; every YAML and JSON file read; no config-like file found; the operator rules file applied, absent or (Windows) unsupported. It certifies only the YAML and JSON files extract read: other extensions are counted, not read | |

**The agent rule** (the skill text from `tswap prompt`, added by B3). The skill's default is that agents read config
files freely (`Prompt.cs:163`), so the rule is keyed on the run, not only on a code (GLM r3 I1, MiMo r3):

- After a **real** run (not `--dry-run`) that exited **0**, the agent may read the `.yaml`, `.yml`, `.json` and
  `.jsonc` files extract read under the paths it gave. That is per file, not per folder (GLM r4 I1, MiMo r4 I3).
- Files extract did not read (other extensions, counted or listed) are **not** certified by it. They stay under the
  skill's rules for any file, and extract's exit 0 says nothing about them.
- After any other outcome (exit 1, 2 or 3, or a dry run), keep away from **every** file given, not only those listed,
  until the human has checked them. `tswap check --plaintext` passing is necessary, not sufficient: it finds only
  values the vault holds, not suspicious, unparsed or undetected ones (GLM r4 M8).

Exit 1 is included because nothing was converted, and an agent can cause it (a malformed `.tswap/detection.json`).

## Detection

Each value scalar is judged on its key path, its value and its position. T72b D3 has the exact lists. Key-name
matching is on **words**: the last key is split on `_`, `-`, `.` and camelCase boundaries and lowercased.
(`Redact.cs:23`'s substring match, which takes `monkey` for `key`, is left as it is.)

1. **K, the key-name allow-list:**
   - built-in words: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `passcode`, `pin`, `secret`, `token`,
     `apikey`, `credential`, `credentials`, `dsn`, `auth`, and the one-time-code words `otp`, `totp`,
     `hotp`, `cvv`, `cvc` (GLM r9 I2: `otp_code: 123456` was silent), and `Authorization` (the HTTP header name) (GLM r10 I9). `auth` matches
     as a whole word, so `auth_host` is a K hit and `author` isn't (MiMo r10 M2);
   - built-in pairs: `api key`, `access key`, `secret key`, `private key`, `client secret`, `connection string`,
     and the code pairs `verification code`, `recovery code`, `recovery codes`, `backup code`, `backup codes`,
     `mfa code`, `sms code`, `security code` (GLM r10 I9, MiMo r10 M6). Bare `code` stays out (`country_code`);
     and `key data` (brief B5b, #557, item 6: kubeconfig's `client-key-data`; `public-key-data` hits too, accepted,
     fail-closed);
   - plus the operator rules file's `key_words` and the repository's `key_words`.
   - **Words run together** (brief B5f, #557, item H). A word of the split (case ignored) that is not itself a built-in
     word, nor one with one `s` added, is read as the words it stands for, for K and for every rule that reads the
     words (the exclusions, the reference silencers, the setting rule). One trailing `s` is set aside first and goes
     back on the last word. A word that equals or ends with a built-in pair run together (`secretkey`, `s3secretkey`,
     `minioaccesskey`, `secretaccesskey`) is read as what comes before it and that pair (`secret access key`);
     otherwise one that ends with a long built-in word (`password`, `passwd`, `passphrase`, `passcode`, `token`,
     `secret`, `apikey`, `credential`, `credentials`, `authorization`) is read as what comes before it and that word
     (`dbpassword` as `db password`, `mysecrets` as `my secrets`). Every other built-in word (`pass`, `pin`, `auth`,
     `pwd`, `dsn`, `otp`, …) matches whole only, so `bypass`, `compass`, `spin`, `oauth` and `monkey` don't count.
     **Accepted parity:** a one-word key built on a long word or a pair behaves as its camel-case twin, so `nexttoken`,
     `pagetoken` and `csrftoken` are converted as `nextToken` is, which adds a few items to a chart scan. One-word keys
     built on a short word (`mysqlpwd`, `authkey`, `dbpass`, `userpin`) stay silent, unlike `mysql.pwd`, to keep
     `bypass` and `compass` out.
   - **Labels and qualified annotations** (brief B5b, #557, item 4; owner decision 2026-12-12): K is not applied (by
     neither the last key nor the pair name), and neither is rule C's fallback, to a **label entry** (the scalar's own
     key, index segments skipped, sits under a parent key whose last word is `labels`: `metadata.labels.app`,
     `podLabels.x`) or a **qualified annotation entry** (the parent key's last word is `annotations` and the own key
     holds a `/` with a character before and after the first one: `nginx.ingress.kubernetes.io/auth-url`,
     `helm.sh/hook`). A parent key that is missing, complex, an alias or undecodable never counts. V, F, entropy, the
     Kubernetes data rule and C triggers 1 to 3 still apply. An unqualified annotation key (`annotations:
     {db-password: hunter2}`) is judged as before.
2. **V, value shapes, whatever the key:**
   - a PEM private key;
   - **a base64 PEM private key** (brief B5b, #557, item 6), for value scalars only: not in comments, not in keys, and
     not in the copies. The whole value is 40 or more characters of standard or URL-safe base64 (`[A-Za-z0-9+/_-]`,
     optional `=` padding), refused when it holds both a `+` or `/` and a `-` or `_`, when present padding is wrong,
     or its length is 1 modulo 4; it decodes, without throwing, to valid UTF-8 in which a PEM private key is found.
     The match is the whole value, and its kind is `private-key`. `client-certificate-data` and
     `certificate-authority-data` get no hit from it (no K pair, and a CERTIFICATE label): as before, an encoding
     holding `/` is silent and one without may be suspicious by entropy (residual, stated);
   - a JWT;
   - a built-in vendor prefix (`ghp_`, `gho_`, `github_pat_`, `glpat-`, `sk-`, `sk_live_`, `xoxb-`, `xoxp-`, `AKIA`
     plus 16 of `[0-9A-Z]`, `AIza`), or an operator prefix from the operator rules file;
   - a URL with a password in its user info;
   - **an assignment inside any value, whatever its key** (MiMo r7 F5, GLM r7 I2, MiMo r8 I1, GLM r8 I2, GLM r9
     I3):
     - **The forms** (GLM r10 I8): `NAME=` with a non-empty value, where `NAME` is the longest run of
       `[A-Za-z0-9_-]` before the `=`. It may start at the beginning of the value, or after white space, `;`, `&`,
       `?`, `,`, `"`, `'`, `(`, `[`, `{`, `|`, `<`, `:` or `.` (MiMo r11 M9, GLM r11 minor 10: `db.password=x` and
       `-Ddb.password=x` count). Leading `-` are dropped, so `--password=x` gives `password`. A URL query parameter
       `?NAME=` or `&NAME=` is the same form.
     - **The match:** `NAME` is compared ignoring case, with `-` and `_` treated alike. It matches when the whole name
       is on the list, or when its last word (split on `-`/`_`) is a single-word built-in K word, as `DB_PASSWORD`
       does. `key` matches only as the whole name, so `cache_key=` and `monkey=` stay quiet.
     - **`key`'s value** is the raw text up to the next `&`, `;`, white space or quote. It must be 20 or more
       characters.
     - **The names:** the built-in K words (single words); `access_token`, `refresh_token`, `id_token`,
       `security_token`, `client_secret`, `api_key`, `x_api_key`, `private_key`, `secret_key`, `access_key`; `sig`,
       `signature`, `x_amz_signature`, `x_amz_security_token`, `x_goog_signature`; and `key` (Google's `?key=`), under
       the length rule above (stated once; MiMo r11 M7).
     - `code` is not a name (`?code=us`).
   - a connection string holding `Password=` or `Pwd=`.

   The whole value is the secret (#171 decision 5).
3. **X, exclusions.** They silence K hits; what they do to every other kind of hit is in the precedence table below
   (GLM r6 I4).
   - Empty values.
   - A plain value resolving to null or bool under YAML 1.2 **or** 1.1 (`plain-type`, below), a `!!null` or `!!bool`
     tag, and JSON `true`, `false` and `null`.
   - Keys with `existing` as any word, or whose last word is `name`, `ref`, `file` or `path`, or (brief B5b, #557,
     item 2; owner decision 2026-12-12) `method`, `scheme`, `provider` or `prefix`, or (brief B5f, #557, item C.1:
     words that name a kind of thing) `class`, `selector`, `namespace` or `template`, or (item D.4) `role` or `roles`,
     with no value gate. None of these
     is a setting word (`type`, `kind`, `alg` and `algorithm` are, so they are not here). Under these keys a V, F or
     Kubernetes hit is left in place, `excluded-shape`; an entropy hit is suspicious and a C hit converted.
   - **References to Secrets and their keys** (brief B5b, #557, item 2). K-only silencers, applied after F and after the
     setting rule: any V, F, Kubernetes, C or entropy hit keeps its outcome; the value goes to N. A value is
     *reference-shaped* (`Exclusions.IsReferenceShaped`) when it matches `\A[a-z0-9](?:[a-z0-9._-]{0,251}[a-z0-9])?\z`,
     each part between `-`, `.` and `_` is all ASCII letters or all ASCII digits, and no part is over 24 characters.
     - **Strong suffix:** the last key ends in `password key`, `passwd key`, `pwd key`, `pass key`, `passphrase key` or
       `token key`, or in `secret key` after `password`, `passwd`, `pwd`, `pass`, `passphrase`, `token` or `id`
       (`adminPasswordKey`, `hostedGrafanaIdSecretKey`; not `secretKey`, `minioSecretKey` or `jwtSecretKey`), and the
       value is reference-shaped.
     - **Weak suffix:** the last key is `secret`, or ends in `secret` after a word that doesn't make a built-in pair
       with it (`client secret` stays K), and the value is reference-shaped with at least two parts, the last one of
       `secret`, `secrets`, `tls`, `cert`, `certs`, `creds` or `credentials` (`tlsSecret: web-tls`; `secret: app-key`
       is still converted). Brief B5f (#557), item C.3: with a word before `secret` (not the bare `secret` key) the last
       part may also be `pem` or `token` (`elasticsearchCertificateSecret: elastic-certificate-pem`,
       `adminTokenSecret: admin-token`; not `key` or `password`, and `secret: admin-token` is still converted).
     - **Key-in-a-Secret names** (brief B5f, #557, item C.2). The last key's last word is `key`, and either the word
       before it is `key`, `id`, `keystore` or `truststore` and the value is *key-name-shaped* (ASCII letters, digits,
       `.`, `_` and `-`, 1 to 253 characters, with at least one `.`, `_` or `-` or a lower-to-upper camel boundary:
       `accessKeyIdKey: accessKeyId`, `secretAccessKeyKey: secretAccessKey`, `privateKeyKey: tls.key`,
       `passwordsSecretKeystoreKey: keystore-password`; not `supersecret`), or the value is *file-name-shaped*:
       key-name-shaped and ending in `.json`, `.yaml`, `.yml`, `.key`, `.pem`, `.crt`, `.cert`, `.p12`, `.pfx`, `.jks`
       or `.txt` (`serviceAccountSecretKey: credentials.json`, `secretKey: thanos.yaml`). Any other `…key` value keeps
       its outcome (`minioSecretKey: minio-secret-123`, `secretKey: supersecret`, `secretKeystoreKey: supersecret`).
       **Accepted cost:** a real value with a separator under such a key (`secretKeystoreKey:
       orbit-maple-quartz-river`) is silenced: a key named like that holds a key's name by convention.
   - **Placeholders, configuration words and counts** (brief B5b, #557, item 5). K-only silencers too, after the
     reference suffixes, and not value exclusions: V, entropy, the Kubernetes data rule and C still fire on such a value.
     - **Placeholders:** the whole value, untrimmed, is `X` or `x` repeated at least 4 times (ASCII only; `XXxx` doesn't
       match); or (the owner's decision of 2026-12-15, brief B5e) one or more of `*`, `.`, `#`, `?`, `-` and `_` in any
       mix and length (`-`, `***`, `-.-`; not `!@#$%^&*`, `a-` or `-1`); or `<` + an ASCII letter + 0 to 60 of `[A-Za-z _-]` + `>`; or at
       most 64 characters of `[A-Za-z _-]` starting `your`, `Your` or `YOUR` and then `-`, `_` or a space, or `your` or
       `Your` and then an upper-case letter (`YourPingdomApiToken`; not `YOURPASSWORD` or `yourock`); or (brief B5f, #557,
       item F) an inner text of upper-case ASCII letters and `_`, at least two letters and no digits, wrapped in one or
       more `_` on both sides (`_PASSWORD_`, Temporal's chart; `__DB_PASS__`) or in `%` or `@` (`%PASSWORD%`,
       `@PASSWORD@`, valid YAML only when quoted; not `_password`, `_K9X2Q7L4_` or `P_ASS_WORD`); or, ignoring case
       once `-`, `_` and spaces are removed, `changeme`, `changeit`, `replaceme`, `todo`, `tbd`, `fixme`, `placeholder`,
       `redacted` or `notset`.
     - **Configuration words:** the whole value, ignoring case, is `none`, `required`, `optional`, `disabled`,
       `enabled`, `plain`, `basic`, `bearer`, `digest`, `oauth`, `oauth2`, `oidc`, `ldap`, `saml`, `kerberos`, `ntlm`,
       `jwt`, `md5`, `scram-sha-256`, `scram-sha-1`, `trust`, `peer`, `ident`, `cert`, `tls`, `ssl`, `mtls`,
       `anonymous`, `internal`, `external`, `default`, `auto`, `local`, `any` or `all`. Under a setting key these are
       settings first (`token_type: bearer`).
     - **Counts:** a JSON number, or a YAML plain scalar typed as a number, under a last key whose last word is not a
       setting word and that has one of `num`, `number`, `max`, `min`, `size`, `limit`, `length`, `len`, `age`,
       `retries`, `attempts`, `bits`, `rounds`, `iterations`, `cost`, `workers`, `threads`, `capacity`, and (brief B5f,
       #557, item D.2) `expiration`, `duration`, `period`, `delay`, `seconds` (`maxTokens: 4096`, `tokenExpiration:
       3600`; `pin: 1234` and the quoted `tokenExpiration: "3600"` are still converted).
     - **Durations** (brief B5f, #557, item D.1): the whole value is a number (digits, optionally a decimal part) and a
       time unit word (`second`, `minute`, `hour`, `day`, `week`, `month`, `year`, each optionally plural, its first
       letter either case), optionally followed by further number-and-unit pairs joined by spaces, `,` or `and`
       (`1 hour`, `1 hour and 30 minutes`, `2 days, 3 hours`); or the compact form, one or more of digits and `ms`, `s`,
       `m`, `h` or `d` (`30s`, `5m`, `1h30m`, `24h`, `7d`, `500ms`). Under any K word, so `password: 30s` is silenced too
       (accepted). Under a setting key B5b's setting rule comes first (`tokenExpiry: 1h` stays a suggestion).
     - **Quoted booleans** (brief B5f, #557, item D.3): a YAML single- or double-quoted scalar, or a JSON string, that is
       `true`, `false`, `yes`, `no`, `on` or `off` in any case (`password: "yes"`; `"true1"` is still converted).
     - **Roles** (brief B5f, #557, item D.4): `role` and `roles` are built-in last words (the key exclusions above), so
       `GF_AUTH_ANONYMOUS_ORG_ROLE: Admin` is silent and a V hit under such a key is left in place, `excluded-shape`.
   - **Well-formed references** (MiMo r6 I2). Only these count, so wrapping a payload in placeholder syntax can't
     silence it:
     - the whole value is `${NAME}`, where `NAME` matches `[A-Za-z_][A-Za-z0-9_.-]*`;
     - the whole value is one template reference whose body is a bare path, with no quotes, operators, pipes, calls
       or literals: `{{ <path> }}` (Helm, Go) or `${{ <path> }}` (GitHub Actions), where `<path>` matches
       `\A\.?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*\z`, and white space (spaces and tabs only) is allowed only
       next to the braces (GLM r9 minor 9).
       So `${{ secrets.DB_PASSWORD }}` and `{{ .Values.db.password }}` are references, while `${{ 'hunter2' }}`,
       `${{ secrets.X || 'p4ss' }}` and `{{ "hunter2" }}` are values (MiMo r8 C4, GLM r8 I1);
     - `vault:` followed by `[A-Za-z0-9_./#-]+` (`vault:secret/data/app#password`), or `ref+` followed by a scheme
       and `://` and no white space (`ref+awsssm://app/db`; MiMo r9 M2);
     - a marker that is valid by the T73 grammar.

     - **A whole template action** (brief B5f, #557, item E). A K-only silencer, after the setting rule, beside the
       placeholders (not a value exclusion, so V, F, Kubernetes, entropy and C hits keep their outcome, and a Kubernetes
       Secret's `stringData` value holding one is still converted): the value, with spaces and tabs around it (not line
       breaks), is an optional `$`, `{{` or `{{-`, a body, and `}}` or `-}}`; the body, read after the trims and any
       spaces or tabs, holds no other `{{` or `}}`, no quote character (`"`, `'` or a backtick) and starts with `.`, `$`
       or a letter. So `"{{ .Values.pw | b64enc }}"` and `"{{- .Values.pw -}}"` are silent, while `${{ 'hunter2' }}`,
       `${{ secrets.X || 'p4ss' }}`, `{{ "hunter2" }}`, `'{{ printf "%s" .Values.pw }}'` (a literal inside) and
       `{{ 123456 }}` (a number literal) stay values. `--convert` refuses such a value when the run doesn't store it,
       with the "never stores" error: storing the action would break the template when the file is filled.
       **Stated residual:** a payload spelled as a bare identifier inside a pipeline (`{{ hunter2 | quote }}`) is
       silenced as the identifier-shaped references above are.

     A reference silences only when it is the **whole** value. Any literal text around or between references makes
     the value an ordinary value. That includes two expressions in one value, `${VAR:-default}` and `${VAR:?err}` (a default can hide a real value: `${PASSWORD:-hunter2}`), and
     `${env:VAR}`. Under a K key such a value is detected and converted; this is stated, not an oversight.
     - **Stated residual** (MiMo r9 M1, GLM r9 minor 9): an identifier-shaped literal is a reference by the grammar.
       `${hunter2}`, `${{ hunter2 }}` and `{{ .hunter2 }}` are silenced like `${DB_PASSWORD}`, since tswap can't tell
       a variable name from a password spelled like one.
   - The operator rules file's `exclude_keys`.

   - **Kubernetes:** every value of the document-level `data:` or `stringData:` mapping of a YAML document whose
     top-level `kind` is `Secret` is detected, whatever its key (my call; GLM r3 M25; MiMo r4 N3: nested `data:` keys
     elsewhere are ordinary keys). `stringData` values convert like any other; `data` values are `k8s-data`
     (refusal table), which comes before `block`.
   - **F, fingerprints (B3):** a value scalar whose whole decoded value equals a stored value or a planned value of
     this run is detected too, whatever its key (my call; GLM r3 M16), so a repeated secret under a harmless key is
     converted rather than left behind.
     - **Short or numeric repeats** (brief B5g, #557, item 1). A *pure repeat* is a value scalar not stored before
       the F pass whose F judgement has no V, entropy, Kubernetes or C hit. When its stored value is shorter than 8
       characters or all digits (`ShortValues.IsShortOrNumeric`: an optional `-`, digits of any script per
       `char.IsDigit`, an optional decimal part) and it has no `Chosen` hit, it is not converted on F alone: it is
       named after every other item, so the order of occurrences doesn't matter, under the name its value got in this run or the vault's, and becomes an
       `elsewhere` item (`excluded-shape`, left in place). A name it can't find falls back to the usual naming
       (fail-closed). A pure repeat chosen by its full location with `--convert` converts.
   - **C, capability URLs** (owner's principle, 2026-12-04: "leaving secrets in place will burn them"; "where we can
     fix these things with metadata we should"). A URL whose possession grants access is detected whatever its key,
     a key without a K word included. Unlike the setting shapes, these lists **carry security weight**: they decide
     what is stored.
     - **Where C looks** (MiMo r10 I2, GLM r10 I4 and I5). C searches inside every value scalar, not only whole
       values. A **URL** for C is any substring that starts `http://` or `https://`, case-insensitively, and runs to
       the first white space, quote, `<`, `>`, `` ` ``, `)`, `]`, `}`, `,` or `;`.
     - **A bare listed host** (MiMo r11 M5, MiMo r12 F-G, GLM r12 M11):
       - **Host candidates** (GLM r13 M5, MiMo r13 M-6): in a copy of the value with the Unicode full stops U+3002,
         U+FF0E and U+FF61 read as `.` (as for a URL's host), C takes **every match** of the regular expression
         `(?<![A-Za-z0-9-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`, left to right (`Regex.Matches`). That is the one
         definition. A match never ends in a dot, so `ntfy.sh..` and `docs.ntfy.sh.` give `ntfy.sh` and
         `docs.ntfy.sh`, and `..ntfy.sh` gives `ntfy.sh`.
       - Each candidate is lowercased with `ToLowerInvariant`.
       - It is listed when it equals a capability-host entry or ends in `.` plus one. So `docs.ntfy.sh`,
         `` `ntfy.sh/t` `` and `ntfy。sh/t` match.

       That covers `ntfy.sh/topic` and `curl https://hooks.slack.com/... -d x`.
     - **A host-looking token** (for trigger 3) is a host candidate, as above, immediately followed by `/` (GLM r11
       I1).
     - **The host of a URL** is taken from the text (GLM r11 minor 7):
       1. the authority, which ends at the first `/`, `\`, `?` or `#`;
       2. percent-decoded once, with the Unicode full stops U+3002, U+FF0E and U+FF61 read as `.`;
       3. lowercased with `ToLowerInvariant`;
       4. with user info and port removed, and every trailing dot stripped (GLM r13 M5).

       A URL whose host still can't be read is judged by its text alone: listed hosts are searched for in the URL's
       raw text as whole labels.
     - **The triggers.** Any one detects the value:
       1. a URL or bare listed host on the **capability-host list**: the host is the entry, or ends in `.` plus the
          entry;
       2. a URL with a **hook segment**: a path segment, percent-decoded once and lowercased, any of whose words
          (split on any character outside `[a-z0-9]`) starts with `hook`, `webhook`, `callback`, `catch` or `trigger`.
          `catch.php`, `hooks-v2`, `webhook.ashx`, `github-webhook` and `x-catch.php` count (MiMo r10 I3, MiMo r11 M4,
          GLM r11 minor 6);
       3. under a **key path** that holds a capability word: a value holding a URL, a bare listed host or a
          host-looking token (`webhook: ntfy.internal/private-topic`; GLM r11 I1).

          **The fallback** (narrowed by brief B5b, #557, item 3). Any other non-empty **string** scalar holding no
          white space, sequence entries included, is reported as suspicious, `?`, exit 2, when either:
          1. the **last key** has a word (D3's `Words`) of `CapabilityUrls.FallbackWords`, each also with one `s`
             added: `hook`, `webhook`, `callback`, `topic`, `invite`, `share`, `presign`, `presigned`, `signature`,
             `capability` (`topic: my-private-topic`, `webhook_path: /services/T000/B000/XXX`,
             `alerts.topics: [team-alerts-7f3a]`); or
          2. a key **above** the last key has a capability word (below), the last key has a word of
             `CapabilityUrls.GenericLastWords` (`key`, `keys`, `value`, `data`, `cred`, `creds`; owner decision
             2026-12-12), and K hits neither the last key nor the pair name (`signing.key: hunter2`). A K-worded key
             is judged by K, so its exclusions and the reference silencers still hold
             (`notifications.existingSecret: my-secret` stays silent).
          - It is not stored: a bare word under `trigger`, `share` or `sign` is too often a plain setting
            (`trigger: on_push`) to store fail-closed.
          - **The residual** (owner decision, reversing v1's "never silent" call for this class): a bare word under a
            capability path whose last key is neither a fallback word nor a generic word (`signing.hint: hunter2`,
            `capabilities.drop: [ALL]`, `notifications.logFormat: text`) is silent where rc.1 reported it suspicious.
          - A typed number or boolean (`sign: true`) is not a string and is not reported.
          - The fallback is not a C hit. What silences it is its own column of the precedence table, and nothing
            else (MiMo r13 M-1).
     - **The capability-host list** (moved here from the settings section; operators extend detection, not this
       list):
       - `ntfy.sh`;
       - `trycloudflare.com`, `ngrok.io`, `ngrok.app`, `ngrok-free.app`, `ngrok-free.dev`, `loca.lt`;
       - `hooks.slack.com`, `discord.com`, `discordapp.com`, `hooks.zapier.com`, `nosnch.in`;
       - `we.tl`, `wetransfer.com`;
       - `interact.sh`, `oast.fun`, `oast.live`, `oast.me`, `oast.online`, `oast.pro`, `oast.site`,
         `burpcollaborator.net`.
     - **Capability words:** a word of the key **path** (any key on it; GLM r9 I5) that starts with one of `hook`,
       `webhook`, `callback`, `catch`, `trigger`, `notif`, `notify`, `topic`, `invite`, `shar`, `sign`, `presign` or
       `capab`. So `webhooks_url`, `shared_url`, `notifications.url` and `signature_url` all count. Trigger 3 keeps
       this path-wide list (it needs a URL-shaped value, the fail-closed side); the fallback's second branch uses it
       over the keys above the last key only (brief B5b, #557, item 3).
     - **What is stored:** the whole value, as for every other hit (#171 decision 5), under the usual derived name.
       It is converted with a marker, and never suggested as a setting.
     - **What keeps it from being converted** (MiMo r10 I4, GLM r10 I6, GLM r12 I1, MiMo r12 F-2). This is stated
       once here, and the precedence table's two C columns follow it:
       - **The operator's `exclude_paths`:** the file isn't read at all.
       - **The operator's `exclude_keys`:**
         - a hit by trigger 1 or 2 is reported suspicious, `?`, exit 2;
         - a trigger-3-only hit is silent.
       - **Not `elsewhere`** (GLM r13 M3): the `elsewhere` scan skips spans the plan converts, so it replaces only a
         suspicious or silent outcome on its span (see the compound rule).
       - **Not built-in key exclusions or value exclusions, for a C hit.** Renaming a key to `webhook_path`,
         `existing_webhook` or `webhook_name` can't hide one. (The fallback is not a C hit; a value exclusion does
         silence it, per its column; MiMo r14 M-10.)
     - **The cost** (GLM r10 I4, GLM r11 minor 8; accepted, fail-closed):
       - Trigger 1 stores every URL on a listed host, an OAuth `authorize_url` on `discord.com` included.
       - Trigger 2 stores documentation URLs with a hook word in the path.
       - Trigger 3 stores public callback and notification URLs too. Their repeats then meet F and `elsewhere`.
       - A comment linking a listed host (`docs.ntfy.sh`) is reported `?` on every run until it is edited.
       - The fallback reports every plain string with no white space under a last key with a fallback word, and
         under a generic last key below a capability-word key, every run (`topics: […]`, `signing.key: x`). The
         remedy is `exclude_keys`, which also silences trigger-3-only URLs under that word (GLM r12 M5). Since brief
         B5b (#557), item 3, other keys under a capability path (`triggers: [push]`, `notifications.logFormat`) are
         not reported.
       - A host-looking token also matches a file-path-shaped value under a capability-word key
         (`callback_path: /var/log/hooks.txt/archive`), which is converted (MiMo r12 F-K).
       - A K-word setting key with a capability word is stored and never suggested, so no rule reaches it.
     - **The residual** (MiMo r10 I3), stated: a capability URL is neither stored nor reported when all of these
       hold:
       - its host is not listed;
       - no word of any path segment starts with a hook stem (GLM r12 M4);
       - its key path has no capability word;
       - no K, V, F or Kubernetes rule matches (MiMo r11 M12).

       `alerts_url: https://notify.internal/our-team-alerts-private` is the example.

       A general "report every URL with a path" would drown the report, so this residual is accepted as the price of
       a list.
     - **In comments** (GLM r10 I10): a URL or bare host on the capability-host list in a comment is reported `?`
       (suspicious, exit 2) at the comment's line. Hook segments and key words don't apply there.

   **Precedence** (GLM r4 I2, MiMo r4 N1; revised for MiMo r5 C2 and I2, GLM r5 I3). The first matching row decides.

   **No exclusion ever silences a known secret.** A V hit (a secret's shape) and an F hit (a stored or planned
   value) are never silent and never merely suspicious. Under any exclusion they are left in place, reported
   `excluded-shape`, exit 3, and stored from B3 on; T72b reports them without storing (MiMo r6 M2). A C hit (a
   capability URL) is kept from conversion only as rule C states.
   - Exclusions silence K hits (a key name).
   - Value exclusions, being well-formed references, also silence Kubernetes and entropy hits.
   - Key exclusions leave entropy hits suspicious.

   | Exclusion | K hit | V hit | F hit | Kubernetes hit | C hit, triggers 1-2 | C hit, trigger 3 only | the C fallback | entropy hit |
   |---|---|---|---|---|---|---|---|---|
   | value exclusions (empty, null/bool, or the whole value one well-formed `${NAME}`, `{{ <path> }}`, `${{ <path> }}`, `vault:`/`ref+` reference or marker) | silent | `excluded-shape` | `excluded-shape` | silent | converted | converted | silent | silent |
   | the operator's `exclude_keys` | silent | `excluded-shape` | `excluded-shape` | `excluded-shape` | suspicious | silent | silent | suspicious |
   | built-in key exclusions (`existing` as any word; last word `name`, `ref`, `file`, `path`, `method`, `scheme`, `provider`, `prefix`) | silent | `excluded-shape` | `excluded-shape` | `excluded-shape` | converted | converted | suspicious | suspicious |
   | none of the above | converted | converted | converted | converted | converted | converted | suspicious | suspicious |

   The fallback and entropy have their own columns because neither is stored: with no exclusion they are suspicious,
   not converted (MiMo r13 M-1).

   Why the cells are as they are:
   - A value exclusion means the value is a placeholder or no value, so a Kubernetes key holding `${VAR}` is a
     template, not a secret. A V or F hit inside one still is a secret.
   - Round 4 made a V hit under the operator's exclusion "suspicious, not stored, exit 2". That reversed MiMo r3's
     accepted ruling and left a known secret out of the vault (MiMo r5 I2). It is restored to `excluded-shape`.
   - Making a value-shape false positive under an operator exclusion quiet now has no remedy short of changing the
     value. Every run there exits 3. That is the accepted cost of fail-closed.
   - An entropy hit under a key exclusion stays suspicious (GLM r5 minor 7). Under a value exclusion it is silent,
     because only a well-formed reference qualifies (MiMo r6 I2).
   - A `data:` value of a Kubernetes Secret under an excluded key is `excluded-shape`, not `k8s-data`. Its storage
     follows the `k8s-data` decoding rule (GLM r6 M7).
   - The message: `it has a secret's shape, a stored secret's value or a place in a Kubernetes Secret, but sits where
     tswap doesn't convert values.` (GLM r6 M5.)
   - **The compound rule, stated once** (MiMo r10 I4, MiMo r11 I1, GLM r11 minor 12):
     1. The first exclusion row that matches the value picks the row, or `none of the above`.
     2. Each hit on the value, the C fallback and an entropy hit included, takes its cell in that row.
     3. The value's outcome is the strongest of those cells: converted beats `excluded-shape`, which beats
        suspicious, which beats silent.
     4. `elsewhere` comes after, in the rewrite's scan (GLM r13 M3, replacing round 12's "before all of this"). The
        scan skips every span the plan converts or leaves in place with a reason. On a span whose outcome is suspicious
        or silent, an `elsewhere` hit is reported instead. Converting comes first because it takes the value out of the
        file; `elsewhere` leaves it there.

     So a value that is both a V hit and a C hit under a built-in exclusion is converted (C's cell), and under an
     operator exclusion it is `excluded-shape` (V's cell). The refusal table's `excluded-shape` row applies only when
     no other hit on the same value is converted.

4. **Detected** = (K, V, Kubernetes, F or C), not silenced by the table above, at any length. A non-string value (a number) counts too (#171 decision 4).
   - extract prints no short-value warning (`ValueWarnings.cs:14-18`): it states a length bound.
5. **Suspicious, never stored.** Reported as `?`, exit 2, one item per span, in these cases (MiMo r12 F-H, GLM r12 M6):
   - a value whose outcome under the compound rule is suspicious: an entropy hit, rule C's fallback (a plain string
     under a capability-word key path) or a C hit by trigger 1 or 2 under the operator's `exclude_keys`, when no
     other hit on the value converts it or makes it `excluded-shape`. A K match silenced by an exclusion doesn't count,
     so an entropy hit under an operator-excluded K key is `?` (GLM r13 M2);
   - a V or capability-host hit in a comment.
   - The rule: Shannon entropy of at least 3.5 bits per code point over at least 20 code points, no white space,
     letters and digits both present, none of `/`, `.` or `:`.
   - Pure hex (UUIDs included) is quiet only under a key with a digest-like word (`sha`, `hash`, `integrity`,
     `digest`, `checksum`, `commit`, `revision`, `etag`). Elsewhere it goes through the rule like any value (my call;
     GLM r2 minor 14: a 32-hex API key must not be silenced everywhere).
   - These are the spike's numbers; #9 names Shannon entropy but gives none.
   - Comments are judged by V and by C's capability-host list only; a hit there is suspicious, at the comment's line. Only the marker's own span
     (`# tswap: NAME[:words]`) in a comment is skipped, and the rest of the comment is judged (GLM r4 M1).
   - **An own-line PEM header with no body** (brief B5b, #557, item 8; `Detection.JudgeComments`, once per file). In
     YAML, an own-line comment (only spaces and tabs before it on its line; a BOM at the start of line 1 is skipped)
     whose matches, V and C's list together, are only a PEM private-key header is suspicious only if its block (own-line
     comments on consecutive lines) holds a body line: a comment whose text, leading `#`s removed and trimmed, is 40 or
     more characters of `[A-Za-z0-9+/=]`. An inline comment (`k: v # -----BEGIN RSA PRIVATE KEY-----`), a header with
     another match, and every JSON(C) comment are judged as before.
   - (my call) Entropy hits are never stored, so a false positive from entropy can't fill the vault. Every other
     detected hit (K, V, F, Kubernetes, C, `excluded-shape`) is stored from B3 on (GLM r6 M6, MiMo r11 M12).
6. **Settings beside a secret:** suggested and not stored (owner decision, 2026-12-05; brief B5b, #557). See below.

### Settings beside a secret: suggested and not stored (owner decision, 2026-12-05; brief B5b, #557)

**Brief B5b (#557), item 1: a setting is suggested and not stored** (owner decision on GLM r1 C1, 2026-12-12). It
replaces the "stored and also suggested" rule below wherever the two differ.

- **`ItemAction.Setting`.** In `Detection.Judge`, after F and the outcome: a value whose hits are exactly K, row None,
  outcome converted or left in place for `flow`, `position`, `block` or `ambiguous-number`, under a setting key, of a
  setting shape, not `LooksRandom`, with no PIN word and no capability word on its path, is a setting. It is an item,
  never stored (no name, no planned value, no marker), in no summary count and no exit code. Its hits are None, so its
  value is redacted as a whole token (N), not by containment. `Judgement.StoredOutcome` keeps the judgement it would
  have had; `SettingShapes.Effective` reads hits and row from it.
- **Demotion, a fixed point (fail-closed).** After the F pass, a setting whose value (or one of its copies), a segment
  of its key path, or its last key's field name holds a stored vault value, or a value this run stores or flags (every
  stored judgement's stored value, a demoted setting's included, and every suspicious value), gets its stored outcome
  back. Passes repeat until one demotes nothing, so a setting holding another demoted setting's value is demoted too.
  `SettingShapes.HoldsKnownValue` holds the predicates, shared with the never-suggest causes. Brief B5g item 1: a
  short or numeric value doesn't revive (`SettingShapes.RevivingValue`: this run's values are filtered; a vault
  hit counts unless its plain or base64-decoded text is short or numeric, other variant kinds count, fail-closed).
  A setting holding a short vault value then meets the `elsewhere` rule below.
- **`elsewhere` beats a setting.** An `elsewhere` item replaces a setting's item on the same token: reported once, left
  in place, no longer a suggestion.
- **Every setting is suggested**, so nothing extract leaves unstored under a key word is hidden. A never-suggest cause
  replaces the rule line with `(no rule can be printed for this location)`; no target, with `(no secret beside it to
  attach to)` (`name` is `null` in `--json`).
- **Attach** (ruled by the orchestrator, 2026-12-13): an attach entry's candidate is a setting or, as before, a stored
  K-hit item with row None, a setting key and a setting shape (a setting on a marker-text line), so attached outcomes
  don't change. Suggestions are settings only. A setting attached and then reverted (no surviving attachment, or
  `value-changed`) stays in the file, not stored. A `field-skipped-secret` on a setting is an internal error (the
  demotion makes it unreachable).
- **The report.** The heading is `Possibly settings (left in the file, not stored as secrets; the rule shown lets the
  operator keep one as a field on the secret beside it):`; each suggestion prints `<path> line <L>: <location key>
  (<shape>)`, then the rule line or one note, then (dry run) its `would attach` lines. A setting is no item line and no
  `--json` item; its `would-attach` items stay in `items`.

The text below is v1's, from before brief B5b.

Config often keeps a secret's settings beside it: `token` with `token_url`, `password` with `password_policy`. The
owner wants such settings kept as **metadata on the secret** (fields, #311), not as secrets.

**v1 attaches nothing automatically** (owner decision, 2026-12-05, after review round 9):

- Every K hit is stored with a marker, setting-shaped or not, exactly as any other K hit.
- When a stored K hit's key is a setting key and its value **looks like a setting**, extract also lists it under
  **possibly settings**, with a ready-to-paste operator rule.
- A value becomes a field only through that rule, written by root into the protected operator rules file, and only
  where that file is applied (R5).

**The shape rules carry no security weight.** They decide only which stored values are suggested. A wrong shape can
make a suggestion wrong; it can't attach or expose a secret, because a suggestion changes nothing in the vault or the
file. Automatic attaching, and the shape work of rounds 7 to 9 behind it, moves to "Deferred: automatic attach" at the
end of this document.

**Two outcomes, no scores** (owner decision, 2026-12-05). A K hit under a setting key, beside a secret, lands in
exactly one of two deterministic bands. There is no confidence score and no tunable threshold.

1. **Secret:** stored with a marker, not suggested.
2. **Suggested:** stored with a marker exactly as in band 1, so the vault and the file are the same, and listed under
   possibly settings.

**Why no thresholds.**
- A score would need calibration against real configs that tswap doesn't have, and its errors would go unnoticed in
  both directions.
- It would be one more number an operator, or an agent editing config, could move to change what gets stored.
- The same file would be judged differently by two versions with different weights.

Deterministic classes, with an explicit, root-written rule per location, keep every outcome explainable and
reproducible.

**A setting key** is a key whose **last** word, by the same word split as K (lowercased with `ToLowerInvariant`), is
one of these 34 setting words. The list is closed; adding to it is an owner decision, and `id`, `code`, `number`, `key`
and `value` must never be added. `path` is not in it: it is a built-in key exclusion.

- **Where:** `url`, `uri`, `endpoint`, `host`, `hostname`, `port`, `realm`, `region`, `issuer`, `audience`,
  `scope`, `scopes`;
- **How long** (the six time words): `ttl`, `timeout`, `expiry`, `expires`, `lifetime`, `interval`;
- **Rules about it:** `policy`, `rotation`, `count`, `length`, `size`, `min`, `max`, `format`, `type`, `kind`,
  `algorithm`, `alg`, `version`, `encoding`, `mode`, `enabled`.

**Suggested, exactly.** A value is suggested when all of these hold:

- it is a K hit and its key is a setting key;
- its mapping holds a target secret: one this run stores or reuses, or one named by a valid marker (see "The target
  secret, stated once" below; MiMo r10 M8);
- it is a single, non-empty scalar of a **setting shape** (see "The setting shapes");
- **none of the never-suggest causes** applies.

**The never-suggest causes.** A suggestion must never point at a known or obvious secret. Printing a rule doesn't print
the value, but the list is kept tight:
- a V hit, an F hit, a `FieldSecretCheck` refusal (the vault's index and this run's planned values);
- an entropy hit, `FieldSecretCheck.LooksRandom` (MiMo r9 C2, GLM r9 C1);
- a Kubernetes hit, a C hit, an exclusion;

- a word of the key **path** that is a PIN or OTP word: `pin`, `passcode`, `otp`, `totp`, `hotp`, `code`, `cvv`,
  `cvc`, or a word starting with one of them (`pincode`);
- a capability word in the key **path** (rule C, under Detection; GLM r11 minor 14);
- a redacted segment **anywhere** in the key path (MiMo r12 F-1).

`elsewhere` is not listed (GLM r11 minor 11, MiMo r11 M10): it hits repeats outside the plan, never a candidate value.
A value containing a stored or planned value is caught by `FieldSecretCheck`'s containment check instead.

**The vault-free causes**, stated once here and referred to elsewhere (MiMo r15 I-2): every cause above, with F and
`FieldSecretCheck` run against this run's planned values only, and the key-redaction check without the "contains a
stored value" case. Only the vault adds F and `FieldSecretCheck` against stored values and that redaction case. A C
hit is vault-free and always in the set.

**The setting shapes** (suggestion filters only):

| Shape | Rule |
|---|---|
| `url` | all of the following: <ul><li>an absolute `http` or `https` URL that `System.Uri` parses;</li><li>no `\`, and no white space at either end;</li><li>no user info, query or fragment (a bare `?` or `#` counts);</li><li>at most 2048 characters;</li><li>its host passes the host rule below;</li><li>every segment of the path **as written in the value** (between the authority and the end), percent-decoded once, is word-shaped. Empty segments (leading, trailing, `//`) are skipped. A `.` or `..` segment, plain or encoded, refuses it, because `Uri.AbsolutePath` would hide what sits before it (MiMo r9 C1, GLM r9 I1);</li><li>no word of any segment starts with a hook stem: rule C's trigger 2, the same per-word test (MiMo r15 I-2).</li></ul> |
| `host` | no white space at either end (GLM r10 M17), and the whole value parsed as `http://<value>` gives `Uri.AbsolutePath == "/"` and no user info, query or fragment. Then the host rule applies (MiMo r9 C2, GLM r9 C1) |
| `number` | under a final word that takes one (`port`, the six time words, `count`, `length`, `size`, `min`, `max`, `version`): `[0-9]{1,5}`, a decimal `[0-9]{1,5}\.[0-9]{1,3}`, or, under the six time words only, `[0-9]{1,5}` plus `ms`, `s`, `m`, `h` or `d` in any case (`m` is minutes). Five digits cover every port and a day in seconds, and keep a longer number from being suggested (MiMo r9 C4) |
| `boolean` | the string `true` or `false`, in any case. A typed YAML or JSON boolean is a value exclusion and never reaches this (GLM r9 minor 5) |
| `identifier` | one of the closed list: `bearer`, `basic`, `digest`, `jwt`, `oauth`, `oauth2`, `oidc`, `saml`, `hs256`, `hs384`, `hs512`, `rs256`, `rs384`, `rs512`, `es256`, `es384`, `es512`, `ps256`, `eddsa`, `sha1`, `sha256`, `sha512`, `aes-128-gcm`, `aes-256-gcm`, `pbkdf2`, `argon2id`, `bcrypt`, `scrypt`, `none`, `strict`, `lax`, `required`, `optional`, and (brief B5f, #557, item D) `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha384`, `hmac-sha512`, ignoring case |
| `kubernetes-type` | brief B5b (#557), item 2 (R2-M2): only when the last key's last word is `type` or `kind`: `\Akubernetes\.io/[a-z0-9]+(?:[-.][a-z0-9]+)*\z`, or `Opaque` (`secretType: kubernetes.io/tls` is a setting; `password_url: Opaque` is not) |

**The host rule** (GLM r9 minor 2, MiMo r9 I3). The host string is `Uri.Host` (lower-cased by .NET), used once for
both checks below. It passes when all of these hold:
- it is `localhost`, an IPv4 address (`Uri.HostNameType == IPv4`), or a DNS name of **two or more** labels, each
  word-shaped;
- it has no trailing dot and no empty label;
- it is not on the capability-host list.

IPv6 hosts and IDN (`xn--`) labels never pass. An optional numeric port is allowed.

**A word-shaped part.** A host label or a path segment, after decoding, is word-shaped when it is one of:
- `^\.?[a-z]+(?:[-_.][a-z]+)*\z`, at most 32 characters;
- a version, `^v[0-9]{1,2}(?:\.[0-9]{1,2})?\z`;
- one of `oauth1`, `oauth2`, `saml2`, `auth0`;
- at most 3 digits.

**The capability-host list, capability words and hook stems** are defined with rule C under Detection, where they
carry security weight. The `url` and `host` shapes refuse a value whose own host is on the list and, for `url`, any
hook word in its path; a listed host elsewhere in the value (`https://example.com/ntfy.sh/t`) passes the shape but is
a C hit, which is a never-suggest cause, as is a capability word in the key path (MiMo r16 M-3).

**Worked examples**, each under a K-word setting key beside a secret (all are stored either way):

| Key and value | Suggested? | Why not |
|---|---|---|
| `token_url: https://auth.example.com/oauth/token` | yes | |
| `token_url: https://auth.example.com/.well-known/openid-configuration` | yes | |
| `token_url: https://kc.example.com/realms/master/protocol/openid-connect/token` | yes | |
| `token_url: https://github.com/login/oauth/access_token` | yes | |
| `token_url: https://oauth2.googleapis.com/token` | yes | |
| `token_url: https://login.microsoftonline.com/common/oauth2/v2.0/token` | yes | |
| `token_url: https://tenant.auth0.com/oauth/token` | yes | |
| `token_url: https://login.microsoftonline.com/<tenant GUID>/oauth2/v2.0/token` | no | the GUID segment |
| `token_url: https://auth.example.com/Ab3dEf6hIj9k/../oauth/token` | no | the `..` segment |
| `token_url: https://ntfy.sh/our-team-alerts-private` | no | the capability host |
| `token_url: https://auth.example.com/token?scope=x` | no | the query |
| `auth_host: seasonal-fibre-cash-honey.trycloudflare.com` | no | the capability host |
| `auth_host: strong` | no | one label |
| `token_host: auth.example.com.` | no | the trailing dot |
| `password_policy: strong` | no | no setting shape |
| `password_length: 12` | yes | |
| `password_length: 246813` | no | more than 5 digits |
| `pin_length: 6` | no | a PIN word |
| `token_webhooks_url: https://chat.internal/incoming/ops-alerts` | no | a capability word (`webhooks`) |
| `token_type: bearer` | yes | |

Under a key with no K word the shapes don't matter: those values are neither stored nor suggested, except capability
URLs, which rule C stores. The `ntfy.sh` URL and the `webhooks` one would be stored as `capability-url` under any key.

**The report.**

```
Possibly settings (stored as secrets; the rule shown lets the operator keep each one as a field on its secret instead):
  charts/app/values-prod.yaml line 7: auth.token_url@1 -> app-values-prod-auth-token-url (url)
    sudo tswap extract rule add attach-setting '/home/alice/src/platform/charts/app/values-prod.yaml#auth.token_url@1'
```

- **The heading** is the one above in a real run and in a dry run alike (GLM r12 M4). A dry run says `would be stored`.
- **The first line** is `<path> line <L>: <location key> -> <name> (<shape>)`.
  - `<path>` is relative to the work-tree root, or to the current folder outside one, with `/` separators.
  - `<location key>` is the entry's key part (see "Grammar"): the escaped key path, then `@<document>`, then `~<n>`
    for a later duplicate.
  - A suggested value never has a redacted segment in its key path (a never-suggest cause), so this line can't print
    a redacted key (MiMo r12 F-1).
- **The rule line** is `sudo tswap extract rule add attach-setting '<entry>'`, single-quoted for a POSIX shell (`'`
  written as `'\''`). The first of these that applies replaces it (GLM r16 M-4):
  1. where the operator rules aren't applied (`unverified`, `ignored`, `unsupported`): `(operator rules aren't
     applied here: <reason>)`;
  2. on macOS, where entries can't be made: `(attach entries can't be made on macOS: rule add attach-setting needs
     Linux)` (GLM r15 M-11);
  3. when the entry doesn't pass the one entry parser or doesn't parse back to this location: `(no rule can be
     printed for this location)` (GLM r12 M1).

  In `--json`, `rule` holds the command, or `null` with `ruleNote` holding the text that replaced it.
- **`--json`:** a top-level `possiblySettings` array of `{ path, line, keyPath, document, duplicate, name, shape,
  rule, ruleNote? }`.
  - `keyPath` is the key path with redacted segments as `[key]`, then escaped as in the grammar (redact first). For a
    suggested value there are none.
  - `document` and `duplicate` are numbers, always present. `items[]` and `notes[]` carry them too, so no two
    locations share an identity (MiMo r11 C1, GLM r12 M3).
- **What it discloses:** no value is printed. The key and location are already printed for every item. The shape
  (one of five) is a value property, listed under the threat model's disclosures (GLM r10 M5).
- **Exit code:** unaffected.

**The operator rule** (owner decision, 2026-12-05: keep operator attach rules in v1 and fix them). The operator rules
file holds an `attach_settings` list. Each entry binds **a location and one value the operator typed**.

**Grammar, one parser** (MiMo r12 F-A, F-B, F-C; GLM r12 M1, M2, I4). `AttachEntry.Parse` is the single definition,
used by `rule add`, `rule remove`, the rules file's load and extract's matching.
- **The printed form** is `<file>#<key path>@<document>[~<n>]`. Printable ASCII, at most 512 characters.
- **`<file>`** is the file's canonical absolute path: the real path, with symbolic links resolved and `/`
  separators. It starts with `/` and holds no empty, `.` or `..` segment, no trailing `/` and no `#`.
  - **Why this identity** (owner direction, MiMo r12 F-D, GLM r12 I4). A folder name is something the agent chooses;
    an absolute real path names one file on the machine.
  - **What it can't stop.** The agent can still replace that file's content, as it can edit any file it owns.
    A replacement before `rule add` reads it is detected by the comparison with the operator's typed expectation;
    one after the read, by the MAC (MiMo r14 C-2, GLM r15 M-8).
  - **The costs, stated:**
    - moving or renaming the clone makes its entries stop applying until `rule move` (see "After a move or rename");
    - the path, home folder included, sits in the world-readable 0644 rules file, and in the report's rule line and
      `--json` `rule` on stdout (MiMo r13 M-5);
    - a file whose path holds `#` or a character outside printable ASCII can't have an entry (MiMo r14 I-2);
    - on a case-insensitive Linux folder (ext4 `casefold`, a FAT mount), identity is still the printed string,
      compared ordinally, so two spellings of one file can be two entries. extract matches an entry only when its own
      real path for the input is that exact spelling, so at most one acts in a run, and each binds a value the
      operator typed. Nothing else can attach either way (MiMo r14 M-5).
- **`<key path>`** is segments joined by `.`, with `[n]` sequence indices. `n` is decimal from 0, without leading
  zeros. In a key, `\`, `.`, `#`, `[`, `]`, `~` and `@` are written `\\`, `\.`, `\#`, `\[`, `\]`, `\~` and `\@`.
  - So `"auth.token_url": …` prints `auth\.token_url`, while `auth: {token_url: …}` prints `auth.token_url`.
  - An empty key, or a key holding white space or a character outside printable ASCII, can't have an entry (GLM r13
    M7).
- **`@<document>`** is mandatory: the 1-based document number, decimal, without leading zeros. An entry without it,
  as in the round-10 spelling, is malformed (MiMo r12 F-B).
- **`~<n>`** picks the n-th key with that key path in that document, n ≥ 2, without leading zeros. `~1` is
  malformed. Numbers have at most 9 digits.
- **Comparison** is ordinal and case-sensitive on every file system, as for `exclude_paths`. On a case-insensitive
  volume a differently cased entry doesn't apply, which is the safe direction (MiMo r12 F-C2).
- **Injectivity:**
  - The file holds no `#`, so the first `#` ends it.
  - In the key part every grammar character inside a key is escaped. So the only unescaped `@` starts the document
    number, the only unescaped `~` starts the ordinal, and unescaped `.` and `[n]` separate the segments.
  - Every number has exactly one spelling.
  - Every part is printable ASCII, so Unicode normalisation can't make two spellings of one name.

  So two different locations always give two different entries, and every valid entry parses back to exactly one
  location.
- **The stored entry** in the rules file is a JSON object with exactly three keys (MiMo r13 H-2, GLM r13 M7):
  `{ "id": "<16 lowercase hex>", "location": "<printed form>", "value_mac": "<64 lowercase hex>" }`.
  - `id` is drawn at random by `rule add` (`RandomNumberGenerator`) and never changes; the field label is made from
    it.
  - `value_mac` is defined under "The value's MAC" below.
  - `AttachEntry.Parse` reads the whole entry, not only its location, and is the only definition of a valid one. A
    string, a missing or unknown key, a malformed location, an `id` or `value_mac` of any other form, and two entries
    with one `location` or one `id` all make the file malformed: exit 1, as for every rules-file error (GLM r12 M12).
    An entry is never skipped.

**`rule add`: the operator types the value they expect** (owner direction; MiMo r12 F-E; MiMo r13 C1-a, C1-b, M-7;
GLM r13 I2, M6; MiMo r14 C-1, C-2; GLM r14 C1). `sudo tswap extract rule add attach-setting '<location>'` does all of
this, in order, writes nothing before step 6, and exits 1 on every refusal and on a cancel (GLM r14 M10):
1. **Checks** (MiMo r14 C-1; GLM r14 I1, M5, M7):
   - **Linux only.** On macOS it refuses: `rule add attach-setting needs Linux: macOS can't turn off TIOCSTI, so a
     process started from this terminal could type the answer.` XNU lets a non-root process push input into its own
     controlling terminal with `TIOCSTI` (the `TIOCSTI` case of `ttioctl_locked` in `bsd/kern/tty.c`, reached through
     `ttioctl`; MiMo r16 M-4), and no setting turns that off. On
     Windows it refuses as every `rule add` does;
   - **both R5 proofs** (the user and the mount namespace), not only the user check the other `rule` commands need:
     the checks below read `/proc` by path, so they need the system's own mount namespace;
   - **a sudo escalation** (`CliEnvironment.SudoEscalated`): run from a root shell there is no invoking user, and an
     entry made under root's vault would never verify (GLM r14 M5);
   - `/proc/sys/dev/tty/legacy_tiocsti` reads `0`, so no process but root can push input into a terminal with
     `TIOCSTI` (MiMo r14 M-11). A missing or unreadable file refuses. The refusal names the remedy: `sysctl -w
     dev.tty.legacy_tiocsti=0`, kept in a file under `/etc/sysctl.d/`;
   - a controlling terminal, opened as `ControllingTerminal.Open()` opens it. Without one it refuses. The checks below
     use it, so it comes first among them (GLM r15 M-7);
   - **no detected multiplexer or agent-driven editor terminal** (MiMo r14 C-1, GLM r15 M-12; MiMo r16 I-2, GLM r16
     M-3). It reads two chains: every process from `rule add`'s parent up to PID 1, and every process from the
     terminal's session leader (`tcgetsid`) up to PID 1. For each, it reads `/proc/<pid>/environ` and
     `/proc/<pid>/comm`. It refuses when any environment sets `TMUX`, `STY` or `ZELLIJ`, or `TERM_PROGRAM=vscode`, or
     `TERMINAL_EMULATOR=JetBrains-JediTerm`, or any `comm` starts with `tmux`, `screen`, `SCREEN`, `zellij`, `dtach` or
     `abduco`. An unreadable `environ` or `comm` refuses. The chains matter because `rule add` always runs under
     sudo: `env_reset` drops these variables from its own environment, and with `use_pty` (the default from sudo
     1.9.14) its session leader is sudo's own child, so neither of those two holds them; the operator's shell, an
     ancestor of sudo, does. Nothing read from another process's environment is printed or kept (GLM r16 checklist
     5). What this can't detect is listed with the owner's condition in "So the rules guarantee is conditional".

   Every prompt is written to that terminal and every answer read from it (`ITerminal`); nothing is read from stdin.
   `ControllingTerminal` discards input typed ahead (`TCSAFLUSH`). End of input, or an empty answer, is a cancel:
   `cancelled; nothing was recorded.`
2. **Opens the vault, read-only** (MiMo r13 H-1, GLM r13 I1). It opens the invoking user's vault as `sudo tswap get`
   does (`DirectoryOwnerMatcher`; whatever that path writes, it writes as the folder's owner, never as root). It loads
   the records' metadata and derives the fingerprint keys and `K_attach` (below) from the vault key. It decrypts no
   value and writes nothing to the vault. A vault with records that have no fingerprints refuses, as `field set`
   does (`FieldCommand.cs:113-116`; GLM r14 M4).
3. **Reads the location once** (GLM r13 M6, MiMo r13 M-7, MiMo r14 M-4):
   - parses it with `AttachEntry.Parse`;
   - refuses a `<file>` that isn't its own real path, and a file extract never reads (any `not-read` reason, such as
     a Helm template or another extension): its entry would never act (GLM r14 M10);
   - checks the type before opening: `fstatat` without following links must give a regular file, so a FIFO, a device
     or a folder refuses and nothing is opened as root that could act on being opened (`/dev/watchdog`);
   - opens it with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, then checks the open descriptor: still
     a regular file, the same device and inode as the `fstatat`, and its real path (`/proc/self/fd/<n>`) byte for
     byte equal to `<file>`. A parent folder may be the agent's, and the process is root, so the descriptor is what
     is checked;
   - applies extract's input admission checks to that descriptor: owned by the invoking user, one link, the size cap,
     strict UTF-8, not matched by `exclude_paths`;
   - reads it with T72's readers from that descriptor, **once**. Every later step uses this one read, and the file is
     not read again;
   - prints no parser or decoder message, as everywhere in extract.
4. **Requires a suggestion, with the vault** (MiMo r13 H-1, GLM r13 I1). The value must pass every condition of
   "Suggested, exactly" except the target: a K hit under a setting key, a setting shape, and **none of the
   never-suggest causes**. With the vault open, that includes F, `FieldSecretCheck` against the vault's index and the
   values a run would plan in this file, and the redaction of a key holding a stored value. The value must also pass
   `FieldRules.ValidateValue` (`FieldRules.cs:51-64`; `NormaliseValue` never refuses, GLM r14 M4). Otherwise it
   refuses with that cause, before anything is asked or shown, so a value the vault knows as a secret never gets an
   entry. A location that holds a tswap marker gets its own text: `<location> holds a tswap marker: an earlier run
   stored this value. Take it back first (see "Taking a stored value back").` (GLM r16 M-1.)
5. **Asks for the value first, then compares** (MiMo r14 C-2, GLM r14 C1). Nothing about the value is on the screen
   yet:

   ```
   Type the setting value you expect at <location>, by hand and from memory (don't paste).
   If you have to open the file or the repository to find it, you are trusting what is there: cancel,
   and take it from a source the agent can't write.
   It will be kept as a field on its secret, visible to anyone who can run 'tswap field show'.
   It isn't echoed; an empty line cancels:
   ```

   - **Bracketed paste on.** `rule add` writes `ESC[?2004h` before the read and `ESC[?2004l` after it, on every exit
     path: normal return, a refusal, an exception (a `finally`), in the read's SIGINT, SIGTERM, SIGQUIT and SIGHUP
     handlers beside the termios restore, and in its SIGCONT handler, before the resumed read is refused (GLM r16
     I-1). SIGTSTP stays unintercepted, as `ControllingTerminal.cs:160-167` requires: a handler would swallow the
     stop (and .NET's `pal_signal.c` gives SIGTSTP no default action to keep). So while `rule add` is stopped, and
     after SIGKILL, the mode stays on until the next shell prompt or `reset` clears it. The two sequences are written
     raw, never through `TerminalSafeLine`, which would replace their ESC. An answer holding `ESC[200~` or `ESC[201~`, or any byte outside printable ASCII (every setting shape is
     printable ASCII, so this costs nothing), refuses: `that answer was pasted or held control characters; type the
     value by hand. Nothing was recorded.` This is a barrier, not a proof: a process that writes to the terminal can
     switch the mode off again, and a terminal without bracketed paste (a serial console, an older emulator) sends no
     markers at all (GLM r15 M-9). **A paste is the agent typing:** a same-user process can set the clipboard (`xclip`,
     `wl-copy`, OSC 52 through the terminal), so a pasted answer proves nothing about what the operator meant.
   - The answer is read with the echo off (`ITerminal.ReadSecret`), normalised to NFC as the file's value is, and
     compared byte for byte with the NFC value from step 3. A mismatch refuses with `the value typed doesn't match
     the value at <location>; nothing was recorded. If you typed it from the file, the file may have been changed:
     check it against a source the agent can't write.` It never shows the file's value or says how they differ.
   - **The foreground, before and after** (GLM r15 I-1, GLM r16 M-2). `tcgetpgrp` on the terminal must equal
     `getpgrp()` **before the prompt is written**, or it refuses with `rule add isn't in the terminal's foreground
     (run it directly, not in the background or under 'timeout' without '--foreground'); nothing was recorded.` After
     the read the same test, a different foreground group, or any SIGCONT during the read (a stop, by Ctrl+Z, by
     `SIGTTIN` or by `SIGSTOP`, is always followed by one), refuses with `the terminal was taken over during the
     read; nothing was recorded.`
   - **The read this needs, for B3** (GLM r16 I-1). `ControllingTerminal.ReadSecret` resumes after a stop (#295:
     the quiet mode set again, `ResumedText` written, the read goes on), and `ITerminal.ReadSecret()` returns
     `byte[]?`, where `null` already means end of input, a cancel. So B3 adds a mode of that read, as a new
     `ITerminal` member returning one of three outcomes: a line (the bytes, zeroed by the caller), end of input, or
     **stopped**. In that mode the SIGCONT handler writes no `ResumedText` and doesn't set the quiet mode again; it
     switches bracketed paste off, puts the saved terminal settings back, and wakes the read (a self-pipe the read
     polls beside the terminal), so the read is **abandoned at the resume**, not after another line, and returns
     stopped. `rule add` turns stopped into the refusal above. Other prompts keep #295's behaviour.
   - The byte buffer `ReadSecret` returns is zeroed; the strings made from it for the comparison can't be, like every
     parser string (MiMo r14 M-6).
   - **The operator's expectation is the check, and it rests on the operator** (MiMo r15 M-5, GLM r15 M-8). The value
     is asked for before it is shown, so the operator answers from their own knowledge of the setting, not from the
     screen. A value the agent put in the file before the read doesn't match what the operator expects, so the
     comparison detects it and refuses; a forged display can't help, since nothing is displayed yet (MiMo r14 C-2).
     An operator who opens the file to remember the value types what the agent planted; the prompt says so, and the
     owner's condition lists it. The MAC then guards the file after the read.
   - The house `(y/N)` question (`YesNo.cs`) is not used: typing the value is the confirmation (GLM r13 M10).
6. **Writes the entry** under the lock and the checks of the other lists (GLM r14 M6). Under the lock it reads the
   current file: an entry already at this location keeps its `id` ("Adding a location again"); otherwise a new `id` is
   drawn, and drawn again while it equals one in the file. The MAC is of the NFC value from step 3, never re-read.
7. **Prints the record, after the write,** on the terminal: `Recorded <location> = <value>, beside <key path of each
   target>.` (MiMo r14 C-2: the value is printed for the record only once it matched.) The targets are those "The
   target secret, stated once" defines, judged on this one read: the secrets a run would store in that mapping, and
   those named by valid markers there. Their key paths are redacted, as everywhere (MiMo r15 M-8, GLM r15 M-5). With
   no target there now, the line ends `, beside no secret yet (it attaches once one is there)` (GLM r16 M-6).

**Every text line `rule add`, `rule move` and the extract report write** (not the two bracketed-paste sequences)
goes through `Validation.TerminalSafeLine`, which
also replaces tab, CR and LF (`Validation.cs:108`), not `TerminalSafe` (MiMo r14 I-2, GLM r14 M10). The location has
passed `AttachEntry.Parse` (printable ASCII), and so has the value, but target key paths come from the file.

**Adding a location again** (MiMo r13 M-2, GLM r13 M1). The location goes through every step again, the typed answer
included. The entry keeps its `id`, so its label. Its `value_mac` is replaced when the MAC differs, a changed value or
a re-keyed vault; when it is the same, nothing is written and a note says so (exit 0). This is how a deliberately
changed setting is re-confirmed. `rule remove attach-setting '<location>'` removes the entry; it needs no vault and no
terminal.

**`rule move attach-setting '<old location>' '<new location>'`** (MiMo r13 H-3, GLM r13 M8, MiMo r14 I-1, GLM r14 M8)
keeps an entry's `id`, so its label, when the clone moves or the file is renamed. It runs steps 1 to 5 on the new
location, so the operator types the value they expect there, then checks that the value also matches the entry's
`value_mac`, replaces only the `location`, and prints the record. Taking the typed answer as for `rule add` means a
pipeline can't re-point an entry either. The old entry is looked up first, before the prompt, so a move with no old
entry refuses without asking for a value (GLM r16 M-1); it is looked up again, and replaced, under the lock, from the
file as it is then, so a concurrent re-add or remove at either location can't be lost or undone (GLM r15 M-4). An old
location with no entry, a new one that already has one, the same location twice (`rule move L L`: use `rule add` to
re-confirm), or a value that doesn't match, refuses and writes nothing.

**The value's MAC** (MiMo r13 F-2 and H-1, GLM r13 I1; the coordinator's choice between a root-only key and a vault
key; judged sound by both reviewers in round 14):
- `K_attach = HKDF(K_v, info = "tswap-extract-attach-v1")`, 32 bytes, no salt, beside the fingerprint and names keys
  in `RecordKeyDerivation`.
- `value_mac = HMAC-SHA256(K_attach, UTF-8(id) || 0x00 || the value's NFC UTF-8 encoding)`, as 64 lowercase hex.
- **The framing is unambiguous because** the `id` is exactly 16 lowercase hex digits (no `0x00`, no length to
  confuse) and the value comes last. A change to the `id`'s form must keep that, or add a length prefix (MiMo r14
  M-1).
- **The location is deliberately not in the MAC.** `rule move` changes it without the value changing, and a MAC can't
  be moved to another entry: only root writes the file, and `AttachEntry.Parse` refuses a duplicate `location` or
  `id` (MiMo r14 M-1).
- extract derives `K_attach` when it unlocks the vault, as it derives the fingerprint keys, and compares with
  `CryptographicOperations.FixedTimeEquals`.
- **Why a vault key, not a root-only key.** extract runs as the vault user and must verify the MAC at fill time. A key
  only root can read, beside the rules file, is out of its reach, so no entry could ever be verified; a key the vault
  user can read is a key the agent can read. The vault key is the boundary tswap already uses for this: record format
  3 keeps only keyed fingerprints, so that "no cleartext hash of any value exists to test guesses against"
  (docs/security-model.md, "Recognising a value in the vault folder"). An entry follows the same principle, keyed so
  no guess can be tested without the vault key; unlike the index it is not encrypted, so its location and `id` are
  plain (GLM r14 M9).
- **Why not in the vault's metadata.** One rule would be split across two stores, the root-owned rules file and the
  user's vault, which can disagree: a sync tool, a restore or a hand edit on either side leaves an entry with no MAC
  or a MAC with no entry. The entry lives in the rules file; the vault supplies only the key. (Round 13's other
  reason, that a root command would write the user's vault, was weak: sudo vault commands already write as the
  folder's owner. MiMo r14 M-9, GLM r14 M9.)
- **What anyone who can read the rules file learns:** that an entry exists, its location and its `id`. Without
  `K_attach` the MAC tests no guess, offline or otherwise. A low-entropy value (five digits, a closed list) can't be
  recovered from it, and a value that never attaches (no target, refused at fill time, a moved clone, a machine where
  the rules aren't applied, the entry removed) is not exposed by the file. This holds from `rule add` on, not only
  once a value is attached (MiMo r13 F-2, GLM r13 I1).
- **What is left: an online test, one real run per guess** (GLM r14 I3). An agent that writes a guess at a ruled
  location and runs extract learns from the outcome (attached or `value-changed`) whether it equals the entry's value.
  A dry run doesn't answer: it never checks the MAC (see "The dry run"). A wrong guess is stored as a new secret,
  visible in the vault's list, and replaced in the file by a marker; the agent can restore the file from a copy it
  made without reading it, so the guess costs a vault entry and an unlock, not the original. Once attached, the value
  is a visible field anyway (`tswap field show` needs no sudo). Stated residual.
  - **What it costs per shape** (GLM r15 M-10; counted from the shapes, MiMo r16 M-1, GLM r16 M-7): a `boolean` is
    2 words, 48 spellings with every casing; an `identifier` is one of 33 words, more in mixed case; a `number` is one
    of 111,110 strings of one to five digits, more with a decimal part or a time unit. A guesser starts with the usual
    spelling, so 2, 33 or a few thousand likely ports are the practical costs. "Can't be recovered" above is about
    the file; this test can recover a small value at that many runs, each leaving a stored secret behind.
- **One vault.** An entry verifies only under the vault whose key made it, the invoking user's at `rule add`. A run
  with any other vault gets `value-changed`, the fail-closed outcome. On a machine where two users rule one file, the
  last `rule add` wins and the other's runs get `value-changed` (MiMo r14 I-3).
- **A changed vault key** (a `K_v` rotation, #126; a restore under a new key) turns every entry into `value-changed`.
  The remedy is adding each location again, which keeps the `id` and the label; `rule move` can't, since it checks the
  old MAC (MiMo r14 I-3, GLM r14 M10).
- `rule remove` stops future attaching. It can't take back what a field has already shown.

**The operator is the check** (GLM r10 I1, MiMo r13 C1-b, GLM r13 I2, MiMo r14 C-1, GLM r14 I1). The rule lines are
for a person to read. An unattended run can't add or move an entry: both need a controlling terminal and the value
typed on it, and read nothing from stdin, so `echo y | sudo …`, `printf '<value>\n' | sudo …`, or piping
`possiblySettings[].rule` into a shell, writes nothing. A process that types into the operator's terminal, pastes into
it or reads its screen is not the operator: it is the agent acting, and the owner's condition in "So the rules
guarantee is conditional" rules that out. Round 13's comparison with sudo's password prompt is withdrawn: the agent
doesn't know the password, but it does know the value it planted (GLM r14 I1).

**Where it counts.** Only where the operator rules file itself is applied: the namespaces proved (R5), the file's
trust checks passed, Linux or macOS. Elsewhere the report's rule line reads `(operator rules aren't applied here:
<reason>)`.

**When it acts, at fill time** (MiMo r10 I5, GLM r10 I2, GLM r12 C1). An entry takes effect at its location only when
every condition of "Suggested, exactly" holds in a real run, on the value **still in the file**, and the MAC of that
value's NFC UTF-8 encoding, under the entry's `id`, equals the entry's `value_mac` (MiMo r13 H-4).
- That includes `FieldSecretCheck` against the vault and this run's planned values.
- **The binding is to the value, not to a target or a field.** Whatever secret sits beside it, and in whatever run,
  only the value typed at `rule add` can attach.
- **Otherwise the entry does nothing.** The value keeps the outcome it would have without the entry: stored with a
  marker as a K hit, silent under an exclusion, or untouched when it isn't a K hit. The note `attach-refused` names
  the first reason that applies:
  1. `not-in-file`;
  2. `not-a-setting-key`;
  3. `never-suggest`. Its text adds `if this value is a secret, remove the entry: sudo tswap extract rule remove
     attach-setting '<location>'` (GLM r13 I1);
  4. `no-shape`;
  5. `no-target`;
  6. `value-changed`: the value's MAC differs from the entry's. Its text says `the value, or the vault key, differs
     from the one typed at rule add; if the setting is right, add the location again` (MiMo r14 I-3).

**The guarantee, stated precisely.** An entry can attach only the one value that was in the file when `rule add` read
it and that its operator typed on the terminal, and only while that value still passes every fill-time check. It can
attach that value to every target that sits beside it, in this run or later. The operator typed it as a non-secret
setting, and it stays in the file too, so making it a visible field is the intended outcome, not a leak; what keeps
that true is the never-suggest set at `rule add` and at fill time (MiMo r15 M-6). Like every operator rule, this rests on the conditions
in "So the rules guarantee is conditional", which include the operator's terminal (MiMo r13 C1-a).

**The target secret, stated once.** The secrets the value may go to are:
- those in the same mapping that this run stores or reuses;
- those named by a valid marker there: `NAME` or `NAME` with words, not `NAME:previous` or `NAME:discarded`, and not a
  deleted secret (a burned one counts).

The setting's **stem** is its key's words before the setting word. The value goes to every target whose key's words
start with the stem; if none do, or the stem is empty, to every target. With no target at all, the reason is
`no-target`.

**The value, once attached:**
- it is not converted and not stored, and its span stays untouched, so I2 holds and I5 doesn't apply;
- **steady state:** the entry stays, and on every later run the same value is attached again (unchanged) and stays in
  the file (GLM r12 I2);
- a changed value is `value-changed`: stored with a marker and suggested again, so the operator can add the
  location again with the new value;
- extract never removes an attached field.

**A value whose attachment is dropped at the write** (`field-kept`, `field-name-collision`, any `field-skipped-*`) is
converted, stored with a marker as any K hit. It is never left in place (GLM r12 I3).

**The dry run never checks the MAC** (GLM r14 I3, MiMo r14 M-7). Otherwise it would answer a guess without storing
it. It reports `would attach (if the value is the one typed at rule add)` when every condition of "Suggested,
exactly" holds, the target included (MiMo r16 M-3), with the never-suggest causes it can judge: in T72b, which has no
vault, the vault-free causes as "The never-suggest causes" defines them; from B3 on, all of them, from the vault's
metadata. It needs the metadata, never `K_attach`. A dry run that can't open the vault fails as `tocomment --dry-run`
does.
- **The items** (GLM r16 M-5): the value keeps its ordinary item, `converted` ("would convert"), and gets one
  `would-attach` item per target, which carries `field` and `name`. The summary counts the ordinary item only.
- **T72b, stated once** (MiMo r16 I-1, replacing round 15's "T72b real run"): every T72b run is a dry run. Without
  `--dry-run`, T72b's extract refuses (`'tswap extract' can only do a dry run in this version`), because the vault
  and file writes are B3's. So T72b never reports `attached`, `value-changed` or a stored value; at a ruled location
  it reports `would attach (if …)` beside "would be stored". From B3 on, the real run is the only place `attached`
  and `value-changed` appear.

**The repository file can't hold an entry.** Only `key_words` are allowed there.

**The cost of v1** (GLM r10 M11):
- No setting becomes a field without an entry, so a lone `token_url` or a `password_policy: strong` is a stored
  secret.
- A non-K setting key (`issuer`, `jwks_uri`, `redirect_uri`) is neither stored nor suggested: it stays in the file as
  before.
- Rules apply only on Linux 6.17 or later outside containers, or on macOS; entries can be made only on Linux, with
  `dev.tty.legacy_tiocsti` at `0` (the kernel's `LEGACY_TIOCSTI` default is `y`, so many systems need the sysctl),
  outside a detected multiplexer or editor terminal, and in the terminal's foreground (not in the background or
  under `timeout`) (MiMo r14 C-1, GLM r14 M7, GLM r16 M-9).
- Every value is typed by hand, a `url` of up to 2048 characters included (GLM r15 M-12).
- A location whose entry can't be written (a `#` or a character outside printable ASCII in the path, white space or
  a character outside printable ASCII in a key, an empty key) can't be kept as a field (GLM r12 M10, MiMo r14 I-2).

**Writing an operator-attached field** (B3, B4):

1. **The secret it goes to:** the targets chosen as in "The target secret, stated once".
2. **The field name** is the setting's key, made into a field name:
   - lowercased with `ToLowerInvariant`; every character outside `[a-z0-9_-]` becomes `-`;
   - runs of `-` collapsed, the ends trimmed, cut to 64 characters, so it matches `NamePattern`,
     `^[a-z0-9_-]{1,64}\z` (`FieldRules.cs:28-29`);
   - a name equal to `consumers`, `source`, `kind`, `expires`, `rotate` or `plain-type` gets `setting-`.
3. **The `--by` label** is `extract:` plus the entry's `id` (MiMo r13 H-3, GLM r13 M8, replacing round 12's hash of
   the location). The `id` is drawn at `rule add` and kept by a re-add and by `rule move`, so the label doesn't change
   when the file does. Two entries never share an `id` (a malformed file otherwise), so they never share a label.
4. **Ownership,** stated once, judged on the record as it was before this run and compared after NFC, as
   `FieldEdits.Apply` does (GLM r12 M9, MiMo r12 F-I):
   - a live field with this entry's label: set to the value in the file, in its NFC form, whose MAC matched
     (unchanged if it already holds it; MiMo r13 H-4);
   - a live field with any other label, or a delete marker of any label: kept, with `field-kept`;
   - no field: the first attachment in input order writes it, and every later one gets `field-name-collision`.
5. **The trial write.** For each record, extract checks the complete edit list before writing it: its own
   `consumers`, `kind` and `plain-type` edits plus every attachment.
   - **Its own checks first:** for each attachment, the name, the NFC value, the label (`FieldWhoSource.ValidateBy`)
     and `FieldSecretCheck`. Each failure drops only that attachment, with its own code: `field-skipped-name`,
     `field-skipped-value`, `field-skipped-label` or `field-skipped-secret`.
   - **Then a trial `FieldEdits.Apply`** over the rest, with a throwaway stamp source. `Apply` is pure: it returns a
     new `FieldSet` and does no I/O, and it runs with caps on.
     - If it throws on a cap, attachments are dropped in reverse input order, each with `field-skipped-cap`, until it
       passes.
     - If it still throws with no attachment left, the record's own edits are handled by their existing rules.
   - **No message escapes.** The exception's message is never printed or logged; only the code is.
6. **Two runs at once.**
   - Both judge ownership on their own pre-run record. The record store's stale-write guard fails the second vault
     write, which comes before any file, so that run exits 1 with no file written.
   - One run can also attach a field holding a value the other run stores at the same moment. The next run's
     `FieldSecretCheck` refuses such a field write; an existing field isn't re-checked. Stated residual.

**After a move or rename** (MiMo r13 F-4/H-3, GLM r13 M8). Without `rule move`, the entry names a path that no
longer exists, and acts nowhere (`rule list` still lists it). At the new path the value is a K hit with no entry: the
next run stores it with a marker and suggests it again. A field the entry attached earlier stays, with its label. The
remedies:
- **before the next run:** `rule move` to the new path. The `id` and the label stay, and the next run attaches as
  before;
- **after a run has stored it** (MiMo r15 I-1): the location now holds a marker, so the entry does nothing there
  and `rule add` there refuses. First take the value back as below (get `S`, put it back, delete `S`). Then:
  - while the old entry exists, `rule move` it to the new path; the `id` and the label stay;
  - if it is gone, `rule add` at the new path draws a new `id`. Before the next run, hand the old field to it with
    `tswap field set NAME FIELD=<value> --by extract:<new id>` (the `id` is in `rule list`). That writes a live field
    with the new label; with `S` deleted, `FieldSecretCheck` no longer refuses it. Without the handover the next run
    finds the old label, gives `field-kept` and converts the value once; later runs find a marker.
  - `tswap field unset` doesn't help: it leaves a delete marker (`FieldCommand.cs:94`, `FieldEdits.cs:23`), which
    ownership keeps (GLM r14 I2).
  - `field set` puts the value in argv and the shell history. It is the operator's own action on a setting they
    typed as non-secret; an operator who wants it out of the history uses `@FILE` and removes the file (MiMo r15
    M-6).
- **The label is a claim.** Anyone who can run `field set` can write `--by extract:<id>`. That gains nothing: the
  entry writes only its typed value, and only where it would write it anyway (MiMo r15 M-6).

**Taking a stored value back as a setting** (GLM r12 I3, replacing the `field adopt` steps of round 11). To turn
a value that an earlier run stored as secret `S` into a field, the human:
1. checks that `S` holds nothing else: its `consumers` field lists every occurrence extract recorded. Deleting `S`
   breaks every other marker that fills from it, and a value used as a secret elsewhere is not a setting (GLM r13
   M9);
2. reads it with `sudo tswap get S`, which prints it on the terminal by design, and puts it back in the file in place
   of the marker;
3. deletes `S` with `sudo tswap delete S`, because `rule add` and the fill-time `FieldSecretCheck` would otherwise
   refuse a value the vault holds;
4. confirms it with `sudo tswap extract rule add attach-setting '<location>'`, typing the value (or `rule move`, for
   an entry whose clone moved);
5. runs extract.

The order stays (MiMo r13 M-4 and GLM r13 M9, rejected with reason): `rule add` now checks the vault and refuses a
value `S` still holds, so `S` must go first. If `rule add` then refuses or is abandoned, nothing is lost: the value is
in the file, and the next run stores it again.

The field is then written with the entry's label, so the steady state holds, unless a field of that name with
another label exists (see "After a move or rename"). No `@fields.json` file and no `field
adopt` are involved (GLM r12 M7, MiMo r12 F-M). Steps 2 and 3 are sudo commands that already write the vault as its
folder's owner, as every sudo vault command does (`DirectoryOwnerMatcher`). The "refusing privilege" rule is about
extract itself, so there is no conflict (MiMo r12 F-L, rejected as a conflict with evidence).

**Disclosure.** A field is visible data. In v1 only a value an operator typed on the terminal is put there, and
only past every never-suggest check.

**Upgrade path.** An attached field is an ordinary field. `--json` gains `possiblySettings`, `notes` and
`would-attach`, all additive. The `attach_settings` list is new with extract, and an entry in any other form is a
malformed file (exit 1), never skipped.

### Key scalars (ruling R2)

A mapping key is never converted, because a marker fills values.

- **What judges a key.** A key scalar (a YAML key, or a JSON property name) is judged by V, by the entropy rule and,
  from B3, by fingerprints (this run's planned values and the vault's). Never by K: K judges the key's name for the
  value under it.
- **The outcome:**
  - a V or fingerprint hit is a secret used as a key. It is left in place (`key`, exit 3), and stored when its exact
    value is known;
  - an entropy hit is suspicious. Brief B5f (#557), item B: for keys only, entropy's digit test reads the key with
    every case-insensitive occurrence of an allow-listed technical token removed (`k8s`, `k3s`, `ipv4`, `ipv6`,
    `http2`, `http3`, `h2c`, `oauth2`, `sha1`, `sha256`, `sha384`, `sha512`, `md5`, `utf8`, `utf16`, `x509`,
    `base64`, `i18n`, `l10n`, `e2e`, `s3`, `ec2`, `v1`, `v2`, `v3`, `v4`, `v1beta1`, `v1alpha1`, `v2beta1`,
    `v2beta2`, `p2p`, `b2b`, `0x`, `2fa`, `mfa2`, the longest first); a key with no digit left is no entropy hit
    (`ipv4NativeRoutingCIDR`, `k8sContainerMemoryWorkingSetBytes`, `servicePortHttp2Name`). The rest of the entropy
    check still reads the whole key, and a key that keeps any digit (`k8sXq7Lm2Pz9Rt4Wv8Yn`) is judged as before.
    **Residual:** a random key whose only digits happen to sit inside allow-listed tokens is not suspicious; this is
    rare, since a 20-character random key holds several unrelated digits;
  - a key that can't be decoded (a lone surrogate) is redacted, and its values keep their own outcome.
- **Redaction.** A key segment is redacted in these cases:
  - in all three cases above;
  - when it contains a value of the run;
  - when it contains a stored value (B3).

  Wherever a path is shown or used, a redacted segment is `[key]`; in a derived name it is `key`, and in `consumers`
  it is `[key]`. Names and `consumers` lines are always built from the redacted path.
- **Path components outside the YAML.** File and folder names aren't redacted. The agent can list the folder anyway,
  so a value inside a file name isn't hidden from it by any rule here (stated limit).

### Rule files (#171 decision 3, brief decision 1, ruling R4)

The grammar is literal words, word pairs, prefixes and relative paths; there are no regular expressions. Both files are
snake_case JSON, as `broker.json` uses. There are exactly two:

| File | May hold | Trust |
|---|---|---|
| **operator rules file** `/etc/tswap/detection-rules.json` (Linux, macOS) | `key_words`, `value_prefixes`, `exclude_keys`, `exclude_paths`, `attach_settings` (see "Settings beside a secret"); since brief B3d, `attach_ptrace_check`, `attach_allow_terminals`, `attach_terminal_variables`, `attach_terminal_programs` (`rule add|move attach-setting`'s policy) | root-owned, written only by `sudo tswap extract rule add|remove|move|set`; in the proved initial user and mount namespaces (R5) the agent can't write, delete or replay it (brief decision 1, ruling R4) |
| **repository file** `.tswap/detection.json` at the root of the input's git work tree (none outside one) | `key_words` only | widen-only, agent-writable; any other key is exit 1: `.tswap/detection.json: '<key>' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …).` |

The name `detection-rules.json` keeps the root file distinct from the repository's `detection.json` and says what it
holds: every operator rule, widening and narrowing alike. A value prefix is the one rule that could act as an oracle
(an agent writing prefixes learns, run after run, whether a value starts with them), which is why no file the agent
can write may hold one.

**The operator rules file** (T72b; T72b D6 and D6a have the exact checks and messages):

- **Checked on the resolved path, through one open descriptor.** extract resolves the real path first (on macOS
  `/etc` is a link to `/private/etc`), opens it without following links, and checks with `fstat` on that descriptor
  before reading from it:
  - the file is a regular file, owned by root and not group- or world-writable;
  - every resolved parent folder up to `/` is owned by root and not group- or world-writable.
- **A file that fails any check, or can't be opened or read, is ignored with a warning** on stderr, and the run goes on.
  The warning names both paths:

  `Warning: /etc/tswap/detection-rules.json (<resolved path>) is ignored: <reason>; extract applies the built-in
  rules only, so the operator's extra rules and exclusions don't apply, and excluded files are read.`

  This is the owner's "refuse to read". extract then finds exactly what the built-in rules find: never below them,
  but less than the operator intended (GLM r4 M4). The run reports it, `--json` has `operatorRules: "ignored"` with
  the reason, and the run exits at least 2 (MiMo r3, GLM r3 I2).
- **No hard-link condition** (round 3's is dropped; GLM r4 M3).
  - Writing through a hard link needs write permission on the inode, which the mode check already denies, so a link
    buys the agent nothing. MiMo r3's write-through case was wrong.
  - Where unprivileged `link()` is allowed, the agent could create a second link and make the file "ignored". That
    drops the operator's prefixes, an agent-triggered narrowing, and it is the reason to drop the condition.
  - Legitimately linked root files (a Nix store, `cp -al`) are also no longer refused.
  - Input files keep their own one-link rule, because their rewrite would break the link.
  - The drop depends on the root-ownership and parent checks: a second link to a root-owned file can't make it
    writable. If those checks ever regress, nothing backs them up, so the tests for them are the guard (MiMo r6 M7).
- **A missing file** means no operator rules, silently (`operatorRules: "none"`). In the proved initial user and mount
  namespaces only root can remove it (MiMo r7 minor 14). A file that passes the checks but fails validation is exit 1.
- **macOS extended ACLs** can grant write access without changing the mode bits, which are all .NET exposes. Only
  the owner (root) can add one, so this is root's choice and outside the model (stated limit; GLM r3 M1).
- **Written** by `sudo tswap extract rule add|remove <key-word|value-prefix|exclude-key|exclude-path|attach-setting> <text>`
  and `sudo tswap extract rule move attach-setting <old> <new>`, as root, after the R5 check:
  - **Nothing else.** The commands never resolve or touch the invoking user's config folder, the vault or any file
    outside `/etc/tswap`. Under sudo, `CliEnvironment.ResolveConfigDir` would map to the user's folder
    (`CliEnvironment.cs:269-325`), and touching it would leave root-owned files there (the `slot merge` bug class).
    **The one exception** is `rule add|move attach-setting` (GLM r13 M1): it reads the one input file it names, and
    opens the invoking user's vault read-only as `sudo tswap get` does, which writes anything it writes as the folder's
    owner. Neither leaves a root-owned file in the user's folder (see "The operator rule").
  - **The folder:** `/etc/tswap` is created when missing with `mkdir` mode 0700, then chmodded 0755 once it is
    checked to be root's, so a permissive umask leaves no window. An existing folder that fails extract's checks
    refuses the command, naming the reason. It is never repaired silently.
  - **The lock:** `/etc/tswap/detection-rules.json.lock`, taken as `UnixLockFile` takes its locks (`flock`, released
    when the process ends, the file left in place). A pre-existing lock file that isn't root's 0600 regular file
    refuses the command.
  - **Check and validate first.** The current file must pass extract's trust checks and validation before any change;
    a file that fails either is refused with the reason, for root to fix by hand (MiMo r4 N10).
  - **Idempotent.** `add` of an entry already there, or `remove` of one that isn't, changes nothing and prints a note
    (exit 0). For `attach-setting` the input is a location, so `add` of one already there runs the full flow again (see
    "Adding a location again"; MiMo r13 M-2, GLM r13 M1). Every run, including a no-op, removes orphan temporary files **after taking the lock**, so a concurrent
    run's live temporary is never touched (GLM r4 M11, GLM r5 minor 2, MiMo r5 minor d).
  - **The write:** a temporary file `.detection-rules.json.<8 hex>.tmp` in `/etc/tswap`, created exclusive with mode
    0600 at creation (`UnixCreateMode`, as `FileOwnership.cs:455-461` does), written and fsynced, then chmodded 0644,
    renamed over the target, and the folder fsynced. A crash leaves at most such a temporary file. extract never
    reads one, and the next `rule add|remove|move` removes it.
  - **Length:** a `value_prefixes` entry is 3 to 32 characters (real vendor prefixes are at most 13; GLM r4 M9).
  - **The help text** says a rule is a word or a short prefix, never a whole value: it sits in argv, the shell history
    and a world-readable file.

  The commands need no vault and no unlock, except `rule add|move attach-setting`. The vault user reads the 0644
  file, and so does the agent. The rules are not secret: an attach entry holds a location, an `id` and a MAC that tests
  no guess without the vault key (see "The value's MAC"; GLM r13 M1). Only their integrity matters.
- **Test seams:** `DetectionRulesFile.Location` holds the path and the ownership reader, and `NamespaceProbe` the
  pidfd and namespace system calls; tests replace them. No environment variable can move the path or skip the check.
- **`exclude_paths`:** an entry is a relative path with `/` between folders, optionally ending `/**`. It is matched
  against the input's path relative to its work tree, or to the current folder outside one; an input outside both
  never matches. `foo/**` matches everything below `foo`, at any depth. The comparison is ordinal and case-sensitive on
  every file system, so on a case-insensitive one a differently-cased path is not excluded (the safe direction). A
  matched file is not read (`excluded`, exit 2).
- **Windows:** no operator rules file is read or written. Judging whether only administrators can change a file
  means reading its ACL and every inherited entry, which tswap has no code for. `extract rule add|remove|move` refuse there
  with that reason, and `--json` reports `operatorRules: "unsupported"` (not an exit-2 condition; exit 0 is
  possible). Windows uses the
  built-in rules and the repository's `key_words`; it takes the compromise.

**For both files:**

- **Precedence.** Words and prefixes are the union of the built-in lists, the operator file's and the repository
  file's. Exclusions are X plus the operator file's, applied as the precedence table says (they never silence a V or
  F hit; GLM r6 I4). No file removes a built-in
  rule (as in T68b). (Brief B3d: that holds for key words, prefixes and exclusions; for `rule add|move
  attach-setting`'s terminal markers, the owner's 2026-12-09 decision lets an `attach_allow_terminals` entry lift one,
  see `docs/briefs/b3d-attach-policy.md`.)
- **Validation fails closed** (exit 1, naming the file, the list and the index):
  - a malformed file or an unknown key;
  - an empty or non-printable entry;
  - a prefix shorter than 3 or longer than 32 characters;
  - a malformed path (empty segment, `.`, `..`, a leading `/`, `\`, or a wildcard other than a final `/**`);
  - an `attach_settings` entry that `AttachEntry.Parse` refuses. That parser is its only definition (MiMo r13 H-2,
    GLM r13 M1); `*` is an ordinary file-name character there.

  A duplicate within a file, or a word equal to a built-in one, loads with a warning and counts once (as T68b does for
  shapes). A hand edit can't lock every run out with exit 1 that way (MiMo r3).
- `extract rule list` needs no sudo and no vault, but refuses where the namespace isn't proved (R5). It prints the built-in lists and each file's
  state (path, `(none)`, `(ignored: <reason>)`, `(invalid: <reason>)` or `(not supported on Windows)`) and lists.
  An `attach_settings` entry is listed as its `id` and location, never its `value_mac`, through
  `Validation.TerminalSafeLine`.

### The decision table (brief B6b-3, #580)

A value scalar's judgement is data (`SecretLocator/Extract/DecisionTable.cs`): two lookups, then the passes outside the
table. The **cell table** (T72b D6's table: 4 exclusion rows × 9 single hits, no wildcard) gives the cell, which
`Detection.Outcome` turns into the cell's judgement; with several hits the highest cell wins, the first in hit order to
reach it, and a `chosen` hit always takes its row's chosen cell. The **override table** then decides the final judgement
from the scalar's facts, the run's facts and the cell's judgement: the first matching row in order wins. The run's
passes that re-make a judgement (the env-name check, `--convert`'s choice, the settings' demotion) do it by looking the
table up again with one more run fact. `tswap -v extract` names, for each item and each silenced value, the cell row
and the decider: an override row, a pass id or a judge id (`docs/commands.md`, "Explaining the report"). Brief B6c
(#580): the owner decided every row whose source held `quirk` (2026-12-23); each source names the brief that decided
it. This section is written by hand; `DesignDocTableTests`
compares its ids, order, cell, facts-read and source columns with the code.

**Cell table** (36 rows, in the code's order):

| id | row | hit | cell | source |
|----|-----|-----|------|--------|
| cell.value-exclusion.k | ValueExclusion | K | Silent | T72b D6 |
| cell.value-exclusion.v | ValueExclusion | V | ExcludedShape | T72b D6 |
| cell.value-exclusion.kubernetes | ValueExclusion | Kubernetes | Silent | T72b D6 |
| cell.value-exclusion.capability-url | ValueExclusion | CapabilityUrl | Converted | T72b D6 |
| cell.value-exclusion.capability-word | ValueExclusion | CapabilityWord | Converted | T72b D6 |
| cell.value-exclusion.fallback | ValueExclusion | Fallback | Silent | T72b D6 |
| cell.value-exclusion.entropy | ValueExclusion | Entropy | Silent | T72b D6 |
| cell.value-exclusion.f | ValueExclusion | F | ExcludedShape | B3a D4 (F takes V's column) |
| cell.value-exclusion.chosen | ValueExclusion | Chosen | Converted | B5d decision 4 |
| cell.operator-exclusion.k | OperatorExclusion | K | Silent | T72b D6 |
| cell.operator-exclusion.v | OperatorExclusion | V | ExcludedShape | T72b D6 |
| cell.operator-exclusion.kubernetes | OperatorExclusion | Kubernetes | ExcludedShape | T72b D6 |
| cell.operator-exclusion.capability-url | OperatorExclusion | CapabilityUrl | Suspicious | T72b D6 |
| cell.operator-exclusion.capability-word | OperatorExclusion | CapabilityWord | Silent | T72b D6 |
| cell.operator-exclusion.fallback | OperatorExclusion | Fallback | Silent | T72b D6 |
| cell.operator-exclusion.entropy | OperatorExclusion | Entropy | Suspicious | T72b D6 |
| cell.operator-exclusion.f | OperatorExclusion | F | ExcludedShape | B3a D4 (F takes V's column) |
| cell.operator-exclusion.chosen | OperatorExclusion | Chosen | Converted | B5d decision 4 |
| cell.built-in-exclusion.k | BuiltInExclusion | K | Silent | T72b D6 |
| cell.built-in-exclusion.v | BuiltInExclusion | V | ExcludedShape | T72b D6 |
| cell.built-in-exclusion.kubernetes | BuiltInExclusion | Kubernetes | ExcludedShape | T72b D6 |
| cell.built-in-exclusion.capability-url | BuiltInExclusion | CapabilityUrl | Converted | T72b D6 |
| cell.built-in-exclusion.capability-word | BuiltInExclusion | CapabilityWord | Converted | T72b D6 |
| cell.built-in-exclusion.fallback | BuiltInExclusion | Fallback | Suspicious | T72b D6 |
| cell.built-in-exclusion.entropy | BuiltInExclusion | Entropy | Suspicious | T72b D6 |
| cell.built-in-exclusion.f | BuiltInExclusion | F | ExcludedShape | B3a D4 (F takes V's column) |
| cell.built-in-exclusion.chosen | BuiltInExclusion | Chosen | Converted | B5d decision 4 |
| cell.none.k | None | K | Converted | T72b D6 |
| cell.none.v | None | V | Converted | T72b D6 |
| cell.none.kubernetes | None | Kubernetes | Converted | T72b D6 |
| cell.none.capability-url | None | CapabilityUrl | Converted | T72b D6 |
| cell.none.capability-word | None | CapabilityWord | Converted | T72b D6 |
| cell.none.fallback | None | Fallback | Suspicious | T72b D6 |
| cell.none.entropy | None | Entropy | Suspicious | T72b D6 |
| cell.none.f | None | F | Converted | B3a D4 (F takes V's column) |
| cell.none.chosen | None | Chosen | Converted | B5d decision 4 |

Any other (row, hits) input, such as no hit, is silent (`Detection.CellOf`).

**Override table** (in precedence order; facts read: the scalar facts, then the run facts):

| id | facts read | output | source |
|----|------------|--------|--------|
| override.nothing | hits-none | Judgement.Nothing | T72b D6 (no hit: no item; no exclusion row is computed) |
| override.env-name | env-name-known | the cell's judgement with { Action = LeftInPlace, Reason = position, CapabilityUrlCause = false } | B5c D3 (GLM r2 I1: a converted split entry whose name holds a known value) |
| override.chosen | chosen | the cell's judgement with { CapabilityUrlCause = false } | B5d decision 4 |
| override.chosen-suggestion | hits-exactly-k, row-is-none, setting-outcome, is-setting, chosen-suggestion | the cell's judgement | B5d decision 4 |
| override.revived | hits-exactly-k, row-is-none, setting-outcome, is-setting, revived | the cell's judgement | B5b item 1 (the fail-closed demotion) |
| override.setting | hits-exactly-k, row-is-none, setting-outcome, is-setting | Judgement(None, None, Silent, Setting) { StoredOutcome = the cell's judgement } | B5b item 1 |
| override.reference | hits-exactly-k, secret-reference, key-in-a-secret-name | Judgement.Nothing with { Silencer = reference } | B5b item 2; B5f item C.2; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: it comes before the silencers, so token_key: bearer is recorded as reference |
| override.silence.placeholder | hits-exactly-k, placeholder | Judgement.Nothing with { Silencer = placeholder } | B5b item 5; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.configuration-word | hits-exactly-k, configuration-word | Judgement.Nothing with { Silencer = configuration-word } | B5b item 5; decided B6c: under a PIN word a configuration word that is also a setting shape is silenced here; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.count | hits-exactly-k, count | Judgement.Nothing with { Silencer = count } | B5b item 5; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.template | hits-exactly-k, whole-template-action | Judgement.Nothing with { Silencer = template } | B5f item E; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.duration | hits-exactly-k, duration | Judgement.Nothing with { Silencer = duration } | B5f item D.1; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.silence.quoted-boolean | hits-exactly-k, quoted-boolean | Judgement.Nothing with { Silencer = quoted-boolean } | B5f item D.3; decided B6c row 13: the exclusion row isn't read (both routes are silent); row 14: the silencers' order only chooses the name -v records |
| override.keep | hits-none, hits-exactly-k, row-is-none, setting-outcome, is-setting, secret-reference, key-in-a-secret-name, placeholder, configuration-word, count, whole-template-action, duration, quoted-boolean | the cell's judgement | T72b D6 (no override applies: the cell's judgement stands) |
| override.fall-through | (none) | none: throws | B6b-2 (unreachable: DecisionTableTests decides every combination of facts by an earlier row) |

**Facts** (the scalar facts, computed once per scalar before the override lookup, then the run facts, which the run's
passes establish; a fact about the value is false when the value is null):

| name | meaning |
|------|---------|
| hits-none | the scalar has no hit (no exclusion row is computed then, and no other fact) |
| hits-exactly-k | the hits are exactly K (the K-only condition every silencer shares) |
| row-is-none | the exclusion row is none |
| setting-outcome | the cell's outcome is one a setting replaces (converted, or left in place for flow, position, block or ambiguous-number) |
| is-setting | `SettingValues.IsSetting` on the value, its path and its last key's words |
| secret-reference | `Exclusions.IsSecretReference` |
| key-in-a-secret-name | `Exclusions.IsKeyInASecretName` |
| placeholder | `Exclusions.IsPlaceholder` |
| configuration-word | `Exclusions.IsConfigurationWord` |
| count | `Exclusions.IsCount` |
| whole-template-action | `Exclusions.IsWholeAction` |
| duration | `Exclusions.IsDuration` |
| quoted-boolean | `Exclusions.IsQuotedBoolean` |
| chosen | `--convert` chose the value (B5d decision 4): a chosen hit |
| chosen-suggestion | `--convert` chose a suggestion (a setting): its hits stay exactly K, with no chosen hit |
| revived | the settings' demotion found a known value in the setting (`SettingShapes.RevivingValue`, B5b item 1) |
| env-name-known | the env-name check's condition (`ExtractScan.CheckEnvNames`, B5c D3): a converted split env value whose name holds a known value |

**Passes and judges outside the table** (the deciders `-v` names when no override row decided; one production function,
`Deciders.Of`, picks them):

| id | why it is outside the table |
|----|-----------------------------|
| pass.embedded-config | an embedded configuration block's item is judged on the block's inner entries (`EmbeddedConfig.Judge`), not on one scalar's facts |
| pass.held-repeat | it depends on the run's other items and the vault (a short or numeric pure repeat, B5g item 1), not on the scalar |
| pass.set-aside | it depends on the vault, not on the scalar: the vault holds the value as set aside by a merge, so the run leaves it in place, not stored, unless this run stores it already (B3a D3.2; `vault.Find` in `ExtractScan`'s naming) |
| pass.attached | a real run's write: the setting is attached as a field by `AttachFields` |
| pass.type-conflict | the plain-type checks against the vault's recorded plain type (shared code: `ExtractFields.cs`), mechanics of quoting |
| pass.style-not-exact | the plain-type checks' (shared code: `ExtractFields.cs`) or the style trial's (shared code: `ExtractPlan.cs`, `MarkerFill.cs`) result on the planned write; the two leave identical items |
| pass.elsewhere | a listing: the elsewhere scan finds copies of stored values by the matcher, in naming order, not by a scalar's facts |
| pass.undecodable | a listing: the elsewhere scan's item for a JSON string it can't decode (B4b D7) |
| pass.changed | the write's outcome: the file changed before the write (`ExtractCommand.cs`, after the scan) |
| pass.write-failed | the write's outcome: the write failed (`ExtractCommand.cs`, after the scan) |
| judge.key | a key item: `Detection.JudgeKey` judges key scalars on their own rules (ruling R2), outside this brief |
| judge.comment | a comment item: `Detection.JudgeComments` judges comments on their own rules, outside this brief |

**A quirk outside the table.** `EmbeddedConfig.ValueCounts` (`EmbeddedConfig.cs:112-138`) keeps its own hand-written
copy of four checks (a placeholder, a configuration word, a count and the setting rule) instead of reading the facts: its
set differs from the override table's (no reference, template, duration or quoted-boolean silencer, and the setting
rule without its K-only, row and setting-outcome conditions), so routing it through the facts would change what an
embedded block counts. No brief decided the difference yet: B6c left it to a later brief, which moves embedded blocks
onto the table's facts.

## Parsing

**YAML** (spike, section 1; T72):

- YamlDotNet's low-level `Parser` reads tokens through an `IScanner` decorator that records each `Tokens.Scalar`'s
  `Start`/`End`. A value's span is its token's span, matched to its event by `End`.
- The reflection serialiser is never used.
- T72 adds the package, the lock files and YamlDotNet's place in Renovate's security-critical rule (brief decision 3).

**Before and while parsing:**

- A leading U+FEFF is removed before parsing, and every offset gets 1 added; the bytes are written back as they were.
- **Depth cap, the one rule for every reader and for the fill** (T72 D3/D4, `YamlSource.MaxDepth = 64`):
  - **Depth** is the number of open collections: YAML mappings and sequences, JSON objects and arrays.
  - The event or token that would make it 65 ends the read, and the file is not read (`too-deep`, with that event's
    or token's line and column).
  - T73's fill engine uses the same rule.

  This replaces the earlier wording in terms of `ParsingEvent.NestingIncrease`.
- **Duplicate keys** in one mapping are accepted by the parser. Both values are handled under distinct names (the
  collision rule), so the file keeps its meaning whichever one its reader takes (my call).

**Parser messages are never printed.** Every call into YamlDotNet, `Utf8JsonReader` and the strict UTF-8 decoder is
wrapped in its own catch, so none of their exceptions reaches `CliRunner`'s default handler, which prints any message
(`CliRunner.cs:29-34`). `System.Text.Json`'s messages carry input bytes; `ReadInvalidUTF16`'s carries the code unit.
A failure of the **original** parse makes the file not read (`parse-error`, line and column only). A failure of any
later parse is an internal error (see "The rewrite").

**JSON:** `Utf8JsonReader` with `JsonReaderOptions { CommentHandling = JsonCommentHandling.Allow,
AllowTrailingCommas = true, MaxDepth = 128 }` for both extensions (T72 D4):

- **Why `Allow`.** `Allow` returns comments as tokens. The reader keeps them for T72b's comment scan, which judges
  comments by V, and skips them otherwise. `Skip` would hide every comment, making that scan impossible. `Allow`
  accepts exactly the documents `Skip` does (.NET 11 `Utf8JsonReader.cs:1757-1770`). No later brief may set `Skip`
  back.
- **Why `MaxDepth` 128.** It is only the reader's own backstop. tswap's depth rule above fires at 65 first.

- The rewrite keeps the file's bytes, so a file its reader accepts with comments stays exactly as accepted. Content
  that isn't JSON even then is not read (#171 decision 1).
- A UTF-8 BOM is skipped before the reader, which rejects it.
- Duplicate keys are handled as in YAML.
- A string with a lone surrogate escape is **not stored**. `GetString` throws `InvalidOperationException` for it, so
  its exact value isn't available. Checked on .NET 11 for `"\ud800"` and `"\udc00"`, and confirmed by both reviewers
  in round 2.

## The marker vocabulary

The owner's principle: where metadata recorded at extract time lets the fill reproduce the original exactly,
convert, don't refuse.

- **Per-occurrence layout goes on the marker**, because one secret can be plain in one file and double-quoted in
  another.
- **Value properties go on the record**, as fields.
- Metadata never holds the value.

**Grammar:** `# tswap: NAME[:previous|:totp|:discarded][:WORD]...`.

- WORD comes from a closed allow-list.
- Each word appears at most once, and extract writes them in the order of the table.
- An unknown or conflicting word refuses, naming the marker's line.

| Word | Meaning | Brief |
|---|---|---|
| `json` | the marker is a whole JSON string; the fill replaces that string token | T73 |
| `plain` | write unquoted (a YAML plain scalar, or a JSON number), checked against `plain-type` | T73 |
| `single` | write YAML single-quoted (`'` doubled) | T73 |
| (none) | today's fill: the placeholder's own quote character (`""` or `''`); an unquoted placeholder is filled double-quoted | |
| `literal`, `folded` | write a block scalar of that kind | B5a |
| `strip`, `keep` | its chomping indicator (`-`, `+`); without either it clips | B5a |
| `indent1` … `indent9` | its content indentation relative to the key line's | B5a |
| `node` | the value is the line's empty scalar found by parsing, not after `key:` (sequence entries, node properties, a value on its own line, a document root) | B5b (0.4) |
| `node1` … `node9` | the same, the k-th scalar starting on that line, keys included (flow collections) | B5b (0.4) |

**Conflicts:**

- `plain` with `single`;
- `literal` with `folded`;
- a chomping indicator or an indent without a block kind;
- `node` with `nodeK`;
- `json` with `single`, any block word or any `node` word;
- `json` in a YAML file;
- **any marker in a JSON file without `json`**.

**Default position** (no `node` word): the text before the placeholder on its line ends with `:` or `=` and optional
spaces, which is today's `EmptyValueRegex` form (`Apply.cs:20`). That covers `? k⏎: v`.

**Where the marker goes.** It goes after the last content of the placeholder's line, before any comment already on
it. For `key: value` that gives today's form, `key: ""  # tswap: NAME  # old comment`. For a flow line (B5b) it goes
after the closing bracket, so it never comments one out.

**Marker-shaped text** means a match of `#\s*tswap\s*:`, the prefix of today's `AnyMarkerRegex` (`Apply.cs:14`).
In YAML a marker is such text in a comment. In JSON a marker is a string token whose whole decoded value starts with
it; the same text inside a longer string (`"use # tswap: NAME"`) is not a marker.

**Several markers on one line (YAML).** A YAML line holding more than one marker is refused by the fill, except
B5b's flow lines, where every marker carries its own `nodeK`. A line where extract finds marker-shaped text
**anywhere** (before the value, or in a trailing comment such as `password: hunter2  # tswap: old`) is left in place
(`marker-text`), because older fills read the line's first marker-shaped text (my call; GLM r2 minor 10). Both are
YAML line rules: the JSON engine works on string tokens, so a minified JSON document with many markers on one line is
filled token by token (GLM r3 M8).

**Colon-joined words (approval 1).** I tested the space-separated spelling first proposed in #171 decision 4 against
copies of today's `apply` regexes (`Apply.cs:10`, `:14`, `:17`, `:20`; the same at v0.3.3). It doesn't make older
versions refuse; colon-joined words do:

| Marker | Today's `apply`/`run {{@file}}` |
|---|---|
| `pin: ""  # tswap: pin plain` | **filled, double-quoted**, as secret `pin` (silently wrong) |
| `pin: ""  # tswap: pin:previous plain` | **filled, double-quoted**, as `pin:previous` |
| `pin: ""  # tswap: pin:plain` | refused: `Unknown marker '# tswap: pin:plain'` (`Apply.cs:79-82`) |
| `pin: ""  # tswap: pin:previous:plain` | refused the same way |
| `"password": "# tswap: db-password"` | **not filled**: "value appears already populated", exit 0, and the program gets the marker text as its password (`Apply.cs:158-162`; GLM r1 I4) |
| `"password": "# tswap: db-password:json"` | refused: `Unknown marker` |

So every marker an older version can't fill exactly carries at least one word, and **every JSON marker carries
`json`**. That is #171 decision 1's `"# tswap: NAME"`, tightened with `:json` (my call; GLM r1 I4). An older `check`
matches the name and reports it OK, which is harmless because it can't fill anything.

**The fill.**

- **Engine choice:** a file goes to the new engine when any of its markers has a word, **or when it is JSON by
  extension** (`.json`, `.jsonc`, ignoring case) **and holds marker-shaped text**. Otherwise today's line engine runs
  unchanged.
  - So a wordless JSON marker is refused, never filled as "already populated". `apply` and `run {{@file}}` refuse with
    `'# tswap: NAME' in a JSON file needs the json word: "# tswap: NAME:json" (line N).`, exit 1; `check` reports it as
    `bad-marker`. A `.json`/`.jsonc` file that isn't JSON at all gets a message naming that cause and the way out
    instead: `<file> isn't valid JSON (line L), so its markers can't be filled. Make it JSON, or give it an extension
    tswap fills line by line.` (GLM r4 M7).
  - **What this changes:** a `.json`/`.jsonc` file with marker-shaped text that today's line engine fills but that
    isn't JSON (comments and trailing commas allowed) is now refused. That covers `tocomment`'s `""  # tswap:` output
    and JSON5. #496 stops `tocomment` writing that form; it should land no later than T73, and the release notes name
    the change (GLM r3 M9).
- **What the new engine does:**
  1. parses the file (YAML, or JSON for those extensions);
  2. finds each marker and the empty scalar it names;
  3. writes the value in the recorded form, keeping the file's line endings;
  4. re-parses the filled document.
- **It refuses the file** (exit 1, naming the line) unless every marker comes back right:
  - **`plain`:** the written text must re-parse as exactly one plain scalar with identical text, with no structure,
    comment or line break (#171 decision 4). It must also resolve to the secret's recorded `plain-type` under both
    YAML 1.2 and 1.1, and must not be a leading-zero integer (below). A secret without `plain-type` is refused. In
    JSON the text must also be exactly one number token.
  - **every other form:** the re-parsed scalar has the stored value and the recorded style.
- **It never falls back** to another style.
- **`check` and `run`:**
  - `check` learns the vocabulary in T73 (status `bad-marker`, exit 1); without `--plaintext` it still doesn't look for
    plaintext.
  - `run {{@file}}` reports each form it wrote, for redaction: the unquoted text, the single-quoted escaping and the
    JSON escaping (T73); the block-indented lines (B5a).
  - Every `plain` refusal has one message, whatever character or type caused it, so the accepted `field set` probe
    yields one bit per try (GLM r3 M12).

**The JSON marker:** `"password": "# tswap: db-password:json"`, or `"pin": "# tswap: pin:json:plain"` for a number.
The fill replaces the whole string token: with the value JSON-encoded (`JsonEncodedText` with
`UnsafeRelaxedJsonEscaping`), or, for `plain`, with the raw number. `check`'s line regex already finds the text
(`Check.cs:8`). `tocomment` is to refuse JSON (#496, not yet built).

### `plain-type` (ruling R3)

A well-known field, written by extract on every secret it stores or reuses for a `plain` occurrence. Its value is
`<YAML 1.2 type>/<YAML 1.1 type>`, for example `int/int`, `float/str` (`1e5`) or `str/int` (`1_000`).

- **Allowed parts:** `str`, `int`, `float`, and `timestamp` (1.1 part only). `FieldRules.Validate` refuses anything
  else, so `null`, `bool`, `merge` and `value` can never be recorded. A plain fill whose value resolves to one of
  those under either schema is refused.
- **The resolvers**, pinned here. Each regex is anchored to the whole scalar text, and the first match wins in the
  order given (int before float, because 1.2's float regex also matches integers). Anything else is `str`.
  - **YAML 1.2.2, section 10.3.2 (core schema):**
    - null: `null|Null|NULL|~` or empty;
    - bool: `true|True|TRUE|false|False|FALSE`;
    - int: `[-+]?[0-9]+`, `0o[0-7]+`, `0x[0-9a-fA-F]+`;
    - float: `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`, `[-+]?(\.inf|\.Inf|\.INF)`, `\.nan|\.NaN|\.NAN`.
  - **YAML 1.1** (the type pages at yaml.org/type, as published):
    - null: `~|null|Null|NULL` or empty;
    - bool: `y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF`;
    - int: `[-+]?0b[0-1_]+`, `[-+]?0[0-7_]+`, `[-+]?(0|[1-9][0-9_]*)`, `[-+]?0x[0-9a-fA-F_]+`,
      `[-+]?[1-9][0-9_]*(:[0-5]?[0-9])+`;
    - float: `[-+]?([0-9][0-9_]*)?\.[0-9.]*([eE][-+][0-9]+)?`, `[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+\.[0-9_]*`,
      `[-+]?\.(inf|Inf|INF)`, `\.(nan|NaN|NAN)`. The page's `[0-9.]*` is kept as published, where PyYAML has
      `[0-9_]*`. The fill only needs the same resolver before and after.
    - timestamp: `[0-9]{4}-[0-9]{2}-[0-9]{2}`, `[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(\.[0-9]*)?(([ \t]*)Z|[-+][0-9]{1,2}(:[0-9]{2})?)?`.
      Shape only, with no calendar check;
    - merge: `<<`;
    - value: `=`.
  - A JSON number is resolved on its token text with the same resolvers.
  - The tests use the spec's own examples, plus `0o17`, `0b101`, `1:30`, `08`, `~`, `y`, `on`, `.inf`, `1e5`,
    `1_000` and `2001-12-14`, and one value for every recordable pair: `str/str`, `int/int` (`1234`), `int/str`
    (`0o17`), `str/int` (`1_000`, `0b101`, `1:30`), `float/float` (`1.5`), `float/str` (`1e5`), `str/float`
    (`1_0.5`), `str/timestamp` (`2001-12-14`).
  - An original plain `<<` or `=` under a detected key resolves to `merge` or `value`, which can't be recorded, so the
    trial fill fails it and it is left in place (`style-not-exact`).
- **Leading-zero integers** (`[-+]?0[0-9]+`) are refused by every `plain` fill, `:previous:plain` included. YAML 1.2
  reads them as decimal, while 1.1 reads `0[0-7]+` as octal (a different number) and `08` or `09` as a string (a
  different type), so the two readers never agree (my call; MiMo r2 M1). An original such value is left in place
  (`ambiguous-number`), which T72b can decide from the text alone.
- **On reuse:** a reused secret without `plain-type` gets one. One whose `plain-type` differs is left in place
  (`type-conflict`).
- **`:previous:plain`:** the previous value is checked against the secret's `plain-type` too; a mismatch is
  `type-conflict`. `rotate` keeps the type, so after a rotation the previous value still matches.
- **Disclosure:** the field says what type of scalar the secret is; see "Threat model".
- **An older tswap** keeps the field as an ordinary field and never uses it for anything. It also can't fill a
  `plain` marker (it refuses the word).

**Write paths for a secret with `plain-type`:**

| Path | Rule |
|---|---|
| `rotate <name> [len]` | **Generates by type.** `int/int`: digits, the first 1-9, length 1-15. `str/str`: ASCII letters and digits, the first a letter, length 8-4096; that is `str` under both schemas. Without `len`, the current value's length; with `len`, it must be in range. Any other type refuses: `'<name>' is a <type> value written unquoted; tswap can't generate one. Store a new value with 'tswap ingest --rotate <name>'.` A length out of range refuses without printing it (brief decision 4). The "new N-char random value" line (`RotateCommand.cs:46`) omits N for such a secret (my call), because N is then the stored value's length. |
| `create <name> [len] --field plain-type=…` | Generates as `rotate` does. The default length is 15 for `int/int` (brief decision 4) and 32 for `str/str`. Other types refuse. |
| `ingest --rotate`, `add`, `import`, `restore` | A value whose type pair differs is stored, with a warning on stderr: `Warning: '<name>' has plain-type <recorded>; the new value is of another type, so '<name>:plain' markers won't fill until the value or the field is changed.` It names the recorded type only. The fill re-resolves every time, so no extra mark is needed. |
| `vault merge`, and other copies a merge brings in | No check (a merge doesn't judge values); the fill's re-resolution refuses a mismatch. |
| `ingest` (new) and `field set plain-type=…` | Grammar only. |

`field set` needs no sudo (`FieldCommand.cs:41`), so an agent can set `plain-type` and then try a `:plain` fill. Each
try tells it whether the value is of that type, so in a few tries it learns the type, never the value. This is
accepted, and named under "Threat model".

## Refusal table: what converts, when, and what stays

"Left in place" means stored (unless noted), the span unchanged, reported `⚠`, exit 3. Every left-in-place item
has exactly one of these reasons (T72b D5 fixes the order they are tried in).

| Shape | Outcome, reason | Brief | Why no metadata helps (refusals only) |
|---|---|---|---|
| `key: "…"`, on one line or several | converted, no word | B3 | |
| `key: …` (plain) and `key: '…'`, on one line or several, and `? k⏎: v` | converted, `plain` / `single` | B3 | |
| a non-string plain value (`pin: 1234`) | converted, `plain` | B3 | |
| a leading-zero integer (`pin: 0123`) | left in place, `ambiguous-number` | T72b | YAML 1.1 and 1.2 disagree; no written form satisfies both |
| a literal or folded block, any header | left in place, `block`, until B5a; then converted with block words (a header comment carried after the marker) | T72b; B5a | |
| a sequence entry, node properties (`&a`, `!!str`, `!t`), a value on its own line, a document root | left in place, `position`, in v1; converted with `node` in 0.4 | T72b; B5b | |
| a value in a flow collection | left in place, `flow`, in v1; converted with `nodeK` in 0.4, the markers after the line's content | T72b; B5b | |
| duplicate keys | each converted under its own name | B3 | |
| a JSON string; a JSON number | converted, `json`; `json:plain` | B4 | |
| a value under `data:` in a `kind: Secret` document | left in place, `k8s-data` (see below) | T72b; B3 decodes | the value is base64 of the secret; a marker under `data:` is filled with the raw value |
| a V or F hit under any exclusion, or a Kubernetes hit under a key exclusion (`existingSecret: ghp_…`) | left in place, `excluded-shape` | T72b (V, Kubernetes); B3 (F) | an exclusion says values here aren't converted, but the shape or the vault says secret |
| marker-shaped text anywhere on the value's line (YAML) | left in place, `marker-text` | T72b | older fills read the line's first marker-shaped text and could fill another secret |
| a secret used as a mapping key | left in place, `key` | T72b | a marker fills values; replacing a key changes the structure |
| a value its recorded style can't reproduce (a single-quoted value over lines with an empty line, which holds a line break; a plain `<<`) | left in place, `style-not-exact`, found by the per-occurrence trial fill | B3 | the style is never changed |
| a reused secret whose `plain-type` differs | left in place, `type-conflict` | B3 | the record holds one type |
| a stored or planned value found outside any convertible scalar (a comment, a key, inside a larger value) | its own item, left in place, `elsewhere` | B3 | not a scalar a marker can name |
| a file that changed during the run, or whose write failed | its planned items left in place, `changed` / `write-failed` | B3 | |
| a lone surrogate escape (JSON), over the 64 KiB ingest cap (`Validation.cs:126`), or a merge's set-aside value | left in place, **not stored**, `not-storable` | T72b; B3 | the exact value isn't known, or can't be kept |
| an alias `*x` | not a value: its anchor's scalar is the one handled | | |

**`k8s-data` (MiMo r3, GLM r2 minor 11).** A `data:` value is base64 of the secret, and Kubernetes decodes it.
Moving the base64 text to `stringData:` would deploy the base64 as the secret. So B3 decodes it strictly, as RFC 4648
base64 **with no white space** (GLM r5 minor 6, MiMo r5 minor g). Wrapped base64, the usual shape for `tls.crt` in a
block scalar, is not "strict": it is stored as written and stays findable by `check --plaintext` as plain text.
- .NET's base64 decoder ignores white space, so B3 checks for white space explicitly first (MiMo r6 M6).
- Either way the value is **left in place** (`k8s-data`), and stored. Only the decoded or the written text is
  stored, so `check --plaintext` finds the base64 spelling in the file; it doesn't look for a decoded form, which is
  not in the file.

- **Decodes to text** (valid UTF-8 that the vault would accept as a value, the rule `ingest` applies, so CRLF and
  tab are fine; GLM r4 M5): the **decoded** value is stored. The advice
  is: `Move this key to stringData: and write a marker there by hand (key: ""  # tswap: NAME); tswap stored the
  decoded value.`
- **Otherwise** (binary, or not strict base64): the text is stored as written, and the advice is: `Its stored value is
  the base64 text, not the secret itself: keep it under data:, and don't fill it into stringData:. Move it out by
  hand.`

`check`'s `data-not-base64` warning is existing behaviour that no brief changes.

## Ingest

**Names (my call; T72b D5 fixes the details):** `<prefix>-[docN-]<redacted key path>`. T72b derives the name from
the redacted path and adds the within-run suffixes; B3 adds reuse from the vault and suffixes against vault names.

- **The prefix** is the file's stem. When the stem is generic, it is the parent folder's name plus the stem
  (`charts/app/values-prod.yaml` gives `app-values-prod`). A stem is generic when it is one of `values`, `config`,
  `settings`, `secrets`, `appsettings` or `application`, or starts with one of them followed by `-`, `_` or `.`.
  `--prefix` replaces the whole prefix.
- **Each part** is lowercased. Each character outside `[a-z0-9_-]` becomes `-`, runs of `-` collapse and the ends are
  trimmed. A sequence index is its number, an empty part is `x`, and a redacted segment is `key`.
- **Over 64 characters** (`Validation.cs:124`): the first 55 characters, then `-` and 8 hex digits of SHA-256 over the
  untruncated (redacted) name.

**Collisions:** a name the vault or this run already holds for another value gets `-2`, `-3`, and so on, in file
order.

**Dedupe.**

- **Within the run:** the same value (ordinal string equality, in process) is stored once, under the first
  occurrence's name.
- **Against the vault, without decrypting:** the metadata matcher that `redact` builds
  (`FingerprintRedaction.Matcher`) scans each value. A `FingerprintHit` (`FingerprintIndex.cs:9`, from `Scan` at
  `:83`) with `Start == 0`, `Length == value.Length` and `Kind == VariantKind.Plain` (`SecretVariants.cs:13`) means
  "already stored":
  - a current value: the marker reuses that name;
  - only a previous value: the marker is `NAME:previous`, and the report says the file uses the value from before
    NAME's last rotation (my call);
  - a burned secret: reused, with the burned warning `check` gives;
  - a merge's set-aside value: `not-storable`, as `tocomment` leaves one.
- A vault whose records have no fingerprints (format 2) refuses as `redact` does, pointing to
  `sudo tswap vault reindex`.

**Fields**, written with each new secret in the same record write:

- **`consumers`:** `file:<repo>/<path>#<redacted key path>`. This is the documented `file:<repo>/<path>` convention
  (docs/commands.md:248), with `#<key path>` added. `<repo>` is the work tree root folder's name, and `<path>` is
  relative to that root with `/` separators. Outside a work tree it is `file:<absolute real path>`, with `/` separators on every platform (MiMo r7 minor 14; real-path resolution keeps the case as stored, so on a case-insensitive volume a case rename gives a new line, MiMo r8 M4), one normal form
  whatever the spelling or current folder (GLM r3 M17).
  - Each other occurrence adds a line.
  - Lines are compared after NFC normalisation (`FieldRules.cs:39`), so a rerun adds nothing.
  - A line that would take the field over 4096 characters, or that the field check refuses, is skipped with a note in
    the report. The note doesn't change the exit code: the value is stored and its occurrence handled.
- **`kind`**, from a **built-in** rule only:
  - `password` when the matched K word is one of the built-in `password`, `passwd`, `pwd`, `pass`, `passphrase` or
    `passcode`;
  - `private-key` for PEM;
  - `token` for a JWT or a built-in vendor prefix;
  - `connection-string` for a connection string, or a URL with a password in its user info;
  - otherwise unset.

  An operator rule never sets it.
- **`plain-type`:** for a `plain` occurrence.

A reused secret gets its `consumers` lines and, if missing, `plain-type`. The check against stored values in fields
(docs/commands.md, "No secret in a field") still applies; a refused `consumers` line is skipped as above. `kind` and
`plain-type` are closed vocabularies that can't hold a value, so no field refusal leaves a value in place (the
round-2 reason `field-refused` is dropped).

extract never changes an existing value, so it needs no sudo, like `ingest`.

## The rewrite

1. **Plan, in memory, for every file:**
   - parse, detect and assign names;
   - for each candidate conversion, run a **trial fill** of that one occurrence through the new fill engine against
     its planned value. An occurrence that doesn't come back exact becomes `style-not-exact` (or `ambiguous-number`);
   - build the rewritten text: each converted span becomes a placeholder (`""`, or `"# tswap: …:json"` in JSON), and
     each marker is inserted after the placeholder line's content. A block (B5a) moves its header comment after the
     marker; under `keep` chomping the trailing line breaks belong to the span.
2. **The `elsewhere` scan** (MiMo r2 M5, GLM r2 I5, GLM r3 I3). A matcher looks for this run's planned values
   (fingerprinted in process under a random key, as `Redact.WithMatcher` does) and the vault's stored values:
   - **where:** the raw text of each original file, **and** each decoded scalar (keys and values) and each comment,
     with a hit mapped back to its token's span. So an escaped spelling (`"p\u0040ss"`, `\/`, `''`) is found as well
     as the literal one;
   - **how:** with `ShortValueMatching.WholeToken`, as `redact` and `run` use (`TokenBoundary.cs:6-16`). A value
     shorter than 8 characters matches only as a whole word or number, so `1234` doesn't hit `port: 8012`;
   - **what it skips:** every span the plan already handles (converted spans, and spans left in place for another
     reason, key hits included);
   - **one item per span:** an `elsewhere` hit beats a suspicious report on the same span (a comment with both is one
     `elsewhere` item). A key that merely contains a value, and isn't a key hit, is reported here;
   - **the result:** each hit is its own item, left in place (`elsewhere`), naming the secret. The scalar that shares
     the value is handled on its own terms; it may well be converted.
   - **Only secret-like values** (brief B5f, #557, item A; the owner's decision of 2026-12-15). A value's repeats are
     listed only when it is *secret-like*: any judgement that stores or plans it has a V hit (`ValueShapes.HitsValue`,
     the base64 PEM view included), an entropy hit, a Kubernetes hit, a C hit (trigger 1, 2 or 3) or `RuleHits.Chosen`
     (named with `--convert` by its full location, B5d decision 4), or the vault held it before this run (the vault's
     matcher found it, or a planned value reuses a vault value). Any other value still joins redaction (S); its repeats
     get no item and don't change the exit code, and a suspicious or setting item on such a token stays. One exception,
     fail-closed: a repeat that begins inside an attached setting's span still makes its `elsewhere` item, so the
     attachment is withdrawn (B3b D5.10). **Accepted cost:** a weak real password stored only by its key word and
     repeated in a comment is no longer pointed out; it is still redacted in extract's output, and `tswap redact`
     masks it once stored. Brief B5g (#557), item 1 (the final review's ruling): a value `--convert` stores is
     secret-like whatever form chose it (`all`, an ID or a location): a suggestion keeps its stored outcome (K only, no
     `Chosen` hit), and `ExtractItem.ChosenByConvert` marks it. Its repeats, a comment holding it and a suggestion on
     the same token become `elsewhere` items; none is converted by the choice alone (the F pass ran before it).
   - **The report** prints one line per value per file: the secret's rendered name, the number of repeats and their
     lines, at the first repeat. `--json` keeps one item per repeat; each `elsewhere` item carries `repeats`, the number
     of its value's repeats in that file.
3. **Verify, in memory, per file.** Each of these must hold:
   - (a) restoring each span and removing each inserted marker (moving a block's header comment back) gives the
     original exactly. YAML is compared by characters, JSON by bytes;
   - (b) the rewritten text parses with the same event structure, and every untouched scalar is unchanged: value,
     style, tag and anchor;
   - (c) the new fill engine, run over the whole rewritten file, parses and fills **only the markers this run
     inserted**, against the planned values and their `plain-type`, and gives a document whose scalars equal the
     original's. Markers already in the file are neither parsed nor validated here; they stay as they are, which (b)
     checks (GLM r3 I4). A malformed pre-existing marker is `check`'s and the fill's business, never an internal
     error of extract (MiMo r4 N4).

   **Any failure is an internal error:** the run stops with exit 1 before the vault write, and nothing is written.
   The message names the file and says it is a tswap bug, with no parser text. It asks for a report **without** the
   file, which holds secrets (GLM r3 M10). A failure here means the plan was wrong, not the file, so it is never
   downgraded to a per-file warning (controller; MiMo r2 F5).
4. **The vault write.** After planning and verification, and before any file is written, each new or changed record
   is written in turn, as `import` writes (`ImportCommand.cs:127-131`).
   - A failure stops the run with exit 1, and no file is written. A rerun finds the records already written by
     fingerprint and reuses them.
   - Two concurrent runs meet in the record store's stale-write guard (`RecordVaultStore.CommitWrites`, `RecordVaultStore.cs:1026`); the loser exits 1
     before writing any file.
5. **Each file is replaced** with `DirectoryOwnerMatcher.ReplaceUserFile(path, bytes)` (brief B3a, D10; `WriteAtomic`
   stays as it is for tswap's own files). The one rule: **the temporary file is deleted only when the target is
   confirmed present and no backup of it exists, the backup only after a successful replace; tswap deletes nothing
   whose state is unknown**, and the outcome names every copy.
   - **Unix:** a temporary file beside the target (`<name>.<12 hex>.tmp`, 0600), written and fsynced; its group set to
     the original's with `fchown` only when it differs, then its mode with `fchmod` (after the chown, which clears
     set-id bits), read back with `fstat`; then `rename` over the target and the folder fsynced. If the group can't be
     set (the user isn't a member) the file is `write-failed` with `tswap can't set this file's group back to <group>,
     so it didn't rewrite it`; if the mode doesn't stick, `tswap can't keep this file's mode, so it didn't rewrite it`.
     After a successful rename the file is rewritten whatever the folder fsync does.
   - **Windows:** the temporary file gets an owner-only, inheritance-protected DACL, and `File.Replace(tmp, target,
     backup)` always gets a backup name, since `ReplaceFileW`'s errors 1176 (without a backup name) and 1177 leave the
     target missing. On success the backup is deleted; on failure three-state probes of the target, the temporary and
     the backup decide: the replace finished (the backup kept and reported), unchanged (the temporary deleted), the
     original at the backup name (nothing deleted; the report says how to rename it back), or unknown (nothing
     deleted; the report names every copy). A backup tswap couldn't delete holds the original's plaintext: the run
     exits at least 3 and says so.
   - Before writing, the original's size and SHA-256 must still match what was read. Otherwise the file stays
     (`changed`, its items left in place, exit 3).
   - A failed write is reported the same way (`write-failed`, exit 3).
   - **After the vault commit**, any failure (an exception included) is caught: the run exits 3, never 1, with one
     line saying how many secrets it stored and files it rewrote, and prints the report only when it tells the truth.
   - No backup is kept on success. A temporary copy or a backup left by a crash is listed by a later walk as a crash
     temporary that may hold a file's original plaintext secrets, with advice to check it and delete it (see
     "Inputs").
6. **A rerun is safe:** converted markers aren't detected again, markers already present are left alone, and
   stored values are found by fingerprint. A test pins it: a file with a valid marker plus a new secret converts the
   new one and keeps the old marker's bytes.

## Leftovers and `check --plaintext`

The owner, to the controller, 2026-12-04: "leaving secrets in place will burn them".

- **A leftover.** A detected value that can't be rewritten is still stored when its exact value is known, so it has a
  name and is safe in the vault. Its span is unchanged, it is reported with its name and what the human must do, and
  the run exits 3. A `not-storable` value isn't stored, and the report says so.
- **B6, `check --plaintext` (approval 3).** With the flag, `check` unlocks as `redact` does (metadata only), builds
  the same matcher with `ShortValueMatching.WholeToken`, and scans every file it checks for stored values in any variant,
  files without markers included. For YAML and JSON files it also scans each decoded scalar and comment, as the
  `elsewhere` scan does, so escaped spellings are found; other files are scanned as raw text only (stated limit).
  The matcher's variants include the standard base64 of each value's UTF-8 (`SecretVariants.cs:105-107`,
  `Convert.ToBase64String`), the encoding Kubernetes `data:` uses. So a decoded `k8s-data` value left under `data:`
  is found (MiMo r4 I2, answered by the code).
  - `--plaintext` walks every folder but `.git`, as extract does. It doesn't take plain `check`'s skips of `bin`,
    `obj` and `node_modules` (`Check.cs:105-106`; GLM r4 M8).
  - A hit is status `plaintext` with the secret's name (`  ✗ NAME (line N): plaintext value of a stored secret`),
    counted like a missing secret: exit 1 (my call).
  - A file it can't read is status `unreadable`, exit 2, because `Check.ScanFile` skips such files silently today
    (`Check.cs:22-36`).
  - **Plain `check` is unchanged:** it opens the vault only when it finds markers (`CheckCommand.cs:22-32`) and never
    scans for plaintext.
- **The agent rule** is under "Exit codes".

## Threat model

- **Values stay in tswap's process:** in parser strings, which can't be zeroed (as in `tocomment` today), in the
  planned map, and in the vault writer's buffers. Byte arrays tswap owns are zeroed after
  use (`CryptographicOperations.ZeroMemory`, as `Redact.cs:98` and `:111` do).
- **No value leaves the process**, nor any form derived from it beyond the disclosures below. This assumes a launcher
  that doesn't instrument tswap's system calls (see "The initial user namespace"). That covers stdout,
  stderr, `--json`, exceptions, the temporary file (it holds only the final text) and a dry run. Parser and decoder
  exceptions are caught at each call.
- **Disclosures by design.** Each is a fixed property of the value. The agent can steer which values they describe
  only **by key name** (its repository `key_words` and its renames choose which keys are judged) and through the
  `field set` probe below. Some disclosures are value properties, such as `capability-url` and the suggested shape,
  but the agent can't choose the predicates (MiMo r3, GLM r3 M20, MiMo r11 M2):
  - **outcome:** whether a value was detected, converted, left in place (and why), or suspicious. This is the
    purpose of the report. Through `key_words`, the agent can extend it, and the equality and type below, to a key it
    names. That widens what is stored; it can hide nothing. Rule C can't be hidden by a rename either: built-in key
    exclusions don't silence it;
  - **`capability-url`:** that rule C alone stored a value. It is the one named cause. Through trigger 3 the agent can
    learn, by renaming a key to a capability word, that an otherwise undetected value holds a URL or a host-looking
    token: one destructive probe per answer, with three outcomes (stored, `?`, nothing) (GLM r11, GLM r12 M5);
  - **the suggested shape:** one of five, for a value listed under "possibly settings". An agent can aim it by
    renaming keys, which changes a suggestion, never what is stored;
  - **equality:** "already in the vault as X", as `tocomment` reports today;
  - **`kind`:** which built-in class matched;
  - **attached settings:** in v1 only a value an operator typed on the terminal is attached, past every
    never-suggest check. The "possibly settings" section prints a key and a location, never a value;
  - **an attach entry:** its location and `id`, from the world-readable rules file. Its `value_mac` is keyed with
    `K_attach`, derived from the vault key, so it tests no guess: from the file an agent learns only that an entry
    exists at that location. The online test (a guess written at the location, then a run) is destructive and stated
    with "The value's MAC" (MiMo r13 F-2, GLM r13 I1);
  - **the value at a ruled location, on the operator's terminal:** `rule add|move attach-setting` print it there, in
    the record line after the typed match and the write, never on stdout, stderr or a log (GLM r13 M12, GLM r15
    M-6);
  - **`plain-type`:** what type of scalar the secret is. It is needed for an exact unquoted fill (ruling R3). An agent
    can also probe it with `field set` and a `:plain` fill, which reveals the type and never the value;
  - **refused marker forms:** that a value can't be written in a given style. One structural bit, as `run` already
    allows.
- **Detection can't be steered into a value oracle** (rulings R4, R5). Every operator rule (value prefixes, extra
  key words, exclusions) lives in the root-owned operator rules file. extract reads it only after **the kernel**
  proves the initial user and mount namespaces (not a path; Linux 6.17 or later). There, under the conditions stated
  in "Process hardening" (MiMo r6 I3, GLM r6 I5), and provided the agent doesn't instrument
  tswap's system calls (MiMo r5 I1), **the agent can't modify, delete, replay or hide operator rules**: the file and
  its parents are root's, and the file trust checks (root owner, mode, parents) are what stops a forged file in that
  namespace (MiMo r6 C1).
  - Where they aren't proved (a kernel before 6.17, any container, a setuid launcher, a sandbox, `unshare`), the file
    is never opened. Forged rules can't apply, and the real ones are reported as not applied, exit at least 2, never silently
    replaced.
  - The agent-writable repository file adds key words only, which judge key names the agent can read anyway.
  - Capability URLs (rule C) are stored under any key, wherever they sit in a value, so a listed or hook-shaped
    webhook is not left in plaintext for want of a K word.
    - Only the operator's exclusions keep them from conversion, as rule C states; `elsewhere` no longer does (GLM r13
      M3, GLM r14 M9). The agent can't, since built-in key exclusions don't apply to C.
    - The residual is stated with rule C: a word-only capability URL on an unlisted host, with no hook segment,
      under a neutral key, is neither stored nor reported (MiMo r10 I3).
  - **Attaching binds a typed value** (GLM r12 C1, MiMo r12 F-E, MiMo r13 C1-a). An entry names one file by its
    real path and one location in it, injectively. It holds a keyed MAC of the value that was in the file at `rule
    add` and that the operator typed there.
    - The operator types the value they expect before it is shown, and it must equal the file's, so neither a
      forged display nor a value planted before the read is recorded. This holds under the owner's terminal
      condition **and** when the operator types from memory, not from the file; both residuals are stated with the
      condition (MiMo r14 C-1, C-2; GLM r16 M-8).
    - At fill time only that exact value attaches, beside any target, in any run.
    - Any other value there is `value-changed`: stored as a secret, never attached.
    - So the agent can't swap a value in after the review, and can't attach a second value by adding a target or
      copying the file elsewhere.

    See "The operator rule".
  - The output never names the rule that matched, except `capability-url` for a value rule C alone detected.
  - If the root file ever fails its checks, extract falls back to the built-in rules, says so, and exits at least 2.
  - No exclusion, the operator's included, silences a known secret (the precedence table). An agent that renames a key
    to an excluded one gets exit 3 when the value has a secret's shape or a stored value. An unshaped secret known
    only by its key name (K) is silenced by such a rename, as by any K-only rule (MiMo r6 M1).
- **Names and paths aren't secrets, but they come from the file.** They are printed through
  `Validation.TerminalSafeLine`, so a file name holding LF can't forge a report line (MiMo r15 M-7).
  Names are `[a-z0-9_-]` by construction, `--prefix` included. A key that is itself a secret, contains one, or looks
  random is redacted in output, names and `consumers` (ruling R2).
- **After any outcome but a real run's exit 0, the files given may still hold plaintext.** The agent must not read
  them until the human has fixed them: that is the skill rule. `check --plaintext` passing is necessary but not
  sufficient (see "The agent rule"). extract doesn't burn those secrets, because nothing
  has seen them; an agent that reads the file afterwards burns them as usual. Values in git history are reported as
  exposed: rotate them, then burn them.
- **Refusing privilege** keeps a root run from writing a user's files or reading another user's vault. The
  `extract rule` commands are the exception: they write only the root-owned operator rules file. `rule add|move
  attach-setting` also read the one input file named and open the invoking user's vault read-only, as `sudo tswap
  get` does; they leave no root-owned file in the user's folder.

## Briefs (split on dependency seams)

**T72b at `brief/t72` (42d3a6de) is behind this design and must be re-issued before dispatch** (GLM r4 I3). These
decisions there are superseded:

- D6/D6a:
  - "bind mounts and user namespaces are trusted as root's" (replaced by R5's kernel check and option (b): where it
    isn't proved, the file is never opened, `operatorRules: "unverified"`, exit at least 2);
  - the hard-link remarks;
  - "an ignored file changes no exit code" (now at least 2);
  - `detection-exclusions.json` and the MACed config-folder file (now the one `detection-rules.json`, R4);
  - `add` refusing an existing entry, and duplicates refused (now idempotent, and a warning);
  - `exclude_paths` ignoring case (now case-sensitive everywhere).
- D2:
  - deduplication by `Path.GetFullPath` (now by real path);
  - other extensions "ignored, not listed" (now counted, and listed when named).
- D3/D5: add `excluded-shape`, `k8s-data`, the precedence table, the well-formed reference rule, and the Kubernetes
  and marker-comment rules.
- **New:** settings beside a secret, **suggest-only** (owner decision, 2026-12-05).
  - **T72b keeps:**
    - the 34 setting words;
    - the setting shapes, now suggestion filters with round 9's fixes: path segments as written, dot segments
      refused, the bare host parsed as `http://<value>`, two labels, the capability-host list for hosts too, stem
      capability words over the key path, numbers of at most 5 digits;
    - the never-suggest causes;
    - the "possibly settings" section and `possiblySettings` with the rule line;
    - the `attach_settings` list and `rule remove attach-setting` (`rule add|move attach-setting` are B3's; GLM r14
      M2);
    - every T72b run a dry run, a real run refused; `would attach (if the value is the one typed at rule add)` with
      the ordinary `converted` item and one `would-attach` item per target; never `attached` (rounds 15 and 16);
    - the rule line's three replacement texts in their order, and `rule`/`ruleNote` in `--json` (round 16);
    - the vault-free never-suggest causes as stated once, a C hit included, and the `url` shape's per-word hook test
      (round 15);
    - `TerminalSafeLine` for the report's paths; the macOS rule line text (round 15);
    - **rule C** (round 10):
      - substring search, URLs and bare listed hosts;
      - host from the text, lowercased, trailing dot stripped;
      - hook stems on decoded segments;
      - capability words over the key path;
      - the whole value stored;
      - kept from conversion only as rule C states (two C columns in the table);
      - `cause: "capability-url"` printed when rule C alone matched;
      - listed hosts in comments reported `?`;
    - the compound rule, stated once (`elsewhere` after the plan since round 13);
    - the OTP words, `Authorization` (the HTTP header name) and the code pairs as K words;
    - the pinned assignment `NAME` (left edge, leading dashes, last-word match, `key` whole and at 20 or more
      characters);
    - the `attach_settings` grammar of round 12:
      - `<absolute real path>#<key path>@<document>[~<n>]`, with one parser `AttachEntry.Parse` for every use;
      - `@<document>` mandatory, `~1` malformed, no leading zeros, `[n]` from 0;
      - entries stored as `{ id, location, value_mac }`, the whole entry validated by `AttachEntry.Parse` (a
        duplicate `location` or `id` malformed; round 13);
      - `document` and `duplicate` in `items`, `possiblySettings` and `notes`;
      - a rule line printed only when the entry round-trips through the parser;
    - `rule remove attach-setting` (no vault, no terminal);
    - `rule list` printing an entry's `id` and location, never its MAC, and every line through `TerminalSafeLine`
      (round 14);
    - `keyPath` in `possiblySettings` redacted first, and a redacted segment anywhere in the key path as a
      never-suggest cause;
    - the bare-host candidates as every match of one regular expression, after reading the Unicode full stops as
      `.`; every trailing dot stripped from a URL's host (round 13);
    - the precedence table's columns for C triggers 1-2, C trigger 3 only, the C fallback and entropy, with a row for
      no exclusion; `elsewhere` after the plan, replacing only suspicious or silent outcomes (round 13);
    - rule C's trigger 3 over URLs, bare listed hosts and host-looking tokens; other strings under a capability-word
      key path reported `?`; trigger 1 and 2 hits under an operator exclusion reported `?`; hook stems on any word of a
      segment; Unicode full stops and the authority's end;
    - `elsewhere` removed from the never-suggest causes;
    - the vault-free `would attach` conditions;
    - `{{ <path> }}`, `${{ <path> }}`, `vault:` and `ref+` grammars as whole-value references;
    - `ToLowerInvariant`;
    - T72b hardens at start.
  - **T72b loses:**
    - automatic attach and the K exemption, since every K hit is stored;
    - the "certain setting" and "uncertain" bands;
    - the cause codes for shape failures;
    - the field-name, label, ownership and trial-write rules, which apply only to operator-attached values in B3 and
      B4;
    - `rule add|move attach-setting`, which open the vault (`K_attach`, the full never-suggest set): B3 (round 13),
      with round 14's Linux-only, both-proofs, `SudoEscalated`, multiplexer, bracketed-paste and ask-first rules, and
      round 15's foreground checks, editor-terminal refusal, paste-off in the signal handlers, from-memory prompt and
      `rule move` under the lock, and round 16's ancestry environments, the before-prompt foreground check, SIGTSTP
      left alone with paste off in the SIGCONT handler, and the stopped read;
    - `notes` for field writes, which are also B3's;
    - anything for non-K setting keys (`issuer`, `jwks_uri`): round 9 attached them, v1 leaves them in the file
      (GLM r10 M13).
- **R5:**
  - both proofs (6.17 or later);
  - no `uname()` or `personality()`;
  - no `mountNamespaceChecked`;
  - the combined mount reason;
  - the `rule` commands' mount warning;
  - macOS applies on the file trust checks.

| Brief | Provides | Consumes | When |
|---|---|---|---|
| T72 (B1a) parse layer | YamlDotNet, its lock files and Renovate rule (brief decision 3); the span scanner; YAML and JSON readers; depth cap; BOM; parser exceptions caught | | first |
| T72b (B1b) detect + report | the R5 kernel check (pidfd; user and mount namespaces by inode, so operator rules need 6.17 or later; the `rule` commands T72b builds need the user check only, while B3's `rule add|move attach-setting` need both); settings beside a secret (reported, not written); and the unverified path (built-ins only, file never opened, warning, exit ≥ 2, `rule` commands refuse); not-read rules; detection (K, V, X, Kubernetes, entropy, comments); key scalars and redaction; the operator rules file and every `extract rule` command but `rule add|move attach-setting`; the repository file; names within the run; the report and `--json` (`operatorRules`); exit codes; `extract --dry-run` without the vault | T72 | after T72 |
| T73 (B2) fill vocabulary v1 | the marker grammar and word allow-list (`json`, `plain`, `single`); engine choice; the new fill engine with verify-or-refuse; `plain-type`, its resolvers and every write path's rule; `check` `bad-marker`; `run {{@file}}` forms | T72's YAML layer (`TswapCore/Yaml/`, which T72 owns and T73 only uses) | after T72 merges |
| B6 `check --plaintext` | statuses `plaintext` and `unreadable` | (none; `SecretMatcher` exists) | any time, before B3 |
| B3 extract YAML | vault dedupe; fingerprint detection (F) and key redaction; `k8s-data` decoding; ingest; names and fields; operator-attached settings (`rule add|move attach-setting`: Linux only, both R5 proofs, `SudoEscalated`, the terminal, `legacy_tiocsti` and multiplexer checks, the read-only vault open with unfingerprinted vaults refused, the one hardened read (`fstatat` first), the full never-suggest set and `ValidateValue`, the value asked for before it is shown from memory, bracketed paste (off in the SIGINT, SIGTERM, SIGQUIT, SIGHUP and SIGCONT handlers, SIGTSTP left alone), the foreground checked before the prompt and after the read, a stop refused through a new stopped outcome of the `ControllingTerminal` read (no #295 resume in that mode), the multiplexer and editor-terminal checks over both process chains, `rule move` looked up first and replaced under the lock, the typed match, the record printed after the write, `TerminalSafeLine` on every line, `id` drawn and kept under the lock, `K_attach` and `value_mac`; the `attach_settings` fill-time checks and MAC, field names, the `id` label, ownership, the trial write, `notes`); trial fill, `elsewhere`, verify, vault write, file write; leftovers and exit 3; the dry run with the vault; the agent rule. Converts the B3 rows | T72b, T73, B6 | after those |
| B4 extract JSON | JSON planning and rewrite, operator-attached settings included | B3 | after B3 |
| B5a block scalars | `literal`, `folded`, `strip`, `keep` and `indentN` in fill and extract | T73, B3 | v1 if ready |
| B5b node positions | `node`, `nodeK` (sequence entries, properties, own line, document root, flow) | B5a | 0.4 (#171 decision 2) |
| #496 `tocomment` refuses JSON | | | any time |
| B7 `tocomment` on the parser (#470) | | T72's scanner | 0.4 (#171 decision 9) |

T72 comes first; T72b and T73 both build on its layer and can run in parallel with each other. v1 is T72, T72b, T73, B6, B3 and B4, plus B5a if it is ready. B5a and B5b flip B3's generated-test rows for the
reasons `block`, `position` and `flow` from left in place to converted. This design sanctions that change, and each
brief names its rows.

## Tests

**One generated invariant test per extract brief** (brief-writer rules: one invariant with one generated test). A
deterministic generator crosses these shapes:

- scalar style: plain, single, double, literal, folded;
- the chomping and indentation indicators;
- position: key line, explicit key, sequence entry, own line, flow on one line, flow over lines, document root;
- properties: none, anchor, tag, both, aliased elsewhere;
- header and trailing comments, and marker-shaped comments;
- LF and CRLF, with and without a BOM;
- one or three documents;
- duplicate keys;
- keys holding a V-shaped value;
- `data:` in a `kind: Secret` document;
- values:
  - the evil-values corpus (`TswapTests/EvilValues.cs`, #392);
  - every allowed `plain-type` (`1234`, `1e5`, `1_000`, `2001-12-14`, letter-led text);
  - the refused ones (`0123`, `yes`, `~`, `<<`, `=`);
  - short values that occur elsewhere in the file;
  - values repeated in an escaped spelling elsewhere (`\u0040`, `\/`, `''`);
  - a file holding a marker from an earlier run, and one holding a malformed marker (not an internal error);
  - every cell of the precedence table (value, operator and built-in exclusions crossed with K, V, F, Kubernetes, C
    and entropy). In particular:
    - an F hit under an operator-excluded key gives exit 3, never 0;
    - a capability URL under `webhook_path` (built-in exclusion) is converted;
    - V and C together take the stronger cell;
    - an entropy hit under an operator-excluded K key gives `?` (GLM r13 M2, M11);
    - a C URL whose scalar also holds a stored value: converted, no `elsewhere` item for it (GLM r13 M3);
  - a Kubernetes Secret with `stringData`, `data` (text and binary), a block scalar under `data:`, and a nested
    `data:` key elsewhere;
  - F under a harmless key;
  - a comment holding a marker and a vendor token;
  - a file whose group the user isn't in (`write-failed` with the group message);
  - settings beside a secret, suggest-only:
    - every row of the worked-examples table: always stored with a marker; listed as suggested exactly where the
      table says;
    - the shape near misses (suggestion quality, no security weight):
      - dot segments, plain and `%2e`-encoded;
      - a bare host with a path;
      - a one-label host, a trailing dot, an upper-case listed host, an IDN host;
      - white space at the ends;
      - a typed boolean;
      - a token across two 8-character segments (not suggested);
    - each never-suggest cause: V, F, `FieldSecretCheck`, entropy, `LooksRandom`, a PIN or OTP word, a capability
      word in the key path (`webhooks_url`, `shared_url`, `notifications.url`), Kubernetes, an exclusion, a redacted
      segment anywhere in the key path (GLM r12 M4, MiMo r12 F-J). Each is never listed; each keeps its own outcome: stored, or silent for the
      exclusion (GLM r10 M15);
    - rule C, under keys without a K word:
      - stored with a marker, cause `capability-url`: `webhook_url`, `alerts_url` on `ntfy.sh`, `notify_url` with a
        hook segment;
      - found inside larger values: `curl https://hooks.slack.com/services/... -d x` in a `command:` list, a bare
        `ntfy.sh/topic`;
      - matched however it is written: `https://NTFY.SH./t`, `https://hooks.slack.com.`, `%63atch`, `catch.php`,
        `hooks-v2`, `webhook.ashx`;
      - under an operator exclusion: triggers 1-2 `?`, trigger 3 only silent, the fallback silent; `elsewhere` wins; a
        built-in exclusion doesn't silence it;
      - `docs.ntfy.sh` in a comment, `` `ntfy.sh/t` `` in backticks: matched;
      - not stored: the residual `alerts_url: https://notify.internal/our-team-alerts-private`;
      - trigger 3: `webhook: ntfy.internal/private-topic` stored; `topic: my-private-topic` and `webhook_path:
        /services/T000/B000/XXX` reported `?`;
      - hook stems on any word: `github-webhook`, `x-catch.php`;
      - `https://ntfy%2Esh/t` and a host with U+FF0E: matched;
      - bare hosts `ntfy.sh..`, `docs.ntfy.sh.`, `..ntfy.sh` and `ntfy。sh/t`: matched (GLM r13 M5, MiMo r13 M-6);
      - a trigger-1 hit under an operator exclusion: `?`; a trigger-3-only hit there: silent;
      - in a comment: `?`;
    - an `attach_settings` entry:
      - attached when the rules file is applied and every check passes;
      - `attach-refused` with each reason:
        - `no-target`;
        - `not-a-setting-key` (an entry at a non-K or excluded location: the value keeps its ordinary outcome,
          stored or silent);
        - `no-shape`;
        - `never-suggest` (the vault, a planned value, V);
        - `not-in-file`;
      - ignored when the rules file is unverified, ignored or on Windows: stored and suggested, with the "not applied
        here" rule line;
      - the grammar (MiMo r11 C1, GLM r11 I2):
        - `auth\.token_url@1` against `auth.token_url@1`;
        - `~2` for a duplicate key;
        - a key `doc2` in document 1 against `token_url` in document 2 (`doc2.token_url@1`, `token_url@2`), two
          different entries and rule lines;
        - a key holding `@` or `~`;
        - a property test over generated files, paths (with `#`, `@`, `~`, `.`, spaces and non-ASCII) and keys (numeric,
          boolean and null keys, `doc\d+` keys, keys ending in `@`, `~` or `\`, ten or more documents):
          - distinct locations give distinct entries;
          - every printed entry parses back to its location;
          - no rule line is printed for one that wouldn't;
        - `rule add` and the rules-file load refuse:
          - a missing `@`, `@0`, `~1`, leading zeros, `[00]`;
          - a relative path, `.`, `..`, an empty segment, `#` in the path;
          - a string entry; a missing, unknown or malformed `id` or `value_mac`; two entries with one `location` or
            one `id`; an empty key (MiMo r13 H-2, GLM r13 M7, M11);
        - an entry for one real path doesn't act on a copy of the file elsewhere, or through a symbolic link;
      - `rule add attach-setting` (MiMo r12 F-E, GLM r12 C1; MiMo r13 C1-a, C1-b, M-7; GLM r13 I2, M6, M11):
        - refused without a controlling terminal, and when `legacy_tiocsti` isn't `0` or can't be read;
        - refused on macOS (the seam's platform), from a root shell without `SUDO_USER`, where the mount namespace
          isn't proved, and under each detected multiplexer: `TMUX`, `STY` or `ZELLIJ` in its own or the session
          leader's environment, and a `tmux`, `screen`, `zellij`, `dtach` or `abduco` ancestor (MiMo r14 C-1, GLM r14
          M5, M7);
        - over a pty: bracketed paste switched on before the read and off after it, on success, refusal, cancel, an
          exception, SIGINT, SIGTERM, SIGQUIT and SIGHUP, and in the SIGCONT handler after Ctrl+Z and `fg`; the two
          sequences written raw (GLM r15 M-3, MiMo r15 checklist 2, GLM r16 I-1, M-10);
          an answer wrapped in `ESC[200~` … `ESC[201~`, or holding any control byte, records nothing (GLM r14 C1);
        - nothing about the value is written to the terminal before the answer; after a match the record line holds
          the value and the targets; after a mismatch the file's value never appears (MiMo r14 C-2);
        - a target key path holding LF or ESC prints as one escaped line (MiMo r14 I-2);
        - a cancel and every refusal exit 1; a vault with unfingerprinted records refuses (GLM r14 M4, M10);
        - a Helm template or another file extract doesn't read: refused;
        - two concurrent `rule add`s on one location: one `id`; a drawn `id` equal to an existing one is drawn again
          (a seam for the random source; GLM r14 M6);
        - `echo y | sudo …`, `printf '<value>\n' | sudo …` and a closed stdin: nothing written, because every answer
          comes from the terminal;
        - refused at a location extract wouldn't suggest, with the cause, the vault's included: a value equal to a
          stored secret, one containing a stored value, an F hit, a key holding a stored value;
        - refused before any open: a FIFO (no hang), a device, a folder (the `fstatat` check; MiMo r14 M-4);
        - refused: a path that isn't its own real path, a symbolic link, a hard-linked or
          oversized file, another user's file, an `exclude_paths` match, a value `ValidateValue` refuses (MiMo r15
          M-2, GLM r15 M-2);
        - a parent folder swapped for a link after parsing: refused by the descriptor's real path;
        - prints the value on the terminal only, in the record line after the write, never on stdout or stderr; the
          typed value isn't echoed;
        - a typed value that differs (a value planted before the read): refused, nothing written, no hint of the
          difference; an NFC-equivalent spelling: accepted (restored, MiMo r15 M-3);
        - the prompt and the mismatch text tell the operator to type from memory, not from the file (GLM r15 M-8);
        - over a pty: started in the background, refused before the prompt with the foreground text; the foreground
          group changed after the read: refused; SIGTSTP then SIGCONT during the read: the read ends at the resume
          with the stopped outcome, no `ResumedText`, refused with the take-over text (GLM r15 I-1, GLM r16 M-2,
          M-10);
        - the editor-terminal and multiplexer checks with `env_reset` and `use_pty`: `TERM_PROGRAM=vscode` only in
          the operator shell's environment, an ancestor of sudo: refused; an unreadable `environ`: refused (MiMo r16
          I-2, GLM r16 M-3);
        - a location holding a marker: refused with the take-back text; `rule move` with no old entry: refused before
          the prompt (GLM r16 M-1);
        - no target: the record line's "beside no secret yet" (GLM r16 M-6);
        - `TERM_PROGRAM=vscode` and `TERMINAL_EMULATOR=JetBrains-JediTerm`, own or session leader's: refused (GLM r15
          M-12);
        - the file read once: a test reader that fails on a second read; a value changed after the read is recorded
          as read, so the run gives `value-changed`;
        - the rules file holds the `id` and `value_mac`, never the value or its unkeyed SHA-256 (I4 extended to the
          rules file); the MAC differs under another vault key;
        - added again: the same value writes nothing and prints a note; a new value replaces `value_mac` and keeps
          `id`;
      - `rule move attach-setting`: asks for the value as `rule add` does, so `echo … | sudo … rule move` writes
        nothing (MiMo r14 I-1); `id` and label kept; refused when the typed value or the MAC doesn't match, when the
        old location has no entry or the new one has, and `rule move L L`; the old entry read under the lock; the next
        run attaches beside the moved file (GLM r15 M-4);
      - a re-keyed vault: every entry `value-changed`; adding each location again keeps the `id` and attaches
        (MiMo r14 I-3);
      - a dry run never checks the MAC: a wrong value at a ruled location still reads `would attach (if the value is
        the one typed at rule add)` (GLM r14 I3);
      - a clone moved, as one ordered scenario (GLM r16 I-2):
        1. before any run at the new path: `rule move` keeps the label and the next run attaches; or `rule add` plus
           `tswap field set NAME FIELD=<value> --by extract:<new id>` before the next run, which then attaches;
        2. after a run stored it there: `rule add` and `rule move` refuse with the marker text; take-back first, then
           either of step 1's two;
        3. `rule add` without the handover: the next run gives `field-kept` once and converts the value once; later
           runs find a marker;
        4. `field set` before the take-back: refused by `FieldSecretCheck`; `tswap field unset` instead of the
           handover: the delete marker is kept, so `field-kept` as in 3;
      - T72b without `--dry-run`: refused; T72b's dry run at a ruled location: `would attach (if …)` beside "would be
        stored", never `attached` (MiMo r16 I-1);
      - a hook-word URL (`https://example.com/api/my-trigger`) under a setting key: never suggested, never `would
        attach` (MiMo r15 I-2);
      - the macOS rule line text (GLM r15 M-11);
      - an entry made under one vault, run with another: `value-changed`;
      - `attach-refused: never-suggest` names `rule remove`;
      - `value-changed`:
        - a typed value attached, then a different value at the location: stored with a marker, suggested again,
          the field unchanged;
        - a different value beside a **new** target, or in a copy of the work tree: never attached;
        - a value swapped in between `rule add` and the run: `value-changed`;
      - the steady state: the typed value stays in the file and attached over several runs, never stored;
      - a dropped attachment (`field-kept`, a collision, a `field-skipped-*`): converted, never left in place;
      - "Taking a stored value back": consumers checked, get, put back, delete, `rule add` with the typed value, run.
        The field ends with the entry's label;
    - for operator-attached values:
      - the stem rule and attach-to-all;
      - a marker beside it, including `NAME:previous`, a deleted and a burned secret;
      - ownership as stated once: this label set, another label or a delete marker kept, none written first-come;
      - the label is `extract:<id>`, survives a re-add and `rule move`, and passes `FieldWhoSource.ValidateBy`;
      - `tr-TR` names;
      - the trial write: each own check's code, the cap drop order, the record's own edits left alone, and no
        exception message printed;
    - the rule line's quoting, the "no rule can be printed" text, Windows;
    - no value appears in "possibly settings" or `possiblySettings`;
  - placeholders:
    - `${NAME}`, `${{ secrets.X }}`, `{{ .Values.x }}` and `vault:x` silence K, Kubernetes and entropy;
    - `${{ 'hunter2' }}`, `${{ secrets.X || 'p4ss' }}`, `{{ "hunter2" }}` and `prefix-${{ secrets.X }}` under a K key
      are converted;
    - a K row for each, `.github/workflows` style;
    - `${PASSWORD:-hunter2}` under a K key is converted;
    - a high-entropy payload inside a malformed placeholder stays suspicious.

Invariants, for every generated file and every detected value:

- **I1:** the value is converted, or left in place with exactly one table reason.
- **I2:** restoring the spans and removing the markers gives the original bytes.
- **I3:** filling with the new engine and re-parsing gives the original scalars: value, style, tag, anchor, and for
  `plain` the type under both schemas.
- **I4:** no form of any value, attached setting values included, appears in stdout, stderr or `--json`. This is
  asserted with the fingerprint matcher over the captured output, in every `VariantKind` and in the JSON and YAML
  escapings. No rule name appears, except `capability-url`.
- **I5:** a left-in-place value is in the vault (or is `not-storable`), and its span is unchanged.
- **I6:** the exit code follows the counts.
- **I7:** no raw redacted key segment appears in the output, a name or `consumers`.
- **I8:** every K hit, setting key or not, is stored with a marker unless an applied `attach_settings` entry attaches
  it past every never-suggest check; no field is written any other way; and no suggested value meets a never-suggest
  cause.

Per-shape counters have floors: each shape is converted or left in place at least N times, and each reason is hit at
least once. A counter at zero fails.

**Other tests:**

- **The same invariant for JSON (B4):** escapes, nesting, arrays, JSONC comments and trailing commas, BOM, CRLF,
  numbers, and lone surrogates (`not-storable`).
- **Old-version refusal (T73), frozen behaviour, not only the regexes** (MiMo r2 F6). The test project carries a
  frozen copy of v0.3.3's `Apply.ApplySecretsReporting` decision path (`TswapCore/Apply.cs` at tag v0.3.3, the marker
  parse through the "already populated" branch, `:58-162`), renamed into the test namespace. Over every word, every
  combination extract can write, and both JSON marker forms, it asserts:
  - the outcome (refused with `Unknown marker`, filled, or skipped as "already populated");
  - the order: the marker check runs before the populated check.

  The golden table is recorded once by running the released v0.3.3 binary over the same inputs, and pinned beside
  the copy. The copy is self-contained and **exempt from every later refactoring or style clean-up**: its only job is
  to stay v0.3.3 (MiMo r3, GLM r3 M11). The frozen path also runs over every file the generated extract tests write,
  so "every combination extract can write" can't drift. Today's engine still handles every wordless marker file in
  the existing `apply` tests, so no existing assertion changes.
- **`plain-type` (T73):**
  - the resolvers against the YAML 1.2.2 and 1.1 spec examples and the extra values above;
  - each write path's rule, `rotate <name> [len]` and the omitted length included;
  - the fill's refusals, which are illustrative, the re-parse being the backstop: ` #`, `: `, a leading `&`, `*`,
    `!`, `-`, `?`, `@`, `%`, `` ` ``, `|`, `>`, `"`, `'`, `,`, `[`, `]`, `{` or `}`, a line break, different text, a
    type change between schemas, and a leading-zero integer;
  - `rotate`'s range refusals, which never print a length.
- **Detection (T72b):**
  - key names (take T45's `RedactTests` rows), shapes and exclusions, `existingSecret` included;
  - entropy on fixed strings, with digests under digest keys quiet and a 32-hex value under a plain key not quiet;
  - each rule file's validation, a case per malformed entry;
  - the operator rules file's checks on the resolved path: a `/private/etc`-style link passes; a writable parent, a
    mode-0600 file and an unreadable parent are each ignored with the warning, exit 2 and
    `operatorRules: "ignored"`. It is also read as a non-root uid;
  - `rule add|remove`: idempotent, validate first, refuse an untrusted `/etc/tswap` or lock file. Every command but
    `rule add|move attach-setting` leaves the invoking user's folder untouched (run as root with `SUDO_USER` set:
    nothing under that folder changes). After `rule add|move attach-setting`, nothing under it is new except the
    legacy `tswap-poc` → `tswap` rename that `CliEnvironment.ResolveConfigDir` does for every sudo command
    (`CliEnvironment.cs:316-322`, keeping ownership), nothing is root-owned, every file's content is unchanged, and
    the vault open did no upgrade or reindex write (MiMo r14 M-3, GLM r14 M3, MiMo r16 M-2);
  - **R5, through the `NamespaceProbe` seam and a file-access seam that records every path opened:**
    - user inode `0xEFFFFFFD` and mount inode `0xEFFFFFF8`, both `NS_GET_NSTYPE` right: the rules file is opened,
      checked and applied;
    - each not-proved outcome:
      - user inode `0xF0000001`;
      - user inode `0xEFFFFFFD` with mount inode `0xF0000002` (a pre-6.17 kernel, a container or a setuid launcher),
        or an error from the mount query;
      - `ENOTTY`, `ENOSYS`, `EOPNOTSUPP`, `EACCES`, `EPERM`, `EINVAL`, `ESRCH`;
      - a failed `fstat` or `fstatfs`;
      - a wrong magic;
      - a wrong `NS_GET_NSTYPE`.

      For each, assert:
      - the built-in rules plus the repository's `key_words` only (an operator prefix and an operator exclusion in
        the seam's file have no effect);
      - the warning, its reason and the repeated last line;
      - `operatorRules: "unverified"` with that reason;
      - exit at least 2;
      - **the rules file's path is never opened**.
    - each reason follows its outcome: `ENOTTY` and `ENOSYS` the kernel reason; a foreign user inode the
      user-namespace reason; a proved user namespace with a foreign mount inode the combined mount reason; everything
      else, `EOPNOTSUPP` included, the catch-all;
    - `extract rule add|remove|list` refuse under a user-namespace failure, and run with a proved user namespace
      whatever the mount result, printing the mount warning when it fails;
    - on macOS (the seam's platform) the rules file is applied on the file checks alone; on Windows it is
      `unsupported`;
    - after the vault is unlocked, the process is non-dumpable; before, it isn't (the agent unlock still works);
    - a privileged `extract` is refused before any R5 output.
  - **The real probe's success path** (GLM r5 I4). An opt-in Linux CI test runs the real binary on a host (not in a
    container) with Linux 6.17 or later, the only kernels where both proofs can pass (GLM r6 M12). The opt-in job
    **fails** on a skip, so an old runner can't keep it green; the docs say operator rules need Linux 6.17 or later
    (GLM r7 M2). With the `Location` seam pointing at a temporary root-owned rules file, it
    asserts `operatorRules: "applied"` and that an operator rule takes effect. It skips loudly on older kernels or in
    a container. Without it, a wrong hand-copied ioctl number would make every host unverified with CI green.
  - **Adversarial, opt-in, on Linux CI** (MiMo r4 N8, GLM r4 M2). Each run has a non-zero euid inside the namespace.
    extract asserts the unverified warning, built-ins only and exit at least 2; `extract rule list` asserts R5's
    refusal (which comes before the privilege check):
    - `unshare -U` with no map;
    - `unshare -Ur`, then a child at a non-zero mapped uid;
    - a tmpfs over `/proc` holding a fake `self/uid_map` of `0 0 4294967295`;
    - a bind of a regular file over `/proc/<pid>/uid_map`;
    - a bind of another of the user's own initial-namespace processes' `/proc/<pid>/ns/user` and `uid_map` over the
      process's own.

    In each, a forged rules file planted in the namespace has no effect.
    - **No path access:** both the file-access seam and `strace -f -e trace=%file,openat2,name_to_handle_at` show no
      access to `/etc/tswap` (GLM r5 minor 8, MiMo r6 M8).
    - **Root-made namespaces:** a real root-made mount namespace (`sudo unshare -m`, then extract as the user inside
      it, with a root-owned forged rules file and with none) is unverified on every kernel. On 6.17 or later the mount
      proof fails; before 6.17 the mount proof can't pass at all.
  - **Rules file:** a second hard link no longer makes it "ignored".
- **An oracle test (T72b):** two runs that differ only in an operator prefix give the same output wherever K
  already matched, and no output names the rule except `capability-url`.
- **Failure paths:**
  - malformed YAML and JSON with an evil value at the error position: no value in the output, and the file is not
    read;
  - the depth cap;
  - a forced verification failure: exit 1, nothing written;
  - a forced failure after the first file write: exit 3, the rest `write-failed`;
  - the same file given twice, and a folder plus a file in it: planned once;
  - a file changed during the run;
  - a failed rename after the vault write, then a rerun;
  - a vault write that fails part-way, then a rerun.
- Test vaults only (`TSWAP_TEST_KEY`), no real clock, no sleeps, no value in an assertion message.

## Deferred: automatic attach

Owner decision, 2026-12-05: #171 v1 attaches nothing automatically. Automatic attach, where a setting beside a secret
becomes a field without an operator rule, needs its own design: issue #513. Its input is the work and review of
rounds 7 to 9, kept here as a record. That includes the uncertain band (4ea7c90): values that failed only on shape,
stored and listed with a cause code (MiMo r10 M1).

**The idea.** Attach a value only when its shape cannot carry a secret. Under a K-word setting key, attaching also
switches the K signal off.

**Findings that shaped it,** each a way a secret reached a visible field:

- **Round 7** (MiMo F1-F5, GLM I1-I6): K-signalled secrets hidden or leaked under setting keys; labels over the cap;
  field caps; precedence with exclusions; the assignment rule.
- **Round 8** (MiMo C1-C4, GLM C1, I1-I4):
  - short and letter-only path tokens, host-label tokens, the URL host never checked;
  - a PIN under a K-word setting key;
  - literals inside `${{ … }}`;
  - label uniqueness, the trial pre-check, one ownership rule.
- **Round 9** (MiMo C1-C4, I1-I5; GLM C1, I1-I5):
  - dot segments hidden by `Uri.AbsolutePath`;
  - the bare host shape (no label count, no capability list);
  - morphological capability words (`webhooks_url`, `shared_url`);
  - numbers under K-word keys the PIN guard didn't name;
  - the residual wider than stated (digit parts accumulating, versions, `oauth2`, any 32-letter string);
  - empty labels and trailing dots;
  - the drop loop's causes;
  - ownership timing.

**The residual the owner accepted for it** (77da492). A credential made only of word-shaped parts, on a host not on the
capability-host list, with no hook segment and no capability word in its key, would attach: a self-hosted ntfy topic
under `alerts_url`, a random letter string such as `https://x.example/xkqwpzmn`, or a generated-word tunnel host
under `endpoint`. The stricter alternative was a closed list of path words. A follow-up design starts from both, and
from the v1 suggestion data (which suggestions operators actually accept).

## Left to the builder

- The text of each message beyond those fixed here and in the briefs: British English, no value, names and paths
  terminal-safe.
- The span model's internal shape, shared by extract and the fill engine (T72 and T73 agree on it).
- The N in the counter floors, and the corpus sizes.
- The order of output within a file: file order is required; ties are the builder's.
- The docs task: docs/commands.md's `extract` section, `check --plaintext`, the `plain-type` field row, the marker
  vocabulary.

## Amendment history

- **2026-12-25, SecretLocator stage B (#580): the frozen copy is deleted.** The differential compared every cut of stage
  B with it and found no changed outcome. The generator, metamorphic, property and decider checks stay. The facts table
  names the moved members (`SettingValues.IsSetting`, `ExtractScan.CheckEnvNames`). No outcome changes.
- **2026-12-24, brief B6d (#580): a short inner value doesn't hide an ordinary key name; the re-freeze.** The owner's
  decision of 2026-12-23: an embedded block's inner value shorter than 8 characters or all digits (once unwrapped) is
  still redacted wherever it appears, except in an ordinary key name (`docs/commands.md`). Item 3 made the
  differential's frozen copy (`TswapTests/Extract/Harness/Frozen/`) again from item 1 (`1059f420`); the SecretLocator
  plan names that base. No decision table row changes.
- **2026-12-23, brief B6c (#580), item 6: the re-freeze.** The differential's frozen copy
  (`TswapTests/Extract/Harness/Frozen/`) was made again from B6c's item 5 (`490cedb0`), and again from its final-review fix commit (`7aef586a`), with `DecisionTable.cs` as a
  ninth frozen file, so stage B compares against the decided behaviour; the SecretLocator plan
  (`docs/design/2026-12-secretlocator-plan.md`) now says B6c re-froze the copy rather than deleting it, and that stage
  B's first brief re-freezes only if an extract change landed since. No outcome changes.
- **2026-12-23, brief B6c (#580): the owner's decisions on extract's quirks.**
  - Under `## Detection`, "The decision table": `override.keep` no longer notes `totp.secret_size: 32` (a count under a
    PIN word is silenced by `override.silence.count`); `override.reference` and the six silencers name the owner's
    decisions (rows 13 and 14) instead of `quirk`; the `EmbeddedConfig.ValueCounts` paragraph says a later brief
    decides it.
- **2026-12-22, brief B6b-3 (#580): extract's run-level passes as table re-lookups; `-v` names the row.**
  - Under `## Detection`, "The decision table": the cell table, the override table in order (with the run facts'
    rows `override.env-name`, `override.chosen`, `override.chosen-suggestion` and `override.revived`), the scalar and
    run facts, and the pass and judge ids `-v` names; the chosen cells are converted in every row (B5d decision 4);
    `EmbeddedConfig.ValueCounts` named as a quirk. A test compares the section with the code.
- **2026-12-13, brief B5b (#557): extract's first report on real configs is low-noise.**
  - Item 1: settings are suggested and not stored (`ItemAction.Setting`, the fixed-point demotion, `elsewhere` beats a
    setting, the report lines); attach candidates keep the stored rule too (ruled by the orchestrator, 2026-12-13).
  - Item 2: references to Secrets and their keys are not stored (the strong and weak reference suffixes,
    `IsReferenceShaped`); `method`, `scheme`, `provider` and `prefix` are built-in last words; the `kubernetes-type`
    setting shape under `type` and `kind` keys.
  - Item 3: rule C's fallback looks at the last key's words (`FallbackWords`), and at a generic last key
    (`GenericLastWords`) under a capability-word key with no K hit; the residual is stated.
  - Item 4: label entries and qualified annotation entries get neither K nor rule C's fallback.
  - Item 5: placeholders, configuration words and counts are K-only silencers.
  - Item 6: `key data` is a built-in K pair, and V has a base64 PEM view for value scalars.
  - Item 7: no change to `elsewhere`; a test pins that common words no longer cascade (item 2's reference rule).
  - Item 8: an own-line PEM private-key header in a YAML comment is suspicious only with a body line in its block.
  - Item 9: the in-suite chart corpus (`ChartShapesTests`) is green: five converted, three settings suggested, nothing
    else, exit 0.

- **2026-12-05, review round 16** (MiMo: 0 Critical, 2 Important, 4 Minor; GLM: 0 Critical, 2 Important, 12 Minor).
  - **SIGTSTP left alone** (GLM I-1): `ControllingTerminal.cs:160-167` and .NET's `pal_signal.c` rule out a SIGTSTP
    handler. Bracketed paste goes off in the SIGCONT handler, the read is abandoned at the resume, and B3 adds a mode
    of the `ControllingTerminal` read with a third outcome, stopped, since `null` already means a cancel. The two
    mode sequences are written raw.
  - **The move scenario as one ordered test** (GLM I-2), matching the body.
  - **T72b stated once** (MiMo I-1): every T72b run is a dry run; there is no T72b real run that stores.
  - **The editor-terminal check reads the process chains** (MiMo I-2, GLM M-3): `env_reset` and `use_pty` empty the
    two places round 15 read; the operator's shell, an ancestor of sudo, still has the variables. An unreadable
    `environ` refuses; editors without those markers are listed under "can't detect".
  - **Minors:** guess counts from the shapes (MiMo M-1, GLM M-7); the `tswap-poc` exception inside the invariant
    (MiMo M-2); the shapes' claim about rule C scoped, and the dry run's conditions include the target (MiMo M-3);
    the XNU citation (MiMo M-4, GLM M-12); a marker location's own refusal and `rule move`'s early lookup (GLM M-1);
    the foreground check before the prompt with its own text (GLM M-2); the rule line's order and `ruleNote` (GLM
    M-4); the dry run's items (GLM M-5); "beside no secret yet" (GLM M-6); the threat-model summary names the
    from-memory condition (GLM M-8); the B3 row and the cost of v1 (GLM M-9); SIGQUIT and the deterministic stop in
    the tests (GLM M-10); the R5 warning text before the exception (GLM M-11); "taking the terminal's foreground",
    keyboard remapping, and what the before-check buys against a cached sudo timestamp (GLM M-12 and notes); the
    environment read is never printed or kept (GLM checklist 5).
  - **Rejected:** none.
- **2026-12-05, review round 15** (MiMo: 0 Critical, 2 Important, 8 Minor; GLM: 0 Critical, 1 Important, 12 Minor).
  - **The owner's condition widened** (GLM I-1): no agent types into, pastes into, or reads the terminal, screen or
    keyboard. New residuals: synthetic keyboard input through the display server (XTest, `xdotool`, `uinput`, a
    compositor's virtual keyboard or remote desktop, accessibility APIs) and foreground theft with `tcsetpgrp`; an
    operator who takes the value from the file (MiMo M-5). New checks: `tcgetpgrp == getpgrp()` before and after the
    read, and a stop or SIGCONT during it refuses without re-prompting.
  - **The move remedy, in order** (MiMo I-1): after a run stored the value, take it back first, then `rule move` or
    `rule add` with the `field set --by` handover before the next run; "converted on every run" corrected to once.
  - **One vault-free list** (MiMo I-2): stated once under "The never-suggest causes", a C hit included; the dry run
    refers to it; the `url` shape uses rule C's per-word hook test.
  - **Minors:** the R5 mount warning, the consequences line, the exit-code table and the T72b row name the
    `attach-setting` exception (MiMo M-1, GLM M-1); `ValidateValue` in the test row (MiMo M-2, GLM M-2); the NFC row
    restored (MiMo M-3); T72b never reports `attached` (MiMo M-4); the guarantee no longer circular, the `field set`
    argv note, the label is a claim (MiMo M-6); report paths through `TerminalSafeLine` (MiMo M-7); the record line's
    targets defined and redacted (MiMo M-8, GLM M-5); paste off in the signal handlers and on SIGTSTP (GLM M-3);
    `rule move` under the lock, `rule move L L` refused (GLM M-4); "shows" wording (GLM M-6); the terminal opened
    before the checks that use it (GLM M-7); the prompt and mismatch text say to type from memory, and "stops" became
    "detects" (GLM M-8); terminals without bracketed paste (GLM M-9); guesses per shape (GLM M-10); the macOS rule
    line (GLM M-11); VS Code and JetBrains terminals refused, and typing a long `url` listed as a cost (GLM M-12);
    `Program.cs:26` and `ttioctl` (GLM); the `tswap-poc` rename in the user-folder row (MiMo checklist 1).
  - **T72b and B3:** T72b takes the vault-free list, the `url` shape wording, `TerminalSafeLine` in the report, the
    macOS rule line and "never `attached`"; B3 takes the foreground, editor-terminal, signal and lock rules.
- **2026-12-05, review round 14 and owner decision** (MiMo: 2 Critical, 3 Important, 11 Minor; GLM: 1 Critical, 3
  Important, 10 Minor). Both reviewers judged the MAC design sound.
  - **Owner decision:** `rule add|move attach-setting` must run in a terminal no agent drives, a stated condition in
    "So the rules guarantee is conditional", beside `ptrace_scope` at least 1. Restricting agent actions is outside
    tswap's scope (keeping values out of sight), so residuals under the condition are documented, not graded
    Critical. The condition lists what tswap checks and what it can't detect.
  - **Ask first, show after** (MiMo C-2): the operator types the value they expect before anything about it is shown;
    the value is printed for the record only after the match and the write. "What it can't stop" now says the typed
    expectation stops a replacement before the read and the MAC after it.
  - **Paste refused** (GLM C1): bracketed paste is switched on around the read and an answer with paste markers or
    any control byte refuses; the prompt says to type by hand; a paste is the agent typing.
  - **Typing into the terminal** (MiMo C-1, GLM I1): `rule add|move attach-setting` refuse on macOS, where `TIOCSTI`
    can't be turned off; Linux keeps the `legacy_tiocsti` check; a detected multiplexer refuses (environment of the
    process and the session leader, and the process ancestry). The sudo-prompt analogy is withdrawn.
  - **`rule move` asks for the value too** (MiMo I-1, GLM M8), so no pipeline can re-point an entry.
  - **Escaping** (MiMo I-2, GLM M10): every terminal line through `TerminalSafeLine`; paths outside printable ASCII
    can't have an entry.
  - **Re-key and two vaults** (MiMo I-3, GLM M10): stated, with re-adding as the remedy, and the `value-changed`
    text says so.
  - **The move remedy** (GLM I2): `field unset` leaves a delete marker that ownership keeps, so the remedy is `rule
    move`, or `field set … --by extract:<new id>`.
  - **The online guess** (GLM I3): the dry run never checks the MAC, so each guess costs a real run that stores it;
    the residual is restated.
  - **Minors:** the MAC's framing and why the location isn't in it (MiMo M-1); test rows for the untouched user folder
    (MiMo M-3, GLM M3); `fstatat` before opening, `O_NOCTTY | O_CLOEXEC` (MiMo M-4); case-insensitive folders (MiMo
    M-5); the zeroing claim narrowed (MiMo M-6); dry-run wording (MiMo M-7); the vault-side rejection led by the
    two-stores reason, and "follows the same principle" (MiMo M-9, GLM M9); "for a C hit" (MiMo M-10); "no process
    but root" (MiMo M-11); `rule move` in every enumeration (GLM M1); T72b's list (GLM M2); `ValidateValue` and
    unfingerprinted vaults (GLM M4); `SudoEscalated` required (GLM M5); the `id` under the lock (GLM M6); both R5
    proofs and the sysctl cost (GLM M7); stale `elsewhere` and "confirmed" wording (GLM M9); cancel exit code,
    unreadable file types, `capture-pane` in the condition (GLM M10).
  - **Rejected with evidence:** MiMo M-8 (lost length cap): the grammar still caps the printed form at 512 characters,
    and `AttachEntry.Parse` is that grammar's parser.
  - **T72b and B3:** T72b's list names only `rule remove attach-setting` and the dry run's no-MAC wording; B3 takes
    round 14's `rule add|move` rules.
- **2026-12-05, review round 13** (MiMo: 1 Critical, 5 Important, 7 Minor; GLM: 2 Important, 12 Minor). The
  coordinator's calls, all toward fail-closed:
  - **The operator types the value** (MiMo C1-a, C1-b; GLM I2). A same-user process can redraw the operator's
    terminal, so a shown value proves nothing. `rule add attach-setting` reads every answer from the controlling
    terminal, never stdin, shows the value as a convenience, and takes the value typed with the echo off; it records
    only when that equals the file's value (after NFC), from the one read. On Linux it refuses unless
    `legacy_tiocsti` is `0`. The terminal is one of the stated conditions of the rules guarantee; "a script can't add
    an entry blind" is restated as "an unattended run can't", with wrappers acting as the operator.
  - **No guessable hash** (MiMo F-2/H-1, GLM I1). `value_sha256` is replaced by `value_mac`, an HMAC under `K_attach`,
    derived from the vault key. A root-only key was rejected: extract runs as the vault user and couldn't verify it.
    Vault-side storage was rejected: a root command would write the user's vault. From the rules file an agent learns
    only that an entry exists at a location. `rule add` now opens the vault read-only and runs every never-suggest
    cause, F and `FieldSecretCheck` included, so a stored secret never gets an entry. The online, destructive guess is
    the stated residual.
  - **A stable label** (MiMo F-4/H-3, GLM M8). Entries carry a random `id`; the label is `extract:<id>`. `rule move
    attach-setting` keeps it across a move or rename, and "After a move or rename" states what happens without it
    and the `tswap field unset` remedy.
  - **One definition of a valid entry** (MiMo H-2, GLM M1, M7): the validation bullet defers to `AttachEntry.Parse`,
    which reads the whole entry; a duplicate location or `id` and an empty key are malformed.
  - **The value and the read** (MiMo H-4, M-3, M-7; GLM M6): the MAC is over the NFC value from the one read, at
    `rule add` and at fill time; the field is set to the file's value in NFC; the read takes a regular file only,
    checks the descriptor's real path and applies extract's input checks; the display goes through `TerminalSafe`.
  - **Re-adding** (MiMo M-2, GLM M1): the full flow again, `id` kept, a note when nothing changes.
  - **Rejected with reason:** the take-back reorder (MiMo M-4, GLM M9). `rule add` now refuses a value `S` holds, so
    `S` is deleted first; nothing is lost if `rule add` then refuses, since the value is in the file. GLM M9's other
    point, that deleting `S` breaks other markers, is adopted as a first step. GLM M10's `(y/N)` is superseded by the
    typed value; its targets-in-the-prompt suggestion is adopted.
  - **Minors:**
    - MiMo M-1: the C fallback and entropy get their own columns and a no-exclusion row; the fallback's silencers are
      stated once, in the table;
    - GLM M2: suspicious is the compound rule's outcome, so an entropy hit under an excluded K key is `?`;
    - GLM M3: `elsewhere` comes after the plan and replaces only suspicious or silent outcomes, since converting takes
      the value out of the file;
    - GLM M4: `items[]` and `notes[]` list `document` and `duplicate`;
    - GLM M5, MiMo M-6: bare-host candidates are every match of one regular expression, with the Unicode full stops
      read as `.`; a URL's host loses every trailing dot;
    - MiMo M-5: the rule line's absolute path is listed as a cost;
    - GLM M1: the non-goal, the "nothing else" and "not secret" sentences, and idempotence updated;
    - GLM M11, M12: test rows; the terminal display listed as a disclosure.
  - **T72b and B3:** `rule add|move attach-setting` move to B3, which has the vault; T72b keeps the entry schema, the
    parser, `rule remove attach-setting`, and the table and bare-host changes.
- **2026-12-05, review round 12 and owner decision** (GLM: 1 Critical, 4 Important, 12 Minor; MiMo: 1 Critical, 7
  Important, 8 Minor). The owner chose to **keep** operator attach rules in v1 and fix them; dropping them was offered
  and declined.
  - **An entry binds a confirmed value** (GLM C1, MiMo F-E).
    - `rule add attach-setting` needs a terminal. It reads the location, shows the value on `/dev/tty` only, asks
      `y/N`, and records the value's SHA-256 in the entry.
    - At fill time only that value attaches, beside any target, in any run; anything else is `value-changed`.
    - The review-to-run window is closed, and the steady state keeps the entry.
  - **The label** hashes the entry's canonical location (GLM C1, M2).
  - **Identity** (MiMo F-D, GLM I4): the file's canonical absolute real path replaces `<repo>`, with its costs
    stated.
  - **One parser** for every use, with `@<document>` mandatory and the form fully validated (MiMo F-A, F-B, F-C,
    F-C2; GLM M1, M12).
  - **No raw key in suggestions** (MiMo F-1): a redacted segment anywhere in the key path is a never-suggest cause,
    and `keyPath` is redacted first.
  - **Rule C under exclusions,** stated once: two C columns, `elsewhere` first in the compound rule, the fallback's
    remedy (GLM I1, MiMo F-2).
  - **Bare-host candidates** are maximal label runs (MiMo F-G, GLM M11).
  - **"Taking it back"** without `field adopt` or `@fields.json` (GLM I3, M7; MiMo F-M). MiMo F-L is rejected: sudo
    vault commands write as the folder's owner, and the privilege rule concerns extract.
  - **Minors:**
    - MiMo F-F, GLM M8: the hash and equality disclosure;
    - MiMo F-H, GLM M6: suspicious defined in full;
    - MiMo F-I, GLM M9: ownership once;
    - MiMo F-J, F-K; GLM M3, M4, M5, M10: notes carry the document, stale text, costs;
    - property-test rows.
- **2026-12-05, review round 11** (MiMo: 1 Critical, 1 Important, 12 Minor; GLM: 2 Important, 14 Minor).
  - **The entry grammar is injective** (MiMo C1, GLM I2):
    - `<repo>/<path>#<key path>@<document>[~<n>]`;
    - `@<document>` always written, `@` escaped in keys, `~1` invalid, no `#` in the path, the repo named;
    - an injectivity argument and a property test;
    - `document` and `duplicate` in `items` and `possiblySettings`.
  - **Entry lifetime** (GLM I2): an entry attaches only the value present at its first real run; a later value is
    `value-changed`.
  - **Trigger 3** (GLM I1): it now acts on URLs, bare listed hosts and host-looking tokens. Other strings under a
    capability-word key path are reported `?`.
  - **The compound rule** is stated once and matches both tables (MiMo I1).
  - **Minors:**
    - MiMo M2-M13: the value-property wording, the sample counts, hook stems on any word, the bare-host boundaries,
      redacted segments, the `key` rule once, `attach-refused` reasons in order, the wider assignment edges,
      `elsewhere` dropped as a never-suggest cause, the history range, Kubernetes in the residual and C in the stored
      kinds, the `unsupported` reason; the `@fields.json` mode and the `field adopt` path; the exit code for two runs;
    - GLM minors 1-14: the sample; C stored; taking it back in order; the real-run heading; `consumers-skipped`;
      hook stems; host canonicalisation; the costs of triggers 1-3; operator-excluded trigger 1 and 2 hits reported;
      `auth` wording; `elsewhere`; the compound rule inside a row; the grammar gaps; the stale pointer and the `$NAME`
      record.
  - **Correction to the round 10 entry below:** GLM r10 M14 was not adopted, so that entry's "M4-M17" means M4-M13
    and M15-M17. A bare `$NAME` is not a reference; under a K key it is an ordinary value, so it is converted.
- **2026-12-05, review round 10** (MiMo: 6 Important, 9 Minor; GLM: 10 Important, 17 Minor; no Critical).
  - **Rule C, stated in full under Detection** (MiMo I2-I4, GLM I4-I6, I10):
    - its lists, which carry weight, moved there;
    - substring search, bare listed hosts, the host taken from the text, hook stems;
    - silenced only by the operator's exclusions and `elsewhere`, with a C column in the precedence table;
    - the "most plaintext removed wins" rule;
    - its cost and its residual;
    - comments.
  - **`capability-url`:** the one named cause, with its reason and `items.cause` (MiMo I1, GLM I7).
  - **The operator rule** (MiMo I5, GLM I1-I3):
    - the operator is the check, the residual for rule-attached values;
    - when an entry acts, `attach-refused` reasons, one target rule;
    - the grammar naming one location (key escaping, `~<n>`), restored guarantees, the dry run's vault-free
      conditions.
  - **Restored definitions:** `notes`, `attached` and `would-attach` (MiMo I6, GLM M3).
  - **Detection, fail-closed:**
    - `NAME` pinned (GLM I8);
    - `Authorization` (the HTTP header name) and the code pairs as K words (GLM I9, MiMo M6);
    - `auth` as a whole word (MiMo M2).
  - **Minors:**
    - MiMo M1, M3-M5, M7-M9;
    - GLM M1, M2, M4-M17: #513 cited; the stale sample replaced; `field set` from a file and the delete-first step;
      concurrency stated; "never removes a field" and the cost restored; rule lines where rules don't apply; non-K
      setting keys in "T72b loses"; host white space.
  - **Not adopted:**
    - GLM M14's `$NAME` as a reference. It stays a value under a K key, which is converted (fail-closed), and is
      covered by the closed reference grammar (corrected in round 11).
- **2026-12-05, capability URLs stored** (controller, following the owner's 2026-12-04 principle: "leaving secrets in
  place will burn them"; "where we can fix these things with metadata we should"). A new detection rule C:
  - **What it covers:** a URL on the capability-host list, with a hook-word segment, or under a key path with a
    capability word.
  - **What it does:** the URL is stored with a marker under any key, reported with the cause `capability-url`, and
    never suggested.
  - **What still wins:** exclusions and `elsewhere`, as for K.
  - **What it replaces:** round 9's `suspicious` (exit 2, not stored) for these URLs.
- **2026-12-05, owner decision after review round 9: v1 is suggest-only** (MiMo: 4 Critical, 5 Important, 6 Minor;
  GLM: 1 Critical, 5 Important, 12 Minor).
  - **The decision:** #171 v1 attaches nothing automatically. Every K hit is stored with a marker. Setting-shaped
    values under setting keys are listed as "possibly settings" with an `attach-setting` rule line. Only an applied
    operator rule attaches, and only past every never-suggest check, `FieldSecretCheck` included.
  - **What moved:** automatic attach, the uncertain band (4ea7c90) and the accepted residual (77da492) go to
    "Deferred: automatic attach". The shape rules now carry no security weight.
  - **Round 9's shape findings,** now suggestion quality:
    - MiMo C1, GLM I1: path segments as written, dot segments refused;
    - MiMo C2, GLM C1: the bare host parsed and two labels;
    - MiMo C3, GLM minor 8: stem capability words;
    - MiMo C4: numbers of at most 5 digits;
    - MiMo I1: hook words in the path only;
    - MiMo I2, GLM minor 3: the residual, moved to the deferred section;
    - MiMo I3, GLM minor 2 and 4: `Uri.Host`, trailing dot, empty segments, IPv6, IDN;
    - GLM minors 1, 5, 6, 12: white space at the ends, typed booleans, the time words, `auth0`.
  - **Round 9's detection findings, fixed in v1:**
    - GLM I2: the OTP words are K words;
    - GLM I3: `key` (20 or more characters), separators and more names in the assignment rule;
    - GLM I4: capability URLs are stored under any key (rule C, superseding this entry's `suspicious`; see the next
      entry);
    - GLM I5: capability words over the key path.
  - **Operator-attached writes** (B3): MiMo I4 and I5, GLM minors 7 and 10. Own checks before the trial, one code
    each, caps dropped in reverse order, no message printed, ownership judged on the pre-run record, the label's
    separators.
  - **Minors:**
    - MiMo M1, GLM minor 9: identifier-shaped references are a stated residual;
    - MiMo M2: the `vault:`/`ref+` grammar;
    - MiMo M3: the six time words;
    - MiMo M4: rule 2 is gone;
    - MiMo M5: the concurrency sentence is gone with automatic attach;
    - MiMo M6: `--json` additions are additive;
    - GLM minor 11: test rows.
- **2026-12-05, owner decision: the uncertain band.** No confidence scores or thresholds; instead, three deterministic
  bands for settings beside a secret.
  - Certain setting: attached.
  - Certain secret: stored with a marker.
  - Uncertain (a K-word setting key that failed only on shape): stored with a marker as a certain secret, and listed
    under "possibly settings" with its cause code and a ready `sudo tswap extract rule add attach-setting` line.
  - The operator rules file gains `attach_settings`. It is honoured only where the file is applied, and never
    overrides a certain-secret cause.
- **2026-12-05, round 8 amendment** (controller, fail-closed): a URL never attaches when any word of its key is a
  capability word (`webhook`, `hook`, `callback`, `notify`, `notification`, `topic`, `invite`, `share`, `signed`,
  `presigned`, `capability`), each justified. The residual is restated: word-only credential URLs under a neutral key on
  an unlisted host. The owner accepted this residual over the strict path-word list (2026-12-05).
- **2026-12-05, review round 8** (MiMo: 4 Critical, 4 Important, 9 Minor; GLM: 1 Critical, 4 Important, 11 Minor).
  The owner accepted the narrowed settings feature and set `ptrace_scope` to 1.
  - **URLs and hosts** (MiMo C1, C2, GLM C1):
    - every host label and path segment, percent-decoded, must be word-shaped;
    - a capability-host list and hook words are added;
    - `Uri.AbsolutePath` is used and backslashes are refused;
    - the worked table lists what attaches;
    - the residual of word-only credentials on unlisted services is stated.
  - **Numbers** (MiMo C3): only under the numeric final words, and never with a PIN, passcode or OTP word.
  - **References** (MiMo C4, GLM I1): a reference silences only as the whole value, with a bare-path body.
  - **The rest:**
    - V's assignment names are pinned (MiMo I1, GLM I2);
    - the K exemption is one rule, the cost is stated, and the outcome no longer depends on vault state (MiMo I2,
      GLM M1);
    - the label adds the document index and the ordinal (MiMo I3);
    - the pre-check is a trial `Apply` over the whole edit list (MiMo I4, GLM I3);
    - one ownership rule for names and fields (GLM I4).
  - **Minors:**
    - MiMo: `LooksRandom` dropped as a guard; `notes`, `would-attach` and exit 0 wording; `ToLowerInvariant`; the
      exit row and `ENOTTY`; invariant order; durations in any case; the Mint claim dropped;
    - GLM: Kubernetes never attachable; the threat model and the table updated; stale fields and their way out; the
      setting's location line; `Uri` details; which markers count; the cause codes; hardening right after the
      unlock;
    - MiMo M4 (case-insensitive volumes) is stated: real-path resolution keeps case, so renaming a file's case
      changes its location and label, and an old field is kept with a note.
- **2026-12-05, review round 7** (MiMo: 1 Critical, 4 Important, 10 Minor; GLM: 6 Important, 11 Minor). Both reviews
  confirmed the 6.17 floor and the inode-only mount rule. Everything else was in the settings feature, which is
  narrowed:
  - **Attachment:** only attachable shapes, and the K exemption only for them. That answers MiMo F1 (hide or leak)
    and GLM I6 (the exemption is no longer an unconfirmed narrowing).
  - **V's assignment rule** now applies to any key's value (MiMo F5, GLM I2).
  - **Field writes:** `FieldSecretCheck` covers planned values, and `elsewhere` beats attached (MiMo F3, GLM I3).
  - **The `--by` label** is a fixed 24-character hash (MiMo F2, GLM I1).
  - **Markers count** as the mapping's secrets (GLM I4).
  - **Exclusions come first**, and `path` leaves the setting words (MiMo F4, GLM M10).
  - **Pre-checks** cover both caps, NFC and `LooksRandom`, so a setting never fails the vault write (MiMo F3 and
    minor 6, GLM M4).
  - **`${{ … }}`** is a well-formed reference, and the forms left out are stated (GLM I5).
  - **Minors:**
    - MiMo 7-15: notes and I4, the typo and `ENOTTY`, the history, `would-attach`, the fallback, the collisions, empty
      and collection values, wording, the citation, Windows separators, test rows;
    - GLM M1-M3: `chroot`, the CI skip, the `rule` exit and table;
    - GLM M5-M9 and M11: collisions, redacted keys, the report shape, notes, moves, hardening details and
      `ptrace_scope`.
  - **Count:** the setting list is 34 words (35 before `path` left; GLM I6's count).
- **2026-12-05, aligned with T72 round 4** (brief/t72 4451a40):
  - the JSON reader uses `CommentHandling = Allow` with `MaxDepth` 128, so the comment scan can see comments;
  - the depth rule counts open collections, one rule for the readers and the fill;
  - T73 consumes T72's YAML layer and builds after T72 merges.
- **2026-12-05, review round 6 and owner decisions** (MiMo: 1 Critical, 4 Important, 9 Minor; GLM: 2 Critical, 3
  Important, 12 Minor).
  - **Owner, 1: the operator-rules floor goes back to 6.17.** Operator rules apply only where both the user- and the
    mount-namespace proofs hold. The 6.11 reasoning ("only root can create one") conflated the creator with the
    beneficiary.
    - Setuid container launchers (Apptainer's setuid workflow, firejail) and root or CI building images from
      agent-editable Dockerfiles put an unprivileged agent in a root-made mount namespace with files it chose.
    - A namespace without `/etc/tswap` silently hid the rules.
    - Both reviewers' C1.
  - **No version read.** The mount inode alone decides, so `uname()`, `personality()` and `mountNamespaceChecked` are
    gone. GLM r6 C2 (a failed `personality()` query) and MiMo r6 I1 (releases below 6.11) are moot.
  - **Owner, 2: settings beside a secret** become fields on it and stay in the file. Setting keys are never K hits;
    V, F and entropy still judge their values. This closes the setting-suffix question.
  - **Accepted:**
    - GLM r6 I3: the silent `none` in containers is closed by the floor;
    - GLM r6 I4: the two sentences that said exclusions beat V;
    - MiMo r6 I2: well-formed references only;
    - MiMo r6 I3 and GLM r6 I5: the hardening and the ptrace condition. The core limit is set by
      `Program.cs:17` for every command, and non-dumpable is set after the vault unlock;
    - MiMo r6 I4: macOS applies on the file checks, and `unsupported` is Windows only;
    - MiMo r6 M1-M3 and M5-M8 (M4 and M9 are moot because no version is read): the rename wording, storage from B3,
      the `EOPNOTSUPP` reason, the JSON last line, the `k8s-data` wording and white-space check, the hard-link
      dependency, and the test breadth;
    - GLM r6 M1: `init_mount_tree`;
    - GLM r6 M5-M7, M9-M12: the message, the stored kinds, the `k8s-data` order, the consequences, the `rule`
      warning, the heading, the real-probe kernel.

    GLM r6 M2-M4 are moot (no version is read). GLM r6 M8 (the 6.11-6.16 test) is moot too: that branch is gone.
  - **Superseded:** the round-6-era entry below on the 6.11 floor.
- **2026-12-05, owner decision on the kernel floor.**
  - Operator rules apply from Linux 6.11 once the user-namespace proof holds.
  - The mount-namespace check applies where the kernel can answer it: on 6.17 or later, outside the initial mount
    namespace, the run is unverified.
  - On 6.11 to 6.16 a rootful container shipping its own `/etc/tswap` is a stated limit. Only root or `docker`-group
    access can create one, and that person can already edit the real `/etc/tswap`.
  - The kernel release is read fail closed (an unparseable release or `UNAME26` counts as 6.17 or later).
  - This replaces round 5's 6.17 floor and removes its open question.
- **2026-12-05, review round 5** (MiMo: 2 Critical, 2 Important, 9 Minor; GLM: 4 Important, 9 Minor). Both reviews
  found the kernel mechanism sound.
  - **MiMo r5 C1, GLM r5 I1:** the mount namespace decides by inode alone, so every pre-6.17 kernel is unverified;
    the `rule` commands need only the user check. This tightens option (b)'s 6.11 floor, and is open for the owner.
    Round 4's "`ENOTTY` before 6.17" was wrong: the ioctl exists since 6.11.
  - **MiMo r5 C2, GLM r5 I3, MiMo r5 I2:** no exclusion silences a V or F hit; under any exclusion they are
    `excluded-shape`, stored, exit 3. Kubernetes hits are silenced only by value exclusions (placeholders), and
    entropy hits stay suspicious.
  - **MiMo r5 I1:** the rules guarantee is stated as conditional on an uninstrumented launch.
  - **GLM r5 I2:** `PR_SET_DUMPABLE` is dropped. It broke the agent unlock (`PeerIdentity.cs`), and the codebase
    already decided against it (`ProcessHardening.cs:68-75`).
  - **GLM r5 I4:** an opt-in test of the real probe's success path on a 6.17+ host.
  - **Minors:**
    - MiMo a: the namespace-id citation;
    - MiMo b and GLM 3: per-outcome reasons, the catch-all, `EPERM`, `EINVAL`, `ESRCH`, the raw syscall;
    - MiMo c: tests for every errno and a failed `fstat`/`fstatfs`;
    - MiMo d and GLM 2: orphans removed after the lock;
    - MiMo e: R5 refusals are Linux-only;
    - MiMo g and GLM 6: strict base64 without white space;
    - MiMo h: privilege before R5 for `extract`;
    - GLM 1: stale hard-link test, dry-run wording, the `excluded-shape` row, crash-temporary wording,
      `check --plaintext` sufficiency, option (b) called a relaxation;
    - GLM 4: the warning repeated on the last line;
    - GLM 5: 64-bit layouts, unsigned `st_ino`, `NS_GET_NSTYPE`;
    - GLM 7: the entropy column;
    - GLM 8: `strace` in the adversarial tests;
    - GLM 9: the 6.11-6.16 limit cost removed by the C1 fix, and errno-returning seccomp named.
  - **Rejected:**
    - MiMo f (an older tswap ignores `detection-rules.json`): no older tswap has `extract`, so none can run without
      the rules. The file is new with extract.
  - **Traceability, MiMo i:** round 4's minors are dispositioned here.
    - MiMo r4: N1-N4 and N6 accepted; N5 accepted (exit 1 wording); N7 moot; N8-N11 accepted.
    - GLM r4: M1-M9 and M11 accepted. There was no M10.
- **2026-12-04, owner decision on R5: option (b).** Where the kernel check can't prove the initial user namespace (a
  kernel before 6.11, any not-proved outcome, a rootless container or sandbox, and on 6.17 or later a non-initial
  mount namespace), extract no longer refuses.
  - It never opens the operator rules file, uses the built-in rules plus the repository's `key_words`, warns with the
    reason, and reports `operatorRules: "unverified"`, exit at least 2.
  - `extract rule add|remove|list` still refuse there.
  - The rationale: refusing leaves agents in sandboxes or on older distributions with no safe path and pushes them to
    read the file, and leaving secrets in place burns them. Not reading the rules file closes the oracle and the
    hiding attack.
  - This supersedes round 4's refusals for `extract` itself.
- **2026-12-04, review round 4** (MiMo: 1 Critical, 3 Important, 11 Minor; GLM: 1 Critical, 3 Important, 9 Minor).
  - **R5 rebuilt.** The check no longer reads any path.
    - `pidfd_open(getpid())`, then `PIDFD_GET_USER_NAMESPACE` (Linux 6.11), then `NSFS_MAGIC` and the inode
      `0xEFFFFFFD`. Older kernels refuse.
    - On 6.17 or later, `PIDFD_GET_MNT_NAMESPACE` against `0xEFFFFFF8` ignores the rules file outside the initial
      mount namespace (MiMo r4 I1). 6.11-6.16 are a stated limit.
    - MiMo's `fstatfs`-on-the-map proposal is rejected. A genuine procfs file whose content the agent writes (its own
      `/proc/<pid>/cmdline`) bound over the map passes both checks, and a bind of an initial-namespace `ns/user` file
      defeats the inode check by path (controller concern). Bind mounts over procfs files are ordinary; container
      runtimes mask `/proc` entries that way.
    - `PR_SET_DUMPABLE` is cleared at start, and launcher instrumentation is named out of scope.
  - **The agent rule is per file:** exit 0 certifies only the YAML and JSON files extract read. Named
    other-extension files are listed as not read.
  - **Precedence** of exclusions over K, V, F and Kubernetes is pinned in a table. Operator exclusions give V
    false positives a reported remedy.
  - **The rules file:**
    - the hard-link condition is dropped (writing needs inode write permission; the condition let an agent force
      "ignored");
    - `rule add|remove` trust-check the existing file and remove orphans on a no-op;
    - prefixes are capped at 32 characters.
  - **Also:**
    - Kubernetes `data:` is document-level only, decodes to what the vault accepts, and comes before `block`;
    - the marker span only is skipped in comments;
    - verification (c) ignores pre-existing markers;
    - the group message and its test;
    - crash temporaries are listed, not deleted;
    - `check --plaintext` walks `bin`/`obj`/`node_modules` too;
    - the message for a non-JSON `.json` file;
    - the wording of exit 1, of `operatorRules` on Windows and of "finds exactly the built-ins";
    - the commit-guard citation;
    - the stale T72b decisions are listed for re-issue.
  - **Rejected:**
    - MiMo r4 I2: `check --plaintext` already matches the standard base64 of every stored value
      (`SecretVariants.cs:105-107`), which is what `data:` holds for a decoded value.
    - MiMo r4 N7 (a trailing newline in `uid_map`, kernels without user namespaces) no longer applies: no map is read.
      `EOPNOTSUPP` refuses.
- **2026-12-04, review round 3 and ruling R5** (GLM: 1 Critical, 4 Important, 26 Minor; MiMo: 7 Important, 13 Minor).
  - **R5:** extract and `extract rule` require the initial user namespace (identity `uid_map` and `gid_map`), so a
    namespace can't fake root ownership or hide `/etc/tswap`. The mount namespace isn't compared, and the reason is
    stated.
  - **The rules file:** one hard link; checks through one descriptor, up to `/`; an ignored file is reported,
    `operatorRules` in `--json`, exit at least 2; the warning says exclusions are dropped. `rule add|remove` are
    idempotent, validate first, never touch the config folder, and pin the folder, lock and temporary file
    mechanics. Duplicates are a warning, not exit 1.
  - **The agent rule:** keyed on a real run's exit 0; every other outcome (exit 1 and dry runs included) keeps the
    agent away from every file given. A failure after the first write exits 3.
  - **Detection:** a V hit under an exclusion is a leftover (`excluded-shape`, exit 3); every value of a Kubernetes
    Secret's `data`/`stringData` is detected; fingerprint detection (F, B3); marker comments aren't judged.
  - **`k8s-data`** decodes strictly, and the advice no longer double-encodes.
  - **`elsewhere`** scans decoded scalars and comments too; one item per span; keys that contain a value are reported.
  - **Verification (c)** fills only this run's markers.
  - **Also:**
    - marker-shaped text is defined;
    - the JSON engine change is enumerated;
    - the `apply`/`run` message for a wordless JSON marker;
    - YAML-only line rules;
    - the `08` rationale;
    - every recordable `plain-type` pair is in the tests;
    - one `plain` refusal message;
    - the frozen v0.3.3 copy is exempt from clean-ups and its golden table comes from a real v0.3.3 run;
    - `consumers` uses one normal form;
    - `field-refused` is dropped;
    - the group is kept on rewrite;
    - inputs are deduplicated;
    - `exclude_paths` semantics;
    - other extensions are counted;
    - the internal-error message doesn't ask for the file;
    - temporary-file exposure;
    - the git warning wording;
    - "T72b DN" is in the legend, B2 becomes T73, and the Brief column is filled;
    - the round-2 F2 history line is marked closed by R4.
  - **Rejected:**
    - MiMo r3's `rotate` N-omission asymmetry: for other secrets N is the requested or default length, not the stored
      value's, so printing it discloses nothing.
    - GLM r3 M24's default skip of `node_modules` and similar folders: it would narrow detection silently.
      `exclude_paths` is the operator's tool for it.
- **2026-12-04, ruling R4** (owner informed): every operator rule (`key_words`, `value_prefixes`, `exclude_keys`,
  `exclude_paths`) moves into one root-owned file, `/etc/tswap/detection-rules.json`, written only by
  `sudo tswap extract rule add|remove`.
  - The vault user's signed `detection.json` is dropped, with its MAC, key derivation, verify-before-sign and recovery
    messages. So are the B3 dependency on the vault for rules and `--json`'s `widenRulesRead`.
  - The agent can no longer modify, delete or replay operator rules, which closes round 2's stated limit.
  - On Windows, `rule add|remove` refuse and only built-in rules and the repository's `key_words` apply.
  - The repository file keeps `key_words` only.
  - The round 2 entries below on the signed file and the exclusions file's name are superseded.
- **2026-12-04, review round 2** (GLM: 5 Important, 15 Minor; MiMo: F1-F7, M1-M12; no Critical per the controller).
  - **Aligned to T72/T72b (e8dd8b1):**
    - the exclusions file is `/etc/tswap/detection-exclusions.json`;
    - a root file failing its checks is ignored with a warning (the owner's "refuse to read");
    - `--json` names are camelCase (`keyPath`);
    - T72 adds the package and the Renovate rule;
    - the reason codes `block`, `position` and `flow` are in the table.
  - **Signed rules file:**
    - `rule add|remove` verify the MAC before reading, and never sign unverified content;
    - the sudo target user, owner, mode, lock and key derivation are specified;
    - one file, with the MAC over a canonical encoding;
    - `FixedTimeEquals`;
    - deletion and replay are stated as limits.
  - **Exclusions file:** checked on the resolved path (macOS); written 0755/0644 explicitly, readable by the vault
    user.
  - **Engine choice:** a JSON file with marker text always goes to the new engine, so a wordless JSON marker is
    refused.
  - **Exits and the agent rule:**
    - verification failures are internal errors: exit 1, nothing written;
    - exit 2 means "plaintext may remain", and the agent rule covers 2 and 3;
    - config-like files are listed as not read.
  - **The old-version test** freezes v0.3.3's decision path and a golden table, not only its regexes.
  - **`plain-type`:**
    - the resolvers are pinned in the text;
    - `merge` and `value` are added, and only `str`, `int`, `float` and `timestamp` are recordable;
    - leading-zero integers are refused (`ambiguous-number`);
    - `:previous:plain` is checked against the type;
    - the write paths add `rotate [len]`, merges and the omitted length;
    - the warning text is fixed;
    - the `field set` probe is named.
  - **The `elsewhere` scan:** `WholeToken`, the scan of the original file, own spans skipped, its own item.
  - **Also:**
    - `kind` per word;
    - the disclosures listed in full;
    - reasons `k8s-data`, `field-refused` and `ambiguous-number`;
    - marker text anywhere on the line;
    - pure hex quiet only under digest keys;
    - V hits removed by an exclusion are suspicious;
    - comments judged by V;
    - `consumers` keeps `<repo>` and compares after NFC;
    - undecodable keys;
    - root containers named;
    - the Windows ACL item is decided by the code (`File.Replace`).
  - **Rejected:**
    - MiMo r2's `vault rekey` recovery case: tswap has no such command (AGENTS.md's command list), and `K_v` doesn't
      change. The MAC-failure message already gives the recovery for every case that exists (another vault, a hand
      edit).
    - MiMo r2 F2 is graded Critical there and Minor by GLM. Replay and deletion were stated as limits in round 2;
      ruling R4 closed them.
  - **Open:** setting-like key names (see "Detection", item 6).
- **2026-12-04, review round 1** (GLM: 3 Critical, 4 Important, 27 Minor; MiMo: 1 Critical, 8 Important, 15 Minor).
  - Rulings R1-R3; owner brief decisions 1, 2 and 4 folded in.
  - `:json` required on JSON markers.
  - B5 split.
  - Flow marker placement, partial-run exits, X widened, no short-value warning, ownership rules, `WriteAtomic`, the
    `elsewhere` scan, per-record vault writes, parser catches, `check --plaintext` on unreadable files, B6 before B3,
    corrected citations, and the README listing.
  - GLM M7 (lone surrogates) rejected with evidence.
- **2026-12-04:** approval 1-3 recorded (3116c53).
