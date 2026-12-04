# #171 bootstrap design: `tswap extract`

Design for [#171](https://github.com/stevedcc/TokenSwap/issues/171). The owner approved it on 2026-12-04, and it was
revised after review rounds 1, 2 and 3 the same day. **This body is authoritative**; the amendment history at the end is
a record only.

It builds on the spike record ([2026-12-171-bootstrap-spike.md](2026-12-171-bootstrap-spike.md)) and overrides it
where they differ. The briefs refine it: T72 (the parse layer) and T72b (detection and the report) fix exact lists,
messages and reason texts this design leaves open. This design names the rules; a brief may only tighten them.

How decisions are marked:

- **#171 decision N:** the owner's nine answers on #171 (2026-12-04 14:00 UTC).
- **approval N:** the owner's three answers when approving the design (14:31).
- **brief decision N:** the owner's answers on briefs T72 and T73 (14:56).
- **T72b DN:** a numbered decision in brief T72b (`docs/briefs/t72b-extract-detect-report.md`), which refines this design.
- **ruling RN:** the controller's rulings (R1-R3 on review round 1, R4 after round 2, R5 on round 3), each a fail-closed
  tightening.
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
- No silent clean bill. Suspicious values, files not read, config-like files extract doesn't parse and an ignored
  operator rules file are all reported. Only a real run (not `--dry-run`) that exits 0 lets the agent read the files it
  was given (see "The agent rule").

**Non-goals (v1):**

- XML (#171 decision 6);
- Helm templates and other Go templates;
- `.env`, `.properties` and other config formats;
- sequence entries, anchored or tagged values and flow collections (#171 decision 2: refused and reported in v1;
  converted in 0.4 by B5b);
- an interactive operator mode that shows values under sudo;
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
sudo tswap extract rule add|remove key-word|value-prefix|exclude-key|exclude-path <text>   (the root-owned rules file)
```

The name is #171's working name. It sits beside tswap's other verbs (`ingest`, `create`, `redact`); `import` and
`adopt` are taken.

**Privilege (my call).** `extract` needs no sudo: like `ingest`, it only adds to the vault. It refuses to run
privileged (`Environment.IsPrivilegedProcess`: root, sudo, or an elevated Windows process), with
`extract runs as the vault user, without sudo or elevation (an operator mode isn't built yet).` That rules out
containers and CI jobs that run as root. This is intended: such a run would write files as root and use root's vault.
`extract rule add|remove` are the exception (see "Rule files").

**The initial user namespace (ruling R5).** File ownership as `stat` reports it, and `geteuid`, are relative to the
caller's user namespace. An agent with a `subuid` range (the rootless-Podman setup) can unshare a user and a mount
namespace, mount a tmpfs over `/etc/tswap` and present a "root-owned" rules file, or hide the real one (GLM r3 C1). So
`tswap extract` and every `tswap extract rule …` subcommand refuse to run, with exit 1 and nothing read or written,
unless the process is in the system's initial user namespace:

- **Linux:** read `/proc/self/uid_map` and `/proc/self/gid_map`. Each must hold exactly one line whose
  white-space-separated fields are `0`, `0` and `4294967295`. The kernel pads the fields, so they are compared after
  splitting on spaces and tabs. Anything else refuses: another line, other numbers, an empty file, `/proc` not mounted,
  or either file unreadable. The message is:

  `extract runs only in the system's own user namespace, not inside a container's or 'unshare's: there, file
  ownership can be faked. Nothing was read or written.`
- **The mount namespace is not compared (my call).** An unprivileged process can only create a mount namespace from
  inside a new user namespace, which the check above refuses. A mount namespace made by the real root (a rootful
  container, a systemd unit with `ProtectSystem=`) is root's own configuration, trusted like the rest of what root sets
  up. Comparing with `/proc/1/ns/mnt` would also fail under `hidepid` and inside such units without adding a defence.
- **macOS** has no user namespaces, so it has no check. **Windows** has no user namespaces and reads no operator rules
  file, so it has no check either.
- **The trust anchor** is the host's real root. Root, and anything root sets up, is outside this model.
- The consequence, stated: extract can't run inside a rootless container (its `uid_map` maps 0 to the user). That is
  intended. Run it on the host, where the files and the vault are.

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
    `.pem`, `.key`, `.p12`, `.pfx`.
- Other extensions found in a walk (source, scripts, text) are not read and not listed one by one. The summary counts
  them ("N other files not read"), so exit 0 is never read as "the folder is clean".

**Agent-mode output.** stdout, one block per file; T72b D7 fixes the exact lines. Paths go through
`Validation.TerminalSafe`, and key paths are redacted (see "Key scalars"):

```
charts/app/values-prod.yaml:
  ✓ line 4  postgresql.auth.password -> app-values-prod-postgresql-auth-password (new)
  ✓ line 9  redis.auth.password -> redis-password (already in the vault)
  ⚠ line 12 tls.key -> app-values-prod-tls-key: plaintext secret left in place (stored). A literal or folded block
    tswap can't write back yet. Edit that value to a marker by hand (key: ""  # tswap: app-values-prod-tls-key)
    or move it out, before anything else reads this file.
  ? line 20 webhook.url: may be a secret; not stored. If it is one, store it with 'tswap ingest' and replace it
    by hand.
charts/app/templates/secret.yaml: not read (a Helm template)
config/app.toml: not read (extract reads YAML and JSON only; check it by hand)

Summary: 2 converted (1 new, 1 already in the vault), 1 plaintext secret left in place, 1 suspicious value
not stored, 2 files not read.
Warning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat
them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.
```

- A summary never calls the files clean while anything was left in place, reported or not read, as T60 does for
  `tocomment`.
- **The report never says which rule matched** (ruling R1): a K word, a built-in shape and an operator prefix all
  read the same.
- The git warning appears when a `.git` folder or file is found above a file that was rewritten or holds a stored
  value (new or reused). tswap doesn't run git (my call), and the warning doesn't change the exit code.
- **A dry run ends** with `Nothing was changed: these files still hold every value listed.` (GLM r3 I1).

**`--dry-run`** prints the same report with "would" ("would convert", "would be left in place"), writes nothing and
returns the exit code a real run would. From B3 on it opens the vault's metadata, as `tocomment --dry-run` does, to
show reuse and collisions. T72b's dry run has no vault and shows every name as new; its exit code is a lower bound
until B3 adds the trial fill and the `elsewhere` scan. Every run, dry or not, reads the same rules: the built-in ones,
the operator rules file (not on Windows) and the repository file.

**`--json`** prints one object and nothing else on stdout, with camelCase names like every tswap `--json`
(`CliJsonContext`). T72b D7 has the full shape:

- `dryRun`, `gitWorkTree`, and `operatorRules` (`applied` | `none` | `ignored` | `unsupported`) with
  `operatorRulesReason` when ignored;
- `files`: `path`, `status` (`converted` | `unchanged` | `not-read`), and `reason`, `line` and `column` when known
  (`unchanged` files carry the reason `changed` or `write-failed` when a planned write didn't happen);
- `items`: `path`, `line`, `column`, `keyPath` (redacted), `action` (`converted` | `left-in-place` | `suspicious`),
  `name` when stored, or for `elsewhere` the existing secret's name, `reused` (`new` | `run` | `vault` | `previous`),
  and `reason` on left-in-place items (a code from the refusal table; suspicious items have one text and no reason).
  For a hit in a comment, `keyPath` is `(comment)` and `line` is the comment's line;
- `summary`: the counts.

No field names a detection rule.

**`--prefix`** replaces the file part of derived names. It is lowercased and sanitised like a key segment, and
refused when that leaves it empty.

**Exit codes.** Code 3 is approval 2; the other meanings are my call. A `TswapException` exits with its own code, 1
by default (`TswapException.cs:9`, mapped at `CliRunner.cs:27`), and `check` uses 0, 1 and 2
(`CheckCommand.cs:88-93`).

| Code | Meaning | Precedence |
|---|---|---|
| 1 | error, and **no file written**: usage; privilege; not the initial user namespace (R5); a rule file that fails validation; the vault; a vault write that fails (records already written stay, and a rerun reuses them); a verification failure of the rewrite, an internal error (see "The rewrite") | first |
| 3 | at least one plaintext secret left in place, stored or not; a file that changed during the run or whose write failed; **any failure after the first file was written** (caught, reported, never exit 1) | over 2 |
| 2 | finished, but **plaintext may remain**: suspicious values, files not read, config-like files not parsed, an ignored operator rules file | over 0 |
| 0 | every detected value converted and nothing reported; every YAML and JSON file read; no config-like file found; the operator rules file applied or absent. It certifies only YAML and JSON: other extensions are counted, not read | |

**The agent rule** (the skill text from `tswap prompt`, added by B3). The skill's default is that agents read config
files freely (`Prompt.cs:163`), so the rule is keyed on the run, not only on a code (GLM r3 I1, MiMo r3):

- Don't read a file given to `extract` until a **real** run (not `--dry-run`) exited **0**.
- After any other outcome (exit 1, 2 or 3, or a dry run), keep away from **every** file given, not only those listed,
  until the human has checked them and `tswap check --plaintext` passes.

Exit 1 is included because nothing was converted, and an agent can cause it (a malformed `.tswap/detection.json`).

## Detection

Each value scalar is judged on its key path, its value and its position. T72b D3 has the exact lists. Key-name
matching is on **words**: the last key is split on `_`, `-`, `.` and camelCase boundaries and lowercased.
(`Redact.cs:23`'s substring match, which takes `monkey` for `key`, is left as it is.)

1. **K, the key-name allow-list:**
   - built-in words: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `passcode`, `pin`, `secret`, `token`,
     `apikey`, `credential`, `credentials`, `dsn`, `auth` (alone);
   - built-in pairs: `api key`, `access key`, `secret key`, `private key`, `client secret`, `connection string`;
   - plus the operator rules file's `key_words` and the repository's `key_words`.
2. **V, value shapes, whatever the key:**
   - a PEM private key;
   - a JWT;
   - a built-in vendor prefix (`ghp_`, `gho_`, `github_pat_`, `glpat-`, `sk-`, `sk_live_`, `xoxb-`, `xoxp-`, `AKIA`
     plus 16 of `[0-9A-Z]`, `AIza`), or an operator prefix from the operator rules file;
   - a URL with a password in its user info;
   - an assignment inside a value whose key is a **built-in** K word (`Password=`, `DB_PASSWORD=`, `?access_token=`;
     T72b);
   - a connection string holding `Password=` or `Pwd=`.

   The whole value is the secret (#171 decision 5).
3. **X, exclusions.** They beat K and V.
   - Empty values.
   - A plain value resolving to null or bool under YAML 1.2 **or** 1.1 (`plain-type`, below), a `!!null` or `!!bool`
     tag, and JSON `true`, `false` and `null`.
   - Keys with `existing` as any word, or whose last word is `name`, `ref`, `file` or `path`.
   - Values that start `${` and end `}`, contain `{{`, start `vault:` or `ref+`, or already are a marker.
   - The operator rules file's `exclude_keys`.

   A K-only hit removed by an exclusion is silent. A **V hit** removed by an exclusion is a known secret, so it is a
   **leftover** (MiMo r3): stored when its exact value is known, left in place with reason `excluded-shape`, `⚠`,
   exit 3, and its own message (`it has a secret's shape but sits where tswap doesn't convert values`). It is never
   reported as merely suspicious.
   - **Kubernetes:** every value under `data:` or `stringData:` in a `kind: Secret` document is detected, whatever its
     key (my call; GLM r3 M25). `stringData` values convert like any other; `data` values are `k8s-data` (refusal
     table).
   - **F, fingerprints (B3):** a value scalar whose whole decoded value equals a stored value or a planned value of
     this run is detected too, whatever its key (my call; GLM r3 M16), so a repeated secret under a harmless key is
     converted rather than left behind.
4. **Detected** = (K or V), not excluded, at any length. A non-string value (a number) counts too (#171 decision 4).
   - extract prints no short-value warning (`ValueWarnings.cs:14-18`): it states a length bound.
5. **Suspicious, never stored.** Reported as `?`, exit 2: an entropy hit with no K or V match.
   - The rule: Shannon entropy of at least 3.5 bits per code point over at least 20 code points, no white space,
     letters and digits both present, none of `/`, `.` or `:`.
   - Pure hex (UUIDs included) is quiet only under a key with a digest-like word (`sha`, `hash`, `integrity`,
     `digest`, `checksum`, `commit`, `revision`, `etag`). Elsewhere it goes through the rule like any value (my call;
     GLM r2 minor 14: a 32-hex API key must not be silenced everywhere).
   - These are the spike's numbers; #9 names Shannon entropy but gives none.
   - Comments are judged by V only; a hit there is suspicious, at the comment's line. A comment holding marker-shaped
     text is not judged (GLM r3 M26).
   - (my call) Only K and V hits are stored, so a false positive from entropy can't fill the vault.
6. **Open: setting-like key names.** Some keys end in a setting word: `url`, `ttl`, `policy`, `count`, `length`,
   `timeout`, `expiry` and the like (`token_url`, `password_policy`, `tokenCount`). The controller recommends making a
   K hit on such a key suspicious (reported, not stored) unless V also matches. That narrows detection, so it needs
   the owner. Until then K applies as written.

### Key scalars (ruling R2)

A mapping key is never converted, because a marker fills values.

- **What judges a key.** A key scalar (a YAML key, or a JSON property name) is judged by V, by the entropy rule and,
  from B3, by fingerprints (this run's planned values and the vault's). Never by K: K judges the key's name for the
  value under it.
- **The outcome:**
  - a V or fingerprint hit is a secret used as a key. It is left in place (`key`, exit 3), and stored when its exact
    value is known;
  - an entropy hit is suspicious;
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
| **operator rules file** `/etc/tswap/detection-rules.json` (Linux, macOS) | `key_words`, `value_prefixes`, `exclude_keys`, `exclude_paths` | root-owned, written only by `sudo tswap extract rule add|remove`; in the initial user namespace (R5) the agent can't write, delete or replay it (brief decision 1, ruling R4) |
| **repository file** `.tswap/detection.json` at the root of the input's git work tree (none outside one) | `key_words` only | widen-only, agent-writable; any other key is exit 1: `.tswap/detection.json: '<key>' isn't allowed here; value prefixes and exclusions go in tswap's own rules (sudo tswap extract rule add …).` |

The name `detection-rules.json` keeps the root file distinct from the repository's `detection.json` and says what it
holds: every operator rule, widening and narrowing alike. A value prefix is the one rule that could act as an oracle
(an agent writing prefixes learns, run after run, whether a value starts with them), which is why no file the agent
can write may hold one.

**The operator rules file** (T72b; T72b D6 and D6a have the exact checks and messages):

- **Checked on the resolved path, through one open descriptor.** extract resolves the real path first (on macOS
  `/etc` is a link to `/private/etc`), opens it without following links, and checks with `fstat` on that descriptor
  before reading from it:
  - the file is a regular file with **exactly one hard link** (MiMo r3: otherwise an agent's hard link elsewhere
    would write through to it where unprivileged `link()` is allowed, as on macOS or with
    `fs.protected_hardlinks=0`);
  - it is owned by root and is not group- or world-writable;
  - every resolved parent folder up to `/` is owned by root and not group- or world-writable.
- **A file that fails any check, or can't be opened or read, is ignored with a warning** on stderr, and the run goes on.
  The warning names both paths:

  `Warning: /etc/tswap/detection-rules.json (<resolved path>) is ignored: <reason>; extract applies the built-in
  rules only, so the operator's extra rules and exclusions don't apply, and excluded files are read.`

  This is the owner's "refuse to read". It can only make extract find more than the built-in rules do, never less.
  The run reports it, `--json` has `operatorRules: "ignored"` with the reason, and the run exits at least 2
  (MiMo r3, GLM r3 I2).
- **A missing file** means no operator rules, silently (`operatorRules: "none"`). In the initial user namespace only
  root can remove it. A file that passes the checks but fails validation is exit 1.
- **macOS extended ACLs** can grant write access without changing the mode bits, which are all .NET exposes. Only
  the owner (root) can add one, so this is root's choice and outside the model (stated limit; GLM r3 M1).
- **Written** by `sudo tswap extract rule add|remove <key-word|value-prefix|exclude-key|exclude-path> <text>`, as
  root, after the R5 check:
  - **Nothing else.** The commands never resolve or touch the invoking user's config folder, the vault or any file
    outside `/etc/tswap`. Under sudo, `CliEnvironment.ResolveConfigDir` would map to the user's folder
    (`CliEnvironment.cs:269-325`), and touching it would leave root-owned files there (the `slot merge` bug class).
  - **The folder:** `/etc/tswap` is created when missing with `mkdir` mode 0700, then chmodded 0755 once it is
    checked to be root's, so a permissive umask leaves no window. An existing folder that fails extract's checks
    refuses the command, naming the reason. It is never repaired silently.
  - **The lock:** `/etc/tswap/detection-rules.json.lock`, taken as `UnixLockFile` takes its locks (`flock`, released
    when the process ends, the file left in place). A pre-existing lock file that isn't root's 0600 regular file
    refuses the command.
  - **Validate first.** The current file is read and validated before any change; a file that fails validation is
    refused with the reason, for root to fix by hand.
  - **Idempotent.** `add` of an entry already there, or `remove` of one that isn't, changes nothing and prints a note
    (exit 0).
  - **The write:** a temporary file `.detection-rules.json.<8 hex>.tmp` in `/etc/tswap`, created exclusive with mode
    0600 at creation (`UnixCreateMode`, as `FileOwnership.cs:455-461` does), written and fsynced, then chmodded 0644,
    renamed over the target, and the folder fsynced. A crash leaves at most such a temporary file. extract never
    reads one, and the next `rule add|remove` removes it.
  - **The help text** says a rule is a word or a short prefix, never a whole value: it sits in argv, the shell history
    and a world-readable file.

  The commands need no vault and no unlock. The vault user reads the 0644 file, and so does the agent: the rules are
  not secret, only their integrity matters.
- **Test seams:** `DetectionRulesFile.Location` holds the path, the ownership reader and the `uid_map`/`gid_map`
  reader; tests replace them. No environment variable can move the path.
- **`exclude_paths`:** an entry is a relative path with `/` between folders, optionally ending `/**`. It is matched
  against the input's path relative to its work tree, or to the current folder outside one; an input outside both
  never matches. `foo/**` matches everything below `foo`, at any depth. The comparison is ordinal and case-sensitive on
  every file system, so on a case-insensitive one a differently-cased path is not excluded (the safe direction). A
  matched file is not read (`excluded`, exit 2).
- **Windows:** no operator rules file is read or written. Judging whether only administrators can change a file
  means reading its ACL and every inherited entry, which tswap has no code for. `extract rule add|remove` refuse there
  with that reason, and `--json` reports `operatorRules: "unsupported"` (not an exit-2 condition). Windows uses the
  built-in rules and the repository's `key_words`; it takes the compromise.

**For both files:**

- **Precedence.** Words and prefixes are the union of the built-in lists, the operator file's and the repository
  file's. Exclusions are X plus the operator file's, and an exclusion beats every match. No file removes a built-in
  rule (as in T68b).
- **Validation fails closed** (exit 1, naming the file, the list and the index):
  - a malformed file or an unknown key;
  - an empty or non-printable entry;
  - a prefix shorter than 3 characters;
  - a malformed path (empty segment, `.`, `..`, a leading `/`, `\`, or a wildcard other than a final `/**`).

  A duplicate within a file, or a word equal to a built-in one, loads with a warning and counts once (as T68b does for
  shapes). A hand edit can't lock every run out with exit 1 that way (MiMo r3).
- `extract rule list` needs no sudo and no vault (but does the R5 check). It prints the built-in lists and each file's
  state (path, `(none)`, `(ignored: <reason>)`, `(invalid: <reason>)` or `(not supported on Windows)`) and lists.

## Parsing

**YAML** (spike, section 1; T72):

- YamlDotNet's low-level `Parser` reads tokens through an `IScanner` decorator that records each `Tokens.Scalar`'s
  `Start`/`End`. A value's span is its token's span, matched to its event by `End`.
- The reflection serialiser is never used.
- T72 adds the package, the lock files and YamlDotNet's place in Renovate's security-critical rule (brief decision 3).

**Before and while parsing:**

- A leading U+FEFF is removed before parsing, and every offset gets 1 added; the bytes are written back as they were.
- **Depth cap:** parsing stops when the running sum of `ParsingEvent.NestingIncrease` passes 64, and the file is not
  read (`too-deep`).
- **Duplicate keys** in one mapping are accepted by the parser. Both values are handled under distinct names (the
  collision rule), so the file keeps its meaning whichever one its reader takes (my call).

**Parser messages are never printed.** Every call into YamlDotNet, `Utf8JsonReader` and the strict UTF-8 decoder is
wrapped in its own catch, so none of their exceptions reaches `CliRunner`'s default handler, which prints any message
(`CliRunner.cs:29-34`). `System.Text.Json`'s messages carry input bytes; `ReadInvalidUTF16`'s carries the code unit.
A failure of the **original** parse makes the file not read (`parse-error`, line and column only). A failure of any
later parse is an internal error (see "The rewrite").

**JSON:** `Utf8JsonReader` with `CommentHandling = Skip` and `AllowTrailingCommas = true` for both extensions (my
call):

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
    `bad-marker`.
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
| a V hit under an exclusion (`existingSecret: ghp_…`) | left in place, `excluded-shape` | T72b | the operator or a built-in rule says values here aren't converted, but the shape says secret |
| marker-shaped text anywhere on the value's line (YAML) | left in place, `marker-text` | T72b | older fills read the line's first marker-shaped text and could fill another secret |
| a secret used as a mapping key | left in place, `key` | T72b | a marker fills values; replacing a key changes the structure |
| a value its recorded style can't reproduce (a single-quoted value over lines with an empty line, which holds a line break; a plain `<<`) | left in place, `style-not-exact`, found by the per-occurrence trial fill | B3 | the style is never changed |
| a reused secret whose `plain-type` differs | left in place, `type-conflict` | B3 | the record holds one type |
| a stored or planned value found outside any convertible scalar (a comment, a key, inside a larger value) | its own item, left in place, `elsewhere` | B3 | not a scalar a marker can name |
| a file that changed during the run, or whose write failed | its planned items left in place, `changed` / `write-failed` | B3 | |
| a lone surrogate escape (JSON), over the 64 KiB ingest cap (`Validation.cs:126`), or a merge's set-aside value | left in place, **not stored**, `not-storable` | T72b; B3 | the exact value isn't known, or can't be kept |
| an alias `*x` | not a value: its anchor's scalar is the one handled | | |

**`k8s-data` (MiMo r3, GLM r2 minor 11).** A `data:` value is base64 of the secret, and Kubernetes decodes it.
Moving the base64 text to `stringData:` would deploy the base64 as the secret. So B3 decodes it strictly:

- **Decodes to text** (valid UTF-8, no control character but line feeds): the **decoded** value is stored. The advice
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
  relative to that root with `/` separators. Outside a work tree it is `file:<absolute real path>`, one normal form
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
3. **Verify, in memory, per file.** Each of these must hold:
   - (a) restoring each span and removing each inserted marker (moving a block's header comment back) gives the
     original exactly. YAML is compared by characters, JSON by bytes;
   - (b) the rewritten text parses with the same event structure, and every untouched scalar is unchanged: value,
     style, tag and anchor;
   - (c) the new fill engine, run over the whole rewritten file, fills **only the markers this run inserted**, against
     the planned values and their `plain-type`, and gives a document whose scalars equal the original's. Markers
     already in the file stay as they are, which (b) already checks (GLM r3 I4).

   **Any failure is an internal error:** the run stops with exit 1 before the vault write, and nothing is written.
   The message names the file and says it is a tswap bug, with no parser text. It asks for a report **without** the
   file, which holds secrets (GLM r3 M10). A failure here means the plan was wrong, not the file, so it is never
   downgraded to a per-file warning (controller; MiMo r2 F5).
4. **The vault write.** After planning and verification, and before any file is written, each new or changed record
   is written in turn, as `import` writes (`ImportCommand.cs:127-131`).
   - A failure stops the run with exit 1, and no file is written. A rerun finds the records already written by
     fingerprint and reuses them.
   - Two concurrent runs meet in the record store's stale-write guard (`VaultWriter.cs:316-339`); the loser exits 1
     before writing any file.
5. **Each file is written atomically** with `DirectoryOwnerMatcher.WriteAtomic(path, bytes, keepMode: true)`
   (`FileOwnership.cs:159`): a temporary file in the same folder, renamed over the original. That keeps the mode on
   Unix, and the ACL and attributes on Windows (`File.Replace`, `FileOwnership.cs:172-177`). On Unix the group is
   kept too: the temporary file gets the original's group before the rename, and a failure is `write-failed` (GLM r3
   M21).
   - Before writing, the original's size and SHA-256 must still match what was read. Otherwise the file stays
     (`changed`, its items left in place, exit 3).
   - A failed write is reported the same way (`write-failed`, exit 3).
   - **After the first file is written**, any failure (an exception included) is caught: the remaining files are
     `write-failed`, the report is printed, and the run exits 3, never 1 (GLM r3 I1).
   - No backup is written. A temporary file left by a crash holds only the rewritten text, which still holds every
     value left in place. It is in the same folder with the same mode, so there is no new exposure, and its `.tmp`
     extension keeps it out of later walks.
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
- **No value leaves the process**, nor any form derived from it beyond the disclosures below. That covers stdout,
  stderr, `--json`, exceptions, the temporary file (it holds only the final text) and a dry run. Parser and decoder
  exceptions are caught at each call.
- **Disclosures by design.** Each is a fixed property of the value. The agent can steer them only **by key name**
  (its repository `key_words` choose which keys are judged) and through the `field set` probe below, **never by a
  value property** (MiMo r3, GLM r3 M20):
  - **outcome:** whether a value was detected, converted, left in place (and why), or suspicious. This is the
    purpose of the report. Through `key_words`, the agent can extend it, and the equality and type below, to a key it
    names. That widens what is stored; it can hide nothing;
  - **equality:** "already in the vault as X", as `tocomment` reports today;
  - **`kind`:** which built-in class matched;
  - **`plain-type`:** what type of scalar the secret is. It is needed for an exact unquoted fill (ruling R3). An agent
    can also probe it with `field set` and a `:plain` fill, which reveals the type and never the value;
  - **refused marker forms:** that a value can't be written in a given style. One structural bit, as `run` already
    allows.
- **Detection can't be steered into a value oracle** (rulings R4, R5). Every operator rule (value prefixes, extra
  key words, exclusions) lives in the root-owned operator rules file. In the system's initial user namespace, which
  extract requires, **the agent can't modify, delete, replay or hide operator rules**: the file has one hard link and
  root-owned parents, and a user namespace that could fake ownership or remount `/etc/tswap` is refused. The
  agent-writable repository file adds key words only, which judge key names the agent can read anyway. The output
  never names the rule that matched. If the root file ever fails its checks, extract falls back to the built-in rules,
  says so, and exits at least 2.
- **Names and paths aren't secrets, but they come from the file.** They are printed through `Validation.TerminalSafe`.
  Names are `[a-z0-9_-]` by construction, `--prefix` included. A key that is itself a secret, contains one, or looks
  random is redacted in output, names and `consumers` (ruling R2).
- **After any outcome but a real run's exit 0, the files given may still hold plaintext.** The agent must not read
  them until they are fixed: that is the skill rule, and `check --plaintext` is how it is checked. extract doesn't burn those secrets, because nothing
  has seen them; an agent that reads the file afterwards burns them as usual. Values in git history are reported as
  exposed: rotate them, then burn them.
- **Refusing privilege** keeps a root run from writing a user's files or reading another user's vault. The two
  `extract rule add|remove` are the exception: they write only the root-owned operator rules file, and never touch the
  user's config folder.

## Briefs (split on dependency seams)

| Brief | Provides | Consumes | When |
|---|---|---|---|
| T72 (B1a) parse layer | YamlDotNet, its lock files and Renovate rule (brief decision 3); the span scanner; YAML and JSON readers; depth cap; BOM; parser exceptions caught | | first |
| T72b (B1b) detect + report | the R5 user-namespace check; not-read rules; detection (K, V, X, Kubernetes, entropy, comments); key scalars and redaction; the operator rules file and all `extract rule` commands; the repository file; names within the run; the report and `--json` (`operatorRules`); exit codes; `extract --dry-run` without the vault | T72 | after T72 |
| T73 (B2) fill vocabulary v1 | the marker grammar and word allow-list (`json`, `plain`, `single`); engine choice; the new fill engine with verify-or-refuse; `plain-type`, its resolvers and every write path's rule; `check` `bad-marker`; `run {{@file}}` forms | | parallel with T72 |
| B6 `check --plaintext` | statuses `plaintext` and `unreadable` | (none; `SecretMatcher` exists) | any time, before B3 |
| B3 extract YAML | vault dedupe; fingerprint detection (F) and key redaction; `k8s-data` decoding; ingest; names and fields; trial fill, `elsewhere`, verify, vault write, file write; leftovers and exit 3; the dry run with the vault; the agent rule. Converts the B3 rows | T72b, T73, B6 | after those |
| B4 extract JSON | JSON planning and rewrite | B3 | after B3 |
| B5a block scalars | `literal`, `folded`, `strip`, `keep` and `indentN` in fill and extract | T73, B3 | v1 if ready |
| B5b node positions | `node`, `nodeK` (sequence entries, properties, own line, document root, flow) | B5a | 0.4 (#171 decision 2) |
| #496 `tocomment` refuses JSON | | | any time |
| B7 `tocomment` on the parser (#470) | | T72's scanner | 0.4 (#171 decision 9) |

v1 is T72, T72b, T73, B6, B3 and B4, plus B5a if it is ready. B5a and B5b flip B3's generated-test rows for the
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
  - a file holding a marker from an earlier run.

Invariants, for every generated file and every detected value:

- **I1:** the value is converted, or left in place with exactly one table reason.
- **I2:** restoring the spans and removing the markers gives the original bytes.
- **I3:** filling with the new engine and re-parsing gives the original scalars: value, style, tag, anchor, and for
  `plain` the type under both schemas.
- **I4:** no form of any value appears in stdout, stderr or `--json`. This is asserted with the fingerprint matcher
  over the captured output, in every `VariantKind` and in the JSON and YAML escapings. No rule name appears either.
- **I5:** a left-in-place value is in the vault (or is `not-storable`), and its span is unchanged.
- **I6:** the exit code follows the counts.
- **I7:** no raw redacted key segment appears in the output, a name or `consumers`.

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
    second hard link, a mode-0600 file and an unreadable parent are each ignored with the warning, exit 2 and
    `operatorRules: "ignored"`. It is also read as a non-root uid;
  - `rule add|remove`: idempotent, validate first, never touch the config folder (run as root with `SUDO_USER` set;
    nothing under that user's folder changes), refuse an untrusted `/etc/tswap` or lock file;
  - **R5, through the parsed-map seam:**
    - the identity map `0 0 4294967295` (with the kernel's padding) runs;
    - a rootless-Podman-style map (`0 1000 1` and `1 100000 65536`) refuses;
    - an `unshare -U`-style single line (`0 1000 1`) refuses;
    - an empty, unreadable or missing map refuses (`/proc` not mounted);
    - a `gid_map` that isn't the identity refuses.

    An opt-in test on Linux CI runs the real binary under `unshare -Ur` and asserts the refusal.
- **An oracle test (T72b):** two runs that differ only in an operator prefix give the same output wherever K
  already matched, and no output names the rule.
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

## Left to the builder

- The text of each message beyond those fixed here and in the briefs: British English, no value, names and paths
  terminal-safe.
- The span model's internal shape, shared by extract and the fill engine (T72 and T73 agree on it).
- The N in the counter floors, and the corpus sizes.
- The order of output within a file: file order is required; ties are the builder's.
- The docs task: docs/commands.md's `extract` section, `check --plaintext`, the `plain-type` field row, the marker
  vocabulary.

## Amendment history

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
