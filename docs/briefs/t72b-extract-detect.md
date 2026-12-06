# Brief T72b: `tswap extract --dry-run` detects secrets and reports them without a value (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4.0. The second half of brief B1 of the #171 design. Base `origin/main` at 182a3c7 (T72's YAML layer and
readers, merged at b1f9065, and the design, merged at 182a3c7); branch `brief/t72b`, which has main merged in. Every code
citation is at 182a3c7 (no code file changed between b1f9065 and 182a3c7).

**Where the design's references land:** its "T72b D2" (reasons) is D2 here; "D3" (lists) is D3-D5; "D5" (reason
order) is D6, and "D5" in "Ingest" (names) is D7; "D6/D6a" (rule files) is D9; "D7" (report lines) is D11.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- the design, `docs/design/2026-12-171-bootstrap-design.md` on main (merged at 182a3c7; both reviewers approved it at
  round 17), sections "The
  command", "Detection" (all of it, "Settings beside a secret" and "Key scalars" included), "Rule files", "Parsing",
  the refusal table, "Ingest" (names only), "Threat model", "Briefs" and "Tests". The design names this brief
  `t72b-extract-detect-report.md`: that file on main is the superseded e8dd8b1 draft, which Task 10 deletes; this file
  replaces it (GLM r2 minor 2);
- `docs/briefs/t72-extract-parse.md`, D2-D5: the readers this brief consumes;
- the code: `TswapCore/Extract/ScannedModel.cs`, `YamlScalarReader.cs`, `JsonScalarReader.cs`,
  `TswapCore/Yaml/YamlSource.cs`; `TswapCli/CliRunner.cs` (`:23-34`), `TswapCli/CommandRegistry.cs` (`:13-49`),
  `TswapCli/ICliCommand.cs`, `TswapCli/CommandContext.cs` (`ElevationLookup` `:195`, `RequireSudo` `:467`),
  `TswapCli/CliJson.cs` (`:56-66`), `TswapCore/Agent/ProcessHardening.cs`, `TswapCore/Broker/BrokerNative.cs`
  (`RealPath` `:186`, `LStat` `:224`, `Identify` `:278`), `TswapCli/FilledFilesNative.cs` (`LinkCount` `:16`),
  `TswapCore/Agent/UnixLockFile.cs`, `TswapCore/Keyring/UnixDirectoryFsync.cs`, `TswapCore/Validation.cs`
  (`TerminalSafeLine` `:108`, `MaxIngestedLength` `:134`, `ValidateName` `:143`),
  `TswapCore/Fields/FieldSecretCheck.cs`, `TswapCore/Redact.cs` (`WithMatcher` `:80-100`);
- the tests: `TswapTests/Extract/ReaderShapes.cs`, `TswapTests/EvilValues.cs`, `TswapTests/FleetMachine.cs`,
  `TswapTests/VaultFreeCommandTests.cs`, `TswapTests/Docs/CommandReferenceTests.cs`, `TswapTests/StaticSeamCollection.cs`.

The standard rules hold:

- one commit per task, in the order given; **test first, every task**: write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never
  `~/.config/tswap`;
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`); no push, merge or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except the one named in "Existing tests";
- no message, report line, `--json` field, exception text or custom test failure text holds a detected value from a
  scanned file, or any form of one, beyond D7's stated residuals (MiMo r5 F2, r6 M3; GLM r4 M-1);
- no real clock, no sleeps.

## What is wrong (evidence)

T72 gave tswap two readers that return every scalar and comment of a YAML or JSON text with its span and key path
(`TswapCore/Extract/ScannedModel.cs:79-96`), but nothing calls them: there is no `extract` command
(`TswapCli/CommandRegistry.cs:13-49` lists none), no detection, no rules file and no report. A user adopting tswap on a
repository still has two ways in: `sudo tswap add`, one value at a time, or letting the agent read the file (#171).

Three constraints from the code shape this brief:

- `CliRunner.Run` prints any exception's message (`TswapCli/CliRunner.cs:29-32`), and parser messages can hold the
  input (T72, "Why"). Every exception this brief's code can meet must be caught where it is made.
- `ProcessHardening.HardenHolder` throws on Linux when `prctl(PR_SET_DUMPABLE, 0)` fails
  (`TswapCore/Agent/ProcessHardening.cs:51-54`), and the CLI is deliberately left dumpable
  (`ProcessHardening.cs:68-75`). extract needs its own best-effort step.
- `Validation.MaxIngestedLength` is `private` (`TswapCore/Validation.cs:134`); this brief needs it.

**A design defect found while drafting (probed, .NET SDK 11.0.100).** The design's `host` setting shape accepts "an
IPv4 address (`Uri.HostNameType == IPv4`)". `System.Uri` reads a bare number as IPv4: `new Uri("http://246813")` gives
host `0.3.196.29`, type `IPv4`, path `/`; `http://12` gives `0.0.0.12`; `http://127.1` gives `127.0.0.1`. So the design's
own worked example, `password_length: 246813` ("no: more than 5 digits"), would be suggested through `host`. D10
tightens the IPv4 case to a dotted quad as written.

## What this brief adds

- `tswap extract --dry-run [--json] [--prefix P] <file-or-folder ...>`: reads YAML and JSON files, detects secrets,
  names them, lists settings beside them, and reports what a real run would do, without the vault and without a detected
  value or any form of one, beyond D7's stated residuals. **Every T72b run is a dry run**: without `--dry-run` it refuses (D1).
- The R5 namespace check (D8) and the root-owned operator rules file (D9), which extract applies only where R5 proves
  the namespaces.
- `tswap extract rule list` and `sudo tswap extract rule add|remove key-word|value-prefix|exclude-key|exclude-path
  <text>`, and `sudo tswap extract rule remove attach-setting <location>` (D9).

**Interfaces for later briefs:**

- **B3** consumes `ExtractScan.Run`'s result (Task 6): files, items (span, value, key path, redacted path, style,
  position, action, reason, name, reused), notes, suggestions and the loaded rules. B3 adds the vault (F detection,
  reuse, vault collisions, `elsewhere`, key redaction by stored value), the writes, `rule add|move attach-setting`, and
  removes the dry-run-only refusal. This brief sanctions in advance B3's changes to the tests named
  `*_RefusesInThisVersion` (D1, D9) and the vault-free command list (see "Existing tests").
- **T73** owns the marker grammar. Until B3 swaps it in, this brief recognises markers with D6's regular expressions.
- **B5a and B5b** flip the reasons `block`, `position` and `flow`.

## Design decisions

Decisions the design left open, or that tighten it toward fail-closed, are marked **(T72b)**. Everything else is the
design's, stated here once in the form the code needs.

### D1. The command

- `HelpUsage`, exactly (so `CommandReference.Subcommands` yields `["rule"]`):

  ```
  extract [--dry-run] [--json] [--prefix P] <file-or-folder ...> | extract rule list | extract rule <add|remove> <kind> <text>
  ```

- Description: `Find secrets in YAML and JSON files (never prints a value)`. `RequiresSudo` false. `NeedsVault`
  **false** (T72b: this version opens no vault, and the `rule` commands must never resolve the invoking user's config
  folder; B3 sets it back to true). Registered right after `tocomment`.
- The whole of `Execute`, the `rule` path included, runs inside D12's catch.

`Execute` for a scan, in order. Each step that refuses exits 1 with nothing on stdout (`--json` included) and nothing
read:

1. `args[0] == "rule"`: D9.
2. **Privilege, on every OS:** when `ctx.ElevationLookup?.Invoke() ?? Environment.IsPrivilegedProcess` is true,
   `TswapException("extract runs as the vault user, without sudo or elevation (an operator mode isn't built yet).")`.
   `SudoBypass` doesn't count as privilege here.
3. **Options**, strict: `--dry-run`, `--json` and `--prefix <P>`, anywhere before `--`; after `--`, every word is a
   path. A word starting with `-` that is none of them, a repeated option, `--prefix` without a value, or no path is
   `UsageException($"{ctx.Prefix} {HelpUsage}")`. `JsonFlag.Consume` is not used: it would remove a path named
   `--json` after `--`. `--prefix` is sanitised as a name part (D7) and refused when that leaves it empty:
   `--prefix leaves nothing once it is made a name part ([a-z0-9_-]).`
4. **No `--dry-run`** (GLM r17 M-6, MiMo r17 minor 6): `TswapException("'tswap extract' can only do a dry run in this
   version; run it with --dry-run.")`, exit 1, after the privilege check and before R5 and any input.
5. **Hardening** (D8), before any input is read.
6. **R5** (D8) on Linux, then the operator rules file (D9). Each work tree's repository file (D9) is loaded once, when
   the first file of that work tree is judged; one that fails validation ends the run with exit 1 and nothing on stdout,
   whatever was read before (MiMo r2 minor 3).
7. The inputs are found and read (D2), judged (D3-D6), named (D7), and settings listed (D10).
8. The report (D11) and the exit code (D12).

Every input is read and judged **before any output on stdout**. Warnings (D8, D9) go to stderr as they arise.

### D2. Inputs

- Each path is resolved against `ctx.Env.CurrentDirectory()`, **every path before any file is read** (MiMo r1 M3).
  A path that doesn't exist: `TswapException("<path>: no such file or folder; nothing was read.")`, exit 1.
- **Identity** is the real path: `BrokerNative.RealPath` on Unix (null for an existing file: `unreadable`), `Path.GetFullPath` on Windows.
  On a case-insensitive volume (macOS by default, Windows, an ext4 `casefold` or FAT mount) two spellings of one file
  can both be judged; B3 handles that with the writes. The real path comes through `IExtractFileFacts.RealPath`. A file reached twice
  (named twice, or a folder and a file in it) is judged once, compared ordinally.
- **Order:** inputs in argument order; inside a folder, ordinal order of the relative path.
- **The display path** of a file is its real path relative to its work tree's root, or to the current folder's real
  path outside a work tree, with `/` separators; a file outside both shows its real path. The **work tree** is the
  nearest folder at or above the file's folder holding a `.git` folder or file. `exclude_paths` (D9) matches the same
  relative path, and never matches a file outside both.
- **Walks** never follow a symbolic link. A `.git` folder (the name compared ignoring case) met in a walk is skipped, neither listed nor counted
  **(T72b**: the design's not-read list names `.git/`; listing it would make every walk of a repository exit 2).
- **Hidden and system entries are walked** (GLM r1 I-2: `.github/workflows/`, `.gitlab-ci.yml`, `.circleci/` hold CI
  secrets). Folders are listed with `new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false,
  RecurseSubdirectories = false, ReturnSpecialDirectories = false }`, recursing by hand; a folder that can't be listed
  is `unreadable`, never skipped.

| Input | Outcome, reason code |
|---|---|
| a path named on the command line inside, or being, a `.git` folder | not read, `git-folder` |
| a symbolic link (file or folder), named or met | not read, `symlink` |
| matched by an `exclude_paths` entry; a folder a `/**` entry matches is listed once and not descended into | not read, `excluded` |
| not a regular file (a FIFO, a device, a socket), judged from `lstat` before any open | not read, `unreadable` |
| `<name>.<12 of [0-9A-F]>.tmp` whose `<name>` has a YAML or JSON extension (a `WriteAtomic` temporary, `TswapCore/FileOwnership.cs:163`) | not read, `crash-temporary` |
| `*.tpl`, or a file below a folder named `templates` whose parent holds `Chart.yaml` (both names ignoring case) | not read, `helm-template` |
| named or met in a walk (GLM r2 minor 11, as the design): `.xml`, `.config`, `.toml`, `.ini`, `.cfg`, `.conf`, `.properties`, `.tfvars`, `.hcl`, `.pem`, `.key`, `.p12`, `.pfx`, a name that is `.env` or starts `.env.`, and **(T72b)** `.json5`, `.jsonl`, `.ndjson`, `.json-seq` and a name holding `.yaml.`, `.yml.`, `.json.` or `.jsonc.` (`values.yaml.bak`), ignoring case | not read, `config-like` |
| named on the command line, any other extension | not read, `unsupported-type` |
| met in a walk, any other extension | counted only ("other files not read") |
| Unix: more than one hard link (`IExtractFileFacts.LinkCount`; null counts as unreadable) | not read, `hard-link` |
| Unix: owner isn't the effective uid | not read, `not-owner` |
| read-only: Unix, no owner-write bit; Windows, `FileAttributes.ReadOnly` | not read, `read-only` |
| over 4 MiB (4,194,304 bytes; exactly 4 MiB is read) | not read, `too-large` |
| can't be listed, examined or opened | not read, `unreadable` (a folder is listed under its own path) |
| not strict UTF-8 (`new UTF8Encoding(false, true)`; its exception caught at the call and kept nowhere) | not read, `not-utf8` |
| a reader's `ReadFailure` | not read, its reason (`parse-error`, `too-deep`, `internal-error`) with its line and column when known |
| `.yaml`, `.yml` (YAML), `.json`, `.jsonc` (JSON), ignoring case, that no row above refuses | read |

- **Precedence:** the first row that applies, in the table's order (MiMo r1 I1: `read` is last).
- **The size cap comes before the parser** (controller note). YamlDotNet scans a whole same-line flow collection in
  one batch before it returns the first token (T72's amendment history, GLM a1 §1), so the readers' depth check and
  progress bound can't limit that work. The size is the opened stream's `Length`, taken before the read; the read stops at
  4 MiB plus one byte (a file that grew is `too-large`), and no reader is called for a file over the cap.
- **YamlDotNet's flow limit** (T72's tripwire `YamlScalarReaderTests.AnchoredFlowMappingValue_BeforeAnotherEntry_IsAParseError`,
  `TswapTests/Extract/YamlScalarReaderTests.cs:357`): YamlDotNet 18.1.1 refuses an anchored value inside a flow
  mapping followed by another entry (`{a: &x v, b: c}`), so such a file is `parse-error` and not read. That fails
  closed; the docs say so (Task 10).
- **Bytes** are zeroed (`CryptographicOperations.ZeroMemory`) as soon as the file is judged, also on every failure.
  YAML is decoded strictly and the text given to `YamlScalarReader.Read`; JSON is decoded strictly to validate it, and
  the bytes given to `JsonScalarReader.Read`.
- Hard links aren't checked on Windows, which has no .NET API for them (Windows takes the compromise).
- The file facts come through `IExtractFileFacts` (TswapCore): `LinkCount`, `Owner`, `EffectiveUid`, `Mode`,
  `IsReadOnlyAttribute`, `IsLink`, `EntryType`, `RealPath`, `OpenRead` (the stream, so a test can hand one whose `Length` lies). TswapCli implements it as `ExtractFileFacts` over `FilledFilesNative.LinkCount` and
  `BrokerNative.LStat`, so the core takes no TswapCli dependency.

### D3. Words and K, the key-name rule

- **Words** of a key: split at every character that is not a letter or digit (`Rune.IsLetter`, `Rune.IsDigit`), and
  inside a run of letters and digits at each of: lower-case to upper-case (`dbPassword`), an upper-case letter followed
  by a lower-case one after an upper-case one (`APIKey` gives `API`, `Key`), letter to digit and digit to letter
  (`password2`, `oauth2Token`). Each word is lower-cased with `ToLowerInvariant`. **(T72b:** this widens the design's
  `_ - .` and camelCase split; it can only add words.)
- **The last key** of a scalar is the last `Text` segment of its key path; indices are skipped, so sequence entries
  are judged under their list's key. A path whose last non-index segment is `Complex`, `Alias` or `Undecodable` has no
  last key, and K can't hit.
- **K hits** when a word of the last key, or two consecutive words, equals an entry, or equals an entry with one `s`
  added to its last word **(T72b:** `api_keys`, `client_secrets`, `tokens`). Entries:
  - words: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `passcode`, `pin`, `secret`, `token`, `apikey`,
    `credential`, `credentials`, `dsn`, `auth`, `otp`, `totp`, `hotp`, `cvv`, `cvc`, `authorization`;
  - pairs: `api key`, `access key`, `secret key`, `private key`, `client secret`, `connection string`, `verification
    code`, `recovery code`, `recovery codes`, `backup code`, `backup codes`, `mfa code`, `sms code`, `security code`;
  - the operator rules file's and the repository file's `key_words` (one word, or a pair written with one space).
- **The pair name** **(T72b**; T72 D2 provides `PairName` for it): a value scalar's `PairName`, split into words, is
  judged by K as the last key is (`env: [{name: DB_PASSWORD, value: x}]`). Exclusions and setting keys still look at
  the last key itself.

### D4. V, Kubernetes, entropy, comments and keys

**V, value shapes, whatever the key** (MiMo r1 C1: fail-closed boundaries; a token is found where it is glued in,
`ghp_….`, `revoked-ghp_…`, `db.ghp_…`, `KEY=sk-…`, a URL query, a file-name-like string). Over-detection is accepted:
`task_live_abcdefgh` hits `sk_live_`. Only `sk-` and `hf_` take a left boundary, **not preceded by an ASCII letter or
digit**, because they end ordinary words (`task-runner`, `flask-app`, `disk-cache`); the detection residual is an `sk-` or
`hf_` token glued straight after a letter or digit (`revokedsk-…`, `xhf_…`), which isn't found (MiMo r2 minor 1). No
shape has a right-hand boundary (the assignment's value rule below included): the run is greedy, so a following `.`,
`-`, quote or letter can't hide it.

**Three copies are judged** (MiMo r2 I1): the decoded value, a copy percent-decoded once (each `%` and two hex digits
read as a byte, the bytes as UTF-8 with replacement; an invalid `%` sequence stays as written), and a copy with every
format character (Unicode category Cf: zero-width spaces and joiners, bidi marks) removed. A hit in any copy is a hit,
and the item is the whole value. So `ghp_%61bcd…`, `https://x.example/cb?k=ghp_%61…` and `ghp_` + U+200B + 36 are hits. The probe while drafting (Python `re`, synthetic tokens) found every glued row of Task 2 and none of `task-runner-abcdefgh`,
`disk-cache-abcdefgh`, `heyJude.mp3.bak` or `sk-SK`. Real formats, from the vendors' documentation: GitHub `ghp_` + 36,
`github_pat_` + 82; GitLab `glpat-` + 20; OpenAI `sk-` and `sk-proj-` + 40 or more with `-` and `_`; Stripe `sk_live_` +
24 or more; Slack `xoxb-`, `xoxp-`, `xoxe-` digits and letters with `-`; Google `AIza` + 35; Hugging Face `hf_` + 34; npm `npm_` + 36;
Shopify `shpat_` + 32; AWS `AKIA`/`ASIA` + 16. "At least 8" covers each.

| Shape | Rule |
|---|---|
| PEM private key | anywhere in the value, lines split on LF, CRLF or CR: a line holding `-----BEGIN ` whose text up to the next `-----` holds `PRIVATE KEY` (`RSA PRIVATE KEY`, `OPENSSH PRIVATE KEY`, `PGP PRIVATE KEY BLOCK`; GLM r2 minor 9) |
| JWT | anywhere, no boundary: `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*` (a real header and payload are each longer than 8) |
| vendor prefix | anywhere, no boundary: one of `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `glpat-`, `glrt-`, `sk_live_`, `sk_test_`, `rk_live_`, `xoxb-`, `xoxp-`, `xoxa-`, `xoxs-`, `xoxe-`, `npm_`, `shpat_`, `AIza`, or an operator `value_prefixes` entry, then at least 8 of `[A-Za-z0-9_-]`; `sk-` or `hf_` not preceded by an ASCII letter or digit, then at least 8 of `[A-Za-z0-9_-]`; `AKIA` or `ASIA`, then at least 16 of `[0-9A-Z]` **(T72b:** the prefixes beyond the design's list, `ASIA`, and the 8-character rest, so `sk-SK` doesn't hit) |
| URL with a password | anywhere: `[A-Za-z][A-Za-z0-9+.-]*://` whose authority (to the first `/`, `?`, `#` or the end) holds an `@`, the part before the last `@` holding a `:` followed by at least one character |
| assignment | `NAME=` with a non-empty **value**: after the `=`, spaces and tabs are skipped; an opening `"` or `'` starts a quoted value that runs to the same quote (or the end); otherwise the value runs to the next `;`, `&`, white space or the end (GLM r2 I-1: `--password="hunter2"`, `-Ddb.password='hunter2'`, `$env:PASSWORD="hunter2"`, `Password= hunter2` hit; `NAME=""`, `NAME=''`, `Password=;` don't). `NAME` is the longest run of `[A-Za-z0-9_-]` before the `=`, standing at the value's start or after white space, `;`, `&`, `?`, `,`, `"`, `'`, `(`, `[`, `{`, `\|`, `<`, `:` or `.`; leading `-` are dropped (`--password=x` gives `password`). `NAME` is compared ignoring case, `-` and `_` alike, and matches when the whole name is one of `access_token`, `refresh_token`, `id_token`, `security_token`, `client_secret`, `api_key`, `x_api_key`, `private_key`, `secret_key`, `access_key`, `sig`, `signature`, `x_amz_signature`, `x_amz_security_token`, `x_goog_signature` or a single-word built-in K word, or when its last word (split on `-`/`_`) is a single-word built-in K word (`DB_PASSWORD`). `key` matches only as the whole name, and only when its value has 20 or more characters. `code` is no name. Only built-in words count, so no file can make the assignment rule an oracle. This covers the design's connection-string rule (`Password=`, `Pwd=`) |

**Kubernetes** **(T72b:** JSON included). Every value scalar at key path `data.<one text segment>` or
`stringData.<one text segment>` of a YAML document, or of a JSON file, whose root mapping holds a scalar `kind` equal
(ordinal) to `Secret`, is a Kubernetes hit, whatever its key. Nested `data:` keys elsewhere are ordinary keys.

**Entropy** (judges value scalars and keys, never comments). A hit when the decoded text has at least 20 code points
(`Rune`s), no white space, both a letter and a digit, none of `/`, `.`, `:`, and a Shannon entropy over its code points
of at least 3.5 bits each. Pure hex (`\A[0-9A-Fa-f]+(?:-[0-9A-Fa-f]+)*\z`, UUIDs included) is no hit when the last
key has a word among `sha`, `hash`, `integrity`, `digest`, `checksum`, `commit`, `revision`, `etag`; elsewhere it is
judged like any value.

**Comments** (`ScannedComment.Text`). A comment is judged by V and by rule C's trigger 1 (a URL or bare host on the
capability-host list, D5) only, in D4's three copies. A hit is one suspicious item at the comment's line, key path
`(comment)`. A leading marker (D6's marker shape) is cut off first, and the rest of the comment is judged; the
marker's `NAME` is judged by V too (MiMo r1 M4: `# tswap: ghp_…` is suspicious). A comment's **matches**, for D7's
output rule, are each hit's whole matched text and its secret-bearing part: the token, the JWT, an assignment's
value, a URL's password, the listed host and the URL.

**Keys** (design ruling R2). A key scalar is judged by V and entropy only, never by K, C or exclusions:

- a V hit: an item, left in place, reason `key` (stored by B3);
- an entropy hit: a suspicious item;
- `KeySegment.Undecodable`: no item; the segment is redacted (D7).

### D5. C, capability URLs

C searches every value scalar's decoded text, not only whole values.

- **A URL** is any substring starting `http://` or `https://` (ignoring case) and running to the first white space,
  `"`, `'`, `<`, `>`, `` ` ``, `)`, `]`, `}`, `,` or `;`.
- **Its host:** the authority (after `://`, to the first `/`, `\`, `?` or `#`), percent-decoded once (an invalid
  `%` sequence stays as written), with U+3002, U+FF0E and U+FF61 read as `.`, lower-cased with `ToLowerInvariant`,
  user info (to the last `@`) and port (`:` and digits at the end; a `[…]` literal keeps its brackets) removed, every
  trailing `.` stripped. An empty host leaves the URL to the bare-host search below, which covers its text.
- **Host candidates:** in a copy of the value with U+3002, U+FF0E and U+FF61 read as `.`, every match, left to right,
  of `(?<![A-Za-z0-9-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`, lower-cased with `ToLowerInvariant`. A **host-looking
  token** is a candidate immediately followed by `/`.
- **The capability-host list:** `ntfy.sh`, `trycloudflare.com`, `ngrok.io`, `ngrok.app`, `ngrok-free.app`,
  `ngrok-free.dev`, `loca.lt`, `hooks.slack.com`, `discord.com`, `discordapp.com`, `hooks.zapier.com`, `nosnch.in`,
  `we.tl`, `wetransfer.com`, `interact.sh`, `oast.fun`, `oast.live`, `oast.me`, `oast.online`, `oast.pro`, `oast.site`,
  `burpcollaborator.net`. A host or candidate is **listed** when it equals an entry or ends in `.` plus one.
- **Hook stems:** `hook`, `webhook`, `callback`, `catch`, `trigger`. **Capability-word stems:** those five and
  `notif`, `notify`, `topic`, `invite`, `shar`, `sign`, `presign`, `capab`.
- **Triggers** (any one is a C hit):
  1. a URL whose host is listed, or a listed host candidate;
  2. a URL with a path segment (the text after the authority to the first `?` or `#`, split on `/` and `\`, each
     segment percent-decoded once and lower-cased) any of whose words (split on every character outside `[a-z0-9]`)
     starts with a hook stem (`catch.php`, `hooks-v2`, `%63atch`, `github-webhook`);
  3. a value holding a URL, a listed host candidate or a host-looking token, under a key path any word of any of whose
     `Text` segments (D3's words) starts with a capability-word stem (`webhooks_url`, `notifications.url`).
- **The fallback** (not a C hit): a value scalar under such a key path with no C hit, if it is a non-empty **string
  scalar** (a JSON string; in YAML, any non-plain scalar, and a plain one that D6's resolver doesn't type as null,
  bool, int or float), sequence entries included.
- What keeps a C hit from conversion is D6's table and nothing else; what C stores is the whole value.
- **The residual**, stated: a capability URL on an unlisted host, with no hook word in its path, under a key path
  without a capability word, matched by no K, V or Kubernetes rule, is neither stored nor reported
  (`alerts_url: https://notify.internal/our-team-alerts-private`).

### D6. Exclusions, the compound rule, and each scalar's outcome

**Value exclusions** (the whole value only):

- empty; a YAML plain scalar that resolves to null or bool under YAML 1.2 or 1.1; a `tag:yaml.org,2002:null` or
  `tag:yaml.org,2002:bool` tag; JSON `true`, `false` and `null`;
- `\A\$\{[A-Za-z_][A-Za-z0-9_.-]*\}\z`;
- `\A\$?\{\{[ \t]*\.?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*[ \t]*\}\}\z` (`{{ .Values.x }}`,
  `${{ secrets.X }}`);
- `\Avault:[A-Za-z0-9_./#-]+\z`; `\Aref\+[A-Za-z][A-Za-z0-9+.-]*://\S*\z`;
- in JSON, a string that is a marker of D6's marker shape whose words include `json`.

**The marker shape**, stated once and provisional until B3 swaps in T73's grammar (GLM r1 minor 13):
`\A\s*tswap\s*:\s*(?<name>[A-Za-z0-9_-]{1,64})(?<words>(?::[a-z0-9]+)*)\s*\z` over a YAML comment's `Text`
(which has no `#`), and the same with a required leading `#` (`\A#\s*tswap…`) over a JSON string's decoded value
(GLM r2 minor 1: `"tswap: db:json"` is no marker). D4's comment rule uses its prefix
(without `\z`); D6's JSON exclusion and D10's targets use the whole.

Anything else around or between references (`${PASSWORD:-hunter2}`, `prefix-${{ secrets.X }}`, two references) is an
ordinary value. Stated residual: `${hunter2}` is a reference by this grammar.

**The resolver** (`TswapCore/Extract/PlainScalarTypes.cs`, **T72b**): YAML 1.2.2 core and YAML 1.1 null and bool, and
1.2 core int and float, exactly as the design's `plain-type` section pins them, plus `IsLeadingZeroInteger`
(`\A[-+]?0[0-9]+\z`). T73's full resolvers are T73's; the controller decides whether to merge the two copies after both
land.

**Key exclusions:** built-in, the last key has the word `existing`, or its last word is `name`, `ref`, `file` or `path`;
the operator's, a word or two consecutive words of the last key equal an `exclude_keys` entry.

**The table** (design, "Precedence"). The first row that applies picks the row:

| Row | K | V | Kubernetes | C, triggers 1-2 | C, trigger 3 only | fallback | entropy |
|---|---|---|---|---|---|---|---|
| a value exclusion | silent | `excluded-shape` | silent | converted | converted | silent | silent |
| the operator's `exclude_keys` | silent | `excluded-shape` | `excluded-shape` | suspicious | silent | silent | suspicious |
| a built-in key exclusion | silent | `excluded-shape` | `excluded-shape` | converted | converted | suspicious | suspicious |
| none | converted | converted | converted | converted | converted | suspicious | suspicious |

**The compound rule:** every hit on the value takes its cell in that row; the outcome is the strongest cell
(converted, then `excluded-shape`, then suspicious, then silent). F and its column are B3's.

**Outcomes, in this order** (T72b's D5 order of the design's refusal table):

| Rule | Action, reason | Stored (B3) |
|---|---|---|
| silent | no item | |
| suspicious | `suspicious`, no reason, no name | no |
| `Value` null (a JSON string `JsonScalarReader` couldn't decode), or longer than `Validation.MaxIngestedLength` (made `internal`) | left in place, `not-storable` | no |
| outcome `excluded-shape` | left in place, `excluded-shape` | yes |
| a Kubernetes hit under `data` | left in place, `k8s-data` | yes |
| YAML: marker-shaped text (`#\s*tswap\s*:`) anywhere on a line the value's span touches | left in place, `marker-text` | yes |
| YAML plain, `PlainScalarTypes.IsLeadingZeroInteger` | left in place, `ambiguous-number` | yes |
| position `Flow` | left in place, `flow` | yes |
| position `SequenceEntry`, `OwnLine`, `Properties`, `DocumentRoot` | left in place, `position` | yes |
| style `Literal` or `Folded` | left in place, `block` | yes |
| otherwise (YAML `KeyLine` plain, single or double; JSON) | converted | yes |

- `cause: "capability-url"` is set on a converted item when the value has a C hit and no K, V or Kubernetes hit at all
  (silenced or not). No other output names a rule.
- **Planned values** are the decoded values of every item that would be stored. Two items with ordinally equal values
  are one secret (D7).

### D7. Key paths, redaction and names

- **The output rule, stated once** (design ruling R2 as amended by the owner on 2026-12-06; MiMo r2 C1, C2, GLM r2
  C-1, C-2, MiMo r3 F1, GLM r3 R1/R2). Every component extract prints that comes from a scanned file, an attach entry
  or a rules file is made only by `OutputRedaction.Render` (`TswapCore/Extract/OutputRedaction.cs`) and carried as
  `RedactedText`, whose only constructor is there; the text report, the `--json` records, notes, rule lines, stderr
  lines and exception texts take `RedactedText` for every such field, so nothing file-derived reaches output another
  way. The components: key segments, key-path texts, location keys (D9), names, field names, marker names (D10
  targets) and the advice's `<k>` (D11).
  - **Paths are the one exemption, as a class** (the design's stated limit; MiMo r3 F5): every path and file or folder
    name, wherever printed (display paths, the `<file>` of a rule line, `<real path>` and `<folder>` in D8 and D9
    warnings, the folder in `operatorRulesReason`, a name's stem prefix), is `RedactedText.Path` and is not judged.
  - **Two classes of member** (owner decision 2026-12-06, GLM r3 R2):
    - **S, hit values:** the decoded value of every **non-empty** value scalar with a hit of any rule (MiMo r4 C1: an
      empty string would match everything; `password: ""` is a silenced hit) (K, V, Kubernetes, C, the C
      fallback, entropy), whatever its outcome (converted, left in place, `not-storable` when decoded,
      `excluded-shape`, suspicious, or silent because an exclusion silenced the hit); each D4 copy of those that
      differs; each suspicious comment's matches (D4), and, for a match found in a transformed copy, the raw comment
      text it was decoded from (the decoder keeps an offset map; MiMo r3 m1); the text of each key with a V or entropy
      hit; and, for a Kubernetes `data:` value, its strict base64 decoding (RFC 4648 with padding, no white space;
      .NET's decoder ignores white space, so that is checked first) when it is non-empty valid UTF-8 (MiMo r4 I1: the
      secret's plaintext; MiMo r5 C-ii). S
      members match by **containment, at any length**.
    - **N, no-hit values:** the decoded value of every other non-empty value scalar (no rule hit; value exclusions
      included). N members match only as a **whole token**: an occurrence, found ignoring case, for which
      `TokenBoundary.IsDelimited` holds (`TswapCore/Fingerprints/TokenBoundary.cs:46`; `-` and `_` are word
      characters), in the raw text and in `NameForm`, **at every length** (owner decision 2026-12-06). This is modelled
      on the `elsewhere` scan's `ShortValueMatching.WholeToken` and T30's rule for `redact` and `run`, with one
      difference: those apply the boundary only to values shorter than 8 characters and match values of 8 characters or more anywhere
      (`TokenBoundary.cs:11-15`, `Validation.cs:169-176`); N applies it at every length, so T30's matcher can't be
      reused as it is (MiMo r4 I2, GLM r4 M-2).
    - **The stated residuals, all of them** (MiMo r5 F2): (1) an undetected secret glued inside a key word
      (`xhunter2y` beside `note: hunter2`; `mysql_root_password` beside `user: root`; at any length,
      `xhunter2hunter2y` beside `note: hunter2hunter2`); (2) a form that spans a position, a generated text or the stem
      (`items3` across `items[3]`; MiMo r4 m3); (3) a form that coincides with text tswap writes itself (MiMo r6 M1, GLM
      r6 M-2): D7's generated text, which is never judged (below), fixed report text, a JSON property name, a line
      number or a count; any of these that happens to spell a value prints (`pin: 1a2b` beside a name hashed
      `1a2b3c4d`; `password: files` beside the dry-run line), the price of names over 64 characters, of positions and of
      a readable report; (4) a key holding a spelling of a plain hit value that no form covers, such as hex
      (`7333637233742d7077` beside `pin: s3cr3t-pw`), base32 or another encoding, or wrapped base64 (other base64 spellings
      are caught: padded base64url contains the unpadded form, and unpadded standard base64 has the canonical base64 form's
      `NameForm` (`Pj4+YQ` and `Pj4+YQ==` both give `pj4-yq`; `YWI/ZGU` and `YWI/ZGU=` both give `ywi-zgu`; GLM r10
      n-1); MiMo r8 R-2, GLM r8 M-1, r9 m-5), or a re-spelled value (`s3cr3t_pw`
      beside `pin: s3cr3t-pw`) (GLM r7 M-1, M-2); and a
      `data:` value whose base64 is wrapped, unpadded or base64url, which adds no decoded member (MiMo r5 C, r6 C1, GLM
      r6 M-1: the canonical base64 and the unpadded base64url are forms, `SecretVariants.cs:105-111`). Paths are the
      exemption above, not a residual. Residuals (1) and (2) amend design ruling R2 ("contains a value of the run"),
      recorded for #518.
  - **The forms** of a member: itself, its NFC and NFD forms, and the texts of `SecretVariants.For` (raw, ignoring
    case). `NameForm` is the name-part transformation below (lower-case, `[^a-z0-9_-]` to `-`, runs collapsed, ends
    trimmed). Every form's `NameForm`, the `SecretVariants.For` texts' included (GLM r9 m-5, fail-closed), when not empty, are also compared with the component's
    `NameForm`: contained (S) or a whole token (N), so `Secret` against `secret` and `x.y` against `x-y` match (MiMo r4
    m4, GLM r4 M-6). A component is also compared in two copies, made with D4's decoders (MiMo r5 B): once
    percent-decoded, so a key holding `hunter%32` meets `hunter2` (MiMo r4 I1), and with format characters removed, so
    `hun` + U+200C + `ter2` meets it too (MiMo r5 C-i). Each copy gets both comparisons, raw and `NameForm` (GLM r6
    M-6). "D7's comparisons" means all of these.
  - **Per part, then whole** (R1, no relaxation): each key segment is judged on its own and a match prints `[key]`;
    each name part (a key segment's part) likewise prints `key`. Then the rendered component is re-checked with every
    replacement, generated text and exempt path read as a break that matches nothing: in the raw text a U+FFFF, which
    `IsDelimited` reads as a non-word neighbour; for `NameForm`, each unmasked run is transformed and compared on its
    own, so a mask can't bridge two runs (MiMo r4 m1). Only if a form survives (a match across segments, `a.b` with a
    value `a.b`) does the whole key-path text or location key become `[key]`, or the whole key-derived part of a name
    one `key` (so `x.y` collapses to `…-key`; GLM r4 M-5).
  - **Generated text is never judged or redacted** (MiMo r4 C2, GLM r4 I-1): the replacements `[key]`, `[complex]`,
    `[alias]` and `key`; the empty part's `x`; the positions, an index `[n]`, `docN`, a location key's `@<document>`
    and `~N`; and a name's collision `-N` and its 8-hex shortening hash, both assigned after the re-check. With the stem,
    they are final (residual (3)).
  - A field name or marker name that matches makes that item not exist (D10); a location in a rule line or note that
    matches is replaced as D10 and D11 say; a `<k>` that matches gives the "move it out" advice.
  - **Matching cost:** the members' forms go into one case-insensitive multi-pattern search
    (`SearchValues.Create(forms, StringComparison.OrdinalIgnoreCase)`), built once per run (skipped for an empty set,
    which `Create` refuses). It returns only an offset, so at each hit every form matching there is found again, the S
    or N rule applied to each, and the scan goes on past a hit that fails `IsDelimited` (GLM r3 M-9, GLM r4 M-3).
  - **The cost, accepted:** an S value redacts every key holding it, at any length (`pin: 1` redacts `v1`); an N value
    redacts a key only where it stands as a whole word (`depends_on: [db]` redacts `services.db`). Detection always
    judges the raw keys; only output is redacted.
- **Key-path text, one form for every output** (the report, `--json`, the rule line). Text segments are joined by
  `.`, indices written `[n]`; in a key's text `\`, `.`, `#`, `[`, `]`, `~` and `@` are written `\\`, `\.`, `\#`, `\[`,
  `\]`, `\~` and `\@`. A redacted or undecodable segment is written `[key]`, a complex key `[complex]`, an alias key
  `[alias]`, all unescaped **(T72b**: so none can be mistaken for a key spelled the same, which prints escaped). An
  empty path is `(root)`; a comment is `(comment)`. Every rendered component then passes `Validation.TerminalSafeLine`,
  in the text report and `--json` alike (one form; MiMo r2 minor 4), and so do JSON `path` fields.
- **`document`** is the reader's document number (JSON 1; a comment item 0). **`duplicate`** is n for the n-th value
  scalar with the same key-path text in that document, in source order, from 1 (a comment item 0).
- **Names** (design, "Ingest"; stored items only): `<prefix>-[docN-]<path parts>`.
  - **The prefix** is the sanitised `--prefix`, or else the file's stem (the name without its last extension). When
    the stem is generic (ignoring case: `values`, `config`, `settings`, `secrets`, `appsettings`, `application`, or
    one of them followed by `-`, `_` or `.` and more), the prefix is the real parent folder's name, `-` and the stem.
  - `docN` for documents 2 and later; then each segment: a text segment's text, an index's number, `key` for a
    redacted, undecodable, complex or alias segment (D7's output rule judges each part).
  - **Each part** is lower-cased with `ToLowerInvariant`, every character outside `[a-z0-9_-]` becomes `-`, runs of
    `-` collapse, the ends are trimmed, and an empty part is `x`. Parts are joined with `-`.
  - **Over 64 characters:** the first 55, `-`, and the first 8 lower-case hex digits of SHA-256 over the UTF-8 of the
    whole name.
  - **Within the run**, in file order, on the rendered (redacted) names (GLM r3 M-2): an item whose value equals an
    earlier stored item's takes that name (`reused: run`); otherwise a name already given to another value takes `-2`,
    `-3`, … (each shortened again) until free (`reused: new`).
  - Every name passes `Validation.ValidateName`.

### D8. R5, the namespace proof, and hardening

**Hardening.** `ProcessHardening.HardenExtract(Action<string> warn)` (new; `HardenExtract(warn, Steps, Platform)` for
tests), each step best effort with one warning:

- Linux: `Steps.MakeNonDumpable`; on failure `Warning: couldn't make this process non-dumpable (prctl PR_SET_DUMPABLE
  failed); a process of this user may be able to read the values extract parses.`
- macOS: `Steps.DenyAttach`, with `HardenHolder`'s existing warning text (`ProcessHardening.cs:57`).
- Windows: `Steps.DenyProcessAccess`, with `HardenHolder`'s existing warning text (`ProcessHardening.cs:63`).

`ExtractCommand` calls it through `internal static Action<Action<string>> Harden = ProcessHardening.HardenExtract;`,
which in-process tests replace (the test host must stay dumpable). A dry run unlocks no vault, so it hardens at start.
R5's pidfd ioctl still works on a non-dumpable process: `ptrace_may_access` passes for the caller's own thread group.

**The probe** (`TswapCore/Extract/NamespaceProbe.cs`, Linux only), through the seam `INamespaceCalls`
(`PidfdOpenSelf`, `Ioctl`, `FsMagic`, `Inode`, `Close`, each returning a value or an errno), held in
`internal static INamespaceCalls NamespaceProbe.Calls` (real by default; tests set it in `StaticSeamCollection` and
reset it in `finally`). No environment variable can change it.

- **User:** `syscall(434, getpid(), 0)` (pidfd_open on x86-64 and arm64; imported with fixed integer parameters,
  which both 64-bit Linux ABIs pass like the variadic call); `ioctl(pidfd, 0xFF09)` (`PIDFD_GET_USER_NAMESPACE`); on
  the namespace descriptor `fstatfs` (`f_type`, 8 bytes at offset 0) must be `0x6e736673`, `ioctl(fd, 0xB703)`
  (`NS_GET_NSTYPE`) must return `0x10000000` (`CLONE_NEWUSER`), and the inode must be `0xEFFFFFFD`.
- **Mount**, only after a proved user namespace: `ioctl(pidfd, 0xFF03)` (`PIDFD_GET_MNT_NAMESPACE`), then the same
  checks with `0x00020000` (`CLONE_NEWNS`) and inode `0xEFFFFFF8`.
- On each namespace descriptor the checks run in this order, the first failure deciding: `fstatfs` and its magic, then
  `NS_GET_NSTYPE`, then the inode (GLM r1 minor 10: a wrong magic with a foreign inode is the catch-all).
- The inode is read with `statx(fd, "", AT_EMPTY_PATH = 0x1000, STATX_INO = 0x100)`, `stx_ino` at offset 32, as
  `BrokerNative.Identify` reads it (`BrokerNative.cs:278-292`): `fstat`'s `st_ino` without depending on glibc's
  `fstat` export. Every descriptor is closed at once. No `uname()`, no `personality()`, no path.
- **Probed on Linux 7.3.3 while drafting** (Python, `os.pidfd_open` and `fcntl.ioctl`): user `0xeffffffd`, magic
  `0x6e736673`, type `0x10000000`; mount `0xeffffff8`, type `0x20000`. Under `unshare -U` the user inode was
  `0xf0001903` and the mount inode still `0xeffffff8`.

**Outcomes and reasons** (the reason texts are the design's):

| Outcome | Reason |
|---|---|
| both inodes right, every check passed | proved |
| `ENOSYS` from pidfd_open, or `ENOTTY` from the user ioctl | `this kernel can't prove it (Linux 6.17 or later is needed)` |
| the user inode isn't `0xEFFFFFFD` | `extract isn't running in the system's own user namespace (a container, a sandbox or 'unshare')` |
| user proved; the mount inode isn't `0xEFFFFFF8`, or `ENOTTY` from the mount ioctl | `this kernel can't prove the mount namespace, or extract runs in a container (Linux 6.17 or later is needed)` |
| anything else: any other errno, a failed `fstatfs` or `statx`, a wrong magic or type | `the check couldn't be completed here (a sandbox may block it, or the kernel lacks user namespaces)` |

**What extract does with it** (Linux):

- proved: the operator rules file is opened and judged (D9);
- not proved: the file is **never opened**; the built-in rules plus the repository's `key_words` apply; stderr gets
  `Warning: tswap's operator detection rules (/etc/tswap/detection-rules.json) were not applied: <reason>. extract
  used its built-in rules only, so the operator's extra rules and exclusions don't apply.`; `operatorRules:
  "unverified"` with `operatorRulesReason`; exit at least 2.

macOS has no R5: the file is judged on D9's checks alone. Windows reads no file: `operatorRules: "unsupported"`,
reason `not supported on Windows`, no exit effect. A test seam `DetectionRulesFile.Location.Platform` lets Linux tests
play macOS and Windows. **Only R5, the operator and repository files and hardening take their platform from it**; D2's
Unix rows (hard links, owner, mode) follow the real OS, as `ExtractInputsTests`' `[UnixFact]` rows do, so a test that
sets `Platform = Linux` over real temp files still reads them on Windows (GLM r10 I-1).

### D9. Rule files, attach entries and `extract rule`

**The two files** (design, "Rule files"):

| File | May hold |
|---|---|
| operator rules file `/etc/tswap/detection-rules.json` (Linux, macOS) | `key_words`, `value_prefixes`, `exclude_keys`, `exclude_paths`, `attach_settings` |
| repository file `.tswap/detection.json` at a work tree's root | `key_words` only |

**The operator file's trust checks** (design, "Rule files"), in this order; the first failure is the
reason:

1. `realpath(3)` of the path; `ENOENT` or `ENOTDIR`: no file, `operatorRules: "none"`, silently; another error:
   `can't be resolved`;
2. every folder from the real path's parent up to `/` (`lstat`): a folder, owned by uid 0, not group- or
   other-writable (`<folder> is a symbolic link`, `is not owned by root`, `is writable by its group or others`,
   `can't be checked`);
3. the file opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, then on that descriptor: a regular
   file, owned by uid 0, not group- or other-writable (`isn't a regular file`, `is not owned by root`, `is writable by
   its group or others`, `can't be opened`);
4. read from that descriptor, at most 64 KiB plus one byte (`can't be read`).

A failure is not an error: stderr gets `Warning: /etc/tswap/detection-rules.json (<real path>) is ignored: <reason>;
extract applies the built-in rules only, so the operator's extra rules and exclusions don't apply, and excluded files
are read.`, `operatorRules: "ignored"` with the reason, exit at least 2. There is no hard-link condition. A file that
passes and then fails validation is exit 1 for the whole run.

**The seam:** `internal static DetectionRulesFile.Location` is a record holding the path, an `IRulesFileSystem`
(`RealPath`, `LStat`, `OpenNoFollow` returning the descriptor's type, mode and owner, `Read`, plus the write-side calls
below), the platform, `TrustedOwners` (default `{0}`) and `TrustRoot` (default `/`, where the folder walk stops). The
real file system is over libc; a test may use it with `TrustedOwners = {0, its euid}` and `TrustRoot` = its temp folder
(GLM r1 I-6), so the production open and descriptor checks run against real files. A test file system records every path it is asked about, so a test
can assert the rules path was never touched. Tests set it in `StaticSeamCollection` and reset it in `finally`.

**The repository file** for each input's work tree is loaded once: missing, nothing; a symbolic link, exit 1 (`<path> is
a symlink; detection.json must be a regular file.`); unreadable, exit 1 (`<path> can't be read.`); otherwise
validated. A key other than `key_words`: exit 1 with `<path>: '<key>' isn't allowed here; value prefixes and exclusions
go in tswap's own rules (sudo tswap extract rule add …).`, `<key>` as the next paragraph says.

**Validation, both files, fail closed** (exit 1; `<path>` is the full path; `i` is 0-based). **`<key>` is never a
property name from the file** (MiMo r3 F1: the repository file is agent-writable, and its property names could spell a
value or a token): it prints as the list name when the property is one of `key_words`, `value_prefixes`,
`exclude_keys`, `exclude_paths`, `attach_settings` (tswap's own text), and otherwise as `property <n>` (1-based, in
file order). No entry text is printed either: every message names a list and an index. (A design amendment for the
controller: the design's repository-file message prints the property name.) A leading UTF-8 BOM is skipped. Parsing is `JsonDocument.Parse` with
no comments and no trailing commas, inside its own catch; its message is never kept.

| Problem | Message |
|---|---|
| larger than 64 KiB | `<path>: larger than 64 KiB.` |
| not strict UTF-8, or not JSON | `<path>: not valid JSON (line L).`, or `<path>: not valid JSON.` without a line |
| the top level isn't an object | `<path>: the top level must be a JSON object.` |
| a property twice | `<path>: '<key>' appears twice.` (`property <n>` numbers the second occurrence) |
| a key the operator file may not hold | `<path>: '<key>' isn't one of key_words, value_prefixes, exclude_keys, exclude_paths, attach_settings.` |
| a list that isn't an array | `<path>: '<key>' must be a list.` |
| a `key_words`, `value_prefixes`, `exclude_keys` or `exclude_paths` entry that isn't a string, or is empty | `<path>: '<key>'[i] isn't a string.` / `<path>: '<key>'[i] is empty.` |
| a `key_words` or `exclude_keys` entry that isn't one or two words of `[a-z]+` or `[0-9]+`, one space between | `<path>: '<key>'[i] must be one or two words, each all lower-case letters or all digits, separated by one space.` |
| a `value_prefixes` entry outside `\A[!-~]{3,32}\z` | `<path>: 'value_prefixes'[i] must be 3 to 32 printable ASCII characters without spaces.` |
| an `exclude_paths` entry with an empty segment, `.`, `..`, a leading `/`, `\`, a character outside `[!-~]`, or `*`, `?`, `[`, `]` other than a final `/**` | `<path>: 'exclude_paths'[i] must be a relative path with '/' between folders, optionally ending in '/**'.` |
| an `attach_settings` entry `AttachEntry.Parse` refuses | `<path>: 'attach_settings'[i] <its reason>.` |
| two `attach_settings` entries with one `location` or one `id` | `<path>: 'attach_settings'[i] repeats the location of [j].` / `… the id of [j].` |

A duplicate entry in another list, or a `key_words` entry equal to a built-in word, loads with a warning on stderr
(`Warning: <path>: '<key>'[i] repeats '<key>'[j]; it counts once.` / `Warning: <path>: 'key_words'[i] is built in
already.`). `exclude_paths` matching is ordinal and case-sensitive on every file system; `foo/**` matches everything
below `foo`; an entry without `/**` names one file.

**`AttachEntry`** (`TswapCore/Extract/AttachEntry.cs`): the one parser and printer of the design's grammar, used by the
file load, `rule remove attach-setting` and the rule line (B3 adds `rule add|move` and fill-time matching on it).

- An entry is a JSON object with exactly `id` (`\A[0-9a-f]{16}\z`), `location` and `value_mac` (`\A[0-9a-f]{64}\z`).
- `location` is at most 512 characters of `[ -~]` and reads `<file>#<key part>`, split at the first `#`:
  - `<file>`: starts with `/`; its `/`-separated segments are non-empty, not `.` or `..`; no trailing `/`;
  - `<key part>` = `<element> *( "." <key> | <index> ) "@" <document> [ "~" <ordinal> ]`, where `<element>` is a
    `<key>` or an `<index>`; `<key>` is one or more of `[!-~]` other than `\ . # [ ] ~ @`, or `\` followed by one of
    those seven; `<index>` is `[0]` or `[` `[1-9][0-9]{0,8}` `]`; `<document>` is `[1-9][0-9]{0,8}`; `<ordinal>` is
    `[2-9]` or `[1-9][0-9]{1,8}`.
- `Parse` returns the entry or one reason, from this list, the first that applies: `isn't an object`, `must hold
  exactly id, location and value_mac`, `has a malformed id`, `has a malformed value_mac`, `has a location over 512
  characters or outside printable ASCII`, `has a location without '#'`, `has a location whose file isn't an absolute
  path without empty, '.' or '..' segments`, `has a malformed key path, document or ordinal`.
- `Print(realPath, location key)` gives the printed form, or null when the file holds `#` or a character outside
  `[ -~]`, or the key path holds a redacted, undecodable, complex, alias or empty segment, or a key with white space
  or outside `[!-~]`. A printed form is used only when `Parse` reads it back to the same file and key part.

**`extract rule`**:

- **Forms:** `extract rule list`; `sudo tswap extract rule add|remove <kind> <text>` with kind `key-word`
  (`key_words`), `value-prefix` (`value_prefixes`), `exclude-key` (`exclude_keys`), `exclude-path` (`exclude_paths`);
  `sudo tswap extract rule remove attach-setting <location>`. Anything else is a usage error, except the two forms of
  the next bullet (MiMo r2 minor 2).
- **The help text** (design, "Rule files"; MiMo r1 I3): `extract rule`, `extract rule --help` and every `rule` usage
  error print, after the usage, `A rule is a word or a short prefix, never a whole value: it sits in argv, your shell
  history and a world-readable file.` (`--help` and no further word exit 0, a usage error exit 1.)
- **Not in this version** (GLM r17 M-6): `rule add attach-setting` and `rule move …` refuse before anything else, exit 1,
  with `'tswap extract rule add attach-setting' and 'rule move' aren't in this version: they need the vault. Nothing
  was read or written.` B3 removes this.
- **Order:** the form; then Windows (`list` prints `(not supported on Windows)` for the operator file; `add` and
  `remove` refuse: `extract's operator rules aren't supported on Windows: tswap can't yet check that a file there can
  be changed only by administrators.`); then, on Linux, R5's user check (refusal texts below) and the mount warning;
  then, for `add` and `remove`, `ctx.RequireSudo("extract rule add")` (or `remove`); then the text's validation (D9's
  rule for that list, the message without its `<path>: '<key>'[i]` prefix); then the write.
- **R5 for the `rule` commands:** a user namespace not proved refuses, exit 1, nothing read or written:
  `This command runs only in the system's own user namespace, not inside a container's or 'unshare''s: there, file
  ownership can be faked. Nothing was read or written.`, or, for the kernel reason, `This command needs Linux 6.11 or
  later to check that it runs in the system's own user namespace. Nothing was read or written.` A proved user
  namespace with an unproved mount namespace runs, with stderr `Warning: tswap can't prove this is the system's own
  mount namespace (Linux 6.17 or later, outside any container). The rules file seen here may not be the host's, and
  extract applies it only where it can prove both.`
- **The write** (`add`, `remove`; nothing else in the user's folders is resolved or touched):
  - `/etc/tswap` missing: `mkdir` 0700, checked to be root's, then `chmod` 0755; `EEXIST` (a concurrent run made it)
    goes on as for an existing folder. An existing root-owned folder that passes the checks with mode 0700 (a crash
    between the two steps) is chmodded 0755 (MiMo r2 minor 6). An existing folder that fails the trust checks refuses, naming the reason;
  - the lock `/etc/tswap/detection-rules.json.lock` through `UnixLockFile.TryTake`; a pre-existing lock that isn't
    root's 0600 regular file refuses; held elsewhere: `Another 'tswap extract rule' change is running; try again when
    it has finished.`;
  - under the lock: every `.detection-rules.json.<8 hex>.tmp` in `/etc/tswap` is removed; the current file must pass
    the trust checks and validation, else the command refuses with that reason;
  - idempotent: `add` of an entry already there or `remove` of one that isn't prints `'<text>' is already in <list>;
    nothing changed.` / `'<text>' isn't in <list>; nothing changed.`, exit 0, and writes nothing;
  - otherwise `.detection-rules.json.<8 random hex>.tmp` is created exclusive with mode 0600 (`UnixCreateMode`),
    written (`DetectionRulesJsonContext`, snake_case, indented, all five lists always written in the table's order),
    fsynced, `chmod` 0644, renamed over the file, and the folder fsynced (`UnixDirectoryFsync.TryFsync`, best effort:
    it never throws, so the rename is the commit point; MiMo r1 M9). A failure before the rename deletes the temporary
    file in a `finally`. It prints `Added '<text>' to <list> in /etc/tswap/detection-rules.json.` /
    `Removed …`.
  - `remove attach-setting` matches the entry whose `location` equals the text (which must pass `AttachEntry`'s
    location grammar). It needs no vault and no terminal. Its output is the same `Removed …` line and idempotent note,
    with `<list>` `attach_settings` (GLM r3 M-8).
- **`rule list`** needs no sudo and no vault and writes nothing. It prints, each component through
  `Validation.TerminalSafeLine` before the line is composed (never the composed line; MiMo r8 R-3, GLM r8 M-2): the built-in key words and pairs, vendor prefixes and key exclusions; the operator file
  as `<path>` and its lists, or `(none)`, `(ignored: <reason>)`, `(invalid: <reason>)` or `(not supported on Windows)` (where only the
  mount namespace is unproved, the file is listed after the mount warning); each `attach_settings` entry as `<id>  <location>`, **never its `value_mac`**; then
  the current folder's repository file as `<path>` and its `key_words`, or `(none)`, or `(invalid: <reason>)`. Exit 0.
- `rule list` and the scan read the operator file the same way (one `DetectionRulesFile.LoadOperator` call).

### D10. Settings beside a secret (suggest-only)

The design's section of that name, built vault-free. Nothing here changes what is stored.

- **A setting key:** the last key's last word (D3) is one of `url`, `uri`, `endpoint`, `host`, `hostname`, `port`,
  `realm`, `region`, `issuer`, `audience`, `scope`, `scopes`, `ttl`, `timeout`, `expiry`, `expires`, `lifetime`,
  `interval`, `policy`, `rotation`, `count`, `length`, `size`, `min`, `max`, `format`, `type`, `kind`, `algorithm`,
  `alg`, `version`, `encoding`, `mode`, `enabled`. The list is closed.
- **A candidate:** a value scalar with an item that would be stored, a K hit that survives D6's table, a setting key,
  and a setting shape. Its **shape** is the first that matches, in this order:
  1. `url`: an absolute `http` or `https` URL that `System.Uri` parses; no `\`, no white space at either end; no user
     info, query or fragment (a bare `?` or `#` counts); at most 2048 characters; its host passes the host rule; every
     path segment as written (between the authority and the end; empty ones skipped), percent-decoded once, is
     word-shaped, case-sensitive **(T72b)**; a `.` or `..` segment, plain or encoded, refuses it; no word of a segment
     (D5's split) starts with a hook stem;
  2. `number`: under a last word of `port`, `ttl`, `timeout`, `expiry`, `expires`, `lifetime`, `interval`, `count`,
     `length`, `size`, `min`, `max`, `version`: `\A[0-9]{1,5}\z`, `\A[0-9]{1,5}\.[0-9]{1,3}\z`, or, under the six time
     words only, `\A[0-9]{1,5}(?i:ms|s|m|h|d)\z`;
  3. `boolean`: `true` or `false`, ignoring case (a string scalar; a typed bool is a value exclusion);
  4. `identifier`, ignoring case: `bearer`, `basic`, `digest`, `jwt`, `oauth`, `oauth2`, `oidc`, `saml`, `hs256`,
     `hs384`, `hs512`, `rs256`, `rs384`, `rs512`, `es256`, `es384`, `es512`, `ps256`, `eddsa`, `sha1`, `sha256`,
     `sha512`, `aes-128-gcm`, `aes-256-gcm`, `pbkdf2`, `argon2id`, `bcrypt`, `scrypt`, `none`, `strict`, `lax`,
     `required`, `optional` (33);
  5. `host`: no white space at either end; `new Uri("http://" + value)` parses with `AbsolutePath == "/"` and no user
     info, query or fragment (as for `url`, a bare `?` or `#` counts); and its host passes the host rule.
- **The host rule** (`Uri.Host`, read once): `localhost`; or a host `System.Uri` types `IPv4` **whose authority host
  text as written (before an optional `:port`) is a dotted quad**, `[0-9]{1,3}(\.[0-9]{1,3}){3}`, each number at most
  255, with no fallback to the DNS rule (**the IPv4 fix, T72b**: `246813`, `12`, `127.1`, `10.1`, `127.0.1` and
  `0x7f.1` fail); or a `Dns` host of two or more labels, each word-shaped, not all of them digits. No trailing dot, no
  empty label, not on the capability-host list; IPv6 and `xn--` labels never pass; an optional numeric port is allowed.
- **Word-shaped**, for a label or a decoded segment: `\A\.?[a-z]+(?:[-_.][a-z]+)*\z` with at most 32 characters; or
  `\Av[0-9]{1,2}(?:\.[0-9]{1,2})?\z`; or one of `oauth1`, `oauth2`, `saml2`, `auth0`; or at most 3 digits.
- **Never suggested** when any vault-free cause holds: a V hit; an entropy hit; `FieldSecretCheck.LooksRandom`; a
  Kubernetes hit; a C hit; an exclusion; a word of any `Text` segment of the key path that is, or starts with, `pin`,
  `passcode`, `otp`, `totp`, `hotp`, `code`, `cvv` or `cvc`; a capability word in the key path; a redacted segment
  anywhere in the key path; a field name (`AttachFieldName` of the key) that D7's output rule matches (MiMo r3 F3; **T72b**, a design amendment for
  the controller; GLM r4 M-7);
  **F and `FieldSecretCheck` against the run's other values**: the value equals, or
  `FieldSecretCheck.Refusal(index, null, …)` finds in it, a planned value or a suspicious value scalar's value **other
  than its own value** (every item holding exactly the candidate's value is left out of its index; GLM r1 I-3, so
  `token_url: https://auth.example.com/oauth/token` beside `token_issuer: https://auth.example.com` is never
  suggested, while two settings both `12` still are; suspicious values added per MiMo r1 M5). The design's literal
  "this run's planned values" would refuse every candidate, which is itself planned. The index is fingerprinted in
  process under a random key, as `Redact.WithMatcher` does (`Redact.cs:80-100`). B3's `rule add` and fill-time check
  use the full index, the vault's included.
- **Targets** of a candidate: the other items in the same mapping (the same document and the same `KeyPath` object as
  `Path.Parent`, which the readers share between siblings, `YamlScalarReader.cs:179`, `JsonScalarReader.cs:260`; a
  document root value has no mapping and no target; MiMo r1 M2) that would be stored and are
  **not** candidates **(T72b**: two settings alone don't target each other), and the names of valid markers there
  (YAML: a sibling value whose last line holds a comment of D6's marker shape; JSON: a sibling string of that shape with
  the word `json`; in both, words including neither `previous` nor `discarded`, and a `NAME` with no V or entropy hit
  that D7's output rule doesn't match: such a marker is no target, and its name is never printed; MiMo r2 C1). B3 inherits "targets exclude
  candidates". The **stem** is the key's words before the setting word; the value goes to every target whose
  last key's words start with the stem, or to every target when none does or the stem is empty. A burned or deleted
  secret can't be judged without the vault: B3's.
- **Suggested** = a candidate, not never-suggested, with at least one target.
- **The rule line** for a suggestion: `sudo tswap extract rule add attach-setting '<entry>'` (POSIX single quotes, `'`
  written `'\''`), `<entry>` from `AttachEntry.Print`. The first of these that applies replaces it:
  1. operator rules `unverified`, `ignored` or `unsupported`: `(operator rules aren't applied here: <reason>)`;
  2. macOS: `(attach entries can't be made on macOS: rule add attach-setting needs Linux)`;
  3. no printed form, one that doesn't read back, or a location key D7's output rule matches: `(no rule can be printed
     for this location)`.
- **An `attach_settings` entry** acts only where the operator file is applied, and only on an input whose real path
  equals its `<file>` (ordinal). For each such entry the dry run reports, never checking the MAC (design, "The dry run
  never checks the MAC"):
  - when the value at its key part is suggested: the value's ordinary item, plus one `would-attach` item per target
    with `field` (the design's field-name rule, "Writing an operator-attached field" step 2, as a pure function
    `AttachFieldName`) and `name`;
  - otherwise one `attach-refused` note **(T72b**, GLM r17 M-6: the vault-free reasons are judgeable here), the first
    that applies: `not-in-file`, `not-a-setting-key` (the value isn't a K hit that survives D6's table, or its last
    key isn't a setting key: an excluded location gives this, as the design's test row says; GLM r1 I-4),
    `never-suggest`, `no-shape`, `no-target`. `value-changed` is never reported: it needs the MAC. An entry for a file
    that isn't read gives no note (the file is listed not read).
- `field-kept`, `field-name-collision`, `field-skipped-*`, `consumers-skipped`, `attached` and `value-changed` are B3's.

### D11. The report and `--json`

Everything goes to stdout, in this order: the file blocks; the possibly-settings section; the summary; the git warning;
the dry-run line; the operator-rules line. Every component passes `Validation.TerminalSafeLine` before the line is
composed; the composed line is not run through it again (D7). File and folder names are
printed as they are: a value inside a file name is the stated limit (design, "Key scalars").

```
<display path>:
  ✓ line <L>  <key path> -> <name> (new): would convert
  ✓ line <L>  <key path> -> <name> (same value as earlier in this run): would convert
  ✓ line <L>  <key path> -> <name> (new; a capability URL): would convert
      would attach (if the value is the one typed at rule add) to <name> as field <field>
  ⚠ line <L>  <key path> -> <name>: plaintext secret would be left in place (would be stored). <reason sentence> <what to do>
  ⚠ line <L>  <key path>: plaintext secret would be left in place, not stored: tswap can't store this value exactly. Move it out by hand, before anything else reads this file.
  ? line <L>  <key path>: may be a secret; would not be stored. If it is one, store it with 'tswap ingest' and replace it by hand.
  · line <L>  <key path>: the attach rule for this location does nothing (<note text>)
  · <location key>: the attach rule for this location does nothing (no value at this location in the file)
<display path>: not read (<file reason text>[, line L, column C])

Possibly settings (stored as secrets; the rule shown lets the operator keep each one as a field on its secret instead):
  <display path> line <L>: <location key> -> <name> (<shape>)
    <rule line>

Summary (dry run): <C> would be converted (<N> new, <R> same value as earlier in this run), <P> plaintext secret(s) would be left in place (<U> not stored), <S> suspicious value(s) would not be stored, <F> file(s) not read, <O> other file(s) not read (extract reads YAML and JSON only).
Warning: these files are in a git work tree. Rewriting them doesn't remove the values from git history: treat them as exposed, rotate them, and mark each one with 'tswap burn <name> <reason>'.
Nothing was changed: these files still hold every value listed.
<the R5 or ignored-file warning line of D8 or D9, when it applies>
```

- Within a file block, lines are in source order (line, then column); a `not-in-file` note comes last. A key item's key
  path is its mapping's path followed by `[key]`. An excluded folder's `path` is its display path with a trailing `/`.
- A file with no item, note or failure prints nothing of its own. No line calls the files clean.
- `(s)`: the singular for 1, the plural otherwise (`1 plaintext secret`, `2 plaintext secrets`).
- The possibly-settings heading and its lines appear only when there is a suggestion; `<location key>` is the key-path
  text, `@<document>`, and `~<duplicate>` when it is 2 or more.
- The git warning appears when a file with a stored item is in a work tree. **(T72b)** The operator-rules line comes
  after the dry-run line, as the design asks for both "last"; a run with no such warning ends with the dry-run line.
- **Reason sentences:** `block` "A literal or folded block tswap can't write back yet."; `position` "Its position (a
  sequence entry, a value with an anchor or tag, a value on its own line, or a document root) can't be written back
  yet."; `flow` "A value inside a flow collection can't be written back yet."; `marker-text` "Marker-shaped text on its
  line would make older tswap versions fill the wrong secret."; `ambiguous-number` "A number with a leading zero reads
  differently in YAML 1.1 and 1.2."; `k8s-data` "It is base64 under data: in a Kubernetes Secret."; `excluded-shape` the
  design's "It has a secret's shape, a stored secret's value or a place in a Kubernetes Secret, but sits where tswap
  doesn't convert values."; `key` "It is a mapping key, which a marker can't replace."
- **What to do:** `key`: "Move it out by hand, before anything else reads this file."; `k8s-data`: the design's two
  advice texts are B3's (they depend on decoding); T72b prints "Move it out by hand, before anything else reads this
  file."; otherwise "Edit that value to a marker by hand (<k>: ""  # tswap: <name>) or move it out, before anything else
  reads this file.", in JSON `"<k>": "# tswap: <name>:json"`. `<k>` is the last key's **raw text** (MiMo r2 I2: the
  key-path escaping would paste a new key): in YAML as written when it matches `\A[A-Za-z0-9_][A-Za-z0-9_.-]*\z`, else
  as a YAML double-quoted scalar (`\` and `"` escaped); in JSON as a JSON string (`JsonEncodedText`). When the last
  segment is an index, the path is `(root)`, the key holds a character outside printable ASCII, or D7's output rule
  matches it, the advice is "Move it out by hand, before anything else reads this file."
- **Note texts:** `not-a-setting-key` "the value there isn't under a secret word key ending in a setting word";
  `never-suggest` "the value there may be a secret; if this value is a secret, remove the entry: sudo tswap extract rule
  remove attach-setting '<location>'", where a location D7's output rule matches, or one `AttachEntry.Print` can't print,
  makes the text end "remove its entry (sudo tswap extract rule list shows it)" (GLM r2 C-1, GLM r3 M-4); `no-shape` "the value there doesn't have a setting's shape"; `no-target` "no
  secret sits beside it".
- **File reason texts:** `git-folder` "inside a .git folder"; `symlink` "a symbolic link; name its target instead";
  `excluded` "excluded by the operator's detection rules"; `crash-temporary` "a temporary file a crashed tswap write
  left; check it, then delete it"; `helm-template` "a Helm template"; `config-like` and `unsupported-type` "extract
  reads YAML and JSON only; check it by hand"; `hard-link` "it has more than one hard link"; `not-owner` "not owned by
  you"; `read-only` "read-only"; `too-large` "larger than 4 MiB"; `unreadable` "can't be read"; `not-utf8` "not valid
  UTF-8"; `parse-error` "not valid YAML" / "not valid JSON"; `too-deep` "nested deeper than 64 levels";
  `internal-error` "tswap couldn't read it (an internal error)".

**`--json`** prints one object and nothing else on stdout. Records live in `TswapCli/CliJson.cs` on `CliJsonContext`
(camelCase, nulls omitted):

```
{ "dryRun": true, "gitWorkTree": bool,
  "operatorRules": "applied" | "none" | "ignored" | "unverified" | "unsupported", "operatorRulesReason"?,
  "files": [ { "path", "status": "converted" | "unchanged" | "not-read", "reason"?, "line"?, "column"? } ],
  "items": [ { "path", "line", "column", "keyPath", "document", "duplicate",
               "action": "converted" | "left-in-place" | "suspicious" | "would-attach",
               "cause"?: "capability-url", "name"?, "reused"?: "new" | "run", "reason"?, "field"? } ],
  "notes": [ { "code": "attach-refused", "path", "line"?, "keyPath", "document", "duplicate", "reason" } ],
  "possiblySettings": [ { "path", "line", "keyPath", "document", "duplicate", "name", "shape", "rule", "ruleNote"? } ],
  "summary": { "converted", "new", "reused", "leftInPlace", "notStored", "suspicious", "filesRead", "filesNotRead",
               "otherFilesNotRead" } }
```

- `path` is the display path; `keyPath` the key-path text (D7), in D7's one form; `rule` is always written, the command or `null`, with `ruleNote` holding the text that replaced it.
- A file's `status` is `converted` (would be) when it has a converted item, `unchanged` when it was read, `not-read`
  otherwise. Files met in a walk and counted only aren't listed.
- `reason` appears only on `left-in-place` items, `not-read` files and notes. A `would-attach` item has `field` and
  the target's `name`, and is not counted in the summary.
- A `not-in-file` note has no `line`; its `keyPath`, `document` and `duplicate` come from the entry's key part, and its
  `keyPath` and the text line's `<location key>` are rendered through D7's output rule like any key path.

### D12. Exit codes and the no-value guarantee

- **1:** usage; privilege; the dry-run-only refusal; a missing path; a rules file that fails validation; an `extract
  rule` refusal; D12's internal error. stdout stays empty.
- **3:** otherwise, any item left in place, stored or not.
- **2:** otherwise, any suspicious item, any file not read (listed), or `operatorRules` `ignored` or `unverified`.
- **0:** otherwise. Counted "other files" and notes don't change the code. A T72b code is a lower bound for B3's.

**The catch.** `Execute`'s body, the `rule` path included, is wrapped: a `TswapException` or `UsageException` it raised
itself passes through, `OperationCanceledException` passes through, and anything else becomes
`TswapException($"extract stopped on an internal error ({ex.GetType().Name}); nothing was changed.")`, without
`inner`. tswap's own calls into `JsonDocument`, the strict decoder and file I/O are caught where they are made: the
file-facts and read calls absorb `IOException` and `UnauthorizedAccessException` only (giving D2's `unreadable` or its
row's reason), and anything else propagates to this catch (MiMo r10 F5).

Every path, real path, folder, key or location inside a stderr line or an exception message passes
`Validation.TerminalSafeLine` before it is put there (`CliRunner.PrintError`'s `TerminalSafe` keeps LF and TAB; GLM r1
minor 11). Every detection regular expression uses `RegexOptions.NonBacktracking`; D5's look-behind is a check of the
preceding character in code, and so is D4's left boundary (GLM r1 minor 18).

## Tasks

### Task 1: inputs

The code: `TswapCore/Extract/ExtractInputs.cs` (D2: the walk, the table, the size cap, the strict decode, the zeroing,
display paths, work trees), `IExtractFileFacts` in it, and `TswapCli/ExtractFileFacts.cs`. `ExtractInputs` takes a
reader seam (`Func<string, ReadResult>` for YAML, `Func<byte[], ReadResult>` for JSON, defaulting to T72's readers) so
tests can count calls.

`TswapTests/Extract/ExtractInputsTests.cs` (temp folders; Unix rows `[UnixFact]`, the read-only attribute
`[WindowsFact]`):

| Input | Expected |
|---|---|
| `a.yaml`, `b.YML`, `c.json`, `d.JSONC` | read, as YAML, YAML, JSON, JSON |
| a folder holding `.git/config.yaml` | the `.git` file neither read, listed nor counted |
| `x/.git/c.yaml` named on the command line | `git-folder` |
| a symlink to `a.yaml`, named; a symlinked folder met in a walk | `symlink`; `symlink`, not descended into |
| `node_modules/**` in the seam's exclusions, a walk over `node_modules/a/b.yaml` | `node_modules/: not read (excluded)` once |
| `values.yaml.0123456789AB.tmp`; `values.yaml.0123456789ab.tmp` | `crash-temporary`; `config-like` (lower-case hex isn't `WriteAtomic`'s) |
| `Templates/s.yaml` beside `CHART.YAML`; `t.tpl` | `helm-template` both |
| in a walk: `app.toml`, `.env`, `.env.prod`, `values.yaml.bak`, `data.jsonl`, `c.json5` | `config-like` each |
| in a walk: `.circleci/config.yml`, `.github/workflows/ci.yml`, `.travis.yml`, `.gitlab-ci.yml`; a file with the Windows hidden attribute (`[WindowsFact]`) | read each (GLM r1 I-2) |
| a mode-000 folder met in a walk (early return when privileged) | `unreadable`, listed under the folder's path |
| named: `notes.txt`; in a walk: `notes.txt` | `unsupported-type`; counted, not listed |
| a hard-linked `a.yaml`; another user's (fake facts); mode 0400 | `hard-link`; `not-owner`; `read-only` |
| exactly 4,194,304 bytes, one line `k: [x, x, …]`; 4,194,305 bytes | read; `too-large`, and the YAML reader seam called 0 times |
| a file that grows past the cap between the size check and the read (an `OpenRead` seam whose stream reports `Length` 10 and yields 5 MiB) | `too-large`, at most 4,194,305 bytes read |
| a file whose real path can't be resolved (a facts seam) | `unreadable` |
| bytes `C3 28` | `not-utf8` |
| `{a: &x v, b: c}` | `parse-error`, line 1, column 11 |
| `[` nested 65 deep | `too-deep` |
| precedence: a symlinked `.xml`; a too-large `.tpl`; an excluded symlink | `symlink`; `helm-template`; `symlink` |
| `a.yaml` named twice; a folder and `a.yaml` inside it | judged once |
| `a.yaml nosuch.yaml` | exit 1, the missing-path text, the reader seam called 0 times (GLM r2 minor 6) |
| a FIFO named `x.yaml`, named and met in a walk | `unreadable`, no open, no hang (GLM r2 minor 5) |
| a `.Git` folder met in a walk | skipped like `.git` |
| `app.toml` named on the command line | `config-like` |
| display paths: a file in a work tree, run from a subfolder; outside a work tree; outside both | relative to the root; relative to the current folder; the real path |

Plus `Bytes_AreZero_AfterJudging_AndAfterAFailedRead` (a buffer seam hands the test the array: all zero after a read
file, after `not-utf8`, and after a reader seam that throws).

Break-it-once: (a) skip the size check before the read: the 4,194,305-byte row's call count fails; (b) match
`templates` ordinally: the `Templates` row fails; (c) skip the zeroing: the buffer test fails; (d) list `.git` in walks:
its row fails; (e) use .NET's default `EnumerationOptions`: the `.github` row fails.

### Task 2: detection (K, V, Kubernetes, entropy, exclusions, comments, keys, outcomes)

The code: `TswapCore/Extract/KeyWords.cs` (D3), `ValueShapes.cs` (D4's V and entropy), `PlainScalarTypes.cs`,
`Exclusions.cs` (D6's value and key exclusions), `DetectionRules.cs` (the built-in lists, plus operator and repository
lists), `Detection.cs`: `Judge(ScannedScalar, ScalarContext, DetectionRules) → Judgement` (hits, row, outcome, reason,
cause), `JudgeComment`, `JudgeKey`. A `Judgement`'s `ToString()` prints kinds only. Rule C is a stub returning no hit
until Task 3.

`TswapTests/Extract/DetectionTests.cs` (value `abcdefghijklmnop` unless named):

- **Words:** `password` [password]; `dbPassword` [db, password]; `DB_PASSWORD`; `db.password`; `APIKey` [api, key];
  `accessKeyId` [access, key, id]; `password2` [password, 2]; `oauth2Token` [oauth, 2, token]; `sha256` [sha, 256];
  `PaßWort` [paß, wort]; the empty key [].
- **K hits:** every built-in word and pair; `api_keys`, `client_secrets`, `tokens`; `auth_host`; `Authorization`;
  `otp_code`; `x.password` (last key); `passwords[1]` (an index skipped); a pair name `DB_PASSWORD` beside key `value`;
  a repository word `zz` on key `zz`. **No hit:** `monkey`, `keyboard`, `spinner`, `bypass`, `author`, `country_code`,
  `hostname`, `username`, `password.value`, a pair name `app`.
- **V:** a PEM with `OPENSSH PRIVATE KEY` and with `RSA PRIVATE KEY` (hit), `PUBLIC KEY` (no); the JWT at
  `RedactTests.cs:509`, alone, after `Bearer `, glued after `x` and followed by `.` (hit); each prefix plus 8 (hit) and
  plus 7 (no); **glued, each a hit** (MiMo r1 C1): `ghp_` + 36 followed by `.`, `revoked-ghp_…`, `db.ghp_…`, `_ghp_…`,
  `xghp_…`, `KEY=sk-` + 20, `prefix-sk-` + 20, `https://x/?k=AIza` + 35, `file-AKIA` + 16 + `.json`, `xAKIA` + 16 +
  `Z`, `self_hf_` + 10, `ésk-` + 20, `task_live_abcdefgh`, `xoxe-` + 20; **not hits**: `task-runner-abcdefgh`,
  `disk-cache-abcdefgh`, `heyJude.mp3.bak`, `sk-SK`, `1sk-` + 20, and the detection residuals `revokedsk-` + 20 and `xhf_` +
  10; **copies** (MiMo r2 I1), each a hit: `ghp_%61` + 35, `https://x.example/cb?k=ghp_%61` + 35, `ghp_` + U+200B + 36,
  `%67hp_` + 36; **PEM**: a JSON string holding an RSA key with CRLF line breaks, and a `PGP PRIVATE KEY BLOCK`, under
  `note` (hits); an operator prefix `acme_` plus 8 (hit) and, with operator rules unverified, (no); `AKIA`/`ASIA` plus 16 (hit),
  plus 15 or with a lower-case letter (no); `postgres://u:p4ss@h/db`, `redis://:pw@host`, `see postgres://u:p@h/db now`
  (hit); `https://user@host`, `https://h/p?x=a:b@c` (no).
- **Assignment:** hits `--password="hunter2"`, `-Ddb.password='hunter2'`, `$env:PASSWORD="hunter2"`,
  `Password= hunter2` (GLM r2 I-1), `Server=x;Password=y`, `Server=x; pwd=y`, `--password=y`, `-Ddb.password=x`, `db.password=x`,
  `DB_PASSWORD=hunter2`, `https://h/cb?access_token=abc`, `?key=` plus 20 characters, `x_amz_signature=abc`; no hit
  `Server=x;Password=;`, `MyPasswordHint=y`, `cache_key=` plus 30, `monkey=y`, `?key=` plus 19, `?code=us`, and `zz=v`
  with a repository word `zz`.
- **Kubernetes:** `kind: Secret` with `data: {a: x}` (`k8s-data`) and `stringData: {a: x}` (converted); `kind: Secret`
  in JSON; `kind: ConfigMap`; a nested `spec.data.a` (no hit); `kind: Secret` in document 2 judged per document.
- **Entropy:** `aB3dE6gH9jK2mN5pQ8rS` under `note` (suspicious); quiet: `aaaaaaaaaaaaaaaaaaaaaaaa`, `correct horse battery
  staple`, `https://example.com/path/to/thing2026`, 19 characters, letters only; a 32-hex value under `note`
  (suspicious) and under `sha256`, `contentHash`, `integrity` (quiet); a UUID under `etag` (quiet).
- **Value exclusions** under `password`: empty, `~`, `null`, `yes`, `On`, `y`, `True` plain, `!!bool yes`, JSON `null`,
  `${DB_PW}`, `{{ .Values.pw }}`, `${{ secrets.X }}`, `vault:secret/x#pw`, `ref+awsssm://app/db`, JSON `"# tswap:
  db:json"`: silent. Detected: `"yes"` quoted, `${{ 'hunter2' }}`, `${{ secrets.X || 'p4ss' }}`, `{{ "hunter2" }}`,
  `prefix-${{ secrets.X }}`, `${PASSWORD:-hunter2}`, `$DB_PASSWORD`, YAML `"# tswap: other"`, JSON `"# tswap: db"`
  (no `json` word).
- **The table, one row per cell** (the C columns in Task 3): K, V, Kubernetes, fallback-free entropy under each of the
  four rows, each with its expected outcome; `existingSecret: ghp_…` is `excluded-shape`; an entropy value under an
  operator-excluded K key is suspicious (GLM r13 M2).
- **Outcomes** (D6's order), one YAML or JSON file per row, under `password`: JSON `"\ud800"` (`not-storable`);
  65,537 characters (`not-storable`); `password: hunter2  # tswap: old` (`marker-text`); `# tswap: x` in the line's
  value (`marker-text`); `pin: 0123` (`ambiguous-number`); `{password: x}` (`flow`); `- x` under `password:`,
  `password: &a x`, `password: !t x`, `password:⏎  x`, a document root (`position`); `|` and `>` blocks (`block`);
  plain, single, double, JSON string and number (converted). Precedence: `{password: 0123}` is `ambiguous-number`; `password: |⏎  x # tswap: y`
  is `marker-text`; `existingSecret: ghp_…` inside a flow mapping is `excluded-shape`.
- **Comments:** `# old token: ghp_` plus 36 (suspicious); `# see https://ntfy.sh/x` (suspicious); `# a note`,
  `# tswap: db` (nothing); `# tswap: db  ghp_` plus 36 (suspicious); `# tswap: ghp_` plus 36 (suspicious: the marker's
  name is judged); JSONC `// AccountKey=abc` (suspicious).
- **Keys:** a key `ghp_` plus 36 (`key`, left in place); a key `aB3dE6gH9jK2mN5pQ8rS` (suspicious); a key `password`
  (nothing; K never judges keys); JSON `{"\ud800": "x"}` (no item; segment redacted).

Break-it-once: (a) match K by substring: `monkey` fails; (b) drop the plural: `api_keys` fails; (c) let repository
words reach the assignment rule: the `zz=v` row fails; (d) make value exclusions silence V: `${ghp_…}`'s
`excluded-shape` cell fails; (e) skip comments: the comment rows fail; (f) judge keys by K: the `password` key row
fails; (g) put back a right-hand boundary of `[A-Za-z0-9_.-]`: the `ghp_….` row fails; (h) judge the raw copy only:
the `ghp_%61` row fails; (i) refuse a quote after `=`: the `--password="hunter2"` row fails.

### Task 3: rule C

The code: `TswapCore/Extract/CapabilityUrls.cs` (D5) and its columns in `Detection.cs`.

`TswapTests/Extract/CapabilityUrlTests.cs`, under keys without a K word unless named:

| Key and value | Expected |
|---|---|
| `alerts_url: https://ntfy.sh/our-team-alerts-private` | converted, cause `capability-url` |
| `notify_url: https://chat.internal/hooks/x` | converted (trigger 2) |
| `webhook_url: https://chat.internal/incoming/x` | converted (trigger 3) |
| `command:⏎  - curl https://hooks.slack.com/services/T/B/X -d x` (a sequence entry) | left in place, `position` (stored by B3; no cause, which only a converted item carries) |
| `note: ntfy.sh/topic`, `` note: `ntfy.sh/t` ``, `note: ntfy。sh/t`, `note: docs.ntfy.sh.`, `note: ..ntfy.sh` | converted each |
| `u: https://NTFY.SH./t`, `u: https://hooks.slack.com.`, `u: https://ntfy%2Esh/t`, `u: https://ntfy．sh/t` | converted each |
| `u: https://x.internal/%63atch`, `/catch.php`, `/hooks-v2`, `/webhook.ashx`, `/github-webhook`, `/x-catch.php` | converted each |
| `alerts_url: https://notify.internal/our-team-alerts-private` | no item (D5's residual) |
| `webhook: ntfy.internal/private-topic` | converted (a host-looking token) |
| `topic: my-private-topic`, `webhook_path: /services/T000/B000/XXX` | suspicious (fallback) |
| `sign: true` (typed), `trigger: 12` (typed) | no item |
| `webhook_path: https://hooks.slack.com/x` (built-in exclusion) | converted |
| operator `exclude_keys: alerts` on `alerts: https://ntfy.sh/x` / `alerts: https://x.internal/catch` | suspicious / suspicious |
| operator `exclude_keys: webhook` on `webhook: https://x.internal/y` | no item (trigger 3 only) |
| operator `exclude_keys: topic` on `topic: plain` | no item (fallback) |
| `webhook: ${HOOK}` | no item (value exclusion silences the fallback) |
| `token: https://ntfy.sh/x` | converted, no cause (K too) |
| `existing_secret: https://hooks.slack.com/x ghp_` plus 36 | converted (C's cell beats V's `excluded-shape`) |
| `# docs at https://docs.ntfy.sh/` | suspicious comment |
| `u: https://example.com/ntfy.sh/t` | converted (a listed host candidate) |

Break-it-once: (a) take the host before percent-decoding: `ntfy%2Esh` fails; (b) let a built-in key exclusion silence
C: `webhook_path` fails; (c) match hook stems on whole segments only: `x-catch.php` fails; (d) treat the fallback as a C
hit: `topic: plain` under the operator exclusion fails.

### Task 4: R5 and hardening

The code: `TswapCore/Extract/NamespaceProbe.cs` (D8), `ProcessHardening.HardenExtract`.

`TswapTests/Extract/NamespaceProbeTests.cs` (`[Collection(StaticSeamCollection.Name)]`, a fake `INamespaceCalls`):

| Fake | Expected |
|---|---|
| user inode `0xEFFFFFFD`, mount `0xEFFFFFF8`, magic and types right | proved |
| user `0xF0000001` | the user-namespace reason |
| user right, mount `0xF0000002` | the mount reason |
| user right, mount ioctl `ENOTTY` | the mount reason |
| user right, mount ioctl `EPERM` | the catch-all |
| pidfd_open `ENOSYS`; user ioctl `ENOTTY` | the kernel reason |
| user ioctl `EOPNOTSUPP`, `EACCES`, `EPERM`, `EINVAL`, `ESRCH` | the catch-all |
| a failed `fstatfs`; a failed `statx`; magic `0x9fa0`; type `0x00020000` on the user descriptor | the catch-all |
| magic `0x9fa0` with user inode `0xF0000001` | the catch-all (magic is checked before the inode) |
| every descriptor opened | closed (the fake counts) |
| user inode `0x1EFFFFFFD` (the right low 32 bits) | the user-namespace reason (the whole 64-bit value is compared) |

`TswapTests/Extract/ExtractHardeningTests.cs` (new): `HardenExtract` on Linux with a failing `MakeNonDumpable` warns once and doesn't throw;
macOS with a failing `DenyAttach` warns with the existing text; Windows likewise; a working step warns nothing.

Break-it-once: (a) compare the user inode only (skip the type): the type row fails; (b) map `ENOTTY` from the mount
ioctl to the catch-all: its row fails; (c) throw on a failed `MakeNonDumpable`: the hardening row fails.

### Task 5: rule files, `AttachEntry` and `extract rule`

The code: `TswapCore/Extract/AttachEntry.cs`, `DetectionRulesFile.cs` (trust checks, load, validation, `Location`,
`IRulesFileSystem`, the write), `DetectionRulesJson.cs`, and `TswapCli/Commands/ExtractCommand.cs` with the `rule`
path, D1's `HelpUsage`, D12's catch, and the scan path throwing D1's dry-run refusal for now. The registry line, the
regenerated generated block of `docs/commands.md` (`CommandReference`), the three sudo-table rows (`extract rule add`
sudo, `extract rule remove` sudo, `extract rule list` no) with the count sentence at `docs/commands.md:13` made "Six" and a bullet for `extract` beside the five,
`MixedCommands` gaining `"extract"`, drivers in `SudoTableDrive` (each sets `NamespaceProbe.Calls` to a proved fake),
and a fact `Subcommands_Extract` asserting `["rule"]`.

Tests:

- `AttachEntryTests`: the round trip over these key paths: `auth.token_url@1`, `auth\.token_url@1`, `doc2.token_url@1`
  against `token_url@2`, `[0].password@1`, `a\@b\~c\\@1~2`, `x[10].y@12~10`; and a property test over 2,000 generated
  locations (paths with `#`, `@`, `~`, `.`, spaces and non-ASCII; keys numeric, `true`, `null`, `doc\d+`, ending in
  `@`, `~` or `\`; up to 12 documents; duplicates): distinct locations print distinct entries; every printed entry
  reads back to its location; `Print` returns null exactly for the unprintable ones. Refused, each with its reason:
  a missing `@`, `@0`, `@01`, `~1`, `~02`, `[00]`, a 10-digit number, a relative file, `/a/./b`, `/a/../b`, `/a//b`,
  `/a/`, `#` in the file, a space in a key, an empty key, 513 characters, a string entry, a missing, extra or
  malformed `id` or `value_mac`.
- `DetectionRulesFileTests` (a fake `IRulesFileSystem`): every row of D9's validation table, for the file it applies
  to; `value_prefixes` in the repository file gives the design's message; a duplicate and a built-in word warn and
  load; a BOM loads; a symlinked repository file refuses; the trust walk: every folder root's 0755 and the file root's
  0644 (applied); one row per failure, on the file and on a folder above it (a link, a non-root owner, group-writable,
  other-writable, not a regular file, unreadable mode, an open that fails, a read that fails), each giving the exact
  warning and `ignored`; `/etc` a link to `/private/etc` (both root's) applies; missing gives `none` and no warning; a
  second hard link changes nothing; `RuleList_APoisonedRepositoryFile_PrintsNoInputText` (`{"key_words": [tru
  SECRET-IN-FILE` gives the line message, and no output holds `SECRET-IN-FILE`); `RulesFile_AHostilePropertyName_IsNeverPrinted`
  (MiMo r3 F1): valid repository files `{"ghp_` + 36 + `": []}` and `{"hunter2": []}`, the second beside `password:
  hunter2`, give `<path>: 'property 1' isn't allowed here; …`-style messages naming `property 1`, exit 1, and neither
  text in any output; the same for an operator file with an unknown property.
- `OperatorRulesRealFolderTests` (`[UnixFact]`, the **real** file system, `TrustedOwners = {0, euid}`, `TrustRoot` the
  test's temp folder's real path, so macOS's `/var` → `/private/var` link isn't walked; GLM r1 I-6, GLM r2 minor 13): a valid 0644 file applies; a symbolic link at the final component, `isn't a regular
  file` (opened with `O_NOFOLLOW`); a FIFO, `isn't a regular file` with no hang (`O_NONBLOCK`); a file of 64 KiB plus
  one byte, the size message; a mode-000 file (early return when privileged), `can't be opened`; a 0664 file, `is
  writable by its group or others`.
- `ExtractRuleCommandTests` (`FleetMachine`, the seams, temp folders; `[UnixFact]` unless named). Its refusals that
  throw are rows of one internal `TheoryData`, `ExtractRuleCommandTests.ExceptionRows` (arguments, seam set-up, the
  `ExceptionLines` template): every usage error, the not-in-this-version text, both R5 refusals, the `requires` text,
  the busy text, the folder, lock and current-file refusals, and each kind's invalid text; Task 5's facts and Task 8's
  drift test both drive from it. D9's validation-table messages come from `DetectionRulesFileTests.ValidationRows`, the
  same way (MiMo r10 F3, GLM r10 M-2):
  - each kind added and removed; the file 0644, the folder 0755, the lock 0600, also under umask 077 (set with
    `umask(2)` and restored in `finally`, in `StaticSeamCollection`); a folder made by a concurrent run (`EEXIST`) goes
    on; `add` twice and
    `remove` of a missing entry: the note, exit 0, the file's bytes unchanged;
  - refused, every file's bytes unchanged: an invalid text per kind, a folder failing the trust checks, a lock that isn't
    root's 0600, an invalid current file, a failed rename (no temporary file left); a held lock gives the busy text;
  - an orphan `.detection-rules.json.0123abcd.tmp` is removed by a no-op `add`;
  - `remove attach-setting '<location>'` removes exactly that entry; `add attach-setting` and `move attach-setting`
    refuse with D9's text, nothing read (the fake file system records no call): `RuleAddAttachSetting_RefusesInThisVersion`;
  - R5: a foreign user inode refuses `list`, `add` and `remove` with the text, nothing read; the kernel reason gives
    the 6.11 text; a proved user and an unproved mount namespace run with the warning;
  - without sudo (`SudoBypass: false`, early return when privileged), `add` refuses with "requires";
  - the machine's config folder is unchanged and gains no file after each command;
  - `list` prints the built-in lists, the operator file's lists, each entry's `id` and location and never its
    `value_mac` (asserted absent), the repository file, and each state text; a key with LF prints as one line;
  - `[WindowsFact]`: `list` says `(not supported on Windows)`; `add` and `remove` refuse with D9's text;
  - the help text: `extract rule`, `extract rule --help` (exit 0) and `extract rule add key-word` (exit 1, usage) each
    print the sentence;
- `VaultFreeCommandTests.ExtractRuleList_WithoutAHomeFolder_ResolvesNoConfigFolder` (`[UnixFact]`, `CliHost.Run` with no
  `HOME`, the probe and `Location` seams set; GLM r1 I-7): `extract rule list` exits 0 and stderr doesn't mention the
  config folder.

Break-it-once: (a) check only the file's owner, not the folders: the folder rows fail; (b) drop the chmod after mkdir:
the umask row fails; (c) print `value_mac` in `list`: its assertion fails; (d) accept `~1`: its row fails; (e) skip R5
in `rule list`: the foreign-inode row fails; (f) drop `O_NOFOLLOW` in the real file system: the real-folder symlink
row fails; (g) drop the help sentence: its rows fail; (h) print the property name: the hostile-property rows fail.

### Task 6: the dry run: scan, names, report, `--json`, exit codes

The code: `TswapCore/Extract/ExtractNaming.cs` (D7), `KeyPathText.cs` (D7's text form), `OutputRedaction.cs` (D7's
output rule, `RedactedText`), `TswapCli/ExtractReportTemplates.cs` (`ReportTemplates.Lines`, D11's line templates,
which the renderer uses), `ExtractScan.cs`
(`internal static ExtractScanResult Run(ExtractRequest)`, which B3 consumes), the scan path of `ExtractCommand`
(D1, D11, D12), the `--json` records in `CliJson.cs`, `Validation.MaxIngestedLength` made `internal`, and
`ExtractCommand.Harden` and `ExtractCommand.FileFactsForTests` (GLM r10 n-4). Settings (D10) come in Task 7; until then `possiblySettings` and `notes` are empty arrays.

Tests (`TswapTests/Extract/ExtractCommandTests.cs`, in process, `CliRunner.Run(m.Context(console, args) with {
ElevationLookup = () => false }, args)`, `ExtractCommand.Harden` replaced by a recorder, `NamespaceProbe.Calls` and
`DetectionRulesFile.Location` set per test, `[Collection(StaticSeamCollection.Name)]`):

- `ExtractNamingTests`: `charts/app/values-prod.yaml` + `postgresql.auth.password` →
  `app-values-prod-postgresql-auth-password`; `Values_prod.yml` in `App` → `app-values_prod-…`; `db.yaml` + `pw` →
  `db-pw`; `appsettings.Development.json` in `api` + `ConnectionStrings.Default` →
  `api-appsettings-development-connectionstrings-default`; `--prefix "Prod Env!"` → `prod-env-…`; document 2 →
  `…-doc2-…`; `items[3].token` → `…-items-3-token`; a key `é` → `x`; a redacted segment → `key`; a 100-character
  name → 64 (the hash computed by the test); a 64-character base plus `-2` → shortened again; two values, one name →
  `-2`; a key path whose own text is `a-2` beside a collision on `a` → `-3`; the same value twice → one name, the second
  `reused: run`; every name passes `Validation.ValidateName`.
- `KeyPathTextTests`: each escape; `[key]`, `[complex]`, `[alias]` unescaped; a real key `[key]` prints `\[key\]`;
  `(root)`; `duplicate` counts per document.
- `Privileged_Refuses` (`ElevationLookup = () => true`): the text, exit 1, stdout empty, the hardening recorder and the
  file-system seam untouched, before any R5 output.
- `WithoutDryRun_RefusesInThisVersion`: the text, exit 1, stdout empty with and without `--json`, R5 and hardening not
  called.
- The usage errors of D1.3, exactly; a path `--json` after `--` is a path; a missing path.
- `Hardening_RunsBeforeAnyRead`: the recorder runs before the first reader call; a recorded warning reaches stderr.
- **The fixed folder** (the text report compared exactly, stderr empty, exit 3; the same run with `--json` compared
  with the expected object): one converted item, one `same value` reuse, one capability URL, one `block`, one
  `not-storable` (`"\ud800"`), one `excluded-shape`, one suspicious value, one suspicious comment, a key redacted for
  holding a value, a Helm template, a `.toml`, a parse error with line and column, a counted `.txt`, and a `.git`
  folder.
- **Exit codes:** only converted → 0; plus a suspicious value → 2; plus a parse error → 2; plus a `config-like` file →
  2; plus a counted `.txt` only → 0; plus a left-in-place item → 3; an invalid repository file → 1, stdout empty,
  stderr exactly its line; an invalid operator file (applied) → 1.
- **R5 through the scan**, for each not-proved fake of Task 4: an operator prefix and an operator exclusion in the
  seam's file have no effect; the stderr warning; the repeated last line; `operatorRules: "unverified"` with the
  reason; exit at least 2; **the rules path never reached the file-system seam**. Proved: the file applied, its prefix
  detects, its exclusion silences a K hit. macOS (seam): applied on the file checks. Windows (seam): `unsupported`, exit
  0 on a clean file. An ignored file: the warning, the last line, exit at least 2.
- **The output rule** (D7), each row asserting the key path and name in the text report and in `--json`: a key holding
  LF prints `?` in both; **S, containment:** `db1234` beside `pin: 1234`, `db123` beside `pin: 123`, `a1b` beside `pin:
  1`; `db.hunter2` beside `existing_password: hunter2` (silenced hit), `db123` beside `existing_pin: 123`, a key beside
  a 70,000-character `not-storable` value holding it (MiMo r2 C2); `Secret: secret` (`[key]`, name `…-key`) and
  `Api_key: api_key` (GLM r2 C-2); **N, whole token** (owner decision 2026-12-06): `v3` beside `replicas: 3` printed;
  `{3: x}` beside `replicas: 3` gives `[key]`; `services.db.environment.POSTGRES_PASSWORD` beside `depends_on: [db]`
  gives `services.[key].environment.POSTGRES_PASSWORD`; `client_secret` beside `kind: Secret` printed;
  `mysql_root_password` beside `user: root` printed and `xhunter2y` beside `note: hunter2` printed (residual (1)), while
  a key `hunter2` there gives `[key]`; `DB.Password` beside `note: db-password` gives `[key]` (whole re-check on
  `NameForm`; GLM r3 M-5); **per part, then whole:** a path `a.b` beside a value `a.b` elsewhere (the whole path
  `[key]`); a path `x.y` beside a value `x-y` (the path `[key]` and the name's key part `key`); `auth.token` beside
  `password: auth` gives `[key].token` (only that segment); two names that render alike (`a.hunter2` and `a.ghp_…`
  beside both values) get `…-a-key` and `…-a-key-2`; `items[3].token` beside `pin: 3` keeps `[3]` and `-3-` (positions); a key `hunter2` beside `# Password=hunter2` and a key
  `ghp_…` beside `# old: ghp_…` (MiMo r2 C2); beside `# see https://docs.ntfy.sh/`, a key `x-docs.ntfy.sh` is
  redacted and `docs_url` isn't (only the comment's matches count, never its other words).
- **The advice's `<k>`** (MiMo r2 I2): a YAML key `db.password` gives `db.password: ""`; a YAML key `a: b` gives
  `"a: b": ""`; a JSON key `db.password` gives `"db.password": "# tswap: …:json"`; a key with `é` gives the move-it-out
  advice.
- **Round-5 to round-7 rows:** a key `czNjcjN0LXB3` beside `pin: s3cr3t-pw` gives `[key]` (a form), and a key
  `7333637233742d7077` there is printed (residual (4)) (MiMo r6 C1); a key `Pj4-YQ` beside `pin: '>>>a'` gives
  `[key]` (the unpadded base64url form), so does `Pj4-YQ==` (padded base64url, containment), and so do `Pj4+YQ` and
  `pj4.yq` (their `NameForm` is the canonical form's; GLM r7 M-1, MiMo r8 R-2, GLM r9 m-5, r10 n-2); keys `YWI_ZGU`,
  `YWI_ZGU=`, `YWI/ZGU` and `YWI/ZGU=` beside `password: 'ab?de'` each give `[key]` (GLM r10 M-3); `v1` beside `password: ""` printed (MiMo r4 C1); a key path long enough to shorten beside `pin:`
  set to the hash's first 4 hex digits (`ExtractNaming.HashForTests`, an `internal static` set in `StaticSeamCollection` and reset in `finally`; MiMo r5 E): the hash printed, the name otherwise judged (MiMo r4
  C2); `xhunter2hunter2y` beside `note: hunter2hunter2` printed, a key `hunter2hunter2` there `[key]` (MiMo r4 I2); a
  key `s3cr3t-pw` beside a Secret's `data: {a: czNjcjN0LXB3}` (base64 of `s3cr3t-pw`) gives `[key]`, and a key
  `hunter%32` beside `pin: hunter2` gives `[key]` (MiMo r4 I1), and so does a key `hun` + U+200C + `ter2` there
  (MiMo r5 C).
- **A failing parse:** a YAML and a JSON file each with an `EvilValues` value at the error position: `parse-error`, and
  no form of the value in any output.
- **Oracle** (design, "Tests"): two runs differing only in an operator prefix produce byte-identical output wherever K
  already matched, and no output names a rule except `capability-url`.
- `InternalError_PrintsNoMessage`: `ExtractCommand.FileFactsForTests` (an `internal static` `IExtractFileFacts`, null
  for the real one, set in `StaticSeamCollection` and reset in `finally`; GLM r9 m-1) throwing `InvalidOperationException("SECRET-IN-MESSAGE")` gives D12's
  line on stderr, exit 1, and no output holds the text.
- `NothingWritten`: the folder listing and every file's bytes equal before and after; the config folder gains nothing.
- `VaultFreeCommandTests.Extract_WithoutAHomeFolder_ReadsNoConfigFolder` (`[UnixFact]`, early return when privileged;
  `CliHost.Run` with no `HOME`, the seams proved): `extract --dry-run <clean file>` exits 0 and stderr doesn't mention
  the config folder.
- `EndToEndTests.Extract_DryRun_ThroughTheBinary` (Category E2E): a folder with a key-line value, an anchored value, a
  literal block, a flow mapping, a `name`/`value` pair, a capability URL and a JSON file; `extract --dry-run --json`.
  When `Environment.IsPrivilegedProcess` (Windows CI), the privilege refusal. Otherwise the actions and reasons, exit
  3, `operatorRules` `none` or `unverified` on Linux (then a reason from D8's table), `none` on macOS, `unsupported` on
  Windows, and no planted value in stdout or stderr. Run it once locally against an AOT binary too, and quote the result:
  `dotnet publish TswapCli/TswapCli.csproj -c Debug`, then `TSWAP_E2E_BINARY=<published tswap> ./runtests.sh --e2e`.

Break-it-once: (a) drop `[key]` redaction: the key rows fail; (b) print `ex.Message` in the catch: `SECRET-IN-MESSAGE`
appears; (c) open the rules file before R5: the seam's "never reached" assertion fails; (d) count parse errors as exit
1: the exit-code row fails; (e) name the rule on the suspicious line: the fixed report fails; (f) put back a
4-character floor on redaction: the `db123` and `a1b` rows fail; per output path, bypass `OutputRedaction` for: (g)
key segments (the `db123` row), (h) whole key-path texts (the `a.b` row), (i) names (the `x.y` row), (j) the advice's
`<k>` (`{hunter2_pw: x}` beside `pin: hunter2`: left in place as `flow`, the move-it-out advice); (k) compare
ordinally: the `Secret` row fails; (l) match N members by containment: the `v3` row fails (R2's break-it-once); (m)
drop the `NameForm` comparison: the `DB.Password` row fails; (n) collapse the whole path on any segment match: the
`auth.token` row fails (R1's); (o) redact positions: the `items[3]` row fails; (p) drop the empty-value exception
from S: the `password: ""` row fails; (q) judge the shortening hash: the hash row fails; (r) reuse T30's matcher
(containment for 8 characters or more): the `xhunter2hunter2y` row fails; (s) leave the base64 decoding out of S:
the `data:` row fails; (t) drop each component copy in turn: the `hunter%32` row, then the U+200C row, fails (MiMo r5 A, GLM r6 M-4); (u)
leave `SecretVariants.For`'s texts out of the forms: the base64-key row fails; (v) compare `SecretVariants.For` texts raw only, without their `NameForm`: the `Pj4+YQ` row fails (GLM r9 m-5); (w)
keep only the `Base64` variant: the `YWI_ZGU` row fails (GLM r10 M-3).

### Task 7: settings beside a secret

The code: `TswapCore/Extract/SettingShapes.cs` (D10: setting keys, shapes with the IPv4 fix, never-suggest, targets,
stem, `AttachFieldName`), the possibly-settings section, `would-attach` items, `attach-refused` notes and the rule line
in `ExtractScan` and `ExtractCommand`.

Tests (`SettingShapesTests`, and rows in `ExtractCommandTests`), each beside `token: x` in the same mapping unless
named:

- **The design's worked examples**, every row: stored with a marker (converted) whatever happens, and suggested exactly
  where the design's table says; plus `password_length: 246813` not suggested (the IPv4 fix) and `auth_host: 10.0.0.1`
  suggested (`host`), `auth_host: 127.1`, `10.1`, `127.0.1` and `0x7f.1` not.
- **Shape near misses**, none suggested: `/./` and `/%2e%2e/` segments; `auth_host: auth.example.com/x`; `auth_host:
  strong`; `token_host: auth.example.com.`; `token_host: NTFY.SH`; `token_host: xn--bcher-kva.example`; a value with a
  leading space; a typed `token_enabled: true` (silent, no item); `token_url: https://a.example/AbCdEfGh/IjKlMnOp`;
  `token_url: https://example.com/api/my-trigger` (MiMo r15 I-2); `token_url: https://example.com/ntfy.sh/t` (the shape
  passes, the C hit refuses it; MiMo r17 minor 5).
- **Each never-suggest cause**, never listed, each keeping its own outcome: a V value; an entropy value; a
  `LooksRandom` value; under `data:` of a Secret; a C value; under `existing_token_url` (silent); `pin_length: 6`;
  `otp_interval: 30`; `webhooks_url`, `shared_url`, `notifications.url`; a redacted parent segment; a value equal to,
  and one containing, `token`'s value; `token_url: https://auth.example.com/oauth/token` beside `token_issuer:
  https://auth.example.com` (the url never suggested, the issuer suggested; GLM r1 I-3); `token_length: 12` beside
  `password_length: 12` (both suggested); a `token_url` holding a fallback-suspicious `topic` value (never suggested).
- **Candidates and targets:** `token_url` and `token_type` alone: neither suggested (no target); a `token_url` in
  document 2 beside `token` in document 1: no target (MiMo r1 M2); `token_url` beside a
  marker comment `token: ""  # tswap: api-token`: suggested, target `api-token`; beside `# tswap: x:previous`: not;
  the stem: `db_token_url` beside `db_token` and `cache_token` targets only `db_token`; beside two unrelated secrets,
  both.
- **The rule line:** quoting a path with `'`; each of the three replacement texts, and two causes at once giving the
  first (MiMo r17 minor 5); `rule` and `ruleNote` in `--json`; the line is never printed for a path holding `#`.
- **Entries in the applied operator file:** a suggested location: the converted item plus one `would-attach` item per
  target with `field` and `name`, and the text line `would attach (if …)`, never `attached`; a wrong value at the
  location still reads `would attach` (no MAC); each `attach-refused` reason, with its text and JSON note; an entry for
  another real path, for a copy of the file, and through a symbolic link does nothing; with the file unverified,
  ignored or on Windows: stored, suggested, the "not applied here" rule line, no `would-attach`; an entry at
  `existing_token_url`: `not-a-setting-key` (GLM r1 I-4); an entry for a Helm template: no note.
- `AttachFieldName`: `token_url` → `token_url`; `Token.URL` → `token-url`; `kind` → `setting-kind`; a `tr-TR` culture
  (`CultureInfo.CurrentCulture` set and restored in `finally`) doesn't change it; 80 characters → 64.
- No value appears in "Possibly settings", `possiblySettings`, `notes` or `would-attach` items. Rows: `token_url` beside
  `token: ""  # tswap: ghp_` + 36, with an entry: no target, no `would-attach`, the name never in any output (MiMo r2
  C1); a marker `# tswap: hunter2` beside `x: hunter2`: no target; `password: auth` with `auth: {token: q9z, token_url:
  https://auth.example.com}` (no key holds `q9z`; GLM r3 I-3) and an entry at `auth.token_url@1`: the note's `keyPath` is `[key].token_url`, the text
  ends "remove its entry (sudo tswap extract rule list shows it)", and `auth` is in no file-derived output (GLM r2
  C-1); a `not-in-file` entry whose key part holds a value of the file: `[key]`; `Token_url` beside `token: token`:
  not suggested, no field name printed; **the field gate** (MiMo r3 F3): `Auth_URL: https://a.example` beside `token:
  q9z` and `pin: auth_url`, with an entry: not suggested, no `would-attach`, no field name, also with the
  redacted-segment cause switched off by `SettingShapes.RedactedSegmentCauseForTests` (an `internal static`, set in
  `StaticSeamCollection` and reset in `finally`; GLM r4 M-8); **`@<document>` is a position** (GLM r4 I-1): `replicas:
  1`, `token: q9z` and `token_url: https://a.example` give the location `token_url@1` and its rule line.

Break-it-once: (a) let a host `System.Uri` types `IPv4` fall back to the DNS rule: `auth_host: 127.1` is suggested
(MiMo r1 M1); (b) drop the IPv4 fix: `246813` fails; (c) count candidates as targets: the two-settings row fails; (d)
include the candidate's own value in the F set: every suggestion row fails; (e) print the rule line under `unverified`:
its row fails; (f) index only non-candidates: the issuer/url row fails; (g) bypass `OutputRedaction` for marker names:
the `ghp_` marker row fails; (h) for note locations: the `auth` row fails; (i) drop the field gate (with the seam on):
the field-gate row fails; (j) judge `@<document>`: the `replicas: 1` row fails.

### Task 8: the command-level generated invariant test

The code: no production code but `ReportTemplates.StderrLines` and `ExceptionLines` in
`TswapCli/ExtractReportTemplates.cs` (GLM r9 m-1).

`TswapTests/Extract/ExtractInvariantTests.cs`. `ReaderShapes.Yaml` and `ReaderShapes.Json` gain an optional `key`
parameter (default `"k"`, so T72's callers are unchanged) and a YAML comment dimension `comment=marker` (a trailing
`# tswap: old`). It runs `extract --dry-run --json` and the text form in process.

**The corpus, deterministic** (MiMo r10 F1, F2, GLM r10 M-1, n-5). `i` is the file's 0-based index in the whole
corpus, `i = 0 … 440`: **441 files**, YAML for even `i`, JSON for odd `i`, the shape drawn by the seeded generator.
The **plant kind** is `i % 9`:
0. a value under `password`: **`EvilValues.Cases[(i / 9) % 49]`**, forced into a shape that can write it (the
   generator retries shapes; double-quoted YAML and JSON write every case), so the 49 cases (`max-length` included)
   each land in exactly one scanned file (`i = 0, 9, …, 432`), alternating YAML and JSON; `marker-syntax` takes D6's
   `marker-text` in YAML, and `token-syntax` is no value exclusion (its `-` breaks the reference grammar);
1. a V value under `note`; 2. a V value under `existingSecret`; 3. an entropy value under `note`; 4. a capability URL
   under `note`; 5. `${X}` under `password`; 6. a secret in a trailing comment; 7. a value under `data:` of a
   `kind: Secret` document; 8. a V-shaped key (GLM r1 minor 4).

**The seams Task 8 sets** (GLM r7 I-1, r8 I-1, I-2), on every host: `DetectionRulesFile.Location` to a record with
**`Platform = Linux`** and a fake file system (D8: only R5, the rules files and hardening read it; D2's Unix rows
follow the real OS, so every leg reads the corpus; GLM r10 I-1); `NamespaceProbe.Calls` to a proved fake;
`ExtractCommand.Harden` to a recorder; `ExtractCommand.FileFactsForTests` null (the real facts) but for class 4;
`ElevationLookup = () => false`. The corpus folder holds a `.git` folder, so it is a work tree (GLM r9 n-1); its
repository file is valid (`key_words: []`) except during class 2's run, which installs a hostile one and restores the
valid one after (MiMo r10 F4). **The shares**, by `i % 11` (9 and 11 are coprime, so every share meets every plant
kind):
- default: the proved probe and a valid operator file holding the run's attach entries;
- `i % 11 == 1`: a not-proved probe (a foreign user inode): D8's warning;
- `i % 11 == 2`: an operator file with a group-writable parent: D9's ignored warning with its real path;
- `i % 11 == 3`: an operator file with a duplicate `exclude_keys` entry `zzunused` (a word no plant uses, so I1's
  outcomes don't change; GLM r9 n-2) and a `key_words` entry `password`: the duplicate-entry and built-in-word
  warnings (MiMo r8 R-4);
- `i % 11 == 4`: a hardening step that fails;
- **throwing classes** (GLM r8 I-1 option (a); GLM r9 I-1 option (b), the controller's rulings): class `k` (1-4) is
  `i % 11 == 4 + k`; only its lowest `i` throws (`i = 5, 6, 7, 8`), and every later member takes the default share.
  Class 1 (`i = 5`) is an operator file with a foreign property named `EvilValues.Cases[0]` (`single-quote`), class 2
  (`i = 6`) the repository file with a foreign property named `EvilValues.Cases[1]` (`double-quote`) (D9's `property
  <n>` message); class 3 (`i = 7`) adds a missing path beside the generated file (D2's message); class 4 (`i = 8`) sets
  `FileFactsForTests` to throw `InvalidOperationException` whose message is `TSWAP-PLANTED-` followed by
  `EvilValues`' `all-shell-characters` value (D12's internal-error text; a fixed string, since `i = 8` plants a key
  and no value; GLM r10 n-3). Each calls `CommandRegistry.Dispatch` (not `CliRunner.Run`, so no `❌ Error:` line) and
  asserts: a `TswapException` with `ExitCode` 1; empty stdout; stderr holding only lines of `StderrLines`; the
  normalised `ex.Message` in `ReportTemplates.ExceptionLines`; nothing written; and that neither the hostile name, the
  class-4 message nor the file's planted value (`${X}`, the comment's secret, the `data:` value: each 4 or more
  characters) is in `ex.Message` or stderr (GLM r9 m-4). I1, I4, I6, I7 and I8 apply to the other **437 scanned
  files**.

For every scanned file:

- **I1:** exactly one item at the planted line and column (a comment's at its line) with the action and reason D6's
  order gives for the shape; silently excluded plants give no item; no other item unless the shape planted another
  (`extra=duplicate`), judged the same way.
- **I4, every member, every length, every output path** (MiMo r1 C2, r2 C1-C2, GLM r2 C-1, C-2, MiMo r3 F4, GLM r3
  I-1, I-2):
  - (a) no form of any **S** member (D7) of 4 or more characters (its `SecretVariants.For` texts, the token text
    written, `ReaderShapes.GeneratedFile.Token`, and `JsonEncodedText.Encode` with the default and `UnsafeRelaxedJsonEscaping` encoders; MiMo r5 D) appears
    in the file-derived text of stdout, stderr or the JSON. That text is exactly what (c)'s marks enclose, minus `Path`
    text (its spans and a name's stem, known from the recorded `RedactedText`'s parts) and minus D7's generated text;
    outside the marks, (c) holds every line and every unmarked JSON string value to fixed text, so a line number, a count, a JSON property name or a
    fixed text can't fail (a) (residual (3); MiMo r4 m2, r5 F1). **Generated text is recognised only where D7's
    grammar puts it** (GLM r6 M-3): an index wherever the key path has one (first, after a segment or after another index; GLM r7 M-3), `docN` right
    after the stem, `@N` and `~N` at the
    end of a location key, `-N` and the hash at the end of a name, `x` and `key` only as a whole name part, and the
    three bracketed replacements as whole segments; the recorded parts say which is which, never a pattern over the
    text, and file-derived text spelled alike stays judged. N members are judged by (b);
  - (b) **the structured result:** a seam on `OutputRedaction` records every `RedactedText` made in the run. Over
    what each leaves unreplaced (not D7's generated text: `[key]`, `[complex]`, `[alias]`, `key`, `x`, positions,
    collision suffixes and hashes, recognised as (a) says; not `Path` text, its spans or a name's stem; GLM r4 M-4, r6
    M-5), no S member's
    form is contained and no N member's form stands as a whole token, under D7's comparisons, at any length;
  - (c) **the rendered output:** with `OutputRedaction.MarkForTests` set, each `RedactedText` renders between U+0001 and
    U+0002, added after `Validation.TerminalSafeLine`, which is applied per component and never over a composed line
    (it would turn the marks into `?`), and the seam is reset in `finally` (GLM r3 M-7, r7 I-1). In `--json`, every file-derived field (`path`, `keyPath`, `name`, `field`, the key part of
    `rule`, the notes' `keyPath`) is wholly marked, its positions, generated text and stem inside the marked span; `ruleNote`, `(comment)` and `(root)` are fixed text. In the text
    report, each line, with marked spans replaced by `<x>` and digit runs by `<n>`, equals one of the templates in
    `ReportTemplates.Lines`, the production list the renderer itself uses (MiMo r3 m4: no test copy to drift).
    **Stderr lines extract writes itself** (D8's R5 warning, D9's ignored, duplicate-entry and built-in-word warnings,
    the hardening warnings), the same way, each equal one of `ReportTemplates.StderrLines`. That list is a **pinned
    copy** of those texts (TswapCore writes some of them and can't read a TswapCli list). `StderrTemplatesTests` (Task
    8, `[Collection(StaticSeamCollection.Name)]`; GLM r8 M-4) catches drift: it produces each template through its real
    code path (the seams above; the hardening texts by calling `ProcessHardening.HardenExtract` with a failing step per
    platform, as `ExtractHardeningTests` does), matches it against the list, and asserts the list holds no template no
    path produced; it does the same for `ExceptionLines`, replaying Task 5's `rule`-command refusals from the shared row table
    `ExtractRuleCommandTests.ExceptionRows` (GLM r9 m-2). D12's entry is `extract stopped on an internal error (<t>);
    nothing was changed.`, where `<t>` is the one unmarked hole an exception template may hold, matching
    `[A-Za-z0-9_.]+` (the exception type's name; GLM r9 m-3). **Exception texts** are checked at the throw, not on
    stderr (`CliRunner.PrintError` runs a whole message through `TerminalSafe`, `CliRunner.cs:46-47`): the test calls
    `CommandRegistry.Dispatch`, catches the `TswapException`, and normalises `ex.Message` like a report line against
    `ReportTemplates.ExceptionLines` (the texts of D1, D2, D9, D12 and the `rule` commands), so no `❌ Error:` template
    exists; the caught message's marked text is judged by (a) too. **Every `--json` record** holds exactly D11's properties for its kind, and every unmarked **string** property value
    (`status`, `action`, `reason`, `code`, `shape`, `ruleNote`, `operatorRules`, `operatorRulesReason`, `cause`,
    `reused`) is one of D11's fixed values; positions, counts and flags stay unmarked (residual (3); GLM r6 I-1, r7 M-4,
    MiMo r8 R-5). So no file-derived text reaches any output unmarked,
    and (b) covers every marked span;
  - no rule name but `capability-url`. Failures name the case and shape, never the value.
  - The generator plants, beside the planted value, keys holding it (1 to 3 characters under `pin`; silenced ones under
    `existing_pin`), a no-hit value with a key holding it as a whole token (redacted) and one with it glued inside a
    word (printed, residual (1)), value-shaped marker names (`# tswap: ghp_…` beside a candidate with an applied
    entry), and assignment and URL-password secrets in comments with a key holding the secret part.
- **I6:** the exit code follows D12 from the counts.
- **I7:** no raw redacted key segment appears in the output or a name.
- **I8 (vault-free):** every K plant not silenced is an item that would be stored; no suggested value meets a
  never-suggest cause.
- Nothing written: every file's bytes and the folder listing unchanged, compared around each run, the throwing runs
  included (the test's own installs of class 2's file excluded; MiMo r10 nits).

Floors: at least one variant of each of the five scan stderr kinds (D8's warning, D9's ignored warning with its real
path, the duplicate-entry warning, the built-in-word warning, a hardening warning) produced and matched (GLM r7 I-1,
r8 M-3; every template is `StderrTemplatesTests`' job); every `ExceptionLines` entry a scan can produce (D2's missing
path, D9's property message for each file, D12's internal error) produced and matched at least once (GLM r8 I-1); every reason in D6's outcomes table and `key` (MiMo
r2 minor 7), and each action at
least once per format where the format can produce it; each plant kind at least 10 times; each `EvilValues.Cases` case
at least once. All counted over scanned runs only. **The numbers, checked once** (MiMo r10 F1): plant kinds 0-4 have
49 scanned files each and kinds 5-8 have 48 (each lost its `i = 5 … 8` file to a throwing class), all at least 10; the
49 cases sit at `i = 9m` (`m = 0 … 48`), none of which is a throwing `i`, so each is scanned once; each warning share
(`i % 11 = 1 … 4`) has 40 files (441 = 11 × 40 + 1, so only residue 0 has 41); each of the 99 (plant kind,
residue) pairs occurs 4 or 5 times; each throwing class runs once. The test stays under 20 s.

Break-it-once: (a) classify anchored values as converted: I1 fails with a count; (b) drop redaction: I7 fails; (c) make
one plant kind never fire: its floor fails; (d) put back a 4-character redaction floor: I4 (b) fails; (e) leave silent
hit values out of the redaction set: I4 (b) fails; (f) print one file-derived field as a plain string (the `field` of a
`would-attach` item): I4 (c) fails; (g) write one file-derived string to stderr outside `OutputRedaction`: I4 (c)
fails; (h) add a JSON property holding it: I4 (c) fails (GLM r6 I-1); (i) change one word of D8's warning, then of a
hardening warning, in the production text only: `StderrTemplatesTests` fails each time; (j) print the hostile
property's name in D9's message instead of `property <n>`: the throwing runs' check fails (GLM r7 I-1, r8 I-1, M-4).

### Task 9: the real-kernel tests (opt-in)

`TswapTests/Extract/NamespaceRealKernelTests.cs`, skipped unless `TSWAP_TEST_NAMESPACE_PROOF=1`, which also turns a skip
into a failure:

- `RealProbe_ProvesTheHost`: the real `NamespaceProbe` proves both namespaces (needs Linux 6.17 or later, on the host,
  outside any sandbox). Then, in process with the real probe and `DetectionRulesFile.Location` pointing at a temp rules
  file whose fake ownership says root, `operatorRules` is `applied` and an operator prefix detects (design GLM r5 I4;
  no sudo needed).
- **Adversarial, through the built binary**, each run at a non-zero euid; each asserts `unverified`, its reason, exit
  at least 2, and, when `strace` is installed (required under the flag), no access to `/etc/tswap` in `strace -f -e
  trace=%file,openat2,name_to_handle_at`:
  1. `unshare --user tswap …` (no map): the user-namespace reason;
  2. `unshare --user --map-current-user --mount --keep-caps sh -c 'mount -t tmpfs none /proc && mkdir -p /proc/self &&
     printf "0 0 4294967295\n" > /proc/self/uid_map && exec tswap …'`: the user-namespace reason (probed while drafting
     on util-linux 2.41.6: the tmpfs and the fake map are made, `id -u` stays 1000);
  3. the same, with `mount --bind <a regular file holding 0 0 4294967295> /proc/self/uid_map` instead of the tmpfs
     (`exec` keeps the PID, so the bind is over tswap's own entry);
  4. `unshare --user --map-root-user --mount sh -c '… && exec unshare --user --map-user=<uid> --map-group=<gid> tswap
     …'` (a nested namespace at the user's uid inside an agent-owned mount namespace; probed: `id -u` is 1000);
  5. a bind of the test process's own `/proc/<pid>/ns/user` over the child's `/proc/self/ns/user`: probe it first; if
     the kernel refuses the bind, drop the row and say so in the commit message.

The design's root-made namespace case (`sudo unshare -m`) needs sudo and is a controller step (below).

**Why no CI job, and what replaces it** (MiMo r1 I2, GLM r1 minor 1). The design asks for an opt-in CI job that fails
on a skip, so a wrong ioctl number can't leave every host `unverified` with CI green. Both proofs need Linux 6.17 or
later on a host outside any container; GitHub's hosted runners don't offer that, so such a job would fail on every
run, and tswap has no self-hosted runner. The forcing function moves to the release: Task 10 adds to AGENTS.md
"Versions and releases" that **no release is tagged until this class has passed with `TSWAP_TEST_NAMESPACE_PROOF=1` on
a 6.17+ host for the commit being tagged, its summary line pasted into the version PR**. This is a design amendment
for the controller to record in the design ("Tests", the real probe's success path). When a hosted or self-hosted
6.17+ runner exists, a `workflow_dispatch` job running this class with the flag set replaces the manual gate (an
issue, filed by the controller).

Break-it-once: point `NamespaceProbe`'s user check at `/proc/self/ns/user` by path: case 2's or 3's assertion fails
(run it once, revert).

### Task 10: docs (last)

- **Delete `docs/briefs/t72b-extract-detect-report.md`** (the superseded e8dd8b1 draft; GLM r2 minor 2).
- **`docs/commands.md`:** a section `## Finding secrets in config files (extract)` covering: the dry run of this
  version; the output rule (a value with a rule hit hides every key holding it; any other value hides a key only where
  it stands as a whole word; an undetected secret glued inside a key word is printed); the `sk-`/`hf_` residual; D2's inputs, the reasons, the 4 MiB cap, and that a file with an anchored value inside a flow mapping followed
  by another entry (`{a: &x v, b: c}`) is not read (`parse-error`: a YamlDotNet 18.1.1 limitation; tswap refuses the
  file rather than guess); D3-D6 in the user's words (what is found, what is suspicious, what exclusions do and never
  do, what stays in place and why); names; settings and the rule line; the report and `--json`; exit codes; and that no
  detected value, no derived form of one and no matched rule (but `capability-url`) is ever printed, beyond D7's stated
  residuals, which it gives in the user's words (MiMo r6 M1). A paragraph on the operator rules
  file, R5 (Linux 6.17 or later on the host, outside any container; what happens elsewhere), `extract rule`, and the
  repository file. "Files" gains `/etc/tswap/detection-rules.json` and its `.lock` (Linux, macOS) and
  `.tswap/detection.json`.
- **`AGENTS.md`, "Privilege Boundary":** `extract` in the no-sudo list ("refuses sudo and elevation; a dry run until
  B3"); `extract rule add|remove` in the requires-sudo list; `extract rule list` in the no-sudo list. **"Versions and
  releases":** the release gate of Task 9.
- **The help sentence** of D9 in the docs' `extract rule` paragraph, and that hidden folders (`.github/`) are read.
- **`docs/security-model.md`**, a subsection "Detection rules for `extract`": operator rules only from the root-owned
  file and only where R5 proves both namespaces; the conditional guarantee (the harness launches tswap, no
  instrumentation, `ptrace_scope` at least 1 or another user); no rules file on Windows; the repository file only adds
  key words; attach entries hold no value, and `rule list` never prints `value_mac`.

British spelling; `SpellingTests`, the doc-link tests and `CommandReferenceIsCurrent` pass.

## Existing tests

- **One assertion changes, sanctioned by the owner on 2026-12-06:**
  `VaultFreeCommandTests.NeedsVaultMarker_IsFalseExactlyForTheVaultFreeCommands` (`TswapTests/VaultFreeCommandTests.cs:56-61`)
  gains `"extract"` in its expected list. Why: T72b's `extract` opens no vault, and its `rule` commands must never
  resolve the invoking user's config folder (design, "Rule files"), so `NeedsVault` is false; `ClassicVaultRefusalTests`
  would otherwise require it to open the store. B3 reverts both. The commit that makes this change names it in its
  message as "owner-sanctioned assertion change (2026-12-06): NeedsVaultMarker_IsFalseExactlyForTheVaultFreeCommands
  gains extract".
- **Test-code changes, no assertion changed:** `VaultFreeCommandTests.EveryVaultFreeCommand_WorksWithoutAHomeFolder`
  skips `extract` as it skips `yubikey` (Task 6 adds its own test); `CommandReferenceTests.MixedCommands` and
  `SudoTableDrive` (Task 5); `ReaderShapes.Yaml`/`Json` gain an optional `key` parameter and a comment dimension
  (Task 8; T72's generated tests keep their defaults).
- `CommandReferenceIsCurrent` passes after the regeneration in Task 5. If any other existing test fails, stop and
  report.

## File ownership

| File | Change |
|---|---|
| `TswapCore/Extract/ExtractInputs.cs`, `KeyWords.cs`, `ValueShapes.cs`, `PlainScalarTypes.cs`, `Exclusions.cs`, `CapabilityUrls.cs`, `DetectionRules.cs`, `Detection.cs`, `NamespaceProbe.cs`, `AttachEntry.cs`, `DetectionRulesFile.cs`, `DetectionRulesJson.cs`, `KeyPathText.cs`, `OutputRedaction.cs`, `ExtractNaming.cs`, `SettingShapes.cs`, `ExtractScan.cs` | new |
| `TswapCli/ExtractReportTemplates.cs` | new (Task 6: `Lines`); Task 8: `StderrLines`, `ExceptionLines` |
| `docs/briefs/t72b-extract-detect-report.md` | deleted (Task 10) |
| `TswapCore/Agent/ProcessHardening.cs` | `HardenExtract` (Task 4) |
| `TswapCore/Validation.cs` | `MaxIngestedLength` internal (Task 6) |
| `TswapCli/Commands/ExtractCommand.cs`, `TswapCli/ExtractFileFacts.cs` | new |
| `TswapCli/CommandRegistry.cs`, `TswapCli/CliJson.cs` | Tasks 5, 6 |
| `TswapTests/Extract/ExtractInputsTests.cs`, `DetectionTests.cs`, `CapabilityUrlTests.cs`, `NamespaceProbeTests.cs`, `AttachEntryTests.cs`, `DetectionRulesFileTests.cs` (with `OperatorRulesRealFolderTests`), `ExtractRuleCommandTests.cs`, `ExtractNamingTests.cs`, `KeyPathTextTests.cs`, `ExtractCommandTests.cs`, `SettingShapesTests.cs`, `ExtractInvariantTests.cs`, `StderrTemplatesTests.cs`, `NamespaceRealKernelTests.cs`, `ExtractHardeningTests.cs` | new |
| `TswapTests/VaultFreeCommandTests.cs`, `TswapTests/EndToEndTests.cs`, `TswapTests/Docs/CommandReferenceTests.cs`, `TswapTests/Extract/ReaderShapes.cs` | as "Existing tests" says |
| `docs/commands.md` | Tasks 5 (generated block, sudo table), 10 |
| `docs/security-model.md`, `AGENTS.md` | Task 10 |

Not touched: `TswapCore/Yaml/`, T72's readers and `ScannedModel.cs`, `Apply.cs`, `Check.cs`, `RunCommand.cs`,
`ToCommentProcessor.cs`, `Redact.cs`, the prompt text, the CI workflows.

## Out of scope

- B3: the vault, F detection and its column, reuse from the vault and vault collisions, key redaction by stored value,
  `elsewhere`, `kind` and the other fields, the `k8s-data` decoding and advice, `style-not-exact`, `type-conflict`,
  trial fills, every write, `rule add|move attach-setting`, the MAC, `attached`, `value-changed`, field writes and
  their notes, the agent rule in `tswap prompt`, hardening after the unlock.
- T73: the marker grammar and the fill. B4: JSON writes. B5a, B5b: blocks and node positions. B6: `check --plaintext`.
- XML, Helm templates, `.env`, `.properties`, and an operator mode under sudo.

## Checks for the controller

- Run Task 9 with `TSWAP_TEST_NAMESPACE_PROOF=1` on the owner's host (Linux 6.17 or later, outside any sandbox, with
  `strace` installed). The implementer's sandbox may sit in a user namespace and can't prove the host.
- The design's root-made namespace case: `sudo unshare -m sh -c 'mount -t tmpfs none /etc/tswap … && exec setpriv
  --reuid=<uid> --regid=<gid> --init-groups tswap extract --dry-run --json <file>'` with a root-owned forged rules file
  and with none: `unverified`, the mount reason, the forged rule without effect. Needs sudo; not hardware.

## Amendment history

- **2026-12-06, first draft** from the design at ad39a01 (round 17 approved) and T72 at b1f9065. Folded in: the round-17
  brief-shaping minors for T72b (GLM r17 M-6: the refusal's exit code and place, `attach-refused` in a dry run, `rule
  add attach-setting` in this build; MiMo r17 minors 5 and 6: the rule-line order rows and the `example.com/ntfy.sh/t`
  row, the refusal's `--json`); the controller's notes (the byte cap before parsing, the `{a: &x v, b: c}` docs line,
  every rule stated once). Superseded parts of the e8dd8b1 draft of this brief are gone.
- **2026-12-06, owner sanction:** the `NeedsVaultMarker_IsFalseExactlyForTheVaultFreeCommands` change is
  owner-sanctioned; the other drafting decisions are accepted as stated. The design citation points at main (182a3c7;
  its text is unchanged from ad39a01).
- **2026-12-06, round 2** (GLM r1: 7 Important, 18 Minor; MiMo r1: 2 Critical, 3 Important, 10 Minor). Main merged into
  the branch (GLM I-1); base 182a3c7.
  - **MiMo C1:** V's boundaries redesigned fail-closed: no right-hand boundary anywhere; no left boundary but for `sk-`
    and `hf_` (not after an ASCII letter or digit); JWT parts of 8 or more; adjacency rows and a probe.
  - **MiMo C2:** redaction at any length, over planned values, suspicious values and a comment's matched substrings
    (GLM I-5); I4 widened to every length on the structured result.
  - **MiMo I1:** `read` is the last input row; the host rule's IPv4 case never falls back to DNS (`127.1`, `10.1`).
    **I2:** the CI job replaced by a release gate, as a design amendment for the controller. **I3:** the help sentence.
  - **GLM I-2:** hidden entries walked, inaccessible folders `unreadable`. **I-3:** the never-suggest index leaves out
    only the candidate's own value. **I-4:** an excluded location is `not-a-setting-key`. **I-6:** real-folder tests
    through `TrustedOwners` and `TrustRoot`. **I-7:** `rule list` through `CliHost.Run` without a home folder.
  - **Minors folded:** MiMo M1-M5, M7-M10; GLM 2-13, 17, 18. MiMo M6 (a cross-check with T73's resolvers) waits for T73:
    the controller adds it to whichever of T73 and B3 lands second. GLM 14 is MiMo M5. GLM 15 is stated for B3 in D2.
    GLM 16 (design drift: the `t72b-…-report.md` name, the D-number references, `.git/` in the not-read list) is the
    controller's, with the map at the top of this brief.
- **2026-12-06, round 3** (MiMo r2: 2 Critical, 2 Important, 9 Minor; GLM r2: 2 Critical, 1 Important, 13 Minor).
  - **The four Criticals, one class** (a value or key printed unredacted: MiMo C1 marker names, C2 silent and
    `not-storable` values and comment matches; GLM C-1 note locations, C-2 case and name forms): replaced by D7's single
    output rule. Every file-derived component goes through `OutputRedaction` as `RedactedText`; the set holds every
    value scalar whatever its outcome, the D4 copies, and comment matches (whole and secret-bearing part); comparison
    ignores case and also runs on name forms. I4 asserts it on the structured result and on the rendered text and
    `--json`, with a break-it-once per output path.
  - **MiMo I1:** V judges a once-percent-decoded copy and a copy without format characters. **MiMo I2:** the advice uses
    the raw key, quoted as YAML or JSON needs. **GLM I-1:** the assignment's value rule replaces its right-hand boundary.
  - **Minors folded:** MiMo 1-8; GLM 1-13. **Rejected:** MiMo minor 9 (the umask test races other collections): the
    assembly runs one collection at a time (`xunit.runner.json`, guarded by `TestRunnerConfigTests`,
    `TswapTests/StaticSeamCollection.cs:20-24`), so no other test runs while `umask(077)` is set.
- **2026-12-06, round 4** (MiMo r3: 1 Critical, 4 Important, 5 Minor; GLM r3: 5 Important, 10 Minor) and an **owner
  decision** on the redaction set (2026-12-06): GLM's R1 and R2 adopted.
  - **Owner decision, R1:** redaction per key segment and per name part, then a whole re-check that falls back to
    `[key]`/`key` only if a form survives; the name's stem is judged like a path; indices, `docN`, `~N` and collision
    `-N` are positions, never redacted, and `-N` is assigned after rendering. **R2:** S (hit values) by containment at
    any length; N (no-hit values) only as a whole token (`TokenBoundary.IsDelimited`, raw and `NameForm`). The
    residual (an undetected secret glued inside a key word) is stated once in D7. **Design amendment for #518:**
    ruling R2's "contains a value of the run" becomes these two classes.
  - **MiMo F1 (Critical):** rules-file messages never print a property name from the file; `property <n>` instead.
    **F2 / GLM M-1:** D11's `TerminalSafeLine` exception removed. **F3 / GLM M-3:** the field-name gate is in D10, with a
    row. **F4 / GLM I-2:** I4 (b) judges only unreplaced text under D7's two comparisons. **F5:** paths exempt as a
    class. **MiMo cost finding / GLM I-4, I-5:** closed by R2.
  - **GLM I-1:** I4 (a) covers S members only and skips paths and fixed text. **I-3:** the `auth` fixture uses `q9z`.
  - **Minors folded:** MiMo m1-m4; GLM M-2, M-4 to M-10.
- **2026-12-06, round 5** (MiMo r4: 2 Critical, 2 Important, 5 Minor; GLM r4: 1 Important, 8 Minor). Controller
  rulings applied:
  - **MiMo C1:** S holds non-empty values only (the empty exception restored); `password: ""` beside `v1` row and (p).
  - **MiMo C2, GLM I-1:** generated text (replacements, the empty part's `x`, positions including a location key's
    `@<document>`, collision suffixes and the shortening hash, assigned after the re-check) is never judged; rows and
    (q), Task 7's (j).
  - **MiMo I1:** S also holds a `data:` value's base64 decoding; components are compared in a percent-decoded copy too;
    the "Not in the set" residuals are gone.
  - **MiMo I2, GLM M-2:** N's whole-token rule kept at every length as the owner decided; the justification now says
    "modelled on" T30 and `elsewhere` and states the difference; the `xhunter2hunter2y` row and (r).
  - **Minors folded:** MiMo m1-m5; GLM M-1, M-3 to M-8. (Round 4's MiMo count of five minors includes the round-3 cost finding.)
- **2026-12-06, round 6** (MiMo r5: 2 Important, 6 Minor; GLM r4 ready).
  - **F1:** I4 (a) judges only file-derived text inside (c)'s marks, minus paths and D7's generated text.
  - **F2:** the no-leak line, "What this brief adds" and Task 10 point at D7's stated residuals; D7 lists all four
    (glued undetected value, spanning form, coincidence with generated text, other encodings), stated once.
  - **Minors:** A (break-it-once (t), "D7's comparisons"), B (D4's decoders for components), C (the format-character
    copy for components; base64 or hex of a plain value and non-strict `data:` base64 named as residual (4); the
    non-empty guard), D (I4 (a)'s parenthetical re-attached), E (`ExtractNaming.HashForTests`), F (GLM r4 M-1 and M-7
    cited where folded), the nit ("8 characters or more").
- **2026-12-06, round 7** (MiMo r6: 1 Critical, 3 Minor; GLM r6: 1 Important, 6 Minor, 3 nits).
  - **MiMo C1, GLM M-1:** residual (4) keeps only encodings no form covers (hex, non-canonical base64), checked against
    `SecretVariants.For`; a row pins a canonical-base64 key as redacted, with (u).
  - **GLM I-1:** I4 (c) holds every stderr line to `ReportTemplates.StderrLines` and every JSON record to D11's
    properties; Task 8's (g) and (h).
  - **Minors:** MiMo M1 / GLM M-2 (residual (3) covers text tswap writes; Task 10 says "beyond"), M2 (the example),
    M3 (D4's is "the detection residual"); GLM M-3 (generated text recognised by D7's grammar), M-4 ((t) per copy),
    M-5 (a name's stem as `Path` text), M-6 (both comparisons per copy), the nits.
- **2026-12-06, round 8** (GLM r7: 1 Important, 4 Minor; MiMo r7 ready, nits).
  - **GLM I-1:** exception texts checked at the throw through `CommandRegistry.Dispatch` and `ReportTemplates.ExceptionLines`;
    the `❌ Error:` templates dropped; "stderr line" means a line extract writes itself, `TerminalSafeLine` per
    component; Task 8 names its seams and floors each scan stderr line; `StderrLines` is a pinned copy with a drift test.
  - **Minors:** M-1 (residual (4)'s base64 spellings only for values with `+` or `/`, rows), M-2 ("such as", the class
    named), M-3 (an index anywhere), M-4 (unmarked JSON values held to D11's fixed values).
  - **MiMo nit (audit trail):** round 7's "GLM r6: 6 Minor" were M-1 to M-6; M-1 was folded with MiMo C1 and the other
    five are listed there.
- **2026-12-06, round 9** (GLM r8: 2 Important, 4 Minor; MiMo r8: 1 Important, 4 Minor, 2 nits). Controller ruling:
  GLM's option (a).
  - **GLM I-1 / MiMo R-1:** Task 8 gains deterministic throwing runs (hostile property names in both rules files, a
    missing path, a throwing `ExtractCommand.FileFactsForTests`), each checked against `ExceptionLines`, with a floor;
    `rule`-command entries are Task 5's; (j) now targets D9's message.
  - **GLM I-2:** `Platform = Linux` on every host for Task 8's seams.
  - **MiMo R-2 / GLM M-1:** residual (4) is unpadded standard base64 of a value whose canonical base64 holds `+` or `/`
    and has padding; padded base64url is caught by containment (row).
  - **Minors:** MiMo R-3 / GLM M-2 (per-component `TerminalSafeLine` in D9 and D11), R-4 (the built-in-word warning), R-5
    (string values), the nits (deterministic shares; `NameForm` never over `SecretVariants` texts); GLM M-3 (floor per
    kind), M-4 (`StderrTemplatesTests` placed, real hardening texts, (i) covers one).
- **2026-12-06, round 10** (GLM r9: 1 Important, 5 Minor, 4 nits; MiMo r9 ready). Controller ruling: GLM's option (b).
  - **GLM I-1:** only the first file of each throwing class throws; every other file scans; `i` is the index in the
    whole corpus; the plant and `EvilValues` floors count scanned runs only.
  - **Minors:** m-1 (`FileFactsForTests` named in Task 6; Task 8's code line; ownership), m-2 (`ExceptionRows` shared
    with Task 5), m-3 (`<t>` in D12's template), m-4 (`Dispatch`, `ExitCode`, stderr, the planted value absent), m-5
    (every form's `NameForm` compared, so `Pj4+YQ` and `pj4.yq` are caught; residual (4) narrowed to wrapped base64 and
    other encodings); nits n-1 to n-4.
- **2026-12-06, round 11** (MiMo r10: 1 Important, 4 Minor, 3 nits; GLM r10: 1 Important, 2 Minor, 5 nits).
  - **MiMo F1:** the corpus is defined: 441 files, plant kind `i % 9`, the `password` plant cycling `EvilValues.Cases`
    by `i / 9`, so each of the 49 cases is scanned once; the numbers are stated with the floors.
  - **GLM I-1 option (a):** only R5, the rules files and hardening read `Location.Platform`; D2's Unix rows follow the
    real OS.
  - **Minors:** MiMo F2 / GLM M-1 (classes as `i % 11 == 4 + k`, the rest default), F3 / M-2 (`ExceptionRows`,
    `ValidationRows`), F4 (the repository file installed for class 2 only), F5 (what the facts calls absorb); GLM M-3
    (the `/` rows and (w)); nits (0-based `i`; nothing written around throwing runs; GLM n-1 to n-5: the canonical
    form's `NameForm`, the `Pj4-YQ==` row, class 4's fixed message, `FileFactsForTests` in Task 6's code, which cases).
    MiMo's count of 48 cases is 49 at 182a3c7 (`EvilValues.cs`, `Cases`).
