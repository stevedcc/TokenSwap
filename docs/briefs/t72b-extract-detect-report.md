# Brief T72b: `tswap extract --dry-run` detects secrets and reports them without a value (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4. The second half of brief B1 of the #171 design. **It is built after T72 merges**: it uses T72's readers
(`docs/briefs/t72-extract-parse.md`, D2-D5). If main doesn't have them when you start, stop and report. Base: main after
T72's merge; the citations below are at 1d59eab and are re-checked by the reviewers against that main. Read first:
AGENTS.md and CLAUDE.md; the design `docs/design/2026-12-171-bootstrap-design.md` (branch `design/171-spike` at 7344d45:
`git show 7344d45:docs/design/2026-12-171-bootstrap-design.md`), in particular "The command", "Detection", "Key
scalars", "Rule files", "Ingest" (names) and "Threat model"; issue #171's comments of 2026-12-04. Then:

- `TswapCli/CliRunner.cs` (`:23-34`, `PrintError` `:46-47`), `TswapCli/CommandRegistry.cs` (`:13-50`),
  `TswapCli/ICliCommand.cs`, `TswapCli/CommandContext.cs` (a record; `ElevationLookup` `:191-195`, `RequireSudo`
  `:464-476`), `TswapCli/CliJson.cs` (`:56-66`).
- `TswapCli/Commands/BrokerCommand.cs` (`Ownership` seam `:276`, `RequireSudo` `:638`),
  `TswapCore/Broker/BrokerConfigFile.cs` (`LockForEdit` `:135-178`), `TswapCore/Broker/BrokerNative.cs` (`LStat`
  `:224`), `TswapCli/FilledFilesNative.cs` (`LinkCount` `:16`).
- `TswapCore/Vault/Fido2/Libfido2/Libfido2Loader.cs` (`Refusal` `:233-251`), `TswapCore/FileOwnership.cs`
  (`IUnixOwnership` `:10`, `IUnixFileModes` `:36`).
- `TswapCore/Validation.cs` (`TerminalSafe` `:79`, `MaxIngestedLength` `:126`, `ValidateName` `:135`),
  `TswapCore/Fingerprints/SecretVariants.cs` (`For` `:73`).
- `TswapTests/FleetMachine.cs` (`Context` `:189`), `TswapTests/ClassicVaultRefusalTests.cs` (`ArgsFor` `:48-61`),
  `TswapTests/Docs/CommandReferenceTests.cs` (`MixedCommands` `:148`, `:175`, `:214`), `TswapTests/RedactTests.cs`
  (`MaskRows` `:492-521`), `TswapTests/EvilValues.cs`, `TswapTests/TswapBinaryFixture.cs`.

The standard rules hold:
- one commit per task, test first, and a break-it-once check per key test (name in the commit message which line you
  changed and which test failed);
- `./runtests.sh --unit` after each task, and the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`;
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, with explicit paths
  (`git commit -F msg -- <paths>`); no push, merge or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes**; the test-data changes named in "Existing tests" are sanctioned;
- no message, report line or custom test failure text contains a value from a scanned file;
- no real clock, no sleeps;
- **test first, every task:** write the task's tests, run them and quote the failures, then write the code.

## What this brief adds

`tswap extract --dry-run [--json] [--prefix P] <file-or-folder ...>` reads YAML and JSON files, detects secrets, names
them, and reports what a real run would do, without a value or any form of one, and without the vault. `tswap extract
rule list` and `sudo tswap extract rule add|remove exclude-key|exclude-path <text>` manage the root-owned exclusions
file. Without `--dry-run`, extract refuses: the write path is B3.

**Interfaces:**
- **B3** consumes `ExtractScan` (Task 4): files, items (span, value, key path, redacted path, style, position, action,
  reason, name, reused) and the rule set. B3 also adds:
  - the vault: reuse, collisions and key redaction by fingerprint;
  - the config folder's MACed `detection.json`, holding `key_words` and `value_prefixes`, and the `extract rule`
    kinds `key-word` and `value-prefix` (design, "Rule files": "B3 … the config-folder rules file with its MAC and the
    `extract rule` commands");
  - the write path.
- B3 also removes the dry-run-only refusal; this brief sanctions in advance its change to
  `ExtractCommandTests.WithoutDryRun_RefusesInThisVersion`.
- **B5a and B5b** flip the reasons `block`, `position` and `flow`.

## Design decisions

Decisions the design left to the builder, or that tighten it toward fail-closed, are marked **(B1)**. Owner decisions
are marked as such.

**D1. The command.**

- **HelpUsage**, exactly; `CommandReference.Subcommands` yields `["rule"]`:

  ```
  extract [--dry-run] [--json] [--prefix P] <file-or-folder ...> | extract rule <add|remove> <exclude-key|exclude-path> <text> | extract rule list
  ```

- Description: `Find secrets in YAML and JSON files (never prints a value)`. `RequiresSudo` false, `NeedsVault` true
  (the config folder), registered right after `tocomment`.
- The whole of `Execute`, the `rule` path included, runs inside D10's catch.

`Execute`, in order:

1. `args[0] == "rule"`: D7.
2. **Privilege, on every OS** (design: "root, sudo, or an elevated Windows process"). When
   `ctx.ElevationLookup?.Invoke() ?? Environment.IsPrivilegedProcess` is true:
   `TswapException("extract runs as the vault user, without sudo or elevation (an operator mode isn't built yet).")`.
   `SudoBypass` doesn't count as privilege here.
3. **Options**, strict (MiMo r1 M7):
   - `--dry-run`, `--json` and `--prefix <P>`, anywhere before `--`; after `--`, every word is a path.
   - These are `UsageException($"{ctx.Prefix} {HelpUsage}")`: a word starting with `-` that is none of them, a
     repeated option, `--prefix` without a value, and no path.
   - `JsonFlag.Consume` is not used, because it would also remove a path named `--json` after `--`.
   - `--prefix` is sanitised like a name part (D5), and refused when that leaves it empty:
     `--prefix must hold a letter or digit.`
4. **No `--dry-run`:** `TswapException("'tswap extract' can only do a dry run in this version; run it with
   --dry-run.")` (B1; B3 removes it).
5. `ctx.Storage` is opened, so a classic vault refuses as everywhere (`ClassicVaultRefusalTests`). No vault is
   unlocked and no record is read.
6. The exclusions file and each input's repository file are loaded (D6), then the inputs are read and parsed (D2,
   with T72's readers), then judged and named (D3-D5), then reported (D8).

Every input is read and classified **before any output**. A run that ends with exit 1 prints nothing on stdout; on
stderr it prints the warnings already printed (D6a), the error line, and `CliRunner`'s folder-gone line if it applies
(GLM r1 M15, MiMo r1 F11).

**D2. Inputs.**

- Each path is resolved against `ctx.Env.CurrentDirectory()`. A path that doesn't exist:
  `TswapException("<path>: no such file or folder; nothing was read.")`, exit 1.
- A file reached twice is read once (`Path.GetFullPath`, ordinal).
- **Order:** inputs in argument order; inside a folder, ordinal order of the relative path. The displayed path is the
  argument as typed, joined with the relative path.

| Input | Outcome |
|---|---|
| `.yaml`, `.yml`, `.json`, `.jsonc`, ignoring case | read, as YAML or JSON |
| named on the command line, any other extension | not read, `unsupported-type` (`.xml`: `xml`) |
| found in a walk: `*.xml` | not read, `xml` |
| found in a walk: `*.config`, `*.properties`, a name starting `.env` | not read, `unsupported-type` |
| found in a walk: a name with `.yaml.`, `.yml.`, `.json.` or `.jsonc.` inside it (`values.yaml.bak`), unless it ends `.tmp` | not read, `unsupported-type` **(B1, GLM r1 I8: a backup copy is where a live secret hides; `.tmp` is B3's temporary file, which the design keeps out of walks)** |
| found in a walk: any other extension | ignored, not listed |
| a `.git` folder in a walk | not descended into and not listed (B1); ordinal on Linux, ignoring case on Windows and macOS |
| `*.tpl`, or a file with an ancestor folder `templates` whose parent holds `Chart.yaml` (both names ignoring case, MiMo r1 M18) | not read, `helm-template` |
| a symbolic link (file or folder); a walk never follows one | not read, `symlink` |
| a file with more than one hard link (Unix: `FilledFilesNative.LinkCount`; null counts as unreadable) | not read, `hard-link` |
| Unix: a file whose owner isn't the effective uid (`BrokerNative.LStat`) | not read, `not-owner` |
| a read-only file: Unix, no owner-write bit; Windows, `FileAttributes.ReadOnly` | not read, `read-only` |
| over 4 MiB (4,194,304 bytes; exactly 4 MiB is read) | not read, `too-large` |
| a folder or file that can't be listed, examined or opened | not read, `unreadable`; a folder is listed under its own path |
| bytes that aren't strict UTF-8 (`new UTF8Encoding(false, true)`; its exception is caught at the call and kept nowhere) | not read, `not-utf8` |
| a reader's `ReadFailure` (T72, D5) | not read, its reason (`parse-error`, `too-deep`, `internal-error`), with its line and column when known |
| matched by an `exclude_paths` entry (D6) | not read, `excluded` |

- **Precedence** (MiMo r1 M5; the first that applies): `excluded`, `symlink`, `helm-template`, `xml`,
  `unsupported-type`, `hard-link`, `not-owner`, `read-only`, `too-large`, `unreadable`, `not-utf8`, then the reader's
  reason.
- Hard links aren't checked on Windows, which has no API for them in .NET (B1, Windows takes the compromise).
- Every file not read counts toward exit 2. For `excluded` this is an owner decision of 2026-12-04.
- **Reading.** A file's size is checked before the read, and the read stops at the cap plus one byte. Read bytes are
  zeroed (`CryptographicOperations.ZeroMemory`) as soon as the file is classified, also on error.

**D3. Detection** (design "Detection"; Task 2). Each value scalar is judged on its key path, its value and its
position; key scalars by D4; comments as below.

- **Words.** A key's words are the maximal runs of letters, or of digits (`Rune.IsLetter`, `Rune.IsDigit`); every
  other character separates. A run of letters is split again:
  - before an upper-case letter that follows a lower-case one (`dbPassword`);
  - before an upper-case letter that is followed by a lower-case one and preceded by an upper-case one (`APIKey` →
    `API`, `Key`).

  Words are lower-cased. Compared with the design's `_ - .`, this widens the separators and splits digits off (B1).
- **K, key words**, judged on the last key segment's words, and also on `PairName`'s words (T72, D2; GLM r1 C1, MiMo
  r1 F5). K hits when a word, or a pair of consecutive words, equals an entry; an entry's last word also matches with
  one `s` added.
  - Built-in words: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `passcode`, `pin`, `secret`, `token`, `apikey`,
    `credential`, `credentials`, `creds`, `cred`, `dsn`, `authorization`; `auth` only when it is the key's only word.
  - Built-in pairs: `api key`, `access key`, `secret key`, `private key`, `client secret`, `connection string`,
    `basic auth`, `account key`, `access signature`.
  - Plus the repository file's `key_words` (D6), which judge key segments only, never `PairName`, never values.
  - The plurals, `authorization`, `creds`, `cred`, `basic auth`, `account key` and `access signature` widen the design
    (B1; MiMo r1 F6, GLM r1 C3, I9).
- **V, value shapes** (built-in only; nothing an agent can write extends them; design ruling R1):
  - **PEM private key:** a line holding `-----BEGIN ` and ending `PRIVATE KEY-----`, anywhere in the value.
  - **JWT:** anywhere, as a delimited token: not preceded or followed by `[A-Za-z0-9_.-]`, and matching
    `eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*` (`Authorization: Bearer eyJ…`; GLM r1 C3).
  - **Vendor prefix tokens**, anywhere, delimited as for JWTs: one of `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
    `github_pat_`, `glpat-`, `glrt-`, `sk-`, `sk_live_`, `sk_test_`, `rk_live_`, `xoxb-`, `xoxp-`, `xoxa-`, `xoxs-`,
    `npm_`, `hf_`, `shpat_`, `AIza`, then at least 8 of `[A-Za-z0-9_-]`. Also `AKIA` or `ASIA`, then exactly 16 of
    `[0-9A-Z]`, delimited. The added prefixes are B1 (GLM r1 I9); the 8-character rest is B1, so that `sk-SK` doesn't
    hit.
  - **URL with a password:** anywhere, `scheme://` (`[A-Za-z][A-Za-z0-9+.-]*`) whose authority (up to the first `/`,
    `?`, `#` or the end) holds an `@`, where the part before the last `@` has a `:` followed by at least one character.
  - **Assignment** (B1; this replaces the design's connection-string rule, which it covers: GLM r1 C3, MiMo r1 F5).
    - An `=` preceded by an identifier: the maximal run of `[A-Za-z0-9_.-]` before the `=`, with its leading `-`
      dropped.
    - The identifier stands at the value's start, or after a white space, `;`, `,`, `"`, `'`, `?` or `&`.
    - The identifier's words hit **built-in** K, or its last word ends with a built-in K word of five or more letters
      (`PGPASSWORD`).
    - At least one character follows the `=` that is not white space, `;`, `&`, `"` or `'`.
    - Covered: `Server=x;Password=y`, `Pwd=y`, `--password=y`, `--api-key=y`, `PGPASSWORD=s3cret pg_dump`,
      `DB_PASSWORD=hunter2` (a compose `environment` list entry), `?access_token=…`, `AccountKey=…`.
    - Only built-in words count here, so an agent-written key word can't probe a value (an oracle).
  - The whole value is the item (#171 decision 5).
- **X, exclusions.** They beat K and V.
  - **Silent:**
    - an empty value or an `Empty` scalar;
    - for a plain YAML scalar, a value that resolves to null or bool under YAML 1.2 or YAML 1.1 (design):
      - null: `~`, `null`, `Null`, `NULL`;
      - 1.2 bool: `true`, `True`, `TRUE`, `false`, `False`, `FALSE`;
      - 1.1 bool, from yaml.org/type/bool: `y`, `Y`, `yes`, `Yes`, `YES`, `n`, `N`, `no`, `No`, `NO`, `on`, `On`,
        `ON`, `off`, `Off`, `OFF`;
    - a `!!null` or `!!bool` tag;
    - JSON `true`, `false`, `null`;
    - in JSON only, a string matching `^# tswap: [A-Za-z0-9_-]+(:[a-z0-9]+)*$` (a marker; B3 replaces this with B2's
      parser).
  - **Key exclusions:** `existing` as any word; a last word of `name`, `ref`, `file` or `path`; a word or pair equal
    to an `exclude_keys` entry of the exclusions file (D6).
  - **Value placeholders:** a value that starts `${` and ends `}`, contains `{{`, or starts `vault:` or `ref+`.
  - A K-only hit removed by an exclusion is silent. **A V hit removed by any exclusion is reported suspicious (B1):**
    built-in shapes can't be steered, and a token under `existingSecret` is never passed silently.
  - Not added: the bare placeholder forms `$NAME`, `$(NAME)`, `%NAME%`, `env(NAME)` (MiMo r1 M14, rejected). They
    would narrow detection silently, and `$Secret1` is a plausible password. They stay detected; the root file's
    `exclude_keys` is the operator's remedy.
- **Detected** = (K or V) and not excluded, at any length. A number counts (#171 decision 4). No short-value warning
  (design).
- **Suspicious, never stored** (design, plus B1 conditions that only quiet the report; nothing that would be stored is
  affected). With no K or V hit, the value is suspicious when all of these hold:
  - it has at least 20 code points and no white space;
  - it holds both letters and digits;
  - its Shannon entropy over code points is at least 3.5 bits per code point;
  - it holds none of `/`, `.`, `:` (B1: paths and URLs);
  - it isn't pure hex: `[0-9A-Fa-f]` with optional `-` separators, which covers commit hashes, digests and UUIDs
    (design; UUIDs B1; GLM r1 I4, MiMo r1 F7);
  - the key's words include none of `sha`, `hash`, `integrity`, `digest`, `checksum`, `commit`, `revision`, `etag`
    (B1: lock files' `integrity` and `contentHash`);
  - it isn't under an excluded key.

  The r1 rule that flagged any 32-character run is dropped: it flagged every lock file.
- **Comments** (GLM r1 C2). Each `ScannedComment` (T72, D2) is judged by V, with the assignment rule also accepting
  `: ` in place of `=` (`# password: hunter2`). A hit is suspicious: reported at the comment's line with the key path
  `(comment)`, never stored. A marker comment, `# tswap: x`, is skipped.
- **Not changed** (owner question in the report): K's false positives such as `token_url`, `password_policy`,
  `tokenCount`, `GOOGLE_APPLICATION_CREDENTIALS` (GLM r1 I4, MiMo r1 F7). Excluding them narrows detection, which
  needs the owner.

**D4. Key scalars** (design ruling R2). A mapping key (a YAML scalar key, or a JSON property name) is judged by V and
by the entropy rule only, never by K; fingerprints are B3's.
- A V hit is an item, left in place with reason `key`, and stored by B3.
- An entropy hit is suspicious.

**Redaction.** A key segment is redacted:
- when the key itself is such a hit;
- when it contains the value of any detected or suspicious item of the run (values of 4 or more characters; a shorter
  one only when the segment equals it; MiMo r1 M13; B1).

Wherever a path is shown or used, a redacted segment appears as `[key]`; in a name it is `key`. Names (and B3's
`consumers`) are built from the redacted path only.

**D5. Action, reason, names** (Task 4). Each detected scalar gets one action, from the first rule that applies:

| Rule | Action, reason | Stored by B3 |
|---|---|---|
| `Value` null (T72: undecodable), or longer than `Validation.MaxIngestedLength` (made `internal`, MiMo r1 F18) | left in place, `not-storable` | no |
| a key (D4) | left in place, `key` | yes |
| the value's line, from its start to the token, matches `#\s*tswap\s*:` | left in place, `marker-text` | yes |
| position `Flow` | left in place, `flow` | yes |
| position `SequenceEntry`, `OwnLine`, `Properties`, `DocumentRoot` | left in place, `position` | yes |
| style literal or folded | left in place, `block` | yes |
| otherwise (YAML `KeyLine` plain, single or double; JSON) | converted | yes |

**Names** (design "Ingest"; stored items only): `<prefix>-[docN-]<redacted path>`.
- **The prefix** is `--prefix`, or else the file's stem. When the stem is generic, the prefix is the parent folder's
  name, `-`, and the stem (`charts/app/values-prod.yaml` → `app-values-prod`; the parent comes from the full path).
  - A stem is generic when it is, ignoring case, `values`, `config`, `settings`, `secrets`, `appsettings` or
    `application`, or starts with one of them followed by `-`, `_` or `.` (design).
  - The stem is the file name without its last extension.
- **The path:** `docN` for documents 2 and later, then the key segments and indices in order.
- **Each part** is lower-cased, every character outside `[a-z0-9_-]` becomes `-`, runs of `-` collapse, the ends are
  trimmed, and an empty part becomes `x`. Complex, alias and undecodable segments and every redacted segment become
  `key`. Parts are joined with `-`.
- **Shorten:** a name over 64 characters becomes its first 55 characters, `-`, and the first 8 lower-case hex digits
  of SHA-256 over the UTF-8 of the whole name.
- **Within the run:**
  - an item whose value (ordinal) equals an earlier stored item's takes that name (`reused: run`);
  - otherwise a name already given to another value becomes `Shorten(<name>-2)`, `Shorten(<name>-3)` and so on, in
    file order (`reused: new`).
- `not-storable` items have no name and no `reused`. Every name passes `Validation.ValidateName`.

**D6. Rule files** (design "Rule files"; brief decision 1, the owner, 2026-12-04: exclusions live in a root-owned
file).

| File | Lists | Read by |
|---|---|---|
| **exclusions file** `/etc/tswap/detection-exclusions.json` (Linux and macOS) | `exclude_keys`, `exclude_paths` | this brief |
| **repository file** `<work tree>/.tswap/detection.json` | `key_words` only (design ruling R1) | this brief |
| `<config folder>/detection.json`, MACed with a key derived from the vault key | `key_words`, `value_prefixes` | B3 (design) |

The name `detection-exclusions.json` keeps the root file distinct from the two `detection.json` files. The design
text says `/etc/tswap/detection.json`; the controller aligns the design to this name.

- **Repository file.** The work tree is the nearest folder above the input (its own folder first) holding a `.git`
  folder or file; none outside a work tree.
  - Any key but `key_words` is exit 1, with the design's message: `<path>: '<key>' isn't allowed here; value prefixes
    and exclusions go in tswap's own rules (sudo tswap extract rule add …).`
  - A symlink is refused: `<path> is a symlink; detection.json must be a regular file.`
- **The config folder file isn't read here.** When `<config folder>/detection.json` exists, the report adds `Note:
  <path> (tswap's own widening rules) is read only when extract opens the vault; this dry run didn't use it.` (design:
  "says the operator's widening rules were not read"), and `--json` has `"widenRulesRead": false`. Exit codes are
  unchanged.
- **Per file** (GLM r1 I2): the command finds every input's work tree, loads and validates each distinct repository
  file once, and gives `ExtractScan.Run` a `DetectionRuleSet` with `ForFile(string fullPath) → DetectionRules`
  (built-in ∪ that file's work tree's `key_words`; exclusions are built-in X ∪ the exclusions file).
- **`exclude_paths`:**
  - An entry is a relative path with `/` between folders, optionally ending `/**` (that folder and everything below
    it); without `/**` it names one file.
  - It is matched against the input's path relative to its work tree, or to the current folder outside one, with
    every separator turned into `/` (MiMo r1 F19).
  - Matching is ordinal on Linux and ignores case on Windows and macOS, whose file systems usually do.
- **Validation, fail closed** (exit 1; `<path>` is the full path; `<key>` printed through `Validation.Printable`; `i`
  is a 0-based index). A leading UTF-8 BOM is skipped before parsing (GLM r1 M10). Parsing is `JsonDocument.Parse`
  with strict options, inside its own catch, and the shape is checked by hand, so every message is tswap's:

| Problem | Message |
|---|---|
| larger than 64 KiB | `<path>: larger than 64 KiB.` |
| not strict UTF-8, or not JSON (no comments, no trailing commas) | `<path>: not valid JSON (line L).`, or `<path>: not valid JSON.` with no line |
| top level not an object | `<path>: the top level must be a JSON object.` |
| a property twice | `<path>: '<key>' appears twice.` |
| a key the file may not hold | exclusions file: `<path>: '<key>' isn't allowed here; it holds exclude_keys and exclude_paths only.`; repository file: the design's message above |
| a list that isn't an array | `<path>: '<key>' must be a list of strings.` |
| an entry that isn't a string, or is empty | `<path>: '<key>'[i] isn't a string.` / `<path>: '<key>'[i] is empty.` |
| a `key_words` or `exclude_keys` entry that isn't one or two words of `[a-z]+` or `[0-9]+` separated by one space | `<path>: '<key>'[i] must be one or two words, each all lower-case letters or all digits, separated by one space.` |
| an `exclude_paths` entry with an empty segment, `.`, `..`, a leading `/`, `\`, `*`, `?`, `[`, `]` other than the final `/**`, or a character outside `[!-~]` | `<path>: 'exclude_paths'[i] must be a relative path with '/' between folders, optionally ending in '/**'.` |
| a duplicate in one list | `<path>: '<key>'[i] repeats '<key>'[j].` |

A `key_words` entry equal to a built-in word loads with a warning on stderr, `Warning: <path>: 'key_words'[i] is
built in already.` (design).

**D6a. "Root-owned", parser-first** (brief decision 1; GLM r1 I6).
- **Rule.** The kernel decides who may change a file from its owner and mode bits and those of every folder on its
  path: a writer of any folder above can rename another file into place. A symbolic link hands the decision to its
  target. So:
  1. The path is resolved with `realpath(3)`. Add `TswapCore/Extract/RealPath.cs`: a `LibraryImport` of `realpath`
     from libc on Linux and libSystem on macOS, freeing the result.
     - `Path.GetFullPath` resolves no links, and the libfido2 loader's `FinalTarget` resolves only the last component.
       On macOS that would leave `/etc` (a link to `/private/etc`) in the path, and every Mac would print "ignored".
     - `ENOENT`: the file is missing. If `/etc/tswap` is missing too, there are no exclusions, silently.
  2. The real file, and **every folder above it up to `/`**, must be no link, owned by uid 0 and writable by neither
     group nor others, and the file must be a regular file. This is `Libfido2Loader.Refusal`'s rule (`:233-251`,
     docs/security-model.md `:84-87`), with the same seams (`IUnixOwnership`, `IUnixFileModes`, a link probe). Only
     uid 0 is root, on macOS too: the `wheel` or `admin` group is not.
  3. The real path is then read.
- **A file that fails any check is not read.** One line goes to stderr, `Warning: <path> is ignored: <real path or
  folder> <is a symbolic link | is not owned by root | is writable by its group or others | isn't a regular file |
  can't be checked | can't be read>; extract applies the built-in exclusions only.`, and the run goes on. Ignoring
  an exclusion can only make extract find more. The owner prefers a warning; the design's table says exit 1, and the
  controller aligns the design.
- **Races and links.** The walk rules out a swap: every folder on the path is root's, so only root can rename into it.
  A hard link to the file is harmless: the file itself must be root's and 0644 or tighter, so no link to it is
  writable by anyone else. Bind mounts and user namespaces can present a file that passes. Both need root, or a user
  namespace the user controls, so they are trusted as root's (GLM r1 I6, MiMo r1 F8, F9; stated in the docs).
- **Windows:** no exclusions file is read or written (B1). Judging whether only administrators can change a file under
  `%ProgramData%` means reading its ACL and every inherited entry, which tswap has no code for. Without exclusions,
  extract finds more, never less, and Windows takes the compromise. The built-in exclusions still apply.

**D7. `extract rule`** (Task 3). All of it runs inside D10's catch (MiMo r1 F10).

- **`sudo tswap extract rule add|remove <exclude-key|exclude-path> <text>`**:
  - `ctx.RequireSudo("extract rule add", "Changing tswap's detection exclusions needs sudo: an exclusion decides what
    extract never stores.")` (and `remove`). On Windows, `TswapException("Detection exclusions aren't supported on
    Windows: tswap can't yet check that a file there can be changed only by administrators.")`.
  - The text is validated by D6's rule for that list (the message without the `<path>: '<key>'[i]` prefix).
  - `/etc/tswap` is created when missing, then `chmod` 0755: an explicit chmod, because `mkdir` applies the umask (GLM
    r1 I3). It must then pass D6a, else the command refuses with D6a's reason as an error.
  - The lock is `/etc/tswap/detection-exclusions.json.lock`: created 0600 and chmodded again, then an exclusive
    `flock`. Busy: `Another 'tswap extract rule' change is running; try again when it has finished.`
  - An existing file must pass D6a and D6's validation, else the command refuses. A missing file means empty lists.
  - It then refuses a duplicate (`'<text>' is already in exclude_keys.`) or, on remove, a missing entry (`'<text>'
    isn't in exclude_keys.`).
  - It writes `.detection-exclusions.json.<8 random hex>.tmp` in `/etc/tswap`: created exclusive with 0600, written,
    flushed, `chmod` 0644, then renamed over the file. On any failure the temporary file is deleted. One left by a
    crash is never read (MiMo r1 checklist, GLM r1 M24).
  - The JSON is source-generated (`DetectionRulesJsonContext`, snake_case, indented, both lists always written).
  - It prints `Added '<text>' to exclude_keys in <path>.` / `Removed …`.
  - It needs no store and no vault (GLM r1 M23: no classic-vault interplay).
- **`tswap extract rule list`**: no sudo, no lock, writes nothing. It prints:
  - the built-in lists;
  - the exclusions file (its path, `(none)`, `(ignored: <reason>)` or `(not supported on Windows)`);
  - the current folder's repository file (path or `(none)`);
  - the config folder's `detection.json` (path, then `(read with the vault)`, or `(none)`).

  A file that fails D6's validation is an error (exit 1).
- **Test seam:** `DetectionRulesFile.ExclusionsLocation`, an internal static holding the path, the `IUnixOwnership`,
  the `IUnixFileModes`, the link probe and the real-path function, with `ResetForTests()`, like `BrokerCommand`'s
  static seam (`:276`). Tests that set it are in `[Collection(StaticSeamCollection.Name)]` and reset it in `finally`
  (GLM r1 M11).

**D8. The report** (Task 4). Everything goes to stdout.
- `ReportText(s)` is `Validation.TerminalSafe(s)`, with TAB, LF and CR also turned into `?` (B1: no forged report
  lines).
- Key paths are displayed joined with `.`, with indices as `[n]`, a complex or undecodable key as `?`, an alias key as
  `*`, an empty path as `(root)` and a comment as `(comment)`; redacted segments are `[key]`.
- **No line, code or field names the rule that matched** (design ruling R1): K, V, a pair name and an assignment all
  read the same, and suspicious has one text and no reason code.
- **File and folder names** are printed as they are (through `ReportText`). A name that holds a value is the stated
  exception to "no value in the output": paths are the user's, not the file's content (MiMo r1 F12).

```
<path>:
  ✓ line L: <keyPath> -> <name> (new): would convert
  ✓ line L: <keyPath> -> <name> (same value as earlier in this run): would convert
  ⚠ line L: <keyPath> -> <name>: plaintext secret would be left in place (would be stored). <reason sentence> <what to do>
  ⚠ line L: <keyPath>: plaintext secret would be left in place, not stored: tswap can't store this value exactly. Move it out by hand, before anything else reads this file.
  ? line L: <keyPath>: may be a secret; would not be stored. If it is one, store it with 'tswap ingest' and replace it by hand.
<path>: not read (<file reason text>[, line L, column C])

Summary (dry run): C would be converted (N new, R same value as earlier), P plaintext secret(s) would be left in place (U of them not stored), S suspicious value(s), F file(s) not read, K file(s) read.
Dry run: nothing was written.
```

**Reason sentences:**
- `block`: "A literal or folded block tswap can't write back yet."
- `position`: "Its position (a sequence entry, a value with an anchor or tag, a value on its own line, or a document
  root) can't be written back yet."
- `flow`: "A value inside a flow collection can't be written back yet."
- `marker-text`: "Marker-shaped text before it on its line would make older tswap versions fill the wrong secret."
- `key`: "It is a mapping key, which a marker can't replace."

**What to do:** `Edit that value to a marker by hand (<k>: ""  # tswap: <name>) or move it out, before anything else
reads this file.`, where `<k>` is the last key segment as displayed. For JSON it is `"<k>": "# tswap: <name>:json"`
(design: every JSON marker carries `json`). For `key` it is `Move it out by hand, before anything else reads this
file.`

**File reasons:**
- `helm-template`: "a Helm template"
- `xml`: "XML isn't supported yet; check it by hand"
- `unsupported-type`: "extract reads YAML and JSON only; check it by hand"
- `symlink`: "a symbolic link; name its target instead"
- `hard-link`: "it has more than one hard link"
- `not-owner`: "not owned by you"
- `read-only`: "read-only"
- `too-large`: "larger than 4 MiB"
- `unreadable`: "can't be read"
- `not-utf8`: "not valid UTF-8"
- `parse-error`: "not valid YAML" / "not valid JSON"
- `too-deep`: "nested deeper than 64 levels"
- `internal-error`: "tswap couldn't read it (an internal error)"
- `excluded`: "excluded by tswap's detection rules"

**Rules for the output:**
- A read file with no item prints nothing of its own, and no line ever calls the files clean.
- `notStored` is a subset of `leftInPlace` (MiMo r1 M19).
- The git warning (design) follows the summary when any file with a stored item is in a work tree. D6a's warning and
  the repository file's built-in-word warning go to stderr before anything else.

**`--json`** prints one object and nothing else on stdout. The records live in `CliJson.cs` and are registered on
`CliJsonContext`, so names are camelCase like every tswap `--json`; the design's `key_path` is `keyPath` (B1; the
controller aligns the design).

```
{ "dryRun": true, "gitWorkTree": bool, "widenRulesRead": false,
  "files": [ { "path", "status": "converted" | "unchanged" | "not-read", "reason"?, "line"?, "column"? } ],
  "items": [ { "path", "line", "column", "keyPath", "action": "converted" | "left-in-place" | "suspicious",
               "name"?, "reused"?: "new" | "run", "reason"? } ],
  "summary": { "converted", "new", "reused", "leftInPlace", "notStored", "suspicious", "filesRead", "filesNotRead" } }
```

- A file's `status` is `converted` (in a dry run: would be) when it has a converted item, otherwise `unchanged`, or
  `not-read`. Ignored files aren't listed.
- `reason` appears only on `left-in-place` items and `not-read` files.
- `path` and `keyPath` are not passed through `ReportText`, since JSON escapes them, but redaction applies.

**D9. Exit codes** (design; owner decision for 3; MiMo r1 table):
- **1:** usage, privilege, a missing path, a rule file that fails D6's validation, an `extract rule` refusal;
- **3:** otherwise, when any item is left in place (stored or not);
- **2:** otherwise, when anything is suspicious or any file is not read (parse errors included);
- **0:** otherwise.

The dry run returns what the run would.

**D10. No value leaves the process.**
- **The catch.** `Execute`'s body, the `rule` path included, is wrapped:
  - a `TswapException` it raised itself passes through;
  - `OperationCanceledException` passes through;
  - anything else becomes `TswapException("extract stopped on an internal error (<exception type name>); nothing was
    changed.")`, without `inner`.
- **No parser messages.** T72's readers keep no parser text, and this brief's own calls (`JsonDocument.Parse`, the
  UTF-8 decoder, file I/O) are caught where they are made.
- **What can be disclosed.** Equality within the run ("same value as earlier in this run") is the one disclosure in
  this brief; the design lists it.
- **Exclusions come only from root's file** (D6a), so no process running as the vault user can make extract skip a
  value, and the design's anti-goal holds.
- **What the agent can still influence.** The repository file adds key words, which judge key names only. The config
  folder's file is B3's and is MACed.

## Tasks

### Task 1: inputs

`TswapCore/Extract/ExtractInputs.cs` (D2): the walk, the not-read rules and the strict decode, over a seam
`IExtractFileFacts` (link count, owner uid, effective uid, mode, read-only attribute). It is implemented in TswapCli
over `FilledFilesNative.LinkCount` and `BrokerNative.LStat`, so the core takes no TswapCli dependency.

`TswapTests/Extract/ExtractInputsTests.cs` has one row per line of D2's table (symlinks, hard links, owner and mode
as `[UnixFact]`, the read-only attribute as `[WindowsFact]`), plus:
- precedence rows: a symlinked `.xml`, a too-large `.tpl`, an excluded symlink;
- `Templates/Chart.yaml` in mixed case;
- `values.yaml.bak` and `values.yaml.tmp`;
- an unlistable folder;
- a test that the read buffer is all zero after a file is classified, and after a read that fails (MiMo r1 M20).

Break-it-once:
- (a) Drop the hard-link rule: its row fails.
- (b) Match `templates` ordinally: the mixed-case row fails.
- (c) Skip the zeroing: the buffer test fails.

### Task 2: detection

The code:
- `TswapCore/Extract/KeyWords.cs`: `Split`;
- `TswapCore/Extract/Detection.cs`: `Judge(ScannedScalar, DetectionRules)` and `JudgeComment(ScannedComment)`, each
  returning none, detected or suspicious, with nothing that names a rule outside the type;
- `TswapCore/Extract/DetectionRules.cs`: the built-in lists and `DetectionRuleSet`.

`TswapTests/Extract/DetectionTests.cs` has these tables:

- **Split:** `password` [password]; `dbPassword` [db, password]; `DB_PASSWORD`; `db.password`; `APIKey` [api, key];
  `api-key`; `accessKeyId`; `password2` [password, 2]; `oauth2Token` [oauth, 2, token]; `PaßWort` [paß, wort];
  `a b`; the empty key [].
- **K** (value `abcdefghijklmnop`):
  - hits: every built-in word and pair, its `s` plural, `dbPassword`, `DB_PASSWORD`, `pinCode`, `authToken`,
    `oauth2Token`, `api_keys`, `client_secrets`, `connectionStrings`, `authorization`, `basicAuth`, `password2`; and
    each whole-word keyword of `RedactTests.MaskRows` (`password`, `TOKEN`, `api_key`, `token`);
  - no hit: `monkey`, `keyboard`, `spinner`, `bypass`, `passenger`, `hostname`, `username`, `description`, `value`.
- **PairName:** `{name: DB_PASSWORD, value: hunter2}` is detected; `{key: API_TOKEN, value: x}` is detected;
  `{name: app, value: x}` is not; a repository key word `foo` doesn't make `{name: FOO, value: x}` detected.
- **Exclusions:**
  - `existingSecret`, `useExistingSecret`, `secretName`, `secretKeyRef`, `passwordFile`, `tokenPath` with
    `abcdefghijklmnop`: silent; with a `ghp_` + 36 letters value: suspicious.
  - Values `${DB_PW}`, `{{ .Values.pw }}`, `vault:secret/x`, `ref+vault://x`: silent under `password`.
  - Plain `yes`, `no`, `on`, `Off`, `y`, `N`, `~`, `null`, `True`: silent under `password`; quoted `"yes"` is
    detected; `!!bool yes` is silent.
  - JSON `"# tswap: db-pw:json"`: silent. A YAML value `"# tswap: other-secret"`: detected.
  - `$DB_PASSWORD` under `password`: detected (M14 rejected).
- **V:**
  - a PEM key with `OPENSSH PRIVATE KEY`, and with `RSA PRIVATE KEY`; `-----BEGIN PUBLIC KEY-----` doesn't hit;
  - the JWT of `RedactTests` `:508`, alone and as `Bearer <jwt>`;
  - each prefix plus 8 (hits), plus 7 (no hit), and plus 8 after `x` with no delimiter (no hit); `sk-SK` (no hit);
  - `AKIA`/`ASIA` + 16 (hits); `AKIA` + 15 (no hit); `AKIA` + 16 with a lower-case letter (no hit);
  - URLs: `postgres://u:p4ss@h/db`, `redis://:pw@host`, `see postgres://u:p@h/db now` (hits); `https://user@host`,
    `https://h/p?x=a:b@c` (no hit);
  - assignments: `Server=x;Password=y`, `Server=x; pwd=y`, `--password=y`, `--api-key=y`,
    `PGPASSWORD=s3cret pg_dump x`, `DB_PASSWORD=hunter2`, `https://h/cb?access_token=abc`, `AccountKey=abc` (hits);
    `Server=x;Password=;`, `MyPasswordHint=y`, `bypass=y`, `--password` with no `=` (no hit). One more row: a
    repository key word `zz` doesn't make `zz=v` a hit.
- **Comments:**
  - `# old token: ghp_` + 36 → suspicious;
  - `# password: hunter2` → suspicious;
  - `# a note` → nothing;
  - `# tswap: db` → nothing;
  - JSONC `// AccountKey=abc` → suspicious.
- **Suspicious:**
  - `aB3dE6gH9jK2mN5pQ8rS` under `note` → suspicious;
  - not suspicious: `aaaaaaaaaaaaaaaaaaaaaaaa`; `correct horse battery staple`;
    `https://example.com/path/to/thing2026`; `0123456789abcdef0123456789abcdef0123456`;
    `f47ac10b-58cc-4372-a567-0e02b2c3d479`; `aB3dE6gH9jK2mN5pQ8rS` under `integrity`, `contentHash`, `sha256` or
    `existingSecret`; 19 distinct characters; letters only.
- **Keys:** a key `ghp_` + 36 letters → detected key; a key `aB3dE6gH9jK2mN5pQ8rS` → suspicious key; a key
  `password` → nothing (keys aren't judged by K).

Break-it-once:
- (a) Match K by substring: `monkey` fails.
- (b) Drop the plural: `api_keys` fails.
- (c) Let repository key words reach the assignment rule: the `zz=v` row fails.
- (d) Drop the pure-hex rule: the UUID row fails.
- (e) Skip comments: the comment rows fail.

### Task 3: rule files and `extract rule`

The code: `TswapCore/Extract/DetectionRulesFile.cs` (the exclusions file through D6a, the repository file, validation,
lock, save, `FindWorkTree`), `TswapCore/Extract/RealPath.cs`, `TswapCore/Extract/DetectionRulesJson.cs`, and the
`rule` subcommands in `ExtractCommand`.

Tests in `TswapTests/Extract/DetectionRulesFileTests.cs`:
- every row of D6's table, for each file it applies to;
- `value_prefixes` or `exclude_keys` in the repository file → the design's message; `key_words` in the exclusions file
  → its message;
- a built-in word → the warning;
- a BOM → loads;
- a symlinked repository file → refused;
- `FindWorkTree` with a `.git` folder, a `.git` file, and none.

Tests in `TswapTests/Extract/ExclusionsFileTests.cs` (`[UnixFact]`; temp folders, fakes for owners and modes, and the
seam's real-path function):
- every folder up to `/` root's, 0755, and the file 0644 → read;
- one row per D6a failure, on the file and on a folder above it: a link, a non-root owner, group-writable,
  other-writable, not a regular file, a mode that can't be read (`can't be checked`), and root's 0600 file that the
  test can't open (`can't be read`). Each gives the exact warning, built-in exclusions only, and the run goes on;
- `/etc` as a link to `/private/etc` (both root's) → the real path is checked and read (the macOS layout);
- missing → no warning;
- `RealPathTests`: the real `realpath` on a temp folder reached through a symlinked parent returns the target, and on
  a missing leaf returns `ENOENT`.

`[WindowsFact]`: on Windows no exclusions file is consulted, and `rule list` says `(not supported on Windows)`.

Tests in `TswapTests/Extract/ExtractRuleCommandTests.cs` (FleetMachine; `with { ElevationLookup = … }` as Task 4):
- without sudo, `rule add` refuses with "requires" (AGENTS.md "Sudo-refusal tests"; an early return when privileged);
- with the bypass, both kinds add through the seam, and the test asserts the file is 0644, the folder 0755 and the
  lock 0600, also under umask 077 (GLM r1 I3);
- each of these refuses and leaves every file's bytes unchanged: a duplicate, an invalid text, a folder that fails
  D6a, a failed rename (it also leaves no temporary file behind);
- `remove` of a missing entry refuses;
- a held lock gives the busy text;
- `rule list` without sudo prints all four sources;
- on Windows, add and remove refuse with D7's text;
- `RuleList_WithAPoisonedFile_PrintsNoInputText`: a repository file whose bytes make `JsonDocument.Parse` throw a
  message holding `SECRET-IN-FILE` (`{"key_words": [tru SECRET-IN-FILE`) gives D6's message, and stderr lacks the text
  (MiMo r1 F10).

Break-it-once:
- (a) Skip the duplicate check: its row fails.
- (b) Accept `value_prefixes` in the repository file: its row fails.
- (c) Check only the file's owner, not the folders above: the folder rows fail.
- (d) Drop the chmod after mkdir: the umask row fails.
- (e) Skip `RequireSudo`: the refusal test fails.

### Task 4: `extract --dry-run`: classification, names, report, exit codes

The code:
- `TswapCore/Extract/ExtractNaming.cs` (D5);
- `TswapCore/Extract/ExtractScan.cs`: `internal static ExtractScan Run(IReadOnlyList<string> paths, string
  currentDirectory, DetectionRuleSet rules, string? prefix, IExtractFileFacts facts)`. It returns files and items,
  and is B3's input;
- `TswapCli/Commands/ExtractCommand.cs` (D1, D8-D10);
- the `--json` records in `TswapCli/CliJson.cs`;
- the registry line;
- `Validation.MaxIngestedLength` made `internal`.

Tests:
- `TswapTests/Extract/ExtractNamingTests.cs`:
  - `charts/app/values-prod.yaml` + `postgresql.auth.password` → `app-values-prod-postgresql-auth-password`;
  - `Values_prod.yml` in folder `App` → `app-values_prod-…`;
  - `db.yaml` + `pw` → `db-pw`;
  - `appsettings.Development.json` in folder `api` + `ConnectionStrings.Default` →
    `api-appsettings-development-connectionstrings-default`;
  - `--prefix "Prod Env!"` → `prod-env-…`; `--prefix "!!"` refused;
  - document 2 → `…-doc2-…`; `items[3].token` → `…-items-3-token`; a key `é` → `x`; a redacted segment → `key`;
  - a 100-character path → 64 characters (`[0..55)` kept, `-`, and 8 hex of the full name's SHA-256, which the test
    computes);
  - a base name of exactly 64 characters plus `-2` → shortened again;
  - two values with one derived name → `-2`; the same value twice → one name, the second `reused: run`;
  - every result passes `Validation.ValidateName`.
- `TswapTests/Extract/ExtractCommandTests.cs`, in process. Every test runs
  `CliRunner.Run(m.Context(console, args) with { ElevationLookup = () => false }, args)`, so it doesn't depend on the
  real privilege (Windows CI runs elevated; GLM r1 M4, MiMo r1 F17). `CommandContext` is a record.
  - `Privileged_Refuses` (`() => true`): the design's message, exit 1, and nothing read (a file that would fail to
    parse is given, and no parse result appears).
  - `WithoutDryRun_RefusesInThisVersion`: D1's message, exit 1.
  - The usage errors of D1.3, compared exactly; a missing path.
  - D5's table, one file per row, `--json`: `action` and `reason`.
  - The text report of a fixed folder, compared exactly (stderr empty, exit 3). The folder holds: one converted item,
    one reused, one `block`, one `not-storable` (JSON `"\ud800"`), one suspicious value, one suspicious comment, one
    Helm template, one `.xml`, one parse error with its line and column, and a `.git` folder. The same run with
    `--json` gives exactly the expected object.
  - The same folder plus `<config folder>/detection.json` gives the note and `"widenRulesRead": false`.
  - Exit codes: only converted → 0; plus a suspicious value → 2; plus a parse error → 2; plus a not-read file → 2;
    plus a left-in-place item → 3; a repository file that fails validation → 1, with stdout empty and stderr exactly
    D6's line.
  - A key holding a line break prints `?`; a key equal to another item's value prints `[key]`, and so does `db1234`
    when `pin: 1234` is detected; the names use `key`.
  - **Oracle** (design "Tests"): two runs that differ only by a repository key word that matches nothing already
    matched give output that differs only in the items that word adds; no output names a rule.
  - The internal-error path: a fake `IExtractFileFacts` that throws `InvalidOperationException("SECRET-IN-MESSAGE")`
    gives D10's line on stderr, without the text.
  - Nothing written: before and after a run, the folder's file list and every file's bytes are equal, and the config
    folder gains no file.
- `TswapTests/EndToEndTests.cs` (Category E2E, through the built binary; NativeAOT in CI). A folder with a YAML file
  (a key-line value, an anchored value, a literal block, a flow mapping, a `name`/`value` pair) and a JSON file;
  `extract --dry-run --json`. When `Environment.IsPrivilegedProcess` (Windows CI), it asserts the privilege refusal.
  Otherwise it asserts exit 3, the actions and reasons, and that no value appears in stdout or stderr. Locally, run it
  once against an AOT binary too, and quote the result: `dotnet publish TswapCli/TswapCli.csproj -c Debug`, then
  `TSWAP_E2E_BINARY=<published tswap> ./runtests.sh --e2e` (GLM r1 M12).
- `ClassicVaultRefusalTests`:
  - `ArgsFor` gains `"extract" => [command, "--dry-run", Path.Combine(scratch, "file.yaml")]`;
  - the class's machine sets `ElevationLookup = () => false` for that row, through a new nullable `FleetMachine`
    property `ElevationLookup`, which `Context` passes on.

Break-it-once:
- (a) Drop `[key]` redaction: the key tests fail.
- (b) Print `ex.Message` in the catch: `SECRET-IN-MESSAGE` appears.
- (c) Name the rule in the suspicious line: the fixed-text test fails.
- (d) Count parse errors as exit 1: the exit-code row fails.

### Task 5: the command-level generated invariant test

`TswapTests/Extract/ExtractInvariantTests.cs` reuses T72's generator (Task 4 there) for the shapes and values. It adds
four kinds of planted item:
- detected values under `password`, under a `name`/`value` pair and as `KEY=value` entries;
- V-shaped values under neutral keys, and V-shaped keys;
- entropy values and entropy keys;
- secrets in comments.

Excluded values are planted too: `${X}`, `yes`, empty, and a V value under `existingSecret`. It runs
`extract --dry-run --json` and the text form in process.

For every generated file and planted item:
- **I1:** exactly one item at the planted line and column, with the action and reason that D5's table gives for the
  shape (the generator's oracle, in D5's order); suspicious items `suspicious`; silently excluded values no item; no
  other item.
- **I4** (design numbering): no form of any planted value of 4 or more characters appears in stdout, stderr or the
  JSON. The forms are `SecretVariants.For(value)`'s texts, the token text the generator wrote, and
  `JsonEncodedText.Encode(value)` with the default and the `UnsafeRelaxedJsonEscaping` encoders. No rule name appears
  either. Failures name the case and shape, never the value.
- **I6:** the exit code follows D9 from the counts.
- **I7:** no raw redacted key segment appears in the output or in a name.
- **Nothing written:** every file's bytes, the folder listing and the config folder are unchanged.

Floors: each D5 reason and each action at least once per format; each planted kind at least 10 times; each
`EvilValues.Cases` case at least once. The test stays under 20 s.

Break-it-once:
- (a) Classify anchored values as converted: I1 fails with a count.
- (b) Drop redaction: I7 fails.
- (c) Make one branch never fire: its floor fails.

### Task 6: docs (last)

- **`docs/commands.md`:**
  - the generated `### extract` block;
  - sudo-table rows `extract rule add` (sudo, "Changes the root-owned exclusions file: an exclusion decides what
    extract never stores"), `extract rule remove` (sudo, as above) and `extract rule list` (no, "Reads the rules;
    changes nothing"), with the sentence before the table counting six mixed commands, plus an `extract` bullet;
  - a section `## Finding secrets in config files (`extract`)`. It covers: the dry run in this version; D2's inputs and
    not-read rules; D3's rules, exclusions and suspicious values; D4; D6 and D6a (and Windows); D7; D8's report and
    `--json`; D9; and that no value, no derived form and no matched rule is ever printed;
  - Files: `/etc/tswap/detection-exclusions.json` and its `.lock` (Linux and macOS), `.tswap/detection.json`, and the
    config folder's `detection.json` (from B3).
- **`AGENTS.md`, "Privilege Boundary":** `extract` in the no-sudo list ("refuses sudo and elevation; a dry run until
  B3"); `extract rule add|remove` in the requires-sudo list.
- **`docs/security-model.md`**, a subsection "Detection rules for `extract`":
  - exclusions live only in the root-owned file and are read only when D6a holds; a file that fails is ignored with a
    warning;
  - there are no exclusions on Windows;
  - bind mounts and user namespaces are trusted as root's;
  - the repository file only adds key words, which judge key names;
  - the config folder's file is MACed (B3).
- **`TswapTests/Docs/CommandReferenceTests.cs`:** `MixedCommands` gains `"extract"`, `SudoTableDrive` gets drivers for
  the three rows, and a new fact `Subcommands_Extract` asserts `["rule"]`.

British spelling; `SpellingTests` and the doc-link tests pass.

## Existing tests

No existing assertion changes. The sanctioned test-data and test-setup changes are:
- `ClassicVaultRefusalTests.ArgsFor`'s `extract` row, and its machine's `ElevationLookup`;
- `FleetMachine` gaining a nullable `ElevationLookup` that `Context` passes on (null keeps today's behaviour);
- `CommandReferenceTests.MixedCommands` and `SudoTableDrive`.

`CommandReferenceIsCurrent` passes after the docs regeneration. If any other existing test fails, stop and report.

## File ownership

| File | Change |
|---|---|
| `TswapCore/Extract/ExtractInputs.cs`, `KeyWords.cs`, `Detection.cs`, `DetectionRules.cs`, `DetectionRulesFile.cs`, `DetectionRulesJson.cs`, `RealPath.cs`, `ExtractNaming.cs`, `ExtractScan.cs` | new |
| `TswapCore/Validation.cs` | `MaxIngestedLength` internal |
| `TswapCli/Commands/ExtractCommand.cs`, `TswapCli/ExtractFileFacts.cs` | new |
| `TswapCli/CommandRegistry.cs`, `TswapCli/CliJson.cs`, `TswapCli/CommandContext.cs` (doc comment of `ElevationLookup` only) | Task 4 |
| `TswapTests/Extract/ExtractInputsTests.cs`, `DetectionTests.cs`, `DetectionRulesFileTests.cs`, `ExclusionsFileTests.cs`, `RealPathTests.cs`, `ExtractRuleCommandTests.cs`, `ExtractNamingTests.cs`, `ExtractCommandTests.cs`, `ExtractInvariantTests.cs` | new |
| `TswapTests/FleetMachine.cs`, `TswapTests/ClassicVaultRefusalTests.cs`, `TswapTests/EndToEndTests.cs`, `TswapTests/Docs/CommandReferenceTests.cs` | Tasks 4, 6 |
| `docs/commands.md`, `docs/security-model.md`, `AGENTS.md` | Task 6 |

Not touched: T72's readers and `TswapCore/Yaml/`, `Apply.cs`, `Check.cs`, `RunCommand.cs`, `ToCommentProcessor.cs`,
`Redact.cs`, `BrokerConfigFile.cs`, and the prompt text.

## Out of scope

- B3: the vault, fingerprints, the MACed config-folder file and the `key-word`/`value-prefix` rule kinds, ingest,
  fields, `style-not-exact`, `elsewhere`, set-aside values, any file write.
- B4: JSON writes.
- B5a and B5b: blocks and node positions.
- B6: `check --plaintext`.
- XML, Helm templates, `.env`, `.properties`, and an operator mode under sudo.

## Owner questions

1. **K's false positives** (GLM r1 I4, MiMo r1 F7). Should key names whose last word is a setting, not a secret,
   leave K silent? The candidates are `url`, `uri`, `ttl`, `policy`, `length`, `count`, `regex`, `pattern`, `type`,
   `encoding`, `algorithm`, `issuer`, `endpoint`, `hint`, `label`, `message`, `help`, `hash` (`token_url`,
   `passwordPolicy`, `tokenCount`, `passwordHash`). Today they are detected and would be stored. Silencing them narrows
   detection, so the brief doesn't do it without the owner.

## Amendment history

- r3 (2026-12-04): split out of T72 r2 (see T72's history for r0-r2), with design 7344d45 (rulings R1-R3) and GLM r1
  and MiMo r1 folded in:
  - **Design R1-R3 and revisions:**
    - the repository file holds `key_words` only;
    - B1 doesn't read the config folder's file (B3, MACed), and the `key-word`/`value-prefix` rule kinds move to B3;
    - no output names a rule;
    - key scalars are judged by V and entropy and redacted, and names come from the redacted path;
    - `existing` counts as any word; `vault:` and `ref+` are excluded;
    - YAML 1.1 null/bool are excluded;
    - pure hex is never suspicious;
    - no short-value warning;
    - parse errors and the depth cap mean not read (exit 2);
    - hard-link, not-owner and read-only skips;
    - generic stems match as prefixes; `--prefix` is sanitised; extensions ignore case;
    - Windows elevation counts as privilege.
  - **Kept and to be aligned in the design:** `/etc/tswap/detection-exclusions.json`, and D6a's ignore-with-warning
    (brief decision 1: "refuse to read").
  - **Reviews:**
    - **GLM:** C1 (`PairName`, assignment entries), C2 (comments), C3 (delimited JWTs and prefixes, the assignment
      rule, `authorization`); I2 (per-file rules), I3 (umask, temp files), I4 (hex, UUIDs, hash keys and lock-file
      noise quieted in the report; K narrowing left to the owner), I6 (`realpath`, reasons, mounts), I8 (backup
      copies), I9 (prefixes and Azure keys); M4, M5, M7, M10, M11, M12, M13, M15, M18, M19, M20, M23, M24.
    - **MiMo:** F5, F6 (plurals), F7, F8-F12, F17-F19.
  - **Rejected, with reasons:** MiMo M14 (bare placeholders: they narrow silently and `$Secret1` is a plausible
    password), and `sig=` alone (too generic; SAS strings are caught by `AccountKey=` and `SharedAccessSignature=`
    through the assignment rule).
