# Brief T72: `tswap extract --dry-run` parses YAML and JSON, detects secrets and reports them without a value (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4. Brief B1 of the approved #171 design. Base `origin/main` at 1d59eab; branch `brief/t72`; every citation
is at 1d59eab. Read first, in this order: AGENTS.md and CLAUDE.md; the design
`docs/design/2026-12-171-bootstrap-design.md` and the spike `docs/design/2026-12-171-bootstrap-spike.md` (branch
`design/171-spike`, commit 3116c53, the approved text: `git show 3116c53:docs/design/2026-12-171-bootstrap-design.md`); issue #171's last two
comments (the owner's decisions of 2026-12-04). Then the code: `TswapCli/CliRunner.cs` (`:23-34`, `PrintError` `:46-47`),
`TswapCli/CommandRegistry.cs` (`:13-50`), `TswapCli/ICliCommand.cs`, `TswapCli/CommandContext.cs` (`ElevationLookup`
`:191-195`, `RequireSudo` `:464-476`), `TswapCli/CliJson.cs` (`:56-66`, `JsonFlag` `:69`), `TswapCli/Commands/CheckCommand.cs`
(exit codes `:85-93`), `TswapCli/Commands/ToCommentCommand.cs`, `TswapCli/Commands/BrokerCommand.cs` (`Owner` `:597-598`,
`RequireSudo` and `LockForEdit` uses `:638-683`), `TswapCore/Broker/BrokerConfigFile.cs` (`ReadRaw` `:35-53`,
`LockForEdit` `:135-178`, `Save` `:186-194`, `CheckOwner`/`CheckMode` `:197-219`), `TswapCore/Validation.cs`
(`Printable` `:63`, `TerminalSafe` `:79`, `ValidateName` `:135`, `MaxIngestedLength` `:126`), `TswapCore/Redact.cs:23`,
`TswapCore/Fingerprints/SecretVariants.cs` (`For` `:73`), `TswapCore/TswapCore.csproj`, `TswapCli/TswapCli.csproj` (`:22`,
`:35-37`), `TswapTests/EvilValues.cs`, `TswapTests/FleetMachine.cs`, `TswapTests/Build/AotWarningTests.cs`,
`TswapTests/ClassicVaultRefusalTests.cs` (`ArgsFor` `:48-61`), `TswapTests/Docs/CommandReferenceTests.cs` (`MixedCommands`
`:148`, `SudoTableCoversSubcommands` `:175`, `SudoTableMatchesBehaviour` `:214`), `TswapTests/Docs/CommandReference.cs`
(`Subcommands` `:105-126`), `TswapTests/RedactTests.cs` (`MaskRows` `:492-521`).

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you changed
and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No hardware suites,
`ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with
`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, explicit-path commits (`git commit -F msg -- <paths>`), no push,
merge or rebase. Stop and report when the brief can't be built as written. **No existing test's assertion changes**;
the test-data changes named in "Existing tests" are sanctioned. No message, report line and no custom test failure
text contains a value from a scanned file. Tests use test vaults and temp folders only, never the real clock, never a
sleep.

**Test first, every task:** write the task's tests, run them and quote the failures in your notes, then write the
code. A test that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then
the evidence.

## What is missing (evidence)

- There is no command that reads a config file as YAML or JSON. `CommandRegistry.cs:13-50` has `tocomment` (`:29`),
  which reads lines with regular expressions: `ToCommentProcessor.cs:142` (`LiteralBlockKey`) and `:245` (`BlockStart`)
  guess YAML block headers from text, and docs/commands.md:135 says markers are not for JSON.
- Detection today is `Redact.cs:23`'s `CredentialHeuristic`: substring keywords (`monkey: …` matches `key`), no
  `credential`, `auth`, `dsn`, connection strings or vendor shapes (spike, section 5).
- **Any exception's message reaches the user.** `CliRunner.cs:29-34` prints `ex.Message` for every exception. Parser
  messages carry input: probed by the brief writer with the SDK of `global.json` (11.0.100), `Utf8JsonReader` on
  `{"a": "x\uD800y"}`'s second key `"b\uDC00"` throws `InvalidOperationException` "... Invalid surrogate value:
  '0xDC00'.", and on `{"a": SECRETXYZ}` throws "'S' is an invalid start of a value. LineNumber: 0 | BytePositionInLine:
  6.". A parse layer that lets one of these through prints part of a value.
- **YamlDotNet facts this brief relies on** (YamlDotNet 18.1.0, probed by the brief writer and in the spike, section 1):
  `Mark.Line` and `Mark.Column` are 1-based and `Mark.Index` 0-based, in UTF-16 code units; a `Scalar` event inside a
  complex key (`? [a, b]`) has `IsKey == false`, so key position must be tracked from the event structure, not from
  `IsKey`; duplicate keys, an unknown directive (`%FOO bar`) and an alias to an undefined anchor parse without error; a
  `\uD800` escape, a NUL character and a simple key over 1,024 characters are parse errors; a U+FEFF at the start of
  the text becomes part of the first key; the event span of a scalar with properties starts at the anchor or tag, the
  `Tokens.Scalar` span at the value. Exception positions seen: `pw: "abc` → line 1, column 5; `a: b⏎ c: d: e` → line 2,
  column 3; `a:⏎⇥b: x` → line 1, column 1; `a: "\qX"` → line 1, column 4.

## Scope: what B1 provides, and to whom

The design's brief table: B1 provides the span scanner, the YAML and JSON readers, the depth cap, BOM handling,
detection (K, V, X, entropy), both rule files and `extract rule`, the report and `--json` shapes, the exit codes and
`extract --dry-run` without the vault. To show names in the dry run ("B1's dry run ... shows every name as new"), B1
also derives names (design, "Ingest", the first two bullets, without the vault) and dedupes equal values within the
run. B1 writes no file, opens no vault record and stores nothing.

**Interfaces with the parallel and later briefs** (the controller holds these together):

- **T73 (B2, fill vocabulary)** parses filled files "with the same scanner" (design, "The fill"). Controller ruling
  (2026-12-04): **T72 owns the shared YAML layer** in `TswapCore/Yaml/` and T73 consumes it, including the additions T73
  needs (comments, comment tokens, `MaxDepth`; Task 2, exact signatures there). B1 does not touch the marker grammar, `Apply.cs`, `Check.cs` or `run`. B1 needs one predicate from the grammar: "this
  JSON string is already a marker" (exclusion X). Until B2's grammar exists B1 uses its own strict predicate
  (`ExtractMarkers.IsJsonSentinel`, Task 3); B3 replaces it with B2's parser.
- **Both B1 and T73 may add YamlDotNet.** The `PackageReference` line is fixed here (Task 1) so both write it
  identically; the lock files are regenerated by whichever merges second.
- **B3 consumes** `ExtractScan` (Task 6): the scanned files, every item with its span, value, key path, style, position,
  action, reason and name. B3 adds vault reuse and collisions (`reused: vault | previous`), the reasons
  `style-not-exact`, `elsewhere` and set-aside, fields, the rewrite and the write. B3 also removes the dry-run-only
  refusal: it changes `ExtractCommandTests.WithoutDryRun_RefusesInThisVersion`'s assertion, which this brief sanctions
  in advance (design, "Briefs").
- **B5** flips the reasons `block`, `position` and `flow` (defined here) from left in place to converted.
- **B7** (#470, `tocomment` on the parser) consumes the scanner.

## Design decisions

Decisions the design left to the builder, or that tighten it toward fail-closed, are marked **(B1)**.

**D1. The command.** HelpUsage, exactly (so `CommandReference.Subcommands` yields `["rule"]`):

```
extract [--dry-run] [--json] [--prefix P] <file-or-folder ...> | extract rule <add|remove> <kind> <text> | extract rule list
```

Description: `Find secrets in YAML and JSON files (dry run; never prints a value)`. `RequiresSudo` false, `NeedsVault` true
(it needs the config folder), registered right after `tocomment` (`CommandRegistry.cs:29`). Order of checks in
`Execute`:

1. `args[0] == "rule"`: the rule subcommands (D9). Nothing below applies to them.
2. **Privileged (Unix only):** `ctx.ElevationLookup?.Invoke() ?? Environment.IsPrivilegedProcess` true and not Windows
   → `TswapException("extract runs as the vault user, without sudo (an operator mode under sudo isn't built yet).")`
   (the design's text). `SudoBypass` is not privilege here (FleetMachine sets it by default). Windows: an elevated
   prompt is allowed, as for `vault move` and `run`'s file token (`RunCommand.cs:111`). The doc comment of
   `CommandContext.ElevationLookup` (`:191-195`) gains "and extract's refusal of privilege".
3. Options, anywhere before `--`: `--dry-run`, `--json`, `--prefix <P>`. After `--` every word is a path. Any other word
   starting with `-` → `UsageException`. No path → `UsageException`. `--prefix` twice or without a value →
   `UsageException`. `P` must match `^[A-Za-z0-9_-]{1,32}$`, else `TswapException("--prefix must be 1 to 32 letters,
   digits, '_' or '-'.")`; it is lower-cased.
4. **No `--dry-run`** → `TswapException("'tswap extract' can only do a dry run in this version; run it with --dry-run.")`,
   exit 1, before anything is read **(B1; B3 removes it)**.
5. `ctx.Storage` is opened (the file layer for D9's reads, and a classic vault refuses here as everywhere,
   `ClassicVaultRefusalTests`). No vault is unlocked; no record is read.
6. The rules are loaded (D8), then the inputs are read and parsed (D2-D5), then detected and named (D6, D7), then
   reported (D10). Every input is read, parsed and classified **before any output**: a run that ends with exit 1
   prints only its error line on stderr and nothing on stdout (with or without `--json`).

**D2. Inputs.** Each path is resolved against `ctx.Env.CurrentDirectory()`. A path that doesn't exist →
`TswapException("<path>: no such file or folder; nothing was read.")`, exit 1. A file reached twice (named twice, or
named and inside a named folder) is read once (`Path.GetFullPath`, ordinal). Order: inputs in argument order; inside
a folder, files in ordinal order of their path relative to it. The displayed path is the argument as typed, joined
with the relative path for files found in a folder.

| Input | Outcome (`files[].status`, `reason`) |
|---|---|
| `.yaml`, `.yml` (any case) | read as YAML |
| `.json`, `.jsonc` (any case) | read as JSON (JSONC options for both, design "Parsing") |
| named on the command line, any other extension | not read, `unsupported-type` (`.xml`: `xml`) |
| found in a walk: `*.xml` | not read, `xml` |
| found in a walk: `*.config`, `*.properties`, a name starting `.env` | not read, `unsupported-type` |
| found in a walk: any other extension | ignored, not listed |
| `*.tpl` (named or found), or any file with an ancestor folder `templates` whose parent folder holds `Chart.yaml` | not read, `helm-template` |
| a symbolic link (file or folder), named or found; a walk never follows one | not read, `symlink` |
| a folder named `.git` in a walk | not descended into and not listed **(B1: git's own files are not config; listing it would make every repository run exit 2)** |
| over 4 MiB (4,194,304 bytes) | not read, `too-large` (exactly 4 MiB is read) |
| bytes that aren't strict UTF-8 (`new UTF8Encoding(false, throwOnInvalidBytes: true)`; a UTF-16 file is one) | not read, `not-utf8`; the decoder's exception message is never printed |
| a folder or file that can't be opened or listed | not read, `unreadable` |
| matched by an `exclude_paths` entry of the exclusions file (D8) | not read, `excluded`; counts toward exit 2 like every file not read (owner decision, 2026-12-04) |

A file's size is checked before the read and the read stops at the cap plus one byte (a file that grew is
`too-large`). Read bytes are zeroed (`CryptographicOperations.ZeroMemory`) when the run ends, also on error.

**D3. YAML reading** (design "Parsing"; Task 2). One leading U+FEFF is stripped before parsing and every index the
model reports is in the original decoded text (the stripped length added); columns don't count the BOM. The parser is
`new Parser(scanner)` over `SpanRecordingScanner(new Scanner(reader, skipComments: true))`. A value's span is its
`Tokens.Scalar` token's span, found by the event's `End.Index` (they are equal, spike section 1). Walking is
iterative (an explicit stack, no recursion). For every `Scalar` event the reader records the scalar's key path,
document number (1-based), whether it is a key, its style, tag and anchor, and its **position**:

| Position | When |
|---|---|
| `key-line` | a value of a **block** mapping, no anchor or tag, and the token before its scalar token is the mapping's `Value` token (`:`) on the same line (covers `key: v`, `? k⏎: v`, `- key: v`, multi-line plain and quoted values) |
| `properties` | a value with an anchor or a tag (`!AnchorName.IsEmpty` or `!TagName.IsEmpty`) |
| `own-line` | a block mapping value whose `:` is on an earlier line |
| `sequence-entry` | an entry of a block sequence |
| `flow` | anything inside a flow mapping or flow sequence, at any depth |
| `document-root` | a document's root node |

Key path: each block or flow mapping key that is a scalar gives its value as a segment; a sequence gives its index; a
key that is not a scalar (a complex key) gives a segment marked complex; an alias as a key gives a segment marked alias.
An `AnchorAlias` event is not a value and gives no item. **Duplicate keys:** in each mapping, scalar keys are compared by
value (ordinal); each value whose key occurs more than once there is flagged `DuplicateKey` (design: both are converted
under distinct names, which D7's collision rule gives). **Depth:** the number of open mappings and sequences; the event
that would make it 65 stops the run (D5). Any exception from the scanner, parser or walker stops the run (D5).

**D4. JSON reading** (Task 3). A UTF-8 BOM (EF BB BF) is skipped before the reader; offsets stay in the file's bytes
(BOM included); columns don't count it. `JsonReaderOptions { CommentHandling = Skip, AllowTrailingCommas = true,
MaxDepth = 128 }` for `.json` and `.jsonc` alike; tswap's own depth check (open objects and arrays; the token that
would make it 65 stops the run) fires first. A string token's span is `[TokenStartIndex, BytesConsumed)` read right
after it (quotes included). Strings are decoded with `GetString()` inside a `try`; an `InvalidOperationException` (a
lone surrogate escape) makes that string **undecodable**: as a value, the item is `not-storable`; as a property name,
its key segment is marked undecodable. The exception's message is never kept. Numbers keep their raw text
(`ValueSpan`). Line and column (1-based) come from the byte offset: lines counted on LF, the column the UTF-16 length of
the line's bytes before the token, plus one. Duplicate property names (ordinal, decodable only) are flagged as in D3.
Every value is position `json`. Two top-level values, or any other reader error, stop the run (D5).

**D5. Errors that stop the run** (exit 1, nothing on stdout, one line on stderr through `CliRunner.PrintError`):

| Cause | Message (`<file>` is the displayed path, through D10's `ReportText`) |
|---|---|
| `YamlException` (its `Start`) | `<file>: line L, column C: not valid YAML; nothing was changed.` |
| `JsonException` with `LineNumber` and `BytePositionInLine` | `<file>: line L, column C: not valid JSON; nothing was changed.` (L = LineNumber + 1; C computed as in D4 from the byte position) |
| `JsonException` without them | `<file>: not valid JSON; nothing was changed.` |
| depth (D3, D4) | `<file>: line L, column C: nested deeper than 64 levels; nothing was changed.` |
| any other exception in reading, parsing, detection or naming | `<file>: tswap couldn't read this file (an internal error, <exception type name>); nothing was changed.` |
| a rule file (D8) | D8's messages |

No parser, decoder or reader message is ever printed, logged, kept in a `TswapException`'s message or passed as its
inner exception (design, "Parsing": treated as value-bearing). `ExtractCommand.Execute` wraps everything after the
option parsing in a catch: a `TswapException` it raised itself passes through; any other exception becomes
`TswapException("extract stopped on an internal error (<exception type name>); nothing was changed.")`, without
`inner`. `OperationCanceledException` passes through.

**D6. Detection** (design "Detection"; Task 4). Each value scalar is judged on its key path, value and position; keys
are judged by V only.

- **Words of a key:** the last key segment of the path (sequence indices skipped) is split into words: maximal runs
  of letters, or of digits (`Rune.IsLetter`, `Rune.IsDigit`); every other character separates. A run of letters is
  split again before an upper-case letter that follows a lower-case one (`dbPassword`) and before an upper-case letter
  that is followed by a lower-case one and preceded by an upper-case one (`APIKey` → `API`, `Key`). Words are
  lower-cased (`ToLowerInvariant`). This widens the design's `_ - .` set to every separator and splits digits
  (`password2`, `oauth2Token`) **(B1: wider only)**.
- **K, key words:** a word or a pair of consecutive words of the key equals an entry: built-in `password`, `passwd`,
  `pwd`, `pass`, `passphrase`, `passcode`, `pin`, `secret`, `token`, `apikey`, `credential`, `credentials`, `dsn`; `auth`
  only when it is the key's only word; pairs `api key`, `access key`, `secret key`, `private key`, `client secret`,
  `connection string`; plus the `key_words` of the widening file and of the repository file (D8).
- **V, value shapes** (whole value unless said): a PEM private key (a line holding `-----BEGIN ` and ending
  `PRIVATE KEY-----`, anywhere in the value); a JWT (`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`); a prefix
  (`ghp_`, `gho_`, `github_pat_`, `glpat-`, `sk-`, `sk_live_`, `xoxb-`, `xoxp-`, `AIza`, plus the widening and repository files'
  `value_prefixes`): the value starts with it (ordinal) and has at least 8 more characters, none of them white space
  **(B1: so `sk-SK` and similar short values don't hit)**; `AKIA` followed by exactly 16 of `[0-9A-Z]` and nothing else;
  a URL with a password: anywhere in the value, `scheme://` (`[A-Za-z][A-Za-z0-9+.-]*`) whose authority (up to the first
  `/`, `?`, `#` or the end) holds an `@`, with a `:` in the part before the last `@` followed by at least one character
  before that `@` (tswap's own scan, not `Uri`); a connection string: `password=` or `pwd=` (ignoring case), at the
  value's start or after `;` and optional white space, followed by a character other than `;`.
- **X, exclusions** beat K and V:
  - silent: an empty value; a null (plain `null`, `Null`, `NULL`, `~`, an empty plain scalar, a `!!null` tag; JSON
    `null`); a boolean (plain `true`, `True`, `TRUE`, `false`, `False`, `FALSE`, a `!!bool` tag; JSON `true`/`false`):
    YAML 1.2's core schema spellings only, so `yes` is a string **(B1: narrower exclusion)**; in JSON only, a string that
    `ExtractMarkers.IsJsonSentinel` accepts (D3's interface; in YAML a value starting `# tswap:` is text and is judged).
  - key exclusions: the key's first word is `existing`, or its last word is `name`, `ref`, `file` or `path` (the
    design's examples `existingSecret`, `secretName`, `secretKeyRef`, `passwordFile`); or a word or pair equals an
    `exclude_keys` entry of the exclusions file (D8).
  - value placeholders: a value that starts `${` and ends `}`, or contains `{{`.
  - A K-only hit removed by a key exclusion or a placeholder is silent. **A V hit removed by any exclusion is reported
    suspicious, reason `excluded-shape` (B1: a token-shaped value under `existingSecret` is never silently passed).**
- **Detected** = (K or V) and not excluded. A non-string (a number) counts (owner decision 4).
- **Suspicious, never stored** (reason `entropy`), with no K or V: the value holds no white space and either (a) has at
  least 20 code points, holds none of `/`, `.`, `:`, and its Shannon entropy over code points is at least 3.5 bits per
  code point; or (b) holds a run of 32 or more of `[A-Za-z0-9+/_-]` containing an upper-case letter, a lower-case
  letter and a digit, or a run of 32 or more hex digits containing a digit and a letter **(B1: the design's measure, with
  the white space, path and URL characters and mixed-class conditions added so prose, paths and URLs in values files
  aren't reported; report-only, so no secret is stored or missed because of it)**.
- **Keys:** a mapping key (scalar, or a JSON property name) that V matches is an item with reason `key` (D7); its key
  segment is shown and named as `[key]`/`key` everywhere (design, "Threat model").

**D7. Action, reason and name** (Task 6). Each detected scalar gets one action, the first rule that applies:

| Rule | Action, reason | Stored (B3) |
|---|---|---|
| the value is undecodable (D4) or longer than 65,536 UTF-16 code units (`Validation.cs:126`) | left in place, `not-storable` | no |
| the scalar is a key (D6) | left in place, `key` | yes |
| the value's line, from its start to the token's start, matches `#\s*tswap\s*:` | left in place, `marker-text` | yes |
| position `flow` | left in place, `flow` | yes |
| position `sequence-entry`, `own-line`, `properties`, `document-root` | left in place, `position` | yes |
| style literal or folded | left in place, `block` | yes |
| otherwise (YAML `key-line` plain, single or double, one or several lines; JSON string or number) | converted | yes |

**Names** (design "Ingest", names; for stored items only): `<prefix>-[docN-]<segments>`. The prefix is `--prefix`, or
the file's stem, or, when the stem's first word (split on `-`, `_`, `.`) is `values`, `config`, `settings`, `secrets`,
`appsettings` or `application`, the parent folder's name, `-`, and the stem (`charts/app/values-prod.yaml` →
`app-values-prod`; the parent is taken from the full path). `docN` for documents 2 and later. Segments: key segments
and indices in order; a complex or alias key segment, an undecodable one and every `[key]` (D6, D10) give `key`.
Each part is lower-cased (`ToLowerInvariant`), every character outside `[a-z0-9_-]` becomes `-`, runs of `-` collapse,
ends are trimmed, an empty part becomes `x`; parts are joined with `-`. **Shorten:** a name over 64 characters becomes
its first 55 characters, `-`, and the first 8 lower-case hex digits of SHA-256 over the UTF-8 of the whole name.
**Within the run:** an item whose value (ordinal) equals an earlier stored item's takes that name (`reused: run`);
otherwise a name already given to another value gets `Shorten(<name>-2)`, `-3`, … in file order (`reused: new`). Names
come from paths only; the hash is of the name, never of a value. Every name passes `Validation.ValidateName`.

**D8. Rule files** (Task 5; design "Rule files", owner decision 3; owner decision of 2026-12-04: exclusions live in a
root-owned file). Three files, each holding only some of the four lists:

| File | Lists | Who can change it |
|---|---|---|
| **exclusions file** `/etc/tswap/detection-exclusions.json` (Linux and macOS; no such file on Windows) | `exclude_keys`, `exclude_paths` | root only (D8a) |
| **widening file** `<config folder>/detection.json` | `key_words`, `value_prefixes` | the vault user (through `sudo tswap extract rule add`, D9, or by hand) |
| **repository file** `<work tree>/.tswap/detection.json` | `key_words`, `value_prefixes` | anyone who can write the repository |

A list in the wrong file fails the load: in the widening or repository file, `exclude_keys` or `exclude_paths` →
`<path>: '<key>' isn't allowed here; exclusions go in /etc/tswap/detection-exclusions.json (sudo tswap extract rule add …).`
(the repository file's message is the design's, with the exclusions file named); in the exclusions file, `key_words` or
`value_prefixes` → `<path>: '<key>' isn't allowed here; key words and value prefixes go in <config folder>/detection.json
(sudo tswap extract rule add …).`. So no file an agent can write holds an exclusion, and the design's anti-goal ("read an
exclusion from a file the agent can write") holds.

- **D8a. "Root-owned", parser-first.** The kernel decides who may change a file from its owner, its mode bits and the
  same for every folder on its path (a writer of any folder above can rename a different file into place), and a
  symbolic link anywhere hands the decision to wherever it points. So, before reading, tswap resolves the path to its
  real path (macOS: `/etc` is a link to `/private/etc`, owned by root in a root-owned `/`, so the real path is
  `/private/etc/tswap/detection-exclusions.json`), and then the real file and **every folder above it up to `/`** must
  be no link, owned by uid 0, and writable by neither group nor others; the file must be a regular file. This is the
  rule tswap already applies before loading libfido2 under sudo (`Libfido2Loader.cs:233-251`, docs/security-model.md
  `:84-87`), with the same seams (`IUnixOwnership`, `IUnixFileModes`, a link probe); uid 0 is the only root (on macOS
  too; group `wheel` or `admin` is not root). Then the real path is read (the walk itself rules out a swap: every folder
  on it is root's). Read access for others is required (written 0644, D9); the file holds no secret.
  - Missing file, or missing `/etc/tswap`: no exclusions, silently.
  - A file or folder that fails D8a: **not read**; one line on stderr, `Warning: <path> is ignored: <reason>
    (<real path> is a symbolic link | is not owned by root | is writable by its group or others | isn't a regular
    file | can't be checked); extract applies no exclusions.`, and the run goes on with built-in exclusions only
    (fail closed: ignoring an exclusion can only make extract find more; the owner prefers a warning to a refusal).
  - **Windows:** no exclusions file is read and none can be written (D9) **(B1: checking that a file under
    `%ProgramData%` can be changed only by administrators means reading and judging its ACL and every inherited entry,
    which tswap has no code for; without exclusions extract finds more, never less, and Windows takes the compromise)**.
    The built-in exclusions still apply.
- **Widening file:** read as `BrokerConfigFile.ReadRaw` reads `broker.json` (`:35-53`): through the file layer, a
  regular file (a symlink refused), not group- or other-writable, owned by the config folder's owner (both skipped on
  Windows, as `CheckOwner`/`CheckMode` are, `:199`, `:212`), messages naming `detection.json` in the same shapes. These
  checks keep another user's file out; they don't stop the vault user, which is fine for a file that can only widen.
  Missing → no widening rules.
- **Repository file:** the work tree is the nearest folder above the input file (its own folder first) holding a `.git`
  folder or file; none outside a work tree. A symlink there is refused (`<path> is a symlink; detection.json must be a
  regular file.`).
- **Union:** words and prefixes are built-in ∪ widening ∪ repository (each input file uses its own work tree's file);
  exclusions are built-in X ∪ the exclusions file. Nothing removes a built-in rule.
- **`exclude_paths`:** an entry is a relative path with `/` between folders, optionally ending `/**` (that folder and
  everything below it); without `/**` it names one file. It is matched, ordinal, against the input file's path relative
  to its work tree, or to the current folder outside one. A file it matches is listed as not read (`excluded`) and
  counts toward exit 2 (owner decision, 2026-12-04).
- **Validation, fail closed, on every load** (the run stops, exit 1; `<path>` is the file's full path; `<key>` printed
  through `Validation.Printable`; i is the 0-based index):

| Problem | Message |
|---|---|
| larger than 64 KiB | `<path>: larger than 64 KiB.` |
| not strict UTF-8, or not JSON (strict: no comments, no trailing commas) | `<path>: not valid JSON (line L).` (L from `JsonException.LineNumber` + 1; no parser text; `<path>: not valid JSON.` when it has none) |
| top level not an object | `<path>: the top level must be a JSON object.` |
| a property twice | `<path>: '<key>' appears twice.` |
| an unknown property | `<path>: '<key>' isn't a detection rule list (key_words, value_prefixes, exclude_keys, exclude_paths).` |
| a known list in the wrong file | the two messages above |
| a list that isn't an array | `<path>: '<key>' must be a list of strings.` |
| an entry that isn't a string | `<path>: '<key>'[i] isn't a string.` |
| an empty entry | `<path>: '<key>'[i] is empty.` |
| `key_words`/`exclude_keys` entry not one or two words of `[a-z]+` or `[0-9]+` separated by one space | `<path>: '<key>'[i] must be one or two words, each all lower-case letters or all digits, separated by one space.` |
| `value_prefixes` entry not 3 to 64 of `[!-~]` | `<path>: 'value_prefixes'[i] must be 3 to 64 printable ASCII characters without spaces.` |
| `exclude_paths` entry not as above (empty segment, `.`, `..`, a leading `/`, `\`, `*`, `?`, `[`, `]` other than the final `/**`, a character outside `[!-~]`) | `<path>: 'exclude_paths'[i] must be a relative path with '/' between folders, optionally ending in '/**'.` |
| a duplicate in one list | `<path>: '<key>'[i] repeats '<key>'[j].` |

  Parsing uses `JsonDocument.Parse` with default (strict) options and checks the shape by hand, so every message above
  is tswap's own. The JSON is written by a source-generated context (`DetectionRulesJsonContext`, snake-case names,
  indented; each file writes exactly its own lists, always both).

**D9. `extract rule`** (Task 5). `sudo tswap extract rule add <kind> <text>` and `… remove <kind> <text>`, kinds
`key-word`, `value-prefix` (the widening file) and `exclude-key`, `exclude-path` (the exclusions file).
`ctx.RequireSudo("extract rule add", "Changing tswap's detection rules needs sudo: exclusions decide what extract never
stores.")` (and `remove`) first, for every kind, as the broker's edits do (`BrokerCommand.cs:638`). Then:

- **Text:** validated with D8's rule for that list (the message without the `<path>: '<key>'[i]` prefix, e.g. `'Vault'
  must be one or two words, …`); then refuse a duplicate (`'<text>' is already in key_words.`), a built-in (`'<text>' is
  built in.`, add; `Built-in rules can't be removed.`, remove) or a missing entry (`'<text>' isn't in key_words.`,
  remove). Refusals leave both files and their folders unchanged.
- **Widening kinds:** under an edit lock on `<config folder>/detection.json.lock`, the same mechanism as
  `BrokerConfigFile.LockForEdit` (`:135-178`; its own lock file, busy text `Another 'tswap extract rule' change is running
  on <folder>; try again when it has finished.`), except that on Windows it is a `FileShare.None` stream on the lock file
  without `flock` (an `IOException` there is the busy text). `BrokerConfigFile` is not changed. Read (D8, missing = empty
  lists), change, validate the whole file, write atomically as the config folder's owner (`owner.WriteAtomic`, then
  `owner.Tighten`, as `BrokerConfigFile.Save` `:186-194`).
- **Exclusion kinds:** Windows → `TswapException("Detection exclusions aren't supported on Windows: tswap can't yet check
  that a file there can be changed only by administrators. Extract applies the built-in exclusions only.")`. Unix: as
  root (sudo), never as the folder owner. `/etc/tswap` is created 0755 when missing (in `/etc`, which must pass D8a);
  then `/etc/tswap` must pass D8a, else refuse naming the reason (the same reasons as D8a's warning, as an error). Lock:
  `/etc/tswap/detection-exclusions.json.lock` (0600, root's; same mechanism as above). Read (D8a must pass for an
  existing file, else refuse; missing = empty lists), change, validate, write a temporary file in `/etc/tswap` (0644,
  created exclusive, flushed), rename it over the file, and set nothing through a path that wasn't checked.
- Print `Added '<text>' to key_words in <path>.` / `Removed …`.

`tswap extract rule list` needs no sudo, takes no lock, writes nothing, and prints the built-in lists, the widening
file's, the exclusions file's (path, `(none)`, `(ignored: <reason>)` per D8a, or on Windows `(not supported on
Windows)`) and the current folder's repository file's (path, or `(none)`); a file that fails D8's validation is an error
(exit 1). The exclusions file's real path, its owner and mode checks run through a seam
(`DetectionRulesFile.ExclusionsLocation`, an internal static with the path, `IUnixOwnership`, `IUnixFileModes` and the
link probe; `ResetForTests()`), as `BrokerCommand.Ownership` is a static seam (`BrokerCommand.cs:276`), so tests use a
temp folder that the fakes report as root's.

**D10. The report** (design "The command"; Task 6). Everything on stdout. `ReportText(s)` is
`Validation.TerminalSafe(s)` with TAB, LF and CR also turned into `?` **(B1: a key or path holding a line break can't
forge a report line)**. Key paths are displayed joined with `.`, indices as `[n]`, a complex key as `?`, an alias key as
`*`, an undecodable one as `?`, and an empty path as `(root)`. **A key segment is shown as `[key]`** when V matches it
(D6), and also when it contains the value of any detected or suspicious item of the run (ordinal; for values shorter
than 8 characters, when the segment equals it) **(B1: a key can't carry another item's value into the report)**.

Text, per file in input order, items in file order (line, then column):

```
<path>:
  ✓ line L: <keyPath> -> <name> (new): would convert
  ✓ line L: <keyPath> -> <name> (found earlier in this run): would convert
  ⚠ line L: <keyPath> -> <name>: plaintext secret would be left in place (would be stored). <reason sentence> <what to do>
  ⚠ line L: <keyPath>: plaintext secret would be left in place, not stored: tswap can't store this value exactly (longer than 65,536 characters, or not valid text). Move it out by hand, before anything else reads this file.
  ? line L: <keyPath>: looks like a secret (<high entropy | a secret's shape where tswap otherwise ignores values>); would not be stored. If it is one, store it with 'tswap ingest' and replace it by hand.
<path>: not read (<file reason text>)

Summary (dry run): C would be converted (N new, R found earlier in this run), P plaintext secret(s) would be left in place, S suspicious value(s) would not be stored, F file(s) not read, K file(s) read.
Dry run: nothing was written.
```

Reason sentences: `block` "A literal or folded block tswap can't write back yet."; `position` "Its position (a sequence
entry, a value with an anchor or tag, a value on its own line, or a document root) can't be written back yet.";
`flow` "A value inside a flow collection ({…} or […]) can't be written back yet."; `marker-text` "Marker-shaped text before
it on its line would make older tswap versions fill the wrong secret."; `key` "It is a mapping key, which a marker
can't replace.". What to do: `Edit that value to a marker by hand (<k>: ""  # tswap: <name>) or move it out, before
anything else reads this file.` (JSON: `"<k>": "# tswap: <name>"`; `<k>` the last key segment as displayed); for `key`:
`Move it out by hand, before anything else reads this file.` File reasons: `helm-template` "a Helm template", `xml` "XML
isn't supported yet; check it by hand", `unsupported-type` "tswap extract reads YAML and JSON only; check it by hand",
`too-large` "larger than 4 MiB", `not-utf8` "not valid UTF-8", `symlink` "a symbolic link; name its target instead",
`unreadable` "can't be read", `excluded` "excluded by tswap's detection rules". A read file with no item prints
nothing of its own. No line ever says the files are clean. When any file with a stored item is inside a git work tree
(D8's walk), the design's warning follows the summary: `Warning: these files are in a git work tree. Rewriting them
doesn't remove the values from git history: treat them as exposed, rotate them, and mark each one with 'tswap burn
<name> <reason>'.`

`--json` prints one object, source-generated (records in `CliJson.cs`, registered on `CliJsonContext`, so camelCase as
every tswap `--json`: the design's `key_path` is `keyPath` **(B1)**), and nothing else on stdout:

```
{ "dryRun": true, "gitWorkTree": bool,
  "files": [ { "path", "status": "read" | "not-read", "reason"? } ],
  "items": [ { "path", "line", "column", "keyPath", "action": "converted" | "left-in-place" | "suspicious",
               "name"?, "reused"?: "new" | "run", "reason"? } ],
  "summary": { "converted", "new", "reused", "leftInPlace", "notStored", "suspicious", "filesRead", "filesNotRead" } }
```

`files` lists every file read or not read (ignored files aren't listed). `path` and `keyPath` are not passed through
`ReportText` (JSON escapes them) but `[key]` applies. Reason codes: `block`, `position`, `flow`, `marker-text`, `key`,
`not-storable` (left in place); `entropy`, `excluded-shape` (suspicious); `helm-template`, `xml`, `unsupported-type`,
`too-large`, `not-utf8`, `symlink`, `unreadable`, `excluded` (files).

**D11. Exit codes** (design; `CheckCommand.cs:85-93` keeps 1 and 2): 1 for every error of D1-D5 and D8; otherwise 3
when any item is left in place (stored or not); otherwise 2 when any item is suspicious or any file not read;
otherwise 0. The dry run returns what the run would.

**D12. Threat model, for B1.** Values live only in the readers' strings, the model and the in-memory equality checks of
D7 and D10. No value or derived form (length, hash, prefix, which characters) reaches stdout, stderr, `--json`, an
exception message or a file. Names and paths come from the file and pass `ReportText`. **Exclusions come only from root's file** (D8a), so
no process running as the vault user (an agent included) can make extract skip a value, and the design's anti-goal
holds. The widening file is in the config folder, which a process running as the vault user can edit
(docs/security-model.md `:896`); it can only add key words and prefixes, so the worst such an edit does is remove
widening rules, leaving the built-in detection. The repository file is the same. The docs say so (Task 8).

## Tasks

### Task 1: YamlDotNet, pinned, and the guard that only its parser is used

`TswapCore/TswapCore.csproj` gains, after the Otp.NET group, with a comment in the file's style (brief T72, #171: the
low-level parser only, spans from its scanner; MIT, no dependencies; the reflection serialiser gives 35 trim and AOT
warnings and is never referenced; `YamlDotNetUsageTests` is the guard):

```xml
<PackageReference Include="YamlDotNet" Version="[18.1.0]" />
```

Regenerate the three lock files on Linux x64 with `dotnet restore TokenSwap.slnx` (AGENTS.md, "Lock files"); the diff
adds YamlDotNet 18.1.0 (Direct in TswapCore, transitive in TswapCli and TswapTests) and nothing else. Look at it.

New `TswapTests/Build/YamlDotNetUsageTests.cs`:

- `ProductCode_UsesOnlyTheParserNamespaces`: every git-tracked `.cs` file under `TswapCore/` and `TswapCli/`
  (`MarkdownLinks.AllTracked`) is scanned; every match of `\bYamlDotNet\b` must continue as
  `YamlDotNet.Core`, `YamlDotNet.Core.Events` or `YamlDotNet.Core.Tokens` followed by a character that isn't a letter,
  digit or `_` (allow-list: a `using`, an alias, `global::` and a fully qualified name are all caught). The failure
  names the file and line.
- `Scan_FindsEachForbiddenForm` (theory, positive rows): `using YamlDotNet.Serialization;`,
  `new YamlDotNet.Serialization.DeserializerBuilder()`, `using Y = YamlDotNet;`, `global::YamlDotNet.RepresentationModel.YamlStream`,
  `YamlDotNet.Core2.X`, `using YamlDotNet.Core.ObjectPool;`; and `Scan_AllowsTheParser` (near misses):
  `using YamlDotNet.Core;`, `YamlDotNet.Core.Events.Scalar`, `YamlDotNet.Core.Tokens.Scalar`.
- `OnlyTswapCore_ReferencesYamlDotNet_AtTheExactVersion`: across tracked `.csproj` files, `PackageReference`s whose
  name starts with `YamlDotNet` are exactly one, `YamlDotNet`, in `TswapCore/TswapCore.csproj`, `Version="[18.1.0]"`.

Then prove the NativeAOT publish stays clean: `dotnet publish TswapCli/TswapCli.csproj -c Release` (Release treats every
IL2xxx/IL3xxx as an error, `TswapCli.csproj:35-37`); quote its warning count (0) and the binary's size before and after
in the commit message. The parser is first used in Task 2; re-run this publish at the end of Task 6 and quote it
again.

Break-it-once: add `_ = new YamlDotNet.Serialization.DeserializerBuilder();` to a TswapCore file: quote
`ProductCode_UsesOnlyTheParserNamespaces`' failure **and** the Release publish's IL2026/IL3050 error; revert.

### Task 2: the span scanner and the YAML reader

Shared types (the interface T73 and B7 consume), `TswapCore/Yaml/`, namespace `TswapCore.Yaml`, internal:

```csharp
internal enum YamlTokenKind { Scalar, Key, Value, BlockEntry, FlowEntry, Anchor, Tag, Alias, Other, Comment }

/// One scanner token: Start/End in UTF-16 code units of the text the Scanner read; Line/Column of Start, 1-based.
internal readonly record struct YamlTokenSpan(YamlTokenKind Kind, int Start, int End, int Line, int Column);

/// An IScanner decorator: delegates every member to inner; records each token once, the first time Current returns
/// it (reference identity), in scan order.
internal sealed class SpanRecordingScanner(IScanner inner) : IScanner
{
    public IReadOnlyList<YamlTokenSpan> Tokens { get; }
    /// The index in Tokens of the Scalar token whose End equals endIndex (a scalar event's End.Index); false when none.
    public bool TryFindScalar(long endIndex, out int tokenIndex);
}

internal static class YamlSource
{
    /// Strips one leading U+FEFF; Offset (0 or 1) is added to every index reported against the original text.
    public static (string Text, int Offset) WithoutBom(string decoded);
    /// The deepest nesting of mappings and sequences read (D3, D5); B1's depth check uses this constant.
    public const int MaxDepth = 64;
    /// new Parser(scanner) over SpanRecordingScanner(new Scanner(new StringReader(text), skipComments: !withComments)).
    /// withComments false (B1's only use) is exactly the behaviour above; true makes the Parser also emit Comment events
    /// (with spans and IsInline), for T73's fill engine.
    public static Parser Open(string textWithoutBom, out SpanRecordingScanner scanner, bool withComments = false);
}
```

Rules of the shared layer (controller ruling 2026-12-04: T72 owns it, T73 consumes it):

- **A1, comments.** `Open`'s `withComments` passes `skipComments: !withComments`. B1 never sets it. With comments on,
  YamlDotNet emits `Comment` events with spans and `IsInline`, and every scalar event and scalar token span is unchanged
  (probed by the brief writer: `a: b # c⏎# d⏎k: |⏎  x⏎` gives scalars `[0,1)`, `[3,4)`, `[13,14)`, `[16,22)` both ways,
  plus comments `[5,8)` inline and `[9,12)` not inline).
- **A2, comment tokens.** `YamlTokenKind.Comment` is the last member; a comment token is recorded as `Comment`, never
  `Other`. `TryFindScalar` looks at `Scalar` tokens only, so comments don't affect it.
- **A3, depth.** `YamlSource.MaxDepth` (64) is the one depth limit; D3's check refuses the event that would make the
  depth `MaxDepth + 1`.
- **The scanner only ever runs under the Parser.** Nothing iterates a `Scanner` (or `SpanRecordingScanner`) on its own;
  `Open` is the only way to make one. T73's probe found a bare `Scanner` loop never finished on `pin: x: y`; under the
  Parser that input is a `SemanticErrorException` at line 1, column 7 (probed, comments on and off).

Tests of the shared layer, `TswapTests/Yaml/YamlSourceTests.cs`:

- `CommentsOnAndOff_GiveTheSameScalars`: for every input row of the YAML reader table below that parses, plus
  `a: b # c⏎# d⏎k: |⏎  x⏎` and a file with a comment after every kind of value (plain, quoted, block header, flow),
  the sequence of `Scalar` events (value, style, tag, anchor, `Start`/`End` index) and the `Scalar` entries of `Tokens`
  are identical with `withComments` false and true; with true the probe input also gives the two `Comment` events above
  (spans and `IsInline`).
- `CommentTokens_AreRecordedAsComment`: with comments on, `Tokens` holds a `Comment` entry for each comment and no
  `Other` entry for any; `TryFindScalar` returns the same indices into the scalar entries as with comments off.
- `MaxDepth_Is64`, and the reader's depth rows below use `YamlSource.MaxDepth` (64 read, 65 refused).
- `PinXY_EndsUnderTheParser`: `pin: x: y⏎` through `Open` (both settings) ends with a `SemanticErrorException` at line
  1, column 7 within a bounded number of `MoveNext` calls (the test stops after 1,000 and fails, never hangs); through
  `YamlScalarReader.Read` it is D5's message `<file>: line 1, column 7: not valid YAML; nothing was changed.`

Break-it-once (shared layer): (e) pass `skipComments: true` whatever `withComments` says: the comment events of
`CommentsOnAndOff_GiveTheSameScalars` are missing; (f) record comment tokens as `Other`:
`CommentTokens_AreRecordedAsComment` fails; (g) set `MaxDepth` to 65: `MaxDepth_Is64` and the 65 row fail.

Extract's model and reader, `TswapCore/Extract/`, namespace `TswapCore.Extract`:

```csharp
internal enum ScalarPosition { KeyLine, Properties, OwnLine, SequenceEntry, Flow, DocumentRoot, Json }
internal readonly record struct KeySegment(string? Text, int? Index, bool Complex = false, bool Alias = false, bool Undecodable = false);
/// Start/End: YAML, UTF-16 code units in the decoded text (BOM included); JSON, bytes in the file (BOM included).
internal sealed record ScannedScalar(int Start, int End, int Line, int Column, int Document, IReadOnlyList<KeySegment> KeyPath,
    bool IsKey, string? Value, ScalarStyle? Style, string? Tag, string? Anchor, ScalarPosition Position, bool DuplicateKey,
    JsonTokenType? JsonType);
internal static class YamlScalarReader { public static IReadOnlyList<ScannedScalar> Read(string displayPath, string decoded); }
```

`Read` implements D3 and throws only `TswapException`s with D5's messages. Tests, `TswapTests/Extract/YamlScalarReaderTests.cs`
(each row: input, then the items' `(line, column, keyPath, value, position, style, isKey, duplicate)` and the source
slice `decoded[Start..End]`):

| Input | Expected |
|---|---|
| `pw: s3cr3t-plain  # note⏎` | one value, slice `s3cr3t-plain`, `KeyLine`, line 1 column 5 |
| `pw: 'it''s s3cr3t'⏎` | slice `'it''s s3cr3t'`, value `it's s3cr3t`, `SingleQuoted`, `KeyLine` |
| `pw: "a\"b\\cé\n"⏎` | slice the whole quoted token, value `a"b\cé⏎`, `KeyLine` |
| `pw: "a⏎  b"⏎n: x⏎` / `pw: first⏎  second line⏎next: x⏎` | `KeyLine`, values `a b` / `first second line` |
| `? pw⏎: v⏎` | `v` is `KeyLine`, key path `pw` |
| `- pw: v⏎` | `KeyLine`, key path `[0].pw` |
| `pw:⏎  v⏎` | `OwnLine` |
| `pw:⏎  - v⏎` | `SequenceEntry`, key path `pw[0]` |
| `pw: &a v⏎`, `pw: !!str 12345⏎`, `pw: !t v⏎`, `- &a !t >-⏎  w⏎` | `Properties`; slice from the value, not the anchor or tag (spike: token `[9,15)` for `base: &x s3cr3t`) |
| `db: {user: u, pw: s3cr3t}⏎`, `keys: [a1, "b2"]⏎`, a flow mapping over three lines | `Flow` |
| `--- v⏎` and a file that is only `v` | `DocumentRoot` |
| `key: \|-⏎  l1⏎⏎next: x⏎`, `key: >+2⏎    folded a⏎  b⏎⏎next: x⏎`, `k: \|2 # c⏎   x⏎n: y⏎` | `KeyLine`, `Literal`/`Folded`, the spike's spans (`[5,14)`, `[5,27)`, `[3,15)`) |
| `copy: *x⏎` (with `base: &x s` earlier) | no item for `copy` |
| `? [a, b]⏎: v⏎` | `v` with a complex key segment; `a`, `b` are keys (`IsKey` true from the structure though the event says false) |
| `pw: one⏎pw: two⏎` | two values, both `DuplicateKey` |
| `a: one⏎---⏎b: two⏎...⏎---⏎c: three⏎` | `c` in document 3, slice `three` at `[29,34)` |
| U+FEFF + `pw: v⏎` | key `pw` (no BOM in it), value slice at `[5,6)` of the original, column 5 |
| `pw: s3cr3t␍⏎lit: \|␍⏎  x␍⏎  y␍⏎end: z␍⏎` | spike spans `[4,10)`, `[17,30)`; `lit`'s value `x⏎y⏎` |
| 64 nested `[` closed by 64 `]` / 65 nested | read / D5's depth message, line 1, column 65 |
| `pw: "abc` · `a: b⏎ c: d: e` · `a:⏎⇥b: x` · `a: "\qX"` | D5's YAML message with line 1, column 5 · line 2, column 3 · line 1, column 1 · line 1, column 4 |

A further test feeds the four error inputs with an evil value placed at the error position (`pw: "` + each
`EvilValues.Cases` value of 8 characters or more, unterminated) and asserts the exception's message is exactly D5's
text and its `InnerException` is null.

Break-it-once: (a) use the event span instead of the token span: the `Properties` slice rows fail; (b) skip the BOM
strip: the BOM row fails; (c) remove the depth check: the 65 row fails; (d) pass the `YamlException` as `inner`: the evil
error test fails.

### Task 3: the JSON reader

`TswapCore/Extract/JsonScalarReader.cs`: `internal static IReadOnlyList<ScannedScalar> Read(string displayPath, byte[] bytes)`
implementing D4 (values: strings, numbers, `true`, `false`, `null`, with `JsonType`; property names as keys); and
`TswapCore/Extract/ExtractMarkers.cs`: `internal static bool IsJsonSentinel(string value)` = `^# tswap: [A-Za-z0-9_-]+(:[a-z0-9]+)*$`
(D6). Tests, `TswapTests/Extract/JsonScalarReaderTests.cs`:

| Input | Expected |
|---|---|
| `{"password": "s3cr3t", "n": 1}` | `password` value, bytes `[13,21)`, line 1 column 14 |
| `{"pw": "a\"b\\cé\n\/😀"}` | the whole quoted token, value `a"b\cé⏎/😀` |
| `{"pw": "é😀x"}` | `[7,16)`, column 8 |
| `{"db": {"auth": {"password": "P-1"}}, "keys": ["k0", {"token": "t1"}]}` | key paths `db.auth.password`, `keys[0]`, `keys[1].token` |
| CRLF, pretty-printed, three members | lines and columns of each |
| EF BB BF + `{"pw": "s3cr3t"}` | `[10,18)`, line 1 column 8 |
| `// c⏎{ /* x */ "pw": "s3cr3t", }` in a `.json` | read |
| `{"pin": 1234}` | number, raw text `1234` |
| `{"pw": "x\uD800"}` | value undecodable (`Value` null) |
| `{"\uDC00": "v"}` | key segment undecodable |
| `{"pw": "one", "pw": "two"}` | both `DuplicateKey` |
| `"ghp_…"` alone | the root value, key path empty |
| 64 nested `[` / 65 | read / D5's depth message |
| `{"password": s3cr3t}` | `<file>: line 1, column 14: not valid JSON; nothing was changed.` |
| `{"a": 1} {"b": 2}` | not valid JSON, line 1, column 10 |

`IsJsonSentinel` rows: `# tswap: db-password` true; `# tswap: pin:plain` true; `# tswap: db password` false;
`#tswap: db` false; `# tswap: db ` false; `x # tswap: db` false.

Break-it-once: (a) let `GetString`'s exception through: the `\uD800` row fails with the reader's text, which the test
asserts never appears; (b) drop the BOM skip: the BOM row fails.

### Task 4: detection

`TswapCore/Extract/KeyWords.cs` (`internal static IReadOnlyList<string> Split(string key)`), `TswapCore/Extract/Detection.cs`
(`internal static Verdict Judge(ScannedScalar s, DetectionRules rules)` with `Verdict` = none, detected (K, V or both),
suspicious with reason), `TswapCore/Extract/DetectionRules.cs` (the built-in lists of D6 as constants; `Merge(widening, exclusions,
repository)`). Tests, `TswapTests/Extract/DetectionTests.cs`, tables:

- **Split:** `password` [password]; `dbPassword` [db, password]; `DB_PASSWORD` [db, password]; `db.password`; `APIKey`
  [api, key]; `api-key`; `accessKeyId` [access, key, id]; `password2` [password, 2]; `oauth2Token` [oauth, 2, token];
  `PaßWort` [paß, wort]; `a b` [a, b]; `` (empty) [].
- **K** (value `abcdefghijklmnop`, position key-line): hits for `password`, `dbPassword`, `DB_PASSWORD`, `passwd`, `pwd`,
  `pass`, `passphrase`, `passcode`, `pin`, `pinCode`, `secret`, `token`, `authToken`, `oauth2Token`, `apikey`, `apiKey`,
  `APIKey`, `api_key`, `accessKeyId`, `secretKey`, `privateKey`, `clientSecret`, `connectionString`, `credential`,
  `credentials`, `dsn`, `sentryDsn`, `auth`, `password2`; none for `monkey`, `keyboard`, `spinner`, `bypass`,
  `passenger`, `basicAuth`, `hostname`, `username`, `ConnectionStrings`, `description`. Take each keyword of T45's
  `RedactTests.MaskRows` (`:492-521`) that is a whole word (`password`, `TOKEN`, `api_key`, `token`) as a K row.
- **Key exclusions:** `existingSecret`, `secretName`, `secretKeyRef`, `passwordFile`, `tokenPath` with
  `abcdefghijklmnop` → silent; with `ghp_` + 36 letters → suspicious `excluded-shape`.
- **V:** a PEM key (three lines, `-----BEGIN OPENSSH PRIVATE KEY-----`); `-----BEGIN PUBLIC KEY-----` no; the JWT of
  `RedactTests` `:508`; `eyJ.x` no; each prefix plus 8 characters yes, plus 7 no, plus 8 with a space no; `sk-SK` no;
  `AKIA` + `ABCDEFGHIJ234567` yes, + 15 no, + 16 with a lower-case letter no, + 17 no; `postgres://u:p4ss@h/db` yes;
  `redis://:pw@host` yes; `https://user@host` no; `https://h/p?x=a:b@c` no; `see postgres://u:p@h/db now` yes;
  `Server=x;Password=y` yes; `Server=x; pwd=y` yes; `Server=x;Password=;` no; `MyPassword=y` no.
- **Silent exclusions:** `""`, `~`, `null`, `NULL`, `true`, `False`, `!!bool yes`, JSON `true`/`null`, `${DB_PW}`,
  `{{ .Values.pw }}`, JSON `"# tswap: db-pw"` under `password` → no verdict; `yes` under `password` → detected; YAML
  `"# tswap: other-secret"` under `password` → detected.
- **Suspicious:** `aB3dE6gH9jK2mN5pQ8rS` under `note` → `entropy`; `aaaaaaaaaaaaaaaaaaaaaaaa` no;
  `correct horse battery staple` no; `https://example.com/path/to/thing` no; `0123456789abcdef0123456789abcdef` →
  `entropy`; 19 distinct characters no; `/usr/share/java/some-library-name-x` no.
- **Keys:** a key `ghp_` + 36 letters → detected as a key; a key `password` → nothing (keys are judged by V only).
- **Rules widen and exclude:** a widening-file key word `vault token` makes `vaultToken` detected; a widening-file value
  prefix `acme_live_` makes `acme_live_12345678` detected under `note`; an exclusions-file `exclude_keys` `public key` silences `publicKey`'s K hit
  and turns a V hit there into `excluded-shape`.

Break-it-once: (a) match K by substring: `monkey` fails; (b) drop the `excluded-shape` rule: the `existingSecret` +
`ghp_` row fails; (c) drop the ≥8 rule: `sk-SK` fails.

### Task 5: rule files and `extract rule`

`TswapCore/Extract/DetectionRulesFile.cs`: `ReadWidening(DirectoryOwnerMatcher owner, string configDir, IUnixOwnership?
ownership = null)`, `ReadExclusions(TextWriter warnings)` (D8a through `ExclusionsLocation`), `ReadRepository(string
workTreeRoot)`, `Validate(…)`, `LockWidening(owner, configDir)`, `LockExclusions()`, `SaveWidening(…)`,
`SaveExclusions(…)`, `FindWorkTree(string fileFullPath)`; `TswapCore/Extract/DetectionRulesJson.cs` (the
source-generated context). The `rule` subcommands in `ExtractCommand` (D9). Tests:

- `TswapTests/Extract/DetectionRulesFileTests.cs`: every row of D8's validation table (exact message) for each file it
  applies to; each list in each wrong file → its message; a valid file of each kind loads; a symlinked repository file
  refused; a widening file mode 0664 or owned by another uid (fake `IUnixOwnership`) refused (`[UnixFact]`);
  `FindWorkTree` with a `.git` folder, a `.git` file, none.
- `TswapTests/Extract/ExclusionsFileTests.cs` (`[UnixFact]`; temp folders, fakes report owners and modes): a file and
  every folder up to `/` root's and 0755/0644 → read; one row per D8a failure, each on the file and on a folder above
  it (a link, a non-root owner, group-writable, other-writable, not a regular file, an unreadable mode) → not read, the
  exact warning line on stderr, built-in exclusions only, the run goes on; a link from `/etc` to `/private/etc` (both
  root's) → the real path is checked and read (macOS's layout); missing → no warning. On Windows (`[WindowsFact]`): no exclusions file is consulted and `rule list` says `(not supported on
  Windows)`.
- `TswapTests/Extract/ExtractRuleCommandTests.cs` (FleetMachine): `rule add` of each kind without sudo refuses (the
  "requires" rule, AGENTS.md "Sudo-refusal tests", early return when privileged); with the bypass, `key-word` and
  `value-prefix` go to the widening file (0600 on Unix) and `exclude-key` and `exclude-path` to the exclusions file
  (through the seam; 0644; `/etc/tswap` made 0755 when missing; Unix) and `rule list` shows each; on Windows the
  exclusion kinds refuse with D9's text and write nothing; a duplicate, a built-in, an invalid text, and an exclusion
  kind while the seam's folder fails D8a, refuse and leave every file's bytes unchanged; `remove` of a missing or
  built-in entry refuses; the lock held by an open `LockWidening` or `LockExclusions` makes `add` refuse with the busy
  text; `rule list` without sudo prints all four sources.

Break-it-once: (a) skip the duplicate check in `Validate`: the duplicate row fails; (b) accept `exclude_keys` in the
widening file: its row fails; (c) check only the file's owner, not the folders above: the folder rows of
`ExclusionsFileTests` fail; (d) skip `RequireSudo`: the refusal test fails.

### Task 6: `extract --dry-run`: inputs, classification, names, report, exit codes

`TswapCore/Extract/ExtractInputs.cs` (D2), `TswapCore/Extract/ExtractNaming.cs` (D7 names), `TswapCore/Extract/ExtractScan.cs`
(`internal static ExtractScan Run(IReadOnlyList<string> paths, string currentDirectory, DetectionRules rules,
string? prefix)`: files, items with action, reason, name and reused; B3's input), `TswapCli/Commands/ExtractCommand.cs`
(D1, D5, D10, D11), the `--json` records in `TswapCli/CliJson.cs`, the registry line. Tests:

- `TswapTests/Extract/ExtractInputsTests.cs`: one row per line of D2's table (symlinks `[UnixFact]`).
- `TswapTests/Extract/ExtractNamingTests.cs`: `charts/app/values-prod.yaml` + `postgresql.auth.password` →
  `app-values-prod-postgresql-auth-password`; `db.yaml` + `pw` → `db-pw`; `appsettings.Development.json` in folder
  `api` + `ConnectionStrings.Default` → `api-appsettings-development-connectionstrings-default`; `--prefix Prod` →
  `prod-…`; document 2 → `…-doc2-…`; `items[3].token` → `…-items-3-token`; a key `é` → `x`; a `[key]` segment → `key`;
  a 100-character path → 64 characters, `[0..55)` kept, `-`, 8 hex of the full name's SHA-256 (the test computes it);
  two values with one derived name → `-2`; the same value twice → one name, the second `reused: run`; every result
  passes `Validation.ValidateName`.
- `TswapTests/Extract/ExtractCommandTests.cs` (FleetMachine, in process):
  - `Privileged_Refuses` (`ElevationLookup = () => true`, Unix; on Windows the same run is not refused) with the
    design's message, exit 1, nothing read (a file that would fail to parse is given and no parse error appears).
  - `WithoutDryRun_RefusesInThisVersion`: D1's message, exit 1.
  - `NoPath`, an unknown option, `--prefix` invalid, a missing path: the D1 and D2 messages.
  - D7's table, one file per row, `--json`: `action` and `reason` as listed.
  - The text report of a fixed folder (one converted, one reused, one `block`, one `not-storable`, one suspicious, one
    Helm template, one `.xml`, inside a temp folder with a `.git` folder): stdout equals the expected text exactly,
    stderr empty, exit 3; the same with `--json`: the object equals the expected one.
  - Exit codes: only converted → 0; plus a suspicious → 2; plus a not-read file → 2; plus a left-in-place → 3; a parse
    error in the second file → 1 with stdout empty and stderr exactly D5's line.
  - A key holding a line break (`"a⏎Summary: 0": …` in JSON) prints `?` for it; a key equal to another item's value
    prints `[key]`.
  - Every exception path: a fake reader throwing `InvalidOperationException("SECRET-IN-MESSAGE")` (an internal test seam
    on `ExtractScan`) → stderr is D5's internal-error line and doesn't contain `SECRET-IN-MESSAGE`.
  - Nothing written: before and after a run the folder's file list and every file's bytes are equal, and the config
    folder gains no file.
- `TswapTests/EndToEndTests.cs` (Category E2E, through the built binary, which CI publishes with NativeAOT): a folder
  with a YAML file (a key-line value, an anchored value, a literal block, a flow mapping) and a JSON file;
  `extract --dry-run --json` exits 3, the items' actions and reasons are as expected, and no value appears in stdout or
  stderr. This runs YamlDotNet inside the AOT binary.
- `ClassicVaultRefusalTests.ArgsFor` gains `"extract" => [command, "--dry-run", Path.Combine(scratch, "file.yaml")]`.

Re-run the Release publish (Task 1) and quote it.

Break-it-once: (a) drop `[key]` masking: the line-break/value key test fails; (b) print `ex.Message` in the catch-all:
`SECRET-IN-MESSAGE` appears; (c) make the summary say converted for left-in-place: the exit-code rows fail.

### Task 7: the generated invariant test

`TswapTests/Extract/ExtractInvariantTests.cs`: one deterministic generator (`new Random(171)`, no clock) over the input
shapes, run through `extract --dry-run --json` and the text form in process (FleetMachine), with per-shape counters and
floors (brief-writer rules: one invariant, one generated test).

**Shapes, YAML:** style plain, single, double, literal, folded; for blocks, chomping clip, `-`, `+` and indentation
indicator none or `2`; position key-line, explicit key, sequence entry, own line, flow on one line, flow over lines,
document root; properties none, anchor, tag, both, anchored parent mapping aliased elsewhere; a trailing comment (block:
a header comment); LF and CRLF, with and without a BOM; one or three documents (the value in document 1 or 3); a
duplicate key; a quoted key holding `# tswap: x` before the value on its line; a V-shaped key. **JSON:** object member,
nested member, array element, root value; string and number; plain, `\uXXXX`-escaped and `\/` spellings; a comment before
and after, a trailing comma; BOM; CRLF; a duplicate key; a lone surrogate escape; a V-shaped key.

**Values:** every `EvilValues.Cases` value in every style that can write it exactly (the generator's own rules: plain
only for `^[A-Za-z0-9][A-Za-z0-9_.-]*$`; single-quoted for values without control characters or line breaks;
double-quoted with escapes for all; blocks only for values made of printable lines; JSON escaped for all), plus a
generated 10-digit number, a generated 16-character `alnum` value (a letter first), a 65,537-character value, a `ghp_`
value under a neutral key (V), an entropy value under a neutral key (suspicious) and excluded values (`${X}`, `true`,
empty). Detected values sit under `password`. Filler keys and values (`name: app`, `replicas: 3`) trigger nothing;
generated key names pass `EvilValues.NameIsSafeFor` for every value in the file. Several planted values per file.

**For every generated file and planted value:**

- **I1:** exactly one item at the planted line and column, with the action and reason that D7's table gives for the
  planted shape (the generator's oracle; precedence as in D7); suspicious values `suspicious`; excluded and filler
  values no item; no other item.
- **I2:** the reader's span slices exactly the text the generator wrote for the token (a block: from its indicator to
  the start of the line after its last written line, blank lines of `+` included), and the scalar's value equals the
  planted value.
- **I3:** no form of any planted value of 8 characters or more appears in stdout, stderr or the `--json` output: the
  texts of `SecretVariants.For(value)`, the token text the generator wrote, and `JsonEncodedText.Encode(value)` with the
  default and the `UnsafeRelaxedJsonEscaping` encoder. (Shorter values are covered by I1 and I2 only, as `run`'s
  masking treats them, `Validation.cs:168`.) The failure names the case and shape, never the value.
- **I4:** the exit code follows D11 from the counts.
- **I5:** every file's bytes and the folder's listing are unchanged, and the config folder gains no file.

**Floors:** each (style, position) pair the generator can write at least 3 times; each value of every other dimension
at least 20 times; each D7 reason and each action at least once per format where it applies; each `EvilValues.Cases`
case at least once. A counter below its floor fails the test, naming it. The whole test stays under 20 s on a
developer machine (pick the file count and values per file to fit; say what you picked in the commit message).

Break-it-once: (a) classify anchored values as `KeyLine`: I1 fails with a count; (b) drop `[key]` masking: I3 fails on
the V-shaped keys; (c) set one floor's generator branch to never fire: the floor fails.

### Task 8: docs (last)

- `docs/commands.md`: the generated `### extract` block (regenerate as `CommandReferenceTests` says); the sudo table
  gains `extract rule add` (sudo, "Changes tswap's detection rules: an exclusion decides what extract never stores"),
  `extract rule remove` (sudo, as above), `extract rule list` (no, "Reads the rules; changes nothing"), and the
  sentence before it counts six mixed commands with an `extract` bullet ("marked without `sudo`: it refuses sudo; only
  `extract rule add|remove` need it"); a new section `## Finding secrets in config files (`extract`)`: the dry run in
  this version, D2's inputs, D6's rules (the lists, the exclusions, entropy), D8's two files and their validation, D9,
  D10's report and `--json` shape, D11's exit codes, and that no value or derived form is ever printed; the Files section
  gains `detection.json` and `detection.json.lock` (config folder) and `/etc/tswap/detection-exclusions.json` and its
  `.lock` (Linux and macOS).
- `AGENTS.md`, "Privilege Boundary": `extract` in the no-sudo list ("refuses sudo; a dry run in 0.4's first step"),
  `extract rule add|remove` in the requires-sudo list.
- `docs/security-model.md`: a short subsection "Detection rules for `extract`": exclusions live only in
  `/etc/tswap/detection-exclusions.json`, read only when it and every folder above it are root's and not group- or
  other-writable (D8a; a file failing that is ignored with a warning); no exclusions on Windows; the widening and
  repository files can only add detection, and like every file in the config folder the widening file can be edited by a
  process running as the vault user (`:896`'s limit), which can at most take widening rules away.
- `TswapTests/Docs/CommandReferenceTests.cs`: `MixedCommands` gains `"extract"`; `SudoTableDrive` gets drivers for the
  three rows. A new fact `Subcommands_Extract` asserts `["rule"]` (no existing assertion changes).

British spelling; `SpellingTests` and the doc-link tests pass.

## Existing tests

No existing assertion changes. Sanctioned test-data changes: `ClassicVaultRefusalTests.ArgsFor` (an `extract` row, Task
6) and `CommandReferenceTests.MixedCommands` plus `SudoTableDrive` (Task 8). `CommandReferenceIsCurrent` passes after
the regeneration of docs/commands.md. If any other existing test fails, stop and report.

## File ownership

| File | Change |
|---|---|
| `TswapCore/TswapCore.csproj`, `TswapCore/packages.lock.json`, `TswapCli/packages.lock.json`, `TswapTests/packages.lock.json` | YamlDotNet (Task 1) |
| `TswapCore/Yaml/*` | new: scanner and source helpers (Task 2) |
| `TswapCore/Extract/*` | new (Tasks 2-6) |
| `TswapCli/Commands/ExtractCommand.cs` | new (Tasks 5, 6) |
| `TswapCli/CommandRegistry.cs`, `TswapCli/CliJson.cs`, `TswapCli/CommandContext.cs` (doc comment only) | Task 6 |
| `TswapTests/Build/YamlDotNetUsageTests.cs`, `TswapTests/Extract/*` | new |
| `TswapTests/EndToEndTests.cs`, `TswapTests/ClassicVaultRefusalTests.cs`, `TswapTests/Docs/CommandReferenceTests.cs` (and its `SudoTableDrive`) | Tasks 6, 8 |
| `docs/commands.md`, `docs/security-model.md`, `AGENTS.md` | Task 8 |

Not touched: `Apply.cs`, `Check.cs`, `RunCommand.cs`, `ToCommentProcessor.cs`, `Redact.cs`, `BrokerConfigFile.cs`, the
prompt text (`tswap prompt`; B3 adds the skill rule).

## Out of scope

Ingest and the vault (B3): no vault unlock, no reuse by fingerprint, no `vault`/`previous` reuse, no fields, no
`style-not-exact`, `elsewhere` or set-aside reasons. Any file write, the rewrite and its verification (B3, B4). The marker
grammar and the fill engine (B2). Block, node and flow conversion (B5). `check --plaintext` (B6). XML, Helm templates,
`.env`, `.properties`. An operator mode under sudo.

## Amendment history

- r0 (2026-12-04): first draft.
- r1 (2026-12-04, controller ruling): T72 owns the shared YAML layer and T73 consumes it. Task 2 gains A1
  (`Open(…, withComments)`), A2 (`YamlTokenKind.Comment`), A3 (`YamlSource.MaxDepth`), the rule that the scanner only runs
  under the Parser, and their tests (`pin: x: y` included).
- r2 (2026-12-04, owner decisions on #171): exclusions move to the root-owned `/etc/tswap/detection-exclusions.json`
  (D8, D8a: real path, every folder up to `/` root's and not group- or other-writable, else ignored with a warning; no
  exclusions on Windows); the config folder's `detection.json` holds only widening lists; `extract rule add|remove`
  write each kind to its file (D9); the residual-risk text (D12, Task 8) says the anti-goal now holds for exclusions;
  `exclude_paths` skips count as not read, exit 2 (kept).
