# Brief B6: `tswap check --plaintext` finds stored values left in files (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4.0. Issue #171 (design `docs/design/2026-12-171-bootstrap-design.md`, "Leftovers and `check
--plaintext`", approval 3, and the Briefs table row "B6 `check --plaintext` | statuses `plaintext` and `unreadable` |
(none; `SecretMatcher` exists) | any time, before B3").

**Base.** `origin/main` at 345ae68 (PR #520, T73, merged); branch `brief/b6`; every citation is at 345ae68. If the base
has no `Check.SecretStatus.BadMarker`, stop and report.

Read AGENTS.md and CLAUDE.md first, then:

- `TswapCli/Commands/CheckCommand.cs` (all of it: the argument check `:15-18`, the marker scan `:20`, the early return
  with no markers `:22-32`, the unlock `:34-35`, the metadata load `:40-43`, `WriteText` `:52-100`, `WriteJson`
  `:104-139`);
- `TswapCore/Check.cs` (`ScanFile` `:34-73` with its silent skip `:38-46` and T73's JSON path `:48-51`, `ScanJson`,
  `ExcludedDirs` `:176-177`, `ScanPath` `:184-197`, `EnumerateFiles` `:200-212`);
- `TswapCli/Commands/RedactCommand.cs:21-27` and `TswapCli/Commands/FingerprintRedaction.cs:19-28` (the metadata-only
  unlock and the fail-closed matcher: unreadable records and records without fingerprints refuse);
- `TswapCli/FingerprintTexts.cs:50-53` (the refusal text);
- `TswapCore/SecretMatcher.cs` (`Redact` `:44-48`, `ViewHits` `:65-87`, `Entries` `:897-923`, `Select` `:948-963`);
- `TswapCore/Fingerprints/TokenBoundary.cs` (`ShortValueMatching` `:6-16`, `IsDelimited` `:46`);
  `TswapCore/Fingerprints/SecretVariants.cs:97-115` (the variants: plain, white space stripped, base64, base64url);
- `TswapCore/Extract/ScannedModel.cs` (`ScannedScalar` `:79-89`, `ScannedComment` `:92-96`, `ReadResult` `:119`),
  `TswapCore/Extract/YamlScalarReader.cs:18`, `TswapCore/Extract/JsonScalarReader.cs:24` (T72's readers: they never
  throw for input and keep no input text in a failure; JSON lines count LF only, `:36-40`);
- `TswapCore/Broker/BrokerNative.cs` (`RealPath` `:186`, `LStat` `:224-264`);
- `TswapCli/CliJson.cs` (`CheckEntry` `:19-21`, `CheckReport` `:23`, `WhenWritingNull` in the source-generation options);
- `TswapCore/Validation.cs` (`TerminalSafeLine` `:108`, `ShortValueLength` `:177`);
- tests: `TswapTests/RedactWithoutDecryptingTests.cs` (the vault seams `ValueDecrypted`/`RecordDecrypted`,
  `InitFormatTwo`, the refusal text `:76-78`), `TswapTests/CommandArgumentErrorTests.cs:17-53` (`ErrorLine` uses
  `Environment.NewLine`), `TswapTests/FieldCommandTests.cs:43-45` (the `Lf` helper), `TswapTests/RecordVaultTestSupport.cs`
  (`InitRecordVault` `:38`, `InitFormatTwoVault` `:46`, `Fingerprints` `:121`), `TswapTests/SimulatedYubiKeyService.cs`
  (`Challenges` `:46`), `TswapTests/FleetMachine.cs` (`PathOf` `:130`).

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you changed
and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No hardware suites,
`ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with `Co-Authored-By: Claude Opus 5.5
<noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase. Stop and report when the brief can't be built
as written. **One existing assertion changes**, named in Task 2 (the `check` usage string); no other existing test's
assertion may change: if one fails, stop and list it. No message, report line and no custom test failure text contains
a secret value, its base64 or any part of it: tests compare findings (path, line, token, problem) and assert whole-text
equality with `Assert.True(equal, "<case name>")`, never with an assertion that prints both texts. Nothing in this brief
reads the clock; no test sleeps.

**Test first, in every task:** write the tests below, run them and quote the failures, then write the code. A test
that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the evidence.

**Writing the fixtures.** Every fixture file is written as bytes (`File.WriteAllBytes` of an explicit UTF-8, UTF-16 or
raw byte array), so its line endings and escapes are exactly those in the tables on every OS. In this brief a `\x61` or
`\u0061`-style escape inside a YAML or JSON spelling means the file holds the backslash and the letters (C#: a verbatim
or raw string literal), never the decoded character.

## What is wrong (evidence)

`check` only reads markers. It never looks for a stored value in a file, and with no marker it doesn't open the vault at
all (`CheckCommand.cs:20-32`). The flag the design names doesn't exist, and any argument after the path is ignored
(`args is not [var path, ..]`, `:17`), so `check <file> --plaintext` today **passes silently**.

Reproduced at 5d8f389 with a throwaway test (not committed; `check` is the same at 345ae68 apart from T73's marker
words): `FleetMachine` + `InitRecordVault`, `ingest db` = `Kv8-moth-Rain-27`, then

| Run | Exit | stdout |
|---|---|---|
| `check a.yaml` (`password: Kv8-moth-Rain-27`) | 0 | `No # tswap: markers found.` |
| `check b.yaml` (`x: ""  # tswap: db` then `old: Kv8-moth-Rain-27`) | 0 | `✓ db (line 1)`, `Summary: 1 ok, 0 warning(s), 0 missing` |
| `check b.yaml --plaintext` | 0 | the same as the row above |
| `check a.yaml extra` | 0 | `No # tswap: markers found.` |

The design's agent rule (B3) makes `check --plaintext` passing a necessary condition before an agent reads files that
`extract` left plaintext in. Today that check would pass on a file holding the plaintext.

## Decisions

- **D1, what plaintext is.** A text span where `redact` would put a label: the same metadata matcher
  (`FingerprintRedaction.Matcher`), the same selection (`SecretMatcher.Select`: every variant, the line-ending views,
  longest first, overlaps resolved), and short values (under `Validation.ShortValueLength`, 8) only as a whole token
  (`ShortValueMatching.WholeToken`'s rule, `TokenBoundary.IsDelimited`, which `Select` already applies). Every value
  version the index holds counts: the current value (`NAME`), the previous one (`NAME:previous`), and a value a merge
  set aside (`NAME:discarded`). A burned value counts too: it is still a stored value in plain text. The name reported is
  that token. This adds no disclosure: `redact` already labels the same spans with the same tokens.
- **D2, where it looks.** Every regular file the walk reaches (D4). The raw text of every file is scanned. Two
  families of file are also decoded, each taken from the code's own rule rather than a list restated here:
  - **YAML:** the name's last part (after the final `.`, ignoring case) is `yaml` or `yml`, the rule
    `CommentlessFiles` applies before anything else (`CommentlessFiles.cs:37-40`), so `x.json.yaml` is YAML. Read with
    `YamlScalarReader`, given **the same decoded text** the raw scan used.
  - **JSON:** every other file `CommentlessFiles.ByName(path)?.Format == "JSON"`, the rule `Check.ScanFile` already
    uses for markers (`Check.cs:49`): a name part after the first `.` in `CommentlessFiles.JsonParts`
    (`CommentlessFiles.cs:17`, today `json`, `jsonc`, `json5`, `jsonl`, `ndjson`, `json-seq`), so `values.json.tmpl` too.
    Read with `JsonScalarReader`, given the UTF-8 bytes of the decoded text (zeroed with `Array.Clear` in a `finally`,
    as `Check.ScanJson` does). When the whole-text read fails and the text has more than one non-empty line, each
    non-empty line (split on D3's line rule, a leading U+001E record separator dropped) is read as its own JSON
    document, and the file decodes when every line does (JSON Lines, NDJSON, RFC 7464 sequences); each scalar's offset is then
    that line's character start in the decoded text plus its own offset within the line, so D3's line lookup and
    order work on the whole file. A JSON5 file (unquoted keys, single quotes) the reader refuses is `NotJson` (D6).
    A file `ByName` calls XML is raw-scanned only, like any other format. Then each decoded scalar (values and keys) is scanned on its own, so an escaped
  spelling (`"Kv8-moth-R\x61in-27"`, `"Kv8-moth-R\u0061in-27"`, `'it''s-…'`, a folded or block scalar) is found; and
  each decoded scalar value holding a space, tab, CR or LF is scanned once more with those four characters removed,
  which matches the matcher's white-space-stripped variant of a multi-line value that YAML folding turned into spaces.
  Comments are covered by the raw scan: the readers don't decode comment text (YAML and JSON have no escapes in
  comments), so the raw scan already sees exactly what is there, and they get no second scan (controller ruling on
  MiMo r2 F1). JSON number, `true`, `false` and `null` tokens can't hold an escape, so the raw scan is enough for them (the
  reader does give them an ASCII `Value`, which D6's null rule doesn't look at). No other format is decoded (the design's stated limit).
- **D3, one report per place.** Per file, each `(line, token)` is reported once. Lines are counted on one rule for both
  scans, from one table of line starts built once per file over the decoded text (a hit's line is a binary search in
  it): line breaks are `\r\n`, `\n` and a lone `\r`, over the decoded text. The raw scan reports the line of the
  span's first character. A decoded hit is reported at the line of its scalar's start offset (YAML:
  `Start` is a UTF-16 offset into the text given, which has no BOM; JSON: `Start` is a byte offset into the UTF-8 bytes,
  turned into a character offset by counting characters incrementally over the scalars in `Start` order, so the
  conversion is linear in the file however many hits it has), so a CR-only JSON file gets the
  same lines from both scans (the reader's own `Line` counts LF only and is not used). A decoded hit is reported **only
  for a token the raw scan didn't find anywhere in that file**: a token found raw is the same occurrence seen twice, and
  any other escaped copy of it shows up on the next run once the raw one is gone (the exit code is 1 until then either
  way).
- **D4, the walk.** `--plaintext` walks every folder below the root, at any depth, with an explicit stack (no
  recursion), **`.git` included** (controller ruling, MiMo r4 I-1: `.git/config` can hold an `http.extraHeader` token,
  `.git/COMMIT_EDITMSG`, `.git/logs/` and hooks can hold a pasted value). The one exception: an entry named exactly `objects` or `lfs` (ordinal: these are the names on disk, as the
  listing returns them on every OS) **whose parent folder is a git directory** is not walked or followed, because it
  holds git's object store or LFS content, binary and large; each is **counted** (`skippedGit`) and shown. A *git
  directory* is a folder holding a regular file `HEAD` and a folder `refs` (git's own test for one), whatever the
  folder is called: `.git`, a bare repository's `project.git`, a submodule's `.git/modules/m`, or a root given inside
  any of them (GLM r5 M-2); an `objects` folder anywhere else is walked. An `objects` that is a link (an alternate
  object store) is counted the same way, not followed. **Residuals:** committed history lives in the object store and
  is never checked, so a value committed and later removed from the working tree is found only by a history scanner;
  `lfs` holds LFS files' content as is (not compressed), so a value in an LFS-tracked text file is found in its
  working-tree copy but not in `.git/lfs` (GLM r5 M-3). The root itself is always walked, whatever its
  name. It does **not** take plain `check`'s skips of `bin`, `obj` and `node_modules` (or `.git`) for the
  plaintext scan (`Check.cs:176-177`; design, GLM r4 M8). Hidden files and folders are walked: a folder is listed with
  `new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false, RecurseSubdirectories = false,
  ReturnSpecialDirectories = false }` (.NET's default options skip dot-names on Unix and `Hidden`/`System` entries on
  Windows), the whole listing materialised inside one `try`. Within a folder, entries are visited in ordinal order of their names
  (depth-first, so `a/x` comes before `a-b/x`), **one at a time: each entry is classified and then, if it is a regular file, opened and scanned before the next entry
  is classified** (no pass classifies a whole folder first). Each entry is classified **without following links**,
  before it is opened, and **every outcome is either
  scanned, walked, counted or reported**; none is dropped:

  | Entry | Unix (`BrokerNative.LStat`) | Windows (`FileSystemInfo`) | Outcome |
  |---|---|---|---|
  | regular file | `Regular` | no `Directory`, no `Device`, `LinkTarget` null | read (D5) |
  | folder | `Directory` | `Directory`, `LinkTarget` null | walked (or, for `objects`/`lfs` inside a `.git`: counted, not walked) |
  | link | `Symlink` | `LinkTarget` non-null (a symbolic link or a junction) | D4a |
  | other | `Socket`, `Other` (FIFO, device) | `Device` | `unreadable` `NotRegular`, never opened |
  | name not readable (Unix only) | the listed name holds U+FFFD (a Linux name that isn't valid UTF-8, which .NET decodes lossily, so `LStat` of it would say `Missing`); checked before `LStat`. A name that really holds U+FFFD is refused the same way (fail-closed; docs limits) | not applied: Windows names are UTF-16 and a U+FFFD in one is read normally | `unreadable` `CouldNotExamine` |
  | gone | `Missing` (deleted after the listing) | `FileNotFoundException`/`DirectoryNotFoundException` | `unreadable` `Vanished` |
  | unknown | `LStat` null (any other error, e.g. `EACCES`) | `IOException`/`UnauthorizedAccessException` from the attributes or `LinkTarget` | `unreadable` `CouldNotExamine` |

  On Windows a reparse point that is **not** a link (`LinkTarget` null: a OneDrive Files On-Demand placeholder,
  deduplication, Projected FS) is a file or folder by its `Directory` attribute and is read or walked like any other;
  reading a cloud placeholder may make the sync client download it (stated in the docs).

  **D4a, a link is never followed.** `final = info.ResolveLinkTarget(returnFinalTarget: true)`:
  - it throws `IOException` or `UnauthorizedAccessException` (a loop, too many levels, a denied folder), returns null,
    or `final.Exists` is false (dangling, or a target that can't be examined): `unreadable` `LinkUnresolved`. A link
    whose target can't be reached is never a silent skip;
  - otherwise its real path is `BrokerNative.RealPath(link)` (Unix; null gives `LinkUnresolved`) or
    `Path.GetFullPath(final.FullName)` (Windows). Inside the root's real path and not at or below an entry the walk
    doesn't enter (D4's `objects`/`lfs` in a git directory, tested on the target's real path, segment by segment from
    the target up; on Windows and macOS those names compare `OrdinalIgnoreCase` here, because a link's target text keeps
    whatever case it was written in, GLM r4 M6, which can only report more): not followed and **counted**
    (`skippedLinks`), because the walk reaches the target on its own. Inside but at or below such an entry
    (`l.txt` → `.git/objects/ab/cd`), which the walk never enters: `unreadable` `LinkIntoGitObjects`. Outside: `unreadable` `LinkOutside`. In every case the target is never opened.
  - "Inside": equal to the root's real path, or starting with it followed by the directory separator, where the
    separator is appended only when the root doesn't already end with one (so a root of `/` contains everything);
    **ordinal on every OS** (MiMo r5 F5: `OrdinalIgnoreCase` on macOS let a link to a case-twin sibling folder on a
    case-sensitive APFS volume count as inside, a narrow fail-open; ordinal can only turn a same-folder link spelled in
    another case into `LinkOutside`, reported, never a miss). Residual, noise only: on Windows `Path.GetFullPath`
    doesn't resolve a linked folder *inside* a path, and a target may be spelled in another case, so an inside link can
    be reported `LinkOutside` (exit 2, never a miss).

  **The root** (the path given). Before the vault is unlocked: its real path is `BrokerNative.RealPath(path)` (Unix) or
  `Path.GetFullPath` of the path, or of `ResolveLinkTarget(true)` when it is a link (Windows). If that fails because
  nothing is there (Unix `LStat` of the path, or of a link's target, is `Missing`; Windows: neither `File.Exists` nor
  `Directory.Exists`): `Path not found: <path>`, exit 1, the text `Check.ScanPath` uses. Any other failure (Unix:
  `RealPath` null with the path present; either OS: `IOException`, `UnauthorizedAccessException`, `ArgumentException`
  or `NotSupportedException` from the resolution, e.g. a character Windows forbids):
  `Can't resolve the real path of <path>; nothing was read.`, exit 1. The real path is then classified as an entry:
  a regular file is scanned alone, a folder is walked, anything else is refused: `<path> is not a regular file or
  folder; nothing was read.`, exit 1. A link given as the path is followed, as plain `check` follows it. Reported file
  paths are built from the path as given (`Path.Combine` with the entry names), so they read as the user wrote them.
- **D5, reading a file.** A regular file is opened read-only (`FileShare.Read`), after its classification. The read
  buffer is sized from the entry's length (plus one, capped at `MaxScanBytes + 1`), grows by doubling only when it is
  full (up to that cap), and only the bytes read are cleared, so a tree of small files costs no 16 MiB clear per file
  (GLM r4 M4). At most `MaxScanBytes + 1` bytes are read (16 MiB, `16 * 1024 * 1024`): a file that yields more is `unreadable`
  `TooLargeToScan` and its text is not scanned, so a file that grew after the listing can't take more memory. The bytes
  are decoded as `File.ReadAllText` decodes: `new StreamReader(new MemoryStream(bytes, 0, n), Encoding.UTF8,
  detectEncodingFromByteOrderMarks: true).ReadToEnd()`, reader and stream in `using` (a BOM selects UTF-8, UTF-16 LE/BE
  or UTF-32 and is dropped; otherwise UTF-8, invalid bytes become U+FFFD). The byte buffer is zeroed in a `finally` on
  every path: after decoding, after `TooLargeToScan`, and after a read that failed part way. A `FileNotFoundException` or
  `DirectoryNotFoundException` while opening is `Vanished` (on both OSes, so a file deleted between classification and
  open gives the same text as one deleted before); any other `IOException` or `UnauthorizedAccessException` while
  opening or reading is `unreadable` `CouldNotRead`; the exception's message is
  never kept or printed. A folder whose listing throws `DirectoryNotFoundException` or `FileNotFoundException` is `Vanished` (GLM r4 M5); one
  whose listing throws any other `IOException` or `UnauthorizedAccessException` is `unreadable` `CouldNotList`; either
  way nothing under it is
  walked. Any other exception propagates (exit 1 through `CliRunner`).
  **Residuals, stated once here:**
  - a file over 16 MiB is never searched for plaintext. It is reported, so the run exits at least 2, but a value in it
    stays unfound until the file is split or checked another way. The limit exists because `redact`'s line-ending
    views cost about 2n characters and 4n ints each: for 16 MiB of text the peak is roughly 0.4 to 0.75 GB;
  - a file in a legacy encoding (UTF-16 or UTF-32 without a BOM, Latin-1, …) is read as UTF-8, so a non-ASCII value,
    or any value in a UTF-16 file without a BOM, isn't found;
  - between classification and open, an entry swapped for a FIFO makes the open block (the run hangs, it never
    passes), and one swapped for a link is read through the link (a value found there is reported under the entry's
    path; nothing is printed). The hardened open that closes both (`O_NOFOLLOW | O_NONBLOCK`, per-architecture flag
    values) is out of scope.
- **D6, YAML and JSON that don't decode (controller correction, 2026-12-07, after GLM r1 C1).** Can the escaped
  spellings be matched on the raw text instead, so a parse failure needn't be reported? **No, not exhaustively.** JSON
  lets every character be written as itself or as `\uXXXX` with each hex letter in either case, so a 16-character value
  has at least 2^16 spellings, and more with `\/` and surrogate pairs; YAML double-quoted adds `\x`, `\u`, `\U`, escaped
  line breaks and folding. The matcher confirms exact strings by keyed HMAC (`FingerprintIndex.Scan`), so each spelling
  would be its own fingerprint entry per value version: not feasible, and a partial set would not be a proof. So a
  YAML or JSON file (D2) whose escaped spellings weren't looked for is `unreadable` (exit 2), because it
  couldn't be fully checked; its raw text is still scanned and its raw hits reported:
  - larger than `MaxParseBytes` (4 MiB, as T72's `extract` inputs; exactly that is parsed), counted in the file's
    bytes as read (before decoding; the same count `MaxScanBytes` uses): `TooLargeToParse`, line 0;
  - its reader returns a `Failure` (`parse-error`, `too-deep`, `internal-error`): `NotYaml` or `NotJson`, at line 0
    (a file whose decoded text is empty or white space only isn't read by the reader at all: nothing can hide in it);
  - (JSON) the read succeeds but a string or property name couldn't be decoded: a scalar with `IsKey` or
    `JsonType == JsonTokenType.String` whose `Value` is null (`JsonScalarReader.TryGetString` returns null, for
    example, for an unpaired surrogate escape `\uD800`; the read is then not a `Failure`): `NotJson`, line 0, once per
    file. YAML has no such case: its scalar `Value` is never null (`YamlScalarReader`'s builder `Value` is `required
    string`). An escape YamlDotNet can't decode either fails the parse (the `Failure` row) or decodes into the string,
    which is then scanned; either way the file is checked or reported, never passed unchecked (pinned by a walk row).

  **Cost:** a Helm chart's `templates/*.yaml` (Go template syntax, not YAML) never passes: each is `unreadable` and the
  run exits 2. The way through is to check the rendered output, or the values files alone (`extract` also lists Helm
  templates as not read, T72b). Other formats (`.env`, `.toml`, …) stay the design's stated limit: raw text only, not
  reported.
- **`unreadable` means:** the entry couldn't be read, examined or fully checked: every row of D4's table that says so,
  D4a's two link outcomes, D5's read, listing and size outcomes, and D6's YAML/JSON outcomes. Nothing else.
- **D7, statuses and exit codes.** Two new statuses: `plaintext` (`✗`, counted with `missing` for the exit code: 1)
  and `unreadable` (`⚠`, counted with the warnings for the exit code: 2). Precedence, whole run:

  | Condition | Exit |
  |---|---|
  | usage error; path not found or refused (D4 root); a vault refusal (unlock, an unreadable record, records without fingerprints) | 1, nothing scanned |
  | any `missing`, `bad-marker` or `plaintext` | 1 |
  | otherwise any `burned`, `data-not-base64` or `unreadable` | 2 |
  | otherwise | 0 |

- **D8, one walk, the vault first.** With `--plaintext` the command checks the root (D4), then unlocks and builds the
  matcher **before reading any file**, with the vault's lines **held** for the whole run (D8a): `ctx.Unlock(config,
  warnIfNoTouch: false)` (as `check` today), `ctx.OpenVault(key, held)`,
  `FingerprintKeys.Derive`, `FingerprintRedaction.Matcher(ctx, view, keys, "check --plaintext", changesFile: false)`
  (which loads the metadata and runs `ThrowIfAnyUnreadable("check --plaintext")` itself). The conflict summary,
  `ConflictWarnings.Summary(ctx, view.LoadAll(FormatTwoRecords.Skip).Records, matcher.RedactName)` (as
  `RedactCommand.cs:27`, plus D11's redaction), is printed at the end, after the held lines (D8a), so it leaves out the
  secrets `ForSecret` has just named, as it does today. A vault with
  records lacking fingerprints refuses with `'check --plaintext' recognises secrets by their fingerprints, and N
  record(s) in this vault have none yet (…). … The file was not read.`, exit 1, and the sentence is true. No value is
  decrypted. Then **one** walk, `PlaintextScan.Scan`, reads every file once; **the markers come from the same text**
  (`Check.ScanContent`, Task 1), for every regular file read whose path below the root has no folder in plain
  `check`'s `ExcludedDirs` (`.git`, `bin`, `obj`, `node_modules`, `OrdinalIgnoreCase` as today): the plaintext scan
  reads `.git`'s files, but the marker scan keeps plain `check`'s skips, so no marker is reported from `.git`. `Check.ScanPath` isn't called,
  so plain `check`'s walk never opens a FIFO, a device, a link's target or an unlistable folder under `--plaintext`.
  For a tree with no links, no non-regular entries and nothing unreadable, the marker results equal plain `check`'s
  (pinned in Task 2). Where they differ, `--plaintext` is the stricter: an unreadable file is reported instead of
  skipped, and a file behind a link inside the root is checked once, under its own path.
- **D8a, the vault's lines are held for the whole run (controller rulings on GLM r4 C1 and MiMo r5 F1).** Loading the
  metadata (`FingerprintRedaction.Matcher` calls `view.LoadAll`, `FingerprintRedaction.cs:21`) prints lines that name
  secrets before any matcher exists, and a later lookup (`Check.CheckMarkers` → `VaultView.Find` → `OpenSecret`,
  `RecordVaultStore.cs:739`, `:833`) can print more (GLM r5 M-1). A name can be a stored value (D11), so under
  `--plaintext` none of them is written directly. The vault's writers, from the code:

  | Writer | Lines (examples) | Names a secret |
  |---|---|---|
  | the `warnings` writer `VaultView` passes to `RecordVaultStore.LoadMetadata` (`VaultView.cs:52`, `CommandContext.cs:371-372`) | in `LoadMetadata`: `CopyNote` (`RecordVaultStore.cs:2344`, `:2355`), `WarnNewerLineage` (`:2346`, `:2357`), the unreadable texts and count (`:2391`, `:2394`), `YearAheadText` (`:2397`), `WarnUnusableCopy` (`:2452`); the format 2 path (`:1624-1685`) | yes (`CopyNote`, newer lineage), no (the rest: file names, counts) |
  | the store's own `_warnings` (`RecordVaultStore.cs:74`, set at construction to stderr, `CliHost.cs:84`) and the seen state's `Warnings` (`RecordVaultStore.Seen.cs:23`, `:53`, `:285`) | rollback reports through `ReportAll`/`ReportRecord`/`WarnRecord` (`RecordVaultStore.Seen.cs:358-403`): `SeenFloor.OlderWarning`, `MissingWarning`, `R4Lines`, `NewerLineageWarning`, `Summary` (`SeenFloor.cs:202-320`); `SeenState`'s file warnings, `WarnOnce` notices and `WriteFailed` (`SeenState.cs:112-115`, `:369`, `:475`, `:484`); `OpenSecret`'s lines (`RecordVaultStore.cs:739-833`) | yes (`OlderWarning`, `R4Lines`, `NewerLineageWarning`, `Summary`) |
  | `RecordVaultStore.ConflictCreated` (`:89`, wired to `ConflictWarnings.ForSecret` at `CommandContext.cs:70`; raised at `:831`, `:1685`, `:2361`, `:2655`) | `ConflictWarnings.ForSecret`'s lines (`ConflictWarnings.cs:19-36`, `:62-80`) | yes |

  Two more lines print during the load, **directly and not held**, because they name no secret (`FingerprintTexts.cs:26-63`,
  verified): `FingerprintTexts.NoteOlderVariants` (inside `Matcher`, a count and a fix command) and
  `FingerprintTexts.WarnFormatTwo` (in the command's `finally`, a count and a fix command). They print before the held
  lines; the order on stderr differs from the load order, which is cosmetic (MiMo r5 F2).

  **The mechanism, one rule for the whole run:**
  - `TswapCli/HeldOutput.cs` (new): a `TextWriter` that keeps each written line, in order, as a held item (text written
    with embedded line breaks, such as `R4Lines` joined with `Environment.NewLine` in one `WriteLine`,
    `RecordVaultStore.Seen.cs:376`, is split into one item per line), and a `Hold(RecordMetadata)` that keeps a conflict
    callback as an item in the same list. `Count` is the number of items, text lines and conflict callbacks together.
  - `CommandContext.OpenVault(byte[] key, TextWriter warnings)`: an overload that passes `warnings` instead of
    `Console.Error`; the existing overload calls it with `Console.Error`.
  - `RecordVaultStore.HoldWarnings(TextWriter writer, Action<RecordMetadata> conflictCreated)`: returns an
    `IDisposable` that sets `_warnings` (which a `SeenState` created later inside the scope picks up,
    `RecordVaultStore.Seen.cs:23`), the existing `SeenState`'s `Warnings` if there is one, and `ConflictCreated`, and
    restores all three on `Dispose`. The `--plaintext` path opens it right after the root check and **disposes it last,
    in the command's `finally`, after the flush below**, so no vault line and no conflict callback runs unheld at any
    point of the run.
  - **The flush**, in the command's `finally`, before the scope is disposed:
    - when the matcher exists: each held item is written to stderr in order: a text item as
      `Validation.TerminalSafeLine(matcher.RedactName(line))` (`TerminalSafeLine`, not `Printable`, so the lines' own `⚠`
      stays; every control character still becomes `?`), a conflict item through `ConflictWarnings.ForSecret(ctx, record,
      matcher.RedactName)`. `ForSecret` gains the same optional redact as `Summary`, applied before `Printable` to
      **both** of its name sites, the warning line's name (`ConflictWarnings.cs:64`) and the in-memory-merge suffix
      (`:34`); other callers are unchanged. Then the conflict summary (D8);
    - when the matcher doesn't exist (`ThrowIfAnyUnreadable`, the no-fingerprints refusal, any other exception before
      it): **none** of the held items is printed. When `Count` > 0, one fixed line goes to stderr: `⚠ N vault notice(s)
      withheld: tswap couldn't check them for stored values. Run '<prefix> conflicts' or a plain '<prefix> check <path>'
      to see them.` (the path through `TerminalSafeLine`); then the exception reaches `CliRunner` (D11's exception rules).
      **Residual (GLM r5 M-4):** a once-only notice held and withheld this way, such as the seen state's upgrade notice
      (`WarnOnce`), is already marked shown and won't print again.
  - Prompts and notices from `ctx.Unlock` (touch, PIN, device choice) are **not** held: they must reach the user live,
    and they name no secret (D11).

  Every vault line in the code reaches one of the three writers above or is one of the two exempt `FingerprintTexts`
  lines; the implementer greps `WriteLine` in `RecordVaultStore*.cs`, `SeenState.cs`, `VaultView.cs` and
  `FingerprintRedaction.cs` and lists in the commit message how each is covered. Any other line that reaches stderr
  during the run is a stop-and-report.

  **Writes (MiMo r5 F4, GLM r5 checklist).** `--plaintext` writes no file of its own, but like every command that loads
  the vault (`redact`, `check` with markers) the metadata load runs T61's existing saves: the seen-records state, the
  vault id fill, the seen keyring and mode tightening, through the owner-preserving `WriteAtomic` layer
  (`SeenState.cs:455-459`), so a run under sudo leaves nothing root-owned in the user's folder, as today. Two runs at
  once are last-write-wins on the seen file, as for every vault command. Nothing new is written.
- **D9, plain `check` is unchanged** except for D10: same walk, same output, same exit codes, the vault opened only
  when it finds markers, never a plaintext scan.
- **D10, arguments (fail-closed).** `--json` is consumed as today (`JsonFlag.Consume`). Then every `--plaintext` is
  removed (it may come anywhere and may be repeated, as `tocomment`'s `--dry-run`, brief T75). What remains must be
  exactly one argument that doesn't start with `--` (ordinal), else `UsageException` `<prefix> check [--plaintext]
  <path> [--json]`. The usage line puts `--plaintext` **before** the path on purpose: an older tswap, which ignores
  arguments after the path, fails loudly on that order (`Path not found: --plaintext`, exit 1) instead of running plain
  `check` and passing (GLM r3 M-1). This refuses `check a b` and `check a --plain`, which plain `check` accepts today by
  ignoring them (the evidence above: a mistyped flag passes silently). A path starting with `--` is named `./--x`.
- **D11, what output holds.** Secret names and marker names are `[a-zA-Z0-9_-]+` (`Validation.cs:131`,
  `MarkerSyntax.cs:29`), so a generated value can itself be a name, or be inside one: a marker `# tswap:
  Kv8-moth-Rain-27` or `# tswap: pin7139`, or a secret created under such a name. So under `--plaintext` **every text
  the command prints that comes from a name or a marker is passed through `matcher.RedactName` first and made
  printable after** (`Validation.Printable(matcher.RedactName(x))`; the raw text is redacted before `Printable` turns
  non-ASCII into `?`). `RedactName` (Task 1) is `Redact` with **every** stored value version matched anywhere, at any
  length: the whole-token rule for short values (D1) is for file content, where `7139` inside `ab7139cd` is likely
  chance; a name has no spaces to delimit a token, so a short value inside it is matched too (controller ruling on
  GLM r4 M1; over-redaction in a held prose line, D8a, is cosmetic and fail-closed). File content keeps D1's rule. The print sites in the `--plaintext` path, each
  with its rule:

  | Site | What it prints | Rule under `--plaintext` |
  |---|---|---|
  | `ctx.Unlock` notices and prompts | device and slot wording | no name: unchanged |
  | `FingerprintTexts.Refusal`, `NoteOlderVariants`, `WarnFormatTwo` (`FingerprintTexts.cs:26-63`) | counts and a fix command | no name: unchanged |
  | `SecretsDb.AnyUnreadableText` via `ThrowIfAnyUnreadable` (`Models.cs:371-373`) | hashed record file names | no name: unchanged |
  | the vault's load-time lines (D8a) | `CopyNote`, `ForSecret`, rollback reports, … | held until the matcher exists, then `TerminalSafeLine(RedactName(line))` and `ForSecret(…, RedactName)`; withheld behind one fixed line when the matcher can't be built |
  | `ConflictWarnings.Summary` (`ConflictWarnings.cs:44-60`) | up to five secret names | gains an optional `Func<string, string>? redact` parameter, applied to each name before `Printable`; the `--plaintext` path passes `matcher.RedactName`; every other caller passes nothing and is unchanged |
  | marker lines (text) and marker entries' `name` (JSON) | a marker's name, suffix and words, or a bad marker's tail | a marker that isn't bad: `Printable(RedactName(Tail.Length > 0 ? Tail : SecretName))`. A **bad** marker (status `bad-marker`): **no tail at all**, text `  ✗ (line N) — BAD MARKER: <problem>` and JSON `name` `""`, because a tail can hold part of a value `Redact` can't match (a multi-word value cut at its first space, a short value glued to other characters, `pin.7139abc`; GLM r3 M-2) |
  | a marker's `Problem` | T73's fixed texts, and `MarkerSyntax`'s reasons | `RedactName(Problem)` |
  | findings | a token (`NAME`, `NAME:previous`, `NAME:discarded`) | the token is a secret name: `Printable(RedactName(token))` |
  | file headers, JSON `file` | a path | `TerminalSafeLine` for the text header (a name may hold LF); the residual below |
  | D4's root refusals (`Path not found: <path>`, `Can't resolve …`, `… is not a regular file or folder …`) | the path given | `<path>` through `TerminalSafeLine` (MiMo r4 M-1); thrown before the vault opens, so no redaction exists yet (the path is the user's own argument) |
  | any exception raised **before** the matcher exists (MiMo r5 F3) | its message | a `TswapException` is printed as today: the ones reachable there are the unlock's, `ResolveRoot`'s, `FingerprintTexts.Refusal`, `SecretsDb.AnyUnreadableText` and the store's load-time refusals (`RecordVaultStore.cs:2305`, `:2307`), all verified name-free at 345ae68 (counts, hashed file names, stamps); any other exception becomes `new TswapException("'check --plaintext' couldn't load the vault (" + ex.GetType().Name + "); nothing was read.", 1, ex)`, so its message is never printed (the exit code stays 1, as `CliRunner` gives it today). Residual: a future `TswapException` raised in that window with a name in its text would print it; the implementer checks every `throw` reachable from `OpenVault` to the matcher and lists them in the commit message |
  | any exception raised after the matcher exists (e.g. `SecretsDb.UnreadableRecordText`, which names a marker's secret, unreachable today after `ThrowIfAnyUnreadable`) | its message | the `--plaintext` path catches every exception but `OperationCanceledException` once, around everything after the matcher is built, and rethrows `new TswapException(matcher.RedactName(ex.Message), ex is TswapException t ? t.ExitCode : 1, ex)`: the exit code is what `CliRunner` gives today (1 for a non-`TswapException`, `CliRunner.cs:28-33`), and no future message can print a name that is a value (MiMo r4 M-2) |

  Marker words come from a closed list and are printed as they are.
  **Residuals:** a marker name or secret name that is a *part* of a multi-word value (`# tswap: correct` for the value
  `correct horse …`) isn't a stored value and prints (a whole short value inside a name is redacted, `RedactName`); file and folder names are printed as they
  are (JSON: as the path), and the scan doesn't look at names, so a file named after a value prints that value, as it
  shows on disk and in `ls`. Plain `check`'s output is unchanged (its echo of a bad marker's tail is the follow-up under
  Out of scope).

## Task 1: `SecretMatcher.Matches`, `Check.ScanContent` and `PlaintextScan`

**`TswapCore/SecretMatcher.cs`**, next to `Redact`:

```csharp
/// <summary>Brief B6: one span <see cref="Redact"/> would replace, with its token (NAME, NAME:previous or NAME:discarded) and kind.</summary>
public readonly record struct MatchedSpan(int Start, int End, string Token, VariantKind Kind);

/// <summary>Brief B6: the spans <see cref="Redact"/> replaces in <paramref name="content"/>, left to right (its own selection).</summary>
public IReadOnlyList<MatchedSpan> Matches(string content) =>
    [.. Select(content).Values.Select(static s => new MatchedSpan(s.Start, s.End, s.Token, s.Kind))];
```

And `RedactName` (D11): `Select` gains a parameter `bool wholeTokenShortValues = true`, passed on to `Entries`; then

```csharp
/// <summary>Brief B6: <see cref="Redact"/> with every value version matched anywhere, short ones included: for names (D11).</summary>
public string RedactName(string text) => Replace(text, Select(text, wholeTokenShortValues: false)).Replace("\r\n", "\n");
```

`Redact` and `Matches` keep `wholeTokenShortValues: true`. The trailing `\r\n` → `\n` mirrors `Redact`
(`SecretMatcher.cs:47`); keep it. `MatchedSpan`'s default `ToString` prints offsets, a token
and a kind: no value.

**`TswapCore/Check.cs`**: split `ScanFile` (`:34-73`) into the read and the rest, so the marker rules run on text
already read:

- `private static List<MarkerRef> ScanLines(string filePath, string[] lines)`: today's body from `:48` on, unchanged;
- `ScanFile` keeps its read and silent skip (`:38-46`) and returns `ScanLines(filePath, lines)`;
- `public static List<MarkerRef> ScanContent(string filePath, string content) => ScanLines(filePath, SplitLines(content));`
  where `SplitLines` splits as `File.ReadAllLines` does (`StreamReader.ReadLine`: on `\r\n`, `\n` and a lone `\r`; a
  final line without a break is kept; a break at the end adds no empty line; empty text gives no lines);
- `public static bool SkipsForMarkers(string relativePath)`: true when a folder part of the path (not the file name) is
  in `ExcludedDirs` (`.git`, `bin`, `obj`, `node_modules`, `OrdinalIgnoreCase`), plain `check`'s set.

**`TswapCore/PlaintextScan.cs`** (new):

```csharp
namespace TswapCore;

/// <summary>Brief B6 (#171): <c>check --plaintext</c>'s walk and scan (D1-D8). Keeps no value and no exception message.</summary>
public static class PlaintextScan
{
    public const long MaxScanBytes = 16 * 1024 * 1024;
    public const long MaxParseBytes = 4 * 1024 * 1024;

    /// <summary>A plaintext hit (<see cref="Token"/> set) or an unreadable entry (<see cref="Problem"/> set). Line 0: none.</summary>
    public sealed record Finding(string FilePath, int Line, string? Token, string? Problem);

    /// <summary>
    /// <see cref="FilesScanned"/>: files whose raw text was scanned (D5), D6's outcomes included; <see cref="SkippedLinks"/>:
    /// links inside the root (D4a); <see cref="SkippedGit"/>: `objects`/`lfs` folders inside a `.git` (D4); <see cref="Markers"/>:
    /// Check.ScanContent of each file read, but those SkipsForMarkers names (D8).
    /// </summary>
    public sealed record Result(IReadOnlyList<Finding> Findings, int FilesScanned, int SkippedLinks, int SkippedGit,
        List<Check.MarkerRef> Markers);

    /// <summary>The root checks of D4 (throws the D4 refusals as TswapException); call before unlocking.</summary>
    public static string ResolveRoot(string path);

    public static Result Scan(string path, string rootRealPath, SecretMatcher matcher);

    /// <summary>Test seams: the open in D5 (a test makes one file throw IOException, or counts opens) and the two limits.</summary>
    internal static Func<string, Stream>? OpenReadForTests;
    internal static long? MaxScanBytesForTests, MaxParseBytesForTests;

    /// <summary>Test seam: replaces a folder's listing (a test makes one throw DirectoryNotFoundException).</summary>
    internal static Func<string, IEnumerable<string>>? ListForTests;
}
```

The problem texts are constants in `PlaintextScan` (`internal const string`), exactly:

| Constant | Text |
|---|---|
| `CouldNotRead` | `couldn't be read; not scanned` |
| `CouldNotList` | `a folder that couldn't be listed; not scanned` |
| `CouldNotExamine` | `couldn't be examined; not scanned` |
| `Vanished` | `disappeared during the scan; not scanned` |
| `NotRegular` | `not a regular file; not read` |
| `LinkOutside` | `a link to a path outside the folder; not followed` |
| `LinkUnresolved` | `a link whose target couldn't be resolved or doesn't exist; not followed` |
| `LinkIntoGitObjects` | `a link into a .git objects or lfs folder; not followed` |
| `TooLargeToScan` | `larger than 16 MiB; not scanned` |
| `TooLargeToParse` | `larger than 4 MiB; escaped spellings not checked` |
| `NotYaml` | `not valid YAML as tswap reads it; escaped spellings not checked` |
| `NotJson` | `not valid JSON as tswap reads it; escaped spellings not checked` |

`Findings` are ordered by file path (ordinal), then line, then problems before tokens, then token (ordinal).

### Tests: the invariant (`TswapTests/CheckPlaintext/PlaintextScanInvariantTests.cs`)

One generated test over the input shapes (brief-writer rules: one invariant, one generated test). It builds the matcher
directly: a random 32-byte vault key (`RandomNumberGenerator`), `FingerprintKeys.Derive`, `FingerprintIndex.Build` over
`RecordVaultTestSupport.Fingerprints` of these values, `new SecretMatcher(index, new HashSet<string>())`:

| Token | Value |
|---|---|
| `db` | `Kv8-moth-Rain-27` |
| `db:discarded` | `Old-lamp-Fog-81` (indexed under that name, as `VaultView.IndexSets` names a set-aside value) |
| `quoted` | `it's-Kv8-moth-27` |
| `phrase` | `moth rain kite 27` |
| `pem` | `line-one-Kv8` LF `line-two-Rain` |
| `pin` | `7139` (short) |

A deterministic generator crosses file kind (`values.yaml`, `values.json`, `notes.txt`) × line ending (LF, CRLF) ×
shape. Each file is `first: x`, then the shape from line 2, then `last: y` (JSON: `{`, the shape as members, `"last":
"y"`, `}`, the shape still from line 2). `notes.txt` gets the YAML spelling of the shape byte for byte, so its escapes
are not decoded. Each case writes one file in a fresh folder and calls `PlaintextScan.Scan`. Expected findings, exactly
(one `(line 2, token)` or none; nothing else):

| Shape | YAML spelling (JSON spelling) | yaml | json | txt |
|---|---|---|---|---|
| `plain` | `key: Kv8-moth-Rain-27` (`"key": "Kv8-moth-Rain-27",`) | `db` | `db` | `db` |
| `discarded` | `key: Old-lamp-Fog-81` (`"key": "Old-lamp-Fog-81",`) | `db:discarded` | `db:discarded` | `db:discarded` |
| `double-hex` | `key: "Kv8-moth-R\x61in-27"` (no JSON case) | `db` | — | none |
| `unicode-escape` | `key: "Kv8-moth-R\u0061in-27"` (`"key": "Kv8-moth-R\u0061in-27",`) | `db` | `db` | none |
| `escaped-key` | `"Kv8-moth-R\u0061in-27": x` (`"Kv8-moth-R\u0061in-27": "x",`) | `db` | `db` | none |
| `single-doubled` | `key: 'it''s-Kv8-moth-27'` (no JSON case) | `quoted` | — | none |
| `folded-plain` | `key: moth rain` ⏎ `  kite 27` (no JSON case) | `phrase` | — | none |
| `literal-block` | `key: \|` ⏎ `  line-one-Kv8` ⏎ `  line-two-Rain` (no JSON case) | `pem` | — | none |
| `folded-block` | `key: >` ⏎ `  line-one-Kv8` ⏎ `  line-two-Rain` (no JSON case; decoded with a space, found by D2's stripped scan) | `pem` | — | none |
| `json-newline` | (no YAML case) (`"key": "line-one-Kv8\nline-two-Rain",` with a backslash-n) | — | `pem` | — |
| `base64` | `key: <base64 of db's UTF-8>` (`"key": "<same>",`) | `db` | `db` | `db` |
| `comment` | `# was Kv8-moth-Rain-27` (`// was Kv8-moth-Rain-27`) | `db` | `db` | `db` |
| `as-key` | `Kv8-moth-Rain-27: x` (`"Kv8-moth-Rain-27": "x",`) | `db` | `db` | `db` |
| `short-token` | `pin: 7139` (`"pin": 7139,`) | `pin` | `pin` | `pin` |
| `short-in-word` | `id: ab7139cd` (`"id": "ab7139cd",`) | none | none | none |
| `absent` | `key: nothing-here` (`"key": "nothing-here",`) | none | none | none |

(`notes.txt` for a shape with no JSON case still runs: its file is the YAML spelling; `json-newline` has a json case
only.) Every case also asserts `FilesScanned == 1`, `SkippedLinks == 0` and no `unreadable` finding. If the raw scan
finds `pem` in a `notes.txt` block case, `redact` masks it too (the agreement below): stop and report, the table is
wrong, not the code.

**Per-shape counters and floors:** the test counts, per shape, the cases run and the cases with a finding, and asserts
at the end that every shape ran at least twice, that each shape with a "none" cell had at least one finding-less case
and each with a token cell at least one finding, and that `plain` in `values.yaml` produced exactly one finding (raw and
decoded saw the same span: D3). A shape dropped from the generator fails the floors.

**Redact agreement** (same test, every generated file): rebuilding the text with each `matcher.Matches(text)` span
replaced by `RedactProcessor.Label(token, kind)`, then `\r\n` turned into `\n`, equals `matcher.Redact(text)`
(`Assert.True(equal, caseName)`).

**`ScanContent` agreement** (same test class, a second generated test): for files with LF, CRLF and CR-only breaks,
with and without a final break, empty, with a UTF-8 BOM and with a UTF-16 LE BOM, a `.json` file holding a `:json` marker and a `.yaml` file with markers under a
Secret's `data:`, `Check.ScanContent(path, File.ReadAllText(path))` equals `Check.ScanFile(path)` (records compared
field by field).

### Tests: the walk (`TswapTests/CheckPlaintext/PlaintextScanTests.cs`)

Same matcher. Every `.git` folder in these rows (and every folder a row calls a git directory) holds a regular file
`HEAD` and a folder `refs`, so it is a git directory by D4's test, unless the row says otherwise. Each row builds a folder under the test's own temporary folder and asserts `Findings` exactly (path
relative to the root, line, token or problem), `FilesScanned` and `SkippedLinks`, and `SkippedGit` (0 unless the row says otherwise). The size rows set
`MaxScanBytesForTests` = 1024 and `MaxParseBytesForTests` = 256, and one assertion pins the
defaults (`MaxScanBytes == 16 * 1024 * 1024`, `MaxParseBytes == 4 * 1024 * 1024`).

| Folder | Findings | Scanned | Links |
|---|---|---|---|
| `bin/a.txt`, `obj/a.txt`, `node_modules/m/a.txt`, `.hidden/a.txt`, `.env` each `Kv8-moth-Rain-27`; `.git/config`, `.git/COMMIT_EDITMSG` and `.git/logs/HEAD` the same; `.git/objects/ab/cdef` and `.git/lfs/objects/x` the same | `db` line 1 in each of the eight that aren't under `objects`/`lfs`; none under them; `SkippedGit` 2 | 8 | 0 |
| `sub/objects/a.txt` and `sub/lfs/a.txt` (not inside a `.git`) with the value | `db` line 1 in both; `SkippedGit` 0 | 2 | 0 |
| `.git/modules/m/objects/x` with the value (a submodule's git folder) | none; `SkippedGit` 1 | 0 | 0 |
| the root **is** a folder named `.git` holding `config` with the value and `objects/x` | `db` line 1 in `config`; `SkippedGit` 1 | 1 | 0 |
| `a.jsonl`: two lines, each `{"k":"Kv8-moth-R\u0061in-27"}` | exactly `db` line 1 and `db` line 2 (the whole-text read fails, so each line is decoded on its own) | 1 | 0 |
| `b.json5`: `{k: 'Kv8-moth-Rain-27'}` | `NotJson` line 0; `db` line 1 | 1 | 0 |
| `c.json.tmpl`: `{"k": {{ .Values.k }}}` | `NotJson` only | 1 | 0 |
| `d.xml`: `<k>Kv8-moth-R&#97;in-27</k>` | none (XML is raw text only; stated limit) | 1 | 0 |
| `y.yaml`: `k: "\uD800x"` ⏎ `v: "\uD800Kv8-moth-R\u0061in-27"` | either exactly `NotYaml` line 0, or exactly `db` line 2: never neither (D6's YAML claim) | 1 | 0 |
| (Windows) `h.txt` with the value and `FileAttributes.Hidden \| FileAttributes.System` | `db` line 1 | 1 | 0 |
| `a.yaml`: `x: [` ⏎ `password: Kv8-moth-Rain-27` | `NotYaml` line 0; `db` line 2 | 1 | 0 |
| `a.json`: `{ "a": ` ⏎ `"Kv8-moth-Rain-27"` (truncated) | `NotJson` line 0; `db` line 2 | 1 | 0 |
| `t.yaml`: `x: [` ⏎ `nothing: here` | `NotYaml` only | 1 | 0 |
| `big.yaml`: 257 bytes, `Kv8-moth-Rain-27` on its last line | `TooLargeToParse` line 0; `db` at that line | 1 | 0 |
| `big2.yaml`: 257 bytes, the value only escaped (`"Kv8-moth-R\x61in-27"`) on its last line | `TooLargeToParse` only | 1 | 0 |
| `ok.yaml`: exactly 256 bytes, the value escaped on its last line | `db` at that line | 1 | 0 |
| `huge.txt`: 1025 bytes holding the value | `TooLargeToScan` only | 0 | 0 |
| `edge.txt`: exactly 1024 bytes, the value on its last line | `db` at that line | 1 | 0 |
| `a.txt` with the value, `OpenReadForTests` throwing `IOException` for it | `CouldNotRead` only | 0 | 0 |
| `a.txt` with the value, `OpenReadForTests` returning a stream that grows past the limit | `TooLargeToScan` only | 0 | 0 |
| (Unix) `a.txt` with the value, mode `000`; return early when `Environment.IsPrivilegedProcess` | `CouldNotRead` | 0 | 0 |
| (Unix) `sub/` mode `000` holding `a.txt` with the value; return early when privileged | `CouldNotList` for `sub` | 0 | 0 |
| (Unix) `sub/` mode `0600` (listable names, no search) holding `a.txt`; return early when privileged | `CouldNotExamine` for `sub/a.txt`, or `CouldNotList` for `sub` (whichever the OS gives; assert one of the two and nothing else) | 0 | 0 |
| `link.txt` → a file outside the root holding the value | `LinkOutside` for `link.txt`; the target never opened (`OpenReadForTests` counts no open of it) | 0 | 0 |
| `dirlink/` → a folder outside the root holding `a.txt` with the value | `LinkOutside` for `dirlink` | 0 | 0 |
| `a.txt` → `b.txt` → a file outside (a chain; `b.txt` in the root) | `LinkOutside` for `a.txt` and for `b.txt` | 0 | 0 |
| `link.txt` → `real.txt` in the root holding the value | `db` in `real.txt` only | 1 | 1 |
| `loop/` → the root itself; `a.txt` with the value | `db` in `a.txt` only (no loop) | 1 | 1 |
| `dangling.txt` → a missing path | `LinkUnresolved` for `dangling.txt` | 0 | 0 |
| `l.txt` → `.git/objects/x` (inside the root, holding the value) | `LinkIntoGitObjects` for `l.txt`; the target never opened; `SkippedGit` 1 | 0 | 0 |
| `l.txt` → `.git/config` (holding the value) | `db` in `.git/config` once; `SkippedLinks` 1 | 1 | 1 |
| `a.json`: `{"k":"\uD800Kv8-moth-R\u0061in-27"}` (an unpaired surrogate escape, then the value escaped) | `NotJson` only | 1 | 0 |
| `b.json`: `{"\uDC00x":1}` (an undecodable property name) | `NotJson` only | 1 | 0 |
| (Linux) a file whose name is the byte `0xFF` then `.txt`, made by running `/bin/sh` with the argument `-c`, the script `printf x > "$(printf '\377').txt"` and `WorkingDirectory` the row's root (return early without `/bin/sh`) | `CouldNotExamine` for it | 0 | 0 |
| `l1` → `l2`, `l2` → `l1` (a link loop) | `LinkUnresolved` for both | 0 | 0 |
| (Unix) `sock`, a bound `UnixDomainSocketEndPoint` socket file | `NotRegular` for `sock`; never opened | 0 | 0 |
| an entry deleted after the listing (no classification seam: `OpenReadForTests` deletes `gone.txt` while the walk opens `a.txt`, ordinal before it; this relies on D4's one-entry-at-a-time order) | `Vanished` for `gone.txt` (Unix: `LStat` `Missing`; Windows: the attributes read throws `FileNotFoundException`); `db` in `a.txt` | 1 | 0 |
| a file deleted between its classification and its open (`OpenReadForTests` throws `FileNotFoundException` for `a.txt`) | `Vanished` for `a.txt` | 0 | 0 |
| a folder that vanished before its listing (`ListForTests` throws `DirectoryNotFoundException` for `sub`) | `Vanished` for `sub` | 0 | 0 |
| git directories: `p.git/` (bare: `HEAD`, `refs/`, `objects/x` with the value, `config` with the value); `.git/modules/m/` (`HEAD`, `refs/`, `objects/x` with the value); `notgit/objects/x` with the value (no `HEAD`/`refs` beside it) | `db` in `p.git/config` and `notgit/objects/x` only; `SkippedGit` 2 | 2 | 0 |
| the root is `.git/modules/m` (a git directory): `objects/x` and `config`, both with the value | `db` in `config` only; `SkippedGit` 1 | 1 | 0 |
| (Unix) `.git/objects` is a link to a folder outside the root (an alternate store) | no finding for it; `SkippedGit` 1 | 0 | 0 |
| `empty.json` (0 bytes) and `blank.json` (`  ` LF) | none: empty or white-space-only text decodes as nothing to hide (GLM r5 nit) | 2 | 0 |
| the root is a file `a.txt` holding the value twice on line 3 and once on line 5 | `db` line 3, `db` line 5 | 1 | 0 |
| the root is a link to a folder holding `a.txt` with the value | `db` in `a.txt` (path under the link's name) | 1 | 0 |
| `a.yaml`: `a: "Kv8-moth-R\x61in-27"` on line 2 and `b: Kv8-moth-Rain-27` on line 4 | `db` line 4 only (D3) | 1 | 0 |
| CR-only `x\ry\rKv8-moth-Rain-27` in `a.txt`; the same in `a.json` as `{"x":1,\r"y":2,\r"k":"Kv8-moth-R\u0061in-27"}` | `db` line 3 in each | 2 | 0 |
| `u8.txt`: UTF-8 BOM, then the value at offset 0 | `db` line 1 | 1 | 0 |
| `u16le.txt`, `u16be.txt`: UTF-16 with its BOM, `k: <value>` | `db` line 1 in each | 2 | 0 |
| `u16nobom.txt`: UTF-16 LE without a BOM | none (the D5 residual) | 1 | 0 |
| `pem.txt`: `a` ⏎ `b` ⏎ `line-one-Kv8` ⏎ `line-two-Rain` | `pem` line 3 | 1 | 0 |

Root refusals (`ResolveRoot`, `TswapException`, exit 1 at command level): a missing path (`Path not found: …`); a
dangling link given as the path (`Path not found: …`); (Unix) a bound socket given as the path (`… is not a regular file
or folder; nothing was read.`).

**Windows and macOS, row by row.**
- Line endings: fixtures are bytes (above), so every row is the same on every OS; nothing compares console output.
- Hidden entries: dot-names are `Hidden` only on Unix in .NET, so the first row's `.hidden`/`.env` cells catch the
  default `EnumerationOptions` on Linux and macOS, and the Windows-only `Hidden | System` row catches it on Windows.
- Case: `objects`/`lfs` are matched on the names the listing returns, ordinally, on every OS, so one row runs
  everywhere: `.git/Objects/x` (a folder created with that case) with the value gives `db`, `SkippedGit` 0. On
  Windows and macOS the link-target rule (D4a) is case-insensitive; a row there: `l.txt` → `<root>/.git/OBJECTS/x`
  spelled in upper case is `LinkIntoGitObjects`.
- Permissions: the `000` and `0600` rows run on Linux and macOS only (return early on Windows, which has no mode bits,
  and when privileged); `OpenReadForTests` gives `CouldNotRead` on every OS.
- Links: made with `File.CreateSymbolicLink`/`Directory.CreateSymbolicLink`. On Windows a row whose link can't be made
  returns early only for `UnauthorizedAccessException`, or an `IOException` whose `HResult` is
  `ERROR_PRIVILEGE_NOT_HELD` (`unchecked((int)0x80070522)`): no Developer Mode outside CI. Any other exception (a link
  that already exists, a bad path) fails the test. CI's Windows runner is elevated and makes them, so they run there. A junction isn't made (no .NET API); D4's `LinkTarget`
  rule covers it untested, stated in the commit. macOS: the temporary folder is under `/var`, a link to `/private/var`;
  the root's real path and the targets' real paths both resolve it, and expected paths are compared relative to the
  root as given.
- Sockets: Linux and macOS only. A Unix socket path is limited to 104 bytes on macOS (108 on Linux), so the socket rows
  bind in a short folder of their own, `Path.Combine("/tmp", "b6-" + 8 random hex)`, removed in `Dispose`.
- The non-UTF-8 name row: Linux only (macOS APFS refuses such names; Windows names are UTF-16).

**Test hygiene.** Every class that sets `OpenReadForTests`, `MaxScanBytesForTests` or `MaxParseBytesForTests` is in
`[Collection(StaticSeamCollection.Name)]` (the convention for classes that set process-wide seams) and resets all three
to null in `Dispose`. Rows that set a mode (`000`, `0600`) restore `0700`/`0600` on what they changed in `Dispose`,
before the temporary folder is deleted, so the recursive delete can't fail; the same in the command tests under
`FleetMachine`.

**Break-it-once** (each in the commit message):
1. Scan only the raw text (drop D2's decoded scan): the `double-hex`, `unicode-escape`, `escaped-key`, `single-doubled`,
   `folded-plain`, `literal-block` and `json-newline` cells fail.
2. Drop D2's stripped scan: `folded-block` fails.
3. Drop D3's rule (report decoded hits even when the raw scan found the token): the `plain`-in-`values.yaml` floor and
   the `a.yaml` D3 row fail.
4. Use the JSON reader's `Line`: the CR-only `a.json` row fails.
5. Enumerate with `new EnumerationOptions()` (defaults): the `.hidden`/`.env` cells fail on Unix, the `Hidden | System`
   row on Windows.
6. Skip `bin`, `obj`, `node_modules` in the plaintext walk: the first row fails.
7. Follow links: the outside-link rows fail (a `db` finding, no `LinkOutside`); the loop row runs under a 30-second
   xUnit `Timeout` (`xunit.runner.json` has `maxParallelThreads: 1`, so it is usable).
8. Skip a dangling link silently: the `dangling.txt` row fails.
9. Catch the read failure and skip the file: the `OpenReadForTests` row fails.
10. Report a parse failure nothing (the round-1 rule): `t.yaml` and `big2.yaml` fail.
10a. Skip JSON scalars whose `Value` is null: the two surrogate-escape rows fail.
10b. Skip `.git` entirely (the round-4 rule): the `.git/config`, `COMMIT_EDITMSG` and `logs/HEAD` cells fail.
10c. Walk `objects`/`lfs` inside `.git`: the `.git/objects` cells fail.
10d. Count a link into `.git/objects` as `skippedLinks`: that link row fails.
11. Read the whole stream without the bound: the growing-stream row fails.
12. In `Matches`, call `Entries(…, wholeTokenShortValues: false)` instead of `Select`: `short-in-word` fails.

## Task 2: `check --plaintext`

**`TswapCli/Commands/CheckCommand.cs`**:

- `HelpUsage` `check [--plaintext] <path> [--json]`; `Description` `Verify # tswap: markers in file/dir; --plaintext also
  finds stored values left in plain text`.
- Arguments as D10:

  ```csharp
  var json = JsonFlag.Consume(ref args);
  var plaintext = args.Contains("--plaintext");
  args = [.. args.Where(a => a != "--plaintext")];
  if (args is not [var path] || path.StartsWith("--", StringComparison.Ordinal))
      throw new UsageException($"{ctx.Prefix} check [--plaintext] <path> [--json]");
  ```

- Without `--plaintext`: the rest of `Execute` exactly as at the base.
- With `--plaintext` (D8, D8a): `var root = PlaintextScan.ResolveRoot(path);` open the hold scope; unlock, open,
  derive the keys (`using`), build the matcher; `var scan = PlaintextScan.Scan(path, root, matcher);` the marker
  results are `Check.CheckMarkers(scan.Markers, view)` (an empty list when there are none: no early return); then
  write the report. The `finally`: `FingerprintTexts.WarnFormatTwo` as today, then the flush (held lines, then the
  conflict summary, or the withheld line), then the scope's `Dispose`.

**Text output with `--plaintext`.** Results grouped by file (marker results and findings together), files in ordinal
order (plain `check` keeps its `OrderBy(g => g.Key)`); each header `\n<TerminalSafeLine(path)>:`. Within a file, by
line; at one line, marker results first, then problems, then plaintext tokens (ordinal). Marker lines are T73's, with
D11's rules (a bad marker prints no tail). New lines:

```
  ✗ db (line 2) — PLAINTEXT value of a stored secret
  ⚠ UNREADABLE: couldn't be read; not scanned
```

(Every `unreadable` finding has line 0, so it prints no `(line N)` part.) Then

```

Summary: 1 ok, 0 warning(s), 0 missing, 1 plaintext, 0 unreadable
Scanned 1 file(s) for stored values in plain text; 0 link(s) inside the folder not followed; 0 git object or LFS folder(s) not walked.
```

`No # tswap: markers found.` is never printed with `--plaintext`. Exit code by D7.

**JSON output with `--plaintext`.** `CheckReport` (`CliJson.cs:23`) gains five nullable members, omitted when null
(plain `check` sets none, so its JSON is byte for byte unchanged):

```csharp
public sealed record CheckReport(List<CheckEntry> Results, int Ok, int Warning, int Missing,
    int? Plaintext = null, int? Unreadable = null, int? Scanned = null, int? SkippedLinks = null, int? SkippedGit = null);
```

A plaintext finding is `CheckEntry(file, line, token, "plaintext")`; an unreadable one `CheckEntry(file, line, "",
"unreadable", Problem: text)`; under `--plaintext` every marker entry's `name` and `problem` follow D11's table (a bad marker's `name` is `""`); a
plain `check` entry is unchanged. Entries in the text
order above. `ok`, `warning` and `missing` count the marker results as today; the five new members are set (0
included).

### Tests (`TswapTests/CheckPlaintext/CheckPlaintextCommandTests.cs`)

`FleetMachine` with `InitRecordVault`, the `ValueDecrypted`/`RecordDecrypted` seams as `RedactWithoutDecryptingTests`;
`ingest db` = `Kv8-moth-Rain-27`; files by absolute path under `PathOf("repo")`. **Every run's stdout and stderr go
through `ReplaceLineEndings("\n")` before any comparison** (the `Lf` helper of `FieldCommandTests.cs:43-45`): `WriteLine`
ends lines with `Environment.NewLine`, `\r\n` on Windows. Expected paths are built with `Path.Combine`. JSON output is
compared after `JsonDocument.Parse` (property by property), never as a string, so Windows paths' escaped backslashes
don't matter. Every row also asserts that stdout and stderr contain neither `Kv8-moth-Rain-27` nor its base64, with
`Assert.True(!text.Contains(v, StringComparison.Ordinal), "<row name>")` (never `Assert.DoesNotContain`, which prints the
whole text on failure), and every
successful `--plaintext` row that no value was decrypted (`ValueDecrypted` empty) while metadata was read.

| Arguments, files | Exit | Outcome |
|---|---|---|
| `check --plaintext a.yaml`, `password: Kv8-moth-Rain-27` | 1 | stdout (normalised) exactly `\n<a.yaml>:\n  ✗ db (line 1) — PLAINTEXT value of a stored secret\n\nSummary: 0 ok, 0 warning(s), 0 missing, 1 plaintext, 0 unreadable\nScanned 1 file(s) for stored values in plain text; 0 link(s) inside the folder not followed; 0 git object or LFS folder(s) not walked.\n` |
| `check a.yaml` (same file; reference for D9) | 0 | `No # tswap: markers found.`; no YubiKey challenge (`Challenges` empty) |
| `check b.yaml --plaintext`, `x: ""  # tswap: db` ⏎ `old: Kv8-moth-Rain-27` | 1 | `✓ db (line 1)` then `✗ db (line 2) — PLAINTEXT…`; summary `1 ok, 0 warning(s), 0 missing, 1 plaintext, 0 unreadable` |
| `check --json --plaintext b.yaml` | 1 | JSON: results `[{file,line 1,name db,status ok},{file,line 2,name db,status plaintext}]`, `ok 1, warning 0, missing 0, plaintext 1, unreadable 0, scanned 1, skippedLinks 0, skippedGit 0` |
| marker parity: a folder with ok, missing, burned and `data:` markers, a `bin/` marker file and a `.json` `:json` marker, no plaintext, no links | 1 | the marker lines of `check --plaintext` equal plain `check`'s **as a set** of (file, line text) pairs (plain `check` orders files culture-sensitively, `--plaintext` ordinally), and the counts `ok`/`warning`/`missing` are equal |
| `check --plaintext c.yaml`, after `ingest --rotate db` (new value `Zr4-lamp-Fog-81`), holding the old value | 1 | `✗ db:previous (line 1) — PLAINTEXT…`; neither value in output |
| `check --plaintext c.yaml` after `burn db`, holding the current value | 1 | `✗ db (line 1) — PLAINTEXT…` |
| `check --plaintext d.yaml` (marker for a burned secret, no plaintext) | 2 | `⚠ … BURNED`; `0 plaintext` |
| `check --plaintext e.yaml`: `x: ""  # tswap: db.Kv8-moth-Rain-27` (a dotted marker holding the value) | 1 | exactly `  ✗ (line 1) — BAD MARKER: <T73's field text>` (no tail); the line is also a `PLAINTEXT` finding; the value in no output |
| `check --plaintext --json f.yaml`: `x: ""  # tswap: Kv8-moth-Rain-27` (the value as a marker name) | 1 | text run: `✗ [REDACTED: db] (line 1) — NOT FOUND` and a `PLAINTEXT` line; JSON run: that entry's `name` is `[REDACTED: db]`, `status` `missing`; the value in no output |
| `check --plaintext g.yaml` after `ingest uni` = `Kv8-möth-Rain-27` (non-ASCII), `x: ""  # tswap: db.Kv8-möth-Rain-27` | 1 | the `BAD MARKER` line has no tail; neither the value nor its `?` form (`Kv8-m?th-Rain-27`) in any output |
| `check --plaintext h.yaml` after `ingest pin` = `7139`: `x: ""  # tswap: pin.7139abc` and `y: ""  # tswap: correct.horse battery` | 1 | both `BAD MARKER` lines have no tail; `7139` in no output (GLM r3 M-2) |
| name/value collision (in `ConflictWarningTests`, which has the two-machine set-up): `ingest db` = `Kv8-moth-Rain-27`, then `Conflict(name: "Kv8-moth-Rain-27")` and `FoldOnB("Kv8-moth-Rain-27")`, so a secret **named** like `db`'s value has a value a merge set aside; `check --plaintext` on a clean file | 0 | stderr holds `⚠ 1 secret has a value a merge set aside: [REDACTED: db].`; `Kv8-moth-Rain-27` in no output (MiMo r3 Critical 1). Plain `check` on a file with a marker for `db` still prints the name, as today (reference row, no assertion change) |
| the exception net: `OpenReadForTests` throws `new TswapException("x Kv8-moth-Rain-27 y")` for one file | 1 | stderr holds `x [REDACTED: db] y`; the value in no output |
| the exception net, non-`TswapException`: `OpenReadForTests` throws `new InvalidOperationException("x Kv8-moth-Rain-27 y")` | 1 | stderr holds `x [REDACTED: db] y` |
| held conflict line (in `ConflictWarningTests`): `ingest db` = `Kv8-moth-Rain-27`, `Conflict(name: "Kv8-moth-Rain-27")` and **no** `FoldOnB`, so a value is set aside at load (`ConflictCreated` → `ForSecret`; such a copy prints no copy note, as `TheFoldOfAConflict_OnARun_PrintsTheWarningInsteadOfTheCopysNote`, `:352-360`, pins); `check --plaintext` on a clean file | 0 | stderr holds `ForSecret`'s line with `[REDACTED: db]` where the name was, and the summary line does not repeat it; the value in no output |
| held copy note (in `ConflictWarningTests`, the set-up of `ACopyThatLostNothing_KeepsItsNote_WithTheName`, `:363-378`, with the secret named `Kv8-moth-Rain-27`, and `ingest db` = `Kv8-moth-Rain-27`) | 0 | stderr holds the copy note with `[REDACTED: db]` for the name; the value in no output |
| held load lines, rollback (in `RollbackDetectionTests`, its put-back set-up of `OlderValuePutBack_Names_PrintsR1_AndKeepsTheFloor`, `:68`, with the secret named `Kv8-moth-Rain-27` and `db` = that value): `check --plaintext` | 0 | stderr holds R1's text with `[REDACTED: db]` for the name; the value in no output; and with two secrets rolled back (`TwoRolledBack…`, `:185`) the one summary line, redacted the same way |
| held lines withheld: the held-conflict set-up above plus one record whose file is made unreadable (truncated), so `ThrowIfAnyUnreadable` refuses | 1 | stderr holds one line matching `⚠ (\d+) vault notice\(s\) withheld: ` with N ≥ 2 (the conflict callback and the unreadable texts; the exact N isn't pinned here, `HeldOutput`'s own unit test pins `Count`), then the refusal; neither `ForSecret`'s line nor any `UnreadableText` line; the value in no output |
| a pre-matcher exception (the store seam `RecordDecrypted`, as `RedactWithoutDecryptingTests` sets it, throws `new InvalidOperationException("x Kv8-moth-Rain-27 y")` on the first record) | 1 | stderr holds `'check --plaintext' couldn't load the vault (InvalidOperationException); nothing was read.`; the value in no output |
| (unit, `HeldOutputTests`) `WriteLine("a")`, `WriteLine("b" + Environment.NewLine + "c")`, `Hold(record)` | — | items `a`, `b`, `c`, the record, in that order; `Count` 4 |
| `check --plaintext h2.yaml` after `ingest pin` = `7139`: `x: ""  # tswap: pin7139` | 1 | `✗ pin[REDACTED: pin] (line 1) — NOT FOUND`; JSON `name` the same; `7139` in no output (GLM r4 M1) |
| a folder with an ok marker file and `a.txt` made unreadable through `OpenReadForTests` | 2 | `⚠ UNREADABLE: couldn't be read; not scanned` under `a.txt`; JSON run: `status unreadable`, `name ""`, `problem` that text, `unreadable 1` |
| the same plus `b.txt` holding the value | 1 | both lines (`plaintext` beats `unreadable`) |
| the same plus a missing-secret marker instead | 1 | both lines |
| (Unix) a folder holding `sub/` mode `000`; return early when privileged | 2 | `⚠ UNREADABLE: a folder that couldn't be listed; not scanned` under `sub` (the marker scan no longer throws: D8) |
| (Unix) a folder holding a FIFO made with `mkfifo` (run `mkfifo` as a process; return early if it isn't on `PATH`), under a 30-second `Timeout` | 2 | `⚠ UNREADABLE: not a regular file; not read`; the run ends |
| `check --plaintext` on a format 2 vault (`InitFormatTwoVault`, `ingest legacy`) with a file holding `legacy`'s value | 1 | stderr holds `'check --plaintext' recognises secrets by their fingerprints, and 1 record(s)` and `The file was not read.`; stdout empty; `OpenReadForTests` counted no open (every read under `--plaintext` goes through it, markers included: D8) |
| `check --plaintext /no/such` | 1 | `Path not found: /no/such`; no YubiKey challenge |
| (Unix) a file named `a` LF `b.txt` holding the value | 1 | the header shows `a?b.txt`; no line of stdout is only `b.txt:` |
| `check --plaintext --json` on a folder holding `real.txt` (`x: 1`) and `l.txt` → `real.txt` | 0 | `skippedLinks 1`, `scanned 1`, no entries |

**Usage rows**, added to `CommandArgumentErrorTests.AMissingOrExtraArgument_GivesTheCommandsUsage_BeforeAnyOtherCheck`
(its `ErrorLine` already spells `Environment.NewLine`, so these run unchanged on Windows), each `"Usage: tswap check
[--plaintext] <path> [--json]"`: `check a b`; `check a --plain`; `check --plaintext`; `check --json --plaintext`;
`check a --x`; `check --`; `check --plaintext a b`; `check --x`. And in the command test: `check --plaintext a.yaml`,
`check a.yaml --plaintext --plaintext` and `check --json a.yaml --plaintext` all behave as the first row (JSON for the
last).

**Windows and macOS.** Output is normalised and paths built with `Path.Combine` (above), so the text rows hold on every
OS. The `000`, FIFO and LF-name rows run on Linux and macOS only (Windows has no mode bits, no FIFO in the file system,
and refuses LF in names) and return early when privileged where noted. `OpenReadForTests` rows run everywhere. Case
doesn't matter to any row (distinct names).

**The one existing assertion that changes:** `CommandArgumentErrorTests.cs:23`,
`[InlineData("Usage: tswap check <path> [--json]", "check")]` becomes `"Usage: tswap check [--plaintext] <path>
[--json]"`. The usage text names the new flag; the controller sanctions it in this brief. No other existing test
passes extra arguments to `check` (searched at 5d8f389 and 345ae68: every call is `check <path>`, `check <path>
--json`, or `check --json` with no path, `CommandTests.cs:2411`, which asserts only `Usage`).

**Break-it-once** (each in the commit message):
1. Put back `args is not [var path, ..]` (and drop the `--plaintext` removal): the `check a b` and `check a --plain`
   rows fail.
2. Count `plaintext` with the warnings: the first row exits 2 and fails.
3. Call `PlaintextScan.Scan` before `FingerprintRedaction.Matcher`: the format 2 row fails (an open counted).
4. Take the markers from `Check.ScanPath(path)` instead of `scan.Markers`: the `sub/` mode `000` row fails (exit 1 by
   exception) and the FIFO row times out.
5. Keep the early "No # tswap: markers found." return with `--plaintext`: the first row fails.
6. Print a bad marker's tail (redacted): the dotted-marker row passes but the `pin.7139abc` row fails.
6a. Redact only bad markers' JSON `name`: the value-as-name row fails.
6b. Call `ConflictWarnings.Summary` without `matcher.RedactName`: the collision row fails.
6c. Drop the exception net: the exception-net row fails; catch only `TswapException`: the non-`TswapException` row
   fails.
6d. Write the load-time lines straight to stderr (no hold): both held-line rows fail.
6e. Print the held lines when the matcher can't be built: the withheld row fails.
6g. Dispose the hold scope when the matcher exists (the round-5 wording): the summary-not-repeated cell of the held
   conflict row fails, and a later conflict would print unredacted.
6h. Let a pre-matcher non-`TswapException` through: the pre-matcher row fails.
6f. Use `Redact` instead of `RedactName` for names: the `pin7139` row fails.
7. Print headers raw: the LF file name row fails.

## Task 3: docs

- `docs/commands.md`: regenerate the command block (`TSWAP_REGENERATE_DOCS=1 dotnet test TswapTests --filter
  CommandReferenceIsCurrent`) and commit the `### check` change it makes. Add a section **before** `## Fields: plain data
  next to a secret` (T73's marker-word section stays where it is), `## Stored values left in files: check --plaintext`,
  stating: what counts (D1, the `redact` parity, the tokens); where it looks (D2, D4: `.git` walked but its `objects` and `lfs`
  folders skipped and counted; `bin`, `obj`, `node_modules` and hidden files walked; links never followed, those pointing outside or unresolved reported, those
  inside counted; on Windows, reading an online-only cloud file may download it); the statuses, their text and JSON
  forms, and the exit table (D7); that it unlocks the vault and refuses a vault without fingerprints (D8); and **its
  limits**, in one list:
  - it finds only values the vault holds: not a secret that was never stored, and not one already deleted (a deleted
    secret's values aren't fingerprinted any more, as for `redact`), so check before deleting a leaked secret (GLM r5
    M-6);
  - a stored value under 8 characters is found only as a whole word or number (`pin: 7139` yes, `ab7139cd` no);
  - escaped spellings are decoded only in YAML files (`.yaml`, `.yml`) and the JSON family `check` already knows
    (`.json`, `.jsonc`, `.json5`, `.jsonl`, `.ndjson`, `.json-seq` anywhere in the name, the list in
    `CommentlessFiles`; JSON Lines line by line); such a file that doesn't parse (JSON5 syntax, templates) or is over
    4 MiB is reported `unreadable` (so a Helm chart's templates never pass: check the rendered output); `.env`, `.toml`,
    XML and other formats are read as raw text only;
  - a file (Linux, macOS) whose name holds U+FFFD is reported `unreadable` (`couldn't be examined`), whatever its bytes,
    because tswap can't tell it from a name that isn't valid UTF-8;
  - git history isn't checked: a git directory's plain files (`config`, `COMMIT_EDITMSG`, `logs/`, hooks) are scanned,
    but its `objects` folder, where every committed version lives compressed, and its `lfs` folder, where LFS files'
    content lives as is, are skipped (counted in the summary). A value committed once and removed later is found only by
    a history scanner; a value in an LFS-tracked file is found in its working-tree copy;
  - the run updates the vault's own bookkeeping (the seen state), as every command that loads the vault does; it writes
    nothing else;
  - base64 split over several lines (a wrapped certificate) is found inside a YAML or JSON string through the stripped
    scan, but elsewhere only on one line (the base64 variant is a single string);
  - under `--plaintext` a bad marker is shown without its text (its line and problem only);
  - no URL (percent) encoding, hex, or other encoding beyond the matcher's variants (base64, base64url, white space
    stripped, NFC/NFD, line-ending forms);
  - the D5 residuals: files over 16 MiB (reported), legacy encodings read as UTF-8, the swap race;
  - file names aren't searched, and are printed as they are;
  - a large tree (`node_modules`) takes time, so name a narrower path when you can.

  - a value whose white space differs from the file's (a one-line value wrapped over lines, a multi-line value written
    on one line) is found in YAML and JSON scalars through the stripped scan, but elsewhere only where the file's text
    equals the stored value's white-space-stripped form exactly;
  - records fingerprinted by an older variant set are matched with the variants they have (a note says so, and the
    run can still exit 0): `sudo tswap vault reindex` adds the rest;
  - archives, databases and other binary files are read as text: a value stored compressed or in a binary encoding
    isn't found;
  - comments in YAML and JSON are scanned as raw text (they have no escapes).

  It adds two statuses (`plaintext`, `unreadable`) and five counts to `--json`: a consumer that switches on `status`
  sees values it may not know. Passing it is **necessary, not sufficient** before an agent reads files `extract` left
  plaintext in (design, "The agent rule").

  **In older versions** (a paragraph like T73's "Marker words in older versions", `docs/commands.md:346`): tswap 0.3.x
  and every build before this one ignores `--plaintext` and any other argument after the path. Put `--plaintext` before
  the path, as the usage line does: an older build then fails with `Path not found: --plaintext` (exit 1). Written after
  the path (`check <path> --plaintext`), an older build runs plain `check` and can exit 0 over a file full of plaintext (it prints `No # tswap: markers found.`).
  A caller must confirm it ran the new check: the text output ends with a `Scanned N file(s) …` line, and the `--json`
  output has a `scanned` member; without them, the check didn't run.
- `docs/agent-integration.md:30`'s table: one row after `check <path>`: `` `check --plaintext <path>` `` | Find stored
  values left in plain text | Requires unlocked vault to match values; reveals which secret and line, as `redact`'s
  labels do |.
- Nothing else: `AGENTS.md`'s command list still reads correctly (`check <path>`; T72b edits that line), and the skill
  text (`TswapCore/Prompt.cs`) is B3's (the agent rule).

## Decisions recorded (controller, 2026-12-07)

Kept by the controller; each is fail-closed or neutral and stated in the body:

1. Links (D4a): never followed; inside links counted (`skippedLinks`), outside and unresolved ones (dangling included)
   `unreadable`.
2. Size limit (D5): 16 MiB for the raw scan, a bounded read, the residuals stated there once.
3. One report per place (D3): a decoded hit only for a token the raw scan didn't find in that file.
4. Strict arguments (D10): `check a b` and `check a --plain` are usage errors, plain `check` included.
5. Separate JSON counts (Task 2): `plaintext`, `unreadable`, `scanned`, `skippedLinks`, `skippedGit`, omitted in plain
   `check`'s JSON.
6. Marker skips kept (D8): under `--plaintext` the markers come from the one walk's text, minus `bin`, `obj` and
   `node_modules` (plain `check`'s `ExcludedDirs`, `.git` included); the plaintext scan walks all of them, `.git` too,
   but `objects`/`lfs` inside a `.git`. (Round 1's "marker walk unchanged, run first" is replaced: it
   opened FIFOs, devices and link targets and threw on unlistable folders, GLM r1 I1, MiMo r1 3.)
7. The text line format (Task 2): `✗ NAME (line N) — PLAINTEXT value of a stored secret`, in `check`'s own ` — `
   style.

Parse failures (D6): the round-1 ruling (not reported) is reversed by the controller after GLM r1 C1, on the
feasibility argument in D6: they are `unreadable`.

**For B3:** `SecretMatcher.Matches` is the shared primitive for B3's `elsewhere` scan: B3 finds stored values outside
a convertible scalar with it rather than a second matcher, so `check --plaintext`, `redact` and `extract` agree on what
plaintext is. **And:** the skill text B3 adds must not trust an exit 0 from a tswap older than this one, which ignores
`--plaintext` (docs, "In older versions"). B3 tells the agent to run `check --plaintext --json <path>` (once per path) and treat the
result as passing only when the exit is 0 **and** the JSON has a `scanned` member (an old binary prints plain `check`'s
JSON, which has none); the version (`tswap --version` at least 0.4.0) is a second check, not the only one, since a
development build reports `0.4.0-pre-<commit>` before B6 lands.

## File ownership

| File | B6 | Others in flight |
|---|---|---|
| `TswapCore/PlaintextScan.cs`, `TswapTests/CheckPlaintext/*.cs` | new | none |
| `TswapCore/SecretMatcher.cs` | adds `MatchedSpan`, `Matches`, `RedactName`, and `Select`'s parameter | T72b: untouched. **B3** consumes `Matches` and edits the file only after B6 merges |
| `TswapCore/Check.cs` | `ScanFile` split into `ScanLines`, `ScanContent`, `SplitLines`, `SkipsForMarkers` (no rule changes) | T72b: untouched. B3 after B6 |
| `TswapCli/Commands/CheckCommand.cs` | Task 2 | T72b, B3: untouched |
| `TswapCli/HeldOutput.cs`, `TswapTests/CheckPlaintext/HeldOutputTests.cs` | new (D8a) | none |
| `TswapCore/RecordVaultStore.cs` (or `.Seen.cs`) | `HoldWarnings` only (D8a) | T72b: untouched; B3 after B6 |
| `TswapCli/CommandContext.cs` | the `OpenVault(key, warnings)` overload | T72b: untouched; B3 after B6 |
| `TswapCli/ConflictWarnings.cs` | the optional redact on `Summary` and `ForSecret` | T72b: untouched; B3 after B6 |
| `TswapTests/ConflictWarningTests.cs`, `TswapTests/RollbackDetectionTests.cs` | the held-line rows (new tests only; no existing assertion changes) | none |
| `TswapCli/CliJson.cs` | `CheckReport` only (`:23`) | T72b appends the extract records and a `[JsonSerializable]` line further down: no shared hunk |
| `TswapTests/CommandArgumentErrorTests.cs` | the `check` rows | none |
| `docs/commands.md` | the generated `### check` block and a new section before `## Fields` | T72b edits lines 10-25, 56-60, after `### tocomment`, and near the environment and files sections: no shared hunk |
| `docs/agent-integration.md` | one row | B3 may edit it after B6 merges |
| `TswapCore/Prompt.cs`, `AGENTS.md`, `docs/security-model.md`, `TswapCore/Extract/*` | untouched | T72b, B3 |

## Out of scope

- Plain `check`'s walk, silent skips and marker rules (`Check.ScanPath`, `ScanFile`'s behaviour).
- The agent rule in the skill text (B3) and `extract`'s own `elsewhere` scan (B3; it reuses `Matches`).
- Decoding more formats (`.env`, `.properties`, XML, Helm templates, JSON5/JSONL), URL or hex encodings, decoding base64
  found in a file (the matcher already holds each value's base64), legacy text encodings.
- A hardened open (`O_NOFOLLOW | O_NONBLOCK`) closing D5's swap race.
- Sharing the walk with T72b's `ExtractInputs` (a later refactor once both are merged).
- A time budget or streaming for very large trees; a size cap above 16 MiB.
- Any change to `redact`, `tocomment` or `run`.
- Plain `check` still prints a bad or dotted marker's tail as written (`MarkerRef.Shown`), so a value written into a
  marker shows under plain `check` and `check --json` today (pre-existing since T73; MiMo r2 F6). B6 redacts it under
  `--plaintext` only; making plain `check` redact too needs the vault opened for every marker line and is a follow-up
  issue for the controller, not this brief.

## Frozen at round 5

The brief is frozen; the code review checks the rest. Open points, which the implementer treats as requirements and
reports on in the commit messages:

1. D8a: grep every `WriteLine`, `Write` and `throw` reachable from `OpenVault` to the end of the `--plaintext` run in
   `RecordVaultStore*.cs`, `SeenState.cs`, `VaultView.cs`, `FingerprintRedaction.cs` and `ConflictWarnings.cs`, and
   list how each is held, exempt (no name) or redacted. A line or message that escapes all three is a stop-and-report.
2. D4/D4a: the git-directory test (a regular file `HEAD` and a folder `refs`) and the link rules are implemented as
   written. When `HEAD` or `refs` can't be examined, the folder is **not** a git directory, so its `objects` is walked
   (fail-closed: skipping is the only way the test could hide something).
3. Every row's Windows and macOS behaviour as stated; a row that can't run on an OS returns early only for the reasons
   the brief names.
4. No existing assertion changes except `CommandArgumentErrorTests.cs:23`.

## Amendment history

- **2026-12-07:** first draft.
- **2026-12-07:** controller ruling: a YAML/JSON parse failure is raw-scanned only and not reported; `unreadable`
  defined; decisions recorded; the 16 MiB residual stated once; the B3 line on `Matches`.
- **2026-12-07, round 2 (GLM r1 + MiMo r1), base moved to 345ae68 (T73 merged):**
  - GLM C1 / controller: parse failures and YAML/JSON over 4 MiB are `unreadable` again (D6), with the proof that raw
    matching of escaped spellings isn't exhaustive, and the Helm cost; rows `a.yaml`, `a.json`, `t.yaml`, `big.yaml`,
    `big2.yaml` updated.
  - GLM C2: Windows links are `LinkTarget` non-null only; other reparse points are files or folders; unresolved and
    dangling links are reported (`LinkUnresolved`), inside links counted (`skippedLinks`).
  - GLM I1, MiMo 3: one walk under `--plaintext`; markers from its text (`Check.ScanContent`); `Check.ScanPath` not
    called; FIFO, unlistable-folder and marker-parity command rows.
  - GLM I2, MiMo 1: the `unicode-escape` row holds a real escape; an `escaped-key` shape; fixtures written as bytes.
  - GLM I3: BOM, UTF-16, multi-line value, `:discarded`, folder link, link chain, link root and plaintext-beats-unreadable
    rows.
  - GLM I4, MiMo 6: the docs limits list (short values, the 4 MiB cap, legacy encodings, file names).
  - MiMo 2: command output normalised with `ReplaceLineEndings("\n")`, JSON compared parsed; per-test Windows and macOS
    notes.
  - MiMo 4, GLM M2: every classification outcome has a row of D4's table (`CouldNotExamine`, `Vanished`); the root's
    checks and `/` as root.
  - GLM M1: a non-regular root is refused (exit 1), not one `unreadable` entry.
  - GLM M3: decoded lines from offsets on one line rule.
  - GLM M4, MiMo 9b: D2's stripped scan and the block-scalar shapes.
  - GLM M5: legacy encodings in D5's residuals.
  - GLM M6, MiMo 5: D11 rewritten: marker tails redacted under `--plaintext`; the file-name residual.
  - GLM M7, MiMo 7: the bounded read; the memory figure corrected; test seams for the limits.
  - GLM M8: the swap race stated as a residual; the hardened open out of scope.
  - GLM M9: every read under `--plaintext` goes through `OpenReadForTests`, so the format 2 row pins D8.
  - GLM M10: D2 says the YAML reader gets the same decoded text.
  - GLM M11: `--plaintext` orders files ordinally; plain `check` keeps its order.
  - GLM M12: an explicit stack.
  - MiMo 8: the metadata load and `ThrowIfAnyUnreadable` come from `Matcher` only.
  - MiMo 9a, 9c: the escaped-key shape; whole-text assertions never print the texts.
- **2026-12-07, round 3 (GLM r2 + MiMo r2):**
  - GLM C1: a JSON string or property name the reader can't decode (`Value` null) makes the file `NotJson` (D6); YAML
    has no such case (stated); two walk rows; break-it-once 10a.
  - GLM I1: under `--plaintext` every marker's text and JSON `name` is redacted (D11); value-as-name row.
  - GLM I2: docs "In older versions" paragraph; the B3 line on not trusting exit 0 without `scanned`.
  - GLM M1, MiMo F2: an inside link into `.git` is `LinkIntoGit`; `.GIT` and the marker skips stated (D8).
  - GLM M2, MiMo Q3 nit: the case-sensitive APFS and Windows linked-parent residuals (D4a).
  - GLM M3, M4, MiMo F4: test hygiene (`StaticSeamCollection`, seams and modes reset in `Dispose`, short socket path,
    narrow link-creation catch).
  - GLM M5: `FileNotFoundException`/`DirectoryNotFoundException` on open is `Vanished` on both OSes; row added.
  - GLM M5b: the root refusal's exception types named.
  - GLM M6: redact before `Printable`; non-ASCII row.
  - GLM M7: a non-UTF-8 name is `CouldNotExamine`; Linux row.
  - GLM M8: no-value assertions use `Assert.True(!…Contains…, row)`.
  - GLM M9: three docs limits added, and the new JSON statuses noted.
  - GLM M10, MiMo F3: the parity row compares as a set.
  - GLM M11: citations `:34-73` and `:177`.
  - GLM pins: one entry at a time (classify, then open); the `StreamReader` decode; the JSON offset per scalar with a hit.
  - MiMo F1 (controller ruling): decoded scalars (values and keys) only; comments are covered by the raw scan.
  - MiMo F5: `SkipsForMarkers` and D8 both name plain `check`'s `ExcludedDirs`.
  - MiMo F6: recorded under Out of scope as a follow-up.
  - MiMo F7: BOM cases in the `ScanContent` agreement.
- **2026-12-07, round 4 (GLM r3 + MiMo r3):**
  - MiMo Critical 1: D11 lists every print site in the `--plaintext` path with its rule; `ConflictWarnings.Summary`
    gains an optional redact function (the `--plaintext` path passes `matcher.Redact`); findings' tokens are redacted
    too; a `TswapException` net redacts any later message; collision and exception-net rows; break-it-once 6b, 6c.
  - MiMo Minor 1: the root is always walked, whatever its name (a root `.git` row); the `.git` skip applies below it.
  - MiMo Minor 2: a name holding U+FFFD is `CouldNotExamine` whatever its bytes (Unix only), stated in the docs limits.
  - MiMo nit: `using` on the decode's reader and stream.
  - GLM I-1: D2's families come from the code: YAML by `CommentlessFiles`' YAML rule, JSON by
    `CommentlessFiles.ByName` (`JsonParts`), JSON Lines read line by line; `.jsonl`, `.json5`, `.json.tmpl` and XML rows.
  - GLM M-1: the usage line is `check [--plaintext] <path> [--json]`; the "In older versions" paragraph says why.
  - GLM M-2: a bad marker prints no tail under `--plaintext`; the `pin.7139abc` and multi-word rows; the
    part-of-a-value residual stated.
  - GLM M-3: `.git` folders below the root are counted (`skippedGit`, text summary and JSON).
  - GLM M-4: per-folder ordinal order, depth-first.
  - GLM M-5: JSON number and literal tokens do have a `Value`; reworded.
  - GLM M-6: `MaxParseBytes` counts the file's bytes as read.
  - GLM M-7: one line-start table per file; the JSON byte-to-character conversion is incremental.
  - GLM M-8: the U+FFFD check is Unix only; the `/bin/sh` row sets its working folder.
  - GLM M-9 **rejected**: reporting files with NUL bytes would make every binary under `bin`, `obj` and `node_modules`
    `unreadable` (exit 2 on almost every .NET or Node tree) to catch UTF-16 without a BOM, which is already a stated
    residual; the controller may rule otherwise.
  - GLM M-10: the `.git` rule is "any path segment after the root equals `.git`", the folder itself included.
  - GLM M-11: a walk row pins the YAML claim (either `NotYaml` or a decoded hit, never neither).
  - GLM nit: the byte buffer is zeroed on every path.
- **2026-12-07, round 5 (GLM r4 + MiMo r4), with the controller's rulings:**
  - GLM C1 (ruling 1): D8a holds every vault load-time line (the three writers enumerated from the code) until the
    matcher exists, then prints each redacted; `ForSecret` gains the optional redact; when the matcher can't be built,
    one fixed "withheld" line instead; rows for the copy note and conflict, rollback, and the withheld case; 6d, 6e.
  - GLM M1 (ruling 2): `RedactName` matches every value version anywhere for names; file content keeps the whole-token
    rule; `pin7139` row; 6f.
  - MiMo I-1 (ruling 3): `.git` is scanned except `objects` and `lfs` folders inside it (counted as `skippedGit`); the
    history residual; rows for `.git/config`, `COMMIT_EDITMSG`, `logs/HEAD`, `objects`, `lfs`, a submodule's objects and
    `objects`/`lfs` outside `.git`; `LinkIntoGit` becomes `LinkIntoGitObjects`; the marker scan keeps plain `check`'s
    skips; docs updated; 10b-10d.
  - GLM M2: the docs limits name git history and line-wrapped base64 outside YAML/JSON.
  - GLM M3: `Result.Markers` is a `List<Check.MarkerRef>`, as `CheckMarkers` takes.
  - GLM M4: the read buffer is sized from the entry and only the bytes read are cleared.
  - GLM M5: a folder whose listing finds it gone is `Vanished`.
  - GLM M6: `.git`/`objects`/`lfs` segments compare ignoring case on Windows and macOS; per-OS rows.
  - MiMo r4 M-1: the root refusal texts print the path through `TerminalSafeLine`.
  - MiMo r4 M-2: the exception net catches every exception but cancellation; non-`TswapException` row.
  - MiMo r4 N-1: the JSON row lists `skippedGit 0`. N-2: JSON Lines offsets add the line's start.
  - GLM M-9's rejection was upheld by both reviewers.
- **2026-12-07, final (GLM r5 + MiMo r5):** MiMo F1 and GLM M-1 (one rule: hold for the whole run, flush and dispose
  in `finally`); F2 (the two exempt `FingerprintTexts` lines, both `ForSecret` name sites); F3 (pre-matcher exception
  rule and row); F4 (the existing seen-state saves stated); F5 (ordinal "inside" everywhere); F6 (line splitting, items
  count, the CRLF note); GLM I-1 (the conflict row expects only `ForSecret`'s line, a copy-note row added, the withheld
  count not hard-coded); GLM M-2 (git directories by `HEAD` and `refs`), M-3 (LFS wording), M-4 (once-only notice
  residual), M-5 (listing seam and row, summary after the flush, line splitting, lazy `SeenState`), M-6 (deleted
  secrets in the docs), nits (summary wording, empty JSON files).

