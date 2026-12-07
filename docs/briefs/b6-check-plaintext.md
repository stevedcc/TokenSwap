# Brief B6: `tswap check --plaintext` finds stored values left in files (#171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4.0. Issue #171 (design `docs/design/2026-12-171-bootstrap-design.md`, "Leftovers and `check
--plaintext`", approval 3, and the Briefs table row "B6 `check --plaintext` | statuses `plaintext` and `unreadable` |
(none; `SecretMatcher` exists) | any time, before B3").

**Base.** `origin/main` **after PR #520 (T73) merges**. At drafting `origin/main` is 5d8f389 and T73's head is fa3c0c1;
citations to `TswapCli/Commands/CheckCommand.cs`, `TswapCore/Check.cs` and `TswapCli/CliJson.cs` are at fa3c0c1 (T73's
`bad-marker`, `Words`, `Problem`), every other citation at 5d8f389. Branch `brief/b6`. If the base has no
`Check.SecretStatus.BadMarker`, T73 hasn't merged: stop and report.

Read AGENTS.md and CLAUDE.md first, then:

- `TswapCli/Commands/CheckCommand.cs` (all of it: the argument check `:15-18`, the marker scan `:20`, the early return
  with no markers `:22-32`, the unlock `:34-35`, the metadata load `:40-43`, `WriteText` `:52-100`, `WriteJson`
  `:104-139`);
- `TswapCore/Check.cs` (`ScanFile`'s silent skip `:38-45`, `ExcludedDirs` `:176-177`, `EnumerateFiles` `:200-212`);
- `TswapCli/Commands/RedactCommand.cs:21-27` and `TswapCli/Commands/FingerprintRedaction.cs:19-28` (the metadata-only
  unlock and the fail-closed matcher: unreadable records and records without fingerprints refuse);
- `TswapCli/FingerprintTexts.cs:50-53` (the refusal text);
- `TswapCore/SecretMatcher.cs` (`Redact` `:44-48`, `ViewHits` `:65-87`, `Entries` `:897-923`, `Select` `:948-963`);
- `TswapCore/Fingerprints/TokenBoundary.cs` (`ShortValueMatching` `:6-16`, `IsDelimited` `:46`);
  `TswapCore/Fingerprints/SecretVariants.cs:97-115` (the variants: plain, white space stripped, base64, base64url);
- `TswapCore/Extract/ScannedModel.cs` (`ScannedScalar` `:79-89`, `ScannedComment` `:92-96`, `ReadResult` `:119`),
  `TswapCore/Extract/YamlScalarReader.cs:18`, `TswapCore/Extract/JsonScalarReader.cs:24` (T72's readers: they never
  throw for input and keep no input text in a failure);
- `TswapCore/Broker/BrokerNative.cs` (`RealPath` `:186`, `LStat` `:224-264`);
- `TswapCli/CliJson.cs` (`CheckEntry` `:19-21`, `CheckReport` `:23`, `WhenWritingNull` in the source-generation options);
- `TswapCore/Validation.cs` (`TerminalSafeLine` `:108`, `ShortValueLength` `:176`);
- tests: `TswapTests/RedactWithoutDecryptingTests.cs` (the vault seams `ValueDecrypted`/`RecordDecrypted`,
  `InitFormatTwo`, the refusal text `:76-78`), `TswapTests/CommandArgumentErrorTests.cs:20-53`,
  `TswapTests/RecordVaultTestSupport.cs` (`InitRecordVault` `:38`, `InitFormatTwoVault` `:46`, `Fingerprints` `:121`),
  `TswapTests/SimulatedYubiKeyService.cs` (`Challenges` `:46`), `TswapTests/FleetMachine.cs` (`PathOf` `:130`).

One commit per task, test first, a break-it-once check per key test (name in the commit message which line you changed
and which test failed), `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end. No hardware suites,
`ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Commits end with `Co-Authored-By: Claude Opus 5.5
<noreply@anthropic.com>`, explicit-path commits, no push, merge or rebase. Stop and report when the brief can't be built
as written. **One existing assertion changes**, named in Task 2 (the `check` usage string); no other existing test's
assertion may change: if one fails, stop and list it. No message, report line and no custom test failure text contains
a secret value, its base64 or any part of it. Nothing in this brief reads the clock; no test sleeps.

**Test first, in every task:** write the tests below, run them and quote the failures, then write the code. A test
that pins behaviour that already holds passes as soon as it is written; its break-it-once mutation is then the evidence.

## What is wrong (evidence)

`check` only reads markers. It never looks for a stored value in a file, and with no marker it doesn't open the vault at
all (`CheckCommand.cs:20-32`). The flag the design names doesn't exist, and any argument after the path is ignored
(`args is not [var path, ..]`, `:17`), so `check <file> --plaintext` today **passes silently**.

Reproduced at 5d8f389 with a throwaway test (not committed): `FleetMachine` + `InitRecordVault`, `ingest db` =
`Kv8-moth-Rain-27`, then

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
- **D2, where it looks.** Every file under the path (see D4). The raw text of every file is scanned. A file whose name's
  last part (after the final `.`, ignoring case) is `yaml` or `yml` is also read with `YamlScalarReader`, and one whose
  last part is `json` or `jsonc` with `JsonScalarReader`; then **each decoded scalar's value (keys included) and each
  comment's text** is scanned on its own, so an escaped spelling (`"Kv8-moth-R\x61in-27"`, `'it''s-…'`, `a`, a
  folded plain scalar) is found. No other format is decoded (the design's stated limit).
- **D3, one report per place.** Per file, each `(line, token)` is reported once. The raw scan gives the line of the
  span's first character (line breaks are `\r\n`, `\n` and a lone `\r`). A decoded hit is reported at its scalar's or
  comment's `Line`, and **only for a token the raw scan didn't find anywhere in that file**: a token found raw is the
  same occurrence seen twice, and any other escaped copy of it shows up on the next run once the raw one is gone (the
  exit code is 1 until then either way).
- **D4, the walk.** `--plaintext` walks every folder except one named exactly `.git` (ordinal), at any depth; it does
  **not** take plain `check`'s skips of `bin`, `obj` and `node_modules` (`Check.cs:176-177`; design, GLM r4 M8). Hidden
  files and folders are walked (`AttributesToSkip = 0`: .NET's default `EnumerationOptions` skips dot-names on Unix,
  which would skip `.env`). Each entry is classified **without following links** before anything is opened (Unix:
  `BrokerNative.LStat`; Windows: `File.GetAttributes`, a reparse point is a link, `FileAttributes.Device` is "other"):
  - regular file: scanned (D5);
  - folder: walked;
  - link (to a file or a folder): not followed. Its target is resolved (Unix `BrokerNative.RealPath(link)`; Windows
    `FileSystemInfo.ResolveLinkTarget(returnFinalTarget: true)` then `Path.GetFullPath`). A dangling link (nothing to
    resolve, or the target doesn't exist) is skipped: it has no content. A target inside the walked root's real path,
    or the root itself, is skipped: the walk reaches it on its own. **A target outside the root is `unreadable`**
    (`a link to a path outside the folder; not followed`). "Inside" is: equal to the root's real path, or starting
    with it plus the directory separator (ordinal; `OrdinalIgnoreCase` on Windows and macOS);
  - anything else (FIFO, socket, device): `unreadable` (`not a regular file; not read`), never opened, so a FIFO
    can't hang the run.

  The path given on the command line is used as plain `check` uses it: followed if it is a link. Its root real path
  is `BrokerNative.RealPath(path)` (Unix) or `ResolveLinkTarget(true)?.FullName ?? Path.GetFullPath(path)` (Windows). A
  path that is neither a file nor a folder after following is refused as today (`Path not found: <path>`, exit 1),
  before the vault is unlocked. A given path that is a FIFO, socket or device is one `unreadable` entry.
  Entries are visited in ordinal order of their full path.
- **D5, reading a file.** Its length is taken from the classification (`FileInfo.Length`); over `MaxScanBytes`
  (16 MiB, `16 * 1024 * 1024`; exactly that is read) it is `unreadable` (`larger than 16 MiB; not scanned`) and never
  opened. **Residual:** a file over 16 MiB is never searched for plaintext; it is reported, so the run exits at least
  2, but a value in it stays unfound until the file is split or checked another way (the limit exists because
  `redact`'s line-ending views take about 16 times the file's size in memory). Otherwise it is opened read-only (`FileShare.Read`) and decoded as `File.ReadAllText` decodes (UTF-8 by
  default, a BOM selects UTF-8/16/32 and is dropped, invalid bytes become U+FFFD). An `IOException` or
  `UnauthorizedAccessException` while opening or reading makes it `unreadable` (`couldn't be read; not scanned`);
  the exception's message is never kept or printed. A folder whose listing throws either is one `unreadable` entry for
  that folder (`a folder that couldn't be listed; not scanned`), and nothing under it is walked. Any other exception
  propagates (exit 1 through `CliRunner`).
- **D6, decoded formats that don't decode (controller ruling, 2026-12-07).** Every file is scanned as raw text, so a
  YAML or JSON parse failure doesn't reduce plaintext coverage: it is **not** reported and doesn't change the exit code.
  A YAML or JSON file (D2) larger than `MaxParseBytes` (4 MiB, as T72's `extract` inputs; exactly that is parsed), or
  one whose reader returns a `Failure`, gets the raw scan only, silently. Parse failures matter to marker parsing, which
  plain `check` handles as today (T73's `bad-marker` for a JSON-family file that isn't JSON). The JSON reader is given
  the UTF-8 bytes of the decoded text, and that buffer is zeroed (`Array.Clear`) in a `finally`, as `Check.ScanJson`
  does.
- **`unreadable` means only:** the file's or folder's bytes couldn't be read or scanned: a listing failure, a read or
  permission failure, the 16 MiB refusal, a FIFO/socket/device, a link pointing outside the folder (D4, D5).
- **D7, statuses and exit codes.** Two new statuses: `plaintext` (`✗`, counted with `missing` for the exit code: 1)
  and `unreadable` (`⚠`, counted with the warnings for the exit code: 2). Precedence, whole run:

  | Condition | Exit |
  |---|---|
  | usage error; path not found; a vault refusal (unlock, an unreadable record, records without fingerprints) | 1, nothing scanned |
  | any `missing`, `bad-marker` or `plaintext` | 1 |
  | otherwise any `burned`, `data-not-base64` or `unreadable` | 2 |
  | otherwise | 0 |

- **D8, the vault first.** With `--plaintext` the command unlocks and builds the matcher **before reading any file**,
  markers included: `ctx.Unlock(config, warnIfNoTouch: false)` (as `check` today), `ctx.OpenVault`,
  `FingerprintKeys.Derive`, then `FingerprintRedaction.Matcher(ctx, view, keys, "check --plaintext", changesFile:
  false)`. So a vault with records lacking fingerprints (format 2, or never reindexed) refuses with
  `'check --plaintext' recognises secrets by their fingerprints, and N record(s) in this vault have none yet (…). … The
  file was not read.`, exit 1, and the sentence is true. No value is decrypted (metadata only). Then the marker scan
  runs exactly as plain `check` (`Check.ScanPath`, its own walk and silent skips, unchanged), then the plaintext scan.
- **D9, plain `check` is unchanged** except for D10: same walk, same output, same exit codes, the vault opened only
  when it finds markers, never a plaintext scan.
- **D10, arguments (fail-closed).** `--json` is consumed as today (`JsonFlag.Consume`). Then every `--plaintext` is
  removed (it may come anywhere and may be repeated, as `tocomment`'s `--dry-run`, brief T75). What remains must be
  exactly one argument that doesn't start with `--` (ordinal), else `UsageException` `<prefix> check <path>
  [--plaintext] [--json]`. This refuses `check a b` and `check a --plain`, which plain `check` accepts today by
  ignoring them (the evidence above: a mistyped flag passes silently). A path starting with `--` is named `./--x`.
- **D11, output never holds a value.** Report lines hold a path, a line number, a token and one of the fixed problem
  texts. With `--plaintext`, every file header line is printed through `Validation.TerminalSafeLine` (a file name may
  hold LF on Unix); plain `check`'s headers are unchanged. The JSON is serialised as today (paths JSON-escaped).

## Task 1: `SecretMatcher.Matches` and `PlaintextScan`

**`TswapCore/SecretMatcher.cs`**, next to `Redact`:

```csharp
/// <summary>Brief B6: one span <see cref="Redact"/> would replace, with its token (NAME, NAME:previous or NAME:discarded) and kind.</summary>
public readonly record struct MatchedSpan(int Start, int End, string Token, VariantKind Kind);

/// <summary>Brief B6: the spans <see cref="Redact"/> replaces in <paramref name="content"/>, left to right (its own selection).</summary>
public IReadOnlyList<MatchedSpan> Matches(string content) =>
    [.. Select(content).Values.Select(static s => new MatchedSpan(s.Start, s.End, s.Token, s.Kind))];
```

`Redact` is unchanged. `MatchedSpan`'s default `ToString` prints offsets, a token and a kind: no value.

**`TswapCore/PlaintextScan.cs`** (new):

```csharp
namespace TswapCore;

/// <summary>Brief B6 (#171): <c>check --plaintext</c>'s walk and scan (D1-D6). Keeps no value and no exception message.</summary>
public static class PlaintextScan
{
    public const long MaxScanBytes = 16 * 1024 * 1024;
    public const long MaxParseBytes = 4 * 1024 * 1024;

    /// <summary>A plaintext hit (<see cref="Token"/> set) or an unreadable entry (<see cref="Problem"/> set). Line 0: none.</summary>
    public sealed record Finding(string FilePath, int Line, string? Token, string? Problem);

    /// <summary><see cref="FilesScanned"/>: files whose text was read and scanned (D5), parse failures included.</summary>
    public sealed record Result(IReadOnlyList<Finding> Findings, int FilesScanned);

    public static Result Scan(string path, SecretMatcher matcher);

    /// <summary>Test seam: replaces the open in D5 (a test makes one file throw IOException, or counts opens).</summary>
    internal static Func<string, Stream>? OpenReadForTests;
}
```

The problem texts are constants in `PlaintextScan` (`internal const string`), exactly:

| Constant | Text |
|---|---|
| `CouldNotRead` | `couldn't be read; not scanned` |
| `CouldNotList` | `a folder that couldn't be listed; not scanned` |
| `LinkOutside` | `a link to a path outside the folder; not followed` |
| `NotRegular` | `not a regular file; not read` |
| `TooLargeToScan` | `larger than 16 MiB; not scanned` |

`Findings` are ordered by file path (ordinal), then line, then problems before tokens, then token (ordinal).
`FilePath` is the walked path as built from the given root (`Path.Combine` of the root as given and the entry names),
so it equals the `FilePath` `Check.ScanPath` gives the same file and the command can group both.

### Tests: the invariant (`TswapTests/CheckPlaintext/PlaintextScanInvariantTests.cs`)

One generated test over the input shapes (brief-writer rules: one invariant, one generated test). It builds the matcher
directly: a random 32-byte vault key (`RandomNumberGenerator`), `FingerprintKeys.Derive`, `FingerprintIndex.Build` over
`RecordVaultTestSupport.Fingerprints` of these values, `new SecretMatcher(index, new HashSet<string>())`:

| Token | Value |
|---|---|
| `db` | `Kv8-moth-Rain-27` |
| `quoted` | `it's-Kv8-moth-27` |
| `phrase` | `moth rain kite 27` |
| `pin` | `7139` (short) |

A deterministic generator crosses file kind (`values.yaml`, `values.json`, `notes.txt`) × line ending (LF, CRLF) ×
shape. Each file is `first: x`, then the shape on line 2 (and 3 for the folded shape), then `last: y` (JSON: `{`, the
shape as a member, `"last": "y"`, `}`, with the shape still on line 2). `notes.txt` gets the YAML spelling of the shape
byte for byte, so its escapes are not decoded. Each case writes one file in a fresh folder and calls
`PlaintextScan.Scan` on the folder. Expected findings, exactly (one `(line 2, token)` or none; nothing else):

| Shape | YAML spelling (JSON spelling) | yaml | json | txt |
|---|---|---|---|---|
| `plain` | `key: Kv8-moth-Rain-27` (`"key": "Kv8-moth-Rain-27",`) | `db` | `db` | `db` |
| `double-hex` | `key: "Kv8-moth-R\x61in-27"` (no JSON case) | `db` | — | none |
| `unicode-escape` | `key: "Kv8-moth-Rain-27"` (`"key": "Kv8-moth-Rain-27",`) | `db` | `db` | none |
| `single-doubled` | `key: 'it''s-Kv8-moth-27'` (no JSON case) | `quoted` | — | none |
| `folded` | `key: moth rain` ⏎ `  kite 27` (no JSON case) | `phrase` | — | none |
| `base64` | `key: <base64 of db's UTF-8>` (`"key": "<same>",`) | `db` | `db` | `db` |
| `comment` | `# was Kv8-moth-Rain-27` (`// was Kv8-moth-Rain-27`) | `db` | `db` | `db` |
| `as-key` | `Kv8-moth-Rain-27: x` (`"Kv8-moth-Rain-27": "x",`) | `db` | `db` | `db` |
| `short-token` | `pin: 7139` (`"pin": 7139,`) | `pin` | `pin` | `pin` |
| `short-in-word` | `id: ab7139cd` (`"id": "ab7139cd",`) | none | none | none |
| `absent` | `key: nothing-here` (`"key": "nothing-here",`) | none | none | none |

(`notes.txt` for a shape with no JSON case still runs: its file is the YAML spelling.) Every case also asserts
`FilesScanned == 1` and no `unreadable` finding.

**Per-shape counters and floors:** the test counts, per shape, the cases run and the cases with a finding, and asserts
at the end that every shape ran at least 4 times, that each shape with a "none" cell had at least one finding-less case
and each with a token cell at least one finding, and that the `plain` row in `values.yaml` produced exactly one finding
(raw and decoded saw the same span: D3). A shape dropped from the generator fails the floors.

**Redact agreement** (same test, every generated file): rebuilding the file's text with each `matcher.Matches(text)`
span replaced by `RedactProcessor.Label(token, kind)`, then `\r\n` turned into `\n`, equals `matcher.Redact(text)`.

### Tests: the walk (`TswapTests/CheckPlaintext/PlaintextScanTests.cs`)

Same matcher as above. Each row builds a folder and asserts `Findings` exactly (path, line, token or problem) and
`FilesScanned`:

| Folder | Findings | Scanned |
|---|---|---|
| `bin/a.txt`, `obj/a.txt`, `node_modules/m/a.txt`, `.hidden/a.txt`, `.env` each `Kv8-moth-Rain-27`; `.git/config` the same | `db` line 1 in each of the five; none under `.git` | 5 |
| `a.yaml` holding `x: [` ⏎ `password: Kv8-moth-Rain-27` (doesn't parse) | `db` line 2 only (no problem entry: D6) | 1 |
| `a.json` holding `{ "a": ` ⏎ `"Kv8-moth-Rain-27"` (truncated) | `db` line 2 only | 1 |
| `t.yaml` holding `x: [` ⏎ `nothing: here` (doesn't parse, no value) | none | 1 |
| `big.yaml`: 4 MiB + 1 byte, `Kv8-moth-Rain-27` on its last line | `db` at that line only | 1 |
| `big2.yaml`: 4 MiB + 1 byte, the value only escaped (`"Kv8-moth-R\x61in-27"`) on its last line | none (not parsed: D6) | 1 |
| `ok.yaml`: exactly 4 MiB, the value escaped (`"Kv8-moth-R\x61in-27"`) on its last line | `db` at that line (decoded) | 1 |
| `huge.txt`: 16 MiB + 1 byte holding the value | `TooLargeToScan` line 0 only | 0 |
| `edge.txt`: exactly 16 MiB holding the value on its last line | `db` at that line | 1 |
| `a.txt` with the value, `OpenReadForTests` throwing `IOException` for it | `CouldNotRead` line 0 only | 0 |
| (Unix) `a.txt` with the value, mode `000`; return early when `Environment.IsPrivilegedProcess` | `CouldNotRead` | 0 |
| (Unix) `sub/` mode `000` holding `a.txt` with the value; return early when privileged | `CouldNotList` for `sub` | 0 |
| `link.txt` → a file **outside** the folder holding the value | `LinkOutside` for `link.txt`; the target is never opened (`OpenReadForTests` counts no open of it) | 0 |
| `link.txt` → `real.txt` in the folder holding the value | `db` in `real.txt` only | 1 |
| `loop/` → the folder itself; `a.txt` with the value | `db` in `a.txt` only (no loop) | 1 |
| `dangling.txt` → a missing path | none | 0 |
| (Unix) `sock`, a bound `UnixDomainSocketEndPoint` socket file | `NotRegular` for `sock` | 0 |
| the given path is a file `a.txt` holding the value twice on line 3 and once on line 5 | `db` line 3, `db` line 5 | 1 |
| `a.yaml`: `a: "Kv8-moth-R\x61in-27"` on line 2 and `b: Kv8-moth-Rain-27` on line 4 | `db` line 4 only (D3) | 1 |
| CR-only text `x\ry\rKv8-moth-Rain-27` in `a.txt` | `db` line 3 | 1 |

Links: made with `File.CreateSymbolicLink`/`Directory.CreateSymbolicLink`; on Windows a row whose link can't be made
(`UnauthorizedAccessException`, no Developer Mode outside CI) returns early; CI's Windows runner is elevated and makes
them. Large files are written to the test's own temporary folder and deleted with it.

**Break-it-once** (each in the commit message):
1. Scan only the raw text (drop D2's decoded scan): the invariant's `double-hex`, `unicode-escape`, `single-doubled`
   and `folded` yaml/json cells fail.
2. Drop D3's rule (report decoded hits even when the raw scan found the token): the `plain`-in-`values.yaml` floor and
   the `a.yaml` D3 row fail.
3. Enumerate with `new EnumerationOptions()` (default `AttributesToSkip`): the `.hidden`/`.env` cells of the first walk
   row fail on Unix.
4. Skip `bin`, `obj`, `node_modules` (reuse `Check`'s set): the first walk row fails.
5. Follow links: the outside-link row fails (a `db` finding, no `LinkOutside`) and the loop row fails or never ends
   (run it under a 30-second xUnit `Timeout`).
6. Catch the read failure and skip the file: the `OpenReadForTests` row fails.
7. In `Matches`, call `Entries(…, wholeTokenShortValues: false)` instead of `Select`: `short-in-word` fails.

## Task 2: `check --plaintext`

**`TswapCli/Commands/CheckCommand.cs`**:

- `HelpUsage` `check <path> [--plaintext] [--json]`; `Description` `Verify # tswap: markers in file/dir; --plaintext also
  finds stored values left in plain text`.
- Arguments as D10:

  ```csharp
  var json = JsonFlag.Consume(ref args);
  var plaintext = args.Contains("--plaintext");
  args = [.. args.Where(a => a != "--plaintext")];
  if (args is not [var path] || path.StartsWith("--", StringComparison.Ordinal))
      throw new UsageException($"{ctx.Prefix} check <path> [--plaintext] [--json]");
  ```

- Without `--plaintext`: the rest of `Execute` exactly as at the base.
- With `--plaintext` (D8): if `!File.Exists(path) && !Directory.Exists(path)` throw `TswapException($"Path not found:
  {path}")` (the same text `Check.ScanPath` uses); unlock, open, derive the keys (`using`), build the matcher; load the
  metadata and `ThrowIfAnyUnreadable("check")` and `ConflictWarnings.Summary` as today; `Check.ScanPath(path)` and
  `Check.CheckMarkers` (an empty list when there are no markers: no early return); then `PlaintextScan.Scan(path,
  matcher)`; then write. `FingerprintTexts.WarnFormatTwo` stays in the `finally`.

**Text output with `--plaintext`.** Results grouped by file (marker results and findings together, files in the order
`WriteText` uses today, `OrderBy(g => g.Key)`); each header `\n<TerminalSafeLine(path)>:`. Within a file, by line;
at one line, marker results first, then problems, then plaintext tokens (ordinal). New lines:

```
  ✗ db (line 2) — PLAINTEXT value of a stored secret
  ⚠ UNREADABLE: couldn't be read; not scanned
  ⚠ UNREADABLE: a link to a path outside the folder; not followed
```

(Every `unreadable` finding has line 0 in this version, so it prints no `(line N)` part; should a later one carry a
line, it prints `  ⚠ (line N) UNREADABLE: …`.) Then

```

Summary: 1 ok, 0 warning(s), 0 missing, 1 plaintext, 0 unreadable
Scanned 1 file(s) for stored values in plain text.
```

`No # tswap: markers found.` is never printed with `--plaintext`. Exit code by D7.

**JSON output with `--plaintext`.** `CheckReport` (`CliJson.cs:23`) gains three nullable members, omitted when null
(plain `check` sets none, so its JSON is byte for byte unchanged):

```csharp
public sealed record CheckReport(List<CheckEntry> Results, int Ok, int Warning, int Missing,
    int? Plaintext = null, int? Unreadable = null, int? Scanned = null);
```

A plaintext finding is `CheckEntry(file, line, token, "plaintext")`; an unreadable one `CheckEntry(file, line, "",
"unreadable", Problem: text)`. Entries in the text order above. `ok`, `warning` and `missing` count the marker results
as today; `plaintext`, `unreadable` and `scanned` are set (0 included).

### Tests (`TswapTests/CheckPlaintext/CheckPlaintextCommandTests.cs`)

`FleetMachine` with `InitRecordVault`, the `ValueDecrypted`/`RecordDecrypted` seams as `RedactWithoutDecryptingTests`;
`ingest db` = `Kv8-moth-Rain-27`; files by absolute path under `PathOf("repo")`. Every row also asserts that stdout and
stderr contain neither `Kv8-moth-Rain-27` nor its base64, and every successful `--plaintext` row that no value was
decrypted (`ValueDecrypted` empty) while metadata was read.

| Arguments, files | Exit | Outcome |
|---|---|---|
| `check --plaintext a.yaml`, `password: Kv8-moth-Rain-27` | 1 | stdout exactly `\n<a.yaml>:\n  ✗ db (line 1) — PLAINTEXT value of a stored secret\n\nSummary: 0 ok, 0 warning(s), 0 missing, 1 plaintext, 0 unreadable\nScanned 1 file(s) for stored values in plain text.\n` |
| `check a.yaml` (same file; reference for D9) | 0 | `No # tswap: markers found.`; no YubiKey challenge (`Challenges` empty) |
| `check b.yaml --plaintext`, `x: ""  # tswap: db` ⏎ `old: Kv8-moth-Rain-27` | 1 | `✓ db (line 1)` then `✗ db (line 2) — PLAINTEXT…`; summary `1 ok, 0 warning(s), 0 missing, 1 plaintext, 0 unreadable` |
| `check --json --plaintext b.yaml` | 1 | JSON: results `[{file,line 1,name db,status ok},{file,line 2,name db,status plaintext}]`, `ok 1, warning 0, missing 0, plaintext 1, unreadable 0, scanned 1` |
| `check --plaintext repo/` with only `x: ""  # tswap: db` files | 0 | summary `N ok, …, 0 plaintext, 0 unreadable`; `Scanned N file(s)` |
| `check --plaintext c.yaml`, after `ingest --rotate db` (new value `Zr4-lamp-Fog-81`), holding the old value | 1 | `✗ db:previous (line 1) — PLAINTEXT…`; neither value in output |
| `check --plaintext c.yaml` after `burn db`, holding the current value | 1 | `✗ db (line 1) — PLAINTEXT…` |
| `check --plaintext d.yaml` (marker for a burned secret, no plaintext) | 2 | `⚠ … BURNED`; `0 plaintext` |
| `check --plaintext` on a folder with an ok marker file and `a.txt` made unreadable through `OpenReadForTests` | 2 | `⚠ UNREADABLE: couldn't be read; not scanned` under `a.txt`; JSON run: `status unreadable`, `name ""`, `problem` that text, `unreadable 1` |
| the same plus a missing-secret marker | 1 | both lines |
| `check --plaintext` on a format 2 vault (`InitFormatTwoVault`, `ingest legacy`) with a file holding `legacy`'s value | 1 | stderr holds `'check --plaintext' recognises secrets by their fingerprints, and 1 record(s)` and `The file was not read.`; stdout empty; `OpenReadForTests` counted no open |
| `check --plaintext /no/such` | 1 | `Path not found: /no/such`; no YubiKey challenge |
| (Unix) a file named `a⏎b.txt` holding the value | 1 | the header shows `a?b.txt`; no line of stdout is only `b.txt:` |
| plain `check` on a format 2 vault with a marker (reference) | as today | unchanged (`FormatTwoVaultCommandTests` already pins it; no new row needed) |

**Usage rows**, added to `CommandArgumentErrorTests.AMissingOrExtraArgument_GivesTheCommandsUsage_BeforeAnyOtherCheck`,
each `"Usage: tswap check <path> [--plaintext] [--json]"`: `check a b`; `check a --plain`; `check --plaintext`;
`check --json --plaintext`; `check a --x`; `check --`; `check --plaintext a b`; `check --x`.
And in the command test: `check --plaintext a.yaml`, `check a.yaml --plaintext --plaintext` and
`check --json a.yaml --plaintext` all behave as the first row (JSON for the last).

**The one existing assertion that changes:** `CommandArgumentErrorTests.cs:23`,
`[InlineData("Usage: tswap check <path> [--json]", "check")]` becomes `"Usage: tswap check <path> [--plaintext]
[--json]"`. The usage text names the new flag; the controller sanctions it in this brief. No other existing check
test passes extra arguments to `check` (searched at 5d8f389: every call is `check <path>` or `check <path> --json`).

**Break-it-once** (each in the commit message):
1. Put back `args is not [var path, ..]` (and drop the `--plaintext` removal): the `check a b` and `check a --plain`
   rows fail.
2. Count `plaintext` with the warnings: the first row exits 2 and fails.
3. Run the scans before `FingerprintRedaction.Matcher`: the format 2 row fails (an open counted).
4. Keep the early "No # tswap: markers found." return with `--plaintext`: the first row fails.
5. Print headers raw: the LF file name row fails.

## Task 3: docs

- `docs/commands.md`: regenerate the command block (`TSWAP_REGENERATE_DOCS=1 dotnet test TswapTests --filter
  CommandReferenceIsCurrent`) and commit the `### check` change it makes. Add a section **before** `## Fields: plain data
  next to a secret` (T73's marker-word section stays where it is), `## Stored values left in files: check --plaintext`,
  stating: what counts (D1, the `redact` parity, the tokens); where it looks (D2, D4: `.git` skipped, `bin`, `obj`,
  `node_modules` and hidden files walked, links); the statuses, their text and JSON forms, and the exit table (D7);
  that it unlocks the vault and refuses a vault without fingerprints (D8); and **its limits**, in one list: it finds
  only values the vault holds (not a secret that was never stored); escaped spellings only in `.yaml`, `.yml`, `.json`
  and `.jsonc` files that parse; no URL (percent) encoding, hex, or other encodings beyond the matcher's variants
  (base64, base64url, white space stripped, NFC/NFD, line-ending forms); a UTF-16 file without a BOM is read as UTF-8;
  files over 16 MiB aren't scanned (the D5 residual, reported as `unreadable`); a large tree (`node_modules`) takes time, so name a narrower path when
  you can. And that passing it is **necessary, not sufficient** before an agent reads files `extract` left plaintext
  in (design, "The agent rule").
- `docs/agent-integration.md:30`'s table: one row after `check <path>`: `` `check --plaintext <path>` `` | Find stored
  values left in plain text | Requires unlocked vault to match values; reveals which secret and line, as `redact`'s
  labels do |.
- Nothing else: `AGENTS.md`'s command list still reads correctly (`check <path>`; T72b edits that line), and the skill
  text (`TswapCore/Prompt.cs`) is B3's (the agent rule).

## Decisions recorded (controller, 2026-12-07)

The controller kept these drafting decisions; each is fail-closed or neutral, and each is stated in the body above:

1. Links (D4): not followed; dangling and inside-the-folder links skipped, a link pointing outside is `unreadable`.
2. Size limit (D5): 16 MiB for the raw scan, with the residual stated there.
3. One report per place (D3): a decoded hit only for a token the raw scan didn't find in that file.
4. Strict arguments (D10): `check a b` and `check a --plain` are usage errors, plain `check` included.
5. Separate JSON counts (Task 2): `plaintext`, `unreadable`, `scanned`, omitted in plain `check`'s JSON.
6. The marker scan keeps plain `check`'s walk (D8); only the plaintext scan walks `bin`, `obj`, `node_modules`.
7. The text line format (Task 2): `✗ NAME (line N) — PLAINTEXT value of a stored secret`, in `check`'s own ` — `
   style (the design's `: plaintext value…` predates T73's `BAD MARKER` line).

The ruling on parse failures (D6) replaced the draft's decision 1, which reported them `unreadable` with exit 2.

**For B3:** `SecretMatcher.Matches` is the shared primitive for B3's `elsewhere` scan: B3 finds stored values outside
a convertible scalar with it rather than a second matcher, so `check --plaintext`, `redact` and `extract` agree on what
plaintext is.

## File ownership

| File | B6 | Others in flight |
|---|---|---|
| `TswapCore/PlaintextScan.cs`, `TswapTests/CheckPlaintext/*.cs` | new | none |
| `TswapCore/SecretMatcher.cs` | adds `MatchedSpan` and `Matches` next to `Redact` | T72b, T73: untouched. **B3** may consume `Matches` for its `elsewhere` scan and edits the file only after B6 merges |
| `TswapCli/Commands/CheckCommand.cs` | Task 2 | T73 edits it; B6 is based after T73 merges. T72b, B3: untouched |
| `TswapCli/CliJson.cs` | `CheckReport` only (`:23`) | T73 changed `CheckEntry` (`:19-21`, merged first); T72b appends the extract records and a `[JsonSerializable]` line further down: no shared hunk |
| `TswapTests/CommandArgumentErrorTests.cs` | the `check` rows | none |
| `docs/commands.md` | the generated `### check` block and a new section before `## Fields` | T72b edits lines 10-25, 56-60, after `### tocomment`, and near the environment and files sections; T73's section is merged first: no shared hunk |
| `docs/agent-integration.md` | one row | B3 may edit it after B6 merges |
| `TswapCore/Check.cs`, `TswapCore/Prompt.cs`, `AGENTS.md`, `docs/security-model.md`, `TswapCore/Extract/*` | untouched | T72b, T73, B3 |

## Out of scope

- Plain `check`'s walk and silent skips (`Check.ScanPath`), and its marker rules.
- The agent rule in the skill text (B3) and `extract`'s own `elsewhere` scan (B3; it may reuse `Matches`).
- Decoding more formats (`.env`, `.properties`, XML, Helm templates, JSON5/JSONL), URL or hex encodings, decoding base64
  found in a file (the matcher already holds each value's base64).
- Sharing the walk with T72b's `ExtractInputs` (a later refactor once both are merged).
- A time budget or streaming for very large trees; a size cap above 16 MiB.
- Any change to `redact`, `tocomment` or `run`.

## Amendment history

- **2026-12-07:** first draft.
- **2026-12-07:** controller ruling: a YAML/JSON parse failure (or a file over 4 MiB) is raw-scanned only and not
  reported (D6); `unreadable` defined; decisions 2-8 recorded; the 16 MiB residual stated once (D5); the B3 line on
  `Matches`.
