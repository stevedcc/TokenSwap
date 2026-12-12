# Brief B5d: choose which suggested settings to store as secrets (#557, #171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4: the gate before `v0.4.0-rc.2` (#552). Branch `brief/b5d`.

**Dependency: B5d starts after B5b, B5a and B5c have merged into `main`.** Merge order: B5b → B5a → B5c → B5d.
- Before the first task, run `git fetch origin` and `git merge --no-edit origin/main` into this branch (never rebase).
- Check that `origin/main` holds B5b's `ItemAction.Setting`, `Judgement.StoredOutcome`, `SettingShapes.Effective`,
  `ExtractScan.DemoteSettings` and `ExtractSuggestion.TargetName`. If any is missing, stop and report.
- Line citations below are at **cbcc4e2** for code that none of B5a, B5b or B5c touch; they are marked `(cbcc4e2)`.
  Everything B5b adds is cited by name, because its lines will have moved. Before editing, find each place by name in the
  merged tree, and quote the merged line numbers in your first commit message.

**Owner's goals (2026-12-12, on #557):**
- **Trying extract must never burn a secret.** No value, or any part of one, is ever printed.
- A setting-shaped value is suggested, not stored (B5b item 1). **The user can select suggestions to convert** to
  secrets anyway: by short ID, with `--convert`, or at a prompt on a terminal. IDs are space-separated at the prompt.
- Nothing the user types is ever printed back (GLM R2-C1, MiMo I9: a pasted value would be printed).

Read AGENTS.md and CLAUDE.md first, then (in the merged tree):
- `docs/briefs/b5b-extract-detection-noise.md`, item 1 (the `Setting` outcome, demotion, the report) and "No value is
  ever printed";
- `TswapCore/Extract/ExtractScan.cs`: `ExtractRequest`, `ExtractSuggestion`, `Run`, `DemoteSettings`, the
  `SettingShapes.Run` call;
- `TswapCore/Extract/SettingShapes.cs`: `Run`, `CandidateOf`, `NeverSuggest`, `Effective`, `LocationVerdict`,
  `ScalarAt`, `HoldsMarker`, `Verdicts`;
- `TswapCore/Extract/Detection.cs`: `Judgement`, `Judge`, `Outcome`;
- `TswapCore/Extract/AttachEntry.cs` (cbcc4e2): `LocationReason` `:63-74`, `ParseKeyPart` `:94`, `:141-152`, `Print`
  `:182`;
- `TswapCli/Commands/ExtractCommand.cs` (cbcc4e2): `HelpUsage` `:17-18`, `Scan` `:101-180` (`Options` call `:105`, the
  request `:133-134`, `ExtractScan.Run` `:135`, `Render` `:139`, the dry run `:140-147`, the vault write `:149`, the
  catch `:153-157`), `Options` `:328-370`; and, by name in the merged tree, the settings block and `Json`;
- `TswapCli/ExtractReportTemplates.cs` (cbcc4e2): `BuildExceptions` `:411-496` (`ScanUsage` `:413`), and by name
  `SettingLine`, `NoTargetLine`, `NoteTexts`, `LocationRefusalTexts`;
- `TswapCli/CliJson.cs`: `ExtractSettingJson`;
- `TswapCli/IConsole.cs`, `TswapTests/FakeConsole.cs` (`IsInputRedirected` defaults to true, `:41` at cbcc4e2),
  `TswapCli/CommandContext.cs:340-360` (cbcc4e2: an existing ask on a terminal);
- `TswapCore/Markers/MarkerFill.cs` (the in-process fill the round-trip tests use);
- tests: `ExtractCommandTests.cs` (`ScanFixture`), `StderrTemplatesTests.cs` (`ExceptionLines_EachProduced_NoneExtra`),
  `ExtractInvariantTests.cs` (`Properties`, `FixedValues`, `CheckJson`), `AttachRunTests.cs` (`NoValue`).

**How to work.**
- One commit per task, test first: write the test, run it and quote the failure, then write the code.
- Do a break-it-once check per key test: name in the commit message the exact edit you made and the test that failed.
- Run `./runtests.sh --unit` after each task, and the full `./runtests.sh` at the end.
- No hardware suites, `ykman`, `sudo`, real YubiKeys or `~/.config/tswap`. Tests never use the real clock and never
  sleep.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit explicit paths. No push or rebase.
  The one merge is `origin/main` at the start.
- `TswapTests/Docs/SpellingTests.cs` applies: UK spellings in fixtures and comments.
- Stop and report when the brief can't be built as written.

## File ownership

B5d runs alone after the other three, so it may edit:
- `TswapCore/Extract/ExtractScan.cs`: `ExtractRequest` (one property), `ExtractSuggestion` (two members), and
  `DemoteSettings`, which becomes `SettingsAndConvert` (Task 1, Task 2);
- `TswapCore/Extract/SettingShapes.cs`, `TswapCore/Extract/Detection.cs` (`Judgement.Forced`, `ForceConvert`);
- `TswapCli/Commands/ExtractCommand.cs`: `HelpUsage`, `Scan`, `Options`, the settings block, the settings JSON;
- `TswapCli/ExtractReportTemplates.cs`: `SettingLine`, a `ConvertLine` constant, `NoteTexts`, `LocationRefusalTexts`,
  `BuildLines`, `BuildExceptions` (`ScanUsage` and the new messages);
- `TswapCli/CliJson.cs`: `ExtractSettingJson`;
- tests: new files under `TswapTests/Extract/`; `StderrTemplatesTests.cs` (producers for the new messages);
  `ExtractInvariantTests.cs` (`Properties["possiblySettings"]`, `FixedValues`, `CheckJson` for `id` and `convert`);
  existing assertions on `SettingLine`'s text and the usage line, each listed in the commit;
- docs: `docs/commands.md` (extract: the IDs, `--convert`, the prompt, the errors).

`HeldOutput.cs` is **not** edited: the prompt doesn't flush held output (Task 3).

## No value is ever printed

- An ID is a hash of the location, never of the value. No line, column or length is part of it.
- **Typed input is never echoed.** No message, prompt or `--json` field contains text the user typed after `--convert`
  or at the prompt. An error names the problem and, for `--convert`, which value it was by position ("the 2nd
  `--convert` value"), never the value itself.
- Valid IDs (`\As-[0-9a-f]{4}(?:[0-9a-f]{4}){0,3}\z`) appear in output only as IDs this run generated, never copied from
  input.
- Every command-level test asserts `NoValue` over stdout, stderr and `--json` for every marker, **and** for a typed
  token: each error row types a unique marker string where an ID or location is expected, and asserts that marker
  appears nowhere in stdout or stderr.

## Task 1: suggestion IDs

**Design.**
- Each suggestion has an ID: `s-` + the first 4 hex characters (lower case) of SHA-256 over the UTF-8 of
  `realPath + "\n" + KeyPathText.Canonical(path) + "\n" + document + "\n" + duplicate`.
- **Collisions.** When two suggestions of the run share a 4-hex ID, every suggestion in that collision group gets 8 hex
  characters instead (`s-3f9a01bc`). If 8 still collide (only through the test seam), use 16.
- Test seam: `SettingShapes.IdHashForTests` (`Func<string, byte[]>?`).
- **When.** Once, in `SettingsAndConvert` (B5b's `DemoteSettings`, renamed), over the `Setting` judgements **after
  demotion and before any conversion and before attach**. Pass the map to `SettingShapes.Run` as a new argument
  (`IReadOnlyDictionary<ScannedScalar, string>`). So a dry run and a real run over unchanged files print the same IDs,
  converting one suggestion doesn't change the others' IDs, and an attach entry that consumes a suggestion doesn't
  remove its ID from the map (MiMo M5c).
- `ExtractSuggestion` gains `string Id` and `string? Convert` (the text `--convert <id>`).

**The report.**
- `SettingLine` becomes `"  <x> line <n>: <x> [<x>] ({0})"`: file, line, location key, the ID (filled through
  `OutputRedaction.Generated(id)`), shape.
- New `ConvertLine` = `"    store it as a secret instead: --convert <x>"`, the ID. It prints **after every suggestion's
  rule or note line**, for every suggestion (MiMo M5a), and before its `would attach` lines.
- JSON: `ExtractSettingJson` gains `string Id` and `string Convert` (`"--convert s-3f9a"`), always set.
- `ExtractInvariantTests`: add `"id"` and `"convert"` to `Properties["possiblySettings"]`, and teach `CheckJson` to
  accept them (an ID matching the pattern above; `convert` equal to `"--convert " + id`).

**Tests** (new `SuggestionIdTests.cs`; `ScanFixture`; a chart with `client_secret: <m1>`,
`token_url: https://idp.example.com/oauth2/token`, `token_ttl: 300`):
- the same IDs in a dry run and a real run, in text and `--json`;
- the ID changes when the key path changes (`token_url` → `token_uri`), and not when only the line changes (a comment
  inserted above);
- collision widening: the seam makes two locations collide on 4 hex characters → both get 8, the third keeps 4;
- every suggestion has a `ConvertLine` and a `convert` field.

**Break-it-once:**
- compute the ID from the value instead of the location; the key-path row must fail;
- drop the widening; the collision row must fail.

## Task 2: `--convert`

**Parsing** (`Options`, `:328-370` at cbcc4e2; its call site `:105`).
- `--convert <value>`, repeatable, no sudo. `--convert` with no following argument is a usage error (`Usage()`, which
  prints only the usage line).
- Each value is split on commas and runs of spaces or tabs; empty pieces are ignored. A value that is empty after
  splitting is a usage error.
- Each piece is one of:
  - **`all`**: every suggestion of this run. `all` given more than once is the same as once. `all` together with any ID
    or location is a usage error;
  - **an ID**, when it matches the ID pattern;
  - **a full location**, when it starts with `/`: the attach grammar (`AttachEntry.LocationReason`, `:63-74` at
    cbcc4e2), so the key part needs its `@<document>` (`<file>#image@1`; `ParseKeyPart` requires it, R2-C4).
  - Anything else: the error "the <n>th `--convert` value is not a suggestion ID (s-…), `all`, or a full location".
- The same ID or location twice is ignored.
- `ExtractRequest` gains `IReadOnlyList<string> Convert` (the pieces, in order, with their argument positions).

**Resolving**, in `SettingsAndConvert`, after the IDs:
- an ID must be in this run's ID map (Task 1);
- a full location must name a value scalar the scan read, by `SettingShapes.ScalarAt` over the entry whose `RealPath`
  equals the location's file, that holds no marker (`HoldsMarker`). It may be any value scalar: silent, suspicious,
  setting or already stored, since adding protection is the safe direction.
- A full location is effectively POSIX-only: on Windows no `RealPath` starts with `/`, so it names no value. Its tests
  are `[UnixFact]`.

**Errors.** `TswapException`, exit 1, thrown before anything is written (the vault write comes after the scan). Each
names the value by position only:
- `--convert: the <n>th value is not an ID from this run (an ID changes when the file or key path changes; run extract --dry-run to see the current IDs)`;
- `--convert: the <n>th value names no value in the files read`;
- `--convert: the <n>th value names a location that holds a tswap marker already`;
- `--convert: the <n>th value is not a well-formed location (<reason>)`, where `<reason>` is `LocationReason`'s fixed
  reason text.

Register each in `BuildExceptions` with a producer in `StderrTemplatesTests`. Update `ScanUsage` (`:413` at cbcc4e2) to
the new usage line.

**Applying.** A matched scalar's judgement becomes:
- for a `Setting` judgement, its `StoredOutcome`;
- otherwise `Detection.ForceConvert(scalar, context, current)`, a new public method. It returns `current` when that is
  already stored. Otherwise: `Hits = current.Hits | RuleHits.K`, row None, cell Converted, and the action and reason from
  `Outcome` (so a flow or block position is still left in place, stored, exit 3).

Both get the new init flag `Judgement.Forced = true`. **Then run B5b's demotion again** to its fixed point (R2-C5): a
`Setting` holding a value that `--convert` just stored is demoted too, so no token ends up both a suggestion and an
`elsewhere` item.

- A forced item is converted under the usual derived name. It is never a suggestion: `CandidateOf` takes only `Setting`
  items.
- An attach entry at the same location gives the new reason `convert-option` from `LocationVerdict`:
  - `NoteTexts["convert-option"]` = `"--convert stores the value there as a secret in this run"`;
  - the same text in `LocationRefusalTexts`.

  **`--convert` wins** for that run, and no field is written. Add `"convert-option"` to `ExtractInvariantTests`'
  `FixedValues`.
- `--dry-run --convert …` shows the converted items as `would convert`, with those suggestions gone.

**Text.** `HelpUsage` (`:17-18` at cbcc4e2) gains `[--convert <ids|all|location>]`. `docs/commands.md` documents the
IDs, the option, the prompt and the errors. The agent prompt (`TswapCore/Prompt.cs:164` at cbcc4e2) lists no extract
options, so it doesn't change.

**Tests** (new `ConvertTests.cs`; `ScanFixture`; a chart with `client_secret: <m1>`,
`token_url: https://idp.example.com/oauth2/token`, `token_ttl: 300`, `topic: my-private-topic`, `image: nginx`):
- **Dry run:**
  - `--convert <token_url's id>` → `token_url` would be converted, 1 suggestion left (`token_ttl`), exit 0;
  - `--convert all` → both would be converted;
  - `--convert "<id1> <id2>"`, `--convert <id1>,<id2>` and `--convert <id1> --convert <id2>` → the same;
  - `--convert all --convert all` → the same as `all`.
- **Real run:** `--convert <token_url's id>` → stored under its derived name, a marker written, and an in-process
  `MarkerFill` of the written file against the vault gives bytes equal to the original (R2-I3: no `sha256sum`).
- **Full location** (`[UnixFact]`):
  - `--convert '<file>#image@1'` (a silent value) → converted;
  - `--convert '<file>#topic@1'` (suspicious) → converted.
- **Re-demotion:** `token_url` in `a.yaml` and the same value at `token_url` in `b.yaml`; `--convert <a's id>` → both
  converted, no suggestion, no `elsewhere` item.
- **Errors**, each exit 1, with the file's SHA-256 and the vault's record count unchanged, and the typed marker absent
  from all output:
  - an unknown ID (`s-0000`) and a stale ID (the key renamed after the dry run);
  - `--convert <marker>` (not an ID, not `all`, not a location);
  - a location naming nothing; a location naming a marker; a malformed location `/<marker>` (no `#`);
  - `all` with an ID → usage error; `--convert` with no value → usage error.
- **Attach:** an attach entry with a matching MAC at `token_url`, plus `--convert <its id>` → converted, the
  `convert-option` note, no field written.
- `NoValue` everywhere.

**Break-it-once:**
- drop `ForceConvert`'s application; the `#image@1` row must fail;
- drop the unknown-ID check; the `s-0000` row must fail (it must not exit 0);
- echo the piece in the "not an ID" error; the `<marker>` row must fail;
- drop the re-demotion; the re-demotion row must fail.

## Task 3: choosing suggestions at a prompt

**When.** All of these hold:
- a real run (no `--dry-run`);
- no `--json` and no `--convert`;
- `ctx.Console.IsInputRedirected` and `IsOutputRedirected` are both false;
- the scan has at least one suggestion.

An agent or a pipe never sees the prompt.

**Where.** In `ExtractCommand.Scan`, after `ExtractScan.Run` (`:135` at cbcc4e2) and before `Render` and the vault
write (`:139`, `:149`).
1. **Don't flush held output** (R2-C3, R2-I5). `HeldOutput` has no drain, and the held vault lines are flushed once
   later, as today. The prompt writes only its own lines.
2. Write the settings block (the same lines the report prints for suggestions, IDs included) to **stderr**, so stdout
   stays the report.
3. Write the question to stderr: `Convert any of these to secrets? IDs separated by spaces, 'all', or Enter for none: `.
4. Read one line with `ctx.Console.ReadLine()`.
5. Trim leading and trailing white space, then split on runs of spaces or tabs:
   - empty: none, so the run goes on as today;
   - `all` alone: every suggestion;
   - otherwise IDs. If any piece isn't an ID of this run, or `all` is mixed with IDs, ask again once, without echoing:
     `That isn't a list of IDs from above. IDs separated by spaces, 'all', or Enter for none: `.
   - A second bad line stops the run: throw `TswapException("No suggestion was converted; nothing was written.")`,
     exit 1, nothing written. Register it in `BuildExceptions`.
6. With a selection: dispose the first result's `Planned` and **set `planned = null` at once**, so the `finally` can't
   dispose it twice if the second scan throws. Then run `ExtractScan.Run` again with `Convert` set to the chosen IDs and
   `Warn = _ => { }`, so rule warnings aren't printed a second time (R2-I5). A file changed in between gives the
   stale-ID error, exit 1, nothing written. Then go on as today with the second result.
- End of input (`ReadLine` returns null) means none.
- Ctrl-C throws `OperationCanceledException`, as everywhere: nothing is written.

**Tests** (fake console, scripting input as `CommandContext` tests do):
- the prompt accepts `s-aaaa  s-bbbb` (with extra spaces and a tab) → both converted;
- `all` → every suggestion converted;
- an empty line → none, the run as today;
- end of input → none;
- `<marker>` then a valid ID → converted after one re-ask; `<marker>` appears nowhere in stdout or stderr;
- `s-0000` twice → exit 1, no file changed, the vault unchanged;
- rule warnings (an ignored rules file) appear once in stderr, not twice, after a selection;
- held vault lines (a conflict notice) appear once;
- **No prompt:**
  - stdin redirected → no prompt text in stderr, no `ReadLine` call (the fake console counts reads);
  - stdout redirected → the same;
  - `--json` on a terminal → the same;
  - `--convert` given → the same;
  - `--dry-run` → the same;
  - no suggestions → the same.
- `NoValue` over stdout and stderr in every row; the prompt text holds no value.

**Break-it-once:**
- drop the `IsInputRedirected` check; the stdin-redirected row must fail;
- drop the re-ask limit; the `s-0000`-twice row must fail (it must stop, not loop);
- pass the original `Warn` to the second scan; the warnings-once row must fail.

## Existing assertions that change

List each in the commit, old → new:
- `SettingLine`'s text, where a test asserts the settings line (B5b's form gains `[<id>]`), and the new `ConvertLine`
  after each suggestion;
- the usage line (`HelpUsage`, `ScanUsage`) wherever a test asserts it;
- `ExtractInvariantTests` `Properties`, `FixedValues` and `CheckJson`, as in Tasks 1 and 2.

Any other changed assertion is a stop-and-report.

## Out of scope

- Detection, demotion and the `Setting` outcome themselves (B5b).
- A prompt in `--dry-run`, or in `--json` mode.
- Windows support for the full-location form.

## Amendment history

- 2026-12-12: split from B5b r2's items 10 and 11 (owner decision). Folded GLM r2 R2-C1 (never echo typed input),
  R2-C4 (`@<document>`, POSIX-only full locations), R2-I3 (in-process fill), R2-I5 (no second warnings, the exception,
  `planned = null`), the `--convert` half of R2-C5 (demotion again after converting), the `HeldOutput` part of R2-C3
  (no flush before the prompt), and MiMo I9, M5a and M5c.
