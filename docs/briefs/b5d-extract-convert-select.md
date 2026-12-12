# Brief B5d: choose which suggested settings to store as secrets (#557, #171)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4: the gate before `v0.4.0-rc.2` (#552). Branch `brief/b5d`.

**Dependency: B5d starts after B5b, B5a and B5c have merged into `main`.** Merge order: B5b → B5a → B5c → B5d.
- Before the first task, run `git fetch origin` and `git merge --no-edit origin/main` into this branch (never rebase).
- Check that `origin/main` holds B5b's `ItemAction.Setting`, `Judgement.StoredOutcome`, `SettingShapes.Effective`,
  `ExtractScan.DemoteSettings` and `ExtractSuggestion.TargetName`, and B5c's `ScannedScalar.Env` and its
  `EnvEntries.CheckNames` call on its own line directly after the `DemoteSettings` call. If any is missing, stop and
  report.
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
- `TswapCore/Extract/AttachEntry.cs` (cbcc4e2): the reason constants `:17-20`, `LocationReason` `:63-74`,
  `ParseKeyPart` (its grammar `:94`, the method `:96`, the `@<document>` requirement `:141-152`), `Print` `:182`;
- `TswapCore/Extract/Exclusions.cs` (cbcc4e2): `IsValueExclusion` `:43-61`;
- `TswapCli/Commands/ExtractCommand.cs` (cbcc4e2): `HelpUsage` `:17-18`, `Scan` `:101-184` (`Options` call `:105`, the
  request `:133-134`, `ExtractScan.Run` `:135`, `ResultObserverForTests` `:137`, `Render` `:139`, the dry run `:140-147`,
  the vault write `:149`, the catch `:153-157`), `Options` `:328-370`; and, by name in the merged tree, the settings block and `Json`;
- `TswapCli/ExtractReportTemplates.cs` (cbcc4e2): `BuildExceptions` `:411-496` (`ScanUsage` `:413`), and by name
  `SettingLine`, `NoTargetLine`, `NoteTexts`, `LocationRefusalTexts`;
- `TswapCli/CliJson.cs`: `ExtractSettingJson`;
- `TswapCli/IConsole.cs`, `TswapTests/FakeConsole.cs` (`IsInputRedirected` defaults to true, `:41` at cbcc4e2),
  `TswapCli/SystemConsole.cs:30-34` (cbcc4e2: `ReadLine` has no Ctrl-C handling of its own),
  `TswapCli/CommandContext.cs:337-360` (cbcc4e2: `AskWhichKey`, an existing ask on a terminal);
- `TswapCli/Commands/ExtractAttachRule.cs:45-50` (cbcc4e2: its `Prompt` text is deliberately not in `StderrLines`);
- `TswapTests/Docs/CommandReferenceTests.cs:45-57` (cbcc4e2: `CommandReferenceIsCurrent`, which fails on any `HelpUsage`
  change until `docs/commands.md`'s generated block is regenerated);
- `TswapTests/Extract/ExtractRealRunTests.cs:76-85` (cbcc4e2: the round-trip comparison through reader scalars);
- `TswapTests/Extract/ExtractInvariantTests.cs:19-28` (cbcc4e2: `TemplateForm.Of`, which turns digits into `<n>` before
  it replaces `AttachReasons` with `<r>`);
- `TswapCore/Markers/MarkerFill.cs` (the in-process fill; it keeps the inserted `# tswap:` comments, `:294-300` at
  cbcc4e2, so a filled file never equals the original bytes);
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
  `DemoteSettings`, which becomes `SettingsAndConvert` (Task 1, Task 2). Its call stays on its own line, and B5c's
  `EnvEntries.CheckNames` call stays directly after it, so the env-name check still runs after every conversion;
- `TswapCore/Extract/SettingShapes.cs`, `TswapCore/Extract/Detection.cs` (`Judgement.Forced`, `ForceConvert`);
- `TswapCli/Commands/ExtractCommand.cs`: `HelpUsage`, `Scan`, `Options`, the settings block, the settings JSON;
- `TswapCli/ExtractReportTemplates.cs`: `SettingLine`, a `ConvertLine` constant, `NoteTexts`, `BuildLines`,
  `BuildExceptions` (`ScanUsage` and the new messages). Not `LocationRefusalTexts` or `AttachRuleLines`: `convert-option`
  can't occur in `rule add`'s location read, which runs no `--convert` (GLM I1);
- `TswapCli/CliJson.cs`: `ExtractSettingJson`;
- tests: new files under `TswapTests/Extract/` (a scripted-console run over `ScanFixture` is an extension method in a
  new file, using its public members, MiMo F12); `StderrTemplatesTests.cs` (producers for the new messages);
  `ExtractInvariantTests.cs` (`Properties["possiblySettings"]`, `FixedValues`, `CheckJson` for `id` and `convert`);
  existing assertions on `SettingLine`'s text and the usage line, each listed in the commit;
- docs: `docs/commands.md` (extract: the synopsis `:1255` at cbcc4e2, the IDs, `--convert`, the prompt, the errors, and
  the generated command block, regenerated).

`HeldOutput.cs` is **not** edited: the prompt doesn't flush held output (Task 3).

## No value is ever printed

- An ID is a hash of the location, never of the value. No line, column or length is part of it.
- **Typed input is never echoed.** No message, prompt or `--json` field contains text the user typed after `--convert`
  or at the prompt. An error names the problem and, for `--convert`, which argument it was by its position as a
  number ("the --convert value at position 2"), never the value itself. No ordinal suffixes: `TemplateForm.Of` turns
  digits into `<n>`, so `2nd` would give a different template from `1st` (GLM C3, MiMo F6).
- Valid IDs (`\As-(?:[0-9a-f]{4}|[0-9a-f]{8}|[0-9a-f]{16})\z`, `CultureInvariant | NonBacktracking`; GLM I6) appear in
  output only as IDs this run generated, never copied from input.
- Every command-level test asserts `NoValue` over stdout, stderr and `--json` for every marker, **and** for a typed
  token: each error row types a unique marker string where an ID or location is expected, and asserts that marker
  appears nowhere in stdout or stderr.

## Task 1: suggestion IDs

**Design.**
- Each suggestion has an ID: `s-` + the first 4 hex characters (lower case) of SHA-256 over the UTF-8 of
  `realPath + "\n" + KeyPathText.Canonical(path) + "\n" + document + "\n" + duplicate`.
- **Collisions.** When two suggestions of the run share a 4-hex ID, every suggestion in that collision group gets 8 hex
  characters instead (`s-3f9a01bc`). If 8 still collide (only through the test seam), use 16. The short form is the
  owner's choice (IDs typed at a prompt), so widening stays. Its cost, stated (MiMo F5): a suggestion's ID also changes
  between runs when a suggestion it collided with appears or goes, although its own file and key path didn't change. The
  stale-ID error says so (Task 2). Within one run, and between a dry run and a real run over unchanged files, IDs are
  the same.
- Test seam: `SettingShapes.IdHashForTests` (`Func<string, byte[]>?`).
- **When.** Once, in `SettingsAndConvert` (B5b's `DemoteSettings`, renamed), over the `Setting` judgements **after
  demotion and before any conversion and before attach**. Pass the map to `SettingShapes.Run` as a new **optional**
  last argument, `IReadOnlyDictionary<ScannedScalar, string>? ids = null` (its other trailing parameters are optional
  already, so a required one would not compile; GLM I5). So a dry run and a real run over unchanged files print the same
  IDs, converting one suggestion in a run doesn't change the others' IDs in that run, and an attach entry that consumes
  a suggestion doesn't remove its ID from the map (MiMo M5c).
- `ExtractSuggestion` gains `string Id` and `string Convert` (the text `--convert <id>`, always set; MiMo F8, GLM M2).

**The report.**
- `SettingLine` becomes `"  <x> line <n>: <x> [<x>] ({0})"`: file, line, location key, the ID (filled through
  `OutputRedaction.Generated(id)`), shape.
- New `ConvertLine` = `"    store it as a secret instead: --convert <x>"`, the ID filled through
  `OutputRedaction.Generated(id)`. It prints **after every suggestion's rule or note line**, for every suggestion (MiMo
  M5a), and before its `would attach` lines. Register it in `ReportTemplates.BuildLines` (GLM M2).
- JSON: `ExtractSettingJson` gains `string Id` and `string Convert` (`"--convert s-3f9a"`), always set. The JSON `id`
  is the plain ID, unmarked.
- `ExtractInvariantTests`: add `"id"` and `"convert"` to `Properties["possiblySettings"]`, and teach `CheckJson` to
  accept them (an ID matching the pattern above; `convert` equal to `"--convert " + id`).

**Tests** (new `SuggestionIdTests.cs`; `ScanFixture`; a chart with `client_secret: <m1>`,
`token_url: https://idp.example.com/oauth2/token`, `token_ttl: 300`):
- the same IDs in a dry run and a real run, in text and `--json`;
- the ID changes when the key path changes (`token_url` → `token_uri`), and not when only the line changes (a comment
  inserted above);
- collision widening: with `token_type: bearer` added to the chart (a third suggestion; MiMo F7, GLM M2), the seam
  makes `token_url` and `token_ttl` collide on 4 hex characters → both get 8, `token_type` keeps 4;
- every suggestion has a `ConvertLine` and a `convert` field.

**Break-it-once:**
- compute the ID from the value instead of the location; the key-path row must fail;
- drop the widening; the collision row must fail.

## Task 2: `--convert`

**Parsing** (`Options`, `:328-370` at cbcc4e2; its call site `:105`).
- `--convert <value>`, repeatable, no sudo. `--convert` with no following argument is a usage error (`Usage()`, which
  prints only the usage line).
- **Positions.** Each `--convert` argument has a position: 1 for the first `--convert` on the command line, 2 for the
  second, and so on, counted before anything is split or de-duplicated. Every error names that argument position.
- **A full location is taken whole** (GLM I4, MiMo F1). An argument whose text, with leading and trailing white space
  trimmed, starts with `/` is one full location: it is not split on commas, spaces or tabs, because a file path may hold
  any of them (`AttachEntry.LocationReason` allows any printable ASCII in the file part). To give several locations,
  repeat `--convert`. `Options` checks each such argument with `AttachEntry.LocationReason` and throws the malformed-location
  error before the vault opens, as it does for `--prefix` (GLM r2 N3).
- Any other argument is split on commas and runs of spaces or tabs; empty pieces are ignored. An argument that is empty
  after splitting is a usage error.
- Each piece is one of:
  - **`all`**: every suggestion of this run. `all` given more than once is the same as once. `all` together with any ID
    or location is a usage error;
  - **an ID**, when it matches the ID pattern;
  - anything else is the "not an ID, `all` or a location" error below. That includes a piece that starts with `/` after
    a split (`--convert "s-aaaa,/a.yaml#k@1"`): a full location must be its own `--convert` argument (GLM r2 N3).
- The same ID or location twice is ignored; the first one's position is kept.
- `ExtractRequest` gains `IReadOnlyList<ConvertArg> Convert`, with
  `public sealed record ConvertArg(string Value, int Position, ConvertKind Kind)` (`ConvertKind`: `All`, `Id`,
  `Location`). Its `ToString` prints the position and kind only, never `Value` (GLM C3, MiMo F2).

**Resolving**, in `SettingsAndConvert`, after the IDs:
- **`all`** resolves to every entry of this run's ID map. With no suggestions it resolves to nothing, and the run goes
  on with nothing converted (GLM M3).
- **An ID** must be in this run's ID map (Task 1). An ID whose suggestion an attach entry consumed is still in the map
  and stays valid here (MiMo M5c; the attach row below).
- **A full location** must name a value scalar the scan read: `SettingShapes.ScalarAt` over the entry whose `RealPath`
  equals the location's file. `ScalarAt` and `HoldsMarker` take a `ScannedFile` but read only its `Entry`, and the
  `ScannedFile`s don't exist yet in `SettingsAndConvert`; add `internal` overloads that take the `InputEntry`, with the
  existing methods delegating to them (GLM I5). The scalar must hold no marker (`HoldsMarker`). It may be silent,
  suspicious, a setting or already stored, since adding protection is the safe direction, with two exceptions:
  - **A value extract never stores** (GLM C1): when `Exclusions.IsValueExclusion` holds for it (empty, a JSON or YAML
    null or boolean, a `${…}`, template or vault reference, a `json` marker), the location is refused. Converting such a
    value would store `""` or `true` while the plan, which rewrites only strings and numbers (`ExtractPlan.IsCandidate`),
    leaves the file as it is and the report says converted.
  - **A list-form env entry** (B5c; GLM C2, MiMo F11): B5c replaces each split compose entry's scalar with a new one in
    the judgements, with the same `Start` and `End` and `Env` set, and leaves the reader's scalar unchanged. So a location
    `<file>#services.app.environment[0]@1` finds the reader's scalar but no judgement, and
    `<file>#services.app.environment.NAME@1` finds no scalar. Both are refused with the env-entry error below: when
    `ScalarAt` finds a scalar that has no judgement of its own but a judged scalar in the same entry and document has
    `Env` set and the same `Start` and `End`; or when `ScalarAt` finds nothing and a judged value scalar matches the location
    exactly: `!j.Scalar.IsKey && j.Scalar.Env is not null && j.Scalar.Document == part.Document &&
    SettingShapes.SamePath(j.Scalar.Path, part) && j.Duplicate == part.Ordinal` (`SamePath`, `SettingShapes.cs:496-497`
    at cbcc4e2, the matcher `ScalarAt` itself uses, becomes `internal`). A location with an ordinal no entry has
    (`…environment.TOKEN_URL@1~2` when there is one) is then the "names no value" error, not the env-entry error (GLM r2
    N2). Add that row. Such an entry is converted by its ID, which the map holds.
- A full location is effectively POSIX-only: on Windows no `RealPath` starts with `/`, so it names no value. Its tests
  are `[UnixFact]`.

**Errors.** `TswapException`, exit 1, thrown before anything is written (the vault write comes after the scan). Each
names the argument by its position only, in plain text (no backticks):
- `--convert: the value at position <n> is not a suggestion ID (s-...), 'all', or a full location given as its own --convert value`;
- `--convert: the value at position <n> is not an ID from this run (an ID changes when the file or key path changes, or when a suggestion that shared its short form appears or goes; run extract --dry-run to see the current IDs)`;
- `--convert: the value at position <n> names no value in the files read`;
- `--convert: the value at position <n> names a location that holds a tswap marker already`;
- `--convert: the value at position <n> names a value extract never stores (empty, null, true or false, or a reference)`;
- `--convert: the value at position <n> names a list-form env entry; convert it by its ID (see extract --dry-run)`;
- `--convert: the value at position <n> is not a well-formed location: it <reason>.`, where `<reason>` is
  `LocationReason`'s fixed text, which starts `has a …` and is written to follow `it` (`ExtractCommand.cs:788` at
  cbcc4e2; GLM I3).

Register all seven in `BuildExceptions`, the last as `--convert: the value at position <n> is not a well-formed location: it <r>.`.
Each gets a producer in `StderrTemplatesTests`; the malformed-location producer uses a reason with no digits, such as
`/bad` (`NoHash`), because `TemplateForm.Of` turns `512` in `BadLocationText` into `<n>` before it replaces reasons with
`<r>`. Update `ScanUsage` (`:413` at cbcc4e2) to the new usage line.

**Applying.** A matched scalar's judgement becomes:
- for a `Setting` judgement, its `StoredOutcome`;
- otherwise `Detection.ForceConvert(scalar, context, current)`, a new public method. It returns `current` when that is
  already stored. Otherwise: `Hits = current.Hits | RuleHits.K`, row None, cell Converted, `CapabilityUrlCause = false`
  (as `Judge` sets whenever K hits, `Detection.cs:112` at cbcc4e2; GLM M3), and the action and reason from `Outcome` (so a
  flow or block position is still left in place, stored, exit 3).

Both get the new init flag `Judgement.Forced = true`: `--convert` sets it on the resulting judgement in every case,
including the already-stored `current` that `ForceConvert` returns unchanged, so `LocationVerdict`'s `Forced` check sees
it and the `<ghp fixture>` attach row's break-it-once can fail (MiMo r2). **Then run B5b's demotion again** to its fixed point (R2-C5): a
`Setting` holding a value that `--convert` just stored is demoted too, so no token ends up both a suggestion and an
`elsewhere` item.

- A forced item is converted under the usual derived name. It is never a suggestion: `CandidateOf` takes only `Setting`
  items.
- **An attach entry at the same location.** `Judgement.Forced` is read by `SettingShapes.LocationVerdict`, in this order
  (GLM I1, MiMo F3; controller ruling): `not-a-setting-key` → `never-suggest` → `Forced` gives `convert-option` →
  `no-shape` → none. `never-suggest` stays before it, so a secret-shaped value under an attach entry still gets the
  warning to remove the entry.
  - `NoteTexts["convert-option"]` = `"--convert stores the value there as a secret in this run"`.

  **`--convert` wins** for that run, and no field is written. Add `"convert-option"` to `ExtractInvariantTests`'
  `FixedValues`.
- `--dry-run --convert …` shows the converted items as `would convert`, with those suggestions gone.

**Text.**
- `HelpUsage` (`:17-18` at cbcc4e2) and `ScanUsage` become
  `extract [--dry-run] [--json] [--prefix P] [--convert <ids|all|location>] <file-or-folder ...> | extract rule list | extract rule <add|remove> <kind> <text> | extract rule set ptrace-check <setting> | extract rule move attach-setting <old> <new>`
  (`ScanUsage` with its `Usage: tswap ` prefix).
- In the same task, regenerate `docs/commands.md`'s generated block with
  `TSWAP_REGENERATE_DOCS=1 dotnet test TswapTests --filter CommandReferenceIsCurrent` and commit it, or the unit suite
  fails (GLM I2). Update the extract synopsis (`docs/commands.md:1255` at cbcc4e2) to match.
- `docs/commands.md` documents the IDs (and when they change), the option, the prompt and the errors.
- The agent prompt (`TswapCore/Prompt.cs:164` at cbcc4e2) lists no extract options, so it doesn't change.

**Tests** (new `ConvertTests.cs`; `ScanFixture`; a chart with `client_secret: <m1>`,
`token_url: https://idp.example.com/oauth2/token`, `token_ttl: 300`, `image: nginx`; no suspicious item, so a clean run
exits 0):
- **Dry run:**
  - `--convert <token_url's id>` → `token_url` would be converted, 1 suggestion left (`token_ttl`), exit 0;
  - `--convert all` → both would be converted;
  - `--convert "<id1> <id2>"`, `--convert <id1>,<id2>` and `--convert <id1> --convert <id2>` → the same;
  - `--convert all --convert all` → the same as `all`;
  - a chart with no suggestion and `--convert all` → nothing converted, exit 0.
- **Real run:** `--convert <token_url's id>` → stored under its derived name and a marker written. The round trip is
  compared as `ExtractRealRunTests.cs:76-85` does: fill the written file in process (`MarkerFill`, R2-I3: no
  `sha256sum`), read both with `YamlScalarReader`, and assert the same scalar count and, per scalar, the same value,
  style and plain type, never printing either text. Not byte equality: the fill keeps the `# tswap:` comments (GLM C5).
- **Full location** (`[UnixFact]`):
  - `--convert '<file>#image@1'` (a silent value) → converted;
  - in a second chart that holds `topic: my-private-topic` (suspicious: a dry run without the option exits 2, GLM C5):
    `--convert '<file>#topic@1'` → converted, and the run with the option exits 0;
  - a file under a folder whose name holds a space and a comma (`my dir,x/a.yaml`):
    `--convert '<that file>#image@1'` → converted (one argument, not split).
- **Values extract never stores** (`[UnixFact]`): a JSON file `{"on": true, "empty": ""}`; `--convert '<file>#on@1'` and
  `--convert '<file>#empty@1'` → each the never-stores error, exit 1, the file's SHA-256 and the vault unchanged.
- **List-form env entry** (`[UnixFact]`, needs B5c): a compose file with
  `services:\n  app:\n    environment:\n      - TOKEN_URL=https://auth.example.com/token\n      - TOKEN=<m2>\n` (a block
  list: in a one-line flow sequence only the last entry gets `EnvEntry` under B5c D3, so `TOKEN_URL` would stay `flow`;
  GLM r2 N1, MiMo r2):
  - `--convert '<file>#services.app.environment[0]@1'` and `--convert '<file>#services.app.environment.TOKEN_URL@1'` →
    each the env-entry error, exit 1, nothing written;
  - `--convert '<file>#services.app.environment.TOKEN_URL@1~2'` (no second such entry) → the "names no value" error;
  - `--convert <TOKEN_URL's id>` → converted with B5c's `:env` marker.
- **Re-demotion:** `token_url` in `a.yaml` and the same value at `token_url` in `b.yaml`; `--convert <a's id>` → both
  converted, no suggestion, no `elsewhere` item.
- **Errors**, each exit 1, with the file's SHA-256 and the vault's record count unchanged, and the typed marker absent
  from all output:
  - an unknown ID (`s-0000`) and a stale ID (the key renamed after the dry run);
  - `--convert <marker>` (not an ID, not `all`, not a location), as the second `--convert` after a valid ID → the
    message names position 2;
  - a location naming nothing; a location naming a marker; a malformed location `/<marker>` (no `#`) → `it has a
    location without '#'.` (the last three `[UnixFact]` except the malformed one, which runs everywhere);
  - `all` with an ID → usage error; `--convert` with no value → usage error.
- **Attach** (with the same fact attribute `AttachRunTests` uses for its attach rows): an attach entry with a matching
  MAC at `token_url`, plus `--convert <its id>` → converted, the `convert-option` note, no field written. And with
  `token_url: <ghp fixture>` under the entry and `--convert '<file>#token_url@1'` → the `never-suggest` note, not
  `convert-option` (the order above).
- `NoValue` everywhere.

**Break-it-once:**
- drop `ForceConvert`'s application; the `#image@1` row must fail;
- drop the unknown-ID check; the `s-0000` row must fail (it must not exit 0);
- echo the piece in the "not an ID" error; the `<marker>` row must fail;
- split a `/` argument like the others; the space-and-comma path row must fail;
- drop the value-exclusion refusal; the JSON `true` row must fail (it must not exit 0);
- drop the env-entry refusal; the `environment[0]` row must fail;
- move `Forced` before `never-suggest` in `LocationVerdict`; the `<ghp fixture>` attach row must fail;
- drop the re-demotion; the re-demotion row must fail.

## Task 3: choosing suggestions at a prompt

**When.** All of these hold:
- a real run (no `--dry-run`);
- no `--json` and no `--convert`;
- `ctx.Console.IsInputRedirected` and `IsOutputRedirected` are both false;
- the scan has at least one suggestion.

An agent or a pipe never sees the prompt.

**Where.** In `ExtractCommand.Scan`, after `ExtractScan.Run` (`:135` at cbcc4e2) and **before**
`ResultObserverForTests?.Invoke(result)` (`:137`), so the observer sees only the final result (GLM M4), and before
`Render` and the vault write (`:139`, `:149`).
1. **Don't flush held output** (R2-C3, R2-I5). `HeldOutput` has no drain, and the held vault lines are flushed once
   later, as today. The prompt writes only its own lines.
2. Write the settings block (the same line templates the report uses for suggestions, IDs included) to **stderr**, so stdout
   stays the report. Render it as the dry run does (`new Rendering(false, null)`), so its line numbers are the lines on
   disk now, before any rewrite (GLM M4).
3. Write the question to stderr: `Convert any of these to secrets? IDs separated by spaces, 'all', or Enter for none: `.
4. Read one line with `ctx.Console.ReadLine()`.
5. Trim leading and trailing white space, then split on runs of spaces or tabs. The valid IDs are those of the
   suggestions shown in step 2 (`result.Suggestions`), not the whole ID map: a setting that an operator's attach entry
   attached was not shown and can't be chosen here (GLM C4).
   - empty: none, so the run goes on as today;
   - `all` alone: **expands to the IDs shown**, never a literal `all` passed on, so an attached setting stays attached
     (controller ruling, GLM C4, MiMo agreeing);
   - otherwise IDs. If any piece isn't one of the IDs shown, or `all` is mixed with IDs, ask again once, without echoing:
     `That isn't a list of IDs from above. IDs separated by spaces, 'all', or Enter for none: `.
   - A second bad line stops the run: throw `TswapException("No suggestion was converted; nothing was written.")`,
     exit 1, nothing written. Register it in `BuildExceptions`.
6. With a selection: dispose the first result's `Planned` and **set `planned = null` at once**, so the `finally` can't
   dispose it twice if the second scan throws. Then run `ExtractScan.Run` again with `Convert` set to the chosen IDs (as
   `ConvertArg`s of kind `Id`) and `Warn = _ => { }`, so rule warnings aren't printed a second time (R2-I5). Then go on as
   today with the second result.
   - **A file changed in between** (the second scan rejects a chosen ID): the `--convert` wording would be wrong here,
     since the user typed no `--convert` (MiMo F9). Catch that rejection and throw
     `TswapException("A file changed while you were choosing; nothing was written. Run extract again.")`, exit 1,
     nothing written. Register it in `BuildExceptions`. Changing only a chosen setting's value keeps its ID: the second
     scan re-reads the file and converts the value now on disk, which is safe (GLM M4).
- End of input (`ReadLine` returns null) means none.
- Ctrl-C: `ReadLine` has no Ctrl-C handling (`SystemConsole.cs:30-34` at cbcc4e2), so on a terminal Ctrl-C ends the
  process by SIGINT before anything is written. Don't change `SystemConsole` or `IConsole`, and don't test Ctrl-C (GLM
  M4, MiMo F4).
- The question and the re-ask text are written by the command itself, like `ExtractAttachRule.Prompt` (`:45-50` at
  cbcc4e2), and are deliberately not in `ReportTemplates.StderrLines`; the Task 3 tests pin them (MiMo F10).

**Tests** (new `ConvertPromptTests.cs`: a `FakeConsole` with scripted input and `IsInputRedirected = false`,
`IsOutputRedirected = false`, run through an extension method over `ScanFixture` in that file; MiMo F12):
- the prompt accepts `s-aaaa  s-bbbb` (with extra spaces and a tab) → both converted;
- `all` → every suggestion shown converted;
- with an attach entry at `token_url` (attached in the first scan, so not shown) and `token_ttl` shown, `all` → only
  `token_ttl` converted, `token_url` still attached (its field written as today), and typing `token_url`'s ID is
  refused as not one of those shown;
- an empty line → none, the run as today;
- end of input → none;
- `<marker>` then a valid ID → converted after one re-ask; `<marker>` appears nowhere in stdout or stderr;
- `s-0000` twice → exit 1, no file changed, the vault unchanged;
- a chosen setting's key renamed between the prompt and the second scan (through a test seam on the fixture that edits
  the file after the read) → the "file changed while you were choosing" error, exit 1, nothing written, no `--convert`
  in stderr;
- the observer (`ResultObserverForTests`) is called once, with the second result;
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
- pass the original `Warn` to the second scan; the warnings-once row must fail;
- pass a literal `all` to the second scan instead of the shown IDs; the attach row must fail (`token_url` converted).

## Existing assertions that change

List each in the commit, old → new:
- `SettingLine`'s text, where a test asserts the settings line (B5b's form gains `[<id>]`), and the new `ConvertLine`
  after each suggestion;
- the usage line (`HelpUsage`, `ScanUsage`) wherever a test asserts it, and the regenerated `docs/commands.md` block;
- `ExtractInvariantTests` `Properties`, `FixedValues` and `CheckJson`, as in Tasks 1 and 2.

Any other changed assertion is a stop-and-report.

## Out of scope

- Detection, demotion and the `Setting` outcome themselves (B5b).
- A prompt in `--dry-run`, or in `--json` mode.
- Windows support for the full-location form.

## Amendment history

- 2026-12-12 r3b: MiMo r3 Minor, the generic --convert error names a full location "given as its own --convert value". Both reviewers: ready.

- 2026-12-12 r3: round 2 folded. GLM N1 = MiMo 1 (env fixture is a block list); GLM N2 (`SamePath`, ordinal, value scalar); MiMo 2 (`Forced` set on the already-stored judgement too); GLM N3 (split `/` pieces; `Options` checks `/` arguments with `LocationReason`); GLM N4 (`MarkerFill.Write` `:294-300`); MiMo 3 (wording).

- 2026-12-12: split from B5b r2's items 10 and 11 (owner decision). Folded GLM r2 R2-C1 (never echo typed input),
  R2-C4 (`@<document>`, POSIX-only full locations), R2-I3 (in-process fill), R2-I5 (no second warnings, the exception,
  `planned = null`), the `--convert` half of R2-C5 (demotion again after converting), the `HeldOutput` part of R2-C3
  (no flush before the prompt), and MiMo I9, M5a and M5c.
- 2026-12-12, r2: folded GLM r1, MiMo r1 and their cross-examination. Controller rulings: `LocationVerdict` order
  `not-a-setting-key` → `never-suggest` → `Forced` (`convert-option`) → `no-shape` (both reviewers ended there); Task 2's
  dry-run chart has no suspicious item, and the round trip compares reader scalars, not bytes (GLM C5); a full location
  naming a B5c list-form env entry is refused, by `[i]` or `.NAME` (GLM C2, MiMo F11); errors name the argument as "the
  value at position <n>", no ordinals, with a `ConvertArg` record that keeps positions (GLM C3, MiMo F2, F6); a `/`
  argument is taken whole (GLM I4, MiMo F1); `all` at the prompt expands to the shown IDs (GLM C4). Also: locations naming
  a value extract never stores are refused (GLM C1); the 4-hex short form and widening stay (owner's short IDs), with the
  cross-run cost stated and the stale-ID error saying so (MiMo F5); `HelpUsage` text given and the docs block regenerated
  (GLM I2); the location error follows `it <reason>` and registers `<r>` (GLM I3); `InputEntry` overloads and an optional
  `ids` argument (GLM I5); the ID pattern admits 4, 8 or 16 hex only (GLM I6); `convert-option` dropped from
  `LocationRefusalTexts` (GLM I1); `Convert` non-nullable, `BuildLines`, a third suggestion for the collision row (GLM
  M2, MiMo F7, F8); `all` with no suggestions, `CapabilityUrlCause`, fact attributes (GLM M3); the prompt's placement
  before the observer, its rendering, Ctrl-C, its own stale error and its texts outside `StderrLines` (GLM M4, MiMo F4,
  F9, F10); a scripted-console extension over `ScanFixture` (MiMo F12); citations (GLM M1). B5c's `CheckNames` call stays
  after the renamed `SettingsAndConvert`.
