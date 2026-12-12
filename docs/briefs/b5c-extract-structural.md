# Brief B5c: `tswap extract` converts compose list-form env entries and flags secrets in embedded config (#557: 3, 5)

This body is authoritative; the amendment history at the end is a record only.

Milestone 0.4, the gate before **v0.4.0-rc.2** (#552, #557). The owner decided on 2026-12-12 to fix all of #557 before rc.2,
in three parallel briefs with separate file ownership:
- **B5a**: naming (1, 2, 8);
- **B5b**: detection noise (4, 6, 7, 9, 10, 11, 12, 13);
- **B5c**: this brief, findings **3** (compose list-form `KEY=value` gets a real marker form) and **5** (a secret inside
  a block-scalar string of embedded config is flagged fail-closed; parsing it into markers is out of scope).

Owner goals for #557 (2026-12-12):
- users can take existing config files and import their secrets into tswap well, with little noise;
- **trying extract on real configs must not expose values**, so nobody ever has to burn a secret because they ran
  extract, as a dry run or a real run.

**Base: `origin/main` at cbcc4e2** (v0.4.0-rc.1 plus the 0.3.5 merge-forward, #556). Branch `brief/b5c`. Every
citation is at cbcc4e2. If `origin/main` has moved when you start, merge it first. A citation that no longer holds is
then the merged code's; say so in the task's commit message. A merged change from B5a or B5b to a file this brief only
*reads* (below, "File ownership") is expected: build on it and don't edit it.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- issue #557, body and comments (`gh issue view 557 --comments`);
- `docs/briefs/b3-extract-yaml.md`: D7 (the plan, markers, the trial fill), D9 (verification), D10 (the file write),
  D11 (the report), D12 (exit codes). B5c adds beside B3a's interfaces and restates none of its rules;
- `docs/briefs/t73-marker-metadata.md`: D1 and D2 (the marker grammar), D4 to D7 (the YAML fill engine);
- `docs/commands.md`: "Marker words" (`:255-331`) and "Finding secrets in config files (extract)" (`:1253-1340`);
- the code, all at cbcc4e2:
  - `TswapCore/Markers/MarkerSyntax.cs`: all of it. `Words` is at `:13`, `Conflicts` at `:19`;
  - `TswapCore/Markers/MarkerFill.cs`: all of it. `Core` steps 2 to 7 are at `:110-260`: targets `:153-166`, values
    `:168-235`, `IsPlaceholder` `:263-276`, `Verify` and `Holds` `:307-406`;
  - `TswapCore/Extract/YamlScalarReader.cs`: positions `:263-270`, `FinishMapping` (the `name`/`value` pair) `:323-348`;
  - `TswapCore/Extract/ScannedModel.cs`: `ScalarPosition` `:12`, `ScannedScalar` `:79-89`;
  - `TswapCore/Extract/ExtractScan.cs`: `JudgeFile` `:477-503`, `RuleF` `:505-540`, `Collect` `:547-590`,
    `StoredValueOf` `:598`;
  - `TswapCore/Extract/ExtractPlan.cs`: `Placeholder`/`Gap` `:66-67`, `MarkerOf` `:93-105`, `Build` `:118-170`, `Rewrite`
    `:176-193`, `Verify` and its three checks `:265-387`;
  - **read only (B5b's files):** `TswapCore/Extract/Detection.cs` (`Judge` `:93-115`, `HitsOf` `:118-137`, the table
    `:150-165`, `Outcome` `:168-190`), `ValueShapes.cs` (the assignment rule `:273-322`) and `Exclusions.cs`
    (`IsValueExclusion` `:43-61`, `IsBuiltInKeyExclusion` `:66-67`);
  - `TswapCli/Commands/ExtractCommand.cs`: the item line `:580-620`, the JSON items `:690-695`;
  - `TswapCli/ExtractReportTemplates.cs`: `Suspicious` `:36-37`, the template list `:237`;
- the tests: `TswapTests/Markers/MarkerSyntaxTests.cs`, `MarkerFillTests.cs`, `FillInsertedTests.cs`,
  `RunMarkerWordTests.cs`; `TswapTests/Extract/ExtractPlanTests.cs`, `ExtractRealRunTests.cs`,
  `ExtractRealRunInvariantTests.cs`, `ExtractCommandTests.cs` and `StderrTemplatesTests.cs`.

The standard rules hold:

- one commit per task, in the order given. **Test first, every task:** write the task's tests, run them and quote the
  failures in your notes, then write the code. A test that pins behaviour that already holds passes as soon as it is
  written; its break-it-once mutation is then the evidence;
- a break-it-once check per key test: name in the commit message which line you changed and which test failed;
- `./runtests.sh --unit` after each task, the full `./runtests.sh` at the end;
- no hardware suites, `ykman`, `sudo`, real YubiKeys, FIDO2 keys, TPMs or Secure Enclaves, and never `~/.config/tswap`.
  Use test vaults only (`TSWAP_TEST_KEY`, `RecordVaultTestSupport.InitRecordVault`);
- commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and name their paths
  (`git commit -F msg -- <paths>`). No push, merge (beyond the merge of `origin/main` above) or rebase;
- stop and report when the brief can't be built as written;
- **no existing test's assertion changes** except those named in "Existing tests". Any other is a stop and report;
- tests use a fixed clock (`FleetMachine.Clock`) and no sleeps;
- write escapes byte-exactly. Test sources that must hold a backslash escape or a non-ASCII character are written
  with a script or C# escapes. Before each commit, run `git diff --cached -U0 | grep -nP '[^\x00-\x7F]'` and justify
  every hit in the commit message.

## No value is ever printed

This is the owner's goal 2 applied to this brief. It holds for every path B5c adds, in a dry run and a real run, on
success and on failure:

- **The `env` marker and its fill** (D1, D2). No refusal, warning, note, exception text or `--json` field holds the value
  being filled, any part of it, or any escaped form of it. A refusal names the line, the marker's tail, the token and
  the style only, as T73's refusals do (`MarkerFill.cs:58-68`).
- **The extract report for env entries** (D3, D4). Items print the file, line, column, key path and secret name, as
  today. The env variable's name (`DB_PASSWORD`) is a key, so it may appear in the key path. The value after `=` never
  appears.
- **The embedded-config item** (D5). It names only the file, the line and column of the block scalar, and the
  outer key path. It never quotes the block's text: no inner value, no inner key, no inner line.
- **A failed or partial write** leaves the original file intact, byte for byte, with nothing half-converted. This is
  B3a D10's per-file rule (verify, then a whole-file replace through a temporary file), and it must hold for files
  with env edits too. The report for such a file says `changed` or `write-failed`, as today.
- **How it is tested** (in Tasks 2, 4 and 5). Every test fixture value is a unique marker string, such as
  `B5C-VAL-<8 hex>`. Each case asserts with `Assert.True(!output.Contains(marker), "<case name>")` that no fixture
  value, and for D5 no inner key either, appears in stdout, stderr or the `--json` text. Never use
  `Assert.Equal`/`Assert.Contains` over output text: a failure message would print the value. Each such test has a
  break-it-once step: make the code under test print the value, and that test must fail.

## What is wrong (evidence)

The tests below were run with the installed v0.4.0-rc.1 on 2026-12-12, on synthetic files with fake values. The
scratch files were not committed.

**Finding 3: compose list-form env entries are left in place, and judged differently from the mapping form.**

```yaml
# list.yml
services:
  app:
    environment:
      - DB_PASSWORD=fake-pw-Q7zr9Kx2
      - POSTGRES_PASSWORD_FILE=/run/secrets/db
      - API_TOKEN=${TOKEN}
      - DEBUG_TOKEN=true
      - SECRET_KEY_BASE=fake-skb-H6tv1Rm4
      - MODE=batch
```

`tswap extract --dry-run --json` gives these results. The mapping form (`map.yml`) has the same names, with
`DEBUG_TOKEN: "true"`:

| Entry | List form today | Mapping form today |
|---|---|---|
| `DB_PASSWORD` | left in place, `position`, path `environment[0]` | converted, path `environment.DB_PASSWORD` |
| `POSTGRES_PASSWORD_FILE` | nothing | nothing (the built-in `file` exclusion) |
| `API_TOKEN=${TOKEN}` | **left in place, `position`** (a reference stored as a secret) | nothing (the `${VAR}` exclusion) |
| `DEBUG_TOKEN=true` | left in place, `position` | converted (quoted `"true"`) |
| `SECRET_KEY_BASE` | **suspicious** (the entropy rule over the whole `NAME=value` text) | converted |

A flow sequence, `environment: ["REDIS_PASSWORD=fake-rp-W4kd2Hs9", "MODE=batch"]`, gives `left-in-place`, `flow`. Any
item left in place makes the run exit 3.

The cause has two parts:

1. **Position.** `YamlScalarReader` gives a block-sequence entry `ScalarPosition.SequenceEntry` and a flow entry
   `Flow` (`YamlScalarReader.cs:263-270`). `Detection.Outcome` leaves both in place (`Detection.cs:184-187`). Even
   with another position, B3a's plan can only write `key: ""  # tswap: …` (`ExtractPlan.cs:176-193`), and
   `MarkerFill.IsPlaceholder` accepts only an empty quoted value after `key:` in a block mapping
   (`MarkerFill.cs:263-276`). So no marker form exists for an entry.
2. **Judgement.** The whole scalar `NAME=value` is judged by its sequence path (`environment[0]`, whose last key
   `environment` names nothing). Only the V rule's assignment shape fires (`ValueShapes.cs:273-322`). That shape
   matches built-in words only, so operator key words are ignored. It treats the value as the text after `=` with no
   exclusions, so `${TOKEN}` is caught. It sees no key exclusion, so it differs from the mapping form on `_FILE`, `_PATH`
   and `existing`. Entropy is then measured over the whole entry, which gives the `SECRET_KEY_BASE` suspicious item.

**Finding 5: a secret inside an embedded config string is a silent miss.**

```yaml
extraEnv: |
  - name: KC_SPI_TRUSTSTORE_PASSWORD
    value: fake-ts-P9qw3Vn7
```

This gives no item and no suspicious line. The block's key (`extraEnv`) names nothing, and the block's text has no V
shape (no `NAME=`, no token prefix) and fails the entropy rule (it holds white space). Bitnami charts use this
`tpl`-string pattern widely: `extraEnv`, `extraEnvVars`, `extraConfig` and `configuration` holding YAML, INI or
properties text.

## Design decisions

### D1. The `env` marker word

`MarkerSyntax.Words` becomes `["json", "plain", "single", "env"]`, with `env` appended last so `Format`'s order for
existing markers is unchanged. `Conflicts` gains `("env", "plain")`, `("env", "single")` and `("env", "json")`, appended
in that order. The suffixes combine as usual: `NAME:env`, `NAME:previous:env`, `NAME:totp:env`, `NAME:discarded:env`.

Meaning: **the marker's value is appended after `=` inside the list entry on its line, in that entry's own quoting.**
The entry carries the variable's name; the marker carries the secret's name. Both forms below are YAML that Compose
reads:

```yaml
environment:
  - DB_PASSWORD=  # tswap: app-db-password:env
  - "API_TOKEN="  # tswap: app-api-token:env
  - 'SMTP_PASS='  # tswap: app-smtp-pass:env
worker:
  environment: ["REDIS_PASSWORD="]  # tswap: worker-redis-password:env
```

The unfilled file is valid YAML, and each entry reads as the variable set to an empty value. The filled file has
each entry as it was originally written, plus the kept marker comment, which matches the YAML rule of B3a's real
run: same values on the same lines, the comment kept.

### D2. The `env` placeholder and its fill (`MarkerFill.cs`)

**The placeholder.** A marker whose words hold `env` is valid only when step 4's target (the last scalar ending before
the comment, `MarkerFill.cs:153-166`, unchanged) meets all of these:

- it is a `Scalar` that is not a key, with no anchor and no tag;
- its style is Plain, SingleQuoted or DoubleQuoted;
- its parent node is a `SequenceStart`, block or flow;
- its decoded value matches `\A[A-Za-z_][A-Za-z0-9_.-]*=\z`. That is the variable's name and `=`, with nothing
  after. Dots and dashes are allowed for names such as `spring.datasource.password`;
- the text between its end and the comment is only spaces or tabs, and in a flow sequence also `,`, `]` and `}`;
- it ends on the comment's line.

Otherwise the refusal is:

```
Line <n>: '# tswap: <tail>' must follow a list entry ending in '=' on its line (- NAME=  # tswap: <tail>); nothing was filled.
```

A marker without `env` keeps today's placeholder rule exactly. An env-shaped entry never satisfies it.

**The value.** Resolve the token as today, including `previous`, `totp` and `discarded`. The written text replaces
the placeholder's whole span `[Start, End)`, keeping its raw text up to the closing quote:

- **Plain:** `raw + value`. A pre-filter refuses before writing when the value is empty, or holds a line break, a
  control character, U+FEFF or a lone surrogate. It also refuses when the value ends in white space or `:`, holds
  `" #"` or `": "`, or, in a flow sequence, holds any of `,[]{}`. The re-parse (Verify) decides the rest.
- **SingleQuoted:** `raw[..^1] + value.Replace("'", "''") + "'"`. `SingleSafe(value)` must hold.
- **DoubleQuoted:** `raw[..^1] + Apply.EscapeForDoubleQuotes(value) + "\""`.

The `FillTarget` has `Value = decodedPlaceholder + value` (the whole entry's value) and `Style` equal to the
placeholder's style. So `Verify` and `Holds` (`MarkerFill.cs:307-406`) run unchanged: the event structure, every other
scalar, the comments and the untouched text are all compared. The report row for `run`'s masking is
`(token, value, form)`, where `form` is the value as written without the prefix (the escaped or doubled form for
quoted entries).

**Refusals** are typed `MarkerStyleException` under `FillInserted`, like T73's three:

```
Line <n>: '# tswap: <tail>': the value of '<token>' can't be written exactly inside this unquoted list entry, so nothing was filled. Quote the entry (- "NAME="  # tswap: <tail>) to fill it double-quoted.
Line <n>: '# tswap: <tail>': the value of '<token>' can't be written exactly inside this single-quoted list entry (no line breaks, tabs or control characters), so nothing was filled. Use double quotes (- "NAME="  # tswap: <tail>).
```

A Verify failure on an env target throws the unquoted or single text by the placeholder's style, and
`StructureRefusal` for double-quoted.

**JSON.** No change. `env` plus `json` is refused by the conflict. A `:env` marker in a JSON file is refused by
`JsonMarkerFill`'s existing rule that a JSON marker needs `json` (`JsonMarkerFill.cs:283`); a test pins it.

### D3. Env entries in the scan (`ExtractScan.cs`, new `TswapCore/Extract/EnvEntries.cs`)

The judgement and plan of a list entry must match the mapping form's. `EnvEntries.Split(ScannedScalar s, string
yamlText, …) → ScannedScalar` (internal) is applied to each value scalar of a YAML file in `JudgeFile`, before it is
judged (`ExtractScan.cs:482`). The reader is untouched: `check --plaintext` (`PlaintextScan.cs:491`) and every other
caller still see raw scalars.

An entry qualifies when all of these hold:

- the scalar is not a key, and has no tag or anchor (position not `Properties`);
- its style is Plain, SingleQuoted or DoubleQuoted;
- its path is a sequence index, and the sequence's own path ends in the text segment `environment`, or in `build`
  then `args` (Compose build args);
- its value matches `\A(?<name>[A-Za-z_][A-Za-z0-9_.-]*)=(?<value>.*)\z` (`Singleline`). The name and value are split at
  the first `=`.

Everything else is returned unchanged.

A qualifying entry is returned `with`:

- **`Path`:** the sequence's path (`s.Path.Parent`, the same instance for every entry, so `SettingShapes`' sibling
  test `ReferenceEquals(other.Path.Parent, parent)` holds) with the text segment `name` appended. The key path prints
  as `services.app.environment.DB_PASSWORD`, as the mapping form does.
- **`Value`:** the value part. `Empty` is true when it is empty.
- **`Position`:** `ScalarPosition.EnvEntry` (a new enum member, appended), or the original `SequenceEntry`/`Flow`
  when the entry can't be rewritten (below).
- **`Env`:** a new init-only property on `ScannedScalar`, `EnvEntrySpan? Env { get; init; }`, where
  `public sealed record EnvEntrySpan(int ValueStart, int ValueEnd, int InsertAt)`. `ValueStart` and `ValueEnd` are the
  raw span of the value part. For Plain, that is from just after the first raw `=` to `End`. For quoted, it is from
  just after the first raw `=` to `End - 1`, the closing quote. `InsertAt` is where D4 inserts the marker. `ToString`
  prints offsets only. `ScannedScalar.ToString` stays positions and kinds only, with `env {Env is not null}` added.

`Start`, `End`, `Line`, `Column` and `Style` stay the whole entry's. So the item's line and column, the elsewhere scan's
handled span (`ElsewhereScan.cs:53`) and `TouchesMarkerText` all cover the whole entry.

**Mapping the raw `=`.** The raw text from the scalar's first content character (after the opening quote, for quoted
styles) up to the first raw `=` must equal `name` exactly. If it doesn't, for example because an escape sits inside
the name, the entry keeps its original position (`SequenceEntry`/`Flow`), keeps the new path and value, and is left in
place as today. Escapes inside the value part are fine, because D4 removes the raw span whatever it holds.

**When an entry can be rewritten** (`EnvEntry`; `InsertAt` set):
- **block sequence:** always. `InsertAt = End`;
- **flow sequence:** only when the entry ends on a line where nothing follows it except spaces, tabs, `,`, `]`, `}`
  and then a comment or the line's end. The entry must also be the last scalar on that line. `InsertAt` is just after
  the last of those flow indicators, before any spaces that precede a comment. Any other flow entry keeps `Flow` and
  is left in place with reason `flow`, as today. That includes several secrets on one flow line, because B3a allows one
  edit per line (`ExtractPlan.cs:345`).

**Judgement.** `Detection.Judge` then sees the entry exactly as it sees `DB_PASSWORD: value` under a mapping:
- K by the last key, with operator key words included;
- the value and key exclusions (`${VAR}`, `{{ .Values.x }}`, `_FILE`, `_PATH`, `existing`; a plain `true` or `null`
  is a YAML bool or null, as unquoted in a mapping);
- V and entropy over the value part only.

`Outcome` reaches `Converted` for `EnvEntry`, because its position isn't in `Detection.cs:184-187`. No edit to
`Detection.cs` is needed. If one turns out to be, stop and report.

Two known differences remain, listed rather than fixed because both live in B5b's file:
- a plain value with a leading zero (`- PIN=0123`) is left in place, `ambiguous-number`, although the entry is a string;
- a plain `true`/`null` value is excluded, although Compose reads the list form's value as a string.

**Names.** The new path gives names such as `docker-compose-services-app-environment-db-password` through
`ExtractNaming` unchanged. How key words in a name are printed is B5a's finding 1. B5c asserts no exact name, only
that the name doesn't end in a positional `-0`.

**Attach rules.** `AttachEntry` locations and `rule add attach-setting` read paths with the reader, so they don't
see the `environment.NAME` form. B5c makes no change there. A test pins that `rule add attach-setting` at an
`environment.NAME` location of a list-form file is refused as a location that isn't in the file, before any prompt.
That fails safe. The rest is a follow-up issue (see "Out of scope").

### D4. The plan and verification for env edits (`ExtractPlan.cs`)

**`MarkerOf`.** For an item whose scalar has `Env` set, the words are `["env"]`, with no style word. The suffix is as
today.

**`Rewrite`.** For such an item, the edit is one replacement of `[ValueStart, InsertAt)` in the original text:
- `Removed = text[ValueStart..InsertAt)`;
- `Inserted = text[ValueEnd..InsertAt) + Gap + marker`. That keeps the closing quote and any flow indicators, then
  adds `  # tswap: <marker>`;
- `MarkerStart` is the offset of the `#` in the rewritten text.

`PlannedEdit` gains two init-only properties:
- `internal string Inserted { get; init; }`, which defaults to `Placeholder + Gap + Marker` for B3a's edits;
- `internal int ScalarStart { get; init; }`, which defaults to `Start`. For env edits it is the scalar's `Start`.

`ToString` is unchanged.

Examples (`⏎` marks a line end):

```
- DB_PASSWORD=fake-pw  # old⏎           ->  - DB_PASSWORD=  # tswap: N:env  # old⏎
- "API_TOKEN=fake\ttok"⏎                ->  - "API_TOKEN="  # tswap: N:env⏎
environment: ["REDIS_PASSWORD=fake"]⏎  ->  environment: ["REDIS_PASSWORD="]  # tswap: N:env⏎
```

**Verify (`ExtractPlan.cs:265-387`)** generalises from the edit's own fields, so B3a's edits behave exactly as before:

- **(a) `UndoGivesOriginal`:** the inserted text starts at `e.MarkerStart - (e.Inserted.Length - e.Marker.Length)`
  and must equal `e.Inserted`; `e.Removed` is put back. For B3a's edits this is `MarkerStart - 4`, as today.
- **(b) `SameStructure`:** the converted set is keyed by `e.ScalarStart`. For a converted env scalar, `a.Value` must
  equal `b.Value[..(b.Value.IndexOf('=') + 1)]`, and `a.Style` must equal `b.Style`. Other converted scalars keep
  `""`/DoubleQuoted. The expected line is `original[lineStart..e.Start] + e.Inserted + original[e.End..lineEnd]`, and
  the shift is `e.Inserted.Length - (e.End - e.Start)`. The one-edit-per-line rule stays.
- **(c) `FillGivesOriginal`:** unchanged. The `env` fill restores each entry's value and style, so it holds.

The trial fill (`Build` `:118-170`) is unchanged. A value the entry's style can't carry exactly becomes
`style-not-exact`, stored, as for any other style failure.

### D5. Embedded config in a block scalar: flagged, fail-closed (new `TswapCore/Extract/EmbeddedConfig.cs`)

**Which scalars.** In a YAML file: a value scalar (not a key) whose style is Literal or Folded, whose first judgement
is **no item** (`!IsItem`), and whose value, trimmed of trailing line breaks, has at least two lines. A block that is
already an item (for example `password: |`, left in place as `block`) is not looked at again.

**How it is judged**, in `EmbeddedConfig.Judge(ScannedScalar block, DetectionRules rules) → (bool Flag, IReadOnlyList<string>
InnerValues)`. It prints and keeps no text beyond the returned values. It runs two passes:

1. **Parsed.** `YamlScalarReader.Read(block.Value)`. If it succeeds with at least one inner value scalar that isn't at
   `DocumentRoot`, each inner value scalar is judged with
   `Detection.Judge(inner, new ScalarContext(InputFormat.Yaml, false, block.Value), rules)`. That is the full rule
   set, the `name`/`value` pair included, so the Keycloak entry is a K hit through its `name:` (`YamlScalarReader.cs:323-348`).
   An inner scalar **counts** when its judgement `IsItem` and its value doesn't contain `{{` (a Go template is a
   reference, not a secret).
2. **Lines**, only when the parse fails or yields only a document-root scalar (INI, properties, templated text). Each
   line, after optional leading white space and an optional `- `, is matched against
   `(?<k>[A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*(?<v>\S.*?)\s*\z`. It counts when:
   - `KeyWords.Hits(KeyWords.Words(k), rules.KeyWords)` holds;
   - `v` doesn't contain `{{`;
   - `v` isn't `${…}`-only;
   - `v` isn't `""` or `''`.

   A line `name: <n>` whose `<n>` words hit, followed by a next non-empty line `value: <v>` with `<v>` counting by the
   same value rules, also counts.

`Flag` is true when anything counts. `InnerValues` are the counted values: the inner scalars' values, or the `v` texts.
There is one level only: inner block scalars are not judged again.

**The item.** A flagged block becomes **one suspicious item** at the block scalar's own line, column and key path, with
reason `embedded`. The constant lives in `EmbeddedConfig.Reason`, so B5b's `Detection.cs` isn't touched. The item's
`Judgement` is `new Judgement(RuleHits.K, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious, EmbeddedConfig.Reason, false)`.
The counted `InnerValues` join S the same way a hit value's copies do (`ExtractScan.cs:563-570`), **but not by
editing `Collect`**: B5a owns `Collect` `:564-579`, `:227`, `:273-274` and `:279`, and B5b owns `:495-500`. Add the
values to S after `Collect` returns, at its call site or in a new helper in `EmbeddedConfig.cs`. If that can't be done
without touching those lines, stop and report. So the report's
redaction (`OutputRedaction`) treats them as any hit value. The block is never stored, so no elsewhere cascade follows.

**The report.**
- Text, a new template `ReportTemplates.SuspiciousEmbedded`:
  ```
    ? line <n>  <x>: a text block that reads as configuration holds a key that may name a secret; nothing in it would be stored. Move its secrets out by hand (tswap ingest) and run extract again.
  ```
  It is added to the template list (`ExtractReportTemplates.cs:237`) and chosen in the item line's `default` arm
  (`ExtractCommand.cs:618`) when `item.Reason == EmbeddedConfig.Reason`.
- `--json`: `"action": "suspicious"`, `"reason": "embedded"`. `ExtractCommand.cs:694` passes the reason for a
  suspicious item whose reason is `embedded`. Every other suspicious item keeps `reason` null.
- Exit 2, as for any suspicious item (`ExtractCommand.cs:372-380`). A real run converts the file's other candidates
  as today and leaves the block untouched.

## Tasks

### Task 1: the `env` word (`MarkerSyntax.cs`)

D1. Tests in `MarkerSyntaxTests.cs`:
- `NAME:env`, `NAME:previous:env`, `NAME:totp:env` and `NAME:discarded:env` parse with `Words == ["env"]`;
- `NAME:env:plain`, `NAME:single:env` and `NAME:json:env` are refused with `'env' and '<x>' can't be combined.`, using
  the conflict text's own order;
- `NAME:env:env` gives the repeated-word reason;
- `Format("n", null, ["env"]) == "n:env"`, and `Format("n", "previous", ["env"]) == "n:previous:env"`;
- `HasWordedMarker` is true for a file whose only marker is `NAME:env`.

Break-it-once: drop `("env", "json")` from `Conflicts`, and the `NAME:json:env` row must fail.

### Task 2: the `env` fill (`MarkerFill.cs`)

D2. Tests in a new `TswapTests/Markers/EnvMarkerFillTests.cs`, through `MarkerFill.Fill` and `FillInserted`, with a
test lookup:

- **Round trip**, for each style (plain, single, double) × each sequence form (block, flow `[…]` one entry, flow with
  the entry last of two) × each line ending (LF, CRLF) × with and without a BOM. The filled text with the inserted
  `Gap + marker` cut out equals the original fixture byte for byte (`Assert.True(equal, case)`), for values the style
  writes back in the same spelling. A double-quoted value with a tab or `"` round-trips by value (re-read and
  compared), not by bytes;
- `apply` and `run cat-free {{@file}}` end to end on a compose file with three `:env` markers and one wordless
  `key: ""` marker (`RunMarkerWordTests` shape). The filled copy reads back with every entry's value;
- **Refusals**:
  - `:env` after `key: ""`;
  - after a mapping entry `- key: ""`;
  - after an entry already filled (`- A=x`);
  - after an entry with no `=`;
  - after an anchored entry;
  - on a comment-only line;
  - two `:env` markers on one flow line;
  - a plain value with `" #"`;
  - a plain flow value with `,`;
  - a single value with a line break.

  Each refusal is checked by its exact text (`Assert.Equal` on the message is allowed: it holds no value), and the file
  is unchanged;
- **No value printed**: every refusal above, run through `apply` with the fixture value `B5C-VAL-<hex>`, has neither
  the value nor its escaped form in stdout or stderr;
- `FillInserted` throws `MarkerStyleException` for the two style refusals;
- a `:env` marker in a JSON file is refused by the existing JSON rule.

Break-it-once:
- skip `SingleSafe` for env, and the line-break row must fail;
- in the plain pre-filter, drop the flow `,` check, and the flow-comma row must fail, or Verify catches it (record
  which).

### Task 3: env entries in the scan (`ScannedModel.cs`, `EnvEntries.cs`, `ExtractScan.cs`)

D3. Tests in a new `TswapTests/Extract/EnvEntriesTests.cs`:

- **Parity table.** Each name below is written as a list entry (block), as a flow entry and as a mapping entry, and the
  dry-run JSON is compared row by row. The `action` and `reason` are equal, and the key path ends in `.NAME` for all
  three, except where the table says otherwise. Names:
  - `DB_PASSWORD`;
  - `POSTGRES_PASSWORD_FILE=/run/secrets/db`;
  - `API_TOKEN=${TOKEN}`;
  - `SECRET_KEY_BASE=<24 random letters and digits>`;
  - `MODE=batch`;
  - `EMPTY_PASSWORD=`;
  - `spring.datasource.password=<v>`;
  - an operator key word (`exclude`/`keywords` set through the rules test seam).

  The table states the flow rows that stay `flow` (not last on their line);
- **Not entries:**
  - `- DB_PASSWORD` (no `=`);
  - `- --password=x`;
  - an entry under `command:`;
  - a literal block entry `- |`;
  - an anchored entry.

  Each keeps today's judgement;
- an escape inside the name part (`- "DB_PASSWORD=v"`) keeps `SequenceEntry` and is left in place;
- `build: { args: [ "NPM_TOKEN=v" ] }` and the block `build.args` form qualify;
- `EnvEntrySpan`'s offsets: `text[ValueStart..ValueEnd)` is the raw value part, and for a quoted entry `text[ValueEnd]`
  is the closing quote;
- `rule add attach-setting` at `services.app.environment.DB_PASSWORD` on a list-form file is refused as not in the
  file, before any prompt (D3, attach rules).

Break-it-once:
- append the index segment instead of the name, and the parity table's key-path assertions must fail;
- stop setting `EnvEntry` for block entries, and the `DB_PASSWORD` row must fail (`position`).

### Task 4: the plan, verification and the real run (`ExtractPlan.cs`)

D4. Tests in `ExtractPlanTests.cs` (plan level) and a new `TswapTests/Extract/ExtractEnvRealRunTests.cs` (command level,
`ExtractRealRunTests` shape):

- **Rewrite shape:** the three examples in D4, byte for byte, plus a CRLF file and a BOM file;
- **Verify:** for each of (a), (b) and (c), a seam (`RewrittenForTests`) that corrupts one env edit makes the run stop
  with `VerifyFailed`, and the file is unchanged. Corruptions:
  - a byte of the kept closing quote;
  - the placeholder's style;
  - the marker's text;
- **Real run round trip:** a compose file with block, quoted and flow entries, a mapping-form env and a non-secret
  entry. Exit 0. The rewritten file holds the D1 forms. Then `run`'s fill (`{{@file}}` through the command, the
  `RunMarkerWordTests` way) gives a copy whose bytes, with each inserted `  # tswap: <marker>` cut out, equal the
  original's bytes. Compare the SHA-256 in the test; never print either text;
- a rerun after the real run converts nothing and exits 0;
- **Trial fill:** an entry whose value its style can't carry (a plain entry under a flow sequence whose stored value
  is changed through a `LookupForTests` seam to hold `,`) becomes `style-not-exact`, and the file is unchanged at that
  entry;
- **Failed writes:** the B3a seams for `changed` (`BeforeRereadForTests` edits the file) and `write-failed` on a compose
  fixture. The file's SHA-256 equals the original's, no temporary file is left beside it, and the items say `changed` or
  `write-failed`;
- **No value printed:** each case above, dry run and real run, in text and `--json`, with `B5C-VAL-<hex>` values. No
  value appears in stdout, stderr or the JSON (`Assert.True`).

Add the env-entry shapes (block plain, block double, flow last entry) to `ExtractRealRunInvariantTests`' generator as
new shapes. Its assertions are unchanged.

Break-it-once:
- in `UndoGivesOriginal`, use `MarkerStart - 4` for env edits too, and the round trip must fail (`VerifyFailed`);
- in `SameStructure`, compare env scalars to `""`, and the same.

### Task 5: embedded config (`EmbeddedConfig.cs`, `ExtractScan.cs`, report)

D5. Tests in a new `TswapTests/Extract/EmbeddedConfigTests.cs`. Each case asserts the dry-run JSON item (or its
absence) and the exit code:

- **Flagged (exit 2, one item at the block's line, reason `embedded`):**
  - the Keycloak `extraEnv: |` example;
  - a Prometheus-style `alertmanager.yml: |` block with `smtp_auth_password: v`;
  - an INI block `[database]⏎password = v`;
  - a properties block `spring.datasource.password=v⏎other=x`;
  - a folded `>` block holding YAML;
  - a templated block whose parse fails, holding `- name: X_TOKEN⏎  value: v`;
- **Not flagged (no item):**
  - the same Keycloak block with `value: {{ .Values.x | quote }}`;
  - a block whose secret-named entry's value is `${VAR}`;
  - prose (`description: |⏎  This chart sets up a database.⏎  See the docs.`);
  - a one-line block;
  - a block under `password: |` (already an item, `block`, unchanged);
  - a block with only non-secret keys;
- a real run over a file with one flagged block and one ordinary converted value converts the value, leaves the block
  byte-identical, and exits 2;
- the text report line equals `SuspiciousEmbedded` filled with the line and key path;
- **No text printed:** for every flagged case, neither the inner value (`B5C-VAL-<hex>`) nor the inner key
  (`KC_SPI_TRUSTSTORE_PASSWORD`, `smtp_auth_password`, …) nor any inner line appears in stdout, stderr or the JSON
  (`Assert.True`).

`StderrTemplatesTests` gains a producer for `SuspiciousEmbedded` (input only).

Break-it-once:
- skip the `{{` value rule, and the `{{ .Values.x | quote }}` row must fail;
- drop the line pass, and the INI row must fail;
- make the item's key path include the inner key, and the no-text test must fail.

### Task 6: docs and the agent prompt (last)

- `docs/commands.md`, "Marker words":
  - the heading becomes `## Marker words: \`json\`, \`plain\`, \`single\` and \`env\``. Update every link to the old
    anchor `#marker-words-json-plain-and-single` (grep; `docs/security-model.md:518` is one), so `DocLinkTests` stays
    green;
  - the table gains `pin:env`, `pin:previous:env` and the three refused combinations;
  - "What each word writes" gains `env` (D1's example);
  - the placeholder paragraph (`:291-296`) says a list entry ending in `=` is the `env` placeholder.
- `docs/commands.md`, extract:
  - "What it finds" says a Compose `environment` or `build.args` list entry `NAME=value` is judged as `NAME: value`
    would be, with the key path `….environment.NAME`;
  - "What stays in place" keeps `position` and `flow` for other entries and for a flow entry that isn't last on its
    line;
  - the suspicious paragraph gains the embedded-config item (D5), and says it is listed, never stored, and that its
    text is never printed.
- `docs/security-model.md:518` gains `# tswap: NAME:env`.
- The agent prompt (`tswap prompt`): only if its extract or marker text lists the marker words. If so, add `env`.
  Change nothing else there.

## Existing tests

- **Owner-sanctioned (owner decision, 2026-12-12; #557 item 3):** `MarkerSyntaxTests.cs:13`'s literal text of
  `UnknownPartReason` gains `env`:
  `… marker words, lower case and joined with ':': 'json', 'plain', 'single' and 'env' (# tswap: NAME:plain, # tswap: NAME:previous:single).`
  Name it in the commit message as "owner-sanctioned 2026-12-12". Any other test that asserts this text literally
  changes the same way and is named in the commit.
- Any existing test whose fixture holds a list entry under `environment` or `build.args` is a stop and report. A grep
  at cbcc4e2 found none: `ExtractCommandTests.cs:466` uses the mapping form.
- `StderrTemplatesTests` gains a producer (input only, Task 5).
- `ExtractRealRunInvariantTests`' generator gains shapes (Task 4). Its assertions don't change.
- If `ReaderShapes` or any test enumerates `ScalarPosition` values and fails on the new member, that is a stop and
  report.

## File ownership

B5c edits only these:
- `TswapCore/Markers/MarkerSyntax.cs`, `TswapCore/Markers/MarkerFill.cs`;
- `TswapCore/Extract/ScannedModel.cs`, `ExtractScan.cs`, `ExtractPlan.cs`, and the new `EnvEntries.cs` and
  `EmbeddedConfig.cs`;
- `TswapCli/Commands/ExtractCommand.cs` (only the item line's `default` arm and the JSON reason at `:694`);
- `TswapCli/ExtractReportTemplates.cs` (only the new template and its list entry);
- the tests named above, `docs/commands.md` (the sections named), `docs/security-model.md:518`, and the prompt text
  if Task 6 applies.

It **must not** edit:
- `Detection.cs`, `CapabilityUrls.cs`, `ValueShapes.cs`, `Exclusions.cs`, `KeyWords.cs` or `ElsewhereScan.cs` (B5b);
- `ExtractNaming.cs` or `KeyPathText.cs` (B5a);
- `YamlScalarReader.cs` or `JsonScalarReader.cs`.

A change that seems to need one of these is a stop and report.

`ExtractCommand.cs` and `ExtractReportTemplates.cs` may also be touched by B5b's report wording. Keep B5c's edits there
to the lines named, so a merge is mechanical.

## Platforms

Text only and platform-neutral. Every new test runs in the unit suite on every CI leg, and the CRLF and BOM rows matter
on Windows. No file-system or permission behaviour changes: D10's write path is reused as it is.

## Out of scope

- **Parsing embedded config into markers.** D5 flags the block only. A follow-up issue: convert secrets inside
  `extraEnv: |`-style blocks.
- **Attach rules at `environment.NAME` locations.** A follow-up issue: `rule add|move attach-setting` and attach
  matching on list-form env entries.
- Leading-zero and `true`/`null` plain values in list entries (D3's two differences). These are B5b's file, recorded as
  a follow-up.
- `.env` files, `env_file:`, XML (#558), JSON arrays of `KEY=value`.
- Several secrets in one flow line: the first one that is last on its line is converted, the others stay `flow`.
- Splitting or reformatting flow sequences.

## Checks for the controller

- With Compose installed, after a real run on a copy:
  `tswap run docker compose -f {{@docker-compose.yml}} config` gives the same output as `docker compose -f <original>
  config`. Diff the two outputs and look only at the result, never at either text.
- Rerun the public-chart scan in `~/rc040/pub` on the router VM (with B5b merged), and count `reason: embedded` items.
  Read a sample of their locations and check each is config text, not prose, before rc.2.
- Router VM: the Keycloak and compose fixtures from #557's comments give 1 suspicious item and 0 items left in place
  respectively.

## Decisions (owner, 2026-12-12)

1. **Env list keys:** only `environment` and `build.args` for rc.2, as drafted. A wider `NAME=value` rule is a follow-up
   issue.
2. **Flow lines with several secrets:** one is converted and the others stay `flow`. The layout is not changed, as
   drafted.
3. **D5's line pass:** keep it. It is fail-closed, and the public-chart rerun decides whether it needs narrowing.
4. **`ExtractScan.cs`:** B5c must not edit the lines B5a or B5b own (above). Whichever brief lands second rebases onto
   `origin/main` and verifies again.

## Amendment history

- 2026-12-12: first draft (B5c fork of the controller session).
- 2026-12-12: owner decisions folded in; the `Collect` overlap with B5a resolved.
