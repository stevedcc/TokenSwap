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

**Merge order: B5b, then B5a, then B5c.** This brief lands last. Each time B5b or B5a lands on `origin/main`, run
`git fetch origin` and `git merge --no-edit origin/main` into this branch (never rebase: accept needs your commits
unchanged), run the full `./runtests.sh` again, and report the merge in your notes. B5c's lines are chosen so those
merges are mechanical (see "File ownership"); a conflict on a line this brief doesn't own is a stop and report.

Read first, in this order:

- AGENTS.md and CLAUDE.md;
- issue #557, body and comments (`gh issue view 557 --comments`);
- `docs/briefs/b3-extract-yaml.md`: D7 (the plan, markers, the trial fill), D9 (verification), D10 (the file write),
  D11 (the report), D12 (exit codes). B5c adds beside B3a's interfaces and restates none of its rules;
- `docs/briefs/t73-marker-metadata.md`: D1 and D2 (the marker grammar), D4 to D7 (the YAML fill engine);
- `docs/commands.md`: "Marker words" (`:255-331`) and "Finding secrets in config files (extract)" (`:1253-1340`);
- the code, all at cbcc4e2:
  - `TswapCore/Markers/MarkerSyntax.cs`: all of it. `Words` is at `:13`, `Conflicts` at `:19`, `UsesWords` at `:114`;
  - `TswapCore/Markers/MarkerFill.cs`: all of it. `Core` steps 2 to 7 are at `:110-260`: targets `:153-166`, values
    `:168-235`, `IsPlaceholder` `:263-276`, `Verify` and `Holds` `:307-406`;
  - `TswapCore/Extract/YamlScalarReader.cs`: positions `:263-270`, `FinishMapping` (the `name`/`value` pair) `:323-348`;
  - `TswapCore/Extract/ScannedModel.cs`: `ScalarPosition` `:12`, `ScannedScalar` `:79-89`;
  - `TswapCore/Extract/ExtractScan.cs`: the pipeline in `Run` (`JudgeFile` calls `:216`, `RuleF` `:219`, `Collect` and the
    redaction `:221-227`, `ElsewhereScan.Run` `:325`), `ScalarJudgement` `:465-472`, `JudgeFile` `:477-503`, `RuleF`
    `:509-536`, `Collect` `:547-590`, `StoredValueOf` `:598`, `Advice` `:628-652`;
  - `TswapCore/Extract/ExtractFields.cs`: `IsPlain` `:98-101` and its callers in `Plan` (`:132-144`, `:193-198`);
  - `TswapCore/Extract/ExtractPlan.cs`: `Placeholder`/`Gap` `:66-67`, `MarkerOf` `:93-105`, `Build` `:118-170`, `Rewrite`
    `:176-193`, `Verify` and its three checks `:265-387`;
  - **read only (B5b's files):** `TswapCore/Extract/Detection.cs` (`Judge` `:93-115`, `HitsOf` `:118-137`, the table
    `:150-165`, `Outcome` `:168-191`, `JudgeKey` `:209-222`, `IsItem` `:63`, `SecretDocuments` `:274-277`),
    `ValueShapes.cs` (the assignment rule `:270-322`: a name directly before `=`, `AssignmentNames` `:77-84`),
    `Exclusions.cs` (`IsValueExclusion` `:43-61`, `IsBuiltInKeyExclusion` `:66-67`, `IsOperatorKeyExclusion` `:70-71`),
    `ElsewhereScan.cs` (the suspicious-item replacement `:138-146`), `SettingShapes.cs` (`ScalarAt` `:398`);
  - `TswapCli/Commands/ExtractCommand.cs`: the item line `:575-620` (its `default` arm `:618`), the JSON items `:690-695`;
  - `TswapCli/ExtractReportTemplates.cs`: `Suspicious` `:36-37`, `Real` `:83-87`, `BuildLines` `:233-289`
    (`lines.Add(Attached)` `:250`);
- the tests: `TswapTests/Markers/MarkerSyntaxTests.cs` (`Format_RoundTrips` `:97-116`), `MarkerFillTests.cs`,
  `FillInsertedTests.cs`, `RunMarkerWordTests.cs`; `TswapTests/Extract/ExtractPlanTests.cs` (`SingleWithBreak` `:104`,
  `Verify_C_Fails` `:287-301`), `ExtractRealRunTests.cs`, `ExtractRealRunInvariantTests.cs` (I2 `:284-296`, I4's
  `values` `:320-322`), `ExtractCommandTests.cs`, and `AttachFieldsTests.cs` (`Templates_Listed_Text` `:550-584`, the
  template-check pattern Task 5 follows).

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
  today. The env variable's name (`DB_PASSWORD`) is a key, so it may appear in the key path, but only when `JudgeKey`
  finds nothing in it; a name that hits V or entropy keeps the entry whole and never becomes a path segment (D3, "Kept
  whole"). The value after `=` never appears.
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

The judgement and plan of a list entry must match the mapping form's, **without ever being quieter than cbcc4e2 is
today and without ever printing a name that may be a value** (GLM r1 C1, C6). The reader is untouched:
`check --plaintext` (`TswapCore/PlaintextScan.cs:491`) and every other caller still see raw scalars.

**Where.** In `JudgeFile`'s scalar loop (`ExtractScan.cs:483-494`), each value scalar of a YAML file goes through
`EnvEntries.Judge(ScannedScalar s, ScalarContext context, DetectionRules rules) → (ScannedScalar Scalar, Judgement Judgement)`
(internal) **before** the duplicate key is counted at `:484`. So two `- DB_PASSWORD=…` entries in one list get duplicates
1 and 2 under `….environment.DB_PASSWORD`, as two mapping keys would. The returned scalar and judgement replace `scalar`
and `Detection.Judge(…)` in the `ScalarJudgement` (`:493`). B5c's edits stay inside the loop body (`:485-493`), so the
loop's closing brace `:494` stays unchanged between them and B5b's comment loop (`:495-501`). For a scalar that doesn't qualify, or that is kept whole
(below), `EnvEntries.Judge` returns `(s, Detection.Judge(s, context, rules))`, exactly today's call.

**An entry qualifies** when all of these hold:

- the scalar is not a key, and `s.Tag is null && s.Anchor is null`. Check the two fields themselves, not the position:
  an anchored or tagged entry inside a flow sequence has position `Flow`, not `Properties`
  (`YamlScalarReader.cs:264-266`, pinned by `YamlScalarReaderTests.Precedence`) (GLM r1 I5);
- its style is Plain, SingleQuoted or DoubleQuoted;
- its path's last segment is a sequence index, and the sequence's own path (`s.Path.Parent`) ends in the text segment
  `environment`, or in `build` then `args` (Compose build args);
- its value matches `\A(?<name>[A-Za-z_][A-Za-z0-9_.-]*)=(?<value>.*)\z` (`RegexOptions.Singleline |
  CultureInvariant | NonBacktracking`). The name and value are split at the first `=`;
- **the raw `=` maps.** The raw text from the scalar's first content character (after the opening quote, for quoted
  styles) up to the first raw `=` exists and equals `name` exactly. An escape inside the name
  (`- "DB\x5FPASSWORD=v"`), or an escaped `=` (`- "DB_PASSWORD\x3Dv"`, no raw `=` at all), fails this (GLM r1 I10).

**Kept whole.** A qualifying entry is still returned unchanged, with today's judgement, when either holds:

1. **The name may be a value** (GLM r1 C1). `Detection.JudgeKey(s with { IsKey = true, Value = name, Style =
   ScannedStyle.Plain }, rules).IsItem` is true: the name hits V or entropy, as a mapping key with that text would
   (`Detection.cs:210-222`). The whole entry is then judged as today (V or entropy over `NAME=value`), its value is a
   hit value, so it joins S in `Collect` and the report redacts it. The name never becomes a path segment. Calling
   `JudgeKey` (rather than copying its rules) keeps parity with whatever B5b changes there.
2. **Splitting would make it quieter than today** (GLM r1 C6). Let `whole = Detection.Judge(s, context, rules)` and
   `split = Detection.Judge(splitScalar, context, rules)`. When `split.Hits == RuleHits.None` **and** `whole.IsItem`,
   the entry is kept whole with `whole`. Examples at cbcc4e2: `- ACCOUNT_KEY=hunter2key`, `- ACCOUNTKEY=hunter2key`,
   `- SIG=hunter2sig` and `- KEY=abcdefghijklmnopqrst` hit V's assignment rule on the whole text
   (`ValueShapes.AssignmentNames`), and their names hold no K word, so the split form has no hit at all; they stay left in
   place, `position`, as today. A split form that **has** a hit but is silenced by an exclusion is used: that is the
   mapping form's deliberate rule. So `- API_TOKEN=${TOKEN}` (K, then the `${VAR}` value exclusion) and
   `- POSTGRES_PASSWORD_FILE=/run/secrets/db` (K, then the `file` key exclusion) are silent, as in a mapping.

Otherwise the split scalar is returned with `split`. The split scalar is `s with`:

- **`Path`:** `s.Path.Parent` (the same instance for every entry of the list, so `SettingShapes`' sibling test
  `ReferenceEquals(other.Path.Parent, parent)` holds) with the text segment `name` appended. The key path prints as
  `services.app.environment.DB_PASSWORD`, as the mapping form does.
- **`Value`:** the value part. `Empty` is true when it is empty.
- **`Position`:** `ScalarPosition.EnvEntry` (a new enum member, appended last) when the entry can be rewritten (below),
  otherwise the original `Flow`.
- **`Env`:** a new init-only property on `ScannedScalar`, `EnvEntrySpan? Env { get; init; }`, where
  `public sealed record EnvEntrySpan(int ValueStart, int ValueEnd, int? InsertAt)`. It is set on **every** split scalar,
  rewritable or not. `ValueStart` and `ValueEnd` are the raw span of the value part: for Plain, from just after the first
  raw `=` to `End`; for quoted, from just after the first raw `=` to `End - 1`, the closing quote. `InsertAt` is where D4
  inserts the marker, or null when the entry can't be rewritten. `ToString` prints offsets only.
  `ScannedScalar.ToString` stays positions and kinds only, with `env {Env is not null}` added.

`Start`, `End`, `Line`, `Column` and `Style` stay the whole entry's. So the item's line and column, the elsewhere scan's
handled span (`ElsewhereScan.cs:53`) and `TouchesMarkerText` all cover the whole entry.

**When a split entry can be rewritten** (`EnvEntry`, `InsertAt` set):
- **block sequence:** always. `InsertAt = End`;
- **flow sequence:** only when the entry is the last scalar on its line. Scan the line from `End`, left to right, and
  stop at a `#` or the line's end. Every character before that stop must be a space, a tab, `,`, `]` or `}`. `InsertAt`
  is just after the last `,`, `]` or `}` found, or `End` when there is none (the last entry of a multi-line flow
  sequence with no trailing comma). A `]` inside a trailing comment is never reached, because the scan stops at `#`
  (GLM r1 I12). Any other flow entry keeps `Flow`, `InsertAt` null, and is left in place with reason `flow`, as today.
  That includes several entries on one flow line, because B3a allows one edit per line (`ExtractPlan.cs:345`).

**Judgement.** `Detection.Judge` sees a split entry exactly as it sees `DB_PASSWORD: value` under a mapping:
- K by the last key, with operator key words included;
- the value and key exclusions (`${VAR}`, `{{ .Values.x }}`, `_FILE`, `_PATH`, `existing`; a plain value that
  `PlainScalarTypes.IsNullOrBool` reads, such as `true`, `null`, `yes`, `no`, `on`, `off` or `~`, is a YAML bool or null,
  as unquoted in a mapping);
- V and entropy over the value part only.

`Outcome` reaches `Converted` for `EnvEntry`, because its position isn't in `Detection.cs:184-187`. No edit to
`Detection.cs` is needed. If one turns out to be, stop and report.

Two known differences from Compose's own reading remain, listed rather than fixed because both live in B5b's file:
- a plain value with a leading zero (`- PIN=0123`) is left in place, `ambiguous-number`, although the entry is a string;
- a plain value `IsNullOrBool` reads is excluded, although Compose reads the list form's value as a string.

**Names.** The new path gives names such as `docker-compose-services-app-environment-db_password` through
`ExtractNaming` unchanged (`OutputRedaction.NameForm` keeps `_`). How key words in a name are printed is B5a's finding 1.
B5c asserts no exact name, only that the name doesn't end in a positional `-0`.

**Advice for a split entry left in place** (GLM r1 I8). `ExtractScan.Advice` (`:628-652`) returns null (the move-it-out
advice) when `r.Scalar?.Env is not null`. A mapping-style edit (`DB_PASSWORD: ""  # tswap: …`) is invalid inside a
Compose list. One line at the top of `Advice`.

**Elsewhere items on a split entry** (GLM r1 I7). `ElsewhereScan` (B5b's file) walks the reader's scalars and replaces a
suspicious item on the same token by `ReferenceEquals` (`ElsewhereScan.cs:141-145`), which a split scalar (a new
instance) never matches. Right after `ElsewhereScan.Run` (`ExtractScan.cs:325`), B5c removes every suspicious value item
whose `Scalar.Env is not null` and whose `(File.Entry, Scalar.Start, Scalar.End)` equals that of an `elsewhere` item's
scalar. The elsewhere item, built from the reader's scalar, keeps the index path (`environment[0]`); that is accepted
and pinned by a test.

**Attach rules and settings.** `AttachEntry` locations and `rule add attach-setting` read paths with the reader, so they
don't see the `environment.NAME` form. B5c makes no change there. A test pins that `rule add attach-setting` at
`<file>#services.app.environment.DB_PASSWORD@1` of a list-form file is refused as a location that isn't in the file,
before any prompt (Linux only, `[LinuxFact]`), and a cross-platform unit test pins that `SettingShapes.ScalarAt` finds
no scalar there. That fails safe. B5b's `SettingShapes` may still suggest a split entry as a setting; the printed rule
line for it would then be refused safely. Suppressing it is B5b's file: see "Cross-brief" (GLM r1 I8).

### D4. The plan and verification for env edits (`ExtractPlan.cs`)

**`MarkerOf`.** For an item whose scalar has `Env` set, the words are `["env"]`, with no style word. The suffix is as
today. Only a split scalar with `InsertAt` set is ever `Converted` (a `Flow` one is left in place by `Outcome`), so
`Rewrite` always has an `InsertAt`; a null there is an internal error (`InvalidOperationException`).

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

- **(a) `UndoGivesOriginal`:** `e.MarkerStart` is the offset of the marker comment's `#` (`ExtractPlan.cs:187`), so the
  inserted text starts at `e.MarkerStart - e.Inserted.IndexOf('#')` and must equal `e.Inserted`; `e.Removed` is put back.
  `Inserted` never holds a `#` before the marker's own (the kept text is only quotes, spaces, tabs, `,`, `]` and `}`).
  Worked through: B3a's `""  # tswap: m` gives `MarkerStart - 4`, as today; a plain env edit (`  # tswap: m`) gives
  `MarkerStart - 2`; a double-quoted one (`"  # tswap: m`) `MarkerStart - 3`; a flow `"]` one `MarkerStart - 4`
  (GLM r1 C2).
- **(b) `SameStructure`:** the converted set is keyed by `e.ScalarStart`. For a converted env scalar, `a.Value` must
  equal `b.Value[..(b.Value.IndexOf('=') + 1)]`, and `a.Style` must equal `b.Style`. Other converted scalars keep
  `""`/DoubleQuoted. The expected line is `original[lineStart..e.Start] + e.Inserted + original[e.End..lineEnd]`, and
  the shift is `e.Inserted.Length - (e.End - e.Start)`. The one-edit-per-line rule stays.
- **(c) `FillGivesOriginal`:** unchanged. The `env` fill restores each entry's value and style, so it holds.

The trial fill (`Build` `:118-170`) is unchanged. A value the entry's style can't carry exactly becomes
`style-not-exact`, stored, as for any other style failure.

**`plain-type` is for `:plain` markers only** (GLM r1 C3). `ExtractFields.IsPlain` (`ExtractFields.cs:98-101`) treats
every converted plain YAML value as a `:plain` marker, which would record a `plain-type` field for a plain env entry,
refuse `- DB_PASSWORD=<<` as `style-not-exact` (an unrecordable type) and mark a reused secret `type-conflict`. B5c adds
`&& item.Scalar?.Env is null` to its YAML arm. An env marker writes the value as text after `=`, so it records no
`plain-type`, as `docs/commands.md:1286` and `docs/security-model.md:525-528` already say for every marker but
`:plain`.

### D5. Embedded config in a block scalar: flagged, fail-closed (new `TswapCore/Extract/EmbeddedConfig.cs`)

**Which scalars.** In a YAML file: a value scalar (not a key) whose style is Literal or Folded and whose first judgement's
`Action` is `ItemAction.None` (no item; after B5b lands this also excludes `ItemAction.Setting`, which a multi-line block
can't take anyway: no setting shape admits a line break). A block that is already an item is not looked at again. That
includes a block whose text hits V, for example a properties block `spring.datasource.password=v`: V's assignment rule
matches a name directly before `=` (`ValueShapes.cs:276-281`), so that block is left in place, `block`, and stored, as
today (GLM r1 C4). Changing that is B5b's file; it is recorded under "Out of scope".

**The text judged.** The block's **content lines as written**: the raw span `yamlText[block.Start..block.End]` after its
header line (the `|` or `>` line), with the common leading indentation removed, joined with `\n`. For a literal block
this is its value; for a folded block it keeps the lines that folding joins, so `extra: >⏎  password: v⏎  other: x` is
judged as two lines, not as `password: v other: x` (GLM r1 I11). The text must have **at least two non-blank lines**.

**How it is judged**, in `EmbeddedConfig.Judge(ScannedScalar block, string yamlText, DetectionRules rules) →
(bool Flag, IReadOnlyList<string> InnerValues)`. It prints and keeps no text beyond the returned values. Two passes:

1. **Parsed.** `YamlScalarReader.Read(text)`. If it succeeds with at least one inner value scalar that isn't at
   `DocumentRoot`, each inner value scalar is judged with
   `Detection.Judge(inner, new ScalarContext(InputFormat.Yaml, Detection.SecretDocuments(innerResult).Contains(inner.Document), text), rules)`
   (GLM r1 M1). That is the full rule set, the `name`/`value` pair included, so the Keycloak entry is a K hit through its
   `name:` (`YamlScalarReader.cs:323-348`), and an embedded Kubernetes Secret's `data`/`stringData` values count. An
   inner scalar **counts** when its judgement `IsItem` and its value doesn't contain `{{` (a Go template is a reference,
   not a secret).
2. **Lines**, only when the parse fails or yields only a document-root scalar (INI, properties, templated text), and only
   when the text is **config-shaped** (GLM r1 C9):
   - **The gate.** Count the non-blank lines that aren't comments (a comment line starts, after spaces and tabs, with
     `#`, `;` or `//`) and aren't template-only lines (`\A[ \t]*\{\{.*\}\}[ \t]*\z`). At least two of them, and at least
     half of them, must be config lines: `\A[ \t]*(?:-[ \t]+)?[A-Za-z_][A-Za-z0-9_.-]*[ \t]*[:=]` or a section header
     `\A[ \t]*\[[^\]\r\n]+\][ \t]*\z`. Prose fails the gate: `This chart sets up a database.⏎See the docs.` has no config
     line, and a paragraph with one `Password: see below` line among sentences has fewer than half.
   - **A line counts** when it matches
     `\A[ \t]*(?:-[ \t]+)?(?<k>[A-Za-z_][A-Za-z0-9_.-]*)[ \t]*[:=][ \t]*(?<v>\S.*?)[ \t]*\z`
     (`CultureInvariant | NonBacktracking`; anchored, so a comment line never matches), and all of these hold:
     - `KeyWords.Hits(words, rules.KeyWords)`, `!Exclusions.IsBuiltInKeyExclusion(words)` and
       `!Exclusions.IsOperatorKeyExclusion(words, rules.ExcludeKeys)`, where `words = KeyWords.Words(k)`;
     - `v` with one pair of matching outer `"` or `'` removed (call it `u`) is not empty, doesn't contain `{{`, and isn't
       `${…}` only;
     - when `v` was unquoted, `!PlainScalarTypes.IsNullOrBool(u)`.
   - A line `name: <n>` whose `<n>` passes the key checks above, followed by a next non-empty line `value: <v>` whose
     `<v>` passes the value checks, also counts.

   Why this narrowing and not dropping the pass: Bitnami's templated `extraEnv: |` blocks fail the YAML parse (the
   `{{- if }}` lines), and they are finding 5's main case; the gate and the anchors keep prose and comments out, and the
   exclusions match pass 1's.

`Flag` is true when anything counts. `InnerValues` are the counted values: the inner scalars' values, or for pass 2 each
`u` and, when it was quoted, also `v`. There is one level only: inner block scalars are not judged again.

**The item.** A flagged block becomes **one suspicious item** at the block scalar's own line, column and key path, with
reason `embedded`. The constant lives in `EmbeddedConfig.Reason`, so B5b's `Detection.cs` isn't touched. The item's
`Judgement` is `new Judgement(RuleHits.None, TableRow.None, TableCell.Suspicious, ItemAction.Suspicious,
EmbeddedConfig.Reason, false)`: `Hits` is None, as `ElsewhereScan.Undecodable()` (`ElsewhereScan.cs:190`) does, so the
invariant "a K hit with no exclusion row is stored" (`Detection.cs:163`, `ExtractRealRunInvariantTests.cs:360-365`)
keeps holding (GLM r1 M2). The block's value then goes to N in `Collect`, which is harmless.

**The inner values join S** (the report's containment redaction) without editing `Collect` or the `Run` lines B5a owns:
- `ScalarJudgement` (`ExtractScan.cs:465-472`) gains `public bool MemberOnly { get; init; }`;
- for each `InnerValues` entry, `JudgeFile` appends a member-only judgement, inside the scalar loop directly after the
  block's own `scalars.Add` (`:493`), never after the loop (B5b owns `:495-501`):
  `new ScalarJudgement(block with { IsKey = true, Value = inner }, null, rules, new Judgement(RuleHits.V, TableRow.None,
  TableCell.Silent, ItemAction.None, null, false)) { MemberOnly = true }`. `Collect`'s key branch (`:557-558`) adds a key
  whose `Hits` isn't None to S and makes no item for it (`IsItem` is false). B5a's revised `Collect` keeps that for keys
  with a V hit (B5a D2), which is why the member uses V;
- `RuleF` (`:509-536`) skips member-only judgements: one `if (j.MemberOnly) continue;` as the first line of its inner
  loop (`:525`, before `var own = StoredBy(j);`).

So a key segment elsewhere in the run that holds an inner value is redacted as for any hit value. The block is never
stored, so no elsewhere cascade follows.

**The report.**
- Text, a new constant `ReportTemplates.SuspiciousEmbedded` placed after `Suspicious` (`ExtractReportTemplates.cs:37`):
  ```
    ? line <n>  <x>: a text block that reads as configuration holds a key that may name a secret; nothing in it would be stored. Move its secrets out by hand (tswap ingest) and run extract again.
  ```
  - It is registered with one new line `lines.Add(SuspiciousEmbedded);` right after `lines.Add(Attached);`
    (`ExtractReportTemplates.cs:250`), not in the list at `:237`, which B5b appends to.
  - `ReportTemplates.Real` (`:83-87`) gains `.Replace("nothing in it would be stored.", "nothing in it was stored.",
    StringComparison.Ordinal)`, so a real run prints no "would" (`docs/commands.md:1392`) (GLM r1 C5).
  - It is chosen by a new arm `case ItemAction.Suspicious when item.Reason == EmbeddedConfig.Reason:` placed directly
    before the `default:` arm (`ExtractCommand.cs:618`), filled like `Suspicious` and passed through `T(…)`.
- `--json`: `"action": "suspicious"`, `"reason": "embedded"`. The reason expression at `ExtractCommand.cs:694` becomes
  `i.Action is ItemAction.LeftInPlace || i.Reason == EmbeddedConfig.Reason ? i.Reason : null`. Every other suspicious
  item keeps `reason` null.
- Exit 2, as for any suspicious item (`ExtractCommand.cs:377`). A real run converts the file's other candidates as today
  and leaves the block untouched.

## Tasks

### Task 1: the `env` word (`MarkerSyntax.cs`)

D1. Tests in `MarkerSyntaxTests.cs`:
- `NAME:env`, `NAME:previous:env`, `NAME:totp:env` and `NAME:discarded:env` parse with `Words == ["env"]`;
- `NAME:env:plain`, `NAME:single:env` and `NAME:json:env` are refused with `'env' and '<x>' can't be combined.`, using
  the conflict text's own order;
- `NAME:env:env` gives the repeated-word reason;
- `Format("n", null, ["env"]) == "n:env"`, and `Format("n", "previous", ["env"]) == "n:previous:env"`;
- `MarkerSyntax.UsesWords` is true for a file whose only marker is `NAME:env` (GLM r1 I9).

`Format_RoundTrips`' count changes (see "Existing tests").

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
  - a single-quoted value holding a tab (`'a<TAB>b'` decoded): YAML carries it, so only `SingleSafe` refuses it (GLM r1
    I4);
  - a single-quoted value holding a line break (YAML folds it, so Verify refuses it with the same single text).

  Each refusal is checked by its exact text (`Assert.Equal` on the message is allowed: it holds no value), and the file
  is unchanged. The two-markers row expects step 3's safety-net text (`MarkerFill.cs:146-148`, "'# tswap:' text that
  isn't a marker comment after a value …"), not D2's placeholder refusal; every other row names the D2 text it expects;
- **No value printed**: every refusal above, run through `apply` with the fixture value `B5C-VAL-<hex>`, has neither
  the value nor its escaped form in stdout or stderr;
- `FillInserted` throws `MarkerStyleException` for the two style refusals;
- a `:env` marker in a JSON file is refused by the existing JSON rule.

Break-it-once:
- skip `SingleSafe` for env, and the **tab** row must fail;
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
  - `spring.datasource.password=<v>` (its key path prints with escaped dots, `….environment.spring\.datasource\.password`);
  - an operator key word, set through the rules test seam with `"key_words"` (and one row with `"exclude_keys"`).

  The table states the flow rows that stay `flow` (not last on their line);
- **Never quieter than today** (GLM r1 C6). `- ACCOUNT_KEY=hunter2key`, `- ACCOUNTKEY=hunter2key`, `- SIG=hunter2sig`
  and `- KEY=abcdefghijklmnopqrst`: each gives the same action, reason and key path as at cbcc4e2 (left in place,
  `position`, path `environment[i]`). Assert this against a fixed expectation, not against a run of the old code;
- **A name that may be a value** (GLM r1 C1). `- <ghp fixture>_TOKEN=other`, `- AKIA<16 fixture characters>_PASSWORD=other`
  and `- <20-character mixed letters and digits fixture>=other` are kept whole: their outcome equals cbcc4e2's (V or
  entropy over the whole entry), their key path ends in an index, and the name appears in none of stdout, stderr,
  `--json` or a planned secret name (`Assert.True`, never `Assert.Equal` over output). Build the fixtures in C# so no
  vendor-shaped literal is committed;
- **Not entries:**
  - `- DB_PASSWORD` (no `=`);
  - `- --password=x`;
  - an entry under `command:`;
  - a literal block entry `- |`;
  - an anchored block entry (`- &a DB_PASSWORD=v`), and an anchored and a tagged flow entry
    (`environment: [&a "DB_PASSWORD=v"]`, `[!!str "DB_PASSWORD=v"]`) (GLM r1 I5).

  Each keeps today's judgement;
- **The raw `=` doesn't map:** `- "DB\x5FPASSWORD=v"` (an escape in the name) and `- "DB_PASSWORD\x3Dv"` (an escaped
  `=`) are not split and keep today's judgement, without an exception (GLM r1 I10);
- **Duplicates:** two `- DB_PASSWORD=…` entries in one list give duplicates 1 and 2 on the same key path;
- `build: { args: [ "NPM_TOKEN=v" ] }` and the block `build.args` form qualify;
- **Flow `InsertAt`:** `environment: ["A_PASSWORD=v"]  # note [x]` (the `]` in the comment isn't used),
  `environment: [⏎  "A_PASSWORD=v"⏎]` (no indicator after the entry: `InsertAt == End`), and `[ "A_PASSWORD=v" , ]`;
- `EnvEntrySpan`'s offsets: `text[ValueStart..ValueEnd)` is the raw value part, and for a quoted entry `text[ValueEnd]`
  is the closing quote;
- **Advice:** a split entry left in place (flow, not last on its line) prints the move-it-out advice, never
  `NAME: ""  # tswap: …` (GLM r1 I8);
- **Elsewhere:** a suspicious split entry whose value also holds a planned value gives exactly one item for that entry
  (the `elsewhere` one, index path), not two (GLM r1 I7);
- **Attach:** `sudo`-free unit test: `SettingShapes.ScalarAt` finds no scalar at `services.app.environment.DB_PASSWORD`
  of a list-form file. `[LinuxFact]` command test: `rule add attach-setting
  '<file>#services.app.environment.DB_PASSWORD@1'` is refused as not in the file, before any prompt (GLM r1 I13).

Break-it-once:
- append the index segment instead of the name, and the parity table's key-path assertions must fail;
- stop setting `EnvEntry` for block entries, and the `DB_PASSWORD` row must fail (`position`);
- drop "kept whole" rule 2, and the `ACCOUNT_KEY` row must fail (silent);
- drop "kept whole" rule 1, and the `_TOKEN=other` row's no-name-printed assertion must fail.

### Task 4: the plan, verification and the real run (`ExtractPlan.cs`, `ExtractFields.cs`)

D4. Tests in `ExtractPlanTests.cs` (plan level) and a new `TswapTests/Extract/ExtractEnvRealRunTests.cs` (command level,
`ExtractRealRunTests` shape):

- **Rewrite shape:** the three examples in D4, byte for byte, plus a CRLF file and a BOM file;
- **Verify**, each leg on its own (GLM r1 I2):
  - (a) `UndoGivesOriginal`: `RewrittenForTests` changes a byte of the kept closing quote, and in a second case a byte of
    the marker's text; the run stops with `VerifyFailed` and the file is unchanged;
  - (b) `SameStructure`: call it directly (it is `internal`) with an original, a rewritten text and an edit list for which
    (a) holds, but whose rewritten entry has a different style from the original (`- "A_PASSWORD="` for an original
    `- A_PASSWORD=v`); it returns false;
  - (c) `FillGivesOriginal`: `LookupForTests` returns a different value for the env secret, as `Verify_C_Fails`
    (`ExtractPlanTests.cs:287-301`) does; `VerifyFailed`, file unchanged;
- **Real run round trip:** a compose file with block, quoted and flow entries, a mapping-form env and a non-secret
  entry. Exit 0. The rewritten file holds the D1 forms. Then `run`'s fill (`{{@file}}` through the command, the
  `RunMarkerWordTests` way) gives a copy whose bytes, with each inserted `  # tswap: <marker>` cut out, equal the
  original's bytes. Compare the SHA-256 in the test; never print either text;
- a rerun after the real run converts nothing and exits 0;
- **Trial fill** (GLM r1 I1): an entry its own style can't carry, with no seam: a single-quoted entry whose value holds a
  literal tab (`- 'DB_PASSWORD=a<TAB>b'`, valid YAML) becomes `style-not-exact`, stored, and the file is unchanged at that
  entry (the `SingleWithBreak` pattern, `ExtractPlanTests.cs:104`);
- **No `plain-type` for env** (GLM r1 C3): a converted plain env entry records no `plain-type` field; `- DB_PASSWORD=<<`
  converts (not `style-not-exact`); and an entry reusing a vault secret whose `plain-type` differs converts (not
  `type-conflict`);
- **Failed writes:** the B3a seams for `changed` (`BeforeRereadForTests` edits the file) and `write-failed` on a compose
  fixture. For `write-failed` the file's SHA-256 equals the original's; for `changed` it equals the bytes the seam wrote
  (the edit stands, nothing of the plan is written) (GLM r1 M3). No temporary file is left beside it, and the items say
  `changed` or `write-failed`;
- **No value printed:** each case above, dry run and real run, in text and `--json`, with `B5C-VAL-<hex>` values. No
  value appears in stdout, stderr or the JSON (`Assert.True`).

Add the env-entry shapes (block plain, block double, flow last entry) to `ExtractRealRunInvariantTests`' generator as
new shapes, with their values added to I4's `values` list. I2 is generalised as "Existing tests" says.

Break-it-once:
- in `UndoGivesOriginal`, use `MarkerStart - 4` for env edits too, and the round trip must fail (`VerifyFailed`);
- in `SameStructure`, compare env scalars to `""`, and the same;
- drop the `Env is null` condition from `IsPlain`, and the `- DB_PASSWORD=<<` row must fail.

### Task 5: embedded config (`EmbeddedConfig.cs`, `ExtractScan.cs`, report)

D5. Tests in a new `TswapTests/Extract/EmbeddedConfigTests.cs`. Each case asserts the dry-run JSON item (or its
absence) and the exit code:

- **Flagged (exit 2, one item at the block's line, reason `embedded`):**
  - the Keycloak `extraEnv: |` example;
  - a Prometheus-style `alertmanager.yml: |` block with `smtp_auth_password: v`;
  - an INI block `[database]⏎password = v` (spaces around `=`, so V's assignment rule doesn't take it);
  - a properties block `spring.datasource.password = v⏎other = x`;
  - a folded `>` block holding `password: v⏎other: x` at one indentation (judged as two lines);
  - a templated block whose parse fails, holding `{{- if .Values.x }}⏎- name: X_TOKEN⏎  value: v⏎{{- end }}`;
  - an embedded Kubernetes Secret (`kind: Secret⏎stringData:⏎  url: v`), counted through `SecretDocuments` (GLM r1 M1);
- **Not flagged (no item):**
  - the Keycloak block with `value: "{{ .Values.x | quote }}"` (quoted, so it is a string scalar that hits K in pass 1
    and is dropped by the `{{` rule) (GLM r1 I3);
  - the templated block above with `value: {{ .Values.x | quote }}` (pass 2's `{{` rule);
  - a block whose secret-named entry's value is `${VAR}`, and one where it is `"${VAR}"` (quoted);
  - `password_file = /run/secrets/db` and `existing_secret = my-secret` in an INI block (key exclusions);
  - prose: `description: |⏎  This chart sets up a database.⏎  See the docs.`, and a paragraph of three sentences with
    one `Password: see below` line (fails the gate);
  - a comment line `# Set password: see docs` inside an otherwise non-secret config block;
  - a one-line block;
  - a block under `password: |` (already an item, `block`, unchanged);
  - a properties block `spring.datasource.password=v` (V hits the outer block: left in place, `block`, as today; pinned
    so the C4 boundary is visible);
  - a block with only non-secret keys;
- a real run over a file with one flagged block and one ordinary converted value converts the value, leaves the block
  byte-identical, and exits 2. Its text line reads `… nothing in it was stored. …`, with no "would" (GLM r1 C5);
- **Templates** (GLM r1 I6): with `OutputRedaction.MarkForTests = true`, the dry-run and real-run lines of a flagged
  block are each in `ReportTemplates.Lines` after `TemplateForm.Template`, the way `AttachFieldsTests.Templates_Listed_Text`
  (`:550-584`) checks attach lines;
- **Redaction:** a file with a flagged block whose inner value is `B5C-VAL-<hex>` and, elsewhere, a key segment holding
  that same text: the segment is printed redacted (the member-only S entry);
- **No text printed:** for every flagged case, neither the inner value (`B5C-VAL-<hex>`) nor the inner key
  (`KC_SPI_TRUSTSTORE_PASSWORD`, `smtp_auth_password`, …) nor any inner line appears in stdout, stderr or the JSON
  (`Assert.True`).

Break-it-once:
- skip the `{{` value rule, and the quoted `"{{ .Values.x | quote }}"` row must fail;
- drop the line pass, and the INI row must fail;
- drop the gate, and the prose-with-`Password:` row must fail;
- judge the decoded folded value instead of the content lines, and the folded row must fail;
- drop the member-only judgements, and the redaction row must fail;
- make the item's key path include the inner key, and the no-text test must fail.

### Task 6: docs and the agent prompt (last)

- `docs/commands.md`, "Marker words":
  - the heading becomes `## Marker words: \`json\`, \`plain\`, \`single\` and \`env\``. Update every link to the old
    anchor `#marker-words-json-plain-and-single` (grep; `docs/security-model.md:518` is one), so `DocLinkTests` stays
    green;
  - the intro sentence (`:258`, "The words are `json`, `plain` and `single`") names `env` too;
  - the table gains `pin:env`, `pin:previous:env` and the three refused combinations;
  - "What each word writes" gains `env` (D1's example);
  - the placeholder paragraph (`:291-296`) says a list entry ending in `=` is the `env` placeholder.
- `docs/commands.md`, extract:
  - "What it finds" says a Compose `environment` or `build.args` list entry `NAME=value` is judged as `NAME: value`
    would be, with the key path `….environment.NAME`;
  - "What stays in place" keeps `position` and `flow` for other entries and for a flow entry that isn't last on its
    line;
  - the suspicious paragraph gains the embedded-config item (D5), and says it is listed, never stored, and that its
    text is never printed; and that a block whose text V already matches (`password=v`) is left in place, `block`, as
    before.
- `docs/security-model.md:518` gains `# tswap: NAME:env`.
- The agent prompt (`tswap prompt`): only if its extract or marker text lists the marker words. If so, add `env`.
  Change nothing else there.

## Existing tests

These, and only these, change. Name each in the commit message as "owner-sanctioned 2026-12-12" with its old and new
form. Any other changed assertion is a stop and report.

- `MarkerSyntaxTests.cs:13`: the literal text of `UnknownPartReason` gains `env`:
  `… marker words, lower case and joined with ':': 'json', 'plain', 'single' and 'env' (# tswap: NAME:plain, # tswap: NAME:previous:single).`
  Any other test that asserts this text literally changes the same way and is named in the commit.
- `MarkerSyntaxTests.cs:115` (`Format_RoundTrips`): `Assert.Equal(5 + 5 + 5 + 3, count)` becomes
  `Assert.Equal(6 + 6 + 6 + 4, count)`, and the comment above it names `env` (GLM r1 C8). `env` adds one valid
  combination per suffix: `n:env`, `n:previous:env`, `n:discarded:env`, `n:totp:env`.
- `ExtractRealRunInvariantTests.cs:290-292` (I2): `inserted` becomes `e.Inserted` and `at` becomes
  `e.MarkerStart - e.Inserted.IndexOf('#')`, matching D4 (a); for B3a's edits both are what they are today (GLM r1 C7).
  `:320-322` (I4's `values`) gains the new generator shapes' values. Its other assertions don't change.
- Any existing test whose fixture holds a list entry under `environment` or `build.args` is a stop and report. A grep
  at cbcc4e2 found none: `ExtractCommandTests.cs:466` uses the mapping form.
- If `ReaderShapes` or any test enumerates `ScalarPosition` values and fails on the new member, that is a stop and
  report.

## File ownership

B5c edits only these, and in the shared files only the lines named:
- `TswapCore/Markers/MarkerSyntax.cs`, `TswapCore/Markers/MarkerFill.cs`;
- `TswapCore/Extract/ScannedModel.cs` (the `ScalarPosition` member, `ScannedScalar.Env`, `EnvEntrySpan`), the new
  `EnvEntries.cs` and `EmbeddedConfig.cs`, and `ExtractPlan.cs`;
- `TswapCore/Extract/ExtractFields.cs`: `IsPlain` `:98-101` only;
- `TswapCore/Extract/ExtractScan.cs`, only:
  - `ScalarJudgement` `:465-472` (`MemberOnly`);
  - `JudgeFile`'s scalar loop body `:485-493` (the `EnvEntries.Judge` call, the embedded judgement and its member-only
    judgements), leaving `:494` unchanged;
  - one line in `RuleF` at `:525`;
  - new lines directly after `ElsewhereScan.Run` at `:325` (the split-entry deduplication);
  - `Advice` `:628-652` (one line at its top);
- `TswapCli/Commands/ExtractCommand.cs`: the new arm directly before `default:` at `:618`, and the reason expression at
  `:694`;
- `TswapCli/ExtractReportTemplates.cs`: the new constant after `:37`, one line in `Real` `:83-87`, and one line after
  `:250`;
- the tests named above, `docs/commands.md` (the sections named), `docs/security-model.md:518`, and the prompt text
  if Task 6 applies.

It **must not** edit:
- `Detection.cs`, `CapabilityUrls.cs`, `ValueShapes.cs`, `Exclusions.cs`, `KeyWords.cs`, `ElsewhereScan.cs` or
  `SettingShapes.cs` (B5b);
- `ExtractNaming.cs`, `KeyPathText.cs` or `OutputRedaction.cs` (B5a);
- `YamlScalarReader.cs` or `JsonScalarReader.cs`.

Lines the other briefs own, which B5c stays off:
- B5b in `ExtractScan.cs`: `:6-30`, `:134-138`, a new line after `:219`, a new method after `RuleF` (after `:537`),
  `:363-364`, `:495-501`. In `ExtractCommand.cs`: `:17-18`, `:127-150`, `:328-370`, `:496`, `:519-530`, `:681-683`,
  `:711-713`. In `ExtractReportTemplates.cs`: `:66-70` and constants beside them, `:183-205`, appends to `:237`.
- B5a in `ExtractScan.cs`: `Collect` `:547-590`, `:221-227`, `:273-279`.

B5c's nearest lines to those are `:485-493` (one unchanged line, `:494`, before B5b's `:495-501`), `:525` in `RuleF` (B5b's new method goes after `RuleF` ends), and
`ExtractCommand.cs:694` (B5b's `:681-683` is ten lines above). A change that seems to need any other line in a shared
file, or any of the forbidden files, is a stop and report.

## Platforms

Text only and platform-neutral. Every new test runs in the unit suite on every CI leg, except Task 3's `rule add
attach-setting` command test, which is `[LinuxFact]` (that command is Linux only); its `ScalarAt` unit test runs
everywhere. The CRLF and BOM rows matter on Windows. No file-system or permission behaviour changes: D10's write path is reused as it is.

## Out of scope

- **Parsing embedded config into markers.** D5 flags the block only. A follow-up issue: convert secrets inside
  `extraEnv: |`-style blocks.
- **Attach rules at `environment.NAME` locations.** A follow-up issue: `rule add|move attach-setting` and attach
  matching on list-form env entries.
- Leading-zero and `IsNullOrBool` plain values in list entries (D3's two differences). These are B5b's file, recorded
  as a follow-up.
- A block whose text V already matches (`password=v` properties): left in place, `block`, and stored, as today. Judging
  such a block as embedded config instead is a B5b design change, recorded as a follow-up.
- `.env` files, `env_file:`, XML (#558), JSON arrays of `KEY=value`.
- Several secrets in one flow line: the one that is last on its line is converted, the others stay `flow`.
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
4. **`ExtractScan.cs`:** B5c must not edit the lines B5a or B5b own (above). Merge order is B5b, B5a, B5c: B5c merges
   `origin/main` into its branch after each lands (never rebase) and verifies again.

## Cross-brief (for the controller)

- **B5b, settings on split entries** (GLM r1 I8). After B5b lands, `SettingShapes` may suggest a split env entry as a
  setting and print a `rule add attach-setting` line that `AttachEntry` refuses (the reader doesn't see
  `environment.NAME`). Ask B5b to print its "no rule can be printed for this location" note when
  `item.Scalar?.Env is not null`, or accept the refused line until attach supports env entries (follow-up).
- **B5b's `ElsewhereScan` replacement** matches by `ReferenceEquals` (`:141-145`). B5c works around it after
  `ElsewhereScan.Run`; matching by span there would make that unnecessary.
- **B5a's D2** must keep adding a key with a V hit to S (`Collect` `:557-558` today): D5's member-only judgements rely on
  it.
- **Stale cross-descriptions:** `brief/b5a` and `brief/b5b` describe B5c as owning `YamlScalarReader.cs` (and B5b
  mentions `ExtractWrite.cs`). B5c edits neither.

- **Settings on split env entries (controller, 2026-12-12).** B5b's `SettingShapes` (merged before B5c) may suggest a
  split env entry. Attach does not support env-entry locations yet, so B5c, merging last, adds one condition in
  `SettingShapes.cs`: when the item's `Scalar.Env` is set, print the note "(no rule can be printed for this location)"
  with no `rule add` line, in both the text report and `--json`. Do this only after B5b is on `origin/main`, and name the
  exact line once merged. Test it with an env-list setting (`- TOKEN_URL=https://auth.example.com/token` beside
  `- TOKEN=<marker value>`): no `rule add` line, the note shown, and no value printed. Break-it-once: drop the condition,
  and the `rule add` line comes back.

## Amendment history

- 2026-12-12: first draft (B5c fork of the controller session).
- 2026-12-12: owner decisions folded in; the `Collect` overlap with B5a resolved.
- 2026-12-12, r2: GLM review r1 folded. All 9 Critical, 13 Important and 5 Minor findings were checked at cbcc4e2 and
  held. C1 and C6: a qualifying entry is kept whole when its name may be a value (`JudgeKey` on the name) or when the
  split form has no hit while the whole entry is an item, so nothing is quieter than cbcc4e2 and no value-shaped name is
  printed. C2: (a) uses `MarkerStart - Inserted.IndexOf('#')`. C3: `ExtractFields.IsPlain` excludes env scalars. C4: V-hit
  blocks stay `block`; fixtures use spaced `=`. C5: `Real` rewrites the embedded wording. C7, C8: the two invariant and
  round-trip assertions are sanctioned. C9: pass 2 is anchored, unquotes, applies the key and value exclusions, and runs
  only on config-shaped text (the gate), keeping finding 5's templated case. I1-I13 and M1-M5 as marked in the body;
  M2: the embedded item's `Hits` is None, and inner values reach S through member-only key judgements instead of
  `Collect`. Merge order B5b, B5a, B5c written in.
